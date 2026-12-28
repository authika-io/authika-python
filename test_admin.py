import asyncio
import threading
import time
import unittest
from unittest.mock import patch
from urllib.parse import parse_qsl

from authika import Admin, AdminError, AsyncAdmin, Record, _contract
from fake import Fake

SECRET = "s" * 43
CREDENTIAL = "east-admin:" + SECRET
VERSION = "00000000-0000-4000-8000-000000000001"
RECORD = {"label": "demo", "enabled": True, "version": VERSION}


def entry(name):
    return {"id": name} | RECORD


class AdminTests(unittest.TestCase):
    def setUp(self):
        self.fake = Fake(self, lambda *_: self.queue.pop(0) if len(self.queue) > 1 else self.queue[0])
        patcher = patch("authika.admin.ENDPOINT", self.fake.origin + "/api")
        patcher.start()
        self.addCleanup(patcher.stop)
        self.serve(RECORD)

    def client(self, kind=Admin, **overrides):
        return kind(**dict(realm="east", credential=CREDENTIAL, retry_delay=0) | overrides)

    def serve(self, *replies):
        """Answer in order and repeat the last reply."""
        self.queue = list(replies)
        self.fake.requests.clear()

    def forms(self):
        return [dict(parse_qsl(body)) for _, _, body in self.fake.requests]

    def fails(self, code, attempt):
        with self.assertRaises(AdminError) as caught:
            attempt()
        self.assertEqual(caught.exception.code, code)
        self.assertNotIn(SECRET, repr(caught.exception) + str(caught.exception))
        self.assertTrue(caught.exception.__suppress_context__ or caught.exception.__context__ is None)

    def test_operations_use_the_configured_scope(self):
        users = self.client().users
        self.serve(RECORD | {"note": "ignored"}, RECORD, RECORD, RECORD, RECORD, None)
        self.assertEqual(users.read("alice"), Record("demo", True, VERSION))
        users.create("alice", "demo")
        users.update("alice", "demo", VERSION)
        users.disable("alice", VERSION)
        users.enable("alice", VERSION)
        self.assertIsNone(users.delete("alice", VERSION))
        base = dict(credential=CREDENTIAL, realm="east", kind="user", id="alice")
        self.assertEqual(self.forms(), [
            base | dict(operation="read"),
            base | dict(operation="create", label="demo"),
            base | dict(operation="update", label="demo", version=VERSION),
            base | dict(operation="disable", version=VERSION),
            base | dict(operation="enable", version=VERSION),
            base | dict(operation="delete", version=VERSION),
        ])
        self.assertEqual(set(self.fake.paths()), {"/api"})

    def test_paging_is_ordered_and_terminates(self):
        clients = self.client().clients
        self.serve({"items": [entry("a"), entry("b")], "next": "b"}, {"items": [entry("c")], "next": None})
        self.assertEqual([item.id for item in clients.all(limit=2)], ["a", "b", "c"])
        self.assertEqual([(f["kind"], f["limit"], f.get("cursor")) for f in self.forms()],
                         [("client", "2", None), ("client", "2", "b")])
        for page in [{"items": [entry("b"), entry("a")], "next": None}, {"items": [entry("a")], "next": "z"},
                     {"items": [], "next": "a"}, {"items": []}, {"items": [{"id": "a"}], "next": None},
                     {"items": [entry("a"), entry("b"), entry("c")], "next": None}, [], None, b"<html>", b" " * 65537]:
            self.serve(page)
            self.fails("invalid_response", lambda: clients.list(limit=2))
        self.serve({"items": [entry("a")], "next": "a"})
        self.fails("invalid_response", lambda: clients.list(cursor="a"))

    def test_denials_are_mapped_without_retry(self):
        for status, code in (_contract.ERRORS | {302: "invalid_response"}).items():
            if code != "unavailable":
                self.serve(status)
                self.fails(code, lambda: self.client().users.read("alice"))
                self.assertEqual(len(self.forms()), 1)

    def test_only_safe_operations_are_retried(self):
        users = self.client().users
        self.serve(503, 503, RECORD)
        self.assertEqual(users.read("alice").version, VERSION)
        self.assertEqual(len(self.forms()), 3)
        self.serve(503)
        self.fails("unavailable", users.list)
        self.assertEqual(len(self.forms()), 3)
        self.serve(503)
        self.fails("unavailable", lambda: users.create("alice", "demo"))
        self.assertEqual(len(self.forms()), 1)

    def test_the_limit_covers_the_whole_request(self):
        users = self.client(timeout=0.2).users
        self.fake.drip = 0.05
        start = time.monotonic()
        self.fails("unavailable", lambda: users.create("alice", "demo"))
        self.assertLess(time.monotonic() - start, 0.5)
        self.assertEqual(len(self.forms()), 1)

    def test_invalid_input_never_reaches_the_network(self):
        for config in [dict(credential="west-admin:" + SECRET), dict(credential="platform:" + SECRET),
                       dict(credential=SECRET), dict(credential=CREDENTIAL + "\n"), dict(credential=None),
                       dict(realm="east\n"), dict(realm="west"), dict(timeout=0), dict(timeout=float("nan")),
                       dict(timeout=11), dict(retry_delay=-1)]:
            for kind in (Admin, AsyncAdmin):
                self.fails("invalid", lambda: self.client(kind, **config))
        users = self.client().users
        for attempt in [lambda: users.read("../east"), lambda: users.read(None), lambda: users.create("a", "Not"),
                        lambda: users.delete("a", "stale"), lambda: users.list(limit=101),
                        lambda: users.list(limit=0), lambda: users.list(limit=True), lambda: users.list(cursor="")]:
            self.fails("invalid", attempt)
        self.assertEqual(self.fake.requests, [])

    def test_async_operations_leave_the_loop_free(self):
        async def run():
            users = self.client(AsyncAdmin).users
            self.assertEqual((await users.read("alice")).label, "demo")
            for change in (users.create("alice", "demo"), users.update("alice", "demo", VERSION),
                           users.disable("alice", VERSION), users.enable("alice", VERSION)):
                self.assertTrue((await change).enabled)
            self.serve(None)
            await users.delete("alice", VERSION)
            self.serve({"items": [entry("a")], "next": "a"}, {"items": [entry("b")], "next": None})
            self.assertEqual([e.id async for e in users.all(limit=1)], ["a", "b"])
            self.serve(409)
            with self.assertRaises(AdminError) as caught:
                await users.delete("alice", VERSION)
            self.assertEqual(caught.exception.code, "conflict")
            # The loop runs while the server holds its answer.
            release = threading.Event()
            self.serve(RECORD)
            respond, self.fake.respond = self.fake.respond, lambda *_: release.wait(5) and RECORD
            pending = asyncio.create_task(users.read("alice"))
            await asyncio.sleep(0.05)
            self.assertFalse(pending.done())
            release.set()
            self.assertEqual((await pending).label, "demo")
            self.fake.respond = respond
        asyncio.run(run())

    def test_credentials_are_hidden(self):
        for kind in (Admin, AsyncAdmin):
            client = self.client(kind)
            self.assertNotIn(SECRET, repr(client) + repr(client.users) + str(vars(client)))


if __name__ == "__main__":
    unittest.main()
