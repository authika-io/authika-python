import json
import unittest
from unittest.mock import patch

import authika_contract
from authika_admin import Admin, AdminError

SECRET = "s" * 43
CREDENTIAL = "east-admin:" + SECRET
VERSION = "00000000-0000-4000-8000-000000000001"
RECORD = {"label": "demo", "enabled": True, "version": VERSION}


class AdminTests(unittest.TestCase):
    def setUp(self):
        patcher = patch("authika_admin.HTTPConnection")
        self.addCleanup(patcher.stop)
        self.http = patcher.start()
        self.conn = self.http.return_value
        self.serve(RECORD)

    def client(self, **overrides):
        return Admin(**dict(realm="east", credential=CREDENTIAL, retry_delay=0) | overrides)

    def serve(self, *replies):
        """Answer in order and repeat the last reply."""
        self.conn.reset_mock()
        self.http.reset_mock()
        queue = list(replies)

        def respond():
            reply = queue.pop(0) if len(queue) > 1 else queue[0]
            if isinstance(reply, Exception):
                raise reply
            response = unittest.mock.Mock()
            response.status = reply if isinstance(reply, int) else 200
            body = SECRET if isinstance(reply, int) else json.dumps(reply)
            response.read.return_value = body.encode()
            return response

        self.conn.getresponse.side_effect = respond

    def forms(self):
        from urllib.parse import parse_qsl
        return [dict(parse_qsl(call.args[2])) for call in self.conn.request.call_args_list]

    def fails(self, code, attempt):
        with self.assertRaises(AdminError) as caught:
            attempt()
        self.assertEqual(caught.exception.code, code)
        self.assertNotIn(SECRET, repr(caught.exception) + str(caught.exception))
        self.assertTrue(caught.exception.__suppress_context__ or caught.exception.__context__ is None)

    def test_operations_use_the_configured_scope(self):
        users = self.client().users
        self.serve(RECORD | {"note": "ignored"}, RECORD, RECORD, RECORD, RECORD, None)
        self.assertEqual(users.read("alice"), RECORD)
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
        self.http.assert_called_with("127.0.0.1", 8082, timeout=3.0)
        self.assertEqual(self.conn.request.call_args.args[:2], ("POST", "/api"))
        self.assertEqual(self.conn.close.call_count, 6)

    def test_paging_is_ordered_and_terminates(self):
        def entry(name):
            return {"id": name} | RECORD
        clients = self.client().clients
        self.serve({"items": [entry("a"), entry("b")], "next": "b"}, {"items": [entry("c")], "next": None})
        self.assertEqual([item["id"] for item in clients.all(limit=2)], ["a", "b", "c"])
        self.assertEqual([(f["kind"], f["limit"], f.get("cursor")) for f in self.forms()],
                         [("client", "2", None), ("client", "2", "b")])
        for page in [{"items": [entry("b"), entry("a")], "next": None}, {"items": [entry("a")], "next": "z"},
                     {"items": [], "next": "a"}, {"items": []}, {"items": [{"id": "a"}], "next": None},
                     {"items": [entry("a"), entry("b"), entry("c")], "next": None}, [], None]:
            self.serve(page)
            self.fails("invalid_response", lambda: clients.list(limit=2))
        self.serve({"items": [entry("a")], "next": "a"})
        self.fails("invalid_response", lambda: clients.list(cursor="a"))

    def test_denials_are_mapped_without_retry(self):
        for status, code in (authika_contract.ERRORS | {302: "invalid_response"}).items():
            if code != "unavailable":
                self.serve(status)
                self.fails(code, lambda: self.client().users.read("alice"))
                self.assertEqual(len(self.forms()), 1)

    def test_only_safe_operations_are_retried(self):
        users = self.client().users
        self.serve(503, TimeoutError(SECRET), RECORD)
        self.assertEqual(users.read("alice"), RECORD)
        self.assertEqual(len(self.forms()), 3)
        for reply in (503, OSError(SECRET)):
            self.serve(reply)
            self.fails("unavailable", users.list)
            self.assertEqual(len(self.forms()), 3)
            self.serve(reply)
            self.fails("unavailable", lambda: users.create("alice", "demo"))
            self.assertEqual(len(self.forms()), 1)

    def test_invalid_input_never_reaches_the_network(self):
        for config in [dict(credential="west-admin:" + SECRET), dict(credential="platform:" + SECRET),
                       dict(credential=SECRET), dict(credential=CREDENTIAL + "\n"), dict(credential=None),
                       dict(realm="east\n"), dict(realm="west"), dict(timeout=0), dict(timeout=float("nan")),
                       dict(timeout=11), dict(retry_delay=-1)]:
            self.fails("invalid", lambda: self.client(**config))
        users = self.client().users
        for attempt in [lambda: users.read("../east"), lambda: users.read(None), lambda: users.create("a", "Not"),
                        lambda: users.delete("a", "stale"), lambda: users.list(limit=101),
                        lambda: users.list(limit=0), lambda: users.list(limit=True), lambda: users.list(cursor="")]:
            self.fails("invalid", attempt)
        self.http.assert_not_called()

    def test_credentials_are_hidden(self):
        client = self.client()
        self.assertNotIn(SECRET, repr(client) + repr(client.users))


if __name__ == "__main__":
    unittest.main()
