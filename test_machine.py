import asyncio
import base64
from concurrent.futures import ThreadPoolExecutor
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs

from authika import Client, Inspection, Unavailable, VerificationError
from fake import Fake

SECRET = "s" * 43


class MachineTests(unittest.TestCase):
    """An issuer whose clock the test moves."""

    def setUp(self):
        self.fake = Fake(self, self.respond)
        self.issuer = self.fake.origin + "/realms/demo"
        self.now, self.serial, self.status, self.change = 1000.0, 0, None, {}
        self.answer, self.introspection = {"active": False}, self.issuer + "/introspect"
        clock = patch("authika._machine.monotonic", lambda: self.now)
        clock.start()
        self.addCleanup(clock.stop)
        self.tokens = Client(self.issuer, "service").service_tokens(SECRET, "demo.read")
        self.inspector = Client(self.issuer, "api").inspector(SECRET)

    def respond(self, path, headers, body):
        if path.endswith("openid-configuration"):
            return dict(issuer=self.issuer, jwks_uri=self.issuer + "/keys", userinfo_endpoint=self.issuer + "/userinfo",
                        token_endpoint=self.issuer + "/token", introspection_endpoint=self.introspection)
        if self.status:
            return self.status
        if path.endswith("/introspect"):
            return self.answer
        self.serial += 1
        answer = dict(token_type="Bearer", access_token=f"token{self.serial}", expires_in=120, scope="demo.read")
        return {name: value for name, value in (answer | self.change).items() if value is not None}

    def calls(self):
        return [request for request in self.fake.requests if request[2]]

    def test_shares_and_renews(self):
        with ThreadPoolExecutor(4) as pool:
            self.assertEqual(set(pool.map(lambda _: self.tokens.get(), range(4))), {"token1"})
        (_, headers, body), = self.calls()
        self.assertEqual(parse_qs(body), {"grant_type": ["client_credentials"], "scope": ["demo.read"]})
        self.assertEqual(headers["Authorization"], "Basic " + base64.b64encode(b"service:" + SECRET.encode()).decode())
        for step, token in ((89, "token1"), (1, "token2")):
            self.now += step
            self.assertEqual(self.tokens.get(), token)
        self.change = dict(expires_in=10)
        for step, token in ((90, "token3"), (4, "token3"), (1, "token4")):
            self.now += step
            self.assertEqual(asyncio.run(self.tokens.get_async()), token)
        self.assertNotIn(SECRET, repr(self.tokens) + repr(self.inspector))

    def test_client_id_is_form_encoded_in_the_header(self):
        Client(self.issuer, "a+b:c d").service_tokens(SECRET, "demo.read").get()
        self.assertEqual(self.calls()[0][1]["Authorization"],
                         "Basic " + base64.b64encode(b"a%2Bb%3Ac+d:" + SECRET.encode()).decode())

    def test_outage(self):
        self.tokens.get()
        self.status = 503
        self.now += 90
        self.assertEqual([self.tokens.get(), self.tokens.get()], ["token1"] * 2)
        self.assertEqual(len(self.calls()), 2)
        self.now += 30
        for _ in range(2):
            self.assertRaises(Unavailable, self.tokens.get)
        self.assertEqual(len(self.calls()), 3)
        self.status, self.now = 401, self.now + 5
        for _ in range(2):
            self.assertRaises(VerificationError, self.tokens.get)
        self.assertEqual(len(self.calls()), 4)
        self.status, self.now = None, self.now + 5
        self.assertEqual(self.tokens.get(), "token2")

    def test_token_answers(self):
        client = Client(self.issuer, "service")
        for change in (dict(token_type="mac"), dict(access_token="a b"), dict(access_token=None), dict(expires_in=0),
                       dict(expires_in="120"), dict(expires_in=True), dict(expires_in=None), dict(scope="other"),
                       dict(scope=1)):
            self.change = change
            self.assertRaises(VerificationError, client.service_tokens(SECRET, "demo.read").get)
        self.change = dict(scope=None)
        client.service_tokens(SECRET, "demo.read").get()

    def test_inspection(self):
        self.answer = dict(active=True, client_id="service", scope="demo.read demo.write", sub="ignored")
        expected = Inspection(True, "service", frozenset(["demo.read", "demo.write"]))
        self.assertEqual(self.inspector.inspect("token"), expected)
        self.assertEqual(asyncio.run(self.inspector.inspect_async("token")), expected)
        self.assertEqual(self.inspector.authorize("Bearer token", "demo.write"), expected)
        self.assertEqual(asyncio.run(self.inspector.authorize_async("bearer token", "demo.read")), expected)
        self.assertEqual([body for _, _, body in self.calls()], ["token=token"] * 4)
        for header, scope in (("Bearer token", "demo"), ("token", "demo.read"), ("Basic token", "demo.read"),
                              ("Bearer  token", "demo.read"), (None, "demo.read"), ("Bearer token\n", "demo.read")):
            self.assertRaises(VerificationError, self.inspector.authorize, header, scope)
        self.answer = dict(active=False, client_id="service", scope="demo.read")
        self.assertEqual(self.inspector.inspect("token"), Inspection(False, None, frozenset()))
        self.assertRaises(VerificationError, self.inspector.authorize, "Bearer token", "demo.read")
        self.fake.requests.clear()
        for token in ("", "a b", None, "a" * 257):
            self.assertFalse(self.inspector.inspect(token).active)
        self.assertEqual(self.fake.requests, [])

    def test_unclear_answers(self):
        for status in (302, 400, 401, 403, 404, 429, 503):
            self.status = status
            self.assertRaises(Unavailable, self.inspector.inspect, "token")
            self.assertRaises(Unavailable, self.inspector.authorize, "Bearer token", "demo.read")
        self.status = None
        for answer in (None, [], {}, dict(active="true"), dict(active=1), dict(active=True),
                       dict(active=True, client_id=""), dict(active=True, client_id="a", scope=1)):
            self.answer = answer
            self.assertRaises(Unavailable, self.inspector.inspect, "token")
        self.introspection = "https://other.example.test/introspect"
        self.fake.requests.clear()
        self.assertRaises(Unavailable, Client(self.issuer, "api").inspector(SECRET).inspect, "token")
        self.assertEqual(self.calls(), [])

    def test_options(self):
        client = Client(self.issuer, "service")
        for secret, scope in (("", "a"), ("a b", "a"), (SECRET, ""), (SECRET, "a  b"), (SECRET, 'a"b'), (SECRET, "a\n")):
            self.assertRaises(ValueError, client.service_tokens, secret, scope)
        self.assertRaises(ValueError, client.inspector, "a b")


if __name__ == "__main__":
    unittest.main()
