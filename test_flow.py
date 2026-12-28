import base64
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import time
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlencode, urlsplit

from cryptography.hazmat.primitives.asymmetric import rsa
import jwt

from authika import Client, MemoryStore, Unavailable, VerificationError
from fake import Fake

CALLBACK = "https://app.example.test/callback"


class FlowTests(unittest.TestCase):
    """An issuer with one-use codes and rotating refresh tokens."""

    @classmethod
    def setUpClass(cls):
        cls.key = rsa.generate_private_key(65537, 2048)
        cls.jwk = jwt.algorithms.RSAAlgorithm.to_jwk(cls.key.public_key(), as_dict=True) | {"kid": "local"}

    def setUp(self):
        self.fake = Fake(self, self.respond)
        self.issuer = self.fake.origin + "/realms/demo"
        self.grants, self.serial, self.status, self.change = {}, 0, None, {}
        self.flow = Client(self.issuer, "web").sign_in(CALLBACK)

    def respond(self, path, headers, body):
        route = path.removeprefix("/realms/demo")
        if route == "/.well-known/openid-configuration":
            return dict(issuer=self.issuer) | {name: f"{self.issuer}/{path}" for name, path in dict(
                jwks_uri="keys", userinfo_endpoint="userinfo", authorization_endpoint="authorize",
                token_endpoint="token", revocation_endpoint="revoke", end_session_endpoint="logout").items()}
        if route == "/keys":
            return {"keys": [self.jwk]}
        if route == "/userinfo":
            return {"sub": "alice"}
        if self.status:
            return self.status
        if route == "/revoke":
            return b""
        form = {name: value[0] for name, value in parse_qs(body).items()}
        grant = self.grants.pop(form.get("code", form.get("refresh_token")), None)
        if grant is None:
            return 400
        self.serial += 1
        self.grants[f"refresh{self.serial}"] = grant
        answer = dict(token_type="Bearer", access_token=f"access{self.serial}", refresh_token=f"refresh{self.serial}")
        if "code" in form:
            proof = base64.urlsafe_b64encode(hashlib.sha256(form["code_verifier"].encode()).digest()).rstrip(b"=")
            if proof.decode() != grant["code_challenge"]:
                return 400
            now = int(time.time())
            claims = dict(iss=self.issuer, aud="web", sub="alice", nonce=grant["nonce"], iat=now, exp=now + 300)
            answer["id_token"] = jwt.encode(claims, self.key, "RS256", {"kid": "local"})
        return {name: value for name, value in (answer | self.change).items() if value is not None}

    def approve(self, url, **change):
        """Act as the browser and return the query of the callback."""
        fields = {name: value[0] for name, value in parse_qs(urlsplit(url).query).items()}
        self.serial += 1
        self.grants[f"code{self.serial}"] = fields
        return urlencode(dict(code=f"code{self.serial}", state=fields["state"], iss=self.issuer) | change)

    def forms(self):
        return [parse_qs(body) for path, _, body in self.fake.requests if body]

    def session(self):
        started = self.flow.start()
        return self.flow.finish(started.handle, self.approve(started.url))

    def test_whole_sign_in(self):
        started = self.flow.start()
        fields = parse_qs(urlsplit(started.url).query)
        self.assertEqual([fields[name] for name in ("client_id", "redirect_uri", "scope", "code_challenge_method")],
                         [["web"], [CALLBACK], ["openid"], ["S256"]])
        self.assertNotIn(started.handle, started.url)
        session = self.flow.finish(started.handle, self.approve(started.url))
        self.assertEqual((session.issuer, session.subject), (self.issuer, "alice"))
        first = session.access_token
        self.fake.drip = 0.001
        with ThreadPoolExecutor(4) as pool:
            renewed = {pool.submit(session.refresh) for _ in range(4)}
            renewed = {future.result() for future in renewed}
        self.fake.drip = 0
        self.assertEqual(renewed, {session.access_token})
        self.assertNotIn(first, renewed)
        self.assertEqual([form.get("grant_type") for form in self.forms()], [["authorization_code"], ["refresh_token"]])
        resumed = self.flow.resume(json.loads(json.dumps(session.save())))
        self.assertIn("post_logout_redirect_uri=https", resumed.sign_out_url("https://app.example.test/bye"))
        resumed.sign_out()
        resumed.sign_out()
        self.assertEqual(len(self.forms()), 3)
        self.assertIsNone(resumed.access_token)
        for call in (resumed.refresh, resumed.save):
            self.assertRaises(VerificationError, call)
        self.assertNotIn("refresh", repr(session))

    def test_sign_out_during_a_refresh(self):
        session = self.session()
        self.fake.drip = 0.002
        with ThreadPoolExecutor(1) as pool:
            late = pool.submit(session.refresh)
            time.sleep(0.05)
            session.sign_out()
            self.assertRaises(VerificationError, late.result)
        self.assertEqual(self.forms()[-1]["token"], [list(self.grants)[-1]])

    def test_forged_and_repeated_callbacks(self):
        other = self.flow.start()
        foreign = parse_qs(urlsplit(other.url).query)["state"][0]
        for change in (dict(state="wrong"), dict(state=foreign), dict(state="é"), dict(iss=self.issuer + "2"),
                       dict(iss=""), dict(code=""), dict(error="access_denied")):
            started = self.flow.start()
            for query in (self.approve(started.url, **change), self.approve(started.url)):
                self.assertRaises(VerificationError, self.flow.finish, started.handle, query)
        started = self.flow.start()
        self.assertRaises(VerificationError, self.flow.finish, started.handle, self.approve(started.url) + "&state=x")
        started = self.flow.start()
        query = self.approve(started.url)
        for handle in (None, "", "x", other.handle + "x"):
            self.assertRaises(VerificationError, self.flow.finish, handle, query)
        self.assertEqual(self.forms(), [])
        with ThreadPoolExecutor(8) as pool:
            errors = [pool.submit(self.flow.finish, started.handle, query).exception() for _ in range(8)]
        self.assertEqual(errors.count(None), 1)
        self.assertEqual(len(self.forms()), 1)

    def test_a_lost_refresh_ends_the_session(self):
        for status, error in ((503, Unavailable), (302, Unavailable), (400, VerificationError)):
            session = self.session()
            before, self.status = len(self.forms()), status
            self.assertRaises(error, session.refresh)
            self.status = None
            self.assertRaises(VerificationError, session.refresh)
            self.assertIsNone(session.access_token)
            self.assertEqual(len(self.forms()), before + 1)

    def test_answers_and_secrets(self):
        for change in (dict(token_type="mac"), dict(access_token="a b"), dict(refresh_token=None), dict(id_token="x"),
                       dict(id_token=1)):
            self.change = change
            self.assertRaises(VerificationError, self.session)
        self.change = {}
        self.flow = Client(self.issuer, "web").sign_in(CALLBACK, client_secret="s" * 43, scope="openid profile")
        self.session()
        _, headers, body = [request for request in self.fake.requests if request[2]][-1]
        self.assertEqual(headers["Authorization"], "Basic " + base64.b64encode(b"web:" + b"s" * 43).decode())
        self.assertNotIn("client_id", body)

    def test_options_and_store(self):
        client = Client(self.issuer, "web")
        for uri, options in (("http://app.example.test/", {}), (CALLBACK + "#x", {}), ("/callback", {}),
                             (CALLBACK, dict(scope="profile")), (CALLBACK, dict(client_secret="a b"))):
            self.assertRaises(ValueError, client.sign_in, uri, **options)
        store = MemoryStore()
        with patch("authika._flow.monotonic", side_effect=[0, 0, 5, 10]):
            store.put("a", {"state": "a"}, 10)
            store.put("b", {"state": "b"}, 10)
            self.assertEqual(store.take("b"), {"state": "b"})
            self.assertIsNone(store.take("a"))
        self.assertIsNone(store.take("b"))


if __name__ == "__main__":
    unittest.main()
