import asyncio
from concurrent.futures import ThreadPoolExecutor
import json
import time
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric import rsa
import jwt

import authika
from authika import KeyCache, Login, Unavailable, VerificationError


ISSUER = "http://127.0.0.1:8081/east"


class LoginTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(cls.key.public_key()))
        cls.jwk["kid"] = "east-key"

    def setUp(self):
        patcher = patch("authika.HTTPConnection")
        self.addCleanup(patcher.stop)
        self.http = patcher.start()
        self.conn = self.http.return_value
        self.response = self.conn.getresponse.return_value
        self.response.status = 200
        self.response.read.return_value = b'{"sub":"east-alice"}'
        self.login = self.new()
        self.tokens = self.sign(), "private_bearer"

    def new(self, **overrides):
        args = dict(issuer=ISSUER, audience="east-web", nonce="private_nonce",
                    jwks={"keys": [self.jwk]}, timeout=0.25)
        return Login(**(args | overrides))

    def sign(self, *, kid="east-key", key=None, **claims):
        now = int(time.time())
        values = dict(iss=ISSUER, sub="east-alice", aud="east-web",
                      nonce="private_nonce", iat=now, exp=now + 120)
        return jwt.encode(values | claims, key or self.key, algorithm="RS256", headers={"kid": kid})

    def test_scoped_success_and_replay(self):
        self.assertEqual(self.login.verify(*self.tokens), "east-alice")
        with self.assertRaises(VerificationError):
            self.login.verify(*self.tokens)
        self.http.assert_called_once_with("127.0.0.1", 8081, timeout=0.25)
        self.conn.request.assert_called_once_with(
            "GET", "/east/userinfo", headers={"Authorization": "Bearer private_bearer"})
        self.conn.close.assert_called_once()

    def test_invalid_configuration(self):
        for config in [dict(issuer=ISSUER + "/.."), dict(audience="west-web"),
                       dict(nonce=""), dict(timeout=0), dict(timeout=float("nan")),
                       dict(jwks={"keys": [self.jwk, self.jwk]}), dict(jwks={"keys": []}),
                       dict(jwks=KeyCache("http://127.0.0.1:8081/west")),
                       dict(jwks={"keys": [self.jwk | {"use": "enc"}]})]:
            with self.assertRaises(ValueError):
                self.new(**config)

    def test_bad_tokens_never_send_bearer(self):
        other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        for token in ["private_invalid", None, self.sign(kid="west-key"), self.sign(key=other),
                      self.sign(iss=ISSUER + "x"), self.sign(aud="west-web"),
                      self.sign(aud=["east-web", "west-web"]), self.sign(nonce="other"),
                      self.sign(sub=""), self.sign(exp=1), self.sign(exp=int(time.time()) + 500)]:
            login = self.new()
            with self.assertRaises(VerificationError) as caught:
                login.verify(token, self.tokens[1])
            self.assertNotIn("private", str(caught.exception) + repr(login))
            with self.assertRaises(VerificationError):
                login.verify(*self.tokens)
        with self.assertRaises(VerificationError):
            self.new().verify(self.tokens[0], "invalid\r\nX: value")
        self.http.assert_not_called()

    def test_userinfo_must_match(self):
        for status, body in [(401, b""), (403, b""), (200, b'{"sub":"west-alice"}'),
                             (200, b" " * 4097)]:
            self.response.status = status
            self.response.read.return_value = body
            with self.assertRaises(VerificationError):
                self.new().verify(*self.tokens)

    def test_timeout_redaction_and_redirect_refusal(self):
        self.conn.getresponse.side_effect = TimeoutError("private_bearer")
        with self.assertRaises(Unavailable) as caught:
            asyncio.run(self.login.verify_async(*self.tokens))
        self.assertNotIn("private", str(caught.exception))
        self.conn.close.assert_called_once()
        self.conn.getresponse.side_effect = None
        for status in [302, 503]:
            self.response.status = status
            with self.assertRaises(Unavailable):
                self.new().verify(*self.tokens)
        self.assertEqual(self.conn.request.call_count, 3)

    def test_concurrent_replay(self):
        def attempt(_):
            try:
                return self.login.verify(*self.tokens)
            except VerificationError:
                return None

        with ThreadPoolExecutor(max_workers=4) as pool:
            outcomes = list(pool.map(attempt, range(8)))
        self.assertEqual(outcomes.count("east-alice"), 1)
        self.conn.request.assert_called_once()


class KeyCacheTests(LoginTests):
    """Run every login check through the cache, then exercise rotation."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.next = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.next_jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(cls.next.public_key()))
        cls.next_jwk["kid"] = "next"

    def setUp(self):
        self.now = 0.0
        self.fetches = 0
        self.keys = lambda: [self.jwk]
        clock = patch("authika.monotonic", lambda: self.now)
        fetch = patch("authika._fetch", self.fetch)
        for patcher in (clock, fetch):
            patcher.start()
            self.addCleanup(patcher.stop)
        super().setUp()

    def fetch(self, path, timeout, bearer=None):
        if bearer is None:
            self.assertEqual(path, "/east/keys")
            self.fetches += 1
            return {"keys": self.keys()}
        return self.original(path, timeout, bearer)

    original = staticmethod(authika._fetch)

    def new(self, **overrides):
        return super().new(**dict(jwks=KeyCache(ISSUER)) | overrides)

    def attempt(self, cache, **claims):
        return self.new(jwks=cache).verify(self.sign(**claims), "private_bearer")

    def rejected(self, error, cache, **claims):
        with self.assertRaises(error) as caught:
            self.attempt(cache, **claims)
        self.assertNotIn("private", str(caught.exception))

    def test_rollover_refreshes_once(self):
        cache = KeyCache(ISSUER)
        self.attempt(cache)
        pending = self.new(jwks=cache)
        self.keys = lambda: [self.next_jwk, self.jwk]
        rotated = dict(kid="next", key=self.next)
        self.rejected(VerificationError, cache, **rotated)
        self.assertEqual(self.fetches, 1)
        self.now = 5.0
        # A login started before the rotation resolves the key at the callback.
        pending.verify(self.sign(**rotated), "private_bearer")
        self.attempt(cache)
        self.assertEqual(self.fetches, 2)
        self.rejected(VerificationError, cache, kid="next")

    def test_concurrent_lookups_share_one_request(self):
        cache = KeyCache(ISSUER)
        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(lambda _: self.attempt(cache), range(8)))
        self.assertEqual(results, ["east-alice"] * 8)
        self.assertEqual(self.fetches, 1)

    def test_outage_and_expiry_fail_closed(self):
        cache = KeyCache(ISSUER)
        self.attempt(cache)

        def outage():
            raise Unavailable("userinfo unavailable")
        self.keys = outage
        self.now = 59.0
        self.rejected(Unavailable, cache, kid="next")
        self.attempt(cache)
        self.now = 64.0
        self.rejected(Unavailable, cache)
        self.assertEqual(self.fetches, 3)
        self.rejected(Unavailable, cache)
        self.assertEqual(self.fetches, 3)

    def test_revocation_and_invalid_sets_clear_the_cache(self):
        for keys in ([], [self.jwk, self.jwk], [self.jwk, self.next_jwk, self.jwk | {"kid": "third"}],
                     [self.jwk | {"d": "private"}], None):
            self.now = 0.0
            self.keys = lambda: [self.jwk]
            cache = KeyCache(ISSUER)
            self.attempt(cache)
            self.keys = lambda: keys
            self.now = 5.0
            self.rejected(VerificationError, cache, kid="next")
            self.rejected(VerificationError, cache)

    def test_snapshot_accepts_rollover_pair(self):
        pair = {"keys": [self.next_jwk, self.jwk]}
        self.new(jwks=pair).verify(*self.tokens)
        self.new(jwks=pair).verify(self.sign(kid="next", key=self.next), "private_bearer")
        self.assertEqual(self.fetches, 0)

    def test_invalid_cache_configuration(self):
        for config in [("http://127.0.0.1:8081/other",), (ISSUER, 0)]:
            with self.assertRaises(ValueError):
                KeyCache(*config)


if __name__ == "__main__":
    unittest.main()
