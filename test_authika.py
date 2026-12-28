import asyncio
from concurrent.futures import ThreadPoolExecutor
import datetime
import ipaddress
import json
import os
from pathlib import Path
import socket
import ssl
import tempfile
import time
import unittest
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
import jwt

from authika import Client, Identity, Unavailable, VerificationError
from fake import Fake

BEARER = "private_bearer"


def private_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def public(key, kid):
    return json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key())) | {"kid": kid}


class SignInTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key, cls.next = private_key(), private_key()
        cls.jwk, cls.next_jwk = public(cls.key, "main"), public(cls.next, "next")

    def setUp(self):
        self.now = 0.0
        clock = patch("authika._keys.monotonic", lambda: self.now)
        clock.start()
        self.addCleanup(clock.stop)
        self.answers = {}
        self.serve({"keys": [self.jwk]})
        self.fake = Fake(self, lambda path, headers, form: self.answers[path])
        self.issuer = self.fake.origin + "/realms/demo"
        self.answers["/realms/demo/.well-known/openid-configuration"] = self.metadata()
        self.client = self.new()

    def metadata(self, **change):
        return dict(issuer=self.issuer, jwks_uri=self.issuer + "/keys",
                    userinfo_endpoint=self.issuer + "/userinfo") | change

    def serve(self, keys=None, userinfo=None):
        profile = {"sub": "alice", "name": "Alice"} if userinfo is None else userinfo
        for name, answer in (("keys", keys), ("userinfo", profile)):
            if answer is not None:
                self.answers["/realms/demo/" + name] = answer

    def new(self, **change):
        return Client(**dict(issuer=self.issuer, audience="web", timeout=2) | change)

    def sign(self, *, kid="main", key=None, headers=None, **claims):
        now = int(time.time())
        values = dict(iss=self.issuer, sub="alice", aud="web", nonce="private_nonce", iat=now, exp=now + 300)
        return jwt.encode(values | claims, key or self.key, algorithm="RS256", headers={"kid": kid} | (headers or {}))

    def attempt(self, client=None, **claims):
        return (client or self.client).login("private_nonce").verify(self.sign(**claims), BEARER)

    def rejected(self, error, client=None, **claims):
        with self.assertRaises(error) as caught:
            self.attempt(client, **claims)
        self.assertNotIn("private", str(caught.exception))
        self.assertTrue(caught.exception.__suppress_context__ or caught.exception.__context__ is None)

    def count(self, name):
        return self.fake.paths().count("/realms/demo/" + name)

    def test_success_and_replay(self):
        login, token = self.client.login("private_nonce"), self.sign()
        self.assertEqual(login.verify(token, BEARER), Identity(self.issuer, "alice"))
        with self.assertRaises(VerificationError):
            login.verify(token, BEARER)
        self.attempt()
        self.assertEqual([p.rsplit("/", 1)[1] for p in self.fake.paths()],
                         ["openid-configuration", "keys", "userinfo", "userinfo"])
        self.assertEqual(self.fake.requests[2][1]["Authorization"], "Bearer " + BEARER)
        self.assertNotIn("Authorization", self.fake.requests[1][1])
        self.assertNotIn("private", repr(login) + repr(self.client))

    def test_the_issuer_is_part_of_the_identity(self):
        other = Identity("https://login.example.test/realms/other", "alice")
        self.assertNotEqual(self.attempt(), other)

    def test_session_check(self):
        self.assertEqual(self.client.user_info(BEARER), Identity(self.issuer, "alice"))
        self.assertEqual(asyncio.run(self.client.user_info_async(BEARER)).subject, "alice")
        for answer, error in [(401, VerificationError), (403, VerificationError), ({"name": "x"}, VerificationError),
                              ([], VerificationError), (b" " * 16385, VerificationError), (302, Unavailable),
                              (404, Unavailable), (503, Unavailable)]:
            self.serve(userinfo=answer)
            with self.assertRaises(error):
                self.client.user_info(BEARER)
            self.rejected(error)
        self.serve(userinfo={"sub": "someone-else"})
        self.rejected(VerificationError)
        before = len(self.fake.requests)
        for bad in ("", "a\r\nX: b", "a\n", None, "a" * 257):
            with self.assertRaises(VerificationError):
                self.client.user_info(bad)
        self.assertEqual(len(self.fake.requests), before)

    def test_configuration(self):
        for issuer in ("https://login.example.test", "https://login.example.test:8443/realms/demo",
                       "http://127.0.0.1:8080/realms/demo", "http://[::1]:8080"):
            Client(issuer, "web")
        for change in [dict(issuer=i) for i in (
                "http://login.example.test", "http://localhost:80", "http://127.0.0.1.example.test",
                "https://login.example.test/", "https://u@login.example.test", "https://login.example.test/a?b",
                "https://login.example.test/../a", "https://login.example.test\n", "ftp://a", None)] + [
                dict(audience=""), dict(timeout=0), dict(timeout=float("nan")), dict(timeout=11), dict(timeout=True),
                dict(jwks={"keys": []}), dict(jwks={}), dict(jwks={"keys": [self.jwk, self.jwk]}),
                dict(jwks={"keys": [self.jwk | {"use": "enc"}]}), dict(jwks={"keys": [self.jwk | {"q": "x"}]})]:
            with self.assertRaises(ValueError, msg=change):
                self.new(**change)
        with self.assertRaises(ValueError):
            self.client.login("")
        Client.demo("http://127.0.0.1:8081/east", "east-web")
        for issuer, audience in [("http://127.0.0.1:8081/east", "west-web"), (self.issuer, "web"), (None, None)]:
            with self.assertRaises(ValueError):
                Client.demo(issuer, audience)

    def test_bad_tokens_never_send_the_bearer(self):
        now = int(time.time())
        for token in ["private_invalid", None, "a" * 8193, self.sign(kid="other"), self.sign(key=self.next),
                      self.sign(iss=self.issuer + "x"), self.sign(aud="other"), self.sign(aud=["web", "other"]),
                      self.sign(nonce="other"), self.sign(sub=""), self.sign(sub=1), self.sign(exp=1),
                      self.sign(exp=now + 400), self.sign(iat=now + 90, exp=now + 100), self.sign(iat=True),
                      self.sign(nbf=now + 90), self.sign(nbf=None),
                      self.sign(headers={"crit": ["x"], "x": 1}), self.sign(headers={"typ": "at+jwt"})]:
            login = self.client.login("private_nonce")
            with self.assertRaises(VerificationError):
                login.verify(token, BEARER)
            with self.assertRaises(VerificationError):
                login.verify(self.sign(), BEARER)
        self.assertEqual(self.count("userinfo"), 0)
        self.attempt(aud=["web"], auth_time=1, iat=now + 30, exp=now + 90)

    def test_concurrent_replay_and_lookup(self):
        login, token = self.client.login("private_nonce"), self.sign()

        def verify(login):
            try:
                return login.verify(token, BEARER).subject
            except VerificationError:
                return None
        with ThreadPoolExecutor(8) as pool:
            fresh = [pool.submit(verify, self.client.login("private_nonce")) for _ in range(4)]
            replays = [pool.submit(verify, login) for _ in range(4)]
            self.assertEqual([f.result() for f in fresh], ["alice"] * 4)
            self.assertEqual([f.result() for f in replays].count("alice"), 1)
        self.assertEqual((self.count("keys"), self.count(".well-known/openid-configuration")), (1, 1))

    def test_rollover_refreshes_once(self):
        self.attempt()
        pending = self.client.login("private_nonce")
        self.serve({"keys": [self.next_jwk, self.jwk, self.jwk | {"kid": "old"}]})
        rotated = dict(kid="next", key=self.next)
        self.rejected(VerificationError, **rotated)
        self.assertEqual(self.count("keys"), 1)
        self.now = 5.0
        # A login started before the rotation resolves the key at the callback.
        pending.verify(self.sign(**rotated), BEARER)
        self.attempt()
        self.assertEqual(self.count("keys"), 2)
        self.rejected(VerificationError, kid="next")

    def test_outage_and_expiry_fail_closed(self):
        self.attempt()
        for status in (503, 404, 401):
            self.serve(status)
            self.now += 6
            self.rejected(Unavailable, kid="next")
            self.attempt()
        self.now = 64.0
        self.rejected(Unavailable)
        self.assertEqual(self.count("keys"), 5)
        self.rejected(Unavailable)
        self.assertEqual(self.count("keys"), 5)

    def test_unusable_answers_clear_the_cache(self):
        four = [self.jwk | {"kid": str(n)} for n in range(4)]
        for answer in ({"keys": []}, {"keys": [self.jwk, self.jwk]}, {"keys": four}, {"keys": None}, b"<html>",
                       b" " * 16385, {"keys": [self.jwk | {"d": "private"}]}, {"keys": [self.jwk, {}]}):
            client = self.new()
            self.serve({"keys": [self.jwk]})
            self.attempt(client)
            self.serve(answer)
            self.now += 5
            self.rejected(VerificationError, client, kid="next")
            self.rejected(VerificationError, client)

    def test_pinned_keys_replace_the_lookup(self):
        client = self.new(jwks={"keys": [self.next_jwk, self.jwk]})
        self.attempt(client)
        self.attempt(client, kid="next", key=self.next)
        self.rejected(VerificationError, client, kid="other")
        self.assertEqual(self.count("keys"), 0)

    def test_discovery_must_match_the_issuer(self):
        path = "/realms/demo/.well-known/openid-configuration"
        for answer in (503, 401, b"<html>", self.metadata(issuer=self.issuer + "2"),
                       self.metadata(jwks_uri=self.fake.origin + "/keys"),
                       self.metadata(jwks_uri=self.issuer + "/../other/keys"), self.metadata(jwks_uri=None),
                       self.metadata(userinfo_endpoint=self.issuer + "2/userinfo")):
            client = self.new()
            self.answers[path] = answer
            self.rejected(Unavailable, client)
            before = len(self.fake.requests)
            with self.assertRaises(Unavailable):
                client.user_info(BEARER)
            self.assertEqual(len(self.fake.requests), before)
            self.answers[path] = self.metadata()
            self.now += 5
            self.attempt(client)

    def test_the_limit_covers_the_whole_request(self):
        client = self.new(timeout=0.3)
        self.attempt(client)
        self.fake.drip = 0.05
        start = time.monotonic()
        with self.assertRaises(Unavailable) as caught:
            asyncio.run(client.login("private_nonce").verify_async(self.sign(), BEARER))
        self.assertLess(time.monotonic() - start, 0.6)
        self.assertNotIn("private", str(caught.exception))

    def test_all_addresses_of_a_host_share_the_limit(self):
        # A listener with a full queue leaves further connections unanswered.
        with socket.socket() as busy, socket.socket() as first, socket.socket() as second:
            busy.bind(("127.0.0.1", 0))
            busy.listen(0)
            for waiting in (first, second):
                waiting.setblocking(False)
                waiting.connect_ex(busy.getsockname())
            address = (socket.AF_INET, socket.SOCK_STREAM, 6, "", busy.getsockname())
            start = time.monotonic()
            with patch("socket.getaddrinfo", return_value=[address] * 3), self.assertRaises(Unavailable):
                self.new(timeout=0.3).user_info(BEARER)
            self.assertLess(time.monotonic() - start, 0.5)

    def test_https_requires_a_trusted_certificate(self):
        now = datetime.datetime.now(datetime.timezone.utc)
        name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "synthetic")])
        certificate = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
                       .public_key(self.key.public_key()).serial_number(1)
                       .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=1))
                       .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), False)
                       .add_extension(x509.BasicConstraints(True, None), True)
                       .add_extension(x509.SubjectKeyIdentifier.from_public_key(self.key.public_key()), False)
                       .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(self.key.public_key()), False)
                       .sign(self.key, hashes.SHA256()))
        with tempfile.TemporaryDirectory() as directory:
            chain, private = Path(directory, "chain.pem"), Path(directory, "key.pem")
            chain.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
            private.write_bytes(self.key.private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(chain, private)
            fake = Fake(self, lambda path, headers, form: self.answers[path], context)
            self.issuer = f"https://127.0.0.1:{fake.port}/realms/demo"
            self.answers["/realms/demo/.well-known/openid-configuration"] = self.metadata()
            self.rejected(Unavailable, self.new())
            self.assertEqual(fake.requests, [])
            with patch.dict(os.environ, SSL_CERT_FILE=str(chain)):
                self.assertEqual(self.attempt(self.new()), Identity(self.issuer, "alice"))


if __name__ == "__main__":
    unittest.main()
