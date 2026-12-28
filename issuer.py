"""An issuer for the tests of whole sign-ins."""
import base64
import hashlib
import time
import unittest
from urllib.parse import parse_qs, urlencode, urlsplit

from cryptography.hazmat.primitives.asymmetric import rsa
import jwt

from authika import Client
from fake import Fake

CALLBACK = "https://app.example.test/callback"


class IssuerCase(unittest.TestCase):
    """Runs an issuer with one-use codes and rotating refresh tokens."""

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
