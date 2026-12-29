"""Sign-in checks for one realm."""
import asyncio
from collections.abc import Callable, Mapping
from dataclasses import dataclass
import json
import re
from threading import Lock
from time import time
from typing import Any

from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey
import jwt

from ._endpoint import Endpoint, is_opaque
from ._flow import SignIn, TransactionStore
from ._keys import Discovery, Endpoints, KeyCache, import_keys, is_text
from ._machine import Inspector, ServiceTokens
from ._transport import VerificationError, get_json, valid_timeout

_MAX_LIFETIME = 300
_CLOCK_SKEW = 60
# HTTPS, or HTTP to a literal loopback address. No query, dot segment or trailing slash.
_ISSUER = re.compile(r"(https://[a-z0-9]([a-z0-9.-]*[a-z0-9])?|http://(127\.0\.0\.1|\[::1\]))"
                     r"(:[0-9]{1,5})?(/[A-Za-z0-9_-]+)*")
_DEMO = {f"http://127.0.0.1:8081/{realm}": realm + "-web" for realm in ("east", "west")}


@dataclass(frozen=True)
class Identity:
    """A verified person. Use issuer and subject together as the account key."""

    issuer: str
    subject: str


class Client:
    """Checks sign-ins of one realm. Create it once and share it between threads.

    Issuer and audience must come from trusted configuration, never from a
    token. Pass one to three trusted keys as jwks to replace the key lookup.
    """

    def __init__(self, issuer: str, audience: str, *, timeout: float = 3.0,
                 jwks: Mapping[str, Any] | None = None) -> None:
        if not isinstance(issuer, str) or len(issuer) > 512 or not _ISSUER.fullmatch(issuer):
            raise ValueError("unsupported issuer")
        if not is_text(audience):
            raise ValueError("invalid audience")
        if not valid_timeout(timeout):
            raise ValueError("invalid timeout")
        self._issuer, self._audience, self._timeout = issuer, audience, timeout
        self._endpoints: Callable[[], Endpoints] = Discovery(issuer, timeout)
        self._find: Callable[[str], RSAPublicKey | None] = KeyCache(lambda: self._endpoints(), timeout)
        if jwks is not None:
            pinned = import_keys(jwks)
            if not pinned:
                raise ValueError("invalid signing key")
            self._find = pinned.get

    @classmethod
    def demo(cls, issuer: str, audience: str, *, timeout: float = 3.0,
             jwks: Mapping[str, Any] | None = None) -> "Client":
        """Accept only the two synthetic issuers, each with its own web client."""
        if _DEMO.get(issuer) != audience or audience is None:
            raise ValueError("unsupported issuer")
        client = cls(issuer, audience, timeout=timeout, jwks=jwks)
        endpoints = Endpoints(issuer + "/keys", issuer + "/userinfo", issuer + "/authorize", issuer + "/token",
                              issuer + "/revoke")
        client._endpoints = lambda: endpoints
        return client

    def login(self, nonce: str) -> "Login":
        """Bind a fresh, unpredictable nonce to one pending authorization."""
        if not is_text(nonce):
            raise ValueError("invalid nonce")
        return Login(self, nonce)

    def sign_in(self, redirect_uri: str, *, client_secret: str | None = None, scope: str = "openid",
                store: TransactionStore | None = None) -> SignIn:
        """Handle the whole sign-in. The redirect URI must equal the registered one."""
        return SignIn(self._issuer, self._audience, self._endpoint(client_secret),
                      lambda nonce, id_token, access: self.login(nonce).verify(id_token, access).subject,
                      redirect_uri, scope, store)

    def service_tokens(self, client_secret: str, scope: str) -> ServiceTokens:
        """Get access tokens for this machine client. The audience is its client ID."""
        return ServiceTokens(self._endpoint(client_secret), scope)

    def inspector(self, client_secret: str) -> Inspector:
        """Check access tokens of requests to this API. The audience is its client ID."""
        return Inspector(self._endpoint(client_secret))

    def _endpoint(self, secret: str | None) -> Endpoint:
        if secret is not None and not is_opaque(secret):
            raise ValueError("invalid client secret")
        return Endpoint(self._audience, secret, self._timeout, lambda: self._endpoints())

    def user_info(self, access_token: str) -> Identity:
        """Check that an access token still belongs to a live session."""
        if not isinstance(access_token, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,256}", access_token):
            raise VerificationError("login rejected")
        profile = get_json(self._endpoints().userinfo, self._timeout, access_token)
        subject = profile.get("sub") if isinstance(profile, dict) else None
        if not isinstance(subject, str) or not is_text(subject):
            raise VerificationError("login rejected")
        return Identity(self._issuer, subject)

    async def user_info_async(self, access_token: str) -> Identity:
        """Run user_info in a worker thread."""
        return await asyncio.to_thread(self.user_info, access_token)

    def _check(self, token: str, nonce: str) -> Identity:
        try:
            if not isinstance(token, str) or len(token) > 8192:
                raise ValueError
            header = jwt.get_unverified_header(token)
            kid = header.get("kid")
            if not is_text(kid) or header != {"kid": kid, "alg": "RS256", "typ": "JWT"}:
                raise ValueError
        except (jwt.PyJWTError, ValueError, TypeError, RecursionError):
            raise VerificationError("login rejected") from None
        key = self._find(header["kid"])
        try:
            if key is None:
                raise ValueError
            claims = json.loads(jwt.PyJWS().decode(token, key, algorithms=["RS256"]))
            audience, now = claims["aud"], int(time())
            if isinstance(audience, list) and len(audience) == 1:
                audience = audience[0]
            issued, expires, starts = claims["iat"], claims["exp"], claims.get("nbf", 0)
            if (claims["iss"] != self._issuer or audience != self._audience or claims["nonce"] != nonce
                    or not is_text(claims["sub"]) or type(issued) is not int or type(expires) is not int
                    or type(starts) is not int or starts > now + _CLOCK_SKEW
                    or issued > now + _CLOCK_SKEW or expires <= now
                    or not 0 < expires - issued <= _MAX_LIFETIME):
                raise ValueError
        except (jwt.PyJWTError, ValueError, TypeError, KeyError, RecursionError):
            raise VerificationError("login rejected") from None
        return Identity(self._issuer, claims["sub"])


class Login:
    """One pending sign-in, shared by competing callback handlers. Obtain it from Client.login."""

    def __init__(self, client: Client, nonce: str) -> None:
        self._client = client
        self._nonce: str | None = nonce
        self._lock = Lock()

    def verify(self, id_token: str, access_token: str) -> Identity:
        """Consume this login, check the ID token and then the session."""
        with self._lock:
            nonce, self._nonce = self._nonce, None
        if nonce is None:
            raise VerificationError("login rejected")
        identity = self._client._check(id_token, nonce)
        if self._client.user_info(access_token) != identity:
            raise VerificationError("login rejected")
        return identity

    async def verify_async(self, id_token: str, access_token: str) -> Identity:
        """Run verify in a worker thread."""
        return await asyncio.to_thread(self.verify, id_token, access_token)
