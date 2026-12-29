"""Endpoints and public keys of one issuer."""
from collections.abc import Callable, Mapping
import math
import re
from threading import Lock
from time import monotonic
from typing import Any, NamedTuple

from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey
import jwt

from ._transport import Unavailable, VerificationError, get_json

LIFETIME = 60
COOLDOWN = 5
MAX_KEYS = 3
_PRIVATE = {"d", "p", "q", "dp", "dq", "qi", "oth"}


def is_text(value: object) -> bool:
    return isinstance(value, str) and 0 < len(value) <= 256


def import_keys(jwks: Any) -> dict[str, RSAPublicKey] | None:
    """Accept up to three keys, as published during a rotation. Refuse the whole set otherwise."""
    keys = jwks.get("keys") if isinstance(jwks, Mapping) else None
    if not isinstance(keys, list) or len(keys) > MAX_KEYS:
        return None
    result: dict[str, RSAPublicKey] = {}
    for key in keys:
        if (not isinstance(key, Mapping) or not is_text(key.get("kid")) or key["kid"] in result
                or key.get("kty") != "RSA" or key.get("e") != "AQAB"
                or key.get("alg", "RS256") != "RS256" or key.get("use", "sig") != "sig"
                or not isinstance(key.get("key_ops", []), list) or "verify" not in key.get("key_ops", ["verify"])
                or _PRIVATE & key.keys()):
            return None
        try:
            public = jwt.PyJWK.from_dict({"kty": "RSA", "n": key["n"], "e": "AQAB"}, algorithm="RS256").key
        except (jwt.PyJWTError, ValueError, TypeError, KeyError, AttributeError, OverflowError):
            return None
        if not isinstance(public, RSAPublicKey) or not 2048 <= public.key_size <= 4096:
            return None
        result[key["kid"]] = public
    return result


class Endpoints(NamedTuple):
    keys: str
    userinfo: str
    authorization: str | None = None
    token: str | None = None
    revocation: str | None = None
    end_session: str | None = None
    introspection: str | None = None


class Discovery:
    """Endpoints of a configured issuer. Read once, and only accepted below the issuer."""

    def __init__(self, issuer: str, timeout: float) -> None:
        self._issuer, self._timeout = issuer, timeout
        self._lock = Lock()
        self._known: Endpoints | None = None
        self._retry = -math.inf

    def _below(self, url: object) -> bool:
        return (isinstance(url, str) and url.startswith(self._issuer + "/")
                and re.fullmatch(r"(/[A-Za-z0-9_-]+)+", url[len(self._issuer):]) is not None)

    def __call__(self) -> Endpoints:
        # Holding the lock during the bounded request makes callers wait for its result.
        with self._lock:
            if self._known:
                return self._known
            now = monotonic()
            if now < self._retry:
                raise Unavailable("issuer unavailable")
            self._retry = now + COOLDOWN
            try:
                data = get_json(self._issuer + "/.well-known/openid-configuration", self._timeout)
            except VerificationError:
                data = None
            if (not isinstance(data, dict) or data.get("issuer") != self._issuer
                    or not self._below(data.get("jwks_uri")) or not self._below(data.get("userinfo_endpoint"))):
                raise Unavailable("issuer unavailable")
            optional = [data.get(name) for name in ("authorization_endpoint", "token_endpoint", "revocation_endpoint",
                                                    "end_session_endpoint", "introspection_endpoint")]
            self._known = Endpoints(data["jwks_uri"], data["userinfo_endpoint"],
                                    *(url if self._below(url) else None for url in optional))
            return self._known


class KeyCache:
    """Public keys of one realm, shared by all of its logins.

    Keys expire after 60 seconds. Lookups start at most every five seconds,
    including for unknown key IDs, and concurrent callers share one request.
    """

    def __init__(self, endpoints: Callable[[], Endpoints], timeout: float) -> None:
        self._endpoints, self._timeout = endpoints, timeout
        self._lock = Lock()
        self._keys: dict[str, RSAPublicKey] = {}
        self._until = self._retry = -math.inf

    def __call__(self, kid: str) -> RSAPublicKey | None:
        with self._lock:
            now = monotonic()
            fresh = now < self._until
            if fresh and kid in self._keys:
                return self._keys[kid]
            if now < self._retry:
                if fresh:
                    return None
                raise Unavailable("issuer unavailable")
            self._retry = now + COOLDOWN
            # An outage leaves unexpired keys usable. Any 200 answer replaces
            # them, so an empty or unreadable set takes effect at once.
            try:
                answer = get_json(self._endpoints().keys, self._timeout)
            except VerificationError:
                raise Unavailable("issuer unavailable") from None
            self._keys, self._until = import_keys(answer) or {}, now + LIFETIME
            return self._keys.get(kid)
