"""Loopback-only Python client for the synthetic Authika issuer."""
import asyncio
from http.client import HTTPConnection, HTTPException
import json
import math
import re
from threading import Lock
from time import monotonic

import jwt


class VerificationError(Exception):
    """The transaction or credentials were rejected."""


class Unavailable(Exception):
    """The issuer could not be reached or key lookups are cooling down."""


def _text(value):
    return isinstance(value, str) and 0 < len(value) <= 256


def _timeout(value):
    if type(value) not in (int, float) or not 0 < value <= 10 or not math.isfinite(value):
        raise ValueError("invalid timeout")
    return value


def _realm(issuer):
    if issuer not in ("http://127.0.0.1:8081/east", "http://127.0.0.1:8081/west"):
        raise ValueError("unsupported issuer")
    return issuer.rsplit("/", 1)[1]


def _keys(jwks):
    """Import one key, or two while a rotation overlaps. Reject the whole set otherwise."""
    try:
        if not isinstance(jwks["keys"], list) or len(jwks["keys"]) > 2:
            raise ValueError
        result = {}
        for key in jwks["keys"]:
            if (not _text(key["kid"]) or key["kid"] in result or key["kty"] != "RSA"
                    or key.get("alg", "RS256") != "RS256"
                    or key.get("use", "sig") != "sig"
                    or key.get("key_ops", ["verify"]) != ["verify"]
                    or "d" in key):
                raise ValueError
            public = jwt.PyJWK.from_dict(key, algorithm="RS256").key
            if not 2048 <= public.key_size <= 4096:
                raise ValueError
            result[key["kid"]] = public
        return result
    except (jwt.PyJWTError, ValueError, TypeError, KeyError, AttributeError, OverflowError):
        raise ValueError("invalid signing key") from None


def _fetch(path, timeout, bearer=None):
    """Read one JSON document from the fixed issuer without redirects or retries."""
    connection = HTTPConnection("127.0.0.1", 8081, timeout=timeout)
    try:
        connection.request("GET", path, headers={"Authorization": "Bearer " + bearer} if bearer else {})
        response = connection.getresponse()
        if response.status in (401, 403):
            raise VerificationError("login rejected")
        if response.status != 200:
            raise Unavailable("issuer unavailable")
        limit = 4096 if bearer else 16384
        body = response.read(limit + 1)
        if len(body) > limit:
            raise VerificationError("login rejected")
        return json.loads(body)
    except (OSError, HTTPException, ValueError, RecursionError):
        raise Unavailable("issuer unavailable") from None
    finally:
        connection.close()


class KeyCache:
    """Public keys of one realm, shared by all of its logins.

    Keys expire after 60 seconds. Lookups start at most every five seconds,
    including for unknown key IDs, and concurrent callers share one request.
    """

    def __init__(self, issuer, timeout=3.0):
        self._path = f"/{_realm(issuer)}/keys"
        self._issuer = issuer
        self._timeout = _timeout(timeout)
        self._lock = Lock()
        self._keys = {}
        self._until = self._retry = -math.inf

    def _find(self, kid):
        # Holding the lock during the bounded request makes callers wait for its result.
        with self._lock:
            now = monotonic()
            if now < self._until and kid in self._keys:
                return self._keys[kid]
            if now < self._retry:
                if now < self._until:
                    raise VerificationError("login rejected")
                raise Unavailable("issuer unavailable")
            self._retry = now + 5
            # An outage leaves unexpired keys usable. Any answer replaces them.
            answer = _fetch(self._path, self._timeout)
            self._keys, self._until = {}, now + 60
            try:
                self._keys = _keys(answer)
            except ValueError:
                pass
            if kid not in self._keys:
                raise VerificationError("login rejected")
            return self._keys[kid]


class Login:
    """One trusted pending login, shared by competing callback handlers.

    Pass a KeyCache to follow key rotation, or a trusted JWKS dictionary to pin keys.
    """

    def __init__(self, issuer, audience, jwks, nonce, *, timeout=3.0):
        realm = _realm(issuer)
        if audience != realm + "-web" or not _text(nonce):
            raise ValueError("invalid transaction")
        self._timeout = _timeout(timeout)
        if isinstance(jwks, KeyCache):
            if jwks._issuer != issuer:
                raise ValueError("invalid transaction")
            self._find = jwks._find
        else:
            pinned = _keys(jwks)
            if not pinned:
                raise ValueError("invalid signing key")
            self._find = pinned.get
        self._issuer = issuer
        self._path = f"/{realm}/userinfo"
        self._audience = audience
        self._nonce = nonce
        self._lock = Lock()

    def verify(self, id_token, access_token):
        """Consume this login and return only the corroborated subject."""
        with self._lock:
            nonce, self._nonce = self._nonce, None
        if not nonce:
            raise VerificationError("login rejected")
        try:
            if (not isinstance(id_token, str) or len(id_token) > 8192
                    or not isinstance(access_token, str)
                    or not re.fullmatch(r"[a-zA-Z0-9_-]{1,256}", access_token)):
                raise ValueError
            header = jwt.get_unverified_header(id_token)
            kid = header.get("kid")
            if not _text(kid) or header != {"kid": kid, "alg": "RS256", "typ": "JWT"}:
                raise ValueError
            key = self._find(kid)
            if key is None:
                raise ValueError
            claims = jwt.decode(
                id_token, key, algorithms=["RS256"],
                issuer=self._issuer, audience=self._audience,
                options={"strict_aud": True, "require": ["iss", "aud", "sub", "nonce", "iat", "exp"]},
            )
            if (claims["nonce"] != nonce or not _text(claims["sub"])
                    or type(claims["iat"]) is not int or type(claims["exp"]) is not int
                    or not 0 < claims["exp"] - claims["iat"] <= 120):
                raise ValueError
        except (jwt.PyJWTError, ValueError, TypeError, OverflowError, RecursionError):
            raise VerificationError("login rejected") from None
        self._check_userinfo(access_token, claims["sub"])
        return claims["sub"]

    async def verify_async(self, id_token, access_token):
        """Run blocking crypto and network I/O off the event loop."""
        return await asyncio.to_thread(self.verify, id_token, access_token)

    def _check_userinfo(self, bearer, subject):
        if _fetch(self._path, self._timeout, bearer) != {"sub": subject}:
            raise VerificationError("login rejected")
