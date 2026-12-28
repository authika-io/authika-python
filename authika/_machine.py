"""Machine clients and the inspection of their access tokens."""
import asyncio
from dataclasses import dataclass
import math
import re
from threading import Lock
from time import monotonic

from ._endpoint import Endpoint, is_opaque
from ._keys import COOLDOWN, is_text
from ._transport import Unavailable, VerificationError

_MARGIN = 30.0
_SCOPES = re.compile(r"[!#-\[\]-~]+( [!#-\[\]-~]+)*")
_BEARER = re.compile(r"bearer ([A-Za-z0-9_-]{1,256})", re.IGNORECASE | re.ASCII)


def _scopes(value: object) -> frozenset[str] | None:
    if not isinstance(value, str) or len(value) > 1024 or not _SCOPES.fullmatch(value):
        return None
    return frozenset(value.split(" "))


class ServiceTokens:
    """Access tokens of a machine client. Obtain it from Client.service_tokens and share it."""

    def __init__(self, endpoint: Endpoint, scope: str) -> None:
        requested = _scopes(scope)
        if requested is None:
            raise ValueError("invalid scope")
        self._endpoint, self._scope, self._requested = endpoint, scope, requested
        self._lock = Lock()
        self._token = ""
        self._until = self._renew = self._retry = -math.inf
        self._refused = False

    def get(self) -> str:
        """Return a live access token. Simultaneous callers share one request."""
        # Holding the lock during the bounded request makes callers wait for its result.
        with self._lock:
            now = monotonic()
            if now < self._renew:
                return self._token
            if now >= self._retry:
                try:
                    self._request(now)
                    return self._token
                except (Unavailable, VerificationError) as error:
                    self._retry, self._refused = now + COOLDOWN, isinstance(error, VerificationError)
            if self._refused:
                self._until = -math.inf
                raise VerificationError("access denied")
            # An outage leaves an unexpired token usable.
            if monotonic() < self._until:
                return self._token
            raise Unavailable("issuer unavailable")

    async def get_async(self) -> str:
        """Run get in a worker thread."""
        return await asyncio.to_thread(self.get)

    def _request(self, now: float) -> None:
        answer = self._endpoint.post("token", {"grant_type": "client_credentials", "scope": self._scope})
        if not isinstance(answer, dict):
            raise VerificationError("access denied")
        token, life = answer.get("access_token"), answer.get("expires_in")
        granted = self._requested if answer.get("scope") is None else _scopes(answer["scope"])
        if (str(answer.get("token_type")).lower() != "bearer" or not isinstance(token, str) or not is_opaque(token)
                or type(life) is not int or life < 1 or granted is None or not self._requested <= granted):
            raise VerificationError("access denied")
        self._token, self._until = token, now + life
        self._renew, self._retry = self._until - min(_MARGIN, life / 2), -math.inf


@dataclass(frozen=True)
class Inspection:
    """What the issuer says about an access token. An inactive one has no other data."""

    active: bool
    client_id: str | None
    scopes: frozenset[str]


class Inspector:
    """Checks tokens of requests to an API. Obtain it from Client.inspector and share it.

    Results are never cached, so a revocation counts at once.
    """

    def __init__(self, endpoint: Endpoint) -> None:
        self._endpoint = endpoint

    def inspect(self, token: str) -> Inspection:
        """Ask the issuer about a token. An unclear answer raises Unavailable."""
        if is_opaque(token):
            try:
                answer = self._endpoint.post("introspection", {"token": token})
            except VerificationError:
                # Refused credentials say nothing about the token.
                answer = None
            if not isinstance(answer, dict) or not isinstance(answer.get("active"), bool):
                raise Unavailable("issuer unavailable")
            if answer["active"]:
                client = answer.get("client_id")
                scopes = frozenset[str]() if answer.get("scope") is None else _scopes(answer["scope"])
                if not isinstance(client, str) or not is_text(client) or scopes is None:
                    raise Unavailable("issuer unavailable")
                return Inspection(True, client, scopes)
        return Inspection(False, None, frozenset())

    async def inspect_async(self, token: str) -> Inspection:
        """Run inspect in a worker thread."""
        return await asyncio.to_thread(self.inspect, token)

    def authorize(self, header: str | None, scope: str) -> Inspection:
        """Check the Authorization header of a request and one required scope."""
        match = _BEARER.fullmatch(header or "")
        if match is None:
            raise VerificationError("access denied")
        found = self.inspect(match[1])
        if not found.active or scope not in found.scopes:
            raise VerificationError("access denied")
        return found

    async def authorize_async(self, header: str | None, scope: str) -> Inspection:
        """Run authorize in a worker thread."""
        return await asyncio.to_thread(self.authorize, header, scope)
