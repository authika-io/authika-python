"""The whole sign-in of one application: redirect, callback, refresh and sign-out."""
import asyncio
from collections import OrderedDict
from collections.abc import Callable, Mapping
from dataclasses import dataclass
import base64
import hashlib
import hmac
import re
import secrets
from threading import Lock
from time import monotonic
from typing import Any, Protocol
from urllib.parse import parse_qs, urlencode, urlsplit

from ._keys import Endpoints
from ._transport import Unavailable, VerificationError, post_form

_LIFETIME = 600.0
_MAX_PENDING = 10000
_OPAQUE = re.compile(r"[A-Za-z0-9_-]{1,256}")
_SCOPE = re.compile(r"openid( [a-z_]+)*")


class TransactionStore(Protocol):
    """Keeps pending sign-ins. Several processes need a shared store."""

    def put(self, key: str, value: dict[str, str], seconds: float) -> None: ...

    def take(self, key: str) -> dict[str, str] | None:
        """Return and remove the value in one atomic step."""


class MemoryStore:
    """Keeps up to 10000 pending sign-ins of one process."""

    def __init__(self) -> None:
        self._entries: OrderedDict[str, tuple[float, dict[str, str]]] = OrderedDict()
        self._lock = Lock()

    def put(self, key: str, value: dict[str, str], seconds: float) -> None:
        now = monotonic()
        with self._lock:
            # Entries expire in insertion order because every one has the same lifetime.
            while self._entries and (len(self._entries) >= _MAX_PENDING
                                     or next(iter(self._entries.values()))[0] <= now):
                self._entries.popitem(last=False)
            self._entries[key] = now + seconds, value

    def take(self, key: str) -> dict[str, str] | None:
        with self._lock:
            until, value = self._entries.pop(key, (0.0, {}))
        return value if until > monotonic() else None


@dataclass(frozen=True)
class Start:
    """Redirect to the URL and keep the handle in an HttpOnly, SameSite=Lax cookie."""

    url: str
    handle: str


def _denied() -> VerificationError:
    return VerificationError("login rejected")


def _opaque(value: object) -> bool:
    return isinstance(value, str) and _OPAQUE.fullmatch(value) is not None


def _redirect(value: str) -> str:
    parts = urlsplit(value)
    loopback = parts.scheme == "http" and parts.hostname in ("127.0.0.1", "::1")
    if (not (parts.scheme == "https" or loopback) or not parts.hostname or "@" in parts.netloc or "#" in value
            or not re.fullmatch(r"[!-~]{1,2048}", value)):
        raise ValueError("invalid redirect URI")
    return value


def _only(fields: Mapping[str, list[str]], name: str) -> str:
    """Return the value of a parameter that must occur exactly once."""
    values = fields.get(name, [])
    if len(values) != 1 or not 0 < len(values[0]) <= 2048:
        raise _denied()
    return values[0]


class _Endpoint:
    """Sends forms to the issuer once. A lost answer may have consumed the code or token."""

    def __init__(self, audience: str, secret: str | None, timeout: float, locate: Callable[[], Endpoints]) -> None:
        self._audience, self._timeout, self._locate = audience, timeout, locate
        self._authorization = None if secret is None else "Basic " + base64.b64encode(
            f"{audience}:{secret}".encode()).decode()

    def url(self, name: str) -> str:
        url: str | None = getattr(self._locate(), name)
        if url is None:
            raise Unavailable("issuer unavailable")
        return url

    def post(self, name: str, form: dict[str, str]) -> Any:
        if self._authorization is None:
            form = {"client_id": self._audience} | form
        return post_form(self.url(name), self._timeout, urlencode(form), self._authorization)

    def tokens(self, form: dict[str, str]) -> dict[str, Any]:
        answer = self.post("token", form)
        if (not isinstance(answer, dict) or str(answer.get("token_type")).lower() != "bearer"
                or not _opaque(answer.get("access_token")) or not _opaque(answer.get("refresh_token"))):
            raise _denied()
        return answer


class Session:
    """A signed-in person. Threads can share it."""

    def __init__(self, endpoint: _Endpoint, issuer: str, audience: str, subject: str, id_token: str,
                 access_token: str, refresh_token: str) -> None:
        self.issuer, self.subject = issuer, subject
        self._endpoint, self._audience, self._id_token = endpoint, audience, id_token
        self._tokens: tuple[str, str] | None = access_token, refresh_token
        self._rotations, self._closed, self._lock = 0, False, Lock()

    def __repr__(self) -> str:
        return f"Session(issuer={self.issuer!r}, subject={self.subject!r})"

    @property
    def access_token(self) -> str | None:
        """The current access token, or None after the session ended."""
        tokens = self._tokens
        return None if tokens is None or self._closed else tokens[0]

    def refresh(self) -> str:
        """Return a new access token. Simultaneous callers share one request.

        Any failure ends the session, because the issuer may have used up the token.
        """
        seen = self._rotations
        with self._lock:
            if self._tokens is None or self._closed:
                raise _denied()
            if self._rotations == seen:
                old, self._tokens = self._tokens[1], None
                answer = self._endpoint.tokens({"grant_type": "refresh_token", "refresh_token": old})
                if answer["refresh_token"] == old:
                    raise _denied()
                self._tokens = answer["access_token"], answer["refresh_token"]
                self._rotations += 1
            return self._tokens[0]

    async def refresh_async(self) -> str:
        """Run refresh in a worker thread."""
        return await asyncio.to_thread(self.refresh)

    def sign_out(self) -> None:
        """End local access at once, then the session at the issuer."""
        self._closed = True
        with self._lock:
            tokens, self._tokens = self._tokens, None
        if tokens:
            self._endpoint.post("revocation", {"token": tokens[1]})

    async def sign_out_async(self) -> None:
        """Run sign_out in a worker thread."""
        await asyncio.to_thread(self.sign_out)

    def sign_out_url(self, post_logout_redirect_uri: str | None = None) -> str:
        """Address that also ends the browser session at the issuer."""
        fields = {"id_token_hint": self._id_token}
        if post_logout_redirect_uri is not None:
            fields["post_logout_redirect_uri"] = _redirect(post_logout_redirect_uri)
        return self._endpoint.url("end_session") + "?" + urlencode(fields)

    def save(self) -> dict[str, str]:
        """Plain data for a server-side session store. Protect it like a password."""
        with self._lock:
            if self._tokens is None or self._closed:
                raise _denied()
            access, refresh = self._tokens
        return {"issuer": self.issuer, "audience": self._audience, "subject": self.subject,
                "id_token": self._id_token, "access_token": access, "refresh_token": refresh}


class SignIn:
    """Handles whole sign-ins. Obtain it from Client.sign_in and share it between threads."""

    def __init__(self, issuer: str, audience: str, timeout: float, locate: Callable[[], Endpoints],
                 verify: Callable[[str, str, str], str], redirect_uri: str, client_secret: str | None,
                 scope: str, store: TransactionStore | None) -> None:
        if len(scope) > 256 or not _SCOPE.fullmatch(scope) or (client_secret is not None and not _opaque(client_secret)):
            raise ValueError("invalid sign-in options")
        self._issuer, self._audience, self._verify = issuer, audience, verify
        self._redirect_uri, self._scope = _redirect(redirect_uri), scope
        self._store: TransactionStore = MemoryStore() if store is None else store
        self._endpoint = _Endpoint(audience, client_secret, timeout, locate)

    def start(self) -> Start:
        """Create a sign-in for one browser."""
        url = self._endpoint.url("authorization")
        handle, state, nonce, verifier = (secrets.token_urlsafe(32) for _ in range(4))
        self._store.put(handle, {"state": state, "nonce": nonce, "verifier": verifier}, _LIFETIME)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        return Start(url + "?" + urlencode({
            "client_id": self._audience, "redirect_uri": self._redirect_uri, "response_type": "code",
            "scope": self._scope, "state": state, "nonce": nonce, "code_challenge_method": "S256",
            "code_challenge": challenge}), handle)

    async def start_async(self) -> Start:
        """Run start in a worker thread."""
        return await asyncio.to_thread(self.start)

    def finish(self, handle: str | None, query: str) -> Session:
        """Finish with the handle of this browser and the raw query of the callback."""
        # Consumed before anything else, so that a failed callback cannot be repeated.
        pending = self._store.take(handle) if isinstance(handle, str) and _opaque(handle) else None
        if pending is None:
            raise _denied()
        try:
            fields = parse_qs(query, keep_blank_values=True, max_num_fields=20)
        except ValueError:
            raise _denied() from None
        state = _only(fields, "state").encode()
        if (not hmac.compare_digest(state, pending["state"].encode()) or _only(fields, "iss") != self._issuer
                or "error" in fields):
            raise _denied()
        answer = self._endpoint.tokens({
            "grant_type": "authorization_code", "code": _only(fields, "code"), "code_verifier": pending["verifier"],
            "redirect_uri": self._redirect_uri})
        id_token, access = answer.get("id_token", ""), answer["access_token"]
        subject = self._verify(pending["nonce"], id_token, access)
        return Session(self._endpoint, self._issuer, self._audience, subject, id_token, access,
                       answer["refresh_token"])

    async def finish_async(self, handle: str | None, query: str) -> Session:
        """Run finish in a worker thread."""
        return await asyncio.to_thread(self.finish, handle, query)

    def resume(self, saved: Mapping[str, str]) -> Session:
        """Continue with data from Session.save. Only one holder may refresh at a time."""
        if (saved.get("issuer") != self._issuer or saved.get("audience") != self._audience
                or not all(isinstance(saved.get(name), str) for name in ("subject", "id_token"))
                or not _opaque(saved.get("access_token")) or not _opaque(saved.get("refresh_token"))):
            raise _denied()
        return Session(self._endpoint, self._issuer, self._audience, saved["subject"], saved["id_token"],
                       saved["access_token"], saved["refresh_token"])
