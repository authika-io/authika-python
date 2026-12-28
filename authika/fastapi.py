"""Sign-in for FastAPI. Install it with the extra authika[fastapi]."""
import asyncio
from collections import OrderedDict
from contextlib import suppress
import re
import secrets
from threading import Lock
from time import monotonic
from typing import Protocol

from fastapi import APIRouter, HTTPException, Request, Response

from ._client import Identity
from ._flow import Session, SignIn
from ._transport import Unavailable, VerificationError
from ._web import PENDING_SECONDS, Options, identity, wants_page

_MAX_SESSIONS = 100000


class SessionStore(Protocol):
    """Keeps signed-in sessions on the server. It holds tokens, so protect it like a password."""

    def put(self, key: str, session: dict[str, str], seconds: float) -> None: ...

    def get(self, key: str) -> dict[str, str] | None:
        """Return None for a missing or expired session."""

    def delete(self, key: str) -> None: ...


class MemorySessions:
    """Keeps up to 100000 sessions of one process. Several processes need a shared store."""

    def __init__(self) -> None:
        self._entries: OrderedDict[str, tuple[float, dict[str, str]]] = OrderedDict()
        self._lock = Lock()

    def put(self, key: str, session: dict[str, str], seconds: float) -> None:
        now = monotonic()
        with self._lock:
            # Entries expire in insertion order because every one has the same lifetime.
            while self._entries and (len(self._entries) >= _MAX_SESSIONS
                                     or next(iter(self._entries.values()))[0] <= now):
                self._entries.popitem(last=False)
            self._entries[key] = now + seconds, session

    def get(self, key: str) -> dict[str, str] | None:
        with self._lock:
            until, session = self._entries.get(key, (0.0, None))
        return session if until > monotonic() else None

    def delete(self, key: str) -> None:
        with self._lock:
            self._entries.pop(key, None)


def _read(request: Request, name: str) -> str | None:
    """Return a cookie that occurs exactly once."""
    pairs = [pair.strip() for line in request.headers.getlist("cookie") for pair in line.split(";")]
    values = [pair.removeprefix(name + "=") for pair in pairs if pair.startswith(name + "=")]
    return values[0] if len(values) == 1 else None


class WebSignIn:
    """Add router to the application and guard routes with Depends(required).

    The router has the login path, the path of the redirect URI and the logout
    path, which accepts only POST.
    """

    def __init__(self, sign_in: SignIn, *, login_path: str = "/login", logout_path: str = "/logout",
                 home_path: str = "/", sign_out_uri: str | None = None, lifetime: int = 3600,
                 sessions: SessionStore | None = None) -> None:
        """With sign_out_uri, a sign-out also ends the browser session at the issuer and returns there."""
        self._options = Options(sign_in, login_path, logout_path, home_path, sign_out_uri, lifetime)
        self._sign_in = sign_in
        self._sessions: SessionStore = MemorySessions() if sessions is None else sessions
        self._pending, self._cookie = map(self._options.cookie, ("authika-pending", "authika-session"))
        self.router = APIRouter(include_in_schema=False)
        self.router.add_api_route(login_path, self._login, methods=["GET"])
        self.router.add_api_route(self._options.callback_path, self._callback, methods=["GET"])
        self.router.add_api_route(logout_path, self._logout, methods=["POST"])

    async def session(self, request: Request) -> Session | None:
        """Return the whole session, for example for its access token.

        Do not refresh it, because other requests can use the same one.
        """
        key = _read(request, self._cookie)
        if key is None or not re.fullmatch(r"[A-Za-z0-9_-]{43}", key):
            return None
        saved = await asyncio.to_thread(self._sessions.get, key)
        try:
            return None if saved is None else self._sign_in.resume(saved)
        except VerificationError:
            return None

    async def required(self, request: Request) -> Identity:
        """Dependency that returns the signed-in person.

        It sends browsers to the login path and answers everyone else with 401.
        """
        session = await self.session(request)
        if session:
            return identity(session)
        headers = {"Cache-Control": "no-store"}
        if wants_page(request.method, request.headers.get("accept", "")):
            raise HTTPException(303, headers=headers | {"Location": self._options.login_path})
        raise HTTPException(401, "Sign-in required", headers)

    def _redirect(self, location: str) -> Response:
        return Response(status_code=303, headers={"Location": location, "Cache-Control": "no-store"})

    def _refuse(self, status: int) -> Response:
        text = "Sign-in failed" if status == 403 else "Sign-in is unavailable"
        return Response(text, status, {"Cache-Control": "no-store"}, "text/plain")

    def _set(self, response: Response, name: str, value: str, seconds: int) -> None:
        response.set_cookie(name, value, seconds, secure=self._options.secure, httponly=True, samesite="lax")

    async def _login(self) -> Response:
        try:
            started = await self._sign_in.start_async()
        except Unavailable:
            return self._refuse(503)
        response = self._redirect(started.url)
        self._set(response, self._pending, started.handle, PENDING_SECONDS)
        return response

    async def _callback(self, request: Request) -> Response:
        handle = _read(request, self._pending)
        try:
            session = await self._sign_in.finish_async(handle, request.url.query)
        except (VerificationError, Unavailable) as error:
            response = self._refuse(403 if isinstance(error, VerificationError) else 503)
        else:
            # A new ID for every sign-in, so that nobody can fix it in advance.
            key = secrets.token_urlsafe(32)
            await asyncio.to_thread(self._sessions.put, key, session.save(), self._options.lifetime)
            old = _read(request, self._cookie)
            if old:
                await asyncio.to_thread(self._sessions.delete, old)
            response = self._redirect(self._options.home_path)
            self._set(response, self._cookie, key, self._options.lifetime)
        if handle is not None:
            self._set(response, self._pending, "", 0)
        return response

    async def _logout(self, request: Request) -> Response:
        location = self._options.home_path
        session = await self.session(request)
        if session:
            await asyncio.to_thread(self._sessions.delete, _read(request, self._cookie) or "")
            # The local session is gone, also when the issuer does not answer.
            with suppress(VerificationError, Unavailable):
                await session.sign_out_async()
            if self._options.sign_out_uri is not None:
                with suppress(Unavailable):
                    location = await asyncio.to_thread(session.sign_out_url, self._options.sign_out_uri)
        response = self._redirect(location)
        self._set(response, self._cookie, "", 0)
        return response
