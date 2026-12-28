"""Sign-in for Django with its server-side sessions. Install it with the extra authika[django]."""
from collections.abc import Callable
from contextlib import suppress
from functools import wraps
from time import time
from typing import Any

from django.conf import settings
from django.core.cache import cache as default_cache
from django.core.exceptions import ImproperlyConfigured
from django.http import HttpRequest, HttpResponse
from django.urls import path
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_GET, require_POST

from ._flow import Session, SignIn
from ._transport import Unavailable, VerificationError
from ._web import PENDING_SECONDS, Options, identity, wants_page

_KEY = "authika"


class CacheStore:
    """Keeps pending sign-ins in a Django cache, so that several processes can share them.

    The cache needs an atomic add, as Redis and Memcached have.
    """

    def __init__(self, cache: Any = None) -> None:
        self._cache = default_cache if cache is None else cache

    def put(self, key: str, value: dict[str, str], seconds: float) -> None:
        self._cache.set("authika-pending-" + key, value, int(seconds))

    def take(self, key: str) -> dict[str, str] | None:
        value: dict[str, str] | None = self._cache.get("authika-pending-" + key)
        # Only the first caller can add the mark. It outlives the value.
        if value is None or not self._cache.add("authika-used-" + key, True, 2 * PENDING_SECONDS):
            return None
        self._cache.delete("authika-pending-" + key)
        return value


def _redirect(location: str) -> HttpResponse:
    return HttpResponse(status=303, headers={"Location": location, "Cache-Control": "no-store"})


def _refuse(error: Exception) -> HttpResponse:
    if isinstance(error, VerificationError):
        return HttpResponse("Sign-in failed", "text/plain", 403)
    return HttpResponse("Sign-in is unavailable", "text/plain", 503)


class WebSignIn:
    """Include urls at the root of the URL configuration and guard views with required.

    The URLs are the login path, the path of the redirect URI and the logout
    path, which accepts only POST with Django's CSRF token.
    """

    def __init__(self, sign_in: SignIn, *, login_path: str = "/login", logout_path: str = "/logout",
                 home_path: str = "/", sign_out_uri: str | None = None, lifetime: int = 3600) -> None:
        """With sign_out_uri, a sign-out also ends the browser session at the issuer and returns there."""
        if settings.SESSION_ENGINE.endswith("signed_cookies"):
            raise ImproperlyConfigured("Authika needs sessions on the server, because they hold tokens")
        self._options = Options(sign_in, login_path, logout_path, home_path, sign_out_uri, lifetime)
        self._sign_in, self._pending = sign_in, self._options.cookie("authika-pending")
        self.urls = [path(route[1:], never_cache(view)) for route, view in (
            (login_path, require_GET(self._login)), (self._options.callback_path, require_GET(self._callback)),
            (logout_path, require_POST(self._logout)))]

    def session(self, request: HttpRequest) -> Session | None:
        """Return the whole session, for example for its access token.

        Do not refresh it, because other requests can use the same one.
        """
        entry = request.session.get(_KEY)
        try:
            return self._sign_in.resume(entry["session"]) if entry and entry["until"] > time() else None
        except VerificationError:
            return None

    def required(self, view: Callable[..., HttpResponse]) -> Callable[..., HttpResponse]:
        """Let only signed-in people reach a synchronous view and set request.identity.

        It sends browsers to the login path and answers everyone else with 401.
        """
        @wraps(view)
        def guarded(request: Any, *args: Any, **kwargs: Any) -> HttpResponse:
            session = self.session(request)
            if session:
                request.identity = identity(session)
                return view(request, *args, **kwargs)
            if wants_page(request.method, request.headers.get("Accept", "")):
                return _redirect(self._options.login_path)
            return HttpResponse("Sign-in required", "text/plain", 401, headers={"Cache-Control": "no-store"})

        return guarded

    def _login(self, request: HttpRequest) -> HttpResponse:
        try:
            started = self._sign_in.start()
        except Unavailable as error:
            return _refuse(error)
        response = _redirect(started.url)
        response.set_cookie(self._pending, started.handle, PENDING_SECONDS, secure=self._options.secure,
                            httponly=True, samesite="Lax")
        return response

    def _callback(self, request: HttpRequest) -> HttpResponse:
        try:
            session = self._sign_in.finish(request.COOKIES.get(self._pending), request.META["QUERY_STRING"])
        except (VerificationError, Unavailable) as error:
            response = _refuse(error)
        else:
            # A new and empty session, so that nobody can fix or fill it in advance.
            request.session.flush()
            request.session[_KEY] = {"session": session.save(), "until": time() + self._options.lifetime}
            response = _redirect(self._options.home_path)
        if self._pending in request.COOKIES:
            response.set_cookie(self._pending, "", 0, secure=self._options.secure, httponly=True, samesite="Lax")
        return response

    def _logout(self, request: HttpRequest) -> HttpResponse:
        location = self._options.home_path
        session = self.session(request)
        request.session.flush()
        if session:
            # The local session is gone, also when the issuer does not answer.
            with suppress(VerificationError, Unavailable):
                session.sign_out()
            if self._options.sign_out_uri is not None:
                with suppress(Unavailable):
                    location = session.sign_out_url(self._options.sign_out_uri)
        return _redirect(location)
