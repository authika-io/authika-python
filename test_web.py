from concurrent.futures import ThreadPoolExecutor
from typing import Annotated
import unittest
from unittest.mock import patch
import warnings

import django
from django.conf import settings
from django.core.cache import cache
from django.core.exceptions import ImproperlyConfigured
from django.http import HttpResponse
from django.test import Client as DjangoClient, override_settings
from django.urls import include, path
from fastapi import Depends, FastAPI, Request

with warnings.catch_warnings():
    warnings.simplefilter("ignore")
    from fastapi.testclient import TestClient

from authika import Client, Identity
from authika import django as web_django, fastapi as web_fastapi
from issuer import CALLBACK, IssuerCase

settings.configure(
    ALLOWED_HOSTS=["app.example.test"], ROOT_URLCONF=__name__, SECRET_KEY="only-for-this-test",
    MIDDLEWARE=["django.contrib.sessions.middleware.SessionMiddleware", "django.middleware.csrf.CsrfViewMiddleware"],
    SESSION_ENGINE="django.contrib.sessions.backends.cache", SESSION_COOKIE_SECURE=True)
django.setup()
urlpatterns = []


class FastAPIBrowser:
    def __init__(self, app):
        self.client = TestClient(app, base_url="https://app.example.test", follow_redirects=False)

    def send(self, method, address, accept="*/*"):
        answer = self.client.request(method, address, headers={"Accept": accept})
        return answer.status_code, answer.headers.get("location"), answer.text

    def cookies(self):
        return dict(self.client.cookies)

    def use(self, cookies):
        for name, value in cookies.items():
            self.client.cookies.set(name, value, "app.example.test", "/")


class DjangoBrowser:
    def __init__(self, app):
        self.client = DjangoClient(headers={"host": "app.example.test"})

    def send(self, method, address, accept="*/*"):
        answer = self.client.generic(method, address, secure=True, headers={"accept": accept})
        return answer.status_code, answer.headers.get("location"), answer.content.decode()

    def cookies(self):
        return {name: cookie.value for name, cookie in self.client.cookies.items() if cookie.value}

    def use(self, cookies):
        for name, value in cookies.items():
            self.client.cookies[name] = value


class Rules:
    """What every integration does."""

    def code(self, browser, *request):
        return browser.send(*request)[0]

    def callback(self, browser):
        status, location, _ = browser.send("GET", "/login")
        self.assertEqual(status, 303)
        return "/callback?" + self.approve(location)

    def signed_in(self, app):
        browser = self.browser(app)
        self.assertEqual(browser.send("GET", self.callback(browser))[:2], (303, "/"))
        return browser

    def test_sign_in_and_out(self):
        app = self.app()
        browser = self.browser(app)
        self.assertEqual(self.code(browser, "GET", "/"), 401)
        self.assertEqual(browser.send("GET", "/", "text/html,*/*")[:2], (303, "/login"))
        callback = self.callback(browser)
        replay = self.browser(app)
        replay.use(browser.cookies())
        self.assertEqual(browser.send("GET", callback)[:2], (303, "/"))
        self.assertIn("alice access", browser.send("GET", "/")[2])
        self.assertEqual(self.code(browser, "GET", callback), 403)
        self.assertEqual(self.code(replay, "GET", callback), 403)
        self.assertEqual(self.code(browser, "GET", "/"), 200)
        self.assertEqual(len(browser.cookies()), 1)
        copy = self.browser(app)
        copy.use(browser.cookies())
        self.assertEqual(self.code(browser, "GET", "/logout"), 405)
        self.assertEqual(browser.send("POST", "/logout")[:2], (303, "/"))
        self.assertEqual([self.code(visitor, "GET", "/") for visitor in (browser, copy)], [401, 401])
        self.assertIn("/realms/demo/revoke", self.fake.paths())

    def test_refused_callbacks(self):
        app = self.app()
        browser = self.browser(app)
        callback = self.callback(browser)
        self.assertEqual(self.code(self.browser(app), "GET", callback), 403)
        self.assertEqual(self.code(browser, "POST", callback), 405)
        with patch.object(self, "outage", True):
            self.assertEqual(self.code(browser, "GET", callback), 503)
        self.assertEqual(self.code(browser, "GET", callback), 403)
        self.assertEqual(self.code(browser, "GET", "/"), 401)

    outage, no_logout = False, False

    def respond(self, path, headers, body):
        if self.outage and path.endswith("/token"):
            return 503
        answer = super().respond(path, headers, body)
        if self.no_logout and path.endswith("openid-configuration"):
            del answer["end_session_endpoint"]
        return answer

    def test_revokes_without_a_sign_out_address(self):
        self.no_logout = True
        browser = self.signed_in(self.app(sign_out_uri="https://app.example.test/bye"))
        self.assertEqual(browser.send("POST", "/logout")[:2], (303, "/"))
        self.assertIn("/realms/demo/revoke", self.fake.paths())

    def test_new_session_and_foreign_cookies(self):
        app = self.app()
        first, second = self.signed_in(app), self.signed_in(app)
        (name, value), = first.cookies().items()
        self.assertNotEqual(value, second.cookies()[name])
        self.assertEqual(self.code(second, "GET", self.callback(second)), 303)
        self.assertEqual(self.code(first, "GET", "/"), 200)
        for wrong in ("x", "A" * 43, "A" * 32):
            browser = self.browser(app)
            browser.use({name: wrong})
            self.assertEqual(self.code(browser, "GET", "/"), 401)
            self.assertEqual(self.code(browser, "GET", self.callback(browser)), 303)
            self.assertNotIn(wrong, browser.cookies().values())

    def test_lifetime_and_sign_out_at_the_issuer(self):
        app = self.app(lifetime=1000, sign_out_uri="https://app.example.test/bye")
        browser = self.signed_in(app)
        with patch(self.clock) as clock:
            clock.return_value = 10 ** 11
            self.assertEqual(self.code(browser, "GET", "/"), 401)
        _, location, _ = browser.send("POST", "/logout")
        self.assertTrue(location.startswith(self.issuer + "/logout?id_token_hint="), location)

    def test_options(self):
        for options in (dict(login_path="//evil.example"), dict(home_path="https://evil.example"),
                        dict(home_path="/\\evil"), dict(lifetime=0), dict(sign_out_uri="http://app.example.test")):
            with self.assertRaises(ValueError):
                self.app(**options)


class FastAPITests(Rules, IssuerCase):
    browser = FastAPIBrowser
    clock = "authika.fastapi.monotonic"

    def app(self, **options):
        auth = web_fastapi.WebSignIn(self.flow, **options)
        app = FastAPI()
        app.include_router(auth.router)

        @app.get("/")
        async def home(request: Request, person: Annotated[Identity, Depends(auth.required)]) -> str:
            session = await auth.session(request)
            return f"{person.subject} {session.access_token}"

        return app

    def test_cookies(self):
        browser = self.browser(self.app())
        answer = browser.client.get("/login")
        self.assertRegex(answer.headers["set-cookie"], r"^__Host-authika-pending=[^;]{43}; HttpOnly; Max-Age=600; "
                                                       r"Path=/; SameSite=lax; Secure$")
        self.assertEqual(answer.headers["cache-control"], "no-store")
        browser = self.signed_in(self.app())
        (name, value), = browser.cookies().items()
        browser.client.cookies.clear()
        for header, status in ((f"{name}={value}", 200), (f"{name}={value}; {name}=x", 401)):
            self.assertEqual(browser.client.get("/", headers={"Cookie": header}).status_code, status)

    def test_loopback(self):
        flow = Client(self.issuer, "web").sign_in("http://127.0.0.1:9000/callback")
        app = FastAPI()
        app.include_router(web_fastapi.WebSignIn(flow).router)
        cookie = TestClient(app, follow_redirects=False).get("/login").headers["set-cookie"]
        self.assertTrue(cookie.startswith("authika-pending=") and "Secure" not in cookie, cookie)

    def test_memory_is_limited(self):
        store = web_fastapi.MemorySessions()
        with patch("authika.fastapi._MAX_SESSIONS", 2):
            for name in "abc":
                store.put(name, {}, 60)
        self.assertEqual([store.get(name) for name in "abc"], [None, {}, {}])


class DjangoTests(Rules, IssuerCase):
    browser = DjangoBrowser
    clock = "authika.django.time"

    def app(self, **options):
        cache.clear()
        auth = web_django.WebSignIn(self.flow, **options)

        @auth.required
        def home(request):
            return HttpResponse(f"{request.identity.subject} {auth.session(request).access_token}")

        urlpatterns[:] = [path("", include(auth.urls)), path("", home)]
        django.urls.clear_url_caches()

    def test_cookies_and_forged_sign_out(self):
        self.app()
        answer = DjangoClient(headers={"host": "app.example.test"}).get("/login", secure=True)
        cookie = answer.cookies["__Host-authika-pending"].OutputString()
        for part in ("HttpOnly", "Secure", "SameSite=Lax", "Path=/", "Max-Age=600"):
            self.assertIn(part, cookie)
        self.assertIn("no-store", answer.headers["cache-control"])
        browser = self.signed_in(None)
        browser.client.handler.enforce_csrf_checks = True
        self.assertEqual(self.code(browser, "POST", "/logout"), 403)
        self.assertEqual(self.code(browser, "GET", "/"), 200)

    def test_sessions_must_stay_on_the_server(self):
        with override_settings(SESSION_ENGINE="django.contrib.sessions.backends.signed_cookies"):
            self.assertRaises(ImproperlyConfigured, self.app)

    def test_cache_store(self):
        cache.clear()
        store = web_django.CacheStore()
        flow = Client(self.issuer, "web").sign_in(CALLBACK, store=store)
        started = flow.start()
        self.assertEqual(flow.finish(started.handle, self.approve(started.url)).subject, "alice")
        store.put("key", {"state": "x"}, 600)
        with ThreadPoolExecutor(8) as pool:
            # The local memory cache is shared between threads.
            taken = list(pool.map(lambda _: store.take("key"), range(8)))
        self.assertEqual([value for value in taken if value], [{"state": "x"}])
        self.assertIsNone(store.take("missing"))


if __name__ == "__main__":
    unittest.main()
