"""Example server. It needs AUTHIKA_ISSUER and AUTHIKA_CLIENT and serves http://127.0.0.1:9000."""
import os
import secrets
from wsgiref.simple_server import make_server

from django.conf import settings
from django.core.wsgi import get_wsgi_application
from django.http import HttpRequest, HttpResponse
from django.template import engines
from django.urls import include, path

settings.configure(
    ALLOWED_HOSTS=["127.0.0.1"], ROOT_URLCONF=__name__, SECRET_KEY=secrets.token_urlsafe(32),
    MIDDLEWARE=["django.contrib.sessions.middleware.SessionMiddleware", "django.middleware.csrf.CsrfViewMiddleware"],
    TEMPLATES=[{"BACKEND": "django.template.backends.django.DjangoTemplates",
                "OPTIONS": {"context_processors": ["django.template.context_processors.request"]}}],
    # Sessions hold tokens, so they stay on the server. Set the Secure flags with HTTPS.
    SESSION_ENGINE="django.contrib.sessions.backends.cache", CSRF_COOKIE_HTTPONLY=True)

from authika import Client  # noqa: E402
from authika.django import WebSignIn  # noqa: E402

client = Client(os.environ["AUTHIKA_ISSUER"], os.environ["AUTHIKA_CLIENT"])
auth = WebSignIn(client.sign_in("http://127.0.0.1:9000/callback"))

PAGE = """Signed in as {{ request.identity.subject }} at {{ request.identity.issuer }}
<form method="post" action="/logout">{% csrf_token %}<button>Sign out</button></form>"""


@auth.required
def home(request: HttpRequest) -> HttpResponse:
    return HttpResponse(engines["django"].from_string(PAGE).render({}, request))


urlpatterns = [path("", include(auth.urls)), path("", home)]

if __name__ == "__main__":
    make_server("127.0.0.1", 9000, get_wsgi_application()).serve_forever()
