"""Authenticated forms for the issuer's endpoints."""
import base64
from collections.abc import Callable
import re
from typing import Any
from urllib.parse import quote_plus, urlencode

from ._keys import Endpoints
from ._transport import Unavailable, post_form

_OPAQUE = re.compile(r"[A-Za-z0-9_-]{1,256}")


def is_opaque(value: object) -> bool:
    return isinstance(value, str) and _OPAQUE.fullmatch(value) is not None


class Endpoint:
    """Sends forms to the issuer once. A lost answer may have consumed the code or token."""

    def __init__(self, audience: str, secret: str | None, timeout: float, locate: Callable[[], Endpoints]) -> None:
        self._audience, self._timeout, self._locate = audience, timeout, locate
        # Form-encoded before joining (RFC 6749 section 2.3.1). Secrets need no encoding.
        self._authorization = None if secret is None else "Basic " + base64.b64encode(
            f"{quote_plus(audience)}:{secret}".encode()).decode()

    def url(self, name: str) -> str:
        url: str | None = getattr(self._locate(), name)
        if url is None:
            raise Unavailable("issuer unavailable")
        return url

    def post(self, name: str, form: dict[str, str]) -> Any:
        if self._authorization is None:
            form = {"client_id": self._audience} | form
        return post_form(self.url(name), self._timeout, urlencode(form), self._authorization)
