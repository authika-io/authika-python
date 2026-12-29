"""What the integrations of web frameworks share."""
from dataclasses import dataclass
import re
from urllib.parse import urlsplit

from ._client import Identity
from ._flow import Session, SignIn, _redirect

PENDING_SECONDS = 600


def _local(path: str) -> str:
    """Accept only a path of this application, because browsers read // and /\\ as another host."""
    if not re.fullmatch(r"/([!-.0-\[\]-~][!-\[\]-~]*)?", path):
        raise ValueError("invalid path")
    return path


@dataclass(frozen=True)
class Options:
    sign_in: SignIn
    login_path: str
    logout_path: str
    home_path: str
    sign_out_uri: str | None
    lifetime: int

    def __post_init__(self) -> None:
        for path in (self.login_path, self.logout_path, self.home_path):
            _local(path)
        if self.sign_out_uri is not None:
            _redirect(self.sign_out_uri)
        if type(self.lifetime) is not int or self.lifetime < 1:
            raise ValueError("invalid lifetime")

    @property
    def callback_path(self) -> str:
        return urlsplit(self.sign_in.redirect_uri).path or "/"

    @property
    def secure(self) -> bool:
        return self.sign_in.redirect_uri.startswith("https:")

    def cookie(self, name: str) -> str:
        # Browsers accept this prefix only from the same host over HTTPS.
        return "__Host-" + name if self.secure else name


def identity(session: Session) -> Identity:
    return Identity(session.issuer, session.subject)


def wants_page(method: str | None, accept: str) -> bool:
    return method in ("GET", "HEAD") and "text/html" in accept
