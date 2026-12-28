"""One request with one deadline, without redirects, proxies or retries."""
from http.client import HTTPConnection, HTTPException
import io
import json
import selectors
import socket
import ssl
from time import monotonic
from typing import Any
from urllib.parse import urlsplit

MAX_BODY = 16384


class VerificationError(Exception):
    """The transaction or credentials were rejected."""


class Unavailable(Exception):
    """The issuer gave no usable answer, or lookups are cooling down."""


def valid_timeout(value: object) -> bool:
    # The comparison is also false for NaN.
    return type(value) in (int, float) and 0 < value <= 10  # type: ignore[operator]


class _Reader(io.RawIOBase):
    """Give every read only the time that is left for the whole request."""

    def __init__(self, sock: socket.socket, deadline: float) -> None:
        self._sock, self._deadline = sock, deadline

    def readable(self) -> bool:
        return True

    def readinto(self, buffer: Any) -> int:
        self._sock.settimeout(remaining(self._deadline))
        return self._sock.recv_into(buffer)


class _Socket:
    """The part of a socket that http.client uses."""

    def __init__(self, sock: socket.socket, deadline: float) -> None:
        self._sock, self._deadline = sock, deadline

    def sendall(self, data: Any) -> None:
        # The limit of a socket covers the whole call.
        self._sock.settimeout(remaining(self._deadline))
        self._sock.sendall(data)

    def makefile(self, mode: str) -> io.BufferedReader:
        return io.BufferedReader(_Reader(self._sock, self._deadline))

    def close(self) -> None:
        """Do nothing. http.client closes the socket before the body is read, and send closes it later."""


def remaining(deadline: float) -> float:
    left = deadline - monotonic()
    if left <= 0:
        raise TimeoutError
    return left


def _connect(host: str, port: int, deadline: float) -> socket.socket:
    """Try each address of the host within one shared deadline."""
    failure: OSError = OSError()
    for family, kind, protocol, _, address in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM):
        left = remaining(deadline)
        sock = socket.socket(family, kind, protocol)
        try:
            sock.settimeout(left)
            sock.connect(address)
            return sock
        except OSError as error:
            sock.close()
            failure = error
    raise failure


def _encrypt(sock: socket.socket, host: str, deadline: float) -> ssl.SSLSocket:
    secured = ssl.create_default_context().wrap_socket(sock, server_hostname=host, do_handshake_on_connect=False)
    try:
        secured.setblocking(False)
        with selectors.DefaultSelector() as poller:
            poller.register(secured, selectors.EVENT_READ)
            while True:
                try:
                    secured.do_handshake()
                    return secured
                except ssl.SSLWantReadError:
                    poller.modify(secured, selectors.EVENT_READ)
                except ssl.SSLWantWriteError:
                    poller.modify(secured, selectors.EVENT_WRITE)
                poller.select(remaining(deadline))
    except BaseException:
        secured.close()
        raise


def send(method: str, url: str, timeout: float, limit: int, headers: dict[str, str],
         body: str | None = None) -> tuple[int, bytes | None]:
    """Return the status and body, or no body when it is too large. OSError and HTTPException mean an outage."""
    parts = urlsplit(url)
    host = parts.hostname or ""
    secure = parts.scheme == "https"
    port = parts.port or (443 if secure else 80)
    deadline = monotonic() + timeout
    sock = _connect(host, port, deadline)
    connection = HTTPConnection(host, port)
    connection.default_port = 443 if secure else 80
    try:
        if secure:
            sock = _encrypt(sock, host, deadline)
        connection.sock = _Socket(sock, deadline)
        connection.request(method, parts.path, body, headers)
        response = connection.getresponse()
        if response.status != 200:
            return response.status, b""
        content = response.read(limit + 1)
        # A length that was announced but not delivered is a broken transfer.
        if len(content) <= limit and response.length:
            raise HTTPException
        return 200, content if len(content) <= limit else None
    finally:
        connection.close()
        sock.close()


def get_json(url: str, timeout: float, bearer: str | None = None) -> Any:
    """Return the parsed body of a 200 answer, or None when it is too large or not JSON."""
    return _request("GET", url, timeout, {"Authorization": "Bearer " + bearer} if bearer else {}, None, (401, 403))


def post_form(url: str, timeout: float, form: str, authorization: str | None) -> Any:
    """Send a form once. HTTP 400 and 401 mean that the issuer refused it."""
    headers = {"Content-Type": "application/x-www-form-urlencoded"}
    if authorization:
        headers["Authorization"] = authorization
    return _request("POST", url, timeout, headers, form, (400, 401))


def _request(method: str, url: str, timeout: float, headers: dict[str, str], form: str | None,
             refusals: tuple[int, ...]) -> Any:
    headers = {"Accept": "application/json"} | headers
    try:
        status, body = send(method, url, timeout, MAX_BODY, headers, form)
    except (OSError, HTTPException, ValueError):
        raise Unavailable("issuer unavailable") from None
    if status in refusals:
        raise VerificationError("login rejected")
    if status != 200:
        raise Unavailable("issuer unavailable")
    try:
        return None if body is None else json.loads(body)
    except (ValueError, RecursionError):
        return None
