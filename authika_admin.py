"""Realm-scoped client for the synthetic Authika administration API."""
from http.client import HTTPConnection, HTTPException
import json
import math
import re
from time import sleep
from urllib.parse import urlencode, urlsplit

from authika_contract import ENDPOINT, ERRORS, MAX_PAGE, RETRYABLE, REVISION, SLUG

_ATTEMPTS = 3
_MAX_BODY = 65536


class AdminError(Exception):
    """A failed operation. The code is stable and carries no request data."""

    def __init__(self, code):
        super().__init__("admin request failed: " + code)
        self.code = code


def _check(condition, code="invalid"):
    if not condition:
        raise AdminError(code)


def _matches(pattern, value):
    return isinstance(value, str) and re.fullmatch(pattern, value) is not None and not value.endswith("\n")


def _record(value):
    _check(isinstance(value, dict) and _matches(SLUG, value.get("label"))
           and type(value.get("enabled")) is bool and _matches(REVISION, value.get("version")),
           "invalid_response")
    return {name: value[name] for name in ("label", "enabled", "version")}


def _send(form, timeout):
    url = urlsplit(ENDPOINT)
    connection = HTTPConnection(url.hostname, url.port, timeout=timeout)
    try:
        connection.request("POST", url.path, urlencode(form),
                           {"Content-Type": "application/x-www-form-urlencoded"})
        response = connection.getresponse()
        _check(response.status == 200, ERRORS.get(response.status, "invalid_response"))
        body = response.read(_MAX_BODY + 1)
    except (OSError, HTTPException):
        raise AdminError("unavailable") from None
    finally:
        connection.close()
    _check(len(body) <= _MAX_BODY, "invalid_response")
    try:
        return json.loads(body)
    except (ValueError, RecursionError):
        raise AdminError("invalid_response") from None


class Records:
    """Users or clients of one realm. Obtain it from Admin."""

    def __init__(self, call):
        self._call = call

    def _change(self, operation, id, **fields):
        _check(_matches(SLUG, id))
        _check("label" not in fields or _matches(SLUG, fields["label"]))
        _check("version" not in fields or _matches(REVISION, fields["version"]))
        return self._call(operation, id=id, **fields)

    def list(self, *, limit=MAX_PAGE, cursor=None):
        """Return one page as {"items": [...], "next": cursor or None}."""
        _check(type(limit) is int and 1 <= limit <= MAX_PAGE)
        _check(cursor is None or _matches(SLUG, cursor))
        page = self._call("list", limit=limit, **({} if cursor is None else {"cursor": cursor}))
        _check(isinstance(page, dict) and isinstance(page.get("items"), list)
               and len(page["items"]) <= limit and "next" in page, "invalid_response")
        items, last = [], cursor or ""
        for item in page["items"]:
            # Strictly increasing IDs guarantee that paging terminates.
            _check(isinstance(item, dict) and _matches(SLUG, item.get("id")) and item["id"] > last,
                   "invalid_response")
            last = item["id"]
            items.append({"id": last} | _record(item))
        _check(page["next"] is None or items and page["next"] == last, "invalid_response")
        return {"items": items, "next": page["next"]}

    def all(self, *, limit=MAX_PAGE):
        """Yield every record, one page at a time."""
        cursor = None
        while True:
            page = self.list(limit=limit, cursor=cursor)
            yield from page["items"]
            cursor = page["next"]
            if cursor is None:
                return

    def read(self, id):
        return _record(self._change("read", id))

    def create(self, id, label):
        return _record(self._change("create", id, label=label))

    def update(self, id, label, version):
        return _record(self._change("update", id, label=label, version=version))

    def disable(self, id, version):
        return _record(self._change("disable", id, version=version))

    def enable(self, id, version):
        return _record(self._change("enable", id, version=version))

    def delete(self, id, version):
        _check(self._change("delete", id, version=version) is None, "invalid_response")


class Admin:
    """One realm and one of its service credentials. No call can select another realm.

    Only reads and listings are retried. A write that ends as unavailable may
    have been applied, so read the record before trying again.
    """

    def __init__(self, realm, credential, *, timeout=3.0, retry_delay=0.1):
        _check(_matches(SLUG, realm))
        # Realm credentials only. Least privilege excludes the platform operator.
        _check(_matches(r"[a-z0-9-]+:[A-Za-z0-9_-]{43}", credential) and credential.startswith(realm + "-"))
        _check(type(timeout) in (int, float) and math.isfinite(timeout) and 0 < timeout <= 10)
        _check(type(retry_delay) in (int, float) and math.isfinite(retry_delay) and 0 <= retry_delay <= 1)

        def scoped(kind):
            def call(operation, **fields):
                form = dict(credential=credential, realm=realm, kind=kind, operation=operation, **fields)
                attempts = _ATTEMPTS if operation in RETRYABLE else 1
                for attempt in range(attempts):
                    try:
                        return _send(form, timeout)
                    except AdminError as error:
                        if error.code != "unavailable" or attempt == attempts - 1:
                            raise
                    sleep(retry_delay * 2 ** attempt)
            return Records(call)

        self.users = scoped("user")
        self.clients = scoped("client")
