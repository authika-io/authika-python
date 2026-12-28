"""Realm-scoped client for the synthetic Authika administration API."""
import asyncio
from collections.abc import AsyncIterator, Callable, Iterator
from dataclasses import dataclass
from http.client import HTTPException
import json
import re
from time import sleep
from typing import Any
from urllib.parse import urlencode

from ._contract import ENDPOINT, ERRORS, MAX_PAGE, RETRYABLE, REVISION, SLUG
from ._transport import send, valid_timeout

_ATTEMPTS = 3
_MAX_BODY = 65536


class AdminError(Exception):
    """A failed operation. The code is stable and carries no request data."""

    def __init__(self, code: str) -> None:
        super().__init__("admin request failed: " + code)
        self.code = code


@dataclass(frozen=True)
class Record:
    """The state of a user or client. The version guards the next change."""

    label: str
    enabled: bool
    version: str


@dataclass(frozen=True)
class Entry(Record):
    """A listed record."""

    id: str


@dataclass(frozen=True)
class Page:
    """Records in ID order. Pass next as cursor until it is None."""

    items: list[Entry]
    next: str | None


def _check(condition: object, code: str = "invalid") -> None:
    if not condition:
        raise AdminError(code)


def _matches(pattern: str, value: object) -> bool:
    return isinstance(value, str) and re.fullmatch(pattern, value) is not None and not value.endswith("\n")


def _fields(value: Any) -> dict[str, Any]:
    _check(isinstance(value, dict) and _matches(SLUG, value.get("label"))
           and type(value.get("enabled")) is bool and _matches(REVISION, value.get("version")),
           "invalid_response")
    return {name: value[name] for name in ("label", "enabled", "version")}


def _send(form: dict[str, Any], timeout: float) -> Any:
    try:
        status, body = send("POST", ENDPOINT, timeout, _MAX_BODY,
                            {"Content-Type": "application/x-www-form-urlencoded"}, urlencode(form))
    except (OSError, HTTPException, ValueError):
        raise AdminError("unavailable") from None
    _check(status == 200, ERRORS.get(status, "invalid_response"))
    try:
        if body is not None:
            return json.loads(body)
    except (ValueError, RecursionError):
        pass
    raise AdminError("invalid_response")


class Records:
    """Users or clients of one realm. Obtain it from Admin."""

    def __init__(self, call: Callable[..., Any]) -> None:
        self._call = call

    def _change(self, operation: str, id: str, **fields: str) -> Any:
        _check(_matches(SLUG, id))
        _check("label" not in fields or _matches(SLUG, fields["label"]))
        _check("version" not in fields or _matches(REVISION, fields["version"]))
        return self._call(operation, id=id, **fields)

    def list(self, *, limit: int = MAX_PAGE, cursor: str | None = None) -> Page:
        """Return one page of records with an ID after the cursor."""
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
            items.append(Entry(id=last, **_fields(item)))
        _check(page["next"] is None or items and page["next"] == last, "invalid_response")
        return Page(items, page["next"])

    def all(self, *, limit: int = MAX_PAGE) -> Iterator[Entry]:
        """Yield every record, one page at a time."""
        cursor = None
        while True:
            page = self.list(limit=limit, cursor=cursor)
            yield from page.items
            cursor = page.next
            if cursor is None:
                return

    def read(self, id: str) -> Record:
        return Record(**_fields(self._change("read", id)))

    def create(self, id: str, label: str) -> Record:
        return Record(**_fields(self._change("create", id, label=label)))

    def update(self, id: str, label: str, version: str) -> Record:
        return Record(**_fields(self._change("update", id, label=label, version=version)))

    def disable(self, id: str, version: str) -> Record:
        return Record(**_fields(self._change("disable", id, version=version)))

    def enable(self, id: str, version: str) -> Record:
        return Record(**_fields(self._change("enable", id, version=version)))

    def delete(self, id: str, version: str) -> None:
        _check(self._change("delete", id, version=version) is None, "invalid_response")


class Admin:
    """One realm and one of its service credentials. No call can select another realm.

    Only reads and listings are retried. A write that ends as unavailable may
    have been applied, so read the record before trying again.
    """

    def __init__(self, realm: str, credential: str, *, timeout: float = 3.0, retry_delay: float = 0.1) -> None:
        _check(_matches(SLUG, realm))
        # Realm credentials only. Least privilege excludes the platform operator.
        _check(_matches(r"[a-z0-9-]+:[A-Za-z0-9_-]{43}", credential) and credential.startswith(realm + "-"))
        _check(valid_timeout(timeout))
        _check(type(retry_delay) in (int, float) and 0 <= retry_delay <= 1)

        def scoped(kind: str) -> Records:
            def call(operation: str, **fields: Any) -> Any:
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


class AsyncRecords:
    """The operations of Records for an event loop. Obtain it from AsyncAdmin.

    Each call runs in a worker thread. Cancelling it stops the wait, not the
    request, so a cancelled write may still be applied.
    """

    def __init__(self, records: Records) -> None:
        self._records = records

    async def list(self, *, limit: int = MAX_PAGE, cursor: str | None = None) -> Page:
        return await asyncio.to_thread(self._records.list, limit=limit, cursor=cursor)

    async def all(self, *, limit: int = MAX_PAGE) -> AsyncIterator[Entry]:
        """Yield every record, one page at a time."""
        cursor = None
        while True:
            page = await self.list(limit=limit, cursor=cursor)
            for entry in page.items:
                yield entry
            cursor = page.next
            if cursor is None:
                return

    async def read(self, id: str) -> Record:
        return await asyncio.to_thread(self._records.read, id)

    async def create(self, id: str, label: str) -> Record:
        return await asyncio.to_thread(self._records.create, id, label)

    async def update(self, id: str, label: str, version: str) -> Record:
        return await asyncio.to_thread(self._records.update, id, label, version)

    async def disable(self, id: str, version: str) -> Record:
        return await asyncio.to_thread(self._records.disable, id, version)

    async def enable(self, id: str, version: str) -> Record:
        return await asyncio.to_thread(self._records.enable, id, version)

    async def delete(self, id: str, version: str) -> None:
        await asyncio.to_thread(self._records.delete, id, version)


class AsyncAdmin:
    """Admin for an event loop, with the same arguments."""

    def __init__(self, realm: str, credential: str, *, timeout: float = 3.0, retry_delay: float = 0.1) -> None:
        admin = Admin(realm, credential, timeout=timeout, retry_delay=retry_delay)
        self.users = AsyncRecords(admin.users)
        self.clients = AsyncRecords(admin.clients)
