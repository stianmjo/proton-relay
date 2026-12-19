"""Finding the one item a key names: a cache in front, and one fresh login when the session is broken."""

import logging
import time

from fastapi import HTTPException

from . import passcli, session
from .config import CACHE_TTL, LOCK_WAIT
from .errors import CliError, http_error
from .keys import Ref

log = logging.getLogger(__name__)

_cache: dict[Ref, tuple[float, dict]] = {}  # ref -> (expires at, item)


def get_item(ref: Ref) -> dict:
    """The item `ref` names, from the cache or from pass-cli."""
    if (item := _cached(ref)) is not None:
        return item
    if not session.lock.acquire(timeout=LOCK_WAIT):
        raise HTTPException(503, "Relay busy, retry later")
    try:
        if (item := _cached(ref)) is not None:
            return item  # another request fetched it while this one waited
        item = _fetch_or_relogin(ref)
    finally:
        session.lock.release()
    if CACHE_TTL > 0:
        _cache[ref] = (time.monotonic() + CACHE_TTL, item)
    return item


def _cached(ref: Ref) -> dict | None:
    expires, item = _cache.get(ref, (0.0, None))
    return item if expires > time.monotonic() else None


def _fetch_or_relogin(ref: Ref) -> dict:
    """_fetch, and on a broken session one fresh login and one retry. Caller holds session.lock."""
    try:
        return _fetch(ref)
    except CliError as e:
        if not e.broken_session:
            raise http_error(e)
        # Don't check the session with `pass-cli info` first: a session whose token refresh was never
        # saved still passes `info` while every other call fails.
        if failed := session.login():
            log.error("Session lost (%s); re-login failed: %s", e.short, failed)
            raise HTTPException(503, "Failed to re-authenticate with Proton Pass")
        try:
            item = _fetch(ref)
        except CliError as e2:
            log.error("pass-cli still failing after re-login: %s", e2.detail)
            raise http_error(e2)
        log.info("Re-authenticated (%s)", e.short)
        return item


def _fetch(ref: Ref) -> dict:
    """Find the one active item `ref` names, then read that item and nothing else.

    `item list` prints metadata only, so no secret is read before the match is unique and a Custom item.
    """
    reason = f"proton-relay: read '{ref}' for Kubernetes secret sync"
    try:
        items = passcli.run_json(["item", "list", "--filter-state=active"], reason)["items"]
        if ref.item_id:
            matches = [i for i in items if i["id"] == ref.item_id]
        else:
            folder_id = _find_folder(ref.folders, reason) if ref.folders else None
            matches = [i for i in items if i["title"] == ref.title and i.get("folder_id") == folder_id]

        if not matches:
            raise HTTPException(404, f"Item not found: {ref}")
        if len(matches) > 1:
            ids = ", ".join(f"id:{i['id']}" for i in matches)
            raise HTTPException(409, f"Ambiguous: {len(matches)} items match {ref}; use one of {ids}")
        # A Kubernetes Secret is a set of freely named values, which is exactly what a Custom item holds.
        if matches[0]["item_type"] != "custom":
            raise HTTPException(403, f"Only Custom items are served, not {matches[0]['item_type']} items")

        item = passcli.run_json(["item", "view", f"--item-id={matches[0]['id']}"], reason)["item"]
        if not isinstance(item, dict):
            raise HTTPException(502, "Unexpected pass-cli output")
        return item
    except (KeyError, TypeError, AttributeError):  # pass-cli JSON not shaped as expected
        raise HTTPException(502, "Unexpected pass-cli output")


def _find_folder(path: tuple[str, ...], reason: str) -> str:
    """Folder ID for a folder path, walked from the vault root."""
    folders = passcli.run_json(["folder", "list"], reason)
    parent = None
    for depth, name in enumerate(path, 1):
        here = [f for f in folders if f["content"]["name"] == name and f.get("parent_folder_id") == parent]
        where = "/".join(path[:depth])
        if not here:
            raise HTTPException(404, f"Folder not found: {where}")
        if len(here) > 1:
            raise HTTPException(409, f"Ambiguous folder: {len(here)} folders at {where}")
        parent = here[0]["id"]
    return parent
