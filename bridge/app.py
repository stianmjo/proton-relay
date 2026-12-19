"""proton-relay: serves fields of Proton Pass Custom items to External Secrets Operator over HTTP, via pass-cli.

A Kubernetes Secret is a set of freely named values, which is exactly what a Custom item holds, so the relay
serves Custom items and nothing else.
"""

import hmac
import json
import logging
import os
import re
import stat
import subprocess
import sys
import threading
import time
from contextlib import asynccontextmanager
from dataclasses import dataclass
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException, Response, Security
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

# ── Logging ───────────────────────────────────────────────────────────────────
# INFO: normal operation. WARNING: a refused request. ERROR: needs attention. DEBUG: pass-cli's own errors.

logging.basicConfig(
    level=os.environ.get("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s %(levelname)s %(message)s",
    stream=sys.stdout,
)
log = logging.getLogger("proton-relay")


class _ProbeAccessFilter(logging.Filter):
    """Drop uvicorn access lines for successful /health and /ready probes. Failed probes still log."""

    def filter(self, record: logging.LogRecord) -> bool:
        args = record.args  # uvicorn: (client, method, path, http_version, status)
        if isinstance(args, tuple) and len(args) == 5 and args[2] in ("/health", "/ready"):
            return not (isinstance(args[4], int) and args[4] < 400)
        return True


# uvicorn sets up its loggers before it imports this module, so the filter stays attached.
logging.getLogger("uvicorn.access").addFilter(_ProbeAccessFilter())


# ── Config ────────────────────────────────────────────────────────────────────

def _require(name: str) -> str:
    value = os.environ.get(name, "")
    if not value.strip():
        log.error("Required environment variable %s is missing or empty", name)
        sys.exit(1)
    return value


_require("PROTON_PASS_PERSONAL_ACCESS_TOKEN")  # pass-cli reads it from the environment itself
VAULT = _require("PROTON_PASS_VAULT")
BRIDGE_TOKEN = _require("BRIDGE_TOKEN").encode()

CACHE_TTL = float(os.environ.get("CACHE_TTL_SECONDS", "60"))           # 0 disables the cache
CLI_TIMEOUT = float(os.environ.get("PASS_CLI_TIMEOUT_SECONDS", "60"))  # per pass-cli call
LOCK_WAIT = float(os.environ.get("LOCK_WAIT_SECONDS", "90"))           # max wait for a turn at pass-cli
# Repeated logins trip Proton's rate limit (API code 2028), so a failed login blocks the next one this long.
LOGIN_BACKOFF = float(os.environ.get("LOGIN_BACKOFF_SECONDS", "300"))
MAX_REASON = 300  # pass-cli's length limit for PROTON_PASS_AGENT_REASON

# Keep pass-cli's session key in a file: the keyring and env key providers don't work in a container.
os.environ["PROTON_PASS_KEY_PROVIDER"] = "fs"


# ── Session directory ─────────────────────────────────────────────────────────

def session_base_dir() -> Path:
    """pass-cli's data directory on Linux, resolved the same way pass-cli does."""
    if custom := os.environ.get("PROTON_PASS_SESSION_DIR"):
        return Path(custom)
    xdg = os.environ.get("XDG_DATA_HOME")
    return (Path(xdg) if xdg else Path.home() / ".local" / "share") / "proton-pass-cli"


def prepare_session_dir() -> None:
    """Clear group/other access on the session dir (Kubernetes fsGroup adds it); pass-cli 2.4+ refuses it."""
    sess = session_base_dir() / ".session"
    try:
        st = sess.lstat()
    except FileNotFoundError:
        return  # pass-cli creates it 0700 itself
    if stat.S_ISDIR(st.st_mode) and st.st_mode & 0o077:  # lstat: never follows a symlink
        mode = stat.S_IMODE(st.st_mode)
        log.warning("%s is mode %o (group/other access, typically fsGroup on a volume); "
                    "tightening to %o — pass-cli 2.4+ refuses it otherwise", sess, mode, mode & ~0o077)
        os.chmod(sess, mode & ~0o077)


# ── pass-cli ──────────────────────────────────────────────────────────────────

_ANSI = re.compile(r"\x1b\[[0-9;]*m")
_TRACING = re.compile(r"^\d{4}-\d{2}-\d{2}T\S+\s+(TRACE|DEBUG|INFO|WARN|ERROR)\s")

# The only pass-cli error that means the config is wrong. Every other failure counts as a broken session,
# including "Error finding vault [..]: Error listing vaults" after a token refresh that was never saved.
VAULT_MISSING = "Could not find vault"


class CliError(Exception):
    """A failed pass-cli call. `detail` is its condensed stderr, which never contains secret values."""

    def __init__(self, detail: str, timed_out: bool = False):
        super().__init__(detail)
        self.detail, self.timed_out = detail, timed_out

    @property
    def short(self) -> str:
        """Last link of the error chain, e.g. 'non-existent session'."""
        return re.sub(r"^(\d+: |Error: )", "", self.detail.rsplit(" | ", 1)[-1])


def condense(stderr: str) -> str:
    """pass-cli's error and its causes on one line, without colours, tracing lines or backtrace."""
    out = []
    for line in _ANSI.sub("", stderr or "").splitlines():
        if line.startswith("Stack backtrace"):
            break
        line = line.strip()
        if line and not _TRACING.match(line):
            out.append(line)
    return " | ".join(out)[:600]


def pass_cli(args: list[str], reason: str | None = None) -> str:
    """Run pass-cli and return its stdout. Raises CliError on failure or timeout."""
    env = dict(os.environ, RUST_BACKTRACE="0")
    # Agent tokens require a reason; regular PATs ignore it. A value the operator set wins.
    if reason and "PROTON_PASS_AGENT_REASON" not in os.environ:
        env["PROTON_PASS_AGENT_REASON"] = reason[:MAX_REASON]
    cmd = " ".join(a for a in args[:2] if not a.startswith("-"))
    try:
        r = subprocess.run(["pass-cli", *args], capture_output=True, text=True, env=env, timeout=CLI_TIMEOUT)
    except subprocess.TimeoutExpired:
        raise CliError(f"pass-cli {cmd} timed out after {CLI_TIMEOUT:g}s", timed_out=True)
    if r.returncode != 0:
        err = condense(r.stderr)
        log.debug("pass-cli %s failed (exit %d): %s", cmd, r.returncode, err)
        raise CliError(err)
    return r.stdout


def pass_cli_json(args: list[str], reason: str):
    """Run a pass-cli command against the configured vault and parse its JSON output."""
    try:
        return json.loads(pass_cli([*args, f"--vault-name={VAULT}", "--output=json"], reason))
    except ValueError:
        raise HTTPException(502, "Unparseable pass-cli output")


# ── Session ───────────────────────────────────────────────────────────────────
# One pass-cli call at a time. Proton refresh tokens rotate, and before pass-cli 2.8.1 two calls on one
# session signed each other out. It also means a broken session gets exactly one re-login.

_cli_lock = threading.Lock()
_login_after = 0.0  # monotonic time before which no new login is attempted


def login() -> str | None:
    """Log in fresh with the PAT. Caller holds _cli_lock. Returns None on success, else why it failed."""
    global _login_after
    wait = _login_after - time.monotonic()
    if wait > 0:
        return f"previous login failed, next attempt in {wait:.0f}s"
    try:
        pass_cli(["logout", "--force"])
    except CliError:
        pass  # nothing to log out of
    try:
        pass_cli(["login"])
        pass_cli(["info"])
    except CliError as e:
        _login_after = time.monotonic() + LOGIN_BACKOFF
        return e.detail
    _login_after = 0.0
    return None


# ── Keys ──────────────────────────────────────────────────────────────────────

KEY_HELP = "key must be <folder>/.../<item>/<field> or id:<ItemID>/<field>"


@dataclass(frozen=True)
class Ref:
    """The item a key names: a folder path and title, or a Proton item ID."""
    folders: tuple[str, ...] = ()
    title: str = ""
    item_id: str = ""

    def __str__(self) -> str:
        return f"id:{self.item_id}" if self.item_id else "/".join((*self.folders, self.title))


def parse_key(key: str, with_field: bool) -> tuple[Ref, str | None]:
    """Split a key into the item it names and, if with_field, the field.

    <folder>/.../<item>/<field>   the item at exactly that folder path (no folder: the vault root)
    id:<ItemID>/<field>           the item with that ID, in any folder
    """
    parts = key.split("/")
    field = parts.pop() if with_field and len(parts) > 1 else None
    if "" in parts or (with_field and not field):
        raise HTTPException(400, KEY_HELP)
    if parts[0].startswith("id:"):
        if len(parts) > 1 or parts[0] == "id:":
            raise HTTPException(400, KEY_HELP)
        return Ref(item_id=parts[0][3:]), field
    return Ref(folders=tuple(parts[:-1]), title=parts[-1]), field


# ── Item lookup ───────────────────────────────────────────────────────────────

def find_folder(path: tuple[str, ...], reason: str) -> str:
    """Folder ID for a folder path, walked from the vault root."""
    folders = pass_cli_json(["folder", "list"], reason)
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


def fetch_item(ref: Ref) -> dict:
    """Find the one active item `ref` names, then read that item and nothing else.

    `item list` prints metadata only, so no secret is read before the match is unique and a Custom item.
    """
    reason = f"proton-relay: read '{ref}' for Kubernetes secret sync"
    try:
        items = pass_cli_json(["item", "list", "--filter-state=active"], reason)["items"]
        if ref.item_id:
            matches = [i for i in items if i["id"] == ref.item_id]
        else:
            folder_id = find_folder(ref.folders, reason) if ref.folders else None
            matches = [i for i in items if i["title"] == ref.title and i.get("folder_id") == folder_id]

        if not matches:
            raise HTTPException(404, f"Item not found: {ref}")
        if len(matches) > 1:
            ids = ", ".join(f"id:{i['id']}" for i in matches)
            raise HTTPException(409, f"Ambiguous: {len(matches)} items match {ref}; use one of {ids}")
        if matches[0]["item_type"] != "custom":
            raise HTTPException(403, f"Only Custom items are served, not {matches[0]['item_type']} items")

        item = pass_cli_json(["item", "view", f"--item-id={matches[0]['id']}"], reason)["item"]
        if not isinstance(item, dict):
            raise HTTPException(502, "Unexpected pass-cli output")
        return item
    except (KeyError, TypeError, AttributeError):  # pass-cli JSON not shaped as expected
        raise HTTPException(502, "Unexpected pass-cli output")


def http_error(e: CliError) -> HTTPException:
    if e.timed_out:
        return HTTPException(504, "pass-cli timed out")
    if VAULT_MISSING in e.detail:
        log.error("Vault %r not found — check PROTON_PASS_VAULT", VAULT)
        return HTTPException(500, "Configured vault not found")
    return HTTPException(502, "pass-cli error")


def fetch_or_relogin(ref: Ref) -> dict:
    """fetch_item. On a broken session: one fresh login, then one retry. Caller holds _cli_lock."""
    try:
        return fetch_item(ref)
    except CliError as e:
        if e.timed_out or VAULT_MISSING in e.detail:
            raise http_error(e)
        # Don't check the session with `pass-cli info` first: a session whose token refresh was never
        # saved still passes `info` while every other call fails.
        if failed := login():
            log.error("Session lost (%s); re-login failed: %s", e.short, failed)
            raise HTTPException(503, "Failed to re-authenticate with Proton Pass")
        try:
            item = fetch_item(ref)
        except CliError as e2:
            log.error("pass-cli still failing after re-login: %s", e2.detail)
            raise http_error(e2)
        log.info("Re-authenticated (%s)", e.short)
        return item


_cache: dict[Ref, tuple[float, dict]] = {}  # ref -> (expires at, item)


def _cached(ref: Ref) -> dict | None:
    expires, item = _cache.get(ref, (0.0, None))
    return item if expires > time.monotonic() else None


def get_item(ref: Ref) -> dict:
    """The item `ref` names, from the cache or from pass-cli."""
    if (item := _cached(ref)) is not None:
        return item
    if not _cli_lock.acquire(timeout=LOCK_WAIT):
        raise HTTPException(503, "Relay busy, retry later")
    try:
        if (item := _cached(ref)) is not None:
            return item  # another request fetched it while this one waited
        item = fetch_or_relogin(ref)
    finally:
        _cli_lock.release()
    if CACHE_TTL > 0:
        _cache[ref] = (time.monotonic() + CACHE_TTL, item)
    return item


# ── Fields: same names, order and matching as pass-cli's Item::fields() / get_field() ──

def _named(fields: list, prefix: str = "") -> list[tuple[str, str]]:
    """(prefix + name, value) per field. A field's content is {"Text"|"Hidden"|"Totp": str} or {"Timestamp": int}."""
    out = []
    for f in fields or []:
        content = f.get("content") or {}
        value = next((content[k] for k in ("Text", "Hidden", "Totp", "Timestamp") if k in content), None)
        if value is not None:
            out.append((f"{prefix}{f.get('name', '')}", str(value)))
    return out


def item_fields(item: dict) -> list[tuple[str, str]]:
    """The item's (name, value) pairs: title, note, its fields, then each section's fields as Section.field."""
    data = item.get("content") or {}
    fields = [(key, data[key]) for key in ("title", "note") if data.get(key)]
    fields += _named(data.get("extra_fields"))
    for section in ((data.get("content") or {}).get("Custom") or {}).get("sections") or []:
        fields += _named(section.get("section_fields"), f"{section.get('section_name', '')}.")
    return fields


def get_field(fields: list[tuple[str, str]], query: str) -> str | None:
    """Case-insensitive: the exact name first ('Section.field'), then the part after the last '.'."""
    q = query.lower()
    for name, value in fields:
        if name.lower() == q:
            return value
    for name, value in fields:
        if name.rsplit(".", 1)[-1].lower() == q:
            return value
    return None


# ── App ───────────────────────────────────────────────────────────────────────

@asynccontextmanager
async def lifespan(app: FastAPI):
    try:
        prepare_session_dir()
    except OSError as e:
        log.error("Session directory unusable: %s", e)
        sys.exit(1)
    with _cli_lock:
        if failed := login():
            log.error("Login to Proton Pass failed: %s — exiting", failed)
            sys.exit(1)
    log.info("proton-relay ready | vault=%s | cache_ttl=%ss", VAULT, CACHE_TTL)
    yield


app = FastAPI(title="proton-relay", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
bearer = HTTPBearer()


def verify_token(creds: HTTPAuthorizationCredentials = Security(bearer)) -> None:
    if not hmac.compare_digest(creds.credentials.encode(), BRIDGE_TOKEN):
        raise HTTPException(401, "Unauthorized")


def lookup(key: str, with_field: bool) -> tuple[Ref, str | None, dict]:
    """Parse the key and fetch its item. Refused requests are logged once, at WARNING."""
    try:
        ref, field = parse_key(key, with_field)
        return ref, field, get_item(ref)
    except HTTPException as e:
        if e.status_code < 500:
            log.warning("Refused %s: %s", key, e.detail)
        raise


@app.get("/health")
def health():
    return {"status": "ok"}


# Ready once the startup login succeeded, and it stays ready. An unready pod is taken out of the Service,
# so with one replica no request would arrive to trigger the re-login that heals a broken session.
@app.get("/ready")
def ready():
    return {"ready": True}


@app.get("/secret/{key:path}", dependencies=[Depends(verify_token)])
def get_secret(key: str, response: Response):
    response.headers["Cache-Control"] = "no-store"
    ref, field, item = lookup(key, with_field=True)
    value = get_field(item_fields(item), field)
    if value is None:
        log.warning("Refused %s: field not found", key)
        raise HTTPException(404, f"Field '{field}' not found in {ref}")
    log.info("Served %s", key)
    return {"value": value}


@app.get("/fields/{key:path}", dependencies=[Depends(verify_token)])
def list_fields(key: str):
    ref, _, item = lookup(key, with_field=False)
    return {"item": str(ref), "id": item.get("id"), "fields": list(dict.fromkeys(name for name, _ in item_fields(item)))}
