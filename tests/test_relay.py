"""Tests for the relay (bridge/proton_relay). mock_pass_cli.py stands in for pass-cli; section 9 uses the real one."""

import json
import logging
import os
import re
import stat
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import quote

import httpx
import pytest

from conftest import AUTH, HERE, REAL_BIN, ROOT, Server, free_port, load_app

VAULT = json.loads((HERE / "vault.json").read_text())        # what the mock pass-cli serves
EXPECTED = json.loads((HERE / "expected.json").read_text())  # what pass-cli itself gives for cloudflare-api
NO_SESSION = "requires an authenticated client"              # pass-cli's error before any API call


def secret_values():
    """Every distinctive secret in vault.json. None of them may ever reach a log line."""
    found = set()

    def walk(node):
        if isinstance(node, dict):
            for k, v in node.items():
                if k in ("Hidden", "Totp", "password", "number") and isinstance(v, str):
                    found.add(v)
                walk(v)
        elif isinstance(node, list):
            for v in node:
                walk(v)

    walk(VAULT["items"])
    return {v for v in found if len(v) >= 6}  # shorter ones turn up in timestamps by chance


def url(key, endpoint="secret"):
    return f"/{endpoint}/{quote(key, safe='/:')}"


def calls(env, cmd):
    """argv of every pass-cli call of one command, e.g. calls(env, "item view")."""
    n = len(cmd.split())
    return [c["argv"] for c in env.calls() if " ".join(c["argv"][:n]) == cmd]


def after_startup(env):
    """The pass-cli commands run after the startup logout, login and info."""
    return [" ".join(a for a in c["argv"][:2] if not a.startswith("-")) for c in env.calls()[3:]]


def relay_logs(caplog, level=logging.DEBUG):
    return [r.getMessage() for r in caplog.records if r.name.startswith("proton_relay") and r.levelno >= level]


# ── 1. Startup and HTTP ───────────────────────────────────────────────────────

def test_startup_logs_in_fresh(relay):
    startup = relay.env.calls()
    assert [c["argv"] for c in startup] == [["logout", "--force"], ["login"], ["info"]]
    # Session key in a file (the one provider that works in a container), no backtraces, the PAT passed on.
    assert all(c["key_provider"] == "fs" and c["backtrace"] == "0" and c["has_pat"] for c in startup)
    assert relay.c.get("/ready").json() == {"ready": True}
    assert relay.c.get("/health").json() == {"status": "ok"}


def test_bearer_token_required(relay):
    assert relay.c.get(url("smtp-relay/password")).status_code in (401, 403)
    assert relay.c.get(url("smtp-relay/password"), headers={"Authorization": "Bearer nope"}).status_code == 401
    r = relay.c.get(url("smtp-relay/password"), headers=AUTH)
    assert r.status_code == 200 and r.headers["cache-control"] == "no-store"
    assert relay.c.get("/docs").status_code == relay.c.get("/openapi.json").status_code == 404


@pytest.mark.parametrize("name", ["BRIDGE_TOKEN", "PROTON_PASS_VAULT", "PROTON_PASS_PERSONAL_ACCESS_TOKEN"])
def test_missing_env_exits_cleanly(mock_env, name):
    env = dict(os.environ, **{name: ""})
    p = subprocess.run([sys.executable, "-c", "import proton_relay.main"], cwd=ROOT, env=env, capture_output=True, text=True)
    assert p.returncode == 1 and name in p.stdout and "Traceback" not in p.stderr



def test_health_port_serves_probes_only(mock_env, tmp_path):
    port = free_port()
    srv = Server(dict(os.environ, HEALTH_PORT=str(port)), tmp_path / "health.log")
    try:
        assert srv.wait_ready(), srv.stop()
        with httpx.Client(base_url=f"http://127.0.0.1:{port}", headers=AUTH, timeout=30) as c:
            assert c.get("/health").json() == {"status": "ok"} and c.get("/ready").status_code == 200
            assert c.get(url("smtp-relay/password")).status_code == 404
            assert c.get(url("smtp-relay", "fields")).status_code == 404
        assert httpx.get(srv.url + url("smtp-relay/password"), headers=AUTH, timeout=30).status_code == 200
    finally:
        srv.stop()


# ── 2. Fields ─────────────────────────────────────────────────────────────────

def test_fields_match_pass_cli(relay):
    """Names, order and lookups agree with pass-cli's own Item::fields() and get_field()."""
    item = next(d["item"] for d in VAULT["items"] if d["item"]["content"]["title"] == "cloudflare-api")
    fields = relay.pkg.fields.item_fields(item)
    assert [name for name, _ in fields] == EXPECTED["field_names"]
    assert {q: relay.pkg.fields.get_field(fields, q) for q in EXPECTED["get_field"]} == EXPECTED["get_field"]


@pytest.mark.parametrize("field,value", [
    ("password", "login-password-VALUE"),                  # hidden
    ("REGION", "eu-north-1"),                              # text; names ignore case
    ("backup_totp", "otpauth://totp/backup?secret=ABC"),   # TOTP: the secret URI, not a one-time code
    ("rotated_at", "1790000000"),                          # date, as Unix time
    ("empty_custom", ""),
])
def test_field_types(relay, field, value):
    r = relay.c.get(url(f"smtp-relay/{field}"), headers=AUTH)
    assert r.status_code == 200 and r.json() == {"value": value}


# ── 3. Keys ───────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("key,value", [
    ("authentik/postgres/password", "auth-pg-PASSWORD"),
    ("media/postgres/password", "media-pg-PASSWORD"),
    ("authentik/db/postgres/password", "auth-db-pg-PASSWORD"),   # nested folder
    ("id:item_11/password", "media-pg-PASSWORD"),                # by ID, in any folder
    ("id:item_13/password", "twin-a-PASSWORD"),                  # by ID: the way past a duplicate title
    ("smtp-relay/password", "login-password-VALUE"),             # its trashed namesake is ignored
])
def test_key_finds_exact_item(relay, key, value):
    r = relay.c.get(url(key), headers=AUTH)
    assert r.status_code == 200, r.text
    assert r.json() == {"value": value}


@pytest.mark.parametrize("key,status,detail", [
    ("postgres/password", 404, "Item not found: postgres"),               # no "postgres" at the root
    ("Authentik/postgres/password", 404, "Folder not found: Authentik"),  # names match exactly
    ("authentik/nope/password", 404, "Item not found: authentik/nope"),
    ("authentik/missing/postgres/password", 404, "Folder not found: authentik/missing"),
    ("db/postgres/password", 404, "Folder not found: db"),                # db is not at the root
    ("id:item_15/password", 404, "Item not found: id:item_15"),           # trashed
    ("id:does-not-exist/password", 404, "Item not found: id:does-not-exist"),
    ("smtp-relay/nope", 404, "Field 'nope' not found in smtp-relay"),
    ("twin/password", 409, "use one of id:item_13, id:item_14"),
    ("dup/postgres/password", 409, "Ambiguous folder: 2 folders at dup"),
    ("smtp-relay", 400, "key must be"),                                   # no field
    ("smtp-relay/", 400, "key must be"),
    ("a//smtp-relay/password", 400, "key must be"),
    ("id:/password", 400, "key must be"),
    ("id:item_1/extra/password", 400, "key must be"),
])
def test_key_errors(relay, key, status, detail):
    r = relay.c.get(url(key), headers=AUTH)
    assert r.status_code == status, r.text
    assert detail in r.json()["detail"]
    assert "login" not in after_startup(relay.env)  # never mistaken for a broken session


def test_fields_endpoint(relay):
    assert relay.c.get(url("authentik/db/postgres", "fields"), headers=AUTH).json() == {
        "item": "authentik/db/postgres", "id": "item_12", "fields": ["title", "username", "password"]}
    assert relay.c.get(url("id:item_12", "fields"), headers=AUTH).json()["item"] == "id:item_12"
    assert relay.c.get(url("twin", "fields"), headers=AUTH).status_code == 409
    assert relay.c.get("/fields/", headers=AUTH).status_code == 400


def test_lookup_argv(relay):
    relay.c.get(url("smtp-relay/password"), headers=AUTH)
    assert calls(relay.env, "folder list") == []  # a root key needs no folder lookup
    relay.c.get(url("authentik/db/postgres/password"), headers=AUTH)
    assert calls(relay.env, "item list")[-1] == [
        "item", "list", "--filter-state=active", "--vault-name=Homelab", "--output=json"]
    assert calls(relay.env, "folder list") == [["folder", "list", "--vault-name=Homelab", "--output=json"]]
    assert calls(relay.env, "item view")[-1] == [
        "item", "view", "--item-id=item_12", "--vault-name=Homelab", "--output=json"]


@pytest.mark.parametrize("title", ["-leading-dash", "spaces and ?query=1#frag", "ümlaut ✓"])
def test_titles_never_reach_argv(relay, title):
    doc = json.loads(json.dumps(next(d for d in VAULT["items"] if d["item"]["id"] == "item_1")))
    doc["item"]["id"] = "item_odd"
    doc["item"]["content"]["title"] = title
    relay.env.add_item(doc)
    assert relay.c.get(url(f"{title}/password"), headers=AUTH).json() == {"value": "login-password-VALUE"}
    assert not [a for c in relay.env.calls() for a in c["argv"] if title in a]


# ── 4. Custom items only ──────────────────────────────────────────────────────

@pytest.mark.parametrize("title,field,secret", [
    ("visa", "number", "4111111111111111"),
    ("web-login", "password", "web-login-PASSWORD"),
    ("just-a-note", "note", "multi\nline\nnote"),
])
def test_only_custom_items_are_served(relay, caplog, title, field, secret):
    resp = relay.c.get(url(f"{title}/{field}"), headers=AUTH)
    assert resp.status_code == 403 and "Only Custom items" in resp.json()["detail"]
    assert relay.c.get(url(title, "fields"), headers=AUTH).status_code == 403
    assert calls(relay.env, "item view") == []  # refused from metadata, never read
    assert secret not in resp.text and secret not in caplog.text


# ── 5. Session handling ───────────────────────────────────────────────────────

@pytest.mark.parametrize("flag", ["expire_next", "stale"])
def test_broken_session_gets_one_relogin(relay, flag):
    """expire_next: the session expired. stale: the 2026-09 outage. pass-cli refreshed the token but never saved
    it, so every call failed with "Error finding vault [..]: Error listing vaults" while `info` still passed."""
    relay.env.flag(flag)
    assert relay.c.get(url("smtp-relay/password"), headers=AUTH).json() == {"value": "login-password-VALUE"}
    assert after_startup(relay.env) == ["item list", "logout", "login", "info", "item list", "item view"]


def test_failed_relogin_is_503_and_heals_on_next_request(relay, caplog):
    """/ready stays 200: an unready pod leaves the Service, and then no request could arrive to heal it."""
    relay.env.flag("expire_next")
    relay.env.flag("login_fail")
    assert relay.c.get(url("smtp-relay/password"), headers=AUTH).status_code == 503
    assert relay_logs(caplog, logging.WARNING) == [
        "Session lost (This operation requires an authenticated client); re-login failed: "
        "Error: Error in personal access token login flow | Caused by: | "
        "0: Error creating personal access token session | 1: Too many recent logins"]
    assert relay.c.get("/ready").status_code == 200
    (relay.env.dir / "login_fail").unlink()
    assert relay.c.get(url("smtp-relay/password"), headers=AUTH).status_code == 200


def test_failed_login_backs_off(relay_factory, monkeypatch):
    """Repeated logins trip Proton's rate limit, so after a failed one the relay waits before the next."""
    monkeypatch.setenv("LOGIN_BACKOFF_SECONDS", "300")
    r = relay_factory()
    r.env.flag("expire_next")
    r.env.flag("login_fail")
    assert r.c.get(url("smtp-relay/password"), headers=AUTH).status_code == 503
    (r.env.dir / "login_fail").unlink()
    logins = len(calls(r.env, "login"))
    for _ in range(3):
        assert r.c.get(url("smtp-relay/password"), headers=AUTH).status_code == 503
    assert len(calls(r.env, "login")) == logins  # no login while backing off
    r.pkg.session._login_after = 0.0             # backoff over
    assert r.c.get(url("smtp-relay/password"), headers=AUTH).status_code == 200


def test_still_failing_after_relogin_is_502(relay, caplog):
    relay.env.flag("broken")
    assert relay.c.get(url("smtp-relay/password"), headers=AUTH).status_code == 502
    assert after_startup(relay.env) == ["item list", "logout", "login", "info", "item list"]  # one retry only
    assert relay_logs(caplog, logging.ERROR) == [
        "pass-cli still failing after re-login: Error: Error listing items | Caused by: | 0: Error fetching items "
        "| 1: Error sending request | 2: upstream connect error"]


def test_wrong_vault_is_500_without_relogin(relay_factory, monkeypatch):
    monkeypatch.setenv("PROTON_PASS_VAULT", "NoSuchVault")
    r = relay_factory()
    assert r.c.get(url("smtp-relay/password"), headers=AUTH).status_code == 500
    assert "login" not in after_startup(r.env)


@pytest.mark.parametrize("flag", ["garbage", "bad_list"])
def test_unusable_output_is_502_without_relogin(relay, flag):
    relay.env.flag(flag)
    assert relay.c.get(url("smtp-relay/password"), headers=AUTH).status_code == 502
    assert "login" not in after_startup(relay.env)


def test_new_pass_cli_keys_are_ignored(relay):
    """pass-cli adds JSON keys without notice (2.7.1 last_use_time, 2.8.1 pinned). They must change nothing."""
    before = relay.c.get(url("smtp-relay", "fields"), headers=AUTH).json()
    relay.env.flag("unknown_keys")
    assert relay.c.get(url("smtp-relay/password"), headers=AUTH).json() == {"value": "login-password-VALUE"}
    assert relay.c.get(url("smtp-relay", "fields"), headers=AUTH).json() == before


def test_timeout_is_504_and_frees_the_lock(relay_factory, monkeypatch):
    monkeypatch.setenv("PASS_CLI_TIMEOUT_SECONDS", "1")
    monkeypatch.setenv("MOCK_HANG_TITLE", "cloudflare-api")
    r = relay_factory()
    t0 = time.monotonic()
    assert r.c.get(url("cloudflare-api/token"), headers=AUTH).status_code == 504
    assert time.monotonic() - t0 < 5
    assert r.c.get(url("smtp-relay/password"), headers=AUTH).status_code == 200


# ── 6. Agent reason and fresh reads ───────────────────────────────────────────

def test_agent_reason_on_data_calls_only(relay):
    relay.c.get(url("authentik/postgres/password"), headers=AUTH)
    relay.c.get(url("x" * 400 + "/password"), headers=AUTH)
    data = [c for c in relay.env.calls() if c["argv"][0] in ("item", "folder")]
    assert all("authentik/postgres" in c["reason"] for c in data[:3])
    assert len(data[-1]["reason"]) == 300  # cut to pass-cli's limit
    assert all(c["reason"] is None for c in relay.env.calls() if c["argv"][0] not in ("item", "folder"))


def test_operator_agent_reason_wins(relay_factory, monkeypatch):
    monkeypatch.setenv("PROTON_PASS_AGENT_REASON", "ops-defined reason")
    r = relay_factory()
    r.c.get(url("smtp-relay/password"), headers=AUTH)
    assert r.env.calls()[-1]["reason"] == "ops-defined reason"


def test_every_request_reads_fresh(relay_factory, monkeypatch):
    """The relay keeps no copy of an item, so a change in Proton Pass shows up on the very next request."""
    monkeypatch.setenv("CACHE_TTL_SECONDS", "300")  # left over from 4.0.0: ignored
    r = relay_factory()
    assert r.c.get(url("smtp-relay/password"), headers=AUTH).json() == {"value": "login-password-VALUE"}
    r.env.vault_file.write_text(r.env.vault_file.read_text().replace("login-password-VALUE", "rotated-VALUE"))
    assert r.c.get(url("smtp-relay/password"), headers=AUTH).json() == {"value": "rotated-VALUE"}


# ── 7. Logs ───────────────────────────────────────────────────────────────────

def test_no_secret_values_in_logs(relay, caplog):
    caplog.set_level("DEBUG")
    relay.env.flag("expire_next")  # include a re-login
    for title in {d["item"]["content"]["title"] for d in VAULT["items"]}:
        for field in ("password", "token", "number", "nope"):
            relay.c.get(url(f"{title}/{field}"), headers=AUTH)
        relay.c.get(url(title, "fields"), headers=AUTH)
    for key in ("authentik/postgres/password", "id:item_13/password", "twin/password"):
        relay.c.get(url(key), headers=AUTH)
    assert "Served smtp-relay/password" in caplog.text  # caplog does capture the relay's logs
    secrets = secret_values()
    assert {"cf-api-token", "login-password-VALUE", "4111111111111111", "twin-b-PASSWORD"} <= secrets
    assert not [v for v in secrets if v in caplog.text]


def test_routine_relogin_is_one_info_line(relay, caplog):
    caplog.set_level("DEBUG")
    relay.env.flag("expire_next")
    relay.c.get(url("smtp-relay/password"), headers=AUTH)
    relay.env.flag("stale")
    relay.c.get(url("smtp-relay/username"), headers=AUTH)
    assert relay_logs(caplog, logging.INFO) == [
        "Re-authenticated (This operation requires an authenticated client)",
        "Served smtp-relay/password",
        "Re-authenticated (Error finding vault [Homelab]: Error listing vaults)",
        "Served smtp-relay/username"]
    assert any("pass-cli item list failed (exit 1)" in m for m in relay_logs(caplog))  # the details, at DEBUG


@pytest.mark.parametrize("key,message", [
    ("twin/password", "Refused twin/password: Ambiguous: 2 items match twin; use one of id:item_13, id:item_14"),
    ("smtp-relay/nope", "Refused smtp-relay/nope: field not found"),
    ("visa/number", "Refused visa/number: Only Custom items are served, not credit_card items"),
])
def test_refused_request_is_one_warning(relay, caplog, key, message):
    relay.c.get(url(key), headers=AUTH)
    assert relay_logs(caplog, logging.WARNING) == [message]


def test_stderr_condensed(relay):
    raw = ("\x1b[2m2026-09-23T10:27:07Z\x1b[0m \x1b[31mERROR\x1b[0m \x1b[2mpass-cli/src/main.rs\x1b[0m: no session\n"
           "Error: Error getting base dir\n\nCaused by:\n    Session directory is accessible by group or others\n\n"
           "Stack backtrace:\n   0: anyhow::error::msg\n")
    out = relay.pkg.passcli.condense(raw)
    assert out == "Error: Error getting base dir | Caused by: | Session directory is accessible by group or others"
    assert relay.pkg.errors.CliError(out).short == "Session directory is accessible by group or others"
    assert relay.pkg.errors.CliError("Error: x | Caused by: | 4: non-existent session").short == "non-existent session"


def test_access_log_hides_successful_probes(mock_env, tmp_path):
    srv = Server(dict(os.environ), tmp_path / "access.log")
    try:
        assert srv.wait_ready(), srv.stop()
        with httpx.Client(base_url=srv.url, timeout=30) as c:
            for path in ("/health", "/ready") * 3:
                assert c.get(path).status_code == 200
            assert c.get(url("smtp-relay/password"), headers=AUTH).status_code == 200
    finally:
        log = srv.stop()
    requests = [line for line in log.splitlines() if " HTTP/1.1" in line]
    assert [line for line in requests if "GET /secret/" in line], requests
    assert not [line for line in requests if "GET /health " in line or "GET /ready " in line], requests

    def probe(status):
        return logging.LogRecord("uvicorn.access", logging.INFO, "", 0, '%s - "%s %s HTTP/%s" %d',
                                 ("1.2.3.4:5", "GET", "/ready", "1.1", status), None)

    access_filter = load_app().main._ProbeAccessFilter()
    assert not access_filter.filter(probe(200)) and access_filter.filter(probe(503))  # a failed probe still logs


# ── 8. Concurrency ────────────────────────────────────────────────────────────

def test_concurrent_requests_never_overlap_pass_cli(mock_env, tmp_path):
    srv = Server(dict(os.environ, MOCK_LATENCY="0.1"), tmp_path / "burst.log")
    keys = ["smtp-relay/password", "authentik/postgres/password", "cloudflare-api/token", "id:item_11/password"]
    try:
        assert srv.wait_ready(), srv.stop()
        with httpx.Client(base_url=srv.url, headers=AUTH, timeout=60) as c, ThreadPoolExecutor(16) as pool:
            codes = list(pool.map(lambda i: c.get(url(keys[i % 4])).status_code, range(16)))
    finally:
        log = srv.stop()
    assert codes == [200] * 16
    assert mock_env.overlaps() == 0
    assert not [v for v in secret_values() if v in log]


def test_mock_catches_overlapping_calls(mock_env):
    """Proves the test above can fail: two pass-cli calls at once count as an overlap."""
    env = dict(os.environ, MOCK_LATENCY="0.5")
    procs = [subprocess.Popen(["pass-cli", "info"], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
             for _ in range(2)]
    for p in procs:
        p.wait()
    assert mock_env.overlaps() == 1


# ── 9. Real pass-cli binary ───────────────────────────────────────────────────

def _real_version():
    try:
        out = subprocess.run([str(REAL_BIN), "--version"], capture_output=True, text=True, timeout=10).stdout
    except OSError:
        return None
    m = re.search(r"(\d+)\.(\d+)\.(\d+)", out)
    return tuple(map(int, m.groups())) if m else None


NEEDS_REAL = pytest.mark.skipif((_real_version() or (0,)) < (2, 5, 0), reason="real pass-cli >= 2.5.0 not found")


@pytest.fixture
def real_env(tmp_path, monkeypatch):
    bindir = tmp_path / "realbin"
    bindir.mkdir()
    (bindir / "pass-cli").symlink_to(REAL_BIN)
    sess = tmp_path / "realsession"
    (sess / ".session").mkdir(parents=True)
    os.chmod(sess / ".session", 0o2770)  # what fsGroup does to a volume
    env = {
        "PATH": f"{bindir}:{os.environ['PATH']}",
        "PROTON_PASS_PERSONAL_ACCESS_TOKEN": "pst_" + "a" * 64 + "::" + "A" * 43,  # well-formed, fake
        "PROTON_PASS_VAULT": "Homelab",
        "BRIDGE_TOKEN": "x",
        "PROTON_PASS_SESSION_DIR": str(sess),
    }
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    return sess


@NEEDS_REAL
def test_real_binary_refuses_loose_session_dir_until_relay_fixes_it(real_env):
    pkg = load_app()
    with pytest.raises(pkg.errors.CliError, match="accessible by group or others"):
        pkg.passcli.run(["info"])
    pkg.session.prepare_dir()
    assert stat.S_IMODE((real_env / ".session").stat().st_mode) == 0o2700  # setgid kept, group/other cleared
    with pytest.raises(pkg.errors.CliError, match=NO_SESSION):             # past the directory check now
        pkg.passcli.run(["info"])


@NEEDS_REAL
@pytest.mark.parametrize("args", [
    ["item", "list", "--filter-state=active"],
    ["folder", "list"],
    ["item", "view", "--item-id=" + "A" * 86 + "=="],
])
def test_real_binary_accepts_relay_argv(real_env, args):
    """pass-cli parses every argument the relay passes, and stops only for want of a session."""
    pkg = load_app()
    pkg.session.prepare_dir()
    with pytest.raises(pkg.errors.CliError, match=NO_SESSION):
        pkg.passcli.run_json(args, "test")


@NEEDS_REAL
def test_real_binary_startup_exits_cleanly_without_proton(real_env, tmp_path):
    srv = Server(dict(os.environ, LOG_LEVEL="DEBUG"), tmp_path / "real.log")
    srv.proc.wait(60)
    log = srv.stop()
    assert srv.proc.returncode != 0
    assert "tightening to 2700" in log
    assert "pass-cli logout failed" not in log                     # `logout --force` works without a session
    assert "Login to Proton Pass failed: Error: Error in personal access token login flow" in log
    assert "Error creating personal access token session" in log  # past PAT parsing, into networking
    assert "\x1b[" not in log and "Stack backtrace" not in log
    assert "a" * 64 not in log                                     # the PAT is never logged


# ── 10. Drift guard ───────────────────────────────────────────────────────────
# The mock replays hand-written JSON, so a green suite says nothing about what a new pass-cli prints.
# This fails on every pass-cli bump until someone has checked the upstream changes for JSON output changes,
# updated tests/vault.json to match, and set its pass_cli_version to the new version.

def test_vault_reviewed_for_pinned_pass_cli():
    pinned = re.search(r"^ENV PASS_CLI_VERSION=(\S+)$", (ROOT / "Dockerfile").read_text(), re.M).group(1)
    reviewed = VAULT["pass_cli_version"]
    assert reviewed == pinned, (
        f"Dockerfile pins pass-cli {pinned} but tests/vault.json was last reviewed for {reviewed}. "
        f"Check the upstream diff for JSON output changes, update tests/vault.json, then set its "
        f"pass_cli_version to {pinned}.")
