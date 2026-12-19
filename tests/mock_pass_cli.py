#!/usr/bin/env python3
"""
Stand-in for pass-cli in the tests. It serves $MOCK_VAULT_FILE, a per-test copy of tests/vault.json:
`folders` is the `folder list` output, and each `items` entry is the `item view` output for one item.
Error messages are copied from the real pass-cli. vault.json is kept in step with pass-cli by hand:
test_vault_reviewed_for_pinned_pass_cli fails on every pass-cli bump until someone has checked it.

Like pass-cli before 2.8.1, two calls at once break the session: the later one is counted in `overlaps`,
signs the session out and fails. That is how the tests notice the relay running pass-cli in parallel.

Tests steer it with files in $MOCK_DIR:
  session       exists while logged in
  expire_next   the next data command finds the session expired
  login_fail    `login` fails
  stale         data commands fail but `info` works, until the next login (a token refresh that was never saved)
  broken        data commands fail, even after a new login
  bad_list      `item list` prints JSON in the wrong shape
  garbage       `item view` prints invalid JSON
  unknown_keys  `item list` and `item view` add keys pass-cli doesn't print today
and with MOCK_LATENCY (seconds every call takes) and MOCK_HANG_TITLE (`item view` of that item never returns).
It writes calls.jsonl (each call's argv and environment) and overlaps.
"""
import json
import os
import re
import sys
import time
from pathlib import Path

M = Path(os.environ["MOCK_DIR"])
VAULT_FILE = Path(os.environ["MOCK_VAULT_FILE"])
VAULT = "Homelab"
LATENCY = float(os.environ.get("MOCK_LATENCY", "0"))
HANG_TITLE = os.environ.get("MOCK_HANG_TITLE")

NO_SESSION_LOG = ("\x1b[2m2026-10-29T10:27:07.354009Z\x1b[0m \x1b[31mERROR\x1b[0m \x1b[2mpass-cli/src/main.rs\x1b[0m"
                  "\x1b[2m:\x1b[0m\x1b[2m360:\x1b[0m Command is not logout there is no session")
BACKTRACE = "\nStack backtrace:\n   0: anyhow::error::<impl anyhow::Error>::msg\n   1: pass_cli::run::{{closure}}\n"


def fail(msg: str, code: int = 1):
    backtrace = BACKTRACE if os.environ.get("RUST_BACKTRACE", "1") != "0" else ""
    sys.stderr.write(f"Error: {msg}\n{backtrace}")
    sys.exit(code)


def no_session():
    sys.stderr.write(NO_SESSION_LOG + "\n")
    fail("This operation requires an authenticated client")


def flag(name: str) -> bool:
    return (M / name).exists()


def arg(argv, name):
    """The value of --name=value in argv, or None."""
    for a in argv:
        if a.startswith(f"--{name}="):
            return a.split("=", 1)[1]
    return None


def vault() -> dict:
    return json.loads(VAULT_FILE.read_text())


def record(argv):
    entry = {
        "argv": argv,
        "key_provider": os.environ.get("PROTON_PASS_KEY_PROVIDER"),
        "backtrace": os.environ.get("RUST_BACKTRACE"),
        "reason": os.environ.get("PROTON_PASS_AGENT_REASON"),
        "has_pat": bool(os.environ.get("PROTON_PASS_PERSONAL_ACCESS_TOKEN")),
    }
    with open(M / "calls.jsonl", "a") as f:
        f.write(json.dumps(entry) + "\n")


def count_overlap():
    p = M / "overlaps"
    n = int(p.read_text() or 0) if p.exists() else 0
    p.write_text(str(n + 1))


def preflight(argv, vault_err: str):
    """The session and vault checks every data command makes, in pass-cli's order."""
    if not flag("session"):
        no_session()
    if flag("stale"):
        sys.stderr.write(
            "2026-09-30T00:49:35.696490Z ERROR pass-auth/src/store.rs:199: Error serializing auth: "
            "Error saving session to storage\n\nCaused by:\n    0: Error opening temp session file\n"
            "    1: background task failed\n")
        fail(f"Error finding vault [{arg(argv, 'vault-name')}]: Error listing vaults")
    if flag("expire_next"):
        (M / "expire_next").unlink()
        (M / "session").unlink(missing_ok=True)
        no_session()
    if flag("broken"):
        fail("Error listing items\n\nCaused by:\n    0: Error fetching items\n    1: Error sending request\n"
             "    2: upstream connect error")
    if arg(argv, "vault-name") != VAULT:
        fail(vault_err.format(v=arg(argv, "vault-name")))


def item_list(argv):
    preflight(argv, "Error finding vault\n\nCaused by:\n    Could not find vault {v}")
    if flag("bad_list"):
        print('{"unexpected": []}')
        return
    v = vault()
    state = arg(argv, "filter-state")
    items = []
    for doc in v["items"]:
        it = doc["item"]
        if state and it["state"].lower() != state:
            continue
        summary = {k: it[k] for k in ("id", "share_id", "vault_id", "state", "flags", "create_time", "modify_time",
                                      "last_use_time")}
        if it.get("folder_id"):
            summary["folder_id"] = it["folder_id"]
        kind = next(iter(it["content"]["content"]))  # item view's CreditCard is item list's credit_card
        summary.update(title=it["content"]["title"], item_type=re.sub(r"(?<!^)(?=[A-Z])", "_", kind).lower())
        if flag("unknown_keys"):
            summary["future_field"] = {"nested": [1, 2]}
        items.append(summary)
    # pass-cli 2.8 also prints the folders here, shaped unlike `folder list`. The relay ignores them.
    folders = [{"folder_id": f["id"], "folder_name": f["content"]["name"], "parent_id": f.get("parent_folder_id")}
               for f in v["folders"]]
    result = {"items": items, "folders": folders}
    if flag("unknown_keys"):
        result["future_field"] = "x"
    print(json.dumps(result, indent=2))


def folder_list(argv):
    preflight(argv, "Error finding vault [{v}]: Could not find vault {v}")
    print(json.dumps(vault()["folders"], indent=2))


def item_view(argv):
    preflight(argv, "Error finding vault [{v}]: Could not find vault {v}")
    doc = next((d for d in vault()["items"] if d["item"]["id"] == arg(argv, "item-id")), None)
    if doc is None:
        fail("Error retrieving item\n\nCaused by:\n    0: Error fetching item\n"
             "    1: Could not perform operation. Reason: NotExists")
    if doc["item"]["content"]["title"] == HANG_TITLE:
        (M / "inflight").rmdir()  # the relay kills this process; it must not leave the overlap marker behind
        time.sleep(3600)
    if flag("garbage"):
        print("{not json")
        return
    if flag("unknown_keys"):
        doc["future_field"] = "x"
        doc["item"]["future_field"] = None
        doc["item"]["content"]["future_field"] = []
    print(json.dumps(doc, indent=2))


COMMANDS = {("item", "list"): item_list, ("item", "view"): item_view, ("folder", "list"): folder_list}


def main():
    argv = sys.argv[1:]
    record(argv)

    # An atomic mkdir marks "a pass-cli process is using the session".
    marker = M / "inflight"
    try:
        marker.mkdir()
    except FileExistsError:
        count_overlap()
        (M / "session").unlink(missing_ok=True)  # the rotated refresh token was clobbered
        no_session()
    try:
        if LATENCY:
            time.sleep(LATENCY)
        if argv[:1] == ["logout"]:
            (M / "session").unlink(missing_ok=True)
            print("Executing force logout\nSuccessfully performed force logout")
        elif argv[:1] == ["login"]:
            if not os.environ.get("PROTON_PASS_PERSONAL_ACCESS_TOKEN"):
                fail("web login is not possible in this environment")
            if flag("login_fail"):
                fail("Error in personal access token login flow\n\nCaused by:\n"
                     "    0: Error creating personal access token session\n    1: Too many recent logins")
            (M / "session").write_text("1")
            (M / "stale").unlink(missing_ok=True)
            print("Successfully logged in as noreply@nebulahvelvet.no")
        elif argv[:1] == ["info"]:
            if not flag("session"):
                no_session()
            print("Session: valid")
        elif tuple(argv[:2]) in COMMANDS:
            COMMANDS[tuple(argv[:2])](argv)
        else:
            fail(f"mock: unsupported command {argv}", 2)
    finally:
        try:
            marker.rmdir()
        except FileNotFoundError:
            pass


if __name__ == "__main__":
    main()
