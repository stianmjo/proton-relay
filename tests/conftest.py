"""Fixtures: the mock pass-cli on PATH, the relay under a test client, and the relay in its own process."""

import importlib
import json
import os
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest
from fastapi.testclient import TestClient

HERE = Path(__file__).parent
ROOT = HERE.parent / "bridge"
sys.path.insert(0, str(ROOT))

TOKEN = "test-bridge-token"
AUTH = {"Authorization": f"Bearer {TOKEN}"}
# The real pass-cli: $PASS_CLI_REAL_BIN, else pass-cli on PATH. Without one, the real-binary tests skip.
REAL_BIN = Path(os.environ.get("PASS_CLI_REAL_BIN") or shutil.which("pass-cli") or "/nonexistent")


def load_app():
    """Import the relay afresh, so its settings come from the current environment. Returns the package."""
    for name in [m for m in sys.modules if m == "proton_relay" or m.startswith("proton_relay.")]:
        del sys.modules[name]
    importlib.import_module("proton_relay.main")
    return sys.modules["proton_relay"]


@pytest.fixture
def mock_env(tmp_path, monkeypatch):
    """Point `pass-cli` at the mock, serving a fresh copy of vault.json."""
    mdir = tmp_path / "mock"
    mdir.mkdir()
    bindir = tmp_path / "bin"
    bindir.mkdir()
    wrapper = bindir / "pass-cli"
    wrapper.write_text(f'#!/bin/sh\nexec {sys.executable} {HERE / "mock_pass_cli.py"} "$@"\n')
    wrapper.chmod(0o755)
    vault_file = tmp_path / "vault.json"
    shutil.copy(HERE / "vault.json", vault_file)
    (tmp_path / "session").mkdir()
    env = {
        "PATH": f"{bindir}:{os.environ['PATH']}",
        "MOCK_DIR": str(mdir),
        "MOCK_VAULT_FILE": str(vault_file),
        "PROTON_PASS_PERSONAL_ACCESS_TOKEN": "pst_test::key",
        "PROTON_PASS_VAULT": "Homelab",
        "BRIDGE_TOKEN": TOKEN,
        "PROTON_PASS_SESSION_DIR": str(tmp_path / "session"),
        "LOGIN_BACKOFF_SECONDS": "0",  # the backoff test sets its own
        "RUST_BACKTRACE": "1",         # so the tests see the relay turn it off for pass-cli
    }
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    for k in ("PROTON_PASS_AGENT_REASON", "PASS_CLI_TIMEOUT_SECONDS", "MOCK_LATENCY", "MOCK_HANG_TITLE"):
        monkeypatch.delenv(k, raising=False)

    def add_item(doc):
        v = json.loads(vault_file.read_text())
        v["items"].append(doc)
        vault_file.write_text(json.dumps(v))

    def calls():
        f = mdir / "calls.jsonl"
        return [json.loads(line) for line in f.read_text().splitlines()] if f.exists() else []

    def overlaps():
        f = mdir / "overlaps"
        return int(f.read_text()) if f.exists() else 0

    return SimpleNamespace(dir=mdir, vault_file=vault_file, add_item=add_item, calls=calls, overlaps=overlaps,
                           flag=lambda name: (mdir / name).write_text("1"))


@pytest.fixture
def relay_factory(mock_env):
    """Start the relay, startup login included. Call it after the test has changed the environment."""
    clients = []

    def start():
        pkg = load_app()
        client = TestClient(pkg.main.app)
        client.__enter__()
        clients.append(client)
        return SimpleNamespace(c=client, pkg=pkg, env=mock_env)

    yield start
    for client in reversed(clients):
        client.__exit__(None, None, None)


@pytest.fixture
def relay(relay_factory):
    return relay_factory()


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Server:
    """The relay in its own process, started the way the image starts it."""

    def __init__(self, env, log_path):
        self.port = free_port()
        self.url = f"http://127.0.0.1:{self.port}"
        self.log_path = log_path
        self.log = open(log_path, "w")
        self.proc = subprocess.Popen(
            [sys.executable, "-c", f"from proton_relay.__main__ import serve; serve({self.port})"],
            cwd=ROOT, env=env, stdout=self.log, stderr=subprocess.STDOUT,
        )

    def wait_ready(self, timeout=30):
        deadline = time.time() + timeout
        while time.time() < deadline:
            if self.proc.poll() is not None:
                return False
            try:
                if httpx.get(self.url + "/health", timeout=1).status_code == 200:
                    return True
            except httpx.HTTPError:
                time.sleep(0.1)
        return False

    def stop(self):
        """Stop the server and return its log."""
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(10)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        self.log.close()
        return Path(self.log_path).read_text()
