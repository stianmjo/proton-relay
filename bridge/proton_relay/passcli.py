"""Running pass-cli and reading its output."""

import json
import logging
import os
import re
import subprocess

from fastapi import HTTPException

from .config import CLI_TIMEOUT, VAULT
from .errors import CliError

log = logging.getLogger(__name__)

MAX_REASON = 300  # pass-cli's length limit for PROTON_PASS_AGENT_REASON
_ANSI = re.compile(r"\x1b\[[0-9;]*m")
_TRACING = re.compile(r"^\d{4}-\d{2}-\d{2}T\S+\s+(TRACE|DEBUG|INFO|WARN|ERROR)\s")


def run(args: list[str], reason: str | None = None) -> str:
    """Run pass-cli and return its stdout. Raises CliError on failure or timeout."""
    # No backtraces in stderr. The session key goes in a file: the keyring and env providers fail in a container.
    env = dict(os.environ, RUST_BACKTRACE="0", PROTON_PASS_KEY_PROVIDER="fs")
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


def run_json(args: list[str], reason: str):
    """Run a pass-cli command against the configured vault and parse its JSON output."""
    try:
        return json.loads(run([*args, f"--vault-name={VAULT}", "--output=json"], reason))
    except ValueError:
        raise HTTPException(502, "Unparseable pass-cli output")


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
