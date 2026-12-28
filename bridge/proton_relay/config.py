"""Settings, read once from the environment at startup, and the logging setup."""

import logging
import os
import sys
from pathlib import Path

# INFO: normal operation. WARNING: a refused request. ERROR: needs attention. DEBUG: pass-cli's own errors.
logging.basicConfig(
    level=os.environ.get("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s %(levelname)s %(message)s",
    stream=sys.stdout,
)
log = logging.getLogger(__name__)


def _require(name: str) -> str:
    value = os.environ.get(name, "")
    if not value.strip():
        log.error("Required environment variable %s is missing or empty", name)
        sys.exit(1)
    return value


_require("PROTON_PASS_PERSONAL_ACCESS_TOKEN")  # pass-cli reads it from the environment itself
VAULT = _require("PROTON_PASS_VAULT")
BRIDGE_TOKEN = _require("BRIDGE_TOKEN").encode()

CLI_TIMEOUT = float(os.environ.get("PASS_CLI_TIMEOUT_SECONDS", "60"))  # per pass-cli call
LOCK_WAIT = float(os.environ.get("LOCK_WAIT_SECONDS", "90"))           # max wait for a turn at pass-cli
# Repeated logins trip Proton's rate limit (API code 2028), which has been seen to last 12-15 minutes,
# so a failed login blocks the next one this long.
LOGIN_BACKOFF = float(os.environ.get("LOGIN_BACKOFF_SECONDS", "900"))
# A second port that answers /health and /ready and nothing else, for an uptime monitor. Off unless set.
HEALTH_PORT = int(os.environ.get("HEALTH_PORT") or 0)

# pass-cli's data directory, found the way pass-cli finds it on Linux.
_data_home = Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local" / "share")
SESSION_DIR = Path(os.environ.get("PROTON_PASS_SESSION_DIR") or _data_home / "proton-pass-cli")
