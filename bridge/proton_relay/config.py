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

CACHE_TTL = float(os.environ.get("CACHE_TTL_SECONDS", "60"))           # 0 disables the cache
CLI_TIMEOUT = float(os.environ.get("PASS_CLI_TIMEOUT_SECONDS", "60"))  # per pass-cli call
LOCK_WAIT = float(os.environ.get("LOCK_WAIT_SECONDS", "90"))           # max wait for a turn at pass-cli
# Repeated logins trip Proton's rate limit (API code 2028), so a failed login blocks the next one this long.
LOGIN_BACKOFF = float(os.environ.get("LOGIN_BACKOFF_SECONDS", "300"))

# pass-cli's data directory, found the way pass-cli finds it on Linux.
_data_home = Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local" / "share")
SESSION_DIR = Path(os.environ.get("PROTON_PASS_SESSION_DIR") or _data_home / "proton-pass-cli")
