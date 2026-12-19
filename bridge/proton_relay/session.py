"""pass-cli's session: its folder, one call at a time, and logging in."""

import logging
import os
import stat
import threading
import time

from . import passcli
from .config import LOGIN_BACKOFF, SESSION_DIR
from .errors import CliError

log = logging.getLogger(__name__)

# One pass-cli call at a time. Proton refresh tokens rotate, and before pass-cli 2.8.1 two calls on one
# session signed each other out. It also means a broken session gets exactly one re-login.
lock = threading.Lock()
_login_after = 0.0  # monotonic time before which no new login is attempted


def prepare_dir() -> None:
    """Clear group/other access on the session folder (Kubernetes fsGroup adds it); pass-cli 2.4+ refuses it."""
    sess = SESSION_DIR / ".session"
    try:
        st = sess.lstat()
    except FileNotFoundError:
        return  # pass-cli creates it 0700 itself
    if stat.S_ISDIR(st.st_mode) and st.st_mode & 0o077:  # lstat: never follows a symlink
        mode = stat.S_IMODE(st.st_mode)
        log.warning("%s is mode %o (group/other access, typically fsGroup on a volume); "
                    "tightening to %o — pass-cli 2.4+ refuses it otherwise", sess, mode, mode & ~0o077)
        os.chmod(sess, mode & ~0o077)


def login() -> str | None:
    """Log in fresh with the PAT. Caller holds `lock`. Returns None on success, else why it failed."""
    global _login_after
    wait = _login_after - time.monotonic()
    if wait > 0:
        return f"previous login failed, next attempt in {wait:.0f}s"
    try:
        passcli.run(["logout", "--force"])
    except CliError:
        pass  # nothing to log out of
    try:
        passcli.run(["login"])
        passcli.run(["info"])
    except CliError as e:
        _login_after = time.monotonic() + LOGIN_BACKOFF
        return e.detail
    _login_after = 0.0
    return None
