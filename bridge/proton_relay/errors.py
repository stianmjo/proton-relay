"""pass-cli failures, and the HTTP answer each one gets."""

import logging
import re

from fastapi import HTTPException

from .config import VAULT

log = logging.getLogger(__name__)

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

    @property
    def broken_session(self) -> bool:
        """Whether a fresh login may fix it: anything but a timeout or a missing vault."""
        return not self.timed_out and VAULT_MISSING not in self.detail


def http_error(e: CliError) -> HTTPException:
    if e.timed_out:
        return HTTPException(504, "pass-cli timed out")
    if VAULT_MISSING in e.detail:
        log.error("Vault %r not found — check PROTON_PASS_VAULT", VAULT)
        return HTTPException(500, "Configured vault not found")
    return HTTPException(502, "pass-cli error")
