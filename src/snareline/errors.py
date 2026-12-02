"""Exception types raised by Snareline."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:  # pragma: no cover
    from .alerts import Alert


class SnarelineError(Exception):
    """Base class for all Snareline errors."""


class ConfigError(SnarelineError):
    """The state directory or configuration is missing or invalid."""


class LedgerError(SnarelineError):
    """The ledger could not be written or read."""


class SnareTriggered(SnarelineError):
    """Raised in ``block`` mode when an action touches a decoy.

    The offending action is *not* executed. The alert has already been
    recorded in the ledger and delivered to every configured sink.
    """

    def __init__(self, alert: Alert) -> None:
        self.alert = alert
        super().__init__(f"blocked: {alert.title}")
