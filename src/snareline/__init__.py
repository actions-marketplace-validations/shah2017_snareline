"""Snareline: intrusion detection for AI agents.

Plant decoys an honest agent never touches, record every action in a signed
tamper-evident ledger, and raise an alert, with the suspected trigger, the
moment a hijacked agent takes the bait.
"""

from ._version import __version__
from .alerts import Alert, MemorySink
from .config import Config, State
from .decoys import Decoy, DecoyRegistry
from .detect import Detector
from .errors import ConfigError, LedgerError, SnarelineError, SnareTriggered
from .monitor import Monitor, Session

__all__ = [
    "__version__",
    "Alert",
    "Config",
    "ConfigError",
    "Decoy",
    "DecoyRegistry",
    "Detector",
    "LedgerError",
    "MemorySink",
    "Monitor",
    "Session",
    "SnarelineError",
    "SnareTriggered",
    "State",
]
