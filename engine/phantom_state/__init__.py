"""PHANTOM STATE — find the security states a system should never reach.

PHANTOM STATE builds a state model of a system (identities, roles, sessions,
services, resources and the way requests flow between them), explores every
state the system can reach and reports the *phantom states*: reachable states
that violate a security invariant even though no single component misbehaves.
"""

__version__ = "1.0.0"

from .errors import LimitExceeded, ModelError, PhantomError  # noqa: E402
from .model import load_model  # noqa: E402
from .scan import ScanOptions, run_scan  # noqa: E402

__all__ = ["LimitExceeded", "ModelError", "PhantomError", "ScanOptions", "__version__", "load_model", "run_scan"]
