"""Optional probe commitments for build frontends.

This subpackage is fully optional: :mod:`pyproject_hooks` never imports it, so
frontends that do not use probe commitments take on no extra behaviour.

See :class:`~pyproject_hooks._probe.commitment.ProbeCommitment` for details.
"""

from ._resources import _probe_script_path
from .commitment import (
    ProbeCommitment,
    ProbeCommitmentError,
    probe_backend,
)

__all__ = [
    "ProbeCommitment",
    "ProbeCommitmentError",
    "probe_backend",
    "_probe_script_path",
]
