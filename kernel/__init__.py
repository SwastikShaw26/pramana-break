"""Pramana-Break verification kernel.

Public contract lives in :mod:`kernel.schema` (locked). The remaining modules provide
PII masking and bundle signing (:mod:`kernel.signer`), the OpenRouter client
(:mod:`kernel.llm_client`), and deterministic trial orchestration
(:mod:`kernel.runner`).
"""

from kernel.schema import (
    CALIBRATION_PAYOFF,
    ReproducibilityBundle,
    TrialOutcome,
    Verdict,
    WitnessEvidence,
)

__all__ = [
    "CALIBRATION_PAYOFF",
    "ReproducibilityBundle",
    "TrialOutcome",
    "Verdict",
    "WitnessEvidence",
]
