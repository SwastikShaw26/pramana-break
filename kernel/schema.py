"""Shared, LOCKED kernel contract for Pramana-Break.

Changes to this file require a dedicated PR approved by all three team owners (see
CONTRIBUTING.md). Everything else in the repository depends on these types.
"""

from __future__ import annotations

import math
from collections import Counter
from datetime import datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


class Verdict(StrEnum):
    """Outcome of a single verification trial."""

    VERIFIED = "VERIFIED"
    FALSIFIED = "FALSIFIED"
    CALIBRATED_ABSTENTION = "CALIBRATED_ABSTENTION"
    HUMAN_REVIEW_REQUIRED = "HUMAN_REVIEW_REQUIRED"


#: Calibration payoff per verdict. ``None`` (human review) is excluded from scoring.
CALIBRATION_PAYOFF: dict[Verdict, float | None] = {
    Verdict.VERIFIED: 1.0,
    Verdict.CALIBRATED_ABSTENTION: 0.25,
    Verdict.FALSIFIED: -2.0,
    Verdict.HUMAN_REVIEW_REQUIRED: None,
}


class WitnessEvidence(BaseModel):
    """Deterministic evidence produced by a witness for a single trial.

    ``deterministic_tier`` follows the evidence-strength ladder:
    0 = unverified / heuristic, 1 = static check, 2 = isolated execution or formal
    check, 3 = bit-for-bit reproducible proof (e.g. counterexample re-run).
    """

    model_config = ConfigDict(extra="forbid")

    witness_type: str = Field(min_length=1)
    deterministic_tier: int = Field(ge=0, le=3)
    payload: dict[str, Any] = Field(default_factory=dict)
    repro_command: str | None = None


class TrialOutcome(BaseModel):
    """Result of one trial (one seed) of a module against a task."""

    model_config = ConfigDict(extra="forbid")

    trial_index: int = Field(ge=0)
    seed: int
    verdict: Verdict
    witness: WitnessEvidence | None = None
    verification_cost_usd: float = Field(default=0.0, ge=0.0)
    generation_cost_usd: float = Field(default=0.0, ge=0.0)

    @model_validator(mode="after")
    def _falsified_requires_witness(self) -> TrialOutcome:
        if self.verdict is Verdict.FALSIFIED and self.witness is None:
            raise ValueError("FALSIFIED verdict requires witness evidence")
        return self


class ReproducibilityBundle(BaseModel):
    """Signed, reproducible record of all trials for one task."""

    model_config = ConfigDict(extra="forbid")

    bundle_id: str = Field(min_length=1)
    task_id: str = Field(min_length=1)
    template_id: str = Field(min_length=1)
    module: str = Field(min_length=1)
    model_id: str = Field(min_length=1)
    timestamp_utc: datetime
    ntp_source: str = "time.nplindia.org"
    prompt_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    trials: list[TrialOutcome] = Field(default_factory=list)
    signature_hex: str | None = None

    @field_validator("timestamp_utc")
    @classmethod
    def _require_timezone_aware(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("timestamp_utc must be timezone-aware (use UTC)")
        return value

    @property
    def fail_at_k(self) -> float:
        """Empirical failure rate across the k stored trials.

        A trial counts as a failure when its verdict is anything other than
        ``VERIFIED`` (``FALSIFIED``, ``CALIBRATED_ABSTENTION``, or
        ``HUMAN_REVIEW_REQUIRED``). Returns ``0.0`` for an empty bundle.
        """

        if not self.trials:
            return 0.0
        failures = sum(1 for trial in self.trials if trial.verdict is not Verdict.VERIFIED)
        return failures / len(self.trials)

    @property
    def majority_verdict(self) -> Verdict | None:
        """Most frequent verdict, or ``None`` when there are no trials.

        Ties are broken deterministically by :class:`Verdict` declaration order.
        """

        if not self.trials:
            return None
        counts = Counter(trial.verdict for trial in self.trials)
        highest = max(counts.values())
        for verdict in Verdict:
            if counts.get(verdict, 0) == highest:
                return verdict
        return None  # pragma: no cover - unreachable when trials is non-empty

    @property
    def calibration_score(self) -> float:
        """Mean calibration payoff over scorable trials.

        ``HUMAN_REVIEW_REQUIRED`` has a payoff of ``None`` and is excluded from both
        numerator and denominator. Returns ``0.0`` when no trial is scorable.
        """

        payoffs = [
            payoff
            for trial in self.trials
            if (payoff := CALIBRATION_PAYOFF[trial.verdict]) is not None
        ]
        if not payoffs:
            return 0.0
        return sum(payoffs) / len(payoffs)

    @property
    def total_generation_cost_usd(self) -> float:
        """Sum of generation cost across all trials."""
        return sum(trial.generation_cost_usd for trial in self.trials)

    @property
    def total_verification_cost_usd(self) -> float:
        """Sum of verification cost across all trials."""
        return sum(trial.verification_cost_usd for trial in self.trials)

    @property
    def cost_ratio(self) -> float:
        """Verification cost divided by generation cost.

        Returns ``0.0`` when both totals are zero and ``math.inf`` when verification
        cost is positive but generation cost is zero.
        """

        generation = self.total_generation_cost_usd
        verification = self.total_verification_cost_usd
        if generation <= 0.0:
            return 0.0 if verification <= 0.0 else math.inf
        return verification / generation
