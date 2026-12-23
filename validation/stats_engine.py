"""Statistical validation engine (owner: ``part3-agent-stats``) — typed stub.

Bootstrap confidence intervals, fail@k estimators, and calibration summaries over
:class:`kernel.schema.ReproducibilityBundle` records.
"""

from __future__ import annotations

from collections.abc import Sequence

from kernel.schema import ReproducibilityBundle, TrialOutcome


def fail_at_k(trials: Sequence[TrialOutcome], k: int) -> float:
    """Estimate the probability that at least one of ``k`` trials fails."""
    raise NotImplementedError("validation.stats_engine.fail_at_k is owned by part3-agent-stats")


def bootstrap_mean_ci(
    values: Sequence[float],
    *,
    confidence: float = 0.95,
    n_resamples: int = 2000,
    seed: int = 0,
) -> tuple[float, float]:
    """Return a percentile bootstrap confidence interval for the mean of ``values``."""
    raise NotImplementedError(
        "validation.stats_engine.bootstrap_mean_ci is owned by part3-agent-stats"
    )


def calibration_summary(
    bundles: Sequence[ReproducibilityBundle],
) -> dict[str, float]:
    """Aggregate calibration score, fail@k, and cost ratio across ``bundles``."""
    raise NotImplementedError(
        "validation.stats_engine.calibration_summary is owned by part3-agent-stats"
    )
