"""Statistical validation engine for Pramana-Break.

The helpers in this module operate on the locked kernel contracts
(:class:`kernel.schema.TrialOutcome` and
:class:`kernel.schema.ReproducibilityBundle`) and use only the Python standard
library so bootstrap results are reproducible across platforms.
"""

from __future__ import annotations

import math
import random
from collections.abc import Sequence
from typing import Any

from kernel.schema import CALIBRATION_PAYOFF, ReproducibilityBundle, TrialOutcome, Verdict


def _validate_positive_int(value: int, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{name} must be an integer")
    if value < 1:
        raise ValueError(f"{name} must be >= 1")
    return value


def _failure_rate(trials: Sequence[TrialOutcome]) -> float:
    """Return the observed non-VERIFIED fraction, or 0.0 for no trials."""

    if not trials:
        return 0.0
    failures = sum(1 for trial in trials if trial.verdict is not Verdict.VERIFIED)
    return failures / len(trials)


def fail_at_k(trials: Sequence[TrialOutcome], k: int) -> float:
    """Estimate the probability that at least one of ``k`` trials fails.

    A trial fails when its verdict is anything other than ``VERIFIED``. The
    observed per-trial failure rate ``p`` is combined with the independence
    estimate ``1 - (1 - p) ** k``. ``k`` must be a positive integer. An empty
    sequence has no observed failures and returns ``0.0``, matching
    :attr:`kernel.schema.ReproducibilityBundle.fail_at_k`.
    """

    k = _validate_positive_int(k, "k")
    rate = _failure_rate(trials)
    if rate == 0.0:
        return 0.0
    if rate == 1.0:
        return 1.0
    estimate = 1.0 - (1.0 - rate) ** k
    return min(1.0, max(0.0, estimate))


def _percentile(sorted_values: Sequence[float], quantile: float) -> float:
    if len(sorted_values) == 1:
        return float(sorted_values[0])
    position = (len(sorted_values) - 1) * quantile
    lower = math.floor(position)
    upper = math.ceil(position)
    if lower == upper:
        return float(sorted_values[lower])
    weight = position - lower
    return float(
        sorted_values[lower] * (1.0 - weight) + sorted_values[upper] * weight
    )


def bootstrap_mean_ci(
    values: Sequence[float],
    *,
    confidence: float = 0.95,
    n_resamples: int = 2000,
    seed: int = 0,
) -> tuple[float, float]:
    """Return a percentile bootstrap confidence interval for the mean.

    Resamples of the same size as ``values`` are drawn with replacement using
    ``random.Random(seed)``. ``confidence`` must lie strictly between 0 and 1.
    Empty, non-finite, or non-numeric samples raise ``ValueError``/``TypeError``
    because an interval cannot be estimated without observations.
    """

    if (
        isinstance(confidence, bool)
        or not isinstance(confidence, (int, float))
        or not math.isfinite(float(confidence))
        or not 0.0 < float(confidence) < 1.0
    ):
        raise ValueError("confidence must be a finite number strictly between 0 and 1")
    n_resamples = _validate_positive_int(n_resamples, "n_resamples")
    if isinstance(seed, bool) or not isinstance(seed, int):
        raise TypeError("seed must be an integer")

    sample: list[float] = []
    for index, value in enumerate(values):
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise TypeError(f"values[{index}] must be numeric")
        numeric = float(value)
        if not math.isfinite(numeric):
            raise ValueError(f"values[{index}] must be finite")
        sample.append(numeric)
    if not sample:
        raise ValueError("bootstrap_mean_ci requires at least one value")

    size = len(sample)
    rng = random.Random(seed)
    means: list[float] = []
    for _ in range(n_resamples):
        resample = rng.choices(sample, k=size)
        means.append(sum(resample) / size)
    means.sort()

    alpha = 1.0 - float(confidence)
    lower = _percentile(means, alpha / 2.0)
    upper = _percentile(means, 1.0 - alpha / 2.0)
    return (lower, upper)


def calibration_summary(
    bundles: Sequence[ReproducibilityBundle],
) -> dict[str, Any]:
    """Aggregate calibration score, fail@k, and cost ratio across ``bundles``.

    ``calibration_score`` is the pooled mean payoff over all scorable trials
    (trials whose verdict has a non-``None`` calibration payoff). Bundles with
    no scorable trials contribute no calibration observations.
    """

    verdict_counts = {verdict.value: 0 for verdict in Verdict}
    all_trials: list[TrialOutcome] = []
    scorable_payoffs: list[float] = []
    for bundle in bundles:
        if not isinstance(bundle, ReproducibilityBundle):
            raise TypeError("bundles must contain ReproducibilityBundle instances")
        for trial in bundle.trials:
            all_trials.append(trial)
            verdict_counts[trial.verdict.value] += 1
            payoff = CALIBRATION_PAYOFF[trial.verdict]
            if payoff is not None:
                scorable_payoffs.append(payoff)

    n_bundles = len(bundles)
    n_trials = len(all_trials)
    total_generation = sum(bundle.total_generation_cost_usd for bundle in bundles)
    total_verification = sum(bundle.total_verification_cost_usd for bundle in bundles)
    if total_generation <= 0.0:
        cost_ratio = 0.0 if total_verification <= 0.0 else math.inf
    else:
        cost_ratio = total_verification / total_generation

    bundle_fail_rates = [bundle.fail_at_k for bundle in bundles]
    bundle_scores = [bundle.calibration_score for bundle in bundles]
    return {
        "n_bundles": n_bundles,
        "n_trials": n_trials,
        "n_scorable_trials": len(scorable_payoffs),
        "verdict_counts": verdict_counts,
        "calibration_score": (
            sum(scorable_payoffs) / len(scorable_payoffs) if scorable_payoffs else 0.0
        ),
        "mean_bundle_calibration_score": (
            sum(bundle_scores) / n_bundles if n_bundles else 0.0
        ),
        "fail_at_k": _failure_rate(all_trials),
        "mean_bundle_fail_at_k": (
            sum(bundle_fail_rates) / n_bundles if n_bundles else 0.0
        ),
        "total_generation_cost_usd": total_generation,
        "total_verification_cost_usd": total_verification,
        "cost_ratio": cost_ratio,
        "n_abstentions": verdict_counts[Verdict.CALIBRATED_ABSTENTION.value],
        "n_human_review": verdict_counts[Verdict.HUMAN_REVIEW_REQUIRED.value],
        "insufficient_data": n_bundles == 0 or n_trials == 0,
    }
