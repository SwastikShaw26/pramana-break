"""Statistical validation engine (owner: ``part3-agent-stats``).

Reads sealed :class:`~kernel.schema.ReproducibilityBundle` JSON files and computes:

* fail@k and percentile bootstrap confidence intervals;
* paired McNemar tests (exact or chi-square) for binary pass/fail outcomes;
* Stuart-Maxwell tests for paired multi-category verdicts;
* aggregate calibration/cost summaries and a strict ``< 30%`` verification-cost
  budget check.
"""

from __future__ import annotations

import math
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path

import numpy as np
from scipy.stats import binomtest, chi2

from kernel.schema import ReproducibilityBundle, TrialOutcome, Verdict

# ---------------------------------------------------------------------------
# Basic estimators
# ---------------------------------------------------------------------------


def fail_at_k(trials: Sequence[TrialOutcome], k: int) -> float:
    """Estimate the probability that at least one of ``k`` trials fails.

    Uses the empirical per-trial failure rate across ``trials`` and assumes
    independent trials: ``1 - (1 - p_fail) ** k``. An empty trial sequence has
    an estimated failure probability of ``0.0``.
    """

    if k < 1:
        raise ValueError("k must be >= 1")
    if not trials:
        return 0.0
    failures = sum(1 for trial in trials if trial.verdict is not Verdict.VERIFIED)
    p_fail = failures / len(trials)
    return float(1.0 - (1.0 - p_fail) ** k)


def bootstrap_mean_ci(
    values: Sequence[float],
    *,
    confidence: float = 0.95,
    n_resamples: int = 2000,
    seed: int = 0,
) -> tuple[float, float]:
    """Return a deterministic percentile bootstrap CI for the mean of ``values``."""

    if not values:
        raise ValueError("values must not be empty")
    if not 0.0 < confidence < 1.0:
        raise ValueError("confidence must be between 0 and 1")
    if n_resamples < 1:
        raise ValueError("n_resamples must be >= 1")
    array = np.asarray(values, dtype=float)
    rng = np.random.default_rng(seed)
    indices = rng.integers(0, len(array), size=(n_resamples, len(array)))
    means = array[indices].mean(axis=1)
    alpha = (1.0 - confidence) / 2.0
    lower, upper = np.quantile(means, [alpha, 1.0 - alpha])
    return float(lower), float(upper)


@dataclass(frozen=True)
class CostRatioResult:
    """Aggregate verification/generation cost ratio across bundles."""

    total_generation_cost_usd: float
    total_verification_cost_usd: float
    ratio: float
    budget: float
    within_budget: bool
    n_bundles: int


def _aggregate_cost_ratio(bundles: Sequence[ReproducibilityBundle]) -> tuple[float, float, float]:
    generation = float(sum(bundle.total_generation_cost_usd for bundle in bundles))
    verification = float(sum(bundle.total_verification_cost_usd for bundle in bundles))
    if generation <= 0.0:
        ratio = 0.0 if verification <= 0.0 else math.inf
    else:
        ratio = verification / generation
    return generation, verification, ratio


def cost_ratio_check(
    bundles: Sequence[ReproducibilityBundle],
    *,
    budget: float = 0.30,
) -> CostRatioResult:
    """Check that aggregate verification cost is strictly below ``budget``."""

    if budget <= 0.0:
        raise ValueError("budget must be > 0")
    generation, verification, ratio = _aggregate_cost_ratio(bundles)
    within_budget = bool(bundles) and math.isfinite(ratio) and ratio < budget
    return CostRatioResult(
        total_generation_cost_usd=generation,
        total_verification_cost_usd=verification,
        ratio=ratio,
        budget=budget,
        within_budget=within_budget,
        n_bundles=len(bundles),
    )


def calibration_summary(
    bundles: Sequence[ReproducibilityBundle],
) -> dict[str, float]:
    """Aggregate calibration score, fail@k, and cost ratio across ``bundles``."""

    n_bundles = len(bundles)
    n_trials = sum(len(bundle.trials) for bundle in bundles)
    if n_bundles == 0:
        return {
            "n_bundles": 0.0,
            "n_trials": 0.0,
            "mean_calibration_score": 0.0,
            "mean_fail_at_k": 0.0,
            "total_generation_cost_usd": 0.0,
            "total_verification_cost_usd": 0.0,
            "cost_ratio": 0.0,
        }
    generation, verification, ratio = _aggregate_cost_ratio(bundles)
    return {
        "n_bundles": float(n_bundles),
        "n_trials": float(n_trials),
        "mean_calibration_score": float(
            sum(bundle.calibration_score for bundle in bundles) / n_bundles
        ),
        "mean_fail_at_k": float(
            sum(bundle.fail_at_k for bundle in bundles) / n_bundles
        ),
        "total_generation_cost_usd": generation,
        "total_verification_cost_usd": verification,
        "cost_ratio": ratio,
    }


# ---------------------------------------------------------------------------
# Paired McNemar test
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class McNemarResult:
    """Result of a paired McNemar test on binary outcomes."""

    both_pass: int
    a_pass_b_fail: int
    a_fail_b_pass: int
    both_fail: int
    statistic: float
    p_value: float
    method: str
    n_pairs: int
    correction: bool


def mcnemar_test(
    a: Sequence[bool],
    b: Sequence[bool],
    *,
    exact: bool | None = None,
    correction: bool = True,
) -> McNemarResult:
    """Run a paired McNemar test comparing binary outcomes ``a`` and ``b``.

    ``b``/``c`` discordant counts are ``a_pass_b_fail``/``a_fail_b_pass``. By
    default the exact two-sided binomial test is used when there are at most 25
    discordant pairs; otherwise the chi-square approximation is used.
    ``correction`` applies Yates' continuity correction to the chi-square form.
    """

    if len(a) != len(b):
        raise ValueError("paired sequences must have the same length")
    if not a:
        raise ValueError("paired sequences must not be empty")
    both_pass = both_fail = a_pass_b_fail = a_fail_b_pass = 0
    for left, right in zip(a, b, strict=True):
        left_b = bool(left)
        right_b = bool(right)
        if left_b and right_b:
            both_pass += 1
        elif left_b and not right_b:
            a_pass_b_fail += 1
        elif not left_b and right_b:
            a_fail_b_pass += 1
        else:
            both_fail += 1

    discordant = a_pass_b_fail + a_fail_b_pass
    use_exact = discordant <= 25 if exact is None else exact
    if discordant == 0:
        method = "exact" if use_exact else ("chi2_continuity" if correction else "chi2")
        return McNemarResult(
            both_pass=both_pass,
            a_pass_b_fail=a_pass_b_fail,
            a_fail_b_pass=a_fail_b_pass,
            both_fail=both_fail,
            statistic=0.0,
            p_value=1.0,
            method=method,
            n_pairs=len(a),
            correction=bool(correction) if not use_exact else False,
        )

    if use_exact:
        p_value = float(
            binomtest(a_pass_b_fail, discordant, 0.5, alternative="two-sided").pvalue
        )
        return McNemarResult(
            both_pass=both_pass,
            a_pass_b_fail=a_pass_b_fail,
            a_fail_b_pass=a_fail_b_pass,
            both_fail=both_fail,
            statistic=float(discordant),
            p_value=p_value,
            method="exact",
            n_pairs=len(a),
            correction=False,
        )

    difference = abs(a_pass_b_fail - a_fail_b_pass)
    if correction:
        adjusted = max(difference - 1.0, 0.0)
        statistic = adjusted * adjusted / discordant
        method = "chi2_continuity"
    else:
        statistic = difference * difference / discordant
        method = "chi2"
    p_value = float(chi2.sf(statistic, 1))
    return McNemarResult(
        both_pass=both_pass,
        a_pass_b_fail=a_pass_b_fail,
        a_fail_b_pass=a_fail_b_pass,
        both_fail=both_fail,
        statistic=float(statistic),
        p_value=p_value,
        method=method,
        n_pairs=len(a),
        correction=bool(correction),
    )


# ---------------------------------------------------------------------------
# Stuart-Maxwell test
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class StuartMaxwellResult:
    """Result of a Stuart-Maxwell test for paired categorical outcomes."""

    statistic: float
    p_value: float
    df: int
    n_pairs: int
    categories: tuple[str, ...]
    table: tuple[tuple[int, ...], ...]
    marginal_differences: tuple[int, ...]


def stuart_maxwell_test(
    a: Sequence[str],
    b: Sequence[str],
    *,
    categories: Sequence[str] | None = None,
) -> StuartMaxwellResult:
    """Run the Stuart-Maxwell test of marginal homogeneity on paired categories."""

    if len(a) != len(b):
        raise ValueError("paired sequences must have the same length")
    if not a:
        raise ValueError("paired sequences must not be empty")
    a_values = [str(value) for value in a]
    b_values = [str(value) for value in b]
    if categories is None:
        category_list = sorted(set(a_values) | set(b_values))
    else:
        category_list = [str(value) for value in categories]
        if len(set(category_list)) != len(category_list):
            raise ValueError("categories must be unique")
        unknown = (set(a_values) | set(b_values)) - set(category_list)
        if unknown:
            raise ValueError(f"categories missing observed labels: {sorted(unknown)}")
    if len(category_list) < 2:
        raise ValueError("Stuart-Maxwell requires at least two categories")

    index = {label: position for position, label in enumerate(category_list)}
    k = len(category_list)
    matrix = [[0 for _ in range(k)] for _ in range(k)]
    for left, right in zip(a_values, b_values, strict=True):
        matrix[index[left]][index[right]] += 1

    row_totals = [sum(row) for row in matrix]
    col_totals = [sum(matrix[row][col] for row in range(k)) for col in range(k)]
    differences = [row_totals[i] - col_totals[i] for i in range(k)]
    df = k - 1
    reduced_d = np.asarray(differences[:df], dtype=float)

    if not np.any(reduced_d):
        statistic = 0.0
        p_value = 1.0
    else:
        covariance = np.zeros((df, df), dtype=float)
        for i in range(df):
            for j in range(df):
                if i == j:
                    covariance[i, i] = float(
                        row_totals[i] + col_totals[i] - 2 * matrix[i][i]
                    )
                else:
                    covariance[i, j] = float(-(matrix[i][j] + matrix[j][i]))
        if np.linalg.matrix_rank(covariance) < df:
            raise ValueError("singular covariance matrix in Stuart-Maxwell test")
        statistic = float(reduced_d @ np.linalg.solve(covariance, reduced_d))
        statistic = max(statistic, 0.0)
        p_value = float(chi2.sf(statistic, df))

    return StuartMaxwellResult(
        statistic=statistic,
        p_value=p_value,
        df=df,
        n_pairs=len(a_values),
        categories=tuple(category_list),
        table=tuple(tuple(row) for row in matrix),
        marginal_differences=tuple(differences),
    )


# ---------------------------------------------------------------------------
# Bundle loading and pairwise bundle tests
# ---------------------------------------------------------------------------


def load_bundles(bundles_dir: str | Path = Path("bundles")) -> list[ReproducibilityBundle]:
    """Load all ``*.json`` proof packs from ``bundles_dir`` in sorted filename order."""

    directory = Path(bundles_dir)
    if not directory.is_dir():
        raise FileNotFoundError(f"bundle directory not found: {directory}")
    return [
        ReproducibilityBundle.model_validate_json(path.read_text(encoding="utf-8"))
        for path in sorted(directory.glob("*.json"))
    ]


def _pair_bundles(
    bundles: Sequence[ReproducibilityBundle],
    model_a: str,
    model_b: str,
) -> list[tuple[ReproducibilityBundle, ReproducibilityBundle]]:
    if model_a == model_b:
        raise ValueError("duplicate model comparison: models must be distinct")
    by_model: dict[str, dict[str, ReproducibilityBundle]] = {model_a: {}, model_b: {}}
    for bundle in bundles:
        if bundle.model_id not in by_model:
            continue
        existing = by_model[bundle.model_id].get(bundle.task_id)
        if existing is not None:
            raise ValueError(
                f"duplicate bundle for task {bundle.task_id!r} "
                f"and model {bundle.model_id!r}"
            )
        by_model[bundle.model_id][bundle.task_id] = bundle
    common_tasks = sorted(set(by_model[model_a]) & set(by_model[model_b]))
    if not common_tasks:
        raise ValueError(
            f"no paired bundles for models {model_a!r} and {model_b!r}"
        )
    return [
        (by_model[model_a][task_id], by_model[model_b][task_id])
        for task_id in common_tasks
    ]


def _default_success(bundle: ReproducibilityBundle) -> bool:
    return bundle.fail_at_k == 0.0


def mcnemar_from_bundles(
    bundles: Sequence[ReproducibilityBundle],
    model_a: str,
    model_b: str,
    *,
    success_predicate: Callable[[ReproducibilityBundle], bool] | None = None,
    exact: bool | None = None,
    correction: bool = True,
) -> McNemarResult:
    """Run a paired McNemar test over same-task bundles from two models.

    By default a task is a pass when every stored trial is ``VERIFIED``
    (``bundle.fail_at_k == 0``). Override ``success_predicate`` for other
    definitions. Tasks missing from either model are excluded from the pair set.
    """

    predicate = success_predicate or _default_success
    pairs = _pair_bundles(bundles, model_a, model_b)
    outcomes_a = [bool(predicate(left)) for left, _ in pairs]
    outcomes_b = [bool(predicate(right)) for _, right in pairs]
    return mcnemar_test(outcomes_a, outcomes_b, exact=exact, correction=correction)


def _bundle_majority_label(bundle: ReproducibilityBundle) -> str:
    verdict = bundle.majority_verdict
    if verdict is None:
        raise ValueError(f"bundle {bundle.bundle_id!r} has no trials")
    return verdict.value


def stuart_maxwell_from_bundles(
    bundles: Sequence[ReproducibilityBundle],
    model_a: str,
    model_b: str,
    *,
    categories: Sequence[str] | None = None,
) -> StuartMaxwellResult:
    """Run a paired Stuart-Maxwell test over majority verdicts of two models."""

    pairs = _pair_bundles(bundles, model_a, model_b)
    labels_a = [_bundle_majority_label(left) for left, _ in pairs]
    labels_b = [_bundle_majority_label(right) for _, right in pairs]
    return stuart_maxwell_test(labels_a, labels_b, categories=categories)


__all__ = [
    "CostRatioResult",
    "McNemarResult",
    "StuartMaxwellResult",
    "bootstrap_mean_ci",
    "calibration_summary",
    "cost_ratio_check",
    "fail_at_k",
    "load_bundles",
    "mcnemar_from_bundles",
    "mcnemar_test",
    "stuart_maxwell_from_bundles",
    "stuart_maxwell_test",
]
