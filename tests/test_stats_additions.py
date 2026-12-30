"""Tests for additive statistics helpers (McNemar, Stuart-Maxwell, costs, loading)."""

from __future__ import annotations

import math
from datetime import UTC, datetime
from pathlib import Path

import pytest
from scipy.stats import chi2

from kernel.schema import ReproducibilityBundle, TrialOutcome, Verdict, WitnessEvidence
from kernel.signer import generate_keypair, sign_bundle
from validation import stats_engine as stats

TIMESTAMP = datetime(2026, 12, 29, 12, 0, tzinfo=UTC)
PROMPT_SHA = "a" * 64


def _trial(
    index: int,
    verdict: Verdict,
    *,
    generation: float = 0.01,
    verification: float = 0.002,
) -> TrialOutcome:
    witness = None
    if verdict is Verdict.FALSIFIED:
        witness = WitnessEvidence(
            witness_type="test_witness",
            deterministic_tier=2,
            payload={"trial": index},
        )
    return TrialOutcome(
        trial_index=index,
        seed=index,
        verdict=verdict,
        witness=witness,
        generation_cost_usd=generation,
        verification_cost_usd=verification,
    )


def _bundle(
    *,
    task_id: str,
    model_id: str,
    verdicts: list[Verdict],
    generation: float = 0.01,
    verification: float = 0.002,
    bundle_id: str | None = None,
) -> ReproducibilityBundle:
    return ReproducibilityBundle(
        bundle_id=bundle_id or f"{task_id}-{model_id}",
        task_id=task_id,
        template_id=f"tpl-{task_id}",
        module="agent_chaos",
        model_id=model_id,
        timestamp_utc=TIMESTAMP,
        prompt_sha256=PROMPT_SHA,
        trials=[
            _trial(index, verdict, generation=generation, verification=verification)
            for index, verdict in enumerate(verdicts)
        ],
    )


def test_cost_ratio_check_enforces_strict_budget_and_validates() -> None:
    within = [_bundle(task_id="T1", model_id="m", verdicts=[Verdict.VERIFIED])]
    result = stats.cost_ratio_check(within)
    assert result.ratio == pytest.approx(0.2)
    assert result.budget == pytest.approx(0.30)
    assert result.within_budget is True

    exact_budget = [
        _bundle(
            task_id="T2",
            model_id="m",
            verdicts=[Verdict.VERIFIED],
            generation=1.0,
            verification=0.30,
        )
    ]
    exact_result = stats.cost_ratio_check(exact_budget)
    assert exact_result.ratio == pytest.approx(0.30)
    assert exact_result.within_budget is False

    zero_generation = [
        _bundle(
            task_id="T3",
            model_id="m",
            verdicts=[Verdict.VERIFIED],
            generation=0.0,
            verification=0.1,
        )
    ]
    zero_result = stats.cost_ratio_check(zero_generation)
    assert math.isinf(zero_result.ratio)
    assert zero_result.within_budget is False

    empty = stats.cost_ratio_check([])
    assert empty.ratio == 0.0
    assert empty.within_budget is False

    for bad_budget in (0.0, -0.1, math.nan, math.inf):
        with pytest.raises(ValueError, match="budget"):
            stats.cost_ratio_check(within, budget=bad_budget)
    for bad_budget_type in (True, "0.3", None):
        with pytest.raises(TypeError, match="budget"):
            stats.cost_ratio_check(within, budget=bad_budget_type)  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="ReproducibilityBundle"):
        stats.cost_ratio_check([object()])  # type: ignore[list-item]


def test_mcnemar_chi_square_with_and_without_continuity() -> None:
    a = [True] * 10 + [False] * 2 + [True] * 3
    b = [False] * 10 + [True] * 2 + [True] * 3
    result = stats.mcnemar_test(a, b, exact=False, correction=True)
    expected_stat = (abs(10 - 2) - 1) ** 2 / (10 + 2)
    assert result.a_pass_b_fail == 10
    assert result.a_fail_b_pass == 2
    assert result.both_pass == 3
    assert result.both_fail == 0
    assert result.method == "chi2_continuity"
    assert result.statistic == pytest.approx(expected_stat)
    assert result.p_value == pytest.approx(float(chi2.sf(expected_stat, 1)))
    assert result.n_pairs == 15

    a2 = [True] * 10 + [False] * 2
    b2 = [False] * 10 + [True] * 2
    result2 = stats.mcnemar_test(a2, b2, exact=False, correction=False)
    assert result2.statistic == pytest.approx(64 / 12)
    assert result2.p_value == pytest.approx(float(chi2.sf(64 / 12, 1)))


def test_mcnemar_exact_and_no_discordance() -> None:
    result = stats.mcnemar_test([True] * 5, [False] * 5, exact=True)
    assert result.method == "exact"
    assert result.p_value == pytest.approx(0.0625)

    tied = stats.mcnemar_test([True, False], [True, False], exact=False)
    assert tied.statistic == 0.0
    assert tied.p_value == 1.0


def test_mcnemar_validates_inputs() -> None:
    with pytest.raises(ValueError, match="same length"):
        stats.mcnemar_test([True], [True, False])
    with pytest.raises(ValueError, match="must not be empty"):
        stats.mcnemar_test([], [])
    with pytest.raises(TypeError, match="booleans"):
        stats.mcnemar_test([1, 0], [True, False])  # type: ignore[list-item]
    with pytest.raises(TypeError, match="exact"):
        stats.mcnemar_test([True], [False], exact=1)  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="correction"):
        stats.mcnemar_test([True], [False], correction=1)  # type: ignore[arg-type]


def test_stuart_maxwell_hand_worked_and_identical_pairs() -> None:
    a = ["0"] * 10 + ["0"] * 2 + ["1"] * 4 + ["1"] * 3 + ["2"] * 1 + ["2"] * 5
    b = ["1"] * 10 + ["2"] * 2 + ["0"] * 4 + ["2"] * 3 + ["0"] * 1 + ["1"] * 5
    result = stats.stuart_maxwell_test(a, b, categories=["0", "1", "2"])
    expected_stat = 299 / 89
    assert result.table == ((0, 10, 2), (4, 0, 3), (1, 5, 0))
    assert result.marginal_differences == (7, -8, 1)
    assert result.df == 2
    assert result.n_pairs == 25
    assert result.statistic == pytest.approx(expected_stat)
    assert result.p_value == pytest.approx(math.exp(-expected_stat / 2))

    identical = stats.stuart_maxwell_test(["a", "b"], ["a", "b"])
    assert identical.statistic == 0.0
    assert identical.p_value == 1.0
    with pytest.raises(ValueError, match="at least two categories"):
        stats.stuart_maxwell_test(["a"], ["a"])
    with pytest.raises(ValueError, match="same length"):
        stats.stuart_maxwell_test(["a"], ["a", "b"])
    with pytest.raises(ValueError, match="must not be empty"):
        stats.stuart_maxwell_test([], [])
    with pytest.raises(ValueError, match="unique"):
        stats.stuart_maxwell_test(["a"], ["a"], categories=["a", "a"])
    with pytest.raises(ValueError, match="missing observed labels"):
        stats.stuart_maxwell_test(["a"], ["a"], categories=["b", "c"])


def test_pairwise_bundle_tests_and_errors() -> None:
    verdicts_a = [
        Verdict.VERIFIED,
        Verdict.VERIFIED,
        Verdict.CALIBRATED_ABSTENTION,
        Verdict.FALSIFIED,
    ]
    verdicts_b = [
        Verdict.VERIFIED,
        Verdict.FALSIFIED,
        Verdict.VERIFIED,
        Verdict.FALSIFIED,
    ]
    bundles: list[ReproducibilityBundle] = []
    for index, (va, vb) in enumerate(zip(verdicts_a, verdicts_b, strict=True), start=1):
        bundles.append(_bundle(task_id=f"T{index}", model_id="model-a", verdicts=[va]))
        bundles.append(_bundle(task_id=f"T{index}", model_id="model-b", verdicts=[vb]))

    mcnemar = stats.mcnemar_from_bundles(bundles, "model-a", "model-b", exact=True)
    assert mcnemar.both_pass == 1
    assert mcnemar.a_pass_b_fail == 1
    assert mcnemar.a_fail_b_pass == 1
    assert mcnemar.both_fail == 1
    assert mcnemar.p_value == pytest.approx(1.0)

    stuart = stats.stuart_maxwell_from_bundles(bundles, "model-a", "model-b")
    assert stuart.table == ((0, 0, 1), (0, 1, 0), (0, 1, 1))
    assert stuart.statistic == pytest.approx(2.0)
    assert stuart.p_value == pytest.approx(math.exp(-1.0))

    single = [_bundle(task_id="T1", model_id="m1", verdicts=[Verdict.VERIFIED])]
    with pytest.raises(ValueError, match="no paired"):
        stats.mcnemar_from_bundles(single, "m1", "m2")
    with pytest.raises(ValueError, match="distinct"):
        stats.stuart_maxwell_from_bundles(single, "m1", "m1")
    with pytest.raises(ValueError, match="duplicate"):
        stats.stuart_maxwell_from_bundles(
            single + [_bundle(task_id="T1", model_id="m1", verdicts=[Verdict.FALSIFIED])],
            "m1",
            "m2",
        )


def test_load_bundles_validates_and_ignores_non_json(tmp_path: Path) -> None:
    private_key, _ = generate_keypair()
    signed = sign_bundle(
        _bundle(
            task_id="T-LOAD",
            model_id="m1",
            verdicts=[Verdict.VERIFIED],
            bundle_id="bundle-load",
        ),
        private_key,
    )
    (tmp_path / "bundle-load.json").write_text(
        signed.model_dump_json(indent=2), encoding="utf-8"
    )
    (tmp_path / "ignored.txt").write_text("not a bundle", encoding="utf-8")
    (tmp_path / ".gitkeep").write_text("", encoding="utf-8")
    loaded = stats.load_bundles(tmp_path)
    assert loaded == [signed]
    with pytest.raises(FileNotFoundError):
        stats.load_bundles(tmp_path / "missing")
