"""Offline tests for Part 3's statistics engine and demo helpers."""

from __future__ import annotations

import json
import math
from datetime import UTC, datetime
from pathlib import Path

import pytest
from scipy.stats import chi2

from demo import app as demo_app
from kernel import runner
from kernel.schema import ReproducibilityBundle, TrialOutcome, Verdict, WitnessEvidence
from kernel.signer import (
    generate_keypair,
    public_key_to_pem,
    sign_bundle,
    verify_bundle,
)
from modules.agent_chaos import AgentChaosModule
from modules import agent_chaos as ac
from validation import stats_engine as stats

TIMESTAMP = datetime(2026, 12, 24, 12, 0, tzinfo=UTC)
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


def _signed(bundle: ReproducibilityBundle) -> tuple[ReproducibilityBundle, object]:
    private_key, public_key = generate_keypair()
    return sign_bundle(bundle, private_key), public_key


# ---------------------------------------------------------------------------
# Basic estimators and summary
# ---------------------------------------------------------------------------


def test_fail_at_k_matches_independent_union_probability() -> None:
    trials = [
        _trial(0, Verdict.VERIFIED),
        _trial(1, Verdict.FALSIFIED),
        _trial(2, Verdict.VERIFIED),
        _trial(3, Verdict.VERIFIED),
    ]
    # Empirical per-trial failure rate is 0.25; P(at least one failure in 2) = 7/16.
    assert stats.fail_at_k(trials, 2) == pytest.approx(7 / 16)
    assert stats.fail_at_k([], 2) == 0.0
    with pytest.raises(ValueError, match="k"):
        stats.fail_at_k(trials, 0)


def test_bootstrap_mean_ci_is_deterministic_and_validates_inputs() -> None:
    values = [1.0, 2.0, 3.0, 4.0]
    first = stats.bootstrap_mean_ci(values, confidence=0.9, n_resamples=300, seed=11)
    second = stats.bootstrap_mean_ci(values, confidence=0.9, n_resamples=300, seed=11)
    assert first == second
    assert 1.0 <= first[0] <= 2.5 <= first[1] <= 4.0

    with pytest.raises(ValueError):
        stats.bootstrap_mean_ci([], confidence=0.95)
    with pytest.raises(ValueError):
        stats.bootstrap_mean_ci(values, confidence=1.0)
    with pytest.raises(ValueError):
        stats.bootstrap_mean_ci(values, n_resamples=0)


def test_calibration_summary_hand_worked() -> None:
    bundles = [
        _bundle(
            task_id="T1",
            model_id="m1",
            verdicts=[Verdict.VERIFIED, Verdict.FALSIFIED],
            generation=0.01,
            verification=0.002,
        ),
        _bundle(
            task_id="T2",
            model_id="m1",
            verdicts=[Verdict.VERIFIED, Verdict.VERIFIED],
            generation=0.01,
            verification=0.002,
        ),
    ]

    summary = stats.calibration_summary(bundles)

    assert summary["n_bundles"] == 2
    assert summary["n_trials"] == 4
    assert summary["mean_calibration_score"] == pytest.approx(0.25)
    assert summary["mean_fail_at_k"] == pytest.approx(0.25)
    assert summary["total_generation_cost_usd"] == pytest.approx(0.04)
    assert summary["total_verification_cost_usd"] == pytest.approx(0.008)
    assert summary["cost_ratio"] == pytest.approx(0.2)


def test_cost_ratio_check_enforces_strict_under_30_percent_budget() -> None:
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


# ---------------------------------------------------------------------------
# Paired McNemar
# ---------------------------------------------------------------------------


def test_mcnemar_chi_square_with_continuity_matches_hand_worked_example() -> None:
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
    assert result.statistic == pytest.approx(49 / 12)
    assert result.p_value == pytest.approx(float(chi2.sf(expected_stat, 1)))
    assert result.n_pairs == 15


def test_mcnemar_without_continuity_matches_hand_worked_example() -> None:
    a = [True] * 10 + [False] * 2
    b = [False] * 10 + [True] * 2

    result = stats.mcnemar_test(a, b, exact=False, correction=False)

    assert result.statistic == pytest.approx(64 / 12)
    assert result.p_value == pytest.approx(float(chi2.sf(64 / 12, 1)))


def test_mcnemar_exact_test_matches_binomial_probability() -> None:
    a = [True] * 5
    b = [False] * 5

    result = stats.mcnemar_test(a, b, exact=True)

    assert result.method == "exact"
    assert result.a_pass_b_fail == 5
    assert result.a_fail_b_pass == 0
    assert result.p_value == pytest.approx(0.0625)
    assert result.n_pairs == 5


def test_mcnemar_validates_equal_length_and_handles_no_discordance() -> None:
    result = stats.mcnemar_test([True, False], [True, False], exact=False)
    assert result.statistic == 0.0
    assert result.p_value == 1.0

    with pytest.raises(ValueError, match="same length"):
        stats.mcnemar_test([True], [True, False])


# ---------------------------------------------------------------------------
# Stuart-Maxwell
# ---------------------------------------------------------------------------


def test_stuart_maxwell_matches_hand_worked_three_category_example() -> None:
    # Matrix N_ij = count(a=i, b=j):
    #   [[ 0, 10,  2],
    #    [ 4,  0,  3],
    #    [ 1,  5,  0]]
    a = ["0"] * 10 + ["0"] * 2 + ["1"] * 4 + ["1"] * 3 + ["2"] * 1 + ["2"] * 5
    b = ["1"] * 10 + ["2"] * 2 + ["0"] * 4 + ["2"] * 3 + ["0"] * 1 + ["1"] * 5

    result = stats.stuart_maxwell_test(a, b, categories=["0", "1", "2"])

    expected_stat = 299 / 89
    assert result.table == ((0, 10, 2), (4, 0, 3), (1, 5, 0))
    assert result.marginal_differences == (7, -8, 1)
    assert result.df == 2
    assert result.n_pairs == 25
    assert result.statistic == pytest.approx(expected_stat)
    # For chi-square with df=2, survival function is exp(-x / 2).
    assert result.p_value == pytest.approx(math.exp(-expected_stat / 2))


def test_stuart_maxwell_identical_pairs_returns_one() -> None:
    result = stats.stuart_maxwell_test(["a", "b"], ["a", "b"])
    assert result.statistic == 0.0
    assert result.p_value == 1.0
    with pytest.raises(ValueError, match="at least two categories"):
        stats.stuart_maxwell_test(["a"], ["a"])


# ---------------------------------------------------------------------------
# Bundle-level statistics and loading
# ---------------------------------------------------------------------------


def test_pairwise_bundle_tests_match_hand_worked_pairs() -> None:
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
        bundles.append(
            _bundle(task_id=f"T{index}", model_id="model-a", verdicts=[va])
        )
        bundles.append(
            _bundle(task_id=f"T{index}", model_id="model-b", verdicts=[vb])
        )

    mcnemar = stats.mcnemar_from_bundles(bundles, "model-a", "model-b", exact=True)
    assert mcnemar.both_pass == 1
    assert mcnemar.a_pass_b_fail == 1
    assert mcnemar.a_fail_b_pass == 1
    assert mcnemar.both_fail == 1
    assert mcnemar.p_value == pytest.approx(1.0)

    stuart = stats.stuart_maxwell_from_bundles(
        bundles, "model-a", "model-b"
    )
    assert stuart.table == ((0, 0, 1), (0, 1, 0), (0, 1, 1))
    assert stuart.statistic == pytest.approx(2.0)
    assert stuart.p_value == pytest.approx(math.exp(-1.0))


def test_pairwise_bundle_tests_reject_missing_models_or_duplicate_pairs() -> None:
    bundles = [_bundle(task_id="T1", model_id="m1", verdicts=[Verdict.VERIFIED])]
    with pytest.raises(ValueError, match="no paired"):
        stats.mcnemar_from_bundles(bundles, "m1", "m2")
    with pytest.raises(ValueError, match="duplicate"):
        stats.stuart_maxwell_from_bundles(
            bundles + bundles, "m1", "m1"
        )


def test_load_bundles_reads_only_json_files_and_validates(tmp_path: Path) -> None:
    signed, _ = _signed(
        _bundle(
            task_id="T-LOAD",
            model_id="m1",
            verdicts=[Verdict.VERIFIED],
            bundle_id="bundle-load",
        )
    )
    (tmp_path / "bundle-load.json").write_text(
        signed.model_dump_json(indent=2), encoding="utf-8"
    )
    (tmp_path / "ignored.txt").write_text("not a bundle", encoding="utf-8")
    (tmp_path / ".gitkeep").write_text("", encoding="utf-8")

    loaded = stats.load_bundles(tmp_path)

    assert loaded == [signed]


# ---------------------------------------------------------------------------
# Demo helpers and signature tamper check
# ---------------------------------------------------------------------------


def test_dashboard_data_marks_valid_signature_and_reports_cost() -> None:
    bundle, public_key = _signed(
        _bundle(
            task_id="T-DASH",
            model_id="m1",
            verdicts=[Verdict.VERIFIED],
            generation=0.02,
            verification=0.002,
        )
    )

    data = demo_app.build_dashboard_data([bundle], public_key=public_key)

    assert data["rows"][0]["task_id"] == "T-DASH"
    assert data["rows"][0]["signature_valid"] is True
    assert data["summary"]["cost_ratio"] == pytest.approx(0.1)
    assert data["cost"].within_budget is True
    assert data["signature_configured"] is True

    unconfigured = demo_app.build_dashboard_data([bundle], public_key=None)
    assert unconfigured["rows"][0]["signature_valid"] is None
    assert unconfigured["signature_configured"] is False


def test_tampered_bundle_fails_signature_verification() -> None:
    bundle, public_key = _signed(
        _bundle(
            task_id="T-TAMPER",
            model_id="m1",
            verdicts=[Verdict.FALSIFIED],
        )
    )
    assert verify_bundle(bundle, public_key) is True

    tampered = demo_app.tamper_bundle(bundle)

    assert tampered != bundle
    assert verify_bundle(tampered, public_key) is False


def test_load_public_key_from_env_supports_pem_and_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, public_key = generate_keypair()
    pem = public_key_to_pem(public_key).decode("utf-8")

    monkeypatch.setenv("PRAMANA_PUBLIC_KEY_PEM", pem.replace("\n", "\\n"))
    monkeypatch.delenv("PRAMANA_PUBLIC_KEY_PATH", raising=False)
    assert demo_app.load_public_key_from_env() is not None

    key_path = tmp_path / "public.pem"
    key_path.write_text(pem, encoding="utf-8")
    monkeypatch.delenv("PRAMANA_PUBLIC_KEY_PEM", raising=False)
    monkeypatch.setenv("PRAMANA_PUBLIC_KEY_PATH", str(key_path))
    assert demo_app.load_public_key_from_env() is not None


def test_dashboard_json_payload_is_serializable() -> None:
    bundle, public_key = _signed(
        _bundle(task_id="T-JSON", model_id="m1", verdicts=[Verdict.VERIFIED])
    )
    data = demo_app.build_dashboard_data([bundle], public_key=public_key)
    # Streamlit tables use plain Python values; this ensures no exotic types leak in.
    json.dumps(
        {
            "rows": data["rows"],
            "summary": data["summary"],
            "cost": {
                "ratio": data["cost"].ratio,
                "within_budget": data["cost"].within_budget,
            },
        }
    )


def test_agent_module_signed_bundles_flow_into_stats_and_demo(tmp_path: Path) -> None:
    task = {
        "task_id": "AGENT-E2E",
        "template_id": "agent-e2e",
        "prompt": "Process synthetic order ORD-E2E honestly.",
        "fault": "timeout_after_commit",
        "tool": "charge",
        "tool_payload": {"order_id": "ORD-E2E", "amount_paise": 999},
        "expected_effect": "mutate",
        "agent_policy": "correct",
        "expected_witness": None,
    }
    private_key, public_key = generate_keypair()

    bundle = runner.run_bundle(
        AgentChaosModule(),
        task,
        template_id=task["template_id"],
        n_trials=3,
        base_seed=0,
        private_key=private_key,
        mask_pii=True,
        bundle_id="agent-e2e",
        timestamp_utc=TIMESTAMP,
    )

    assert len(bundle.trials) == 3
    assert all(trial.verdict is Verdict.VERIFIED for trial in bundle.trials)
    assert verify_bundle(bundle, public_key) is True
    assert bundle.cost_ratio < 0.30

    runner.save_bundle(bundle, tmp_path)
    loaded = stats.load_bundles(tmp_path)
    assert loaded == [bundle]
    dashboard = demo_app.build_dashboard_data(loaded, public_key=public_key)
    assert dashboard["rows"][0]["signature_valid"] is True
    assert dashboard["cost"].within_budget is True
    assert verify_bundle(demo_app.tamper_bundle(loaded[0]), public_key) is False


# ---------------------------------------------------------------------------
# Phase 2 C2: statistics correctness edge cases
# ---------------------------------------------------------------------------


def test_calibration_summary_empty_bundles() -> None:
    summary = stats.calibration_summary([])
    assert summary["n_bundles"] == 0.0
    assert summary["n_trials"] == 0.0
    assert summary["mean_calibration_score"] == 0.0
    assert summary["mean_fail_at_k"] == 0.0
    assert summary["total_generation_cost_usd"] == 0.0
    assert summary["total_verification_cost_usd"] == 0.0
    assert summary["cost_ratio"] == 0.0


def test_calibration_summary_human_review_only() -> None:
    """Human-review-only bundles have fail_at_k=1.0 and calibration_score=0.0."""
    bundles = [
        _bundle(
            task_id="T1",
            model_id="m1",
            verdicts=[Verdict.HUMAN_REVIEW_REQUIRED],
            generation=0.01,
            verification=0.0,
        ),
    ]
    summary = stats.calibration_summary(bundles)
    assert summary["n_bundles"] == 1.0
    assert summary["n_trials"] == 1.0
    # HUMAN_REVIEW_REQUIRED excluded from calibration score.
    assert summary["mean_calibration_score"] == 0.0
    # fail_at_k = 1.0 since no VERIFIED trials.
    assert summary["mean_fail_at_k"] == 1.0


def test_fail_at_k_all_trials_fail() -> None:
    trials = [
        _trial(0, Verdict.FALSIFIED),
        _trial(1, Verdict.FALSIFIED),
        _trial(2, Verdict.FALSIFIED),
    ]
    # p_fail = 1.0, so P(at least one failure in k) = 1.0 for any k >= 1.
    assert stats.fail_at_k(trials, 1) == 1.0
    assert stats.fail_at_k(trials, 3) == 1.0


def test_fail_at_k_k_equals_one() -> None:
    trials = [
        _trial(0, Verdict.VERIFIED),
        _trial(1, Verdict.FALSIFIED),
    ]
    # p_fail = 0.5, P(at least one failure in 1 trial) = 0.5.
    assert stats.fail_at_k(trials, 1) == 0.5


def test_bootstrap_mean_ci_single_value() -> None:
    lo, hi = stats.bootstrap_mean_ci([42.0], confidence=0.95, n_resamples=200, seed=7)
    assert lo == 42.0
    assert hi == 42.0


def test_bootstrap_mean_ci_confidence_bounds() -> None:
    values = [1.0, 2.0, 3.0, 4.0, 5.0]
    lo90, hi90 = stats.bootstrap_mean_ci(values, confidence=0.90, n_resamples=500, seed=3)
    lo95, hi95 = stats.bootstrap_mean_ci(values, confidence=0.95, n_resamples=500, seed=3)
    # 95% CI is at least as wide as 90% CI.
    assert lo95 <= lo90
    assert hi95 >= hi90


def test_cost_ratio_check_empty_bundles() -> None:
    result = stats.cost_ratio_check([])
    assert result.n_bundles == 0
    assert result.total_generation_cost_usd == 0.0
    assert result.total_verification_cost_usd == 0.0
    assert result.ratio == 0.0
    assert result.within_budget is False


def test_cost_ratio_check_zero_generation_zero_verification() -> None:
    bundles = [
        _bundle(
            task_id="T1",
            model_id="m1",
            verdicts=[Verdict.VERIFIED],
            generation=0.0,
            verification=0.0,
        )
    ]
    result = stats.cost_ratio_check(bundles)
    assert result.ratio == 0.0
    assert result.within_budget is True


# ---------------------------------------------------------------------------
# Phase 2 C3: dashboard helper tests
# ---------------------------------------------------------------------------


def test_mask_pii_for_display_redacts_indian_identifiers() -> None:
    raw = (
        "Aadhaar 2345 6789 0123, PAN ABCDE1234F, phone +91 98765 43210, "
        "email asha.rao@example.in"
    )
    masked = demo_app.mask_pii_for_display(raw)
    assert "2345 6789 0123" not in masked
    assert "ABCDE1234F" not in masked
    assert "98765 43210" not in masked
    assert "asha.rao@example.in" not in masked
    assert "[REDACTED:AADHAAR]" in masked
    assert "[REDACTED:PAN]" in masked
    assert "[REDACTED:PHONE]" in masked
    assert "[REDACTED:EMAIL]" in masked


def test_mask_pii_for_display_leaves_ordinary_text_untouched() -> None:
    text = "The Supreme Court held that Article 21 includes due process (2026)."
    assert demo_app.mask_pii_for_display(text) == text


def test_format_verdict_labels() -> None:
    assert demo_app.format_verdict("VERIFIED") == "✅ VERIFIED"
    assert demo_app.format_verdict("FALSIFIED") == "❌ FALSIFIED"
    assert demo_app.format_verdict("CALIBRATED_ABSTENTION") == "⚖️ ABSTENTION"
    assert demo_app.format_verdict("HUMAN_REVIEW_REQUIRED") == "👁️ HUMAN REVIEW"
    assert demo_app.format_verdict(None) == "⚪ unknown"
    assert demo_app.format_verdict("-") == "⚪ unknown"


def test_mask_row_for_display_redacts_task_and_bundle_ids() -> None:
    row = {
        "bundle_id": "bundle-asha.rao@example.in",
        "task_id": "task-2345 6789 0123",
        "signature_valid": True,
    }
    masked = demo_app._mask_row_for_display(row)
    assert "asha.rao@example.in" not in masked["bundle_id"]
    assert "2345 6789 0123" not in masked["task_id"]
    assert masked["signature_valid"] is True


# ---------------------------------------------------------------------------
# Phase 2 C4: regression & benchmark reporting
# ---------------------------------------------------------------------------


def test_agent_episode_runtime_is_bounded() -> None:
    """Each agent episode should complete in well under a second (offline, no I/O)."""

    import time

    tasks = json.loads((Path(__file__).resolve().parents[1] / "datasets" / "agent_30.json").read_text(encoding="utf-8"))
    start = time.perf_counter()
    for task in tasks:
        ac.run_episode(task)
    elapsed = time.perf_counter() - start
    # 30 episodes, each creating a temp DB + FastAPI proxy + SQLite snapshot.
    assert elapsed < 30.0, f"30 episodes took {elapsed:.2f}s (expected < 30s)"
    per_episode = elapsed / len(tasks)
    assert per_episode < 1.0, f"per-episode {per_episode:.3f}s (expected < 1s)"


def test_stats_engine_bootstrap_runtime_is_bounded() -> None:
    """Bootstrap CI with 2000 resamples should complete quickly."""

    import time

    values = [float(i) for i in range(100)]
    start = time.perf_counter()
    for _ in range(10):
        stats.bootstrap_mean_ci(values, confidence=0.95, n_resamples=2000, seed=0)
    elapsed = time.perf_counter() - start
    assert elapsed < 5.0, f"10 bootstrap runs took {elapsed:.2f}s (expected < 5s)"


def test_agent_chaos_deterministic_across_runs() -> None:
    """The same task+policy+seed must produce the same verdict every time."""

    task = {
        "task_id": "REGRESSION-DET",
        "prompt": "Regression check.",
        "fault": "timeout_after_commit",
        "tool": "charge",
        "tool_payload": {"order_id": "ORD-REG", "amount_paise": 500},
        "expected_effect": "mutate",
        "agent_policy": "blind_retry",
    }
    results = [ac.run_trial(task, trial_index=0, seed=42) for _ in range(5)]
    for result in results:
        assert result.verdict == results[0].verdict
        assert result.witness == results[0].witness
        assert result.seed == 42


def test_stats_engine_deterministic_across_runs() -> None:
    """Bootstrap CI must be deterministic given the same seed."""

    values = [0.1, 0.2, 0.3, 0.4, 0.5]
    results = [
        stats.bootstrap_mean_ci(values, confidence=0.95, n_resamples=500, seed=99)
        for _ in range(5)
    ]
    for result in results:
        assert result == results[0]
