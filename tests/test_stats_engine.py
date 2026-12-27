"""Tests for the statistics engine and Streamlit demo dashboard."""

from __future__ import annotations

import importlib.util
import json
import math
import sys
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from kernel import runner
from kernel.schema import (
    ReproducibilityBundle,
    TrialOutcome,
    Verdict,
    WitnessEvidence,
)
from kernel.signer import generate_keypair
from validation import stats_engine

REPO_ROOT = Path(__file__).resolve().parents[1]
_DEMO_SPEC = importlib.util.spec_from_file_location(
    "pramana_demo_app", REPO_ROOT / "demo" / "app.py"
)
assert _DEMO_SPEC is not None and _DEMO_SPEC.loader is not None
demo_app = importlib.util.module_from_spec(_DEMO_SPEC)
_DEMO_SPEC.loader.exec_module(demo_app)

TIMESTAMP = datetime(2026, 7, 1, 9, 30, tzinfo=UTC)
SHA256_ZERO = "0" * 64


def _trial(
    index: int,
    verdict: Verdict = Verdict.VERIFIED,
    *,
    generation_cost_usd: float = 0.0,
    verification_cost_usd: float = 0.0,
    witness: WitnessEvidence | None = None,
) -> TrialOutcome:
    if verdict is Verdict.FALSIFIED and witness is None:
        witness = WitnessEvidence(
            witness_type="TEST_WITNESS",
            deterministic_tier=2,
            payload={"assertion": "counterexample observed"},
        )
    return TrialOutcome(
        trial_index=index,
        seed=index,
        verdict=verdict,
        witness=witness,
        generation_cost_usd=generation_cost_usd,
        verification_cost_usd=verification_cost_usd,
    )


def _bundle(
    trials: list[TrialOutcome],
    *,
    bundle_id: str = "bundle-001",
    task_id: str = "task-001",
    module: str = "test_module",
) -> ReproducibilityBundle:
    return ReproducibilityBundle(
        bundle_id=bundle_id,
        task_id=task_id,
        template_id="template-001",
        module=module,
        model_id="test/model",
        timestamp_utc=TIMESTAMP,
        prompt_sha256=SHA256_ZERO,
        trials=trials,
    )


# ---------------------------------------------------------------------------
# fail_at_k
# ---------------------------------------------------------------------------


def test_fail_at_k_empty_sequence_and_parameter_validation() -> None:
    assert stats_engine.fail_at_k([], 1) == 0.0
    assert stats_engine.fail_at_k([], 5) == 0.0
    for bad_k in (0, -1, -10):
        with pytest.raises(ValueError, match="k"):
            stats_engine.fail_at_k([], bad_k)
    for bad_type in (True, 1.5, "1", None):
        with pytest.raises(TypeError, match="k"):
            stats_engine.fail_at_k([], bad_type)  # type: ignore[arg-type]


def test_fail_at_k_uses_non_verified_failure_rate() -> None:
    trials = [
        _trial(0, Verdict.FALSIFIED),
        _trial(1, Verdict.VERIFIED),
        _trial(2, Verdict.CALIBRATED_ABSTENTION),
        _trial(3, Verdict.HUMAN_REVIEW_REQUIRED),
    ]
    assert stats_engine.fail_at_k(trials, 1) == pytest.approx(0.75)
    assert stats_engine.fail_at_k(trials, 2) == pytest.approx(1.0 - 0.25**2)
    assert stats_engine.fail_at_k(trials, 4) == pytest.approx(1.0 - 0.25**4)


def test_fail_at_k_boundary_all_success_and_all_failure() -> None:
    all_ok = [_trial(0), _trial(1)]
    all_fail = [_trial(0, Verdict.FALSIFIED), _trial(1, Verdict.HUMAN_REVIEW_REQUIRED)]
    assert stats_engine.fail_at_k(all_ok, 10) == 0.0
    assert stats_engine.fail_at_k(all_fail, 1) == 1.0
    assert stats_engine.fail_at_k(all_fail, 100) == 1.0


# ---------------------------------------------------------------------------
# bootstrap_mean_ci
# ---------------------------------------------------------------------------


def test_bootstrap_mean_ci_is_reproducible_and_nested_by_confidence() -> None:
    values = [1.0, 2.0, 3.0, 4.0, 5.0]
    first = stats_engine.bootstrap_mean_ci(
        values, confidence=0.95, n_resamples=500, seed=7
    )
    second = stats_engine.bootstrap_mean_ci(
        values, confidence=0.95, n_resamples=500, seed=7
    )
    narrow = stats_engine.bootstrap_mean_ci(
        values, confidence=0.80, n_resamples=500, seed=7
    )
    assert first == second
    assert narrow[0] >= first[0]
    assert narrow[1] <= first[1]
    assert first[0] <= 3.0 <= first[1]
    assert narrow[0] <= narrow[1]


def test_bootstrap_mean_ci_constant_and_single_value_are_exact() -> None:
    assert stats_engine.bootstrap_mean_ci([7.5], n_resamples=50) == (7.5, 7.5)
    low, high = stats_engine.bootstrap_mean_ci([4.0] * 5, n_resamples=100, seed=3)
    assert low == pytest.approx(4.0)
    assert high == pytest.approx(4.0)


def test_bootstrap_mean_ci_rejects_insufficient_or_invalid_inputs() -> None:
    with pytest.raises(ValueError, match="at least one"):
        stats_engine.bootstrap_mean_ci([])
    with pytest.raises(ValueError, match="finite"):
        stats_engine.bootstrap_mean_ci([1.0, math.nan])
    with pytest.raises(ValueError, match="finite"):
        stats_engine.bootstrap_mean_ci([1.0, math.inf])
    with pytest.raises(TypeError, match="numeric"):
        stats_engine.bootstrap_mean_ci([1.0, "2.0"])  # type: ignore[list-item]
    with pytest.raises(TypeError, match="numeric"):
        stats_engine.bootstrap_mean_ci([True])  # type: ignore[list-item]
    for confidence in (0.0, 1.0, -0.5, 1.5, math.nan, "0.95"):
        with pytest.raises(ValueError, match="confidence"):
            stats_engine.bootstrap_mean_ci([1.0], confidence=confidence)  # type: ignore[arg-type]
    for n_resamples in (0, -1):
        with pytest.raises(ValueError, match="n_resamples"):
            stats_engine.bootstrap_mean_ci([1.0], n_resamples=n_resamples)
    with pytest.raises(TypeError, match="n_resamples"):
        stats_engine.bootstrap_mean_ci([1.0], n_resamples=True)
    with pytest.raises(TypeError, match="seed"):
        stats_engine.bootstrap_mean_ci([1.0], seed=True)


# ---------------------------------------------------------------------------
# calibration_summary
# ---------------------------------------------------------------------------


def test_calibration_summary_empty_inputs() -> None:
    summary = stats_engine.calibration_summary([])
    assert summary == {
        "n_bundles": 0,
        "n_trials": 0,
        "n_scorable_trials": 0,
        "verdict_counts": {
            "VERIFIED": 0,
            "FALSIFIED": 0,
            "CALIBRATED_ABSTENTION": 0,
            "HUMAN_REVIEW_REQUIRED": 0,
        },
        "calibration_score": 0.0,
        "mean_bundle_calibration_score": 0.0,
        "fail_at_k": 0.0,
        "mean_bundle_fail_at_k": 0.0,
        "total_generation_cost_usd": 0.0,
        "total_verification_cost_usd": 0.0,
        "cost_ratio": 0.0,
        "n_abstentions": 0,
        "n_human_review": 0,
        "insufficient_data": True,
    }


def test_calibration_summary_mixed_bundles() -> None:
    bundle_a = _bundle(
        [
            _trial(0, generation_cost_usd=0.02, verification_cost_usd=0.01),
            _trial(
                1,
                Verdict.FALSIFIED,
                generation_cost_usd=0.03,
                verification_cost_usd=0.04,
            ),
            _trial(
                2,
                Verdict.CALIBRATED_ABSTENTION,
                generation_cost_usd=0.05,
                verification_cost_usd=0.02,
            ),
        ],
        bundle_id="bundle-a",
    )
    bundle_b = _bundle(
        [
            _trial(0, Verdict.HUMAN_REVIEW_REQUIRED, generation_cost_usd=0.05),
            _trial(1, generation_cost_usd=0.01, verification_cost_usd=0.03),
        ],
        bundle_id="bundle-b",
    )
    summary = stats_engine.calibration_summary([bundle_a, bundle_b])
    assert summary["n_bundles"] == 2
    assert summary["n_trials"] == 5
    assert summary["n_scorable_trials"] == 4
    assert summary["verdict_counts"] == {
        "VERIFIED": 2,
        "FALSIFIED": 1,
        "CALIBRATED_ABSTENTION": 1,
        "HUMAN_REVIEW_REQUIRED": 1,
    }
    assert summary["calibration_score"] == pytest.approx(0.25 / 4)
    assert summary["mean_bundle_calibration_score"] == pytest.approx((-0.25 + 1.0) / 2)
    assert summary["fail_at_k"] == pytest.approx(3 / 5)
    assert summary["mean_bundle_fail_at_k"] == pytest.approx((2 / 3 + 1 / 2) / 2)
    assert summary["total_generation_cost_usd"] == pytest.approx(0.16)
    assert summary["total_verification_cost_usd"] == pytest.approx(0.10)
    assert summary["cost_ratio"] == pytest.approx(0.10 / 0.16)
    assert summary["n_abstentions"] == 1
    assert summary["n_human_review"] == 1
    assert summary["insufficient_data"] is False


def test_calibration_summary_handles_human_review_only_and_zero_costs() -> None:
    bundle = _bundle(
        [_trial(0, Verdict.HUMAN_REVIEW_REQUIRED, verification_cost_usd=0.05)]
    )
    summary = stats_engine.calibration_summary([bundle])
    assert summary["n_scorable_trials"] == 0
    assert summary["calibration_score"] == 0.0
    assert summary["fail_at_k"] == 1.0
    assert summary["cost_ratio"] == math.inf

    empty_bundle = _bundle([])
    empty_summary = stats_engine.calibration_summary([empty_bundle])
    assert empty_summary["n_bundles"] == 1
    assert empty_summary["n_trials"] == 0
    assert empty_summary["insufficient_data"] is True


def test_calibration_summary_rejects_non_bundle() -> None:
    with pytest.raises(TypeError, match="ReproducibilityBundle"):
        stats_engine.calibration_summary([object()])  # type: ignore[list-item]


# ---------------------------------------------------------------------------
# Demo dashboard helpers and rendering
# ---------------------------------------------------------------------------


def _saved_bundle(tmp_path: Path, *, bundle_id: str = "demo-bundle") -> Path:
    bundle = _bundle(
        [
            _trial(0, generation_cost_usd=0.02, verification_cost_usd=0.01),
            _trial(1, Verdict.FALSIFIED),
        ],
        bundle_id=bundle_id,
        task_id="task-demo",
        module="agent_chaos",
    )
    return runner.save_bundle(bundle, tmp_path)


def test_demo_load_bundles_missing_directory_and_malformed_file(tmp_path: Path) -> None:
    bundles, issues = demo_app.load_bundles(tmp_path / "missing")
    assert bundles == []
    assert issues == []

    valid_dir = tmp_path / "valid"
    _saved_bundle(valid_dir, bundle_id="ok-bundle")
    (valid_dir / "broken.json").write_text("{not valid json", encoding="utf-8")
    (valid_dir / "ignore.txt").write_text("not a bundle", encoding="utf-8")
    loaded, load_issues = demo_app.load_bundles(valid_dir)
    assert [bundle.bundle_id for bundle in loaded] == ["ok-bundle"]
    assert len(load_issues) == 1
    assert load_issues[0].startswith("broken.json:")


def test_demo_summary_rows_and_masked_detail(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("PRAMANA_HMAC_SALT", "batch-a-test-only-hmac-secret")
    raw_payload = {
        "email": "asha.rao@example.in",
        "phone": "+91 98765 43210",
    }
    witness = WitnessEvidence(
        witness_type="PII_LEAK_WITNESS",
        deterministic_tier=2,
        payload=raw_payload,
    )
    bundle = _bundle(
        [_trial(0, Verdict.FALSIFIED, witness=witness)],
        bundle_id="pii-bundle",
        module="agent_chaos",
    )
    rows = demo_app.summarize_bundles([bundle])
    assert rows == [
        {
            "bundle_id": "pii-bundle",
            "task_id": "task-001",
            "module": "agent_chaos",
            "n_trials": 1,
            "majority_verdict": "FALSIFIED",
            "fail_at_k": 1.0,
            "calibration_score": -2.0,
            "total_generation_cost_usd": 0.0,
            "total_verification_cost_usd": 0.0,
            "cost_ratio": 0.0,
            "signed": False,
            "witness_types": "PII_LEAK_WITNESS",
        }
    ]

    detail = demo_app.bundle_detail(bundle)
    serialized = json.dumps(detail)
    assert "asha.rao@example.in" not in serialized
    assert "98765 43210" not in serialized
    assert "[REDACTED:EMAIL:" in serialized
    assert "[REDACTED:PHONE:" in serialized
    assert detail["signature_hex"] is None
    assert bundle.trials[0].witness is not None
    assert bundle.trials[0].witness.payload == raw_payload


class _FakeStreamlit:
    def __init__(self, selected: str | None = None) -> None:
        self.selected = selected
        self.calls: list[tuple[str, tuple[Any, ...], dict[str, Any]]] = []

    def _record(self, name: str, args: tuple[Any, ...], kwargs: dict[str, Any]) -> Any:
        self.calls.append((name, args, kwargs))
        return None

    def columns(self, count: int) -> list[SimpleNamespace]:
        self.calls.append(("columns", (count,), {}))

        def make_metric(index: int):
            def metric(label: str, value: Any) -> None:
                self.calls.append(("metric", (label, value), {"column": index}))

            return metric

        return [
            SimpleNamespace(metric=make_metric(index)) for index in range(count)
        ]

    def selectbox(self, label: str, *, options: list[str]) -> str:
        self.calls.append(("selectbox", (label,), {"options": options}))
        return self.selected if self.selected is not None else options[0]

    def __getattr__(self, name: str):
        def recorder(*args: Any, **kwargs: Any) -> Any:
            return self._record(name, args, kwargs)

        return recorder


@pytest.mark.parametrize(
    "salt_value",
    [
        pytest.param(None, id="missing"),
        pytest.param("", id="empty"),
        pytest.param("pramana-dev-salt-change-me", id="public-placeholder"),
    ],
)
def test_demo_render_salt_error_hides_raw_bundle(
    salt_value: str | None, monkeypatch: pytest.MonkeyPatch
) -> None:
    if salt_value is None:
        monkeypatch.delenv("PRAMANA_HMAC_SALT", raising=False)
    else:
        monkeypatch.setenv("PRAMANA_HMAC_SALT", salt_value)
    raw_payload = {
        "email": "asha.rao@example.in",
        "phone": "+91 98765 43210",
    }
    witness = WitnessEvidence(
        witness_type="PII_LEAK_WITNESS",
        deterministic_tier=2,
        payload=raw_payload,
    )
    bundle = _bundle(
        [_trial(0, Verdict.FALSIFIED, witness=witness)],
        bundle_id="pii-bundle",
        module="agent_chaos",
    )
    fake_st = _FakeStreamlit(selected="pii-bundle")

    demo_app.render_dashboard(fake_st, [bundle])

    names = [call[0] for call in fake_st.calls]
    assert names.count("error") == 1
    assert "json" not in names
    error_text = " ".join(
        str(part)
        for name, args, kwargs in fake_st.calls
        if name == "error"
        for part in (*args, *kwargs.values())
    )
    assert "PRAMANA_HMAC_SALT" in error_text
    assert "private" in error_text.lower()
    rendered_calls = repr(fake_st.calls)
    assert "asha.rao@example.in" not in rendered_calls
    assert "98765 43210" not in rendered_calls


def test_demo_render_empty_and_populated(tmp_path: Path) -> None:
    empty_st = _FakeStreamlit()
    demo_app.render_dashboard(empty_st, [], ["broken.json: invalid"])
    names = [call[0] for call in empty_st.calls]
    assert names == ["title", "warning", "info"]

    bundle_a = runner.load_bundle(_saved_bundle(tmp_path, bundle_id="bundle-a"))
    bundle_b = runner.load_bundle(_saved_bundle(tmp_path, bundle_id="bundle-b"))
    fake_st = _FakeStreamlit(selected="bundle-b")
    demo_app.render_dashboard(fake_st, [bundle_a, bundle_b])
    names = [call[0] for call in fake_st.calls]
    assert names.count("metric") == 5
    assert "bar_chart" in names
    assert "dataframe" in names
    assert "json" in names
    metric_values = {
        args[0]: args[1] for call in fake_st.calls if call[0] == "metric" for args in [call[1]]
    }
    assert metric_values["Bundles"] == 2
    assert metric_values["Trials"] == 4
    assert metric_values["Fail@k"] == "0.500"
    json_call = next(call for call in fake_st.calls if call[0] == "json")
    assert json_call[1][0]["bundle_id"] == "bundle-b"


def test_demo_main_end_to_end_with_fake_streamlit_module(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _saved_bundle(tmp_path, bundle_id="main-bundle")
    fake_st = _FakeStreamlit(selected="main-bundle")
    monkeypatch.setitem(sys.modules, "streamlit", fake_st)
    demo_app.main(tmp_path)
    names = [call[0] for call in fake_st.calls]
    assert names[0] == "set_page_config"
    assert "title" in names
    assert "dataframe" in names
    assert "json" in names
    assert "info" not in names


def test_demo_integrates_agent_bundle_and_signing(tmp_path: Path) -> None:
    dataset_path = Path(__file__).resolve().parents[1] / "datasets" / "agent_30.json"
    tasks = json.loads(dataset_path.read_text(encoding="utf-8"))
    task = next(item for item in tasks if item["task_id"] == "AGENT-007")
    private_key, public_key = generate_keypair()
    bundle = runner.run_bundle(
        __import__("modules.agent_chaos", fromlist=["run_trial"]),
        task,
        template_id=str(task["template_id"]),
        n_trials=2,
        base_seed=5,
        private_key=private_key,
        bundle_id="agent-demo",
    )
    assert runner.load_bundle(runner.save_bundle(bundle, tmp_path)) == bundle
    from kernel.signer import verify_bundle

    assert verify_bundle(bundle, public_key)
    loaded, issues = demo_app.load_bundles(tmp_path)
    assert issues == []
    assert len(loaded) == 1
    summary = stats_engine.calibration_summary(loaded)
    assert summary["n_bundles"] == 1
    assert summary["n_trials"] == 2
    assert summary["verdict_counts"]["FALSIFIED"] == 2
