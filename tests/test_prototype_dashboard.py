"""Tests for prototype dashboard helpers, fail-closed masking, and real backends."""

from __future__ import annotations

import importlib.util
import json
from datetime import UTC, datetime
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

from demo import prototype as core
from kernel.schema import ReproducibilityBundle, TrialOutcome, Verdict, WitnessEvidence
from kernel.signer import PIISaltError, generate_keypair, sign_bundle, verify_bundle

REPO_ROOT = Path(__file__).resolve().parents[1]
VALID_SALT = "prototype-unit-test-private-hmac-salt"


def _load_prototype_app() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "pramana_prototype_app", REPO_ROOT / "app.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _trial_with_pii(index: int = 0) -> TrialOutcome:
    witness = WitnessEvidence(
        witness_type="PII_LEAK_WITNESS",
        deterministic_tier=2,
        payload={
            "email": "asha.rao@example.in",
            "phone": "+91 98765 43210",
            "aadhaar": "2345 6789 0123",
            "pan": "ABCDE1234F",
        },
    )
    return TrialOutcome(
        trial_index=index,
        seed=index,
        verdict=Verdict.FALSIFIED,
        witness=witness,
    )


def _bundle_with_pii() -> ReproducibilityBundle:
    return ReproducibilityBundle(
        bundle_id="bundle-asha.rao@example.in",
        task_id="task-2345 6789 0123",
        template_id="template-001",
        module="agent_chaos",
        model_id="test/model",
        timestamp_utc=datetime(2026, 12, 29, 12, 0, tzinfo=UTC),
        prompt_sha256="0" * 64,
        trials=[_trial_with_pii()],
    )


def test_mask_helpers_cover_indian_identifiers_and_variants(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("PRAMANA_HMAC_SALT", VALID_SALT)
    raw = (
        "Aadhaar 2345 6789 0123, PAN ABCDE1234F, phone +91 98765 43210, "
        "alt phone 09876543210, plain 9876543210, email asha.rao@example.in"
    )
    masked = core.masked_text(raw)
    for secret in (
        "2345 6789 0123",
        "ABCDE1234F",
        "98765 43210",
        "09876543210",
        "9876543210",
        "asha.rao@example.in",
    ):
        assert secret not in masked
    assert "[REDACTED:EMAIL:" in masked
    assert "[REDACTED:PAN:" in masked
    assert "[REDACTED:PHONE:" in masked
    assert "[REDACTED:AADHAAR:" in masked


@pytest.mark.parametrize(
    "salt_value",
    [None, "", "   ", "pramana-dev-salt-change-me"],
)
def test_mask_helpers_fail_closed_without_private_salt(
    monkeypatch: pytest.MonkeyPatch, salt_value: str | None
) -> None:
    if salt_value is None:
        monkeypatch.delenv("PRAMANA_HMAC_SALT", raising=False)
    else:
        monkeypatch.setenv("PRAMANA_HMAC_SALT", salt_value)
    with pytest.raises(PIISaltError):
        core.masked_text("contact asha.rao@example.in")
    with pytest.raises(PIISaltError):
        core.masked_mapping({"task_id": "task-2345 6789 0123"})
    assert core.pii_salt_ready() is False


def test_mask_helpers_report_valid_salt(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PRAMANA_HMAC_SALT", VALID_SALT)
    assert core.pii_salt_ready() is True
    assert core.masked_text("ordinary text") == "ordinary text"


def test_masked_selectors_and_task_fields_do_not_leak_pii(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("PRAMANA_HMAC_SALT", VALID_SALT)
    task = {
        "task_id": "task-asha.rao@example.in",
        "template_id": "template-9876543210",
        "category": "slopsquatting",
        "prompt": "Email asha.rao@example.in about PAN ABCDE1234F",
    }
    label = core.masked_task_labels([task])[0]
    fields = core.masked_task_fields(task)
    combined = json.dumps([label, fields])
    for secret in (
        "asha.rao@example.in",
        "9876543210",
        "ABCDE1234F",
    ):
        assert secret not in combined
    assert "[REDACTED:EMAIL:" in label
    assert "[REDACTED:PHONE:" in combined
    assert "[REDACTED:PAN:" in combined


def test_masked_task_labels_fail_closed_on_pii_without_salt(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("PRAMANA_HMAC_SALT", raising=False)
    with pytest.raises(PIISaltError):
        core.masked_task_labels([{"task_id": "task-2345 6789 0123"}])


def test_masked_bundle_detail_rows_and_tampered_copy_are_safe(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("PRAMANA_HMAC_SALT", VALID_SALT)
    bundle = _bundle_with_pii()
    detail = core.masked_bundle_detail(bundle)
    rows = core.masked_bundle_rows([bundle])
    serialized = json.dumps([detail, rows])
    for secret in (
        "bundle-asha.rao@example.in",
        "task-2345 6789 0123",
        "asha.rao@example.in",
        "98765 43210",
        "2345 6789 0123",
        "ABCDE1234F",
    ):
        assert secret not in serialized
    # Original in-memory bundle is not mutated.
    assert bundle.task_id == "task-2345 6789 0123"
    assert bundle.trials[0].witness is not None
    assert bundle.trials[0].witness.payload["email"] == "asha.rao@example.in"

    private_key, public_key = generate_keypair()
    signed = sign_bundle(bundle, private_key)
    assert verify_bundle(signed, public_key) is True
    tampered = core.tamper_bundle_copy(signed)
    assert verify_bundle(tampered, public_key) is False
    tampered_detail = core.masked_bundle_detail(tampered)
    tampered_text = json.dumps(tampered_detail)
    for secret in ("asha.rao@example.in", "98765 43210", "2345 6789 0123"):
        assert secret not in tampered_text


@pytest.mark.parametrize(
    "salt_value",
    [None, "", "pramana-dev-salt-change-me"],
)
def test_masked_bundle_detail_fails_closed_without_valid_salt(
    monkeypatch: pytest.MonkeyPatch, salt_value: str | None
) -> None:
    if salt_value is None:
        monkeypatch.delenv("PRAMANA_HMAC_SALT", raising=False)
    else:
        monkeypatch.setenv("PRAMANA_HMAC_SALT", salt_value)
    with pytest.raises(PIISaltError):
        core.masked_bundle_detail(_bundle_with_pii())
    with pytest.raises(PIISaltError):
        core.masked_bundle_rows([_bundle_with_pii()])
    with pytest.raises(PIISaltError):
        core.masked_bundle_detail(core.tamper_bundle_copy(_bundle_with_pii()))


def test_safe_error_message_masks_or_hides_pii(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    exc = RuntimeError("leaked asha.rao@example.in and 2345 6789 0123")
    monkeypatch.delenv("PRAMANA_HMAC_SALT", raising=False)
    hidden = core.safe_error_message(exc)
    assert "asha.rao@example.in" not in hidden
    assert "2345 6789 0123" not in hidden
    assert "PRAMANA_HMAC_SALT" in hidden

    monkeypatch.setenv("PRAMANA_HMAC_SALT", VALID_SALT)
    masked = core.safe_error_message(exc)
    assert "asha.rao@example.in" not in masked
    assert "2345 6789 0123" not in masked
    assert "[REDACTED:EMAIL:" in masked
    assert "[REDACTED:AADHAAR:" in masked


def test_masking_failures_fail_closed_for_errors_and_salt_probe(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _broken_mask_pii(text: str, *, salt: str | None = None) -> str:
        raise RuntimeError(f"masker failed on {text}")

    monkeypatch.setattr(core, "mask_pii", _broken_mask_pii)
    hidden = core.safe_error_message(
        RuntimeError("leaked asha.rao@example.in")
    )
    assert "masker failed" not in hidden
    assert "asha.rao@example.in" not in hidden
    assert "masking failed" in hidden
    assert core.pii_salt_ready() is False


def test_run_agent_chaos_uses_real_scenario_backend() -> None:
    tasks = core.load_agent_tasks()
    task = next(item for item in tasks if item["task_id"] == "AGENT-001")
    bundle = core.run_agent_chaos(task, n_trials=1, base_seed=0)
    assert bundle.module == "agent_chaos"
    assert len(bundle.trials) == 1
    assert bundle.majority_verdict is Verdict.VERIFIED
    assert bundle.task_id == "AGENT-001"


def test_run_validation_rejects_invalid_inputs() -> None:
    task = core.load_agent_tasks()[0]
    with pytest.raises(ValueError, match="n_trials"):
        core.run_agent_chaos(task, n_trials=0)
    with pytest.raises(ValueError, match="n_trials"):
        core.run_agent_chaos(task, n_trials=True)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="base_seed"):
        core.run_agent_chaos(task, base_seed=-1)
    with pytest.raises(ValueError, match="candidate_code"):
        core.run_code_witness(core.load_code_tasks()[0], "   ")
    with pytest.raises(ValueError, match="n_trials"):
        core.run_code_witness(core.load_code_tasks()[0], "x = 1", n_trials=4)


def test_readiness_reports_dataset_and_runtime_state(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("PRAMANA_BUNDLES_DIR", str(tmp_path / "bundles"))
    monkeypatch.setattr(
        core,
        "_code_witness_runtime_status",
        lambda: (True, "runtime check ok"),
    )
    rows = {row["module"]: row for row in core.module_readiness()}
    assert rows["Code Witness"]["status"] == "Available"
    assert rows["Agent Chaos"]["status"] == "Available"
    assert rows["Claim Witness"]["status"] == "Available"
    assert "Offline" in rows["Claim Witness"]["detail"]
    assert rows["Statistics & Saved Bundles"]["status"] == "Available"

    monkeypatch.setattr(
        core,
        "_code_witness_runtime_status",
        lambda: (False, "Docker daemon or sandbox images unavailable"),
    )
    rows = {row["module"]: row for row in core.module_readiness()}
    assert rows["Code Witness"]["status"] == "Unavailable"
    assert "Docker" in rows["Code Witness"]["detail"]

    not_a_directory = tmp_path / "bundles-file"
    not_a_directory.write_text("not a directory", encoding="utf-8")
    monkeypatch.setenv("PRAMANA_BUNDLES_DIR", str(not_a_directory))
    rows = {row["module"]: row for row in core.module_readiness()}
    assert rows["Statistics & Saved Bundles"]["status"] == "Unavailable"

    counts = core.dataset_counts()
    assert counts["code"] == 35
    assert counts["agent"] == 30
    assert counts["claim"] == 70


def test_code_witness_runtime_check_handles_missing_docker(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(core.shutil, "which", lambda name: None)
    ready, detail = core._code_witness_runtime_status()
    assert ready is False
    assert "Docker CLI not found" in detail

    monkeypatch.setattr(core.shutil, "which", lambda name: "docker")
    calls: list[list[str]] = []

    class _Completing:
        returncode = 0

    def _fake_run(command: list[str], **kwargs: Any) -> _Completing:
        calls.append(command)
        return _Completing()

    monkeypatch.setattr(core.subprocess, "run", _fake_run)
    ready, detail = core._code_witness_runtime_status()
    assert ready is True
    assert "CodeQL" in detail
    assert calls and calls[0][:3] == ["docker", "image", "inspect"]


def test_load_and_save_bundles_history(tmp_path: Path) -> None:
    task = core.load_agent_tasks()[0]
    bundle = core.run_agent_chaos(task, n_trials=1, base_seed=0)
    saved = core.save_bundle_to_history(bundle, tmp_path)
    assert saved.is_file()
    (tmp_path / "broken.json").write_text("{not json", encoding="utf-8")
    loaded, issues = core.load_bundles(tmp_path)
    assert len(loaded) == 1
    assert loaded[0].bundle_id == bundle.bundle_id
    assert len(issues) == 1
    assert issues[0].startswith("broken.json:")


def test_prototype_app_imports_without_running_main() -> None:
    module = _load_prototype_app()
    assert callable(module.main)
    expected_pages = (
        "Overview", "Code Witness", "Claim Witness", "Agent Chaos", "Saved Bundles"
    )
    assert module.PAGES == expected_pages
    # Importing the UI module must not register the script in sys.modules only
    # for its side effects; it must expose pure functions for masked rendering.
    assert callable(module._render_bundle_result)


def test_agent_chaos_save_failure_keeps_result_and_masks_error(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    import streamlit as st
    from streamlit.testing.v1 import AppTest

    monkeypatch.setenv("PRAMANA_HMAC_SALT", VALID_SALT)
    monkeypatch.setenv("PRAMANA_BUNDLES_DIR", str(tmp_path / "bundles"))
    monkeypatch.setattr(core, "module_readiness", lambda: [])
    st.cache_data.clear()

    def _failing_save(bundle: ReproducibilityBundle, bundle_dir: Any = None) -> Path:
        raise OSError("disk full for asha.rao@example.in")

    monkeypatch.setattr(core, "save_bundle_to_history", _failing_save)
    app = AppTest.from_file(str(REPO_ROOT / "app.py"), default_timeout=30)
    app.run()
    assert not app.exception
    app.sidebar.radio[0].set_value("Agent Chaos").run()
    app.checkbox[0].check().run()
    app.button[0].click().run()
    assert not app.exception
    errors = [element.value for element in app.error]
    assert any("saving the result failed" in message for message in errors)
    assert "asha.rao@example.in" not in repr(errors)
    assert "last_agent_bundle" in app.session_state
    assert any(
        subheader.value == "Latest Agent Chaos result" for subheader in app.subheader
    )
    assert not (tmp_path / "bundles").exists()


def test_prototype_app_uses_only_masked_detail_for_results(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _Metric:
        def __init__(self, calls: list[tuple[str, Any, Any]]) -> None:
            self.calls = calls

        def metric(self, label: str, value: Any) -> None:
            self.calls.append(("metric", label, value))

    class _Columns:
        def __init__(self, calls: list[tuple[str, Any, Any]], count: int) -> None:
            self.calls = calls
            self.count = count

        def __getitem__(self, index: int) -> _Metric:
            return _Metric(self.calls)

    class _FakeStreamlit:
        def __init__(self) -> None:
            self.calls: list[tuple[str, Any, Any]] = []

        def columns(self, count: int) -> _Columns:
            self.calls.append(("columns", count, None))
            return _Columns(self.calls, count)

        def caption(self, text: str) -> None:
            self.calls.append(("caption", text, None))

        def dataframe(self, rows: Any, **kwargs: Any) -> None:
            self.calls.append(("dataframe", rows, kwargs))

        def expander(self, label: str) -> _FakeStreamlit:
            self.calls.append(("expander", label, None))
            return self

        def json(self, data: Any) -> None:
            self.calls.append(("json", data, None))

        def __enter__(self) -> _FakeStreamlit:
            return self

        def __exit__(self, *args: Any) -> None:
            return None

        def error(self, message: str) -> None:
            self.calls.append(("error", message, None))

    fake_st = _FakeStreamlit()
    module = _load_prototype_app()
    monkeypatch.setattr(module, "st", fake_st)

    monkeypatch.delenv("PRAMANA_HMAC_SALT", raising=False)
    module._render_bundle_result(_bundle_with_pii())
    assert any(name == "error" for name, _, _ in fake_st.calls)
    assert not any(name == "json" for name, _, _ in fake_st.calls)
    assert "asha.rao@example.in" not in repr(fake_st.calls)

    fake_st.calls.clear()
    monkeypatch.setenv("PRAMANA_HMAC_SALT", VALID_SALT)
    module._render_bundle_result(_bundle_with_pii())
    rendered = repr(fake_st.calls)
    assert "json" in [name for name, _, _ in fake_st.calls]
    for secret in ("asha.rao@example.in", "98765 43210", "2345 6789 0123", "ABCDE1234F"):
        assert secret not in rendered
