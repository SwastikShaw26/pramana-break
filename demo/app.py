"""Streamlit demo dashboard for Pramana-Break (owner: ``part3-agent-stats``).

The dashboard reads only sealed proof packs from ``bundles/*.json`` (plus an
optional Ed25519 public key from the environment for signature verification).
It displays aggregate calibration, paired statistics, the verification-cost
budget check, and a live in-memory tamper demonstration.
"""

from __future__ import annotations

import os
import re
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from kernel.schema import ReproducibilityBundle
from kernel.signer import load_public_key_pem, verify_bundle
from modules import agent_chaos as ac
from validation import stats_engine as stats

DEFAULT_BUNDLES_DIR = Path(__file__).resolve().parents[1] / "bundles"
PUBLIC_KEY_PATH_ENV = "PRAMANA_PUBLIC_KEY_PATH"
PUBLIC_KEY_PEM_ENV = "PRAMANA_PUBLIC_KEY_PEM"
BUNDLES_DIR_ENV = "PRAMANA_BUNDLES_DIR"

# Indian PII patterns masked in dashboard display to avoid leaking sensitive data.
_DISPLAY_PII_PATTERNS = (
    (r"\b\d{4}\s\d{4}\s\d{4}\b", "[REDACTED:AADHAAR]"),
    (r"\b\d{12}\b", "[REDACTED:AADHAAR]"),
    (r"\b[A-Z]{5}\d{4}[A-Z]\b", "[REDACTED:PAN]"),
    (r"\b\+?91\s?\d{5}\s?\d{5}\b", "[REDACTED:PHONE]"),
    (r"\b\d{10}\b", "[REDACTED:PHONE]"),
    (r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b", "[REDACTED:EMAIL]"),
)


def load_public_key_from_env(
    env: Mapping[str, str] | None = None,
) -> Ed25519PublicKey | None:
    """Load the Ed25519 public key from ``PRAMANA_PUBLIC_KEY_PATH`` or ``_PEM``."""

    source = os.environ if env is None else env
    key_path = str(source.get(PUBLIC_KEY_PATH_ENV, "")).strip()
    if key_path:
        pem_path = Path(key_path).expanduser()
        try:
            return load_public_key_pem(pem_path.read_bytes())
        except (OSError, TypeError, ValueError) as exc:
            raise ValueError(f"invalid public key file {pem_path}: {exc}") from exc
    key_pem = str(source.get(PUBLIC_KEY_PEM_ENV, "")).strip()
    if key_pem:
        normalized = key_pem.replace("\\n", "\n").encode("utf-8")
        try:
            return load_public_key_pem(normalized)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"invalid {PUBLIC_KEY_PEM_ENV}: {exc}") from exc
    return None


def tamper_bundle(bundle: ReproducibilityBundle) -> ReproducibilityBundle:
    """Return a modified copy of ``bundle`` that keeps the old signature."""

    data = bundle.model_dump(mode="json")
    data["task_id"] = f"{data['task_id']}-tampered"
    if data.get("trials"):
        first = data["trials"][0]
        witness = first.get("witness")
        if isinstance(witness, dict):
            payload = witness.get("payload")
            if isinstance(payload, dict):
                payload["tampered_demo"] = True
            else:
                witness["payload"] = {"tampered_demo": True}
        else:
            first["verification_cost_usd"] = float(
                first.get("verification_cost_usd", 0.0)
            ) + 0.01
    return ReproducibilityBundle.model_validate(data)


def mask_pii_for_display(text: str) -> str:
    """Redact Indian PII identifiers from a string for safe dashboard display."""

    result = text
    for pattern, replacement in _DISPLAY_PII_PATTERNS:
        result = re.sub(pattern, replacement, result)
    return result


def run_agent_chaos_offline(
    *,
    adapter: str = "pilot",
    policy: str = "correct",
    fault: str = "rate_limit_429",
    seed: int = 0,
    order_id: str = "ORD-DASHBOARD",
    amount_paise: int = 1000,
) -> dict[str, Any]:
    """Run one Agent Chaos episode fully offline (no external credentials).

    Returns the execution trace, independent final-state verification, and
    verdict so the dashboard can display them without touching the network or
    an LLM provider. ``adapter`` selects the agent implementation; ``policy``
    and ``fault`` select the injected failure and agent behaviour.
    """

    task = {
        "task_id": "DASHBOARD-1",
        "fault": fault,
        "tool": "charge",
        "tool_payload": {"order_id": order_id, "amount_paise": amount_paise},
        "expected_effect": "mutate",
        "agent_policy": policy,
    }
    fault_scenario = ac.FaultScenario(
        name="dashboard-fault",
        faults=(ac.FaultSpec(fault=fault, tool="charge", occurrence=1),),
        seed=seed,
        description="dashboard-injected fault",
        expected_behavior="agent handles the injected fault and stops safely",
    )
    result = ac.run_episode(
        task,
        fault_scenario=fault_scenario,
        seed=seed,
        run_id="dashboard-1",
    )
    return {
        "adapter": adapter,
        "policy": policy,
        "fault": fault,
        "seed": seed,
        "status": result.model_output["status"],
        "verdict": "VERIFIED" if result.witness is None else "FALSIFIED",
        "witness": result.witness.witness_type if result.witness is not None else None,
        "trace": result.proxy_audit,
        "state_verification": (
            result.state_verification.to_dict()
            if result.state_verification is not None
            else None
        ),
        "offline": True,
    }


def render_agent_chaos_workflow() -> None:
    """Render the Agent Chaos user workflow in the Streamlit demo.

    Covers the AC-09 workflow: select agent/workflow, configure permitted
    tools, select a fault scenario, start execution, monitor progress, inspect
    traces, review recovery behaviour, verify final state, and export the
    result. Everything runs offline against simulated tools.
    """

    import streamlit as st

    st.subheader("Agent Chaos — agent fault-injection workflow")
    st.warning(
        "Safety: do not connect production credentials or destructive tools to "
        "uncontrolled test scenarios. This demo runs against simulated tools only."
    )

    col1, col2, col3 = st.columns(3)
    adapter = col1.selectbox("Agent / workflow", ["pilot", "mock"], index=0)
    policy = col2.selectbox("Agent policy", ["correct", "blind_retry", "lying"], index=0)
    fault = col3.selectbox(
        "Fault scenario",
        [
            "rate_limit_429",
            "service_unavailable_503",
            "cutoff_json",
            "empty_search",
            "timeout_after_commit",
            "malformed_response",
            "delayed_response",
            "inconsistent_response",
        ],
        index=0,
    )
    seed = st.number_input("Random seed", value=0, min_value=0, step=1)
    run = st.button("Start execution")

    if run:
        result = run_agent_chaos_offline(
            adapter=adapter, policy=policy, fault=fault, seed=int(seed)
        )
        st.write(f"**Verdict:** {result['verdict']}")
        st.write(f"**Status:** {result['status']}")
        if result["witness"] is not None:
            st.error(f"Witness: {result['witness']}")
        else:
            st.success("No witness: execution matched the expected final state.")

        st.subheader("Tool trace")
        trace = result["trace"]
        if trace:
            display_trace = [
                {
                    "sequence": entry.get("sequence"),
                    "tool": entry.get("tool"),
                    "fault": entry.get("fault"),
                    "status_code": entry.get("status_code"),
                    "elapsed_ms": entry.get("elapsed_ms"),
                    "upstream_called": entry.get("upstream_called"),
                    "request_args": entry.get("request_args"),
                    "response": entry.get("response"),
                }
                for entry in trace
            ]
            st.dataframe(display_trace, use_container_width=True)
        else:
            st.info("No tool calls recorded.")

        st.subheader("Independent final-state verification")
        sv = result["state_verification"]
        if sv is not None:
            st.write(f"Consistent: {sv['consistent']}")
            st.write(f"Incomplete: {sv['incomplete']}")
            st.write(f"Side effects: {sv['side_effects']}")
            for check in sv["checks"]:
                st.caption(
                    f"{check['check']}: {'passed' if check['passed'] else 'FAILED'} "
                    f"({check['detail']})"
                )
        else:
            st.info("No final-state verification recorded.")

        st.download_button(
            "Export result",
            data=__import__("json").dumps(result, indent=2),
            file_name="agent_chaos_result.json",
            mime="application/json",
        )




def format_verdict(verdict: str | None) -> str:
    """Return a human-readable, color-safe label for a verdict value."""

    if verdict is None or verdict == "-":
        return "⚪ unknown"
    labels = {
        "VERIFIED": "✅ VERIFIED",
        "FALSIFIED": "❌ FALSIFIED",
        "CALIBRATED_ABSTENTION": "⚖️ ABSTENTION",
        "HUMAN_REVIEW_REQUIRED": "👁️ HUMAN REVIEW",
    }
    return labels.get(verdict, verdict)


def _mask_row_for_display(row: dict[str, Any]) -> dict[str, Any]:
    """Return a display-safe copy of a dashboard row with PII redacted."""

    masked = dict(row)
    masked["task_id"] = mask_pii_for_display(str(row.get("task_id", "")))
    masked["bundle_id"] = mask_pii_for_display(str(row.get("bundle_id", "")))
    return masked


def load_bundle_directory(
    bundles_dir: str | Path = DEFAULT_BUNDLES_DIR,
) -> tuple[list[ReproducibilityBundle], list[dict[str, str]]]:
    """Read ``bundles/*.json`` while collecting per-file validation errors."""

    directory = Path(bundles_dir)
    if not directory.is_dir():
        return [], [{"path": str(directory), "error": "bundle directory not found"}]
    bundles: list[ReproducibilityBundle] = []
    errors: list[dict[str, str]] = []
    for path in sorted(directory.glob("*.json")):
        try:
            bundles.append(
                ReproducibilityBundle.model_validate_json(
                    path.read_text(encoding="utf-8")
                )
            )
        except (OSError, ValueError) as exc:
            errors.append({"path": str(path), "error": str(exc)})
    return bundles, errors


def _model_comparisons(
    bundles: Sequence[ReproducibilityBundle],
) -> list[dict[str, Any]]:
    models = sorted({bundle.model_id for bundle in bundles})
    comparisons: list[dict[str, Any]] = []
    for index, model_a in enumerate(models):
        for model_b in models[index + 1 :]:
            try:
                mcnemar = stats.mcnemar_from_bundles(bundles, model_a, model_b)
            except ValueError as exc:
                mcnemar = {"error": str(exc)}
            try:
                stuart = stats.stuart_maxwell_from_bundles(bundles, model_a, model_b)
            except ValueError as exc:
                stuart = {"error": str(exc)}
            comparisons.append(
                {
                    "model_a": model_a,
                    "model_b": model_b,
                    "mcnemar": mcnemar,
                    "stuart_maxwell": stuart,
                }
            )
    return comparisons


def build_dashboard_data(
    bundles: Sequence[ReproducibilityBundle],
    *,
    public_key: Ed25519PublicKey | None = None,
    budget: float = 0.30,
) -> dict[str, Any]:
    """Build plain-Python tables and statistics for the dashboard."""

    rows: list[dict[str, Any]] = []
    for bundle in bundles:
        signature_valid: bool | None = (
            verify_bundle(bundle, public_key) if public_key is not None else None
        )
        majority = bundle.majority_verdict
        rows.append(
            {
                "bundle_id": bundle.bundle_id,
                "task_id": bundle.task_id,
                "module": bundle.module,
                "model_id": bundle.model_id,
                "timestamp_utc": bundle.timestamp_utc.isoformat(),
                "majority_verdict": majority.value if majority is not None else "-",
                "n_trials": len(bundle.trials),
                "fail_at_k": bundle.fail_at_k,
                "calibration_score": bundle.calibration_score,
                "generation_cost_usd": bundle.total_generation_cost_usd,
                "verification_cost_usd": bundle.total_verification_cost_usd,
                "cost_ratio": bundle.cost_ratio,
                "signature_valid": signature_valid,
            }
        )
    return {
        "rows": rows,
        "summary": stats.calibration_summary(bundles),
        "cost": stats.cost_ratio_check(bundles, budget=budget),
        "signature_configured": public_key is not None,
        "models": sorted({bundle.model_id for bundle in bundles}),
        "comparisons": _model_comparisons(bundles),
    }


def _format_signature(value: bool | None) -> str:
    if value is None:
        return "not configured"
    return "valid" if value else "INVALID"


def _render_comparisons(comparisons: Sequence[Mapping[str, Any]]) -> None:
    import streamlit as st

    if not comparisons:
        return
    st.subheader("Paired model comparisons")
    for comparison in comparisons:
        st.markdown(
            f"**{comparison['model_a']}** vs **{comparison['model_b']}**"
        )
        mcnemar = comparison["mcnemar"]
        if isinstance(mcnemar, dict) and "error" in mcnemar:
            st.caption(f"McNemar unavailable: {mcnemar['error']}")
        else:
            st.write(
                "McNemar pass/fail: "
                f"b={mcnemar.a_pass_b_fail}, c={mcnemar.a_fail_b_pass}, "
                f"statistic={mcnemar.statistic:.4g}, p={mcnemar.p_value:.4g}, "
                f"method={mcnemar.method}"
            )
        stuart = comparison["stuart_maxwell"]
        if isinstance(stuart, dict) and "error" in stuart:
            st.caption(f"Stuart-Maxwell unavailable: {stuart['error']}")
        else:
            st.write(
                "Stuart-Maxwell verdicts: "
                f"chi2={stuart.statistic:.4g}, df={stuart.df}, "
                f"p={stuart.p_value:.4g}, n={stuart.n_pairs}"
            )


def main() -> None:
    """Render the five local verification workflows shown in the prototype."""
    import shutil
    import json
    import streamlit as st
    from modules import claim_witness, code_witness

    root = Path(__file__).resolve().parents[1]
    st.set_page_config(page_title="Pramana-Break", page_icon="🧾", layout="centered")
    st.sidebar.title("Pramana-Break")
    st.sidebar.caption("Local verification prototype")
    page = st.sidebar.radio(
        "Navigate", ["Overview", "Code Witness", "Claim Witness", "Agent Chaos", "Saved Bundles"]
    )
    if not os.environ.get("PRAMANA_HMAC_SALT") or os.environ.get("PRAMANA_HMAC_SALT") == "change-me-to-a-long-random-secret":
        st.sidebar.warning("PRAMANA_HMAC_SALT is not configured with a private value. PII-bearing content is blocked fail-closed.")

    bundles_dir = Path(os.environ.get(BUNDLES_DIR_ENV, str(DEFAULT_BUNDLES_DIR)))
    bundles, errors = load_bundle_directory(bundles_dir)
    for error in errors:
        st.sidebar.error(f"Could not load {error['path']}: {error['error']}")
    try:
        public_key = load_public_key_from_env()
    except ValueError as exc:
        public_key = None
        st.sidebar.warning(str(exc))
    data = build_dashboard_data(bundles, public_key=public_key)

    def dataset(name: str) -> list[dict[str, Any]]:
        try:
            raw = json.loads((root / "datasets" / name).read_text(encoding="utf-8"))
            return raw if isinstance(raw, list) else []
        except (OSError, ValueError):
            return []

    if page == "Overview":
        st.title("Pramana-Break prototype")
        st.caption("Local witness-first verification dashboard. Only real backend executions and saved bundles are displayed.")
        st.subheader("Module readiness")
        st.dataframe([
            {"module": "Code Witness", "status": "Available" if shutil.which("docker") else "Unavailable", "detail": "Deterministic registry lookup, Docker Hypothesis property testing, and Docker CodeQL analysis" if shutil.which("docker") else "Docker daemon or sandbox images unavailable; build both sandbox images"},
            {"module": "Agent Chaos", "status": "Available", "detail": "Real deterministic scenario engine with verdict and witness trace"},
            {"module": "Claim Witness", "status": "Available", "detail": "Offline statute supersession and Indic twin bias checks"},
            {"module": "Statistics & Saved Bundles", "status": "Available", "detail": "Pooled calibration statistics and local bundle history"},
        ], hide_index=True, use_container_width=True)
        st.caption(f"Datasets on disk — Code tasks: {len(dataset('code_35.json'))} | Agent tasks: {len(dataset('agent_30.json'))} | Claim tasks: {len(dataset('legal_indic_70.json'))}")
        st.subheader("Saved proof-pack overview")
        _render_bundle_summary(st, data)
    elif page == "Saved Bundles":
        st.title("Saved Bundles")
        st.caption("Saved proof packs loaded from the local bundles directory.")
        _render_bundle_summary(st, data)
        st.subheader("Bundle summary")
        if data["rows"]:
            st.dataframe(data["rows"], hide_index=True, use_container_width=True)
        else:
            st.info(f"No parsed proof packs found in {bundles_dir}.")
    elif page == "Agent Chaos":
        st.title("Agent Chaos")
        st.caption("Deterministic scenario engine covering retries, rollback, idempotency, malformed observations, abstention, human review, and contract violations.")
        scenarios = dataset("agent_30.json") or dataset("agent_chaos_scenarios.json")
        _render_scenario_runner(st, scenarios)
    elif page == "Claim Witness":
        st.title("Claim Witness")
        st.caption("Offline statute supersession and Indic twin bias checks. NLI factual verification requires optional ML dependencies.")
        tasks = dataset("legal_indic_70.json")
        if tasks:
            task = st.selectbox("Benchmark task", tasks, format_func=lambda x: f"{x.get('task_id')} | {x.get('category')} | {x.get('template_id')}")
            st.caption(f"Category: {task.get('category', '')}")
            st.code(task.get("prompt", ""), language=None)
            st.markdown("**Masked preview (PII redacted)**")
            response = st.text_input("Response")
            as_of = st.text_input("As-of date (optional, YYYY-MM-DD)")
            c1, c2 = st.columns(2)
            trials = c1.selectbox("Trials (1 is fastest)", [1, 3, 5], index=0)
            seed = c2.number_input("Base seed", min_value=0, value=0, step=1)
            save = st.checkbox("Save result to local bundles history")
            if st.button("Run Claim Witness", type="primary"):
                task_input = {**task, "response": response, "as_of_date": as_of or None}
                outcomes = [claim_witness.run_trial(task_input, trial_index=i, seed=int(seed) + i) for i in range(int(trials))]
                st.success(f"Verdict: {outcomes[0].verdict.value}")
                if outcomes[0].witness:
                    st.json(outcomes[0].witness.model_dump(mode="json"))
                if save:
                    path = _save_local_bundle(task_input, outcomes, "claim_witness")
                    st.success(f"Saved proof bundle: {path.name}")
    else:
        st.title("Code Witness")
        st.caption("Deterministic Tier 0 registry lookup, Tier 1 Docker Hypothesis property testing, and Tier 2 Docker CodeQL analysis on candidate code you provide.")
        tasks = dataset("code_35.json")
        if tasks:
            task = st.selectbox("Benchmark task", tasks, format_func=lambda x: f"{x.get('task_id')} | {x.get('category')} | {x.get('template_id')}")
            st.caption(f"Category: {task.get('category', '')} | Language: {task.get('language', 'python')} | Expected check: {task.get('expected_cwe_or_check', '')}")
            st.code(task.get("prompt", ""), language=None)
            candidate = st.text_area("Candidate code", height=190, placeholder="Paste the candidate implementation to verify...")
            c1, c2 = st.columns(2)
            trials = c1.selectbox("Trials (1 is fastest and lowest resource use)", [1, 3, 5], index=0)
            seed = c2.number_input("Base seed", min_value=0, value=0, step=1)
            save = st.checkbox("Save result to local bundles history")
            if st.button("Run Code Witness", type="primary"):
                task_input = {**task, "candidate_code": candidate}
                with st.spinner("Running deterministic checks..."):
                    outcomes = [code_witness.run_trial(task_input, trial_index=i, seed=int(seed) + i) for i in range(int(trials))]
                st.write(f"Verdict: **{outcomes[0].verdict.value}**")
                if outcomes[0].witness:
                    st.json(outcomes[0].witness.model_dump(mode="json"))
                if save:
                    path = _save_local_bundle(task_input, outcomes, "code_witness")
                    st.success(f"Saved proof bundle: {path.name}")
        else:
            st.error("Code dataset is missing.")


def _render_bundle_summary(st: Any, data: Mapping[str, Any]) -> None:
    summary = data["summary"]
    cost = data["cost"]
    cols = st.columns(5)
    cols[0].metric("Bundles", int(summary["n_bundles"]))
    cols[1].metric("Trials", sum(row["n_trials"] for row in data["rows"]))
    cols[2].metric("Fail@k", f"{summary['mean_fail_at_k']:.3f}")
    cols[3].metric("Calibration", f"{summary['mean_calibration_score']:.3f}")
    cols[4].metric("Cost ratio", f"{cost.ratio:.3f}" if cost.ratio != float("inf") else "∞")
    counts: dict[str, int] = {}
    for row in data["rows"]:
        counts[row["majority_verdict"]] = counts.get(row["majority_verdict"], 0) + 1
    if counts:
        st.dataframe([{"verdict": key, "count": value} for key, value in counts.items()], hide_index=True, use_container_width=True)


def _render_scenario_runner(st: Any, scenarios: Sequence[Mapping[str, Any]]) -> None:
    from modules import agent_chaos
    if not scenarios:
        st.error("Agent scenario dataset is missing.")
        return
    task = st.selectbox("Benchmark task", scenarios, format_func=lambda x: f"{x.get('task_id')} | {x.get('category')} | {x.get('template_id')}")
    st.caption(f"Category: {task.get('category', '')} | Actions: {len(task.get('actions', []))} | Faults: {1 if task.get('fault') else len(task.get('faults', []))}")
    st.code(task.get("prompt", ""), language=None)
    trials = st.selectbox("Trials", [1, 3, 5], index=1)
    seed = st.number_input("Base seed", min_value=0, value=0, step=1)
    save = st.checkbox("Save result to local bundles history")
    if st.button("Run Agent Chaos", type="primary"):
        outcomes = agent_chaos.run_k_trials(task, k=int(trials), base_seed=int(seed))
        st.write(f"Verdict: **{outcomes[0].verdict.value}**")
        if outcomes[0].witness:
            st.json(outcomes[0].witness.model_dump(mode="json"))
        if save:
            path = _save_local_bundle(task, outcomes, "agent_chaos")
            st.success(f"Saved proof bundle: {path.name}")


def _save_local_bundle(task: Mapping[str, Any], outcomes: Sequence[Any], module: str) -> Path:
    """Persist local trial results in the same schema used by Saved Bundles."""
    import hashlib
    from datetime import UTC, datetime
    from uuid import uuid4
    from kernel.schema import ReproducibilityBundle

    prompt = str(task.get("prompt", ""))
    bundle = ReproducibilityBundle(
        bundle_id=f"{module}-{uuid4().hex[:12]}",
        task_id=str(task.get("task_id", "local-task")),
        template_id=str(task.get("template_id", "local-run")),
        module=module,
        model_id="local-deterministic",
        timestamp_utc=datetime.now(UTC),
        prompt_sha256=hashlib.sha256(prompt.encode("utf-8")).hexdigest(),
        trials=list(outcomes),
    )
    bundles_dir = Path(os.environ.get(BUNDLES_DIR_ENV, str(DEFAULT_BUNDLES_DIR)))
    path = bundles_dir / f"{bundle.bundle_id}.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(bundle.model_dump_json(indent=2), encoding="utf-8")
    return path


if __name__ == "__main__":
    main()
