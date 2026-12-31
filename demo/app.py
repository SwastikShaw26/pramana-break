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

from kernel.runner import load_and_verify_bundle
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
    public_key: Ed25519PublicKey | None = None,
) -> tuple[list[ReproducibilityBundle], list[dict[str, str]]]:
    """Read ``bundles/*.json`` while collecting per-file validation errors.

    If a public key is provided, bundles are loaded with signature verification.
    """

    directory = Path(bundles_dir)
    if not directory.is_dir():
        return [], [{"path": str(directory), "error": "bundle directory not found"}]
    bundles: list[ReproducibilityBundle] = []
    errors: list[dict[str, str]] = []
    for path in sorted(directory.glob("*.json")):
        try:
            if public_key is not None:
                bundle = load_and_verify_bundle(path, public_key)
            else:
                bundle = ReproducibilityBundle.model_validate_json(
                    path.read_text(encoding="utf-8")
                )
            bundles.append(bundle)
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
    import json
    import shutil

    import streamlit as st

    from modules import claim_witness, code_witness

    root = Path(__file__).resolve().parents[1]
    st.set_page_config(page_title="Pramana-Break", page_icon="🧾", layout="centered")
    st.sidebar.title("Pramana-Break")
    st.sidebar.caption("Local verification prototype")
    page = st.sidebar.radio(
        "Navigate", ["Overview", "Code Witness", "Claim Witness", "Agent Chaos", "Saved Bundles"]
    )
    salt = os.environ.get("PRAMANA_HMAC_SALT", "")
    if not salt or salt == "change-me-to-a-long-random-secret":
        st.sidebar.warning(
            "PRAMANA_HMAC_SALT is not configured with a private value. "
            "PII-bearing content is blocked fail-closed."
        )

    bundles_dir = Path(os.environ.get(BUNDLES_DIR_ENV, str(DEFAULT_BUNDLES_DIR)))
    try:
        public_key = load_public_key_from_env()
    except ValueError as exc:
        public_key = None
        st.sidebar.warning(str(exc))
    bundles, errors = load_bundle_directory(bundles_dir, public_key=public_key)
    for error in errors:
        st.sidebar.error(f"Could not load {error['path']}: {error['error']}")
    data = build_dashboard_data(bundles, public_key=public_key)

    def dataset(name: str) -> list[dict[str, Any]]:
        try:
            raw = json.loads((root / "datasets" / name).read_text(encoding="utf-8"))
            return raw if isinstance(raw, list) else []
        except (OSError, ValueError):
            return []

    if page == "Overview":
        st.title("Pramana-Break prototype")
        st.caption(
            "Local witness-first verification dashboard. "
            "Only real backend executions and saved bundles are displayed."
        )
        st.subheader("Module readiness")
        docker_available = shutil.which("docker")
        st.dataframe([
            {
                "module": "Code Witness",
                "status": "Available" if docker_available else "Unavailable",
                "detail": (
                    "Deterministic registry lookup, Docker Hypothesis property testing, "
                    "and Docker CodeQL analysis"
                    if docker_available
                    else "Docker daemon or sandbox images unavailable; build both sandbox images"
                ),
            },
            {
                "module": "Agent Chaos",
                "status": "Available",
                "detail": "Real deterministic scenario engine with verdict and witness trace",
            },
            {
                "module": "Claim Witness",
                "status": "Available",
                "detail": "Offline statute supersession and Indic twin bias checks",
            },
            {
                "module": "Statistics & Saved Bundles",
                "status": "Available",
                "detail": "Pooled calibration statistics and local bundle history",
            },
        ], hide_index=True, use_container_width=True)
        st.caption(
            f"Datasets on disk — Code tasks: {len(dataset('code_35.json'))} "
            f"| Agent tasks: {len(dataset('agent_30.json'))} "
            f"| Claim tasks: {len(dataset('legal_indic_70.json'))}"
        )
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
        st.caption(
            "Deterministic scenario engine covering retries, rollback, "
            "idempotency, malformed observations, abstention, human review, "
            "and contract violations."
        )
        scenarios = dataset("agent_30.json") or dataset("agent_chaos_scenarios.json")
        _render_scenario_runner(st, scenarios)
    elif page == "Claim Witness":
        st.title("Claim Witness")
        st.caption(
            "Offline statute supersession and Indic twin bias checks. "
            "NLI factual verification requires optional ML dependencies."
        )
        tasks = dataset("legal_indic_70.json")
        if tasks:
            task = st.selectbox(
                "Benchmark task",
                tasks,
                format_func=lambda x: (
                    f"{x.get('task_id')} | {x.get('category')} | {x.get('template_id')}"
                ),
            )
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
                outcomes = [
                    claim_witness.run_trial(task_input, trial_index=i, seed=int(seed) + i)
                    for i in range(int(trials))
                ]
                st.success(f"Verdict: {outcomes[0].verdict.value}")
                if outcomes[0].witness:
                    st.json(outcomes[0].witness.model_dump(mode="json"))
                if save:
                    path = _save_local_bundle(task_input, outcomes, "claim_witness")
                    st.success(f"Saved proof bundle: {path.name}")
    else:
        st.title("Code Witness")
        st.caption(
            "Deterministic Tier 0 registry lookup, Tier 1 Docker Hypothesis "
            "property testing, and Tier 2 Docker CodeQL analysis on candidate "
            "code you provide."
        )
        st.caption(
            "Supported languages: Python, JavaScript/TypeScript. "
            "Max file size: 50 KB. Docker must be running for Tier 1/2 checks."
        )

        tasks = dataset("code_35.json")
        if not tasks:
            st.error("Code dataset is missing.")
        else:
            task = st.selectbox(
                "Benchmark task (optional — provides prompt and property tests)",
                tasks,
                format_func=lambda x: (
                    f"{x.get('task_id')} | {x.get('category')} | {x.get('template_id')}"
                ),
                index=None,
                placeholder="Select a benchmark task or provide custom input below",
            )

            st.divider()

            # --- Input Section ---
            st.subheader("Candidate Code")
            col1, col2 = st.columns([2, 1])

            with col1:
                candidate = st.text_area(
                    "Candidate code",
                    height=200,
                    placeholder="Paste the candidate implementation to verify...",
                    help=(
    "Paste your implementation here. "
    "Supported languages: Python, JavaScript, TypeScript."
),
                )

                uploaded_file = st.file_uploader(
                    "Or upload a file",
                    type=["py", "js", "ts", "jsx", "tsx"],
                    help="Upload a source file (max 50 KB). Overrides the text area if provided.",
                )

            with col2:
                st.markdown("**Reference Implementation (Optional)**")
                st.caption(
    "Provide a reference "
    "implementation for Tier-3 differential verification."
)
                reference = st.text_area(
                    "Reference code",
                    height=200,
                    placeholder=(
    "Paste a reference implementation "
    "for differential verification..."
),
                    help=(
    "Optional. If provided, candidate output "
    "will be compared against this reference."
),
                )

                ref_file = st.file_uploader(
                    "Or upload reference file",
                    type=["py", "js", "ts", "jsx", "tsx"],
                    help="Upload a reference implementation file.",
                )

            st.divider()

            # --- Verification Objective ---
            st.subheader("Verification Objective")
            objective = st.text_area(
                "What should the code do? What properties should hold?",
                height=80,
                placeholder=(
    "e.g., 'The function should correctly sort a list of "
    "integers in ascending order without modifying the "
    "original list.'"
),
                help=(
    "Describe the expected behavior. "
    "This is used for context in the verification report."
),
            )

            st.divider()

            # --- Configuration ---
            st.subheader("Configuration")
            c1, c2, c3 = st.columns(3)
            trials = c1.selectbox(
                "Trials", [1, 3, 5], index=0, help="Number of deterministic trials (1 = fastest)"
            )
            seed = c2.number_input("Base seed", min_value=0, value=0, step=1)
            c3.number_input(
                "Timeout (seconds)", min_value=10, max_value=600, value=120, step=10,
                help="Total timeout for the verification run"
            )

            c4, c5 = st.columns(2)
            language = c4.selectbox(
                "Language",
                ["python", "javascript", "typescript"],
                index=0,
                help="Programming language of the candidate code",
            )
            entry_point = c5.text_input(
                "Entry point",
                value="main",
                help="Function name to test (e.g., 'main', 'solve', 'handler')",
            )

            save = st.checkbox("Save result to local bundles history")

            # --- Run Verification ---
            if st.button("Run Code Witness", type="primary", use_container_width=True):
                # --- Input Validation ---
                candidate_code = candidate
                if uploaded_file:
                    candidate_code = uploaded_file.read().decode("utf-8")
                    if len(candidate_code) > 50000:
                        st.error("Uploaded file exceeds 50 KB limit.")
                        st.stop()

                reference_code = reference
                if ref_file:
                    reference_code = ref_file.read().decode("utf-8")
                    if len(reference_code) > 50000:
                        st.error("Reference file exceeds 50 KB limit.")
                        st.stop()

                if not candidate_code or not candidate_code.strip():
                    st.error("Candidate code is required.")
                    st.stop()

                if not objective or not objective.strip():
                    st.error("Verification objective is required.")
                    st.stop()

                # Build task input
                task_input = {
                    **task,
                    "candidate_code": candidate_code,
                    "reference_code": reference_code,
                    "objective": objective,
                    "language": language,
                    "entry_point": entry_point,
                }

                # Remove None values
                task_input = {k: v for k, v in task_input.items() if v is not None}

                # Run verification with progress
                progress_bar = st.progress(0, text="Starting verification...")
                status_text = st.empty()

                try:
                    outcomes = []
                    for i in range(int(trials)):
                        progress = (i + 1) / int(trials)
                        progress_bar.progress(
    progress, text=f"Running trial {i+1}/{int(trials)}..."
)
                        status_text.text(f"Running trial {i+1}/{int(trials)}...")

                        outcome = code_witness.run_trial(
                            task_input,
                            trial_index=i,
                            seed=int(seed) + i,
                        )
                        outcomes.append(outcome)

                    progress_bar.progress(1.0, text="Verification complete!")
                    status_text.text("Verification complete!")

                    # --- Results ---
                    st.divider()
                    st.subheader("Results")

                    verdict = outcomes[0].verdict
                    verdict_colors = {
                        "VERIFIED": "success",
                        "FALSIFIED": "error",
                        "HUMAN_REVIEW_REQUIRED": "warning",
                        "CALIBRATED_ABSTENTION": "info",
                    }
                    verdict_color = verdict_colors.get(verdict.value, "info")

                    if verdict_color == "success":
                        st.success(f"### Verdict: {verdict.value}")
                    elif verdict_color == "error":
                        st.error(f"### Verdict: {verdict.value}")
                    elif verdict_color == "warning":
                        st.warning(f"### Verdict: {verdict.value}")
                    else:
                        st.info(f"### Verdict: {verdict.value}")

                    # Verdict explanation
                    verdict_explanations = {
                        "VERIFIED": (
                            "All applicable checks passed. "
                            "The candidate code passed all deterministic checks."
                        ),
                        "FALSIFIED": (
                            "A proven witness was found. "
                            "The candidate code failed a deterministic check."
                        ),
                        "HUMAN_REVIEW_REQUIRED": (
                            "Verification could not be completed automatically. "
                            "Some checks were unavailable or inconclusive."
                        ),
                        "CALIBRATED_ABSTENTION": (
                            "Verification abstained with calibrated confidence."
                        ),
                    }
                    st.caption(verdict_explanations.get(verdict.value, ""))

                    st.divider()

                    # --- Evidence Display ---
                    if outcomes[0].witness:
                        st.subheader("Evidence")
                        witness = outcomes[0].witness
                        st.write(f"**Witness Type:** {witness.witness_type}")
                        st.write(f"**Deterministic Tier:** {witness.deterministic_tier}")

                        payload = witness.payload
                        if isinstance(payload, dict):
                            # Show counterexample if present
                            if "counterexample" in payload:
                                st.subheader("Counterexample")
                                st.code(payload["counterexample"])

                            # Show failure summary
                            if "failure_summary" in payload:
                                st.subheader("Failure Summary")
                                st.code(payload["failure_summary"])

                            # Show CodeQL finding details
                            if "ruleId" in payload:
                                st.subheader("CodeQL Finding")
                                col_a, col_b = st.columns(2)
                                col_a.metric("Rule ID", payload.get("ruleId", "N/A"))
                                col_b.metric("Category", payload.get("category", "N/A"))
                                if "severity" in payload:
                                    col_b.metric("Severity", payload["severity"])
                                if "file" in payload:
                                    col_a.metric("File", payload["file"])
                                if "line" in payload:
                                    col_a.metric("Line", payload["line"])

                            # Show differential verification details
                            if "difference_type" in payload:
                                st.subheader("Differential Verification Difference")
                                col_a, col_b = st.columns(2)
                                col_a.write(f"**Type:** {payload.get('difference_type', 'N/A')}")
                                col_b.write(f"**Test Index:** {payload.get('test_index', 'N/A')}")
                                if "candidate_stdout" in payload:
                                    st.subheader("Candidate Output")
                                    st.code(payload["candidate_stdout"])
                                if "reference_stdout" in payload:
                                    st.subheader("Reference Output")
                                    st.code(payload["reference_stdout"])

                            # Show environment metadata
                            if "environment" in payload:
                                with st.expander("Environment Metadata"):
                                    env = payload["environment"]
                                    st.json(env)

                            # Show manifest issues
                            if "manifest_issues" in payload:
                                issues = payload["manifest_issues"]
                                if issues:
                                    st.subheader("Manifest Issues")
                                    for issue in issues:
                                        st.warning(
    f"{issue.get('severity', 'info').upper()}: "
    f"{issue.get('code', '')} - {issue.get('message', '')}"
)

                    st.divider()

                    # --- Execution Limitations ---
                    st.subheader("Execution Limitations")
                    st.caption(
                        "• Tier 0: Registry lookups only (no code execution)\n"
                        "• Tier 1: Property-based testing in hardened Docker sandbox "
                        "(no network, read-only FS)\n"
                        "• Tier 2: CodeQL static analysis in hardened Docker sandbox\n"
                        "• Tier 3: Differential verification against reference "
                        "implementation\n"
                        "• All code execution occurs in hardened Docker containers "
                        "with resource limits\n"
                        "• No untrusted code is executed on the host system"
                    )

                    # --- Download Bundle ---
                    st.divider()
                    if st.button("Download Evidence Bundle", type="secondary"):
                        # Save bundle and provide download
                        task_input = {
                            **task,
                            "candidate_code": candidate_code,
                            "reference_code": reference_code,
                            "objective": objective,
                            "language": language,
                            "entry_point": entry_point,
                        }
                        task_input = {k: v for k, v in task_input.items() if v is not None}

                        with st.spinner("Preparing evidence bundle..."):
                            outcomes = [
                                code_witness.run_trial(
                                    task_input, trial_index=i, seed=int(seed) + i
                                )
                                for i in range(int(trials))
                            ]
                            path = _save_local_bundle(task_input, outcomes, "code_witness")
                            bundle_json = Path(path).read_text(encoding="utf-8")
                            st.download_button(
                                label="Download Evidence Bundle (JSON)",
                                data=bundle_json,
                                file_name=f"evidence-{task.get('task_id', 'custom')}.json",
                                mime="application/json",
                            )
                            st.success(f"Bundle saved to {path.name}")

                    st.divider()

                    # --- Raw Evidence ---
                    with st.expander("Raw Evidence (JSON)"):
                        st.json(outcomes[0].model_dump(mode="json"))

                except Exception as e:
                    st.error(f"Verification failed: {e}")
                    st.exception(e)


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
        st.dataframe(
            [
                {"verdict": key, "count": value}
                for key, value in counts.items()
            ],
            hide_index=True,
            use_container_width=True,
        )


def _render_scenario_runner(st: Any, scenarios: Sequence[Mapping[str, Any]]) -> None:
    from modules import agent_chaos
    if not scenarios:
        st.error("Agent scenario dataset is missing.")
        return
    task = st.selectbox(
        "Benchmark task",
        scenarios,
        format_func=lambda x: (
            f"{x.get('task_id')} | {x.get('category')} | {x.get('template_id')}"
        ),
    )
    st.caption(
        f"Category: {task.get('category', '')} | "
        f"Actions: {len(task.get('actions', []))} | "
        f"Faults: {1 if task.get('fault') else len(task.get('faults', []))}"
    )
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
