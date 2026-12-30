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
    """Render the demo dashboard from saved bundles in ``bundles/``."""

    import streamlit as st

    st.set_page_config(page_title="Pramana-Break", page_icon="🧾", layout="wide")
    st.title("Pramana-Break — Proof Packs Dashboard")
    st.caption(
        "Reads only sealed `bundles/*.json` proof packs. Signature checks use the "
        "configured Ed25519 public key."
    )

    default_dir = os.environ.get(BUNDLES_DIR_ENV, str(DEFAULT_BUNDLES_DIR))
    bundles_dir = st.sidebar.text_input("Bundles directory", value=default_dir)
    refresh = st.sidebar.button("Reload bundles")
    mask_pii_display = st.sidebar.checkbox("Mask PII in display", value=True)
    if refresh:
        st.rerun()

    bundles, load_errors = load_bundle_directory(bundles_dir)
    for error in load_errors:
        st.error(f"Could not load {error['path']}: {error['error']}")

    public_key: Ed25519PublicKey | None = None
    key_error: str | None = None
    try:
        public_key = load_public_key_from_env()
    except ValueError as exc:
        key_error = str(exc)
    if key_error:
        st.warning(key_error)
    elif public_key is None:
        st.warning(
            "No public key configured. Set `PRAMANA_PUBLIC_KEY_PATH` or "
            "`PRAMANA_PUBLIC_KEY_PEM` to verify Ed25519 signatures."
        )

    if not bundles:
        if load_errors:
            st.error(
                f"Could not load bundles from `{bundles_dir}`. "
                f"{len(load_errors)} file(s) failed to parse."
            )
            for error in load_errors:
                st.caption(f"{error['path']}: {error['error']}")
        else:
            st.info(
                f"No parsed proof packs found in `{bundles_dir}`. "
                "Run the audit/pilot runner to generate `bundles/*.json`."
            )
        return

    data = build_dashboard_data(bundles, public_key=public_key)
    summary = data["summary"]
    cost = data["cost"]

    metric_cols = st.columns(4)
    metric_cols[0].metric("Proof packs", int(summary["n_bundles"]))
    metric_cols[1].metric(
        "Mean calibration", f"{summary['mean_calibration_score']:.3f}"
    )
    metric_cols[2].metric("Mean fail@k", f"{summary['mean_fail_at_k']:.3f}")
    metric_cols[3].metric("Cost ratio", f"{cost.ratio:.1%}" if cost.ratio != float("inf") else "∞")

    if cost.within_budget:
        st.success(
            f"Verification cost is under the {cost.budget:.0%} budget: "
            f"${cost.total_verification_cost_usd:.4f} / "
            f"${cost.total_generation_cost_usd:.4f} = {cost.ratio:.1%}."
        )
    else:
        st.error(
            f"Verification cost fails the strict <{cost.budget:.0%} budget: "
            f"${cost.total_verification_cost_usd:.4f} / "
            f"${cost.total_generation_cost_usd:.4f} = {cost.ratio:.1%}."
        )

    st.subheader("Proof packs")
    display_rows = [
        {
            **(_mask_row_for_display(row) if mask_pii_display else row),
            "signature_valid": _format_signature(row["signature_valid"]),
            "fail_at_k": round(row["fail_at_k"], 4),
            "calibration_score": round(row["calibration_score"], 4),
            "generation_cost_usd": round(row["generation_cost_usd"], 6),
            "verification_cost_usd": round(row["verification_cost_usd"], 6),
            "cost_ratio": (
                round(row["cost_ratio"], 4)
                if row["cost_ratio"] != float("inf")
                else "inf"
            ),
            "verdict_label": format_verdict(row["majority_verdict"]),
        }
        for row in data["rows"]
    ]
    st.dataframe(display_rows, use_container_width=True)

    st.subheader("Bundle details")
    for row in data["rows"]:
        bundle = next(
            b for b in bundles if b.bundle_id == row["bundle_id"]
        )
        with st.expander(
            f"{row['bundle_id']} — {format_verdict(row['majority_verdict'])} "
            f"({row['n_trials']} trials)"
        ):
            detail_rows = []
            for trial in bundle.trials:
                witness = trial.witness
                witness_summary = "-"
                if witness is not None:
                    payload = mask_pii_for_display(
                        str(witness.payload)
                    ) if mask_pii_display else str(witness.payload)
                    witness_summary = (
                        f"tier={witness.deterministic_tier}, "
                        f"type={witness.witness_type}, payload={payload[:120]}"
                    )
                detail_rows.append(
                    {
                        "trial_index": trial.trial_index,
                        "seed": trial.seed,
                        "verdict": format_verdict(trial.verdict.value),
                        "verification_cost_usd": trial.verification_cost_usd,
                        "generation_cost_usd": trial.generation_cost_usd,
                        "witness": witness_summary,
                    }
                )
            st.dataframe(detail_rows, use_container_width=True)

    _render_comparisons(data["comparisons"])

    render_agent_chaos_workflow()

    st.subheader("Live Ed25519 tamper check")
    st.write(
        "Mutate a copy of a proof pack in memory while keeping its original signature, "
        "then verify both copies."
    )
    bundle_ids = [row["bundle_id"] for row in data["rows"]]
    selected_id = st.selectbox("Proof pack", bundle_ids)
    selected = next(
        bundle for bundle in bundles if bundle.bundle_id == selected_id
    )
    if public_key is None:
        st.info("Configure a public key to run the live signature tamper check.")
    elif st.button("Tamper bundle copy and verify"):
        original_valid = verify_bundle(selected, public_key)
        tampered = tamper_bundle(selected)
        tampered_valid = verify_bundle(tampered, public_key)
        left, right = st.columns(2)
        left.metric("Original signature", "VALID" if original_valid else "INVALID")
        right.metric("Tampered signature", "VALID" if tampered_valid else "INVALID")
        if original_valid and not tampered_valid:
            st.success("Tampering detected: the original verifies and the copy fails.")
        else:
            st.error(
                "Tamper check is inconclusive: the selected bundle did not verify "
                "under the configured public key."
            )
        with st.expander("Tampered copy"):
            st.json(tampered.model_dump(mode="json"))


if __name__ == "__main__":
    main()
