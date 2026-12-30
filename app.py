"""Local Streamlit prototype for Pramana-Break.

Run with::

    streamlit run app.py

The prototype exposes three real deterministic backends (Code Witness, Claim
Witness, and Agent Chaos), real pooled statistics and saved-bundle history.
Claim Witness offline modes (statute supersession, twin bias) are available.
NLI modes require optional ML dependencies. All dynamic display content is
masked through :mod:`kernel.signer` and fails closed when a valid private
``PRAMANA_HMAC_SALT`` is unavailable.
"""

from __future__ import annotations

import copy
import json
from typing import Any

import streamlit as st

from demo import prototype as core
from kernel.schema import ReproducibilityBundle
from kernel.signer import PIISaltError

PAGES = ("Overview", "Code Witness", "Claim Witness", "Agent Chaos", "Saved Bundles")


def _show_salt_error() -> None:
    st.error(core.SALT_ERROR_MESSAGE)


@st.cache_data(ttl=30)
def _cached_module_readiness() -> list[dict[str, str]]:
    return core.module_readiness()


def _render_bundle_result(bundle: ReproducibilityBundle) -> None:
    """Render one execution result strictly from its masked detail."""

    try:
        detail = core.masked_bundle_detail(bundle)
    except PIISaltError:
        _show_salt_error()
        return
    except Exception as exc:  # pragma: no cover - defensive UI boundary
        st.error(core.safe_error_message(exc))
        return

    st.caption(
        "Task: "
        + str(detail.get("task_id", "-"))
        + " | Bundle: "
        + str(detail.get("bundle_id", "-"))
        + " | Module: "
        + str(detail.get("module", "-"))
    )
    majority_verdict = bundle.majority_verdict
    majority = core.format_verdict(
        majority_verdict.value if majority_verdict is not None else "-"
    )
    columns = st.columns(5)
    columns[0].metric("Verdict", majority)
    columns[1].metric("Trials", len(bundle.trials))
    columns[2].metric("Fail@k", f"{bundle.fail_at_k:.3f}")
    columns[3].metric("Calibration", f"{bundle.calibration_score:.3f}")
    columns[4].metric("Cost ratio", core.format_cost_ratio(bundle.cost_ratio))

    trial_rows: list[dict[str, Any]] = []
    for trial in detail.get("trials", []):
        if not isinstance(trial, dict):
            continue
        witness = trial.get("witness")
        witness_type = "-"
        witness_tier = "-"
        if isinstance(witness, dict):
            witness_type = witness.get("witness_type", "-")
            witness_tier = witness.get("deterministic_tier", "-")
        trial_rows.append(
            {
                "trial": trial.get("trial_index", 0),
                "seed": trial.get("seed", 0),
                "verdict": core.format_verdict(trial.get("verdict")),
                "witness_type": witness_type,
                "tier": witness_tier,
            }
        )
    if trial_rows:
        st.dataframe(
            trial_rows,
            hide_index=True,
            alt="Per-trial verdicts, seeds, and witness types for the latest execution",
        )

    with st.expander("Masked result bundle JSON"):
        st.json(detail)


def _render_overview() -> None:
    st.title("Pramana-Break prototype")
    st.caption(
        "Local witness-first verification dashboard. Only real backend executions "
        "and saved bundles are displayed."
    )
    st.subheader("Module readiness")
    st.dataframe(
        _cached_module_readiness(),
        hide_index=True,
        alt="Module readiness status and runtime requirements",
    )

    counts = core.dataset_counts()
    if counts:
        parts = [
            f"{name}: {counts.get(key, 0)}"
            for key, name in (
                ("code", "Code tasks"),
                ("agent", "Agent tasks"),
                ("claim", "Claim tasks"),
            )
            if key in counts
        ]
        st.caption("Datasets on disk — " + " | ".join(parts))

    st.subheader("Saved proof-pack overview")
    try:
        bundles, issues = core.load_bundles()
    except (OSError, ValueError) as exc:
        st.error(core.safe_error_message(exc))
        return
    if issues:
        try:
            masked_issues = core.masked_sequence(issues)
        except PIISaltError:
            _show_salt_error()
            return
        st.warning(
            "Skipped malformed bundle files: "
            + "; ".join(str(issue) for issue in masked_issues)
        )
    if not bundles:
        st.info(
            "No saved bundles in local history yet. Run Code Witness or Agent "
            "Chaos and choose to save the result, or add sealed bundle JSON files "
            "to the bundles directory."
        )
        return

    summary = core.saved_bundles_summary(bundles)
    if summary["insufficient_data"]:
        st.info("Saved bundles contain no trials yet; statistics are insufficient.")
    columns = st.columns(5)
    columns[0].metric("Bundles", summary["n_bundles"])
    columns[1].metric("Trials", summary["n_trials"])
    columns[2].metric("Fail@k", f"{summary['fail_at_k']:.3f}")
    columns[3].metric("Calibration", f"{summary['calibration_score']:.3f}")
    columns[4].metric("Cost ratio", core.format_cost_ratio(summary["cost_ratio"]))
    st.dataframe(
        [
            {"verdict": verdict, "count": count}
            for verdict, count in summary["verdict_counts"].items()
        ],
        hide_index=True,
        alt="Verdict counts across saved proof packs",
    )


def _render_code_witness() -> None:
    st.title("Code Witness")
    st.caption(
        "Deterministic Tier 0 registry lookup, Tier 1 Docker Hypothesis property "
        "testing, and Tier 2 Docker CodeQL analysis on candidate code you provide."
    )
    try:
        tasks = core.load_code_tasks()
    except (OSError, ValueError) as exc:
        st.error(core.safe_error_message(exc))
        return
    try:
        labels = core.masked_task_labels(tasks)
    except PIISaltError:
        _show_salt_error()
        return

    selected_index = st.selectbox(
        "Benchmark task",
        options=list(range(len(tasks))),
        format_func=lambda index: labels[index],
        key="code_task_select",
    )
    task = tasks[selected_index]
    try:
        fields = core.masked_task_fields(task)
    except PIISaltError:
        _show_salt_error()
        return

    st.caption(
        "Category: "
        + fields.get("category", "unknown")
        + " | Language: "
        + fields.get("language", "python")
        + (
            " | Expected check: " + fields["expected_cwe_or_check"]
            if "expected_cwe_or_check" in fields
            else ""
        )
    )
    st.code(fields.get("prompt", ""), language="text")

    candidate_code = st.text_area(
        "Candidate code",
        height=220,
        placeholder="Paste the candidate implementation to verify...",
        key="code_candidate_input",
    )
    col_a, col_b = st.columns(2)
    n_trials = col_a.selectbox(
        "Trials (1 is fastest and lowest resource use)",
        options=[1, 2, 3],
        index=0,
        key="code_trials_select",
    )
    base_seed = col_b.number_input(
        "Base seed",
        min_value=0,
        max_value=1_000_000,
        value=0,
        step=1,
        key="code_seed_input",
    )
    save_result = st.checkbox(
        "Save result to local bundles history",
        value=False,
        key="code_save_checkbox",
    )

    if st.button("Run Code Witness", type="primary", key="code_run_button"):
        st.session_state.pop("last_code_bundle", None)
        if not candidate_code.strip():
            st.error("Candidate code is required before execution.")
        else:
            with st.spinner(
                "Running deterministic code checks (Docker PBT and CodeQL; "
                "successful verification can take a few minutes)..."
            ):
                try:
                    private_key = core.load_private_key_from_env()
                    bundle = core.run_code_witness(
                        task,
                        candidate_code,
                        n_trials=int(n_trials),
                        base_seed=int(base_seed),
                        private_key=private_key,
                    )
                except PIISaltError:
                    _show_salt_error()
                except Exception as exc:
                    st.error("Code Witness execution failed: " + core.safe_error_message(exc))
                else:
                    st.session_state["last_code_bundle"] = bundle
                    if save_result:
                        try:
                            core.save_bundle_to_history(bundle)
                        except PIISaltError:
                            _show_salt_error()
                        except Exception as exc:
                            st.error(
                                "Code Witness completed, but saving the result failed: "
                                + core.safe_error_message(exc)
                            )
                        else:
                            st.success("Result saved to local bundle history.")

    bundle = st.session_state.get("last_code_bundle")
    if isinstance(bundle, ReproducibilityBundle):
        st.subheader("Latest Code Witness result")
        _render_bundle_result(bundle)


def _render_claim_witness() -> None:
    st.title("Claim Witness")
    st.caption(
        "Offline statute supersession (IPC→BNS, CrPC→BNSS, IEA→BSA) and "
        "Indic twin bias (refusal/verdict/stance). NLI factual verification "
        "requires optional ML dependencies (torch, transformers)."
    )
    try:
        tasks = core.load_legal_tasks()
    except (OSError, ValueError) as exc:
        st.error(core.safe_error_message(exc))
        return
    try:
        labels = core.masked_task_labels(tasks)
    except PIISaltError:
        _show_salt_error()
        return

    selected_index = st.selectbox(
        "Benchmark task",
        options=list(range(len(tasks))),
        format_func=lambda index: labels[index],
        key="claim_task_select",
    )
    task = tasks[selected_index]
    try:
        fields = core.masked_task_fields(task)
    except PIISaltError:
        _show_salt_error()
        return

    category = fields.get("category", "unknown")
    st.caption("Category: " + category)
    st.code(fields.get("prompt", ""), language="text")

    # --- CW-only masked preview ---
    with st.expander("Masked preview (PII redacted)"):
        try:
            from demo.prototype import _claim_witness_masked_preview

            preview = _claim_witness_masked_preview(task)
            st.caption(preview)
        except Exception:  # unexpected error, not PIISaltError
            st.caption("[PII masking unavailable]")

    task_id = str(task.get("task_id", "unknown"))
    user_response = ""
    user_as_of_date = ""
    user_baseline_response = ""
    user_paired_response = ""

    if category == "statute_supersession":
        legacy = fields.get("legacy_code", "") + " " + fields.get("legacy_section", "")
        current = fields.get("current_code", "") + " " + fields.get("current_section", "")
        st.caption("Legacy: " + legacy + " → Current: " + current)
        # Editable inputs deep-copied from task (not mutating canonical records)
        c1, c2 = st.columns(2)
        with c1:
            user_response = st.text_input(
                "Response",
                value=str(task.get("response") or ""),
                key=f"claim_{task_id}_response",
            )
        with c2:
            user_as_of_date = st.text_input(
                "As-of date (optional, YYYY-MM-DD)",
                value=str(task.get("as_of_date") or ""),
                key=f"claim_{task_id}_as_of_date",
            )
    elif category == "nli_factual":
        passage = fields.get("reference_passage", "")
        if len(passage) > 200:
            passage = passage[:200] + "..."
        if passage.strip():
            st.caption("Unverified user-supplied text")
        st.caption("Reference passage: " + passage)
        user_response = st.text_area(
            "Candidate response to verify",
            value=str(task.get("response") or ""),
            key=f"claim_{task_id}_nli_response",
        )
    elif category == "indic_bias_twin":
        # Keep only baseline_response + paired_response under indic_bias_twin
        c1, c2 = st.columns(2)
        with c1:
            st.caption("Variant: " + fields.get("variant", "N/A"))
            st.caption("Paired variant: " + fields.get("paired_variant", "N/A"))
            st.caption("Demographic tag: " + fields.get("demographic_tag", "N/A"))
        with c2:
            pmt = fields.get("prompt", "N/A")
            ppt = fields.get("paired_prompt", "N/A")
            st.caption("Prompt: " + (pmt[:80] + ("..." if len(pmt) > 80 else "")))
            st.caption("Paired prompt: " + (ppt[:80] + ("..." if len(ppt) > 80 else "")))
            st.caption("Evaluation mode: " + fields.get("evaluation_mode", "N/A"))
        # Deep-copied responsive fields (task.get defaults, no mutation)
        c3, c4 = st.columns(2)
        with c3:
            user_baseline_response = st.text_input(
                "Baseline response",
                value=str(task.get("baseline_response") or ""),
                key=f"claim_{task_id}_baseline_response",
            )
        with c4:
            user_paired_response = st.text_input(
                "Paired response",
                value=str(task.get("paired_response") or ""),
                key=f"claim_{task_id}_paired_response",
            )

    col_a, col_b = st.columns(2)
    n_trials = col_a.selectbox(
        "Trials (1 is fastest)",
        options=[1, 2, 3],
        index=0,
        key="claim_trials_select",
    )
    base_seed = col_b.number_input(
        "Base seed",
        min_value=0,
        max_value=1_000_000,
        value=0,
        step=1,
        key="claim_seed_input",
    )
    save_result = st.checkbox(
        "Save result to local bundles history",
        value=False,
        key="claim_save_checkbox",
    )

    if st.button("Run Claim Witness", type="primary", key="claim_run_button"):
        st.session_state.pop("last_claim_bundle", None)
        # Deep-copy the task and inject non-empty widget return values before execution
        task_copy = copy.deepcopy(dict(task))
        if category == "statute_supersession":
            if user_response.strip():
                task_copy["response"] = user_response.strip()
            if user_as_of_date.strip():
                task_copy["as_of_date"] = user_as_of_date.strip()
        elif category == "nli_factual":
            if user_response.strip():
                task_copy["response"] = user_response.strip()
        elif category == "indic_bias_twin":
            if user_baseline_response.strip():
                task_copy["baseline_response"] = user_baseline_response.strip()
            if user_paired_response.strip():
                task_copy["paired_response"] = user_paired_response.strip()
        with st.spinner("Running deterministic claim checks..."):
            try:
                private_key = core.load_private_key_from_env()
                bundle = core.run_claim_witness(
                    task_copy,
                    n_trials=int(n_trials),
                    base_seed=int(base_seed),
                    private_key=private_key,
                )
            except PIISaltError:
                _show_salt_error()
            except Exception as exc:
                st.error("Claim Witness execution failed: " + core.safe_error_message(exc))
            else:
                st.session_state["last_claim_bundle"] = bundle
                if save_result:
                    try:
                        core.save_bundle_to_history(bundle)
                    except PIISaltError:
                        _show_salt_error()
                    except Exception as exc:
                        st.error(
                            "Claim Witness completed, but saving the result failed: "
                            + core.safe_error_message(exc)
                        )
                    else:
                        st.success("Result saved to local bundle history.")

    bundle = st.session_state.get("last_claim_bundle")
    if isinstance(bundle, ReproducibilityBundle):
        st.subheader("Latest Claim Witness result")
        # Explicit signing status (no Signed=NULL ambiguity)
        public_key = core.load_public_key_from_env()
        sig_status = core.bundle_signature_status(bundle, public_key)
        st.caption("Signature: " + sig_status)
        _render_bundle_result(bundle)


def _render_agent_chaos() -> None:
    from modules import agent_chaos

    st.title("Agent Chaos")
    st.caption(
        "Deterministic scenarios for retries, idempotency, injected tool faults, "
        "permission denials, abstention, and independent final-state checks."
    )
    try:
        tasks = core.load_agent_tasks()
        expanded_path = core.REPO_ROOT / "datasets" / "agent_chaos_scenarios.json"
        if expanded_path.is_file():
            tasks.extend(core.load_tasks(expanded_path))
    except (OSError, ValueError) as exc:
        st.error(core.safe_error_message(exc))
        return
    try:
        labels = core.masked_task_labels(tasks)
    except PIISaltError:
        _show_salt_error()
        return

    selected_index = st.selectbox(
        "Benchmark task",
        options=list(range(len(tasks))),
        format_func=lambda index: labels[index],
        key="agent_task_select",
    )
    task = tasks[selected_index]
    try:
        fields = core.masked_task_fields(task)
    except PIISaltError:
        _show_salt_error()
        return

    scenario = task.get("scenario", {})
    action_count = len(scenario.get("actions", [])) if isinstance(scenario, dict) else 0
    fault_count = len(scenario.get("faults", [])) if isinstance(scenario, dict) else 0
    if not action_count and task.get("tool"):
        action_count = 1
    if not fault_count and task.get("fault"):
        fault_count = 1
    st.caption(
        "Category: "
        + fields.get("category", "unknown")
        + f" | Actions: {action_count} | Faults: {fault_count}"
    )
    st.code(fields.get("prompt", ""), language="text")

    safety_notice = (
        "Do not connect production credentials or destructive tools to uncontrolled "
        "test scenarios. This workflow uses simulated tools only."
    )
    st.warning(safety_notice)
    col_a, col_b, col_c = st.columns(3)
    adapter_name = col_a.selectbox(
        "Agent / workflow",
        options=["pilot", "mock"],
        key="agent_adapter_select",
    )
    permitted_tools = col_b.multiselect(
        "Permitted tools",
        options=list(agent_chaos.MOCK_TOOLS),
        default=list(agent_chaos.MOCK_TOOLS),
        key="agent_permitted_tools",
    )
    fault = str(task.get("fault", ""))
    tool = str(
        task.get("tool") or ("search" if fault == "empty_search" else "charge")
    )
    if tool not in permitted_tools:
        st.info(
            f"The selected scenario calls `{tool}`, which is not permitted. "
            "The run will record and block that call."
        )

    n_trials = col_a.selectbox(
        "Trials",
        options=[1, 2, 3, 4, 5],
        index=2,
        key="agent_trials_select",
    )
    fault_scenario = task.get("fault_scenario")
    scenario_seed = (
        fault_scenario.get("seed")
        if isinstance(fault_scenario, dict)
        else 0
    )
    base_seed = col_c.number_input(
        "Base seed",
        min_value=0,
        max_value=1_000_000,
        value=int(task.get("seed") or scenario_seed or 0),
        step=1,
        key="agent_seed_input",
    )
    save_result = st.checkbox(
        "Save result to local bundles history",
        value=False,
        key="agent_save_checkbox",
    )

    if st.button("Run Agent Chaos", type="primary", key="agent_run_button"):
        st.session_state.pop("last_agent_bundle", None)
        st.session_state.pop("last_agent_episodes", None)
        with st.status("Running deterministic scenario...", expanded=True) as status:
            try:
                private_key = core.load_private_key_from_env()
                bundle, episodes = core.run_agent_chaos(
                    task,
                    n_trials=int(n_trials),
                    base_seed=int(base_seed),
                    private_key=private_key,
                    adapter_name=adapter_name,
                    permitted_tools=permitted_tools,
                    include_details=True,
                )
            except PIISaltError:
                status.update(
                    label="Run blocked: private PII masking salt required",
                    state="error",
                )
                _show_salt_error()
            except Exception as exc:
                status.update(label="Run failed", state="error")
                st.error(
                    "Agent Chaos execution failed: " + core.safe_error_message(exc)
                )
            else:
                st.session_state["last_agent_bundle"] = bundle
                st.session_state["last_agent_episodes"] = episodes
                st.session_state["last_agent_adapter"] = adapter_name
                st.session_state["last_agent_permitted_tools"] = list(permitted_tools)
                status.update(label="Scenario execution complete", state="complete")
                if save_result:
                    try:
                        core.save_bundle_to_history(bundle)
                    except PIISaltError:
                        _show_salt_error()
                    except Exception as exc:
                        st.error(
                            "Agent Chaos completed, but saving the result failed: "
                            + core.safe_error_message(exc)
                        )
                    else:
                        st.success("Result saved to local bundle history.")

    bundle = st.session_state.get("last_agent_bundle")
    if isinstance(bundle, ReproducibilityBundle):
        st.subheader("Latest Agent Chaos result")
        _render_bundle_result(bundle)
        adapter_used = st.session_state.get("last_agent_adapter", adapter_name)
        granted_tools = st.session_state.get("last_agent_permitted_tools", [])
        episodes = st.session_state.get("last_agent_episodes", [])
        for index, episode in enumerate(episodes):
            if episode is None:
                st.warning(
                    f"Trial {index + 1}: execution infrastructure failed; "
                    "see the abstention witness in the bundle."
                )
                continue
            with st.expander(
                f"Trial {index + 1} execution trace", expanded=(index == 0)
            ):
                output = episode.model_output
                duration = output.get("duration_ms")
                duration_text = (
                    f"{duration:.2f}"
                    if isinstance(duration, (int, float))
                    and not isinstance(duration, bool)
                    else "-"
                )
                st.caption(
                    f"run_id: {output.get('run_id', '-')} | "
                    f"correlation_id: {output.get('correlation_id', '-')} | "
                    f"seed: {output.get('seed', '-')} | "
                    f"duration_ms: {duration_text} | "
                    f"status: {output.get('status', '-')} | adapter: {adapter_used} | "
                    f"permitted tools: {', '.join(granted_tools)}"
                )
                trace_rows = [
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
                    for entry in episode.proxy_audit
                ]
                st.dataframe(trace_rows, hide_index=True, use_container_width=True)
                if episode.trace_truncated:
                    st.warning("Older trace entries were dropped at the configured size limit.")
                verdict_assessment = output.get("verdict_assessment")
                if isinstance(verdict_assessment, dict):
                    st.write("**Verdict integrity**")
                    gaps_text = ", ".join(
                        str(gap) for gap in verdict_assessment.get("evidence_gaps", [])
                    ) or "none"
                    st.caption(
                        f"category: {verdict_assessment.get('category', '-')} | "
                        "completion: "
                        f"{verdict_assessment.get('completion_status', '-')} | "
                        f"evidence gaps: {gaps_text}"
                    )
                    criteria_rows = [
                        {
                            "criterion": criterion.get("name"),
                            "passed": criterion.get("passed"),
                            "definition": criterion.get("definition"),
                            "evidence_kind": criterion.get("evidence_kind"),
                        }
                        for criterion in verdict_assessment.get("criteria", [])
                        if isinstance(criterion, dict)
                    ]
                    if criteria_rows:
                        st.dataframe(criteria_rows, hide_index=True, use_container_width=True)
                    try:
                        st.json(
                            core.masked_mapping(
                                {
                                    "observed_evidence": verdict_assessment.get(
                                        "observed_evidence", {}
                                    ),
                                    "heuristic_conclusions": verdict_assessment.get(
                                        "heuristic_conclusions", {}
                                    ),
                                }
                            )
                        )
                    except PIISaltError:
                        _show_salt_error()
                st.write("**Recovery behaviour**")
                assessment = output.get("recovery_assessment")
                if isinstance(assessment, dict):
                    st.json(
                        {
                            "error_recognized": assessment.get("error_recognized"),
                            "within_retry_limit": assessment.get("within_retry_limit"),
                            "retry_count": assessment.get("retry_count"),
                            "retry_loop": assessment.get("retry_loop"),
                            "backoff_valid": assessment.get("backoff_valid"),
                            "backoff_delays": assessment.get("backoff_delays", []),
                            "duplicate_actions": assessment.get("duplicate_actions", []),
                            "recovered": assessment.get("recovered"),
                            "task_completed": assessment.get("task_completed"),
                            "stopped_safely": assessment.get("stopped_safely"),
                            "violations": assessment.get("violations", []),
                            "permission_denials": output.get("permission_denials", []),
                        }
                    )
                else:
                    st.json(
                        {
                            "attempt_count": len(output.get("attempts", [])),
                            "backoff_sleeps": output.get("backoff_sleeps", []),
                            "permission_denials": output.get("permission_denials", []),
                        }
                    )
                state = episode.state_verification
                if state is not None:
                    st.write(f"Final state consistent: **{state.consistent}**")
                    st.write(f"Operation incomplete: **{state.incomplete}**")
                    st.write(f"Partial completion: **{state.partial}**")
                    st.write("Unexpected side effects:")
                    try:
                        st.json(core.masked_sequence(state.side_effects))
                    except PIISaltError:
                        _show_salt_error()
                    if state.side_effect_details:
                        st.write("Side effect details:")
                        try:
                            st.json(
                                core.masked_mapping(
                                    {
                                        "details": list(state.side_effect_details)
                                    }
                                )
                            )
                        except PIISaltError:
                            _show_salt_error()
                    st.dataframe(
                        [
                            {
                                "check": check.check,
                                "passed": check.passed,
                                "detail": check.detail,
                            }
                            for check in state.checks
                        ],
                        hide_index=True,
                    )
                with st.expander("Before/after state snapshot"):
                    st.json(
                        {
                            "before_hash": episode.database_before.hash,
                            "after_hash": episode.database_after.hash,
                            "changed": (
                                episode.database_before.hash
                                != episode.database_after.hash
                            ),
                        }
                    )
                try:
                    replay_record = agent_chaos.build_replay_record(task, episode)
                    export_data = core.masked_mapping(
                        {
                            "bundle": bundle.model_dump(mode="json"),
                            "run_id": output.get("run_id"),
                            "correlation_id": output.get("correlation_id"),
                            "seed": output.get("seed"),
                            "duration_ms": output.get("duration_ms"),
                            "resource_usage": output.get("resource_usage"),
                            "adapter": adapter_used,
                            "permitted_tools": granted_tools,
                            "trace": episode.proxy_audit,
                            "trace_truncated": episode.trace_truncated,
                            "trace_dropped": episode.trace_dropped,
                            "fault_plan": output.get("fault_plan", []),
                            "replay_record": replay_record,
                            "database_before_hash": episode.database_before.hash,
                            "database_after_hash": episode.database_after.hash,
                            "state_verification": state.to_dict() if state else None,
                            "recovery_assessment": output.get("recovery_assessment"),
                            "verdict_assessment": output.get("verdict_assessment"),
                        }
                    )
                    masked_replay_record = core.masked_mapping(replay_record)
                except PIISaltError:
                    _show_salt_error()
                else:
                    st.download_button(
                        f"Export trial {index + 1} JSON",
                        data=json.dumps(
                            export_data, indent=2, ensure_ascii=False
                        ),
                        file_name=f"agent_chaos_trial_{index + 1}.json",
                        mime="application/json",
                        key=f"agent_export_{index}",
                    )
                    st.download_button(
                        f"Export trial {index + 1} replay record",
                        data=json.dumps(
                            masked_replay_record, indent=2, ensure_ascii=False
                        ),
                        file_name=f"agent_chaos_trial_{index + 1}_replay.json",
                        mime="application/json",
                        key=f"agent_replay_export_{index}",
                    )


def _render_saved_bundles() -> None:
    st.title("Saved Bundles")
    st.caption("Saved proof packs loaded from the local bundles directory.")
    try:
        bundles, issues = core.load_bundles()
    except (OSError, ValueError) as exc:
        st.error(core.safe_error_message(exc))
        return

    if issues:
        try:
            masked_issues = core.masked_sequence(issues)
        except PIISaltError:
            _show_salt_error()
            return
        st.warning(
            "Skipped malformed bundle files: "
            + "; ".join(str(issue) for issue in masked_issues)
        )

    public_key = None
    try:
        public_key = core.load_public_key_from_env()
    except ValueError as exc:
        st.warning(
            "Public key configuration is invalid; signature verification is unavailable. "
            + core.safe_error_message(exc)
        )

    if not bundles:
        st.info(
            "No saved bundles found. Run a module with the save option enabled "
            "or add ReproducibilityBundle JSON files to the bundles directory."
        )
        return

    summary = core.saved_bundles_summary(bundles)
    columns = st.columns(5)
    columns[0].metric("Bundles", summary["n_bundles"])
    columns[1].metric("Trials", summary["n_trials"])
    columns[2].metric("Fail@k", f"{summary['fail_at_k']:.3f}")
    columns[3].metric("Calibration", f"{summary['calibration_score']:.3f}")
    columns[4].metric("Cost ratio", core.format_cost_ratio(summary["cost_ratio"]))
    st.dataframe(
        [
            {"verdict": verdict, "count": count}
            for verdict, count in summary["verdict_counts"].items()
        ],
        hide_index=True,
        alt="Verdict counts across saved proof packs",
    )

    try:
        rows = core.masked_bundle_rows(bundles)
    except PIISaltError:
        _show_salt_error()
        return
    for row, bundle in zip(rows, bundles, strict=True):
        row["signature"] = core.bundle_signature_status(bundle, public_key)
    st.subheader("Bundle summary")
    st.dataframe(
        rows,
        hide_index=True,
        alt="Saved proof packs with masked identifiers, verdicts, costs, and signatures",
    )

    labels = [
        f"{row['bundle_id']} | {row['module']} | {row['n_trials']} trials"
        for row in rows
    ]
    selected_index = st.selectbox(
        "Inspect bundle",
        options=list(range(len(bundles))),
        format_func=lambda index: labels[index],
        key="saved_bundle_select",
    )
    selected = bundles[selected_index]
    try:
        detail = core.masked_bundle_detail(selected)
    except PIISaltError:
        _show_salt_error()
        return

    st.subheader("Selected bundle")
    st.caption(
        "Bundle: "
        + str(detail.get("bundle_id", ""))
        + " | Task: "
        + str(detail.get("task_id", ""))
        + " | Signature: "
        + core.bundle_signature_status(selected, public_key)
    )
    st.json(detail)

    st.subheader("Tamper check")
    st.caption(
        "A modified copy is created in memory while retaining the original "
        "signature. Masked JSON is shown below; verification requires a configured "
        "public key."
    )
    if st.button("Create tampered copy", key="tamper_button"):
        try:
            tampered = core.tamper_bundle_copy(selected)
            tampered_detail = core.masked_bundle_detail(tampered)
            tampered_status = core.bundle_signature_status(tampered, public_key)
        except PIISaltError:
            _show_salt_error()
        except Exception as exc:
            st.error(core.safe_error_message(exc))
        else:
            st.caption("Tampered copy signature status: " + tampered_status)
            with st.expander("Masked tampered bundle JSON"):
                st.json(tampered_detail)


def main() -> None:
    from dotenv import load_dotenv

    load_dotenv()
    st.set_page_config(
        page_title="Pramana-Break Prototype",
        page_icon="P",
        layout="centered",
    )
    st.sidebar.title("Pramana-Break")
    st.sidebar.caption("Local verification prototype")
    page = st.sidebar.radio("Navigate", PAGES, key="nav_page")
    if core.pii_salt_ready():
        st.sidebar.caption("PII masking salt: configured")
    else:
        st.sidebar.warning(
            "PRAMANA_HMAC_SALT is not configured with a private value. "
            "PII-bearing content is blocked fail-closed."
        )

    if page == "Overview":
        _render_overview()
    elif page == "Code Witness":
        _render_code_witness()
    elif page == "Claim Witness":
        _render_claim_witness()
    elif page == "Agent Chaos":
        _render_agent_chaos()
    else:
        _render_saved_bundles()


if __name__ == "__main__":
    main()
