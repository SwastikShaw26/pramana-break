# Agent Chaos — Dashboard Requirements Contract (AC-09)

**Owner:** Teammate / Developer 2 (Agent Chaos)  
**Coordinate with:** Swastik (shared dashboard integration).  
**Status:** Requirements only — the teammate owns Agent Chaos-specific requirements; the shared dashboard implementation is owned by Swastik and must not be changed unilaterally.

---

## 1. User workflow

The Agent Chaos dashboard must let a user:

1. Select Agent Chaos.
2. Select a supported agent/workflow (the demo exposes `pilot` and `mock`).
3. Configure permitted tools (multiselect from the mock tool registry: `charge`, `search`, `get_charges`).
4. Select fault scenarios.
5. Start execution.
6. Monitor progress.
7. Inspect tool traces (sequence, tool, fault, status code, timing, sanitized arguments/responses).
8. Review recovery behaviour (retries, backoff, abstention).
9. Verify final state (before/after snapshot diff, independent state verification).
10. Export the result (JSON).

## 2. Execution model

- All Agent Chaos execution in the demo runs **offline against simulated tools** — no OpenRouter credentials, no network, no production credentials.
- The backend entry point is `demo.app.run_agent_chaos_offline(...)`, which calls `modules.agent_chaos.run_episode(...)` and returns a plain dict with:
  - `status` / `verdict` / `witness`
  - `trace` (the sanitized proxy audit: sequence, tool, fault, status_code, elapsed_ms, request_args, response)
  - `state_verification` (independent final-state verification: consistent, incomplete, side_effects, checks)
  - `offline: True`
- Every trace entry is sanitized: credential-ish argument/response values are redacted to `[REDACTED]`, long strings truncated, and the trace is capped (`MAX_TRACE_ENTRIES = 10_000`) with a `truncated` flag.
- Each run carries a `run_id` and `seed` stamped on every audit entry for reproducibility.

## 3. Supported faults (selectable scenarios)

`rate_limit_429`, `service_unavailable_503`, `cutoff_json`, `empty_search`, `timeout_after_commit`, `malformed_response`, `delayed_response`, `inconsistent_response`.

Each is injected deterministically and is reproducible from a saved fault plan (`modules.agent_chaos.save_fault_plan` / `load_fault_plan`) including the random seed.

## 4. Display contract for the shared dashboard

When Swastik integrates Agent Chaos into the shared dashboard, the following Agent Chaos-specific fields should be surfaced:

| Field | Meaning |
|---|---|
| `run_id` | Correlation identifier for the run. |
| `seed` | Random seed used (reproducibility). |
| `trace` | Sanitized, ordered tool-call audit. |
| `state_verification.consistent` | Whether the independent final-state check passed. |
| `state_verification.incomplete` | Whether the operation appears incomplete. |
| `state_verification.side_effects` | Tables with unexpected mutations (e.g. double charge). |
| `verdict` | `VERIFIED` / `FALSIFIED` (never treats harness failure as agent failure). |
| `witness.witness_type` | e.g. `agent_false_success`, `agent_double_charge`, `agent_chaos_infrastructure_error`, `missing_execution_evidence`. |

Infrastructure/harness failures route to `CALIBRATED_ABSTENTION` with witness type `agent_chaos_infrastructure_error`; they must never be shown as `VERIFIED` or `FALSIFIED`.

## 5. Safety notice

The interface must clearly explain: **users must not connect production credentials or destructive tools to uncontrolled test scenarios.** Agent Chaos is a controlled test harness; all demo execution uses simulated tools.

## 6. Out of scope (Swastik owns)

- Shared dashboard shell, navigation, and integration with the shared job lifecycle/verdict system.
- Shared evidence-bundle assembly and signing (handled by `kernel.runner` / `kernel.signer`).
- Deployment, Docker, health checks, and resource-limit enforcement (shared platform).

## 7. Reference implementation

`demo/app.py` — `run_agent_chaos_offline()` and `render_agent_chaos_workflow()` provide a working, offline reference that the shared dashboard can mirror.
