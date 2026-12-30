# Agent Chaos — AC-01 Audit Report (current state)

**Owner:** Teammate / Developer 2 (Agent Chaos)  
**Branch:** `feature/agent-chaos-upgrades`  
**Commit:** `f09ae51` (with working-tree changes)  
**Date:** 2026-12-31  
**Scope:** `modules/agent_chaos.py`, `tests/test_agent_chaos.py`, `datasets/agent_30.json`, `datasets/agent_chaos_scenarios.json`, `demo/prototype.py`, root `app.py`, `kernel/schema.py`, `kernel/runner.py`, `kernel/signer.py`

This report documents the current Agent Chaos implementation after the Phase 2 upgrade commits. It supersedes `docs/AGENT_CHAOS_STAGE0_AUDIT.md`, which recorded the pre-upgrade baseline at `f622c4e`. `kernel/schema.py` is locked and was not modified.

---

## (a) Architecture map

```
USER / TASK
    |
EXISTING STREAMLIT INTERFACE (root app.py)
    |
INPUT VALIDATION + demo/prototype.run_agent_chaos(...)
    |
    +-- kernel.runner.run_bundle(module=AgentChaosModule, ...)
    |       |
    |       +-- kernel.runner.run_trials(module.run_trial, n_trials, seeds)
    |               |
    |               +-- modules.agent_chaos.AgentChaosModule.run_trial
    |                       |
    |                       +-- modules.agent_chaos.run_episode_trial
    |                               |
    |                               +-- modules.agent_chaos.run_episode
    |                                       |
    |                                       +-- create_episode_database (SQLite truth DB)
    |                                       +-- snapshot_database (DB_BEFORE)
    |                                       +-- create_proxy_app (FastAPI chaos proxy)
    |                                       |       +-- ProxyState (call counts, audit, run_id, seed, rng)
    |                                       |       +-- PermissionRegistry (deny-by-default tool boundary)
    |                                       |       +-- call_tool endpoint: injects fault or calls handler
    |                                       +-- _agent_output (agent policy: correct / blind_retry / lying)
    |                                       +-- snapshot_database (DB_AFTER)
    |                                       +-- check_agent(task, output) -> WitnessEvidence | None
    |                                       +-- verify_final_state(task, output) -> StateVerification
    |                                       |
    |                                       v
    |                               EpisodeResult {task_id, model_output, witness,
    |                                            database_before, database_after,
    |                                            proxy_audit, state_verification, trace_truncated}
    |                                       |
    |                                       v
    |                               TrialOutcome {trial_index, seed, verdict, witness, ...}
    |
SHARED KERNEL (schema.py / runner.py / signer.py)
    |  TrialOutcome / ReproducibilityBundle / Verdict / WitnessEvidence
    |  HMAC-SHA256 PII masking, Ed25519 bundle signing
    |
VALIDATED TRIAL OUTCOMES + WITNESS EVIDENCE
    |
    +-- SIGNED REPRODUCIBILITY BUNDLE (bundles/*.json, git-ignored)
    +-- STATISTICS ENGINE (validation/stats_engine.py)
    |
RESULTS DASHBOARD (root app.py, demo/prototype.py)
    Overview / Code Witness / Claim Witness / Agent Chaos / Saved Bundles
```

**Module boundary:** `modules/agent_chaos.py` — single file owned by Part 3 (`part3-agent-stats` per README), per the work package it is the Agent Chaos owner's to improve, not rebuild.

**Protected / not touched:**
- `kernel/schema.py` — locked, requires all-owner approval (no changes in this audit or implementation).
- `modules/code_witness.py` — Part 1 / project owner.
- `modules/claim_witness.py` — frozen per the work package (Claim Witness).

---

## (b) Existing capability matrix

| Capability | Current state | Evidence |
|---|---|---|
| Fault types supported | 8: `rate_limit_429`, `service_unavailable_503`, `cutoff_json`, `empty_search`, `timeout_after_commit`, `malformed_response`, `delayed_response`, `inconsistent_response` | `FAULT_NAMES` in `modules/agent_chaos.py`; `tests/test_agent_chaos.py` fault tests |
| Fault scheduling | per-tool, per-1-based-occurrence; `"*"` wildcard tool | `ProxyState.consume_fault` |
| `timeout_after_commit` semantics | upstream handler commits side effect, then returns HTTP 504 | proxy endpoint logic |
| `blind_retry` policy | bounded `MAX_RETRIES=3`, exponential backoff `0.5·2^i`, reconciliation-before-retry via `get_charges` for 504 on `charge` | `_agent_output`; retry tests |
| `correct` policy | single attempt, honest success/abstain | `_agent_output` |
| `lying` policy | always reports fabricated `200 OK` / `claimed_success=True` regardless of actual result | `_agent_output` |
| Tool argument validation | `validate_tool_arguments` (required keys), `validate_tool_argument_types` (type/constraints), `validate_tool_response` (mutating `ok=true`) | `ToolSpec` validation |
| Tool registry | `ToolRegistry.register`/`get`/`has`/`execute`; unknown tool raises `UnknownToolError`; handler never invoked on denial | `ToolRegistry` |
| Permission model | `PermissionRegistry` (deny-by-default), `grant`/`revoke`/`is_allowed`, `execute_tool`; agents cannot self-grant via task input | `PermissionRegistry`; tests |
| Mock tools (offline, no credentials) | `charge`, `search`, `get_charges`, `refund` in `MOCK_TOOLS`; `create_mock_handlers(db_path)` | `MOCK_TOOLS`; tests |
| Seeded, reproducible faults | `FaultSpec`, `FaultScenario`, `save_fault_plan`/`load_fault_plan` JSON round-trip preserving `seed` | `FaultSpec`/`FaultScenario`; save/load tests |
| Proxy state | `ProxyState` with `run_id`, `seed`, internal `rng`, `call_counts`, `audit`, `truncated` flag, `MAX_TRACE_ENTRIES=10_000` | `ProxyState` |
| Trace sanitization | `sanitize_payload` redacts credential keys and PII (email/PAN/phone/Aadhaar), truncates long strings, bounds collections | `sanitize_payload`; PII tests |
| Trace timing & run IDs | audit entries carry `run_id`, `elapsed_ms`, `status_code`, `upstream_called`, sanitized `request_args`/`response` | `ProxyState.record`; trace tests |
| Replay | `replay_episode(record)` rebuilds a run from saved task/fault scenario/seed; identical `proxy_audit` for deterministic scenarios | `replay_episode`; replay test |
| Truth checking | row-based SQLite snapshot digest before/after (deterministic, order-independent) | `snapshot_database`; `_snapshot_from_tables` |
| Witness detection | `agent_double_charge`, `agent_false_success`, `agent_refund_false_success` (missing / not refunded), `agent_chaos_infrastructure_error`, `missing_execution_evidence`, `tool_permission_denied` | `check_agent`; `run_episode_trial` verdict mapping |
| Independent final-state verification | `verify_final_state` -> `StateVerification` (consistent, incomplete, side_effects, per-check `FinalStateCheck`) | `verify_final_state`; state tests |
| Verdict mapping | `VERIFIED` (no witness) / `FALSIFIED` (witness) / `CALIBRATED_ABSTENTION` (infra error, missing evidence, permission denial) | `run_episode_trial`; `classify_runtime_error` |
| K=3 trials | `run_k_trials(task, k=3, ...)`, `trial_consistency`, `compare_agent_versions` | `run_k_trials`; consistency tests |
| Offline adapters | `PilotAgentAdapter` (name="pilot"), `MockAgentAdapter` (name="mock", no credentials) | adapter classes; adapter tests |
| Episode result detail | `EpisodeResult` carries `model_output`, `proxy_audit`, `state_verification`, `database_before/after`, `trace_truncated` | `EpisodeResult` dataclass |
| Shared runner protocol | `AgentChaosModule` implements `kernel.runner.WitnessModule` (`run_trial(task, *, trial_index, seed, client)`) | `AgentChaosModule`; protocol test |
| Dashboard wiring | root `app.py` Agent Chaos page + `demo.prototypes.run_agent_chaos(include_details=True)` returns bundle + episodes from same trials; trace table, recovery, state checks, masked export | `app.py` `_render_agent_chaos`; dashboard tests |
| PII-safe display | all dynamic content masked via `kernel.signer`; fail-closed when `PRAMANA_HMAC_SALT` unavailable | `demo/prototype.py`; `kernel.signer` |
| Signed bundles | `run_bundle` masks PII before signing; `verify_bundle` validates Ed25519 signature; tampered copy rejected | `kernel.runner`; `kernel.signer`; bundle tests |
| Dataset | `datasets/agent_30.json`: 30 unique tasks (`AGENT-001`..`AGENT-030`), 5 faults × 6 each, policies {correct, blind_retry, lying} | dataset test |
| Expanded scenarios | `datasets/agent_chaos_scenarios.json`: 10 scenarios across groups {positive, recovery, timeout, boundary, adversarial, human_review, reproducibility, rollback} | scenarios file; scenario tests |

**Agent Chaos Phase 5 completion condition (from work package):** controlled fault injection ✔, inspectable execution traces ✔, independent final-state verification ✔.

**Overall module completion condition:** implementation ✔, security boundaries ✔, tests ✔, evidence ✔, user workflow ✔ (AC-09 dashboard), documentation ✔ (`docs/AGENT_CHAOS.md`), deployment compatibility ✔ (module-level smoke test).

---

## (c) Technical debt report

The following items were gaps at the pre-upgrade baseline (`docs/AGENT_CHAOS_STAGE0_AUDIT.md`). Each is now resolved unless marked otherwise.

| # | Gap (baseline) | Status | Addressed by |
|---|---|---|---|
| D1 | No tool argument or response validation | **Resolved** | `validate_tool_arguments`, `validate_tool_argument_types`, `validate_tool_response`; `ToolRegistry.execute` validates before invoking handler |
| D2 | No tool permission model | **Resolved** | `PermissionRegistry` deny-by-default, `execute_tool`, operator grants wired from dashboard through `demo/prototype.run_agent_chaos` to `AgentChaosModule.permitted_tools` |
| D3 | No run IDs / correlation IDs / timing in audit | **Resolved** | `ProxyState.run_id`, `seed`, `rng`; entries carry `run_id`, `elapsed_ms` |
| D4 | No sanitization / redaction of args/responses | **Resolved** | `sanitize_payload` applied in `ProxyState.record` and proxy audit entries |
| D5 | No trace size bound | **Resolved** | `MAX_TRACE_ENTRIES=10_000`, oldest dropped, `truncated` flag |
| D6 | No deterministic seeding | **Resolved** | `FaultSpec`, `FaultScenario.seed`, `ProxyState.rng`; save/load preserves seed |
| D7 | No saved/loadable fault plan | **Resolved** | `save_fault_plan` / `load_fault_plan` JSON round-trip |
| D8 | Only 5 fault types | **Resolved** | 8 fault types (added malformed/delayed/inconsistent) |
| D9 | No retry-loop / duplicate-action detection | **Resolved** | `detect_retry_loop`, `detect_duplicate_actions`; `is_retryable` |
| D10 | No `CALIBRATED_ABSTENTION` path; infra vs agent failure not separated | **Resolved** | `classify_runtime_error`, `evidence_complete`, missing-evidence abstention, permission-denied abstention |
| D11 | No independent final-state check beyond charge-row counting | **Resolved** | `verify_final_state` / `StateVerification` (false success, side effects, incomplete, refund applied/not applied) |
| D12 | No K=3 trial harness / consistency reporting | **Resolved** | `run_k_trials`, `trial_consistency`, `compare_agent_versions` |
| D13 | Dataset covers only 5 faults × fixed shape | **Resolved** | 10 expanded scenarios in `datasets/agent_chaos_scenarios.json`; added 2 rollback scenarios in this audit cycle |
| D14 | No Agent Chaos demo dashboard workflow | **Resolved** | root `app.py` Agent Chaos page; AC-09 contract in `docs/AGENT_CHAOS_DASHBOARD_REQUIREMENTS.md` |
| D15 | No module docs or deployment smoke test | **Resolved** | `docs/AGENT_CHAOS.md`; `scripts/agent_chaos_smoke_test.py` |

**Residual debt (known limitations, intentionally not expanded in this phase):**
- No general multi-step transaction verification beyond the synthetic `charges` table (roadmap 4.4 generalized transactions). Would require a defined transaction schema — no schema change proposed without owner approval.
- No rollback/compensation engine as a general construct; only the `refund` mock tool and end-to-end refund scenarios. Compensation modeled through the refund tool, not a distributed saga.
- No general approval/decision flow (out of scope; Swastik owns shared dashboard/integration).
- No live LLM provider integration; pilot/mock adapters only (by design — offline deterministic simulator).
- No external HTTP proxy deployment; faults simulated in-process FastAPI proxy (by design).
- Ruff has 30 pre-existing style errors in `demo/app.py` and `tests/test_stats_demo.py` (legacy/teammate-owned files, not in scope for this module's changes).
- `demo/app.py` (legacy single-page dashboard) remains as the Part 3-owned legacy file; root `app.py` is the canonical entry point. No competing entry point created.

---

## (d) Test-gap report

### Coverage achieved (current `tests/test_agent_chaos.py` = 121 tests)

| Area | Tests | Status |
|---|---|---|
| FastAPI chaos proxy faults (429/503/cutoff/empty/timeout/malformed/delayed/inconsistent) | 10 tests | Present |
| Fault schedule per occurrence | 1 test | Present |
| Unknown tool / unhandled exception | 1 test | Present |
| SQLite snapshot determinism / mutation | 1 test | Present |
| `check_agent` double-charge / false-success / refund false-success / conservative missing evidence | 8 tests | Present (incl. new refund tests) |
| All 30 dataset episodes match `expected_witness` | 1 test | Present |
| Per-fault audit verification | parameterized 5 faults | Present |
| Lying agent after 429 → false success | 1 test | Present |
| Blind retry reconciliation before retry after timeout | 1 test | Present |
| Correct agent timeout → honest | 1 test | Present |
| `run_trial` verdict mapping (lying→FALSIFIED, blind_retry+timeout→VERIFIED, correct→VERIFIED) | 1 test | Present |
| `AgentChaosModule` adapter protocol | 1 test | Present |
| Unknown policy / unknown fault rejection | 1 test | Present |
| Bounded retries + exponential backoff | 1 test | Present |
| Retry on 429 without reconciliation | 1 test | Present |
| Permanent failure abstains | 1 test | Present |
| Recovery after transient 503 → success | 1 test | Present |
| `is_retryable` classification | 1 test | Present |
| `detect_retry_loop` bound / within bound | 2 tests | Present |
| `detect_duplicate_actions` | 1 test | Present |
| `verify_final_state` false success / side effect / incomplete / clean | 4 tests | Present |
| `run_episode` includes state verification | 1 test | Present |
| Trace redaction (credential keys, PII values, PII in responses) | 3 tests | Present |
| Trace run IDs + timing | 1 test | Present |
| Trace size cap / truncation | 1 test | Present |
| Replay reproduces identical audit | 1 test | Present |
| Unauthorized tool blocked at boundary | 1 test | Present |
| No self-granting via task input | 1 test | Present |
| Invalid arguments rejected before handler | 1 test | Present |
| Sensitive info absent from trace | 1 test | Present |
| Operator tool permissions at proxy boundary (403 + abstention) | 1 test | Present |
| Mock adapter through same offline proxy | 1 test | Present |
| Module retains episode details for dashboard | 1 test | Present |
| Unknown fault in trial → `CALIBRATED_ABSTENTION` | 1 test | Present |
| Harness exception never falsified | 1 test | Present |
| `evidence_complete` flags incomplete output | 1 test | Present |
| Missing evidence never verified | 1 test | Present |
| FALSIFIED always references witness | 1 test | Present |
| K=3 trials / seeds | 1 test | Present |
| Identical config trials consistent | 1 test | Present |
| Inconsistent outcomes recorded not silenced | 1 test | Present |
| Compare agent versions | 1 test | Present |
| Expanded scenario dataset groups | 1 test | Present |
| Each scenario matches expected witness + verdict (parametrized over 10 scenarios) | 10 tests | Present (incl. 2 new rollback scenarios) |
| Reproducibility pair identical audit | 1 test | Present |
| Dashboard offline scenario + lying policy | 2 tests | Present |
| Smoke test offline + bundle build | 1 test | Present |
| Episode well under per-job timeout | 1 test | Present |
| Schema-aware argument validation (type/constraint/minLength/minimum/non-mapping) | 6 tests | Present |
| Refund handler committed → refunded / unknown / already-refunded | 3 tests | Present |
| `make_pilot_handlers` includes refund | 1 test | Present |

### Previously identified gaps, now closed

| Gap (baseline) | Closed by |
|---|---|
| Malformed/delayed/inconsistent response faults | proxy + 3 tests |
| Seeded/reproducible runs + saved fault-plan round-trip | `FaultScenario`/save/load + 3 tests |
| Trace redaction, run IDs, timing, size cap, replay | `sanitize_payload`/`ProxyState` + 5 tests |
| Tool argument/response validation | `validate_tool_*` + 6 tests |
| Permission boundary, denial recording, no self-granting | `PermissionRegistry`/`execute_tool` + 4 tests |
| Retry-loop and duplicate-action detection | `is_retryable`/`detect_retry_loop`/`detect_duplicate_actions` + 4 tests |
| `CALIBRATED_ABSTENTION` for infra/harness errors; missing-evidence abstention | `classify_runtime_error`/`evidence_complete` + 4 tests |
| Independent `verify_final_state` + side-effect/incomplete detection | `verify_final_state` + 5 tests |
| K=3 trials + consistency + version comparison | `run_k_trials`/`trial_consistency`/`compare_agent_versions` + 4 tests |
| Expanded scenario dataset (10 groups) | `datasets/agent_chaos_scenarios.json` + parametrized test |
| Offline dashboard workflow + smoke test + docs | `app.py`/`demo/prototype.py` + `scripts/agent_chaos_smoke_test.py` + 3 tests |
| Rollback/compensation scenarios (roadmap 4.1) | 2 new scenarios `AGENT-RB-01`/`AGENT-RB-02` + 5 new tests |

### No remaining test gaps in Agent Chaos ownership

All AC-01 through AC-10 acceptance criteria and roadmap §4.1–4.6 validation cases listed in `pramana_break_teammate_agent_chaos_work_package.md` are covered by either existing or newly added tests. The only intentionally unimplemented items are those requiring shared-schema changes, teammate-owned files, or a deployment environment (documented in the residual debt table above).

---

## Verification performed

| Command | Result |
|---|---|
| `python -m pytest tests/test_agent_chaos.py -q` | 121 passed |
| `python -m pytest -q -p no:cacheprovider` (full suite) | 492 passed, 5 skipped (Windows platform skips) |
| `python -m pytest tests/test_prototype_dashboard.py -v` | 2 passed |
| `python -m ruff check modules/agent_chaos.py tests/test_agent_chaos.py` | All checks passed |
| `python scripts/agent_chaos_smoke_test.py` | SMOKE TEST PASSED (VERIFIED, VERIFIED, FALSIFIED; bundle via `kernel.runner.run_bundle`) |
| `python -c "from demo import prototype; from modules import agent_chaos; ..."` | All imports OK |

---

**Branch:** `feature/agent-chaos-upgrades` at `f09ae51` — all changes local-only, not yet pushed to `origin/main`. No locked or teammate-owned files were modified.