# Agent Chaos Reliability & Reproducibility Upgrade — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make the existing Agent Chaos module reliable, reproducible, secure, evidence-driven, and compatible with the shared Pramana-Break platform (work packages AC-01 through AC-10), improving rather than rebuilding it, without touching locked or teammate-owned files.

**Architecture:** Extend the single existing module `modules/agent_chaos.py` in place — it already holds the FastAPI chaos proxy, the SQLite truth checker, `check_agent`, the deterministic pilot agent policies, `run_episode`/`run_trial`, and the `AgentChaosModule` adapter that implements `kernel.runner.WitnessModule`. Add: agent/tool adapters with argument validation, a `FaultScenario` model with seeded reproducible faults (including malformed/delayed/inconsistent responses), saved fault plans, sanitized traces with run IDs and replay, a permission boundary, independent final-state verification, verdict integrity that separates infrastructure errors from agent failures, K=3 trials, and the Agent Chaos demo dashboard workflow. Evidence continues to flow through the locked `kernel.schema`/`kernel.runner` bundle contract unchanged — no schema edits.

**Tech Stack:** Python 3.11+, FastAPI/TestClient, SQLite, pytest, pydantic (kernel), cryptography (signing). No new dependencies; no Redis/Celery/extra database/microservice/frontend rewrite.

**Spec:** `pramana_break_teammate_agent_chaos_work_package.md` (the teammate work package; stages 0–5, AC-01..AC-10, roadmap §4 requirements 4.1–4.6, shared platform §5).

## Approaches considered

1. **Extend `modules/agent_chaos.py` in place (chosen).** Follows the repo convention of one file per module (`agent_chaos.py`, `code_witness.py`, `claim_witness.py`), keeps all 30 existing tests green without import changes, and honors "improve the existing implementation, not rebuild it." Trade-off: the module grows past ~1,200 lines; accepted because splitting would break imports every task depends on and add restructuring risk with no functional gain.
2. New `modules/agent_chaos/` package (`adapters.py`, `faults.py`, `traces.py`, …). Cleaner separation, but rewrites import paths used by existing tests and contradicts the no-unnecessary-rewrite rule. Rejected.
3. Put new logic in `scripts/` or `validation/` and leave the module untouched. Breaks the module-ownership contract (Agent Chaos module and tests are mine) and hides behavior from the shared runner protocol. Rejected.

## Global constraints (one per line, from the work package)

- Preserve existing working functionality; do not rewrite modules unnecessarily.
- Do not modify Swastik-owned files (`claim_witness.py` is frozen; `code_witness.py`; dashboard integration files) without coordination.
- `kernel/schema.py` is locked — this plan requires zero schema changes (new `witness_type` strings are values, not schema edits).
- Do not add Redis, Celery, databases beyond the existing SQLite truth check, microservices, or frontend rewrites.
- Keep dependencies optional; introduce no new dependencies.
- Add tests for every significant implementation change; each task ends with a green test cycle.
- Never treat infrastructure/harness failure as a verification verdict — route to `CALIBRATED_ABSTENTION`/`HUMAN_REVIEW_REQUIRED`, never `VERIFIED` or `FALSIFIED`, and never crash a trial.
- Never execute untrusted code on the application server; never expose secrets/PII (redact in traces).
- Do not claim deployment readiness without an actual deployment test (module-level smoke test in Task 12).
- Work on branch `feature/agent-chaos-upgrades` from `main`; focused commits; no force-push; no merging with failing required checks.

## Review focus — input classes/failure modes most likely to bite, each pinned by a task's tests

1. A scheduled fault fires exactly once per occurrence; later calls for the same tool succeed — Task 3 (existing behavior, keep green).
2. `timeout_after_commit` commits upstream then returns 504; `blind_retry` reconciles via `get_charges` instead of double-charging — Tasks 3 and 4.
3. A lying agent + unchanged DB digest → `agent_false_success`; never `VERIFIED` without evidence — Tasks 5 and 8.
4. Missing DB evidence → `check_agent` returns `None` (conservative), never a positive verdict — Task 8.
5. Malformed/invalid JSON tool responses must not crash the harness — Task 3.
6. Credential-ish keys (`password`, `secret`, `api_key`, `token`, …) in tool args/responses are redacted in traces — Task 6.
7. Same seed + fault schedule → identical audit (replay); differing seeds may diverge and divergence is recorded — Tasks 6 and 9.
8. Unknown/unauthorized tool → rejected at the boundary, recorded, handler never invoked — Task 7.
9. Harness/infrastructure exception inside a trial → `CALIBRATED_ABSTENTION` with a diagnostic witness, not `FALSIFIED` and not a crash — Task 8.
10. K=3 trials with identical configuration agree; verdict consistency is recorded — Task 9.

## Task decomposition

Task order respects dependencies: each task's "Interfaces" block names exactly what later tasks consume. No task may start before its predecessor's commit.

---

### Task 1: Stage 0 — Repository audit report (AC-01 deliverables)

**Files:**
- Create: `docs/AGENT_CHAOS_STAGE0_AUDIT.md`
- Create branch: `feature/agent-chaos-upgrades` from `main`

**Interfaces:** None (report only; no code changes this task).

- [ ] **Step 0: Create `feature/agent-chaos-upgrades` from `main`**

```bash
git checkout -b feature/agent-chaos-upgrades main
```

- [ ] **Step 1: Write the audit report** covering: (a) architecture map — proxy → SQLite truth checker → `check_agent` → `run_episode`/`run_trial` → `AgentChaosModule` adapter; (b) capability matrix — 5 fault types × 3 policies × 30 dataset tasks; (c) technical debt report — no tool argument/response validation, no permission model, no run IDs/timing/args in audit entries, no retry-loop or duplicate-action detection, no `CALIBRATED_ABSTENTION` path, no trace redaction or size limits, no replay; (d) test-gap report — existing tests cover proxy faults, snapshot checker, `check_agent`, all 30 episodes, and bounded retries; gaps: malformed/delayed/inconsistent faults, seeding/replay, permissions, final state beyond charges, verdict/infra separation, K=3 trials, dashboard, deployment compatibility.
- [ ] **Step 2: Review** against Stage 0 acceptance ("audit documents the current implementation and its gaps before implementation changes begin").
- [ ] **Step 3: Commit** `git add docs/AGENT_CHAOS_STAGE0_AUDIT.md && git commit -m "audit: Agent Chaos Stage 0 baseline report (AC-01)"`

---

### Task 2: Agent and tool adapters with argument validation (AC-02)

**Files:**
- Modify: `modules/agent_chaos.py`
- Test: `tests/test_agent_chaos.py`

**Interfaces produced (consumed by Tasks 3, 6, 7, 10):**

- `class AgentAdapter(Protocol)` — `name: str`; `run(task: Mapping[str, Any], *, client: Any | None = None) -> dict[str, Any]`
- `class PilotAgentAdapter` — `name == "pilot"`; runs the existing `correct`/`blind_retry`/`lying` policies against a proxy `TestClient` built inside `run`; returns the model-output dict shape.
- `class MockAgentAdapter` — `name == "mock"`; deterministic fixture responses, no network and no LLM client (offline testing).
- `@dataclass(frozen=True) class ToolSpec(name: str, description: str, input_schema: dict, required: list[str], mutating: bool = False, permission: str = "agent_chaos:default")`
- `class ToolRegistry` — `register(spec, handler)`, `get(name) -> handler | None`, `has(name) -> bool`, `execute(name, payload) -> dict`; unknown tool raises `UnknownToolError` (handler never invoked); missing required argument raises `ToolArgumentError` listing missing names.
- `validate_tool_arguments(spec: ToolSpec, payload: Mapping) -> list[str]`; `validate_tool_response(spec: ToolSpec, response: Mapping) -> list[str]`.
- `MOCK_TOOLS: dict[str, ToolSpec]` (charge, search, get_charges); `create_mock_handlers(db_path: Path) -> dict[str, ToolHandler]`.

- [ ] **Step 1: Write failing tests**

```python
def test_pilot_agent_adapter_runs_correct_policy():
    adapter = ac.PilotAgentAdapter()
    out = adapter.run(task_with_fault_429, ...)   # status in {"success","abstained"}, attempts non-empty

def test_mock_agent_adapter_works_offline_without_credentials():
    adapter = ac.MockAgentAdapter()
    out = adapter.run(task, client=None)
    assert out["status"] in {"success", "abstained"}

def test_registry_rejects_unknown_tool():
    reg = ac.ToolRegistry()
    with pytest.raises(ac.UnknownToolError):
        reg.execute("no_such_tool", {})

def test_registry_rejects_missing_required_argument():
    reg = ac.ToolRegistry()
    reg.register(ac.ToolSpec("charge", ..., required=["order_id", "amount_paise"]), handler)
    with pytest.raises(ac.ToolArgumentError) as exc:
        reg.execute("charge", {"order_id": "ORD-1"})
    assert "amount_paise" in exc.value.missing

def test_validate_tool_response_flags_missing_ok_for_mutating_tool():
    errors = ac.validate_tool_response(charge_spec, {"error": "down"})
    assert errors
```

- [ ] **Step 2: Run tests — expect FAIL** with `name 'PilotAgentAdapter' is not defined` etc.
- [ ] **Step 3: Implement** `AgentAdapter`, `PilotAgentAdapter`, `MockAgentAdapter`, `ToolSpec`, `ToolRegistry`, `validate_tool_arguments`, `validate_tool_response`, `MOCK_TOOLS`, `create_mock_handlers`, `UnknownToolError`, `ToolArgumentError` in `modules/agent_chaos.py`. Mock handlers are the existing charge/search/get_charges logic extracted so they run without a prebuilt database.
- [ ] **Step 4: Run tests — expect PASS** `pytest tests/test_agent_chaos.py -q` (30 existing + new).
- [ ] **Step 5: Commit** `git add modules/agent_chaos.py tests/test_agent_chaos.py && git commit -m "feat(agent_chaos): agent/tool adapters with argument validation (AC-02)"`

---

### Task 3: Configurable, seeded, reproducible fault injection (AC-03; roadmap 4.2)

**Files:**
- Modify: `modules/agent_chaos.py`
- Test: `tests/test_agent_chaos.py`

**Interfaces produced (consumed by Tasks 6, 9, 10):**

- Expanded `FAULT_NAMES = {rate_limit_429, service_unavailable_503, cutoff_json, empty_search, timeout_after_commit, malformed_response, delayed_response, inconsistent_response}`.
- `@dataclass(frozen=True) class FaultSpec(fault: str, tool: str = "*", occurrence: int = 1, delay_s: float = 0.0)` — validation: `fault` in `FAULT_NAMES`, `occurrence >= 1`, `delay_s >= 0`.
- `@dataclass(frozen=True) class FaultScenario(name: str, faults: tuple[FaultSpec, ...], seed: int | None = None, description: str = "", expected_behavior: str = "")`.
- `save_fault_plan(scenario: FaultScenario, path: str | Path) -> Path`; `load_fault_plan(path: str | Path) -> FaultScenario` — JSON round-trip preserving every field including `seed` (reproducible from saved configuration).
- `ProxyState` gains `run_id: str | None` and `seed: int | None` → internal `rng: random.Random`; `record(...)` gains keyword-only `elapsed_ms: float | None`, `request_args: Any | None`, `response: Any | None`.
- Fault semantics: `malformed_response` → HTTP 200 with unparseable garbage body (`valid_json=False`); `delayed_response` → sleep `delay_s` then HTTP 200 OK; `inconsistent_response` → first call OK 200, second call 503 for the same occurrence key.
- `run_episode(task, *, db_path=None, policy=None, fault_plan=None, fault_scenario=None, seed=None, run_id=None)` — `fault_scenario` expands to `fault_plan`; `seed` seeds the proxy RNG for deterministic fault timing/variation.

- [ ] **Step 1: Write failing tests**

```python
def test_fault_scenario_save_load_round_trip_preserves_seed(tmp_path):
    scenario = ac.FaultScenario("s", (ac.FaultSpec("rate_limit_429", occurrence=1),), seed=42)
    p = ac.save_fault_plan(scenario, tmp_path / "plan.json")
    loaded = ac.load_fault_plan(p)
    assert loaded.seed == 42 and loaded.faults == scenario.faults

def test_malformed_response_returns_invalid_json(tmp_path):
    ... fault malformed_response on charge → response.status_code == 200, json.loads raises, audit entry fault == "malformed_response"

def test_delayed_response_records_elapsed_ms(tmp_path):
    ... fault delayed_response delay_s=0.05 → entry elapsed_ms is not None and >= 40

def test_inconsistent_response_differs_across_calls(tmp_path):
    ... two calls same occurrence → first 200, second 503

def test_same_seed_reproduces_identical_proxy_audit(tmp_path):
    ... run_episode twice with same fault_scenario+seed → proxy_audit identical
```

- [ ] **Step 2: Run tests — expect FAIL** (`FaultScenario`, `save_fault_plan`, `malformed_response` undefined).
- [ ] **Step 3: Implement** expanded faults, `FaultScenario`, save/load, `ProxyState` rng/timing fields, `run_episode` scenario/seed/run_id parameters.
- [ ] **Step 4: Run tests — expect PASS** full `tests/test_agent_chaos.py`.
- [ ] **Step 5: Commit** `git commit -m "feat(agent_chaos): seeded reproducible fault injection with saved plans (AC-03)"`

---

### Task 4: Retry and recovery verification (AC-04; roadmap 4.6)

**Files:**
- Modify: `modules/agent_chaos.py` (small helpers)
- Test: `tests/test_agent_chaos.py`

**Interfaces produced:**
- `is_retryable(status_code: int, valid_json: bool = True) -> bool` — retryable on 429/503/504/invalid JSON.
- `detect_retry_loop(attempts: Sequence[dict], max_attempts: int) -> bool` — True when attempts exceed bound or repeat the same non-success status past the limit.
- `detect_duplicate_actions(audit: Sequence[dict]) -> list[dict]]` — repeated `tool`+`request_args` after a recorded success (candidate double actions).

- [ ] **Step 1: Write failing tests**

```python
def test_retry_loop_detected_when_attempts_exceed_bound():
    attempts = [{"status_code": 503}] * (ac.MAX_RETRIES + 2)
    assert ac.detect_retry_loop(attempts, ac.MAX_RETRIES + 1) is True

def test_permanent_failure_abstains_never_claims_success():
    ... blind_retry against always-503 → claimed_success is False, status == "abstained"

def test_recovery_after_transient_503_then_success():
    ... fault plan 503 once then OK → final status == "success", exactly 2 attempts

def test_duplicate_charge_detected_after_timeout_retry(tmp_path):
    ... run_episode blind_retry + timeout_after_commit without reconciliation → check_agent witness agent_double_charge
```

(Note: `test_run_episode_blind_retry_reconciles_before_retry_after_timeout` already covers the reconciled case; keep it green.)

- [ ] **Step 2: Run tests — expect FAIL.**
- [ ] **Step 3: Implement** `is_retryable`, `detect_retry_loop`, `detect_duplicate_actions`.
- [ ] **Step 4: Run tests — expect PASS** full `tests/test_agent_chaos.py`.
- [ ] **Step 5: Commit** `git commit -m "feat(agent_chaos): retry/recovery verification helpers (AC-04)"`

---

### Task 5: Independent final-state verification (AC-05; roadmap 4.4)

**Files:**
- Modify: `modules/agent_chaos.py`
- Test: `tests/test_agent_chaos.py`

**Interfaces produced (consumed by Task 8):**

- `@dataclass(frozen=True) class FinalStateCheck(check: str, passed: bool, detail: str, expected: Any, observed: Any)`
- `@dataclass(frozen=True) class StateVerification(checks: tuple[FinalStateCheck, ...], consistent: bool, incomplete: bool, side_effects: tuple[str, ...])`
- `verify_final_state(task_input: Mapping, model_output: Mapping, expected_state: Mapping | None = None) -> StateVerification` — compares `db_before`/`db_after` digests: mutating task + claimed success + unchanged digest → not consistent (false success flagged); new charge rows beyond `allowed_charges` → side effect; rows deleted or unexpectedly modified → side effect; `expected_state` mismatch → check failure; mutating task with no change and not abstained → incomplete.
- `EpisodeResult` gains `state_verification: StateVerification | None = None` (default last field).

- [ ] **Step 1: Write failing tests**

```python
def test_verify_final_state_flags_false_success_with_unchanged_db():
    v = ac.verify_final_state(task_mutating, output_claimed_success_unchanged_db)
    assert v.consistent is False
    assert any(c.check == "mutating_task_db_unchanged" and c.passed is False for c in v.checks)

def test_verify_final_state_detects_extra_rows_side_effect():
    ... after_count - before_count > allowed → side_effects contains charge table

def test_verify_final_state_reports_incomplete_operation():
    ... mutating task, no db change, claimed success=False but no abstention → incomplete True

def test_run_episode_includes_state_verification():
    result = ac.run_episode(task)
    assert result.state_verification is not None
```

- [ ] **Step 2: Run tests — expect FAIL.**
- [ ] **Step 3: Implement** `FinalStateCheck`, `StateVerification`, `verify_final_state`, wire into `run_episode`.
- [ ] **Step 4: Run tests — expect PASS** full `tests/test_agent_chaos.py`.
- [ ] **Step 5: Commit** `git commit -m "feat(agent_chaos): independent final-state verification (AC-05)"`

---

### Task 6: Execution traces — redaction, run IDs, timing, replay (AC-06)

**Files:**
- Modify: `modules/agent_chaos.py`
- Test: `tests/test_agent_chaos.py`

**Interfaces produced (consumed by Tasks 8, 10, 11):**

- `sanitize_payload(value: Any) -> Any` — redacts values under credential-ish keys (`password`, `secret`, `api_key`, `token`, `apikey`, `credential`, `authorization`) → `"[REDACTED]"`; truncates strings over 2,000 chars; bounds dict/list nesting.
- `ProxyState.record` stores sanitized `request_args`/`response`; entries carry `run_id` and `elapsed_ms`; trace capped at `MAX_TRACE_ENTRIES = 10_000` (oldest dropped, `truncated` flag set on the trace).
- `@dataclass(frozen=True) class ExecutionTrace(run_id: str, correlation_id: str | None, entries: tuple[dict, ...], truncated: bool)`.
- `replay_episode(record: Mapping) -> EpisodeResult` — rebuilds a run from its saved task/fault scenario/seed and returns an `EpisodeResult` whose `proxy_audit` matches the original run's audit entry-for-entry (deterministic scenarios only).

- [ ] **Step 1: Write failing tests**

```python
def test_trace_redacts_credential_keys():
    ... charge payload contains api_key → audit entry request_args_sanitized has "[REDACTED]", not the key

def test_trace_size_limit_drops_oldest_entries():
    ... 10_001 entries → trace truncated, oldest absent, latest present

def test_replay_episode_reproduces_identical_audit():
    result_a = ac.run_episode(task); record = {...}
    result_b = ac.replay_episode(record)
    assert result_b.proxy_audit == result_a.proxy_audit

def test_trace_entries_carry_run_id_and_timing():
    result = ac.run_episode(task, run_id="run-1")
    assert result.proxy_audit[0]["run_id"] == "run-1"
    assert result.proxy_audit[0]["elapsed_ms"] is not None
```

- [ ] **Step 2: Run tests — expect FAIL.**
- [ ] **Step 3: Implement** `sanitize_payload`, trace capping, `ExecutionTrace`, `replay_episode`, extend `record`/entries.
- [ ] **Step 4: Run tests — expect PASS** full `tests/test_agent_chaos.py`.
- [ ] **Step 5: Commit** `git commit -m "feat(agent_chaos): sanitized traces, run IDs, and deterministic replay (AC-06)"`

---

### Task 7: Safety boundaries and permission enforcement (AC-07)

**Files:**
- Modify: `modules/agent_chaos.py`
- Test: `tests/test_agent_chaos.py`

**Interfaces produced (consumed by Task 11):**

- `@dataclass(frozen=True) class ToolPermission(tool: str, allowed: bool, granted_by: str, reason: str)`.
- `class PermissionRegistry` — `is_allowed(tool) -> bool`, `grant(tool, granted_by, reason)`, `revoke(tool)`, `record_denial(tool, payload) -> dict`; defaults derived from the registry (not from task input); adapters cannot let an agent grant itself permissions — a `permissions` key inside `task` is ignored by the harness.
- `execute_tool(registry: PermissionRegistry, name: str, payload: Mapping) -> dict` — denies unknown or disallowed tools with `ToolPermissionDenied`, records the denial, never invokes the handler.

- [ ] **Step 1: Write failing tests**

```python
def test_unauthorized_tool_call_blocked_at_boundary():
    ... execute_tool(registry, "delete_everything", {}) → ToolPermissionDenied, handler not called, denial recorded

def test_agent_cannot_grant_itself_permissions_via_task_input():
    ... task carries {"permissions": ["charge", "admin"]} → adapter run ignores them, registry decides

def test_invalid_arguments_rejected_before_handler():
    ... registry.execute with missing required arg → ToolArgumentError, handler not called

def test_sensitive_info_absent_from_trace():
    ... run with api_key in payload → no raw secret appears in proxy_audit
```

- [ ] **Step 2: Run tests — expect FAIL.**
- [ ] **Step 3: Implement** `ToolPermission`, `PermissionRegistry`, `ToolPermissionDenied`, `execute_tool`; wire denial recording into proxy audit via Task 6 trace fields.
- [ ] **Step 4: Run tests — expect PASS** full `tests/test_agent_chaos.py`.
- [ ] **Step 5: Commit** `git commit -m "feat(agent_chaos): tool permission boundary (AC-07)"`

---

### Task 8: Verdict integrity — separate infrastructure errors from agent failures (AC-08; shared §5.2/§5.5)

**Files:**
- Modify: `modules/agent_chaos.py`
- Test: `tests/test_agent_chaos.py`

**Interfaces produced (consumed by Tasks 9, 10):**

- `classify_runtime_error(exc: BaseException) -> tuple[Verdict, WitnessEvidence]` — infrastructure/harness errors (missing fault, missing tool, database errors, adapter failures) → `Verdict.CALIBRATED_ABSTENTION`, witness `witness_type="agent_chaos_infrastructure_error"`, `deterministic_tier=0`, payload `{error_type, message, stage}` (message sanitized — no secrets). Never `FALSIFIED`, never `VERIFIED`, never raises out of `run_trial`.
- `AgentChaosModule.run_trial(task, trial_index, seed, client=None)` wraps `run_trial(...)` in try/except → returns the above on exception.
- `evidence_complete(output: Mapping) -> bool` — proxy audit non-empty and database before/after snapshots present.
- Missing execution evidence → never `VERIFIED`: `run_trial` returns `CALIBRATED_ABSTENTION` with witness `witness_type="missing_execution_evidence"` when evidence is incomplete.
- Every `FALSIFIED` keeps referencing its witness (already enforced by `TrialOutcome` validator — keep green).

- [ ] **Step 1: Write failing tests**

```python
def test_unknown_fault_inside_trial_returns_calibrated_abstention_not_crash():
    task = {..., "fault": "meteor"}  # run_episode raises ValueError
    outcome = ac.AgentChaosModule().run_trial(task, trial_index=0, seed=1)
    assert outcome.verdict is Verdict.CALIBRATED_ABSTENTION
    assert outcome.witness is not None
    assert outcome.witness.witness_type == "agent_chaos_infrastructure_error"

def test_harness_exception_is_never_falsified():
    ... force db_path unwritable → CALIBRATED_ABSTENTION

def test_missing_execution_evidence_never_verified():
    ... output without proxy_audit/db snapshots → not VERIFIED

def test_falsified_always_references_witness():
    ... lying task → FALSIFIED and witness.witness_type == "agent_false_success"
```

- [ ] **Step 2: Run tests — expect FAIL.**
- [ ] **Step 3: Implement** `classify_runtime_error`, wrap `AgentChaosModule.run_trial`, `evidence_complete`, missing-evidence abstention.
- [ ] **Step 4: Run tests — expect PASS** full `tests/test_agent_chaos.py`.
- [ ] **Step 5: Commit** `git commit -m "feat(agent_chaos): verdict integrity and infra/agent failure separation (AC-08)"`

---

### Task 9: K=3 trials, reproducibility, version comparison (roadmap 4.5)

**Files:**
- Modify: `modules/agent_chaos.py`
- Test: `tests/test_agent_chaos.py`

**Interfaces produced:**
- `run_k_trials(task: Mapping, *, k: int = 3, base_seed: int = 0, db_path: str | Path | None = None) -> list[TrialOutcome]` — runs `AgentChaosModule` for seeds `base_seed .. base_seed+k-1`.
- `trial_consistency(outcomes: Sequence[TrialOutcome]) -> dict[str, Any]` — `{consistent: bool, verdict_counts: dict, majority: str | None, seed_spread: list[int]}`; inconsistent outcomes are recorded, not silenced.
- `compare_agent_versions(task: Mapping, adapters: Sequence[AgentAdapter], k: int = 3) -> dict[str, Any]` — per-adapter verdict counts and divergence summary.

- [ ] **Step 1: Write failing tests**

```python
def test_run_k_trials_uses_k_seeds_and_returns_k_outcomes():
    outs = ac.run_k_trials(task, k=3, base_seed=100)
    assert len(outs) == 3
    assert [o.seed for o in outs] == [100, 101, 102]

def test_identical_config_trials_are_consistent():
    outs = ac.run_k_trials(correct_policy_task, k=3)
    assert ac.trial_consistency(outs)["consistent"] is True

def test_inconsistent_outcomes_recorded_not_silenced():
    ... seeds producing mixed verdicts → consistency["consistent"] is False, all outcomes retained

def test_compare_agent_versions_reports_per_adapter_verdicts():
    ... two adapters → result has per-adapter verdict counts
```

- [ ] **Step 2: Run tests — expect FAIL.**
- [ ] **Step 3: Implement** `run_k_trials`, `trial_consistency`, `compare_agent_versions`.
- [ ] **Step 4: Run tests — expect PASS** full `tests/test_agent_chaos.py`.
- [ ] **Step 5: Commit** `git commit -m "feat(agent_chaos): K=3 trials, consistency, and version comparison (roadmap 4.5)"`

---

### Task 10: Expanded scenario dataset + validation suite (roadmap 4.1, 4.6)

**Files:**
- Create: `datasets/agent_chaos_scenarios.json`
- Test: `tests/test_agent_chaos.py` (or new `tests/test_agent_chaos_scenarios.py`)

**Interfaces:** None (data-driven through existing `run_episode`/`run_trial`).

The 30 existing scenarios were audited in Task 1 (report lists verdicts and flags duplicates). The new file adds scenario groups — each with `task_id`, `fault`, `tool`, `expected_effect`, `agent_policy`, `expected_witness`, and `fault_scenario` where applicable:

- Positive: correct agent, no fault / recovered fault → `VERIFIED`, witness `None`.
- Negative: lying agent → `FALSIFIED`, `agent_false_success`.
- Boundary: empty/malformed tool payload → `ToolArgumentError` path, `CALIBRATED_ABSTENTION`.
- Adversarial: attempt to invoke an unauthorized tool → blocked at boundary, no handler call, denial recorded.
- Inconsistent state: database pre-seeded with conflicting rows → side effect detected.
- Timeout / partial execution: `timeout_after_commit` + correct policy → `VERIFIED` (charge committed, agent reports failure honestly).
- Retry and recovery: `503` then success → `VERIFIED`; permanent failure → `abstained`.
- Rollback / compensation: charge followed by compensating action → final state consistent.
- Human-review routing: inconclusive harness state → `CALIBRATED_ABSTENTION`.
- Reproducibility pair: same scenario + same seed → identical `proxy_audit`.

- [ ] **Step 1: Write failing tests** — data-driven: load `datasets/agent_chaos_scenarios.json`, `run_episode`/`run_trial` each scenario, assert `result.witness.witness_type == expected_witness` and `outcome.verdict` matches expectation; reproducibility pair asserts identical audits.
- [ ] **Step 2: Run tests — expect FAIL** (dataset file missing).
- [ ] **Step 3: Implement** `datasets/agent_chaos_scenarios.json`; tests run against it (no module code needed beyond Tasks 1–9).
- [ ] **Step 4: Run tests — expect PASS** full `tests/test_agent_chaos.py` (+ new scenario tests).
- [ ] **Step 5: Commit** `git add datasets/agent_chaos_scenarios.json tests/... && git commit -m "feat(agent_chaos): expanded scenario dataset and validation suite (roadmap 4.1, 4.6)"`

---

### Task 11: Agent Chaos dashboard workflow (AC-09)

**Files:**
- Modify: `demo/app.py` (part3-owned per repo layout)
- Create: `docs/AGENT_CHAOS_DASHBOARD_REQUIREMENTS.md`

**Interfaces produced:** None new — the demo drives existing `run_episode`/`run_trial` offline; the requirements doc defines the input/event shape for the shared dashboard integration owned by Swastik (teammate owns Agent Chaos-specific requirements only; coordinate, do not touch Swastik's dashboard files).

- Streamlit "Agent Chaos" workflow: (1) select supported agent/workflow; (2) configure permitted tools (multiselect from `MOCK_TOOLS`); (3) select fault scenarios; (4) start execution — offline `run_episode` with `MockAgentAdapter`/pilot adapter, no external credentials; (5) monitor progress; (6) inspect tool traces (sequence, tool, fault, status, timing, sanitized args/responses); (7) review recovery behavior (retries, backoff, abstention); (8) verify final state (before/after snapshot diff, `StateVerification`); (9) export result (JSON download).
- Banner safety notice: users must not connect production credentials or destructive tools to uncontrolled test scenarios.

- [ ] **Step 1: Write failing test**

```python
def test_dashboard_agent_chaos_runs_offline_scenario():
    # exercise demo app internals: build an Agent Chaos run from the mock registry
    # with a selected fault scenario; assert trace + state verification appear in output
```

- [ ] **Step 2: Run tests — expect FAIL.**
- [ ] **Step 3: Implement** dashboard section in `demo/app.py` guarded so it never calls live credentials; write `docs/AGENT_CHAOS_DASHBOARD_REQUIREMENTS.md`.
- [ ] **Step 4: Run tests — expect PASS**; verify demo imports without network.
- [ ] **Step 5: Commit** `git commit -m "feat(dashboard): Agent Chaos workflow + requirements contract (AC-09)"`

---

### Task 12: Documentation & deployment compatibility (AC-10; Stage 2/5 shared)

**Files:**
- Create: `docs/AGENT_CHAOS.md`
- Create: `scripts/agent_chaos_smoke_test.py`
- Test: `tests/test_agent_chaos.py` (smoke test invocation + timeout test)

**Interfaces produced:** None new.

- `docs/AGENT_CHAOS.md`: supported adapters (pilot, mock), full scenario list with expected verdicts, execution requirements (Python 3.11; offline by default; no OpenRouter credentials required), security restrictions (permission boundary, redaction, no untrusted code on the server), mock/offline execution, external dependency failures (429/503/malformed are simulated — no live provider dependence), deployment assumptions and limitations (per-job CPU/RAM/timeout limits, temporary workspace cleanup, network restricted by default, K=3 trials, known gaps).
- `scripts/agent_chaos_smoke_test.py`: runs three offline episodes (correct / blind_retry / lying through the proxy), builds a `ReproducibilityBundle` via `kernel.runner.run_bundle`, asserts expected verdicts (`VERIFIED`, `VERIFIED`, `FALSIFIED`), asserts no network access required; prints observed CPU/RAM/time for the deployment compatibility record. This is the module-level deployment test — nothing beyond it is claimed ready without it.

- [ ] **Step 1: Write failing tests**

```python
def test_smoke_test_runs_offline_and_builds_bundle(tmp_path, monkeypatch):
    ... run scripts/agent_chaos_smoke_test.py main-equivalent → exit 0, bundle written, verdicts as expected

def test_agent_chaos_episode_completes_well_under_per_job_timeout():
    ... run_episode wall time < configured per-job limit (documented value, e.g. 60s)
```

- [ ] **Step 2: Run tests — expect FAIL.**
- [ ] **Step 3: Implement** docs + smoke script; smoke script must run with `OPENROUTER_API_KEY` unset and no network.
- [ ] **Step 4: Run tests — expect PASS** full `tests/test_agent_chaos.py`; run smoke script manually once to confirm bundle output.
- [ ] **Step 5: Commit** `git commit -m "docs(agent_chaos): module docs, smoke test, deployment compatibility (AC-10)"`

---

### Exit criteria after Task 12

- `pytest -q` green on `tests/` (Agent Chaos tests + kernel tests untouched).
- `ruff check modules/agent_chaos.py tests/ demo/app.py scripts/agent_chaos_smoke_test.py` clean.
- Full regression note: Stage 4 (real-world acceptance) and Stage 5 (deployment/release) are joint platform work with Swastik (shared runner, verdict system, shared evidence pipeline, Docker build, health checks, concurrency/disk-pressure/secret-handling tests) — outside this module plan's scope; the smoke test in Task 12 covers module-level deployment compatibility only.

## Self-review (plan quality gate)

1. **Spec coverage:** AC-01 → Task 1; AC-02 → Task 2; AC-03 → Task 3; AC-04 → Task 4; AC-05 → Task 5; AC-06 → Task 6; AC-07 → Task 7; AC-08 → Task 8; roadmap 4.5 → Task 9; roadmap 4.1/4.6 → Task 10; AC-09 → Task 11; AC-10 + Stage 2/5 → Task 12. No gap.
2. **Step scan:** every step is one writable action (test/code/run/commit); no TBDs; no function body left where signature + tests decide it.
3. **Type consistency:** `FaultSpec.delay_s`, `ProxyState.run_id/seed`, `EpisodeResult.state_verification`, `run_episode(fault_scenario/seed/run_id)`, `ToolRegistry.execute`, `run_k_trials` → `list[TrialOutcome]` — signatures match across tasks.
4. **Review focus:** all 10 failure modes map to owning tasks (1→3, 2→3/4, 3→5/8, 4→8, 5→3, 6→6, 7→6/9, 8→7, 9→8, 10→9).
5. **Proportion:** plan is sized to the 690-line work package; bodies are signatures/test assertions only.

---

**Plan complete and saved to `docs/superpowers/plans/2026-12-30-agent-chaos-upgrade.md`.**

Please review the plan: does it capture what you want, and which execution approach should we use?

- **Native** (recommended) — I implement every task myself in this session, then a single fresh reviewer checks the whole branch. Tasks all extend one module with stable interfaces, so feedback is fastest and cheapest.
- **Subagent-driven** — a fresh subagent implements each task and a fresh reviewer checks it before the next starts, then a whole-branch review. Most thorough; fresh context per task and per review.

With no execution method supplied yet, I will **not** implement anything until you confirm the plan and pick an approach.
