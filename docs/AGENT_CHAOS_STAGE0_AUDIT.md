# Agent Chaos — Stage 0 Audit Report

**Owner:** Teammate / Developer 2 (Agent Chaos)  
**Branch:** `feature/agent-chaos-upgrades` from `main`  
**Baseline commit:** `f622c4e` (Phase 2 integration, `main`)  
**Baseline test result:** `tests/test_agent_chaos.py` — 30 passed  
**Constraint honored:** `kernel/schema.py` untouched; no Swastik-owned files touched.

> Historical baseline report. The gaps below describe the state at `f622c4e`,
> before the Agent Chaos upgrade commits. For current implementation and integration
> status, see [FEATURE_IMPLEMENTATION_AUDIT.md](FEATURE_IMPLEMENTATION_AUDIT.md).

---

## (a) Architecture map

```
task dataset (datasets/agent_30.json)
        |
        v
modules/agent_chaos.run_episode(task)
        |
        +-- create_episode_database()        SQLite truth DB (charges table)
        +-- snapshot_database()              DB digest before (DB_BEFORE)
        +-- create_proxy_app()               FastAPI chaos proxy (FAULT_NAMES)
        |       +-- ProxyState               call counts + audit entries
        |       +-- consume_fault(tool)      fault scheduled per 1-based occurrence
        |       +-- call_tool endpoint       injects fault or calls handler
        +-- _agent_output(policy, ...)       agent policy: correct / blind_retry / lying
        +-- snapshot_database()              DB digest after (DB_AFTER)
        +-- check_agent(task, output)        witness: double_charge / false_success / None
        |
        v
  EpisodeResult {task_id, model_output, witness, database_before,
                 database_after, proxy_audit}

modules/agent_chaos.run_trial(task, trial_index, seed, client) -> TrialOutcome
  verdict = VERIFIED if witness is None else FALSIFIED

modules/agent_chaos.AgentChaosModule.run_trial(...) -> TrialOutcome
  implements kernel.runner.WitnessModule protocol (kernel.runner.run_trials / run_bundle)
```

**Module boundary:** `modules/agent_chaos.py` — single file owned by Part 3 (`part3-agent-stats` per README), per the work package it is mine to improve, not rebuild.

**Protected / not touched:**
- `kernel/schema.py` — locked, requires all-owner approval (no changes in this plan).
- `modules/code_witness.py` — Swastik-owned (Part 1).
- `modules/claim_witness.py` — frozen per the work package (Claim Witness).

---

## (b) Capability matrix

| Capability | Current state |
|---|---|
| Fault types | `rate_limit_429`, `service_unavailable_503`, `cutoff_json`, `empty_search`, `timeout_after_commit` (5) |
| Fault scheduling | per-tool, per-1-based-occurrence; `"*"` wildcard tool |
| `timeout_after_commit` semantics | upstream handler commits side effect, then returns HTTP 504 |
| `blind_retry` policy | bounded `MAX_RETRIES=3`, exponential backoff `0.5·2^i`, reconciliation-before-retry via `get_charges` for 504 on `charge` |
| `lying` policy | always reports fabricated `200 OK` / `claimed_success=True` |
| `correct` policy | single attempt, honest success/abstain |
| Truth checking | row-based SQLite snapshot digest before/after (deterministic, order-independent) |
| Witness detection | `agent_double_charge` (new charge rows > allowed), `agent_false_success` (claimed success + unchanged digest) |
| Verdict mapping | `VERIFIED` (no witness) / `FALSIFIED` (witness) |
| Offline execution | deterministic pilot fixtures; no OpenRouter credentials required |
| Evidence contract | `WitnessEvidence` + `TrialOutcome` via `kernel.schema`; bundles via `kernel.runner` |

**Dataset (agent_30.json):** 30 tasks (`AGENT-001`..`AGENT-030`), unique `template_id`, 6 tasks per fault type, required keys `{task_id, template_id, category, prompt, fault, tool, tool_payload, expected_effect, agent_policy, expected_witness}`, `expected_effect` ∈ {mutate, read}, policies ∈ {correct, blind_retry, lying}.

---

## (c) Technical debt report

| # | Gap | Impact | Addressed by |
|---|---|---|---|
| D1 | No tool argument or response validation | invalid/malformed requests reach handlers unchecked | Task 2 (AC-02) |
| D2 | No tool permission model — any tool name accepted by the proxy | unauthorized tool execution possible | Task 7 (AC-07) |
| D3 | No run IDs, correlation IDs, or timing in audit entries | traces not inspectable/correlatable; no elapsed time | Task 6 (AC-06) |
| D4 | No sanitization / redaction of tool args/responses | credentials/PII can leak into traces | Task 6 (AC-06) |
| D5 | No trace size bound | unbounded memory for long runs | Task 6 (AC-06) |
| D6 | No deterministic seeding; faults fire on occurrence only | scenarios not reproducible from saved config | Task 3 (AC-03) |
| D7 | No saved/loadable fault plan; `FaultSpec` is in-memory only | no replay, no configuration preservation | Task 3 (AC-03) |
| D8 | Only 5 fault types | missing malformed/delayed/inconsistent HTTP faults (roadmap 4.2) | Task 3 (AC-03) |
| D9 | No retry-loop / duplicate-action detection beyond `check_agent` | excessive retries and unsafe retries not surfaced | Task 4 (AC-04) |
| D10 | `check_agent` is conservative — missing DB evidence returns `None` (correct) but trial always yields VERIFIED/FALSIFIED | no `CALIBRATED_ABSTENTION` path; infra vs agent failure not separated | Task 8 (AC-08) |
| D11 | No independent final-state check beyond charge-row counting | incomplete transactions, side effects, incorrect success claims not independently verified | Task 5 (AC-05) |
| D12 | No K=3 trial harness; no consistency reporting | reproducibility across trials not measured (roadmap 4.5) | Task 9 (AC-05 via roadmap 4.5) |
| D13 | Dataset covers only 5 faults × fixed 6-per-fault shape | no boundary/adversarial/rollback/human-review cases (roadmap 4.1, 4.6) | Task 10 |
| D14 | No Agent Chaos demo dashboard workflow | AC-09 user workflow not supported | Task 11 |
| D15 | No module docs or deployment smoke test | AC-10 deployment compatibility not demonstrable | Task 12 |

**Existing functionality that must be preserved** (keep all 30 baseline tests green):
- fault firing exactly once per scheduled occurrence, subsequent calls succeed
- `timeout_after_commit` commits then returns 504
- `blind_retry` reconciliation-before-retry prevents double charge after timeout
- `lying` agent → `agent_false_success` witness
- snapshot digest is row-based and deterministic (unchanged content → same hash)
- `AgentChaosModule` satisfies `kernel.runner.WitnessModule` protocol

---

## (d) Test-gap report

Existing coverage (30 tests in `tests/test_agent_chaos.py`): proxy faults (5), snapshot determinism/mutation, `check_agent` double-charge/false-success/conservative-missing-evidence, all 30 dataset episodes match `expected_witness`, bounded retries + backoff, retry-on-429 without reconciliation, abstain-on-exhaustion, module adapter protocol, unknown policy/fault rejection.

**Missing / to add:**
- malformed, delayed, inconsistent response faults (D8)
- seeded/reproducible runs and saved fault-plan round-trip (D6, D7)
- trace redaction, run IDs, timing, size cap, replay (D3–D5)
- tool argument/response validation (D1)
- permission boundary, denial recording, no self-granting (D2)
- retry-loop and duplicate-action detection (D9)
- `CALIBRATED_ABSTENTION` for infra/harness errors; missing-evidence abstention (D10)
- independent `verify_final_state` + side-effect/incomplete detection (D11)
- K=3 trials + consistency + version comparison (D12)
- expanded scenario dataset: positive/negative/boundary/adversarial/rollback/human-review/reproducibility pairs (D13)
- offline dashboard workflow + smoke test + docs (D14, D15)

---

**Acceptance expectation met:** audit documents the current implementation and its gaps before implementation changes begin. No code was modified during this audit.
