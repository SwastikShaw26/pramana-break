# Project Requirements Audit

**Reviewed:** 2026-12-31

**Checkout:** `feature/agent-chaos-upgrades` at `0e8666a` (code/tests; docs update follows)

**Scope:** `Pramana_Break_Phase_2_Team_Handoff.md` and
`pramana_break_teammate_agent_chaos_work_package.md`

**Method:** source, tests, datasets, docs, and dashboard wiring review plus local
runtime verification of the Python test suite, Agent Chaos smoke test, and Ruff
on changed Agent Chaos files. Streamlit UI startup, Docker-backed modules, and
target-host deployment behavior were not verified.

## Summary

The checkout contains substantial Phase 1 and Phase 2 implementation. The three
witnesses, common runner and bundle contract, stats engine, offline Agent Chaos
adapters, deterministic proxy, independent checks for the synthetic charge and
refund model, and a shared Streamlit dashboard are present and connected. Agent
Chaos adapter selection, permitted-tool selection, same-run evidence display,
fail-closed reconciliation, context-preserving replay, explicit human-review
routing, seeded response variation, and rollback/human-review scenarios are
implemented in the current branch.

The two documents are **implemented for the documented simulated scope, with
deployment gates still unverified**. Remaining intentional boundaries include a
general distributed rollback/compensation engine, an interactive approval
workflow, and generalized multi-step transaction state beyond the simulated
charges/refund schema. Local pytest, smoke, and changed-file Ruff checks pass;
Streamlit startup, Docker-backed modules, and target-host hard limits,
concurrency, interruption, and disk-pressure behavior remain unverified.

## Agent Chaos work package

| Requirement | Source evidence | Status |
| --- | --- | --- |
| AC-01 audit architecture, adapters, faults, retries, state checks, traces, tests, preserved behavior | `docs/AGENT_CHAOS_AC01_AUDIT.md` (re-audited at `0e8666a`), `modules/agent_chaos.py`, `tests/test_agent_chaos.py`, datasets, and this report | **Done and locally verified.** Architecture map, capability matrix, fault-scenario map, technical debt, and test-gap reports cover the current implementation. Residual gaps are limited to documented scope boundaries and deployment-level behavior. |
| AC-02 documented adapters, controlled tools, offline execution, argument/response validation, permission boundary | `AgentAdapter`, `PilotAgentAdapter`, `MockAgentAdapter`, `create_agent_adapter`, `ToolSpec`/`ToolRegistry`, `PermissionRegistry`, `execute_tool`, `MOCK_TOOLS`, `create_mock_registry`, tests | **Implemented and tested locally.** Supported and custom adapters execute through the documented `name` + `run(task, *, client=None)` protocol; pilot/mock adapters and mocks run offline without credentials. Schema-aware validation enforces required fields, types, bounds, enums, nested objects, arrays, and `additionalProperties`, rejecting invalid requests before handlers/faults. Tool responses must be mappings and mutating tools must report `ok: true`; invalid responses raise `ToolResponseError` and are recorded as denials. `PermissionRegistry.execute` is deny-by-default. Live external provider integration is intentionally out of scope. |
| AC-03 configurable seeded faults, saved plans, repeatability, agent/harness distinction | `FaultSpec`, `FaultScenario`, save/load, proxy, replay, infrastructure abstention tests | **Implemented and tested locally.** All seven AC-03 scenario names plus retained canonical faults are configurable through `FaultSpec`/`FaultScenario`, serialized with seeds and `delay_s`, replayable, and covered by proxy behaviour, retry recovery, deterministic repeat-run, and agent-vs-infrastructure tests. Fault injection remains inside the local in-process proxy; no real HTTP/provider integration is intended by the shared handoff. |
| AC-04 retry bounds, recovery, retry loop and duplicate detection, safe stop | bounded pilot retries, fail-closed reconciliation, recovery assessment, snapshots, tests | **Implemented and tested locally for the simulated scope.** Bounded retries, exponential backoff, loop/duplicate detection, recovery assessment, safe stop, permanent failures, and fail-closed canonical `get_charges` reconciliation are covered. General compensation orchestration remains out of scope. |
| AC-05 independent final state, partial work, side effects, false success | SQLite snapshots, `verify_final_state`, seeded-refund tests, scenario expected-state checks | **Implemented and tested locally for the simulated charges/refund model.** The simulated `charges` table is checked independently for expected rows, incomplete/partial work, unexpected side effects, false success, refund success, failed refunds, and snapshot mismatch; there is no generalized multi-step transaction schema. |
| AC-06 ordered sanitized trace, timing, IDs, limits, replay | proxy audit, sanitization, trace cap, run IDs, `build_replay_record`/`replay_episode` | **Implemented and tested locally.** Ordered sanitized traces, trace caps, run/correlation IDs, timing, and deterministic replay are covered; replay records preserve adapter, adapter kind, permitted tools, and limits and require a matching adapter for custom runs. |
| AC-07 permissions, invalid arguments/responses, escalation attempts | permission registry, prompt/tool-conflict fixture, boundary tests | **Implemented and tested locally for the simulated tool boundary.** Operator grants are wired from `app.py` through `demo/prototype.py` to the episode boundary; `PermissionRegistry.execute` and the proxy reject unpermitted tools, invalid arguments, malformed requests, and invalid responses before side effects. Self-escalation via task input/prompt is blocked and audited. No interactive human approval workflow exists. |
| AC-08 evidence-based verdicts, missing evidence abstains, infrastructure distinguished | `evidence_complete`, `evaluate_verdict`, witness evidence, human-review tests | **Implemented and tested locally.** Infrastructure errors and missing evidence abstain, falsifications carry machine-checkable witnesses, and explicit `requires_human_review` tasks route complete witness-free evidence to `HUMAN_REVIEW_REQUIRED` without masking falsification or evidence gaps. |
| AC-09 dashboard selection, run, progress, trace, recovery, state, export, safety notice | root `app.py`, `demo/prototype.py`, dashboard tests and requirements doc | **Present and connected in source; UI runtime unverified.** Selection, execution, results, traces, recovery, final-state display, and masked export are wired. A synchronous local run is not a shared job lifecycle with progress/cancel states; no Streamlit `AppTest` or live startup check was run in this pass. |
| AC-10 adapter/scenario/security/offline/dependency docs and deployment compatibility | `docs/AGENT_CHAOS.md`, smoke script, `ExecutionLimits`, deployment tests | **Locally verified; host deployment unverified.** Docs cover adapters, scenarios, execution, security, offline use, external dependency failures, and deployment limits. Offline smoke and shared-kernel compatibility tests pass; CPU/RAM/timeout soft budgets are enforced at safe checkpoints. Actual hosting CPU/RAM/concurrency/hard-limit behavior still requires deployment verification. |
| Roadmap 4.1 scenario audit and positive/negative/boundary/adversarial/timeout/inconsistent/retry/rollback cases | 30-task baseline and 13 expanded scenarios in the current dataset | **Mostly implemented and tested locally.** Baseline has 30 stable tasks; expanded set has 13 unique scenarios covering the requested categories, including seeded rollback tests and explicit human review. General rollback/compensation orchestration is still absent. |
| Roadmap 4.2 HTTP fault injection (429, 503, timeout, truncated/malformed/empty/delayed/inconsistent/seeded) | local FastAPI proxy, fault plan, seeded response variation | **Implemented and tested locally as controlled in-process simulation.** Includes deterministic seeded response variation (rate-limit headers/messages) while retaining unseeded defaults. There is no external HTTP proxy deployment, by design. |
| Roadmap 4.3 interaction, tool traces, retries, actions, approvals, outputs | pilot/mock/custom adapters, sanitized traces, permission denials, human-review routing | **Partial/present for simulated scope.** Tool interactions, retries, outputs, and permission actions are traced; there is no general interactive approval framework or live-provider integration. |
| Roadmap 4.4 snapshots, independent state, duplicate/false-success/incomplete/rollback/unauthorized checks | synthetic SQLite state checker, permission boundary, rollback tests | **Mostly implemented and tested locally.** Initial/after snapshots, duplicate/false-success/incomplete/unauthorized checks, expected-state rows, and successful/failed seeded rollback paths are covered. Generalized multi-step transactions and arbitrary compensation remain out of scope. |
| Roadmap 4.5 seeds, saved fault plan, K=3, consistency, replay, version compare, measured overhead | `run_k_trials`, consistency, context-preserving replay, adapter compare, `ExecutionLimits` | **Mostly implemented and tested locally.** Seeded response variation, saved fault plans, K=3 trials, consistency/inconsistency recording, context-preserving replay, and adapter comparison forwarding are covered. Reproducible runtime/memory overhead measurements are not recorded. |
| Roadmap 4.6 validation cases | `tests/test_agent_chaos.py` | **Implemented and tested locally for the simulated scope.** Tests cover transient faults, unsafe retries/fail-closed reconciliation, duplicate actions, missing permissions, false success, incomplete work, failed rollback/refund, snapshot mismatch, human-review routing, and reproducibility across saved/replayed runs. General approval/compensation engines remain untested/not implemented. |

## Phase 2 team handoff

| Workstream or gate | Source evidence | Status |
| --- | --- | --- |
| Architecture stays a modular monolith; no unnecessary infrastructure | Python/Streamlit application, shared kernel and local SQLite per episode | **Present in source.** No new service/database architecture was introduced in the inspected paths. |
| Common runner and `TrialOutcome` contract for all witnesses | `kernel/runner.py`; witness `run_trial` implementations; `demo/prototype.py` dispatch | **Locally verified through the test suite and Agent Chaos smoke bundle.** |
| Verdict/evidence integrity and abstention on harness failures | witness code, runner, tests | **Implemented and locally verified by focused and full-suite tests.** |
| Code Witness sandbox, timeout and cleanup | `modules/code_witness.py`, `docker/`, `tests/test_code_witness.py` | **Source tests pass locally; Docker execution unverified.** Platform-specific permission-bit test skipped on Windows; actual Docker daemon/images remain unverified. |
| Claims statutory transitions, NLI, Indic twins | `modules/claim_witness.py`, `datasets/legal_indic_70.json`, `tests/test_claim_witness.py` | **Tests pass locally.** NLI uses optional ML dependencies; legal source review was not repeated. |
| Agent Chaos C1/C2 deterministic scenarios and 30-task dataset | module, `datasets/agent_30.json`, `datasets/agent_chaos_scenarios.json` | **Implemented and tested locally.** Baseline count is 30; expanded set has 13 scenarios including human-review and rollback coverage. General compensation orchestration remains out of scope. |
| Statistics edge cases and assumptions | `validation/stats_engine.py`, `tests/test_stats_demo.py` | **Tests pass as part of the local full suite.** |
| Streamlit submission-to-result, error states, evidence and bundles | `app.py`, `demo/prototype.py`, dashboard tests | **Helper tests pass locally; live Streamlit startup/UI remains unverified.** |
| PII masking and signed bundle verification | `kernel/signer.py`, `kernel/runner.py`, dashboard helpers | **Tests pass locally.** Local HMAC salt/key configuration is required; current `.env` was not inspected. |
| Baseline and reproducible setup documented | handoff, README, project config, audit docs | **Partial.** Historical baseline is documented, and local Python 3.13 test execution succeeded; fresh setup reproduction and deployment configuration remain unverified. |
| Full test suite, Ruff, three witness smoke tests, signature/tamper test | test files, scripts, and local verification runs | **Agent Chaos checks pass:** focused 222 passed, full suite 608 passed/5 skipped, smoke passed, changed-file Ruff clean. Full-repo Ruff has 28 pre-existing issues in untouched legacy files. Code Witness Docker smoke and all module-specific deployment smokes were not run. |
| Deployment, health, resource limits, concurrency, interruption, disk pressure, cleanup | docs describe constraints; proxy has a local health route | **Not verified / partial.** Local soft-budget tests pass; there is no target deployment evidence or full platform lifecycle/operations verification. |
| Branch and teammate handoff | local branch `feature/agent-chaos-upgrades` at `0e8666a` plus docs changes | **Local only.** Remote refs show this branch and `origin/main` are different snapshots. Nothing in this audit publishes or integrates the work. |

## Recommended remaining work

1. Preserve the existing working tree and resolve the branch/integration base with
   the team before publishing; do not reset or clean local files.
2. Publish the local Agent Chaos branch for review/CI and integrate it with
   `origin/main` through the project review process.
3. In a configured environment, run the live Streamlit startup/UI checks, Code
   Witness Docker checks, signature/tamper checks, and the full deployment smoke
   suite. Record actual target-host hard-limit, concurrency, interruption,
   disk-pressure, and cleanup behavior rather than inferring readiness.
4. Only if the team expands scope beyond the simulated work package, define an
   interactive approval workflow, a generalized compensation model, and
   multi-step transaction fixtures; avoid edits to `kernel/schema.py` unless the
   required owner approvals are obtained.

## Audit limits

- This audit document does not modify source code; Agent Chaos docs were updated
  separately in the same documentation commit.
- Local Python 3.13 verification covered the Agent Chaos focused suite, full
  pytest suite, Agent Chaos smoke test, and changed-file Ruff. Streamlit UI
  startup, Docker checks, deployment checks, and target-host hard-limit behavior
  were not verified.
- `.env` and secret contents were not inspected.
