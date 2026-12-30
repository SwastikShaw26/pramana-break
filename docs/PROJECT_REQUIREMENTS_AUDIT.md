# Project Requirements Audit

**Reviewed:** 2026-12-30  
**Checkout:** `feature/agent-chaos-upgrades` at `f09ae51`, with uncommitted work  
**Scope:** `Pramana_Break_Phase_2_Team_Handoff.md` and
`pramana_break_teammate_agent_chaos_work_package.md`  
**Method:** source, tests, datasets, docs, and dashboard wiring review. Runtime
verification was not possible because this Windows environment exposes only the
Microsoft Store `python.exe` stub; `py`, Ruff, and Streamlit were not found.

## Summary

The checkout contains substantial Phase 1 and Phase 2 implementation. The three
witnesses, common runner and bundle contract, stats engine, offline Agent Chaos
adapters, deterministic proxy, independent checks for the synthetic charge
scenario, and a shared Streamlit dashboard are present in source. Agent Chaos
adapter selection, permitted-tool selection, and same-run evidence display are
connected in the current working tree.

The two documents are **not fully implemented**. The largest documented Agent
Chaos gaps are rollback/compensation, a general approval workflow, broader
multi-step transaction verification, and acceptance/deployment checks that have
not been run. The shared handoff's release and deployment gates are likewise
unverified. This audit is source-level evidence, not a claim that the project
builds or passes tests.

## Agent Chaos work package

| Requirement | Source evidence | Status |
| --- | --- | --- |
| AC-01 audit architecture, adapters, faults, retries, state checks, traces, tests, preserved behavior | `docs/AGENT_CHAOS_AC01_AUDIT.md` (re-audited at `4e7d244`), `modules/agent_chaos.py`, `tests/test_agent_chaos.py`, datasets, and this report | **Done and locally verified.** Architecture map, capability matrix, fault-scenario map, technical debt, and test-gap reports cover the current implementation. Residual gaps are limited to documented scope boundaries and deployment-level behavior. |
| AC-02 documented adapters, controlled tools, offline execution, argument/response validation, permission boundary | `AgentAdapter`, `PilotAgentAdapter`, `MockAgentAdapter`, `create_agent_adapter`, `ToolSpec`/`ToolRegistry`, `PermissionRegistry`, `execute_tool`, `MOCK_TOOLS`, `create_mock_registry`, tests | **Implemented and tested locally.** Supported and custom adapters execute through the documented `name` + `run(task, *, client=None)` protocol; pilot/mock adapters and mocks run offline without credentials. Schema-aware validation enforces required fields, types, bounds, enums, nested objects, arrays, and `additionalProperties`, rejecting invalid requests before handlers/faults. Tool responses must be mappings and mutating tools must report `ok: true`; invalid responses raise `ToolResponseError` and are recorded as denials. `PermissionRegistry.execute` is deny-by-default. Live external provider integration is intentionally out of scope. |
| AC-03 configurable seeded faults, saved plans, repeatability, agent/harness distinction | `FaultSpec`, `FaultScenario`, save/load, proxy, replay, infrastructure abstention tests | **Implemented and tested locally.** All seven AC-03 scenario names plus retained canonical faults are configurable through `FaultSpec`/`FaultScenario`, serialized with seeds and `delay_s`, replayable, and covered by proxy behaviour, retry recovery, deterministic repeat-run, and agent-vs-infrastructure tests. Fault injection remains inside the local in-process proxy; no real HTTP/provider integration is intended by the shared handoff. |
| AC-04 retry bounds, recovery, retry loop and duplicate detection, safe stop | bounded pilot retries, status classification, snapshots, tests | **Partial.** Bounded retry and charge reconciliation paths exist. Full recovery policy coverage is absent; rollback and compensation are absent. |
| AC-05 independent final state, partial work, side effects, false success | SQLite snapshots and `verify_final_state` | **Partial.** Checks cover the synthetic charges table and duplicate/incomplete charge effects, not generalized multi-step state or rollback outcomes. |
| AC-06 ordered sanitized trace, timing, IDs, limits, replay | proxy audit, sanitization, trace cap, run IDs, `replay_episode` | **Implemented and tested locally.** Ordered sanitized traces, trace caps, run/correlation IDs, timing, and deterministic replay are covered by focused tests. |
| AC-07 permissions, invalid arguments/responses, escalation attempts | permission registry and boundary tests | **Partial.** Operator grants are wired from `app.py` through `demo/prototype.py` to the episode boundary; `PermissionRegistry.execute` and the proxy reject unpermitted tools, invalid arguments, malformed requests, and invalid responses before side effects. No general human approval decision workflow exists. |
| AC-08 evidence-based verdicts, missing evidence abstains, infrastructure distinguished | `evidence_complete`, trial mapping, witness evidence and tests | **Mostly present.** Infrastructure errors abstain and falsifications carry witnesses. Human-review routing is not a complete Agent Chaos workflow. |
| AC-09 dashboard selection, run, progress, trace, recovery, state, export, safety notice | root `app.py`, `demo/prototype.py`, dashboard tests and requirements doc | **Partial/present in source.** Selection, execution, results, traces, recovery, final-state display, and masked export are wired. A synchronous local run is not a shared job lifecycle with progress/cancel states. Runtime is unverified. |
| AC-10 adapter/scenario/security/offline/dependency docs and deployment compatibility | `docs/AGENT_CHAOS.md`, smoke script, `ExecutionLimits`, deployment tests | **Locally verified; host deployment unverified.** Docs cover adapters, scenarios, execution, security, offline use, external dependency failures, and deployment limits. Offline smoke and shared-kernel compatibility tests ran; CPU/RAM/timeout budgets are enforced at safe checkpoints. Actual hosting CPU/RAM/concurrency/hard-limit behavior still requires deployment verification. |
| Roadmap 4.1 scenario audit and positive/negative/boundary/adversarial/timeout/inconsistent/retry/rollback cases | 30-task baseline and 12 expanded scenarios in the current dataset | **Partial.** Baseline has 30 unique tasks; expanded set has 12 including rollback-labelled refund scenarios. General rollback/compensation is still absent and the expansion does not replace the stable baseline. |
| Roadmap 4.2 HTTP fault injection (429, 503, timeout, truncated/malformed/empty/delayed/inconsistent/seeded) | local FastAPI proxy and fault plan | **Present as controlled in-process simulation.** There is no external HTTP proxy deployment, by design. |
| Roadmap 4.3 interaction, tool traces, retries, actions, approvals, outputs | pilot/mock adapters and sanitized traces | **Partial.** Tool interactions and outputs are traced; a general action/approval framework is absent. |
| Roadmap 4.4 snapshots, independent state, duplicate/false-success/incomplete/rollback/unauthorized checks | synthetic SQLite state checker and permission boundary | **Partial.** The listed charge-specific checks exist. General transactions and rollback failure checks do not. |
| Roadmap 4.5 seeds, saved fault plan, K=3, consistency, replay, version compare, measured overhead | `run_k_trials`, consistency, replay, adapter compare | **Mostly present.** Built-in pilot/mock comparison and K trials exist. Reproducible runtime/memory measurements are not recorded. |
| Roadmap 4.6 validation cases | `tests/test_agent_chaos.py` | **Partial.** Tests cover transient faults, duplicate effects, permissions, false claims, incomplete charge writes, abstention, reproducibility, and dashboard helpers. Rollback failure and compensation are untested. |

## Phase 2 team handoff

| Workstream or gate | Source evidence | Status |
| --- | --- | --- |
| Architecture stays a modular monolith; no unnecessary infrastructure | Python/Streamlit application, shared kernel and local SQLite per episode | **Present in source.** No new service/database architecture was introduced in the inspected paths. |
| Common runner and `TrialOutcome` contract for all witnesses | `kernel/runner.py`; witness `run_trial` implementations; `demo/prototype.py` dispatch | **Present in source.** Cannot confirm import/runtime compatibility here. |
| Verdict/evidence integrity and abstention on harness failures | witness code, runner, tests | **Present in source; unverified at runtime.** |
| Code Witness sandbox, timeout and cleanup | `modules/code_witness.py`, `docker/`, `tests/test_code_witness.py` | **Present in source.** Actual Docker daemon/images and smoke execution were not available/verified. |
| Claims statutory transitions, NLI, Indic twins | `modules/claim_witness.py`, `datasets/legal_indic_70.json`, `tests/test_claim_witness.py` | **Present in source.** NLI uses optional ML dependencies; current runtime and legal source review were not repeated. |
| Agent Chaos C1/C2 deterministic scenarios and 30-task dataset | module and `datasets/agent_30.json` | **Present in source.** Dataset count is 30. Rollback portion is missing. |
| Statistics edge cases and assumptions | `validation/stats_engine.py`, `tests/test_stats_demo.py` | **Present in source.** 153 test functions are present across the checked tests, but none ran in this environment. |
| Streamlit submission-to-result, error states, evidence and bundles | `app.py`, `demo/prototype.py`, dashboard tests | **Present in source, runtime unverified.** |
| PII masking and signed bundle verification | `kernel/signer.py`, `kernel/runner.py`, dashboard helpers | **Present in source.** Local HMAC salt/key configuration is required; current `.env` was not inspected. |
| Baseline and reproducible setup documented | handoff, README, project config, audit docs | **Partial.** Historical baseline is documented, but fresh setup and current environment reproduction have not been performed. |
| Full test suite, Ruff, three witness smoke tests, signature/tamper test | test files and scripts exist | **Not verified.** No runnable Python, Ruff, or Streamlit executable was found. |
| Deployment, health, resource limits, concurrency, interruption, disk pressure, cleanup | docs describe constraints; proxy has a local health route | **Not verified / partial.** There is no deployment evidence or full platform lifecycle/operations implementation in this checkout. |
| Branch and teammate handoff | local branch `feature/agent-chaos-upgrades`; existing uncommitted source/docs | **Local only.** Remote refs show this branch and `origin/main` are different snapshots. Nothing in this audit publishes or integrates the work. |

## Recommended implementation order

1. Preserve the existing working tree and resolve the branch/integration base with
   the team before publishing; do not reset or clean local files.
2. Completed in the Agent Chaos owned paths: schema-aware argument and
   response validation is implemented and tested, with handler failures kept
   distinct from permission denials.
3. Define the smallest offline approval and compensation model that meets the
   work package; add rollback/compensation scenarios and independent state checks.
   Avoid edits to `kernel/schema.py` unless the required owner approvals are obtained.
4. Expand state checks only after defining transaction fixtures and their expected
   final states. Add false-success, partial-completion, failed-rollback, and
   unauthorized-action acceptance cases.
5. Run focused tests, full pytest, Ruff, Streamlit startup, signed-bundle/tamper
   checks, and the documented Agent Chaos smoke test in a configured Python 3.11+
   environment. Then record actual resource/deployment results rather than inferred
   readiness.

## Audit limits

- No source files were changed as part of this audit document.
- Commands could inspect source and repository metadata, but Python tests, lint,
  dashboard startup, Docker checks, and deployment checks could not run.
- Existing working-tree edits are shared across files and are not evidence of a
  published teammate integration.
- `.env` and secret contents were not inspected.
