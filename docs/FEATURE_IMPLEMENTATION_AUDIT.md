# Feature implementation and integration audit

**Audited:** 2026-12-31

**Checkout:** `feature/agent-chaos-upgrades` at `0e8666a` (code/tests; docs update follows)

**Purpose:** Compare the project Markdown requirements with implementation and dashboard wiring.

## Findings

The three witness backends exist in this checkout. Code Witness and Claim Witness are wired through the shared dashboard helper and kernel runner. Agent Chaos has the integrated canonical root Streamlit app and helper module: adapter selection, operator tool permissions, scenarios, same-run evidence, traces, recovery information, final-state checks, and masked exports are connected. Permission denial is audited at the proxy boundary and produces a calibrated abstention.

Agent Chaos finalization work also added fail-closed canonical reconciliation, context-preserving replay, explicit human-review routing, seeded response variation, stricter fault/configuration validation, K-trial context forwarding, seeded rollback coverage, and expanded dataset/evidence tests.

Local runtime verification now passes for the Agent Chaos focused tests (222 passed), full pytest suite (608 passed, 5 skipped), the offline Agent Chaos smoke test, and changed-file Ruff. Full-repository Ruff still reports 28 pre-existing issues in untouched legacy files (`demo/app.py`, `scripts/gen_sample_bundles.py`). Live Streamlit startup, Code Witness Docker execution, and target-host deployment behavior remain unverified.

## Feature status

| Feature or requirement | Implementation found | Dashboard connection | Audit status |
| --- | --- | --- | --- |
| Code Witness | `modules/code_witness.py`: registry check, Docker PBT, CodeQL, structured human-review diagnostics. | `demo.prototype.run_code_witness` calls `kernel.runner.run_bundle`; root `app.py` provides task selection, code input, run, and bundle result. | Present and connected. Docker readiness is checked; actual availability depends on local Docker and images. |
| Claim Witness | `modules/claim_witness.py`: statute supersession, NLI, and Indic twin evaluation. | `demo.prototype.run_claim_witness` runs through `kernel.runner.run_bundle`; root `app.py` exposes response inputs for statute, NLI, and twin modes. | Present and connected. Offline statute/twin modes are available in code. NLI requires optional ML packages. |
| Agent Chaos execution | `modules/agent_chaos.py`: offline fault proxy, pilot/mock/custom adapter protocol, schema-validated controlled tools, deterministic episodes, fail-closed reconciliation, context-preserving replay, human-review routing, seeded response variation, rollback/evidence coverage, K trials, and bundle adapter. | `demo.prototype.run_agent_chaos` dispatches through `AgentChaosModule` and `kernel.runner.run_bundle`. | Present and connected; locally tested offline with 222 focused cases and passing smoke/bundle build. |
| AC-02 adapters and tool validation | `AgentAdapter`, `PilotAgentAdapter`, `MockAgentAdapter`, `create_agent_adapter`, `ToolSpec`/`ToolRegistry`, `PermissionRegistry`, `execute_tool`, `MOCK_TOOLS`, `create_mock_registry`. | N/A (backend contract used by all adapters and dashboard execution). | Implemented and covered by tests: schema-aware argument validation, strict response rejection, offline mock registry, deny-by-default execution, custom adapter execution, and comparison context forwarding. |
| AC-07 tool permissions | `PermissionRegistry`, `execute_tool`, proxy boundary, and prompt/tool-conflict tests. | The primary proxy accepts an operator-built registry and the UI tool multiselect determines grants. Denials are audited and prevent handler execution; grant metadata, revoke, and handler-error branches are covered. | Wired and locally tested; self-escalation via task input/prompt is blocked. No interactive human approval workflow exists. |
| AC-09 Agent Chaos UI | Backend workflow and dashboard integration exist. | Pilot/mock selection, permission multiselect, scenario selection, multi-trial execution, run status, trace table, recovery data, final-state checks, local bundle saving, and JSON export. | Present and connected in source; helper tests pass; live Streamlit UI runtime remains unverified. |
| AC-10 deployment and module docs | `docs/AGENT_CHAOS.md`, `ExecutionLimits`, `scripts/agent_chaos_smoke_test.py`, deployment tests. | Dashboard documentation points to `app.py` and `demo/prototype.py`. | Locally verified: 222 focused tests, 608 full-suite tests (5 platform skips), smoke script, offline subprocess run, shared-kernel bundle round-trip, and soft-budget abstention tests. Hard host limits and actual deployed environment remain unverified. |
| Shared bundle/statistics flow | `kernel.runner`, schema, signer, and `validation/stats_engine.py` exist. | All three module paths use the shared bundle helpers; Saved Bundles reads local bundle history. | Present and connected in source. |

## Agent Chaos requirements review

The following items are present in the code and have targeted tests in `tests/test_agent_chaos.py`:

- **AC-01 audit:** `docs/AGENT_CHAOS_AC01_AUDIT.md` records current architecture, capability matrix, debt, test gaps, and verification results (superseding the historical Stage 0 baseline).
- **AC-02 adapters and validation:** `AgentAdapter`, `PilotAgentAdapter`, `MockAgentAdapter`, `create_agent_adapter`, custom adapter execution, schema-aware argument validation, strict response checks, offline mock registry, and deny-by-default permission enforcement.
- **AC-03 fault injection:** all seven AC-03 scenario names plus retained canonical faults, seeded scenarios and seeded response variation, validated fault specs, save/load, replay support, and controlled local-proxy-only injection.
- **AC-04 retries and recovery:** bounded retries, retry classification, duplicate-action detection, recovery assessment, safe stop, and fail-closed canonical timeout reconciliation.
- **AC-05 independent state:** SQLite snapshots, `verify_final_state`, expected-state rows across the expanded dataset, incomplete/side-effect checks, false-success checks, and seeded rollback success/failure coverage.
- **AC-06 trace and replay:** ordered sanitized traces, PII/credential redaction, timing, run IDs, trace cap, and context-preserving replay (adapter, kind, permitted tools, limits; custom-adapter match required).
- **AC-07 tool safety:** deny-by-default registry, self-grant prevention, prompt/tool conflict fixture, permission denial audit, and grant/revoke/handler-error edge coverage.
- **AC-08 verdict integrity:** missing evidence and harness errors abstain; confirmed agent violations carry witnesses; explicit `requires_human_review` tasks route complete witness-free evidence to `HUMAN_REVIEW_REQUIRED` without masking falsification or missing evidence.
- **AC-09 dashboard:** connected as described above; UI runtime unverified.
- **AC-10 docs and smoke:** module documentation, current audits, and offline deployment smoke script exist; local smoke/bundle and soft-budget tests pass.

Roadmap sections 4.1–4.6 are implemented for the simulated scope; remaining boundaries are stated explicitly:

- **4.1 scenario coverage — mostly implemented.** The 30-task baseline and 13 expanded scenarios cover positive, negative, boundary, adversarial, timeout, recovery, infrastructure/abstention, reproducibility, rollback/refund, and explicit human-review cases. General compensation orchestration is absent.
- **4.2 fault injection — implemented locally.** The module supports the seven AC-03 scenario names, retained canonical faults, validated fault plans, seeded response variation, save/load, and replay context.
- **4.3 controlled interaction and trace capture — partial/present.** Offline pilot/mock/custom adapters, sanitized tool-call traces, permission decisions, and human-review verdict routing work. There is no general interactive approval framework or live-provider integration.
- **4.4 independent state checks — mostly implemented.** Current verification covers the synthetic charges/refund table, duplicate charges, incomplete writes, false success, expected-state rows, side effects, snapshot mismatch, and successful/failed seeded rollback. Generalized multi-step transactions are out of scope.
- **4.5 reproducibility — mostly implemented.** Seeded response variation, saved fault plans, K-trial consistency, context-preserving replay, and adapter comparison exist; `compare_agent_versions` forwards permitted tools/limits and runs built-in/custom adapters on the same task/seeds. Reproducible runtime/memory overhead measurements are not recorded.
- **4.6 validation — implemented locally for simulated scope.** Tests cover fault injection, retry/recovery, fail-closed reconciliation, permission boundaries, evidence, traces, rollback success/failure, human-review routing, dataset integrity, and reproducibility. General approval/compensation engines remain untested/not implemented.

Local runtime verification passes for the focused and full pytest suites, smoke test, and changed-file Ruff. Live deployment and host-level behavior remain pending.

## Markdown reviewed

- `pramana_break_teammate_agent_chaos_work_package.md` — AC-01 through AC-10, roadmap 4.1–4.6, ownership, locked schema, and integration constraints.
- `docs/AGENT_CHAOS_STAGE0_AUDIT.md` — baseline architecture, historical gaps, preservation requirements.
- `docs/AGENT_CHAOS_DASHBOARD_REQUIREMENTS.md` — interaction and display contract for AC-09.
- `docs/AGENT_CHAOS.md` — module, security, offline execution, deployment assumptions.
- `docs/claim_witness.md` — Claim Witness modes, evidence rules, limitations, and legal disclaimer.
- `docs/superpowers/plans/2026-12-30-agent-chaos-upgrade.md` — task sequence, interfaces, and regression expectations.
- `Pramana_Break_Phase_2_Team_Handoff.md`, `DOCUMENTATION_TEAMMATE2_PART3.md`, `README.md`, and `CONTRIBUTING.md` — shared boundaries, launch path, ownership, and integration workflow.

The handoff and older teammate documentation describe the former `demo/app.py` layout. The canonical integrated entry point is now `app.py`; shared dashboard helpers live in `demo/prototype.py`. `docs/AGENT_CHAOS.md`, the AC-09 contract, and `README.md` were updated to reflect this.

## Important limitations

1. `bundles/*.json` and `.env` are ignored by Git. Local bundle history is not shared with another clone unless intentionally exported or stored by a separate shared service. No shared multi-user history service is implemented.
2. The local feature branch still differs from `origin/main`; all commits remain local-only and are not a merge or push. Other contributors will not see them until the branch is published and integrated.
3. Local pytest (222 focused, 608 full with 5 platform skips), smoke, and changed-file Ruff pass. Live Streamlit startup/UI checks, Code Witness Docker execution, full-repo Ruff cleanup (28 pre-existing issues in untouched legacy files), and target-host hard-limit/concurrency/interruption/disk-pressure/cleanup behavior remain unverified.
4. Rollback coverage is limited to the simulated `refund` path and seeded successful/failed refund cases; no general distributed compensation engine or interactive approval workflow was added. `HUMAN_REVIEW_REQUIRED` routing is driven by explicit task declarations, not a general approval system.
5. No change was made to locked `kernel/schema.py`.
