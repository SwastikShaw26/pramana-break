# Feature implementation and integration audit

**Audited:** 2026-12-30  
**Checkout:** `feature/agent-chaos-upgrades` at `f09ae51`, with working-tree changes  
**Purpose:** Compare the project Markdown requirements with implementation and dashboard wiring.

## Findings

The three witness backends exist in this checkout. Code Witness and Claim Witness are wired through the shared dashboard helper and kernel runner. Agent Chaos had an implementation and extensive module tests, but its dashboard integration was incomplete: the earlier dashboard's adapter selection was ignored, tool permissions were not passed to the episode tool boundary, and execution details were not carried from those exact trials into the UI.

This working tree now has the integrated root Streamlit app and helper module, and the Agent Chaos path passes the adapter and operator tool grants to the module, returns detailed episode records from the same trials, and renders traces, recovery information, independent state checks, and masked exports. Permission denial is audited at the proxy boundary and produces a calibrated abstention.

The code changes have **not** been run in this environment. There is no working Python executable in the workspace, so this audit can establish source-level presence and wiring but cannot claim that the app or tests pass at runtime.

## Feature status

| Feature or requirement | Implementation found | Dashboard connection | Audit status |
| --- | --- | --- | --- |
| Code Witness | `modules/code_witness.py`: registry check, Docker PBT, CodeQL, structured human-review diagnostics. | `demo.prototype.run_code_witness` calls `kernel.runner.run_bundle`; root `app.py` provides task selection, code input, run, and bundle result. | Present and connected. Docker readiness is checked; actual availability depends on local Docker and images. |
| Claim Witness | `modules/claim_witness.py`: statute supersession, NLI, and Indic twin evaluation. | `demo.prototype.run_claim_witness` runs through `kernel.runner.run_bundle`; root `app.py` exposes response inputs for statute, NLI, and twin modes. | Present and connected. Offline statute/twin modes are available in code. NLI requires optional ML packages. |
| Agent Chaos execution | `modules/agent_chaos.py`: offline fault proxy, pilot/mock/custom adapter protocol, schema-validated controlled tools, deterministic episodes, evidence, K trials, and bundle adapter. | `demo.prototype.run_agent_chaos` dispatches through `AgentChaosModule` and `kernel.runner.run_bundle`. | Present and connected; locally tested offline. |
| AC-02 adapters and tool validation | `AgentAdapter`, `PilotAgentAdapter`, `MockAgentAdapter`, `create_agent_adapter`, `ToolSpec`/`ToolRegistry`, `PermissionRegistry`, `execute_tool`, `MOCK_TOOLS`, `create_mock_registry`. | N/A (backend contract used by all adapters and dashboard execution). | Implemented and covered by tests: schema-aware argument validation, strict response rejection, offline mock registry, deny-by-default execution, and custom adapter execution. |
| AC-07 tool permissions | `PermissionRegistry`, `execute_tool`, and unit tests existed, but the primary episode path bypassed the registry. | The primary proxy accepts an operator-built registry and the UI tool multiselect determines grants. Denials are audited and prevent handler execution. | Wired and locally tested; no general approval decision workflow exists. |
| AC-09 Agent Chaos UI | Backend workflow existed; older UI did not expose meaningful adapter selection or operator permissions, and its save checkbox did not save a kernel bundle. | Pilot/mock selection, permission multiselect, scenario selection, multi-trial execution, run status, trace table, recovery data, final-state checks, local bundle saving, and JSON export. | Implemented in source; runtime unverified. |
| AC-10 deployment and module docs | `docs/AGENT_CHAOS.md`, `ExecutionLimits`, `scripts/agent_chaos_smoke_test.py`, deployment tests. | Dashboard documentation points to `app.py` and `demo/prototype.py`. | Locally verified: smoke script, offline subprocess run, shared-kernel bundle round-trip, and CPU/RAM/timeout budget abstention tests pass. Hard host limits and actual deployed environment remain unverified. |
| Shared bundle/statistics flow | `kernel.runner`, schema, signer, and `validation/stats_engine.py` exist. | All three module paths use the shared bundle helpers; Saved Bundles reads local bundle history. | Present and connected in source. |

## Agent Chaos requirements review

The following items are present in the code and have targeted tests in `tests/test_agent_chaos.py`:

- **AC-01 audit:** `docs/AGENT_CHAOS_STAGE0_AUDIT.md` records architecture, capability matrix, debt, and test gaps from the baseline.
- **AC-02 adapters and validation:** `AgentAdapter`, `PilotAgentAdapter`, `MockAgentAdapter`, `create_agent_adapter`, custom adapter execution, schema-aware argument validation, strict response checks, offline mock registry, and deny-by-default permission enforcement.
- **AC-03 fault injection:** all seven AC-03 scenario names plus retained canonical faults, seeded scenarios, save/load, replay support, and controlled local-proxy-only injection.
- **AC-04 retries and recovery:** bounded retries, retry classification, duplicate-action detection, and recovery tests.
- **AC-05 independent state:** SQLite snapshots, `verify_final_state`, incomplete/side-effect checks, and false-success checks.
- **AC-06 trace and replay:** ordered sanitized traces, PII/credential redaction, timing, run IDs, trace cap, and replay helper.
- **AC-07 tool safety:** deny-by-default registry and self-grant prevention tests existed; this audit connected operator selections to the primary proxy path.
- **AC-08 verdict integrity:** missing evidence and harness errors abstain; confirmed agent violations carry witnesses.
- **AC-09 dashboard:** connected as described above.
- **AC-10 docs and smoke:** module documentation and offline deployment smoke script exist.

Roadmap sections 4.1–4.6 are **not all complete**:

- **4.1 scenario coverage — partial.** The 30-task baseline and 10 expanded scenarios cover positive, negative, boundary, adversarial, infrastructure/abstention, and reproducibility cases. There are no rollback or compensation scenarios.
- **4.2 fault injection — present.** The module supports the seven AC-03 scenario names and retained canonical fault kinds, seeded fault plans, save/load, and replay support.
- **4.3 controlled interaction and trace capture — partial.** The offline pilot/mock adapters and sanitized tool-call traces work. The system does not have a general multi-step agent action/approval framework or live-provider integration.
- **4.4 independent state checks — partial.** Current state verification focuses on the synthetic charges table, duplicate charges, incomplete charge writes, and false success. It does not verify generalized multi-step transactions or rollback.
- **4.5 reproducibility - mostly present.** K-trial consistency and comparison helpers exist; `compare_agent_versions` now runs built-in and custom `AgentAdapter` implementations under the same task and seeds. Reproducible runtime/memory overhead measurements are not recorded.
- **4.6 validation — partial.** Tests cover fault injection, retry/recovery, permission boundaries, evidence, traces, and the expanded scenario set. Rollback failure and compensation behavior are not implemented or tested.

Source presence does not prove the full acceptance suite passes; runtime execution remains pending.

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
2. The local feature branch still differs from `origin/main`. These added app and helper files are working-tree changes, not a merge or push. Other contributors will not see them until the branch is published and integrated.
3. Runtime verification is pending because Python and Streamlit cannot be started in this environment. In particular, the new proxy permission tests and dashboard integration tests still need to run in a configured Python 3.11+ environment.
4. No rollback/compensation engine or general approval flow was added; the repository's roadmap requires those as broader Agent Chaos work.
5. No change was made to locked `kernel/schema.py`.
