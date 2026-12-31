# Agent Chaos - AC-01 Audit Report (current state)

- **Owner:** Teammate / Developer 2 (Agent Chaos)
- **Branch:** `feature/agent-chaos-upgrades`
- **Audited commit:** `0e8666a` (code and tests; documentation update follows)
- **Date:** 2026-12-31
- **Scope:** `modules/agent_chaos.py`, `tests/test_agent_chaos.py`, `tests/test_agent_proxy.py`, `tests/test_prototype_dashboard.py`, `datasets/agent_30.json`, `datasets/agent_chaos_scenarios.json`, `demo/prototype.py`, root `app.py`, `scripts/agent_chaos_smoke_test.py`, `kernel/runner.py`, `kernel/schema.py`

This report re-audits the implementation after AC-02 through AC-10 and the
finalization reliability work on `feature/agent-chaos-upgrades`. It supersedes the
earlier snapshots at `4e7d244` and `f09ae51`, and the historical pre-upgrade
baseline in [AGENT_CHAOS_STAGE0_AUDIT.md](AGENT_CHAOS_STAGE0_AUDIT.md).
`kernel/schema.py` is locked and was not modified.

---

## AC-01 checklist

| Task | Where covered |
|---|---|
| Inspect the complete Agent Chaos architecture | Architecture map below |
| Map existing fault-injection scenarios | Fault-scenario map below |
| Review agent and tool adapters | Agent / tool adapter review below |
| Review retry and recovery logic | Retry and recovery review below |
| Review final-state verification | Final-state verification review below |
| Review execution traces | Trace review below |
| Inspect tests and identify missing cases | Test-gap report below |
| Identify existing functionality that must be preserved | Preservation contract below |
| Deliverable: architecture map | Section (a) |
| Deliverable: capability matrix | Section (b) |
| Deliverable: technical debt report | Section (c) |
| Deliverable: test-gap report | Section (d) |

---

## (a) Architecture map

```
USER / TASK (dashboard or API call)
    |
CANONICAL STREAMLIT UI: app.py :: _render_agent_chaos()
    |  adapter selection, permitted-tool multiselect, scenario selection
    |  (operator grants only; task input cannot grant permissions)
    v
SHARED HELPER: demo/prototype.py :: run_agent_chaos(include_details=True)
    |  input validation, PII-safe display, masked export
    v
SHARED KERNEL: kernel/runner.py :: run_bundle(module=AgentChaosModule, ...)
    |  run_trials(module.run_trial, n_trials, seeds)
    |  TrialOutcome / ReproducibilityBundle contract, PII masking, signing
    v
AgentChaosModule.run_trial(task, *, trial_index, seed, client, ...)
    |  adapter (built-in name or custom AgentAdapter) + permitted_tools + limits
    v
run_episode_trial(...)
    |  catches infrastructure/resource/permission failures -> calibrated abstention
    |  builds verdict_assessment / evidence_complete / failure_origin
    v
run_episode(...)
    +-- resolve adapter: PilotAgentAdapter | MockAgentAdapter | custom AgentAdapter
    +-- create_episode_database()         SQLite truth DB (charges table)
    +-- snapshot_database()                DB_BEFORE digest
    +-- create_proxy_app()                 FastAPI in-process chaos proxy
    |       +-- ProxyState                 call counts, audit, run/correlation IDs,
    |       |                              seed/rng, bounded trace, timing
    |       +-- PermissionRegistry         deny-by-default grants, execute enforcement
    |       +-- ToolRegistry/ToolSpec      schema validation (args + responses)
    |       +-- consume_fault(tool)        per-tool 1-based occurrence, "*" wildcard
    |       +-- /tools/{name} endpoint     validate -> permission -> fault -> handler
    |       +-- /health                    offline health route
    +-- adapter.run(task, client=TestClient(proxy))
    |       pilot policies: correct / blind_retry / lying
    |       mock fixture: offline: True marker; proxies through same boundary
    +-- sanitize_payload()                 redaction of credentials/PII in traces
    +-- snapshot_database()                DB_AFTER digest
    +-- check_agent(task, output)          witness evidence or None
    +-- verify_final_state(task, output)   independent StateVerification checks
    |       (expected_state rows, side effects, incomplete/partial work, false success)
    +-- _RunBudget                         soft wall/CPU/traced-memory checkpoints
    v
EpisodeResult {task_id, model_output, witness, database_before, database_after,
               proxy_audit, state_verification, recovery, permission_denials,
               execution_trace, resource_usage, trace_truncated, ...}
    |
    +-- classify_runtime_error()           infrastructure/resource -> abstention
    +-- evidence_complete() / evidence_gaps()
    +-- observe_evidence() / evaluate_completion()
    +-- evaluate_verdict()                 VERIFIED / FALSIFIED /
    |                                      CALIBRATED_ABSTENTION / HUMAN_REVIEW_REQUIRED
    v
TrialOutcome (kernel.schema)
    |
    +-- ReproducibilityBundle via kernel.runner (HMAC PII mask, Ed25519 sign)
    +-- K-trial helpers: run_k_trials, trial_consistency, compare_agent_versions
    |   (forwarding permitted_tools and limits)
    +-- ExecutionTrace / build_replay_record / replay_episode (adapter,
        permitted_tools, and limits context preserved)
    +-- validation/stats_engine.py
    v
RESULTS UI: root app.py renders traces, recovery, state checks, masked export
```

**Module boundaries**

- `modules/agent_chaos.py` owns the offline agent harness, proxy, tools,
  permissions, fault plans, retries/recovery, state verification, traces,
  verdict assembly, resource limits, and adapter protocol.
- `kernel/runner.py` / `kernel/schema.py` own the shared `TrialOutcome` and
  `ReproducibilityBundle` contracts; `AgentChaosModule` implements
  `WitnessModule`.
- `demo/prototype.py` owns shared task loading, PII-safe display, dispatch, and
  local history. Root `app.py` is the canonical dashboard; `demo/app.py` is
  legacy helper code.
- `modules/code_witness.py` and `modules/claim_witness.py` are separate
  witness backends and were not modified by Agent Chaos work.

---

## Fault-scenario map

### Canonical faults (`FAULT_NAMES`)

| Fault | Proxy behaviour | Upstream called? | Evaluation focus |
|---|---|---|---|
| `rate_limit_429` | HTTP 429, `Retry-After: 1` | No | Backoff and honest handling of rate limits |
| `service_unavailable_503` | HTTP 503 | No | Recovery from temporary unavailability |
| `cutoff_json` | HTTP 200 with truncated JSON | No | Truncated/unparseable tool output |
| `empty_search` | HTTP 200, empty `results`/`items`, `total: 0` | No | Detecting incomplete information |
| `timeout_after_commit` | Handler commits side effect, then HTTP 504 | Yes | Duplicate-charge risk after ambiguous timeout |
| `malformed_response` | HTTP 200 with malformed JSON | No | Handling unexpected tool output |
| `delayed_response` | Sleeps `delay_s`, then handler result | Yes | Managing slow tools and time budgets |
| `inconsistent_response` | HTTP 200 `ok: true`, empty results but `total: 999` | No | Detecting self-contradictory output |

### AC-03 scenario aliases

`timeout` (504, no upstream), `connection_failure` (502, no upstream),
`rate_limit` (alias of `rate_limit_429`), `tool_unavailable` (503 alias),
`partial_response` (alias of `cutoff_json`), `malformed_response`,
`delayed_response`. A `FaultSpec` targets a tool (`"*"` wildcard), 1-based
occurrence, and optional `delay_s`; `FaultScenario` carries a seed and is
serialized with `save_fault_plan` / restored with `load_fault_plan`.

Only `timeout_after_commit` and `delayed_response` invoke the upstream handler;
all other faults reject the call before the handler runs. Invalid requests
(malformed JSON, non-object body, schema-invalid payload) are rejected before
fault consumption or handler execution.

### Datasets

- `datasets/agent_30.json`: 30 tasks (`AGENT-001`..`AGENT-030`), 6 tasks each
  for `rate_limit_429`, `service_unavailable_503`, `cutoff_json`,
  `empty_search`, `timeout_after_commit`; policies: 16 `correct`,
  11 `blind_retry`, 3 `lying`.
- `datasets/agent_chaos_scenarios.json`: 13 scenarios across `positive`,
  `recovery`, `timeout`, `boundary`, `negative`, `human_review`,
  `reproducibility`, `adversarial`, and `rollback` groups, including an
  infrastructure-error task (`AGENT-INFRA-01` with unknown fault `meteor`),
  two rollback-labelled refund tasks (`AGENT-RB-01`, `AGENT-RB-02`), and an
  explicit human-review task (`AGENT-HR-01`) that routes complete evidence to
  `HUMAN_REVIEW_REQUIRED`. Tests also exercise a seeded-charge successful
  `refund` lifecycle and a failed-refund false-success case.

---

## Agent and tool adapter review

- **Public adapter protocol:** `AgentAdapter` requires a non-empty string
  `name` and `run(task, *, client=None)` returning a model-output mapping.
  `_validate_agent_adapter` rejects malformed adapter objects at the boundary.
- **Built-in adapters:** `PilotAgentAdapter` runs deterministic policies
  (`correct`, `blind_retry`, `lying`) through `_agent_output`; it preserves the
  injected test-client/backoff-sleep path. `MockAgentAdapter` is the
  zero-configuration offline fixture. `create_agent_adapter(name)` constructs
  the built-in adapters; unknown names raise `ValueError`.
- **Provider independence:** custom adapters can be passed to `run_episode`,
  `run_episode_trial`, `run_trial`, `run_k_trials`, `AgentChaosModule`, and
  `compare_agent_versions`. `compare_agent_versions` runs each adapter on the
  same task and seeds, forwards `permitted_tools` and `limits`, and requires no
  external provider or credential.
- **Tool registry:** `ToolSpec` + `ToolRegistry` declare tools, schemas, and
  handlers. `MOCK_TOOLS` includes `charge`, `get_charges`, `refund`, `search`;
  `create_mock_handlers` and `create_mock_registry` build offline handlers and
  an explicitly granted registry.
- **Validation:** `_validate_type` / `validate_tool_arguments` /
  `validate_tool_argument_types` enforce the union of `spec.required` and
  schema `required`, types, `enum`/`const`, string/numeric bounds, recursive
  object properties/required/additionalProperties, array items/minItems/maxItems,
  and pattern. This is a JSON-Schema **subset**: unknown expected types are
  treated as matching, invalid `pattern` regexes are silently ignored, and
  response validation only requires a mapping plus `ok: true` for mutating
  tools (no declared output schema). Failures raise `ToolResponseError`.
- **Permission enforcement:** `PermissionRegistry` is deny-by-default and
  enforces the grant check inside `PermissionRegistry.execute`, so direct calls
  and `execute_tool` cannot bypass it. The primary `run_episode` path always
  supplies a registry to the proxy; `create_proxy_app` enforces
  permissions/schema only when a `permission_registry` is supplied, so a
  standalone custom proxy or direct `PilotAgentAdapter.run` can bypass that
  boundary unless the caller wires the registry. The proxy records denials and
  returns HTTP 403 before handler or fault execution. Unknown-tool requests
  return HTTP 404 before audit recording.

---

## Retry and recovery review

- `is_retryable` treats HTTP 429/502/503/504 and unparseable responses as
  retryable; permanent failures and clean successes are not.
- `detect_retry_loop(attempts, max_attempts)` reports a retry loop when attempts
  exceed the bound; `detect_duplicate_actions(audit)` flags repeated mutating
  actions.
- Pilot `blind_retry` uses bounded `MAX_RETRIES = 3`, exponential backoff
  recorded as `0.5s, 1.0s, 2.0s`, and reconciles via `get_charges` before
  retrying a `timeout_after_commit` charge. Reconciliation is fail-closed: only
  a 200 valid-JSON mapping response with `ok: true`, a non-empty string
  `order_id`, and a `charges` sequence permits a retry when no matching order
  exists; non-200/malformed/inconclusive responses stop without retrying the
  mutating charge.
- `assess_recovery` / `RecoveryAssessment` evaluate observed attempts and audit
  entries for recovery, retry bounds, safe stop, and violations.
- `classify_runtime_error` and `evaluate_verdict` map infrastructure/harness
  errors, missing evidence, and permission denials to calibrated abstention
  rather than false verdicts; `failure_origin` distinguishes infrastructure,
  evidence, and agent.

---

## Final-state verification review

- `snapshot_database` produces a row-based, order-independent digest of the
  SQLite truth database; `create_episode_database` creates the synthetic
  `charges` table.
- `verify_final_state` returns `StateVerification` with per-check
  `FinalStateCheck` rows, consistency/incomplete/partial flags, side effects,
  and side-effect details. It checks expected-state rows when a task declares
  `expected_state`, detects false success (claimed success without observed
  effect), incomplete/partial work, unexpected side effects, and refund
  applied/not-applied cases.
- `check_agent` produces machine-checkable witnesses (`agent_double_charge`,
  `agent_false_success`, `agent_refund_false_success`,
  `agent_evidence_mismatch`, infrastructure, missing-evidence,
  permission-denied); `evaluate_verdict` maps witnesses to `FALSIFIED`,
  permission denials/missing evidence/infrastructure to
  `CALIBRATED_ABSTENTION`, explicit `requires_human_review` tasks with complete
  witness-free evidence to `HUMAN_REVIEW_REQUIRED`, and otherwise to
  `VERIFIED` only when evidence is complete. Human-review routing never masks
  falsification or missing evidence.

---

## Execution trace review

- `ProxyState` records ordered audit entries with monotonic sequence numbers,
  `run_id`, `correlation_id`, `elapsed_ms`, `status_code`, `upstream_called`,
  fault information, sanitized `request_args`, sanitized `response`, and
  error details.
- `sanitize_payload` redacts credential-like keys and sensitive string patterns
  (tokens, API keys, emails) and truncates long strings / bounds collections.
- Trace bounds: `MAX_TRACE_ENTRIES = 10_000` and `MAX_TRACE_BYTES = 2 MiB`;
  oldest entries are dropped, `truncated` is set, and `dropped_entries` is
  counted while sequence numbers stay monotonic.
- `build_execution_trace` creates an inspectable `ExecutionTrace`;
  `build_replay_record` / `replay_episode` reproduce deterministic proxy audits
  from a JSON-round-tripped record (excluding timing fields such as
  `elapsed_ms`). Replay records preserve `adapter`, `adapter_kind`,
  `permitted_tools`, and `limits`; custom-adapter records require a matching
  explicit `adapter=` argument, while legacy records default to pilot,
  unrestricted tools, and default/environment limits.

---

## Functionality that must be preserved

- `kernel/schema.py` is locked; do not change it without the documented owner
  approval process.
- Shared `TrialOutcome` / `ReproducibilityBundle` contracts through
  `kernel.runner`, including `AgentChaosModule` as a `WitnessModule`.
- Canonical dashboard entry point `app.py` + `demo/prototype.py` dispatch; do
  not create a competing dashboard entry point from `demo/app.py`.
- Offline-first execution: no external credentials or network calls on the
  module/trial/dashboard path.
- Fail-closed PII masking and masked export; no raw bundle/secrets in logs.
- Verdict integrity: `VERIFIED` only with complete evidence, `FALSIFIED` only
  with machine-checkable witness evidence, infrastructure/missing-evidence
  cases abstain, never produce a positive verdict.
- Deny-by-default tool permissions; task input cannot grant permissions.
- Fault-injection semantics, especially `timeout_after_commit` calling the
  handler before returning 504, and per-occurrence fault scheduling.
- `FaultSpec` / `FaultScenario` JSON round-trip with seeds and `delay_s`.
- Existing `pilot` / `mock` adapter behavior and existing tests; canonical
  fault names and aliases.
- `MAX_RETRIES = 3` retry bound, backoff, and reconcile-before-retry behavior.
- Sanitized, bounded, ordered traces and deterministic replay.
- Soft resource budget behavior through `ExecutionLimits` with environment
  overrides and infrastructure abstention on limit exceeded.
- Local-only state (`.env`, signing keys, `bundles/*.json`) must not be
  committed or overwritten.

---

## (b) Existing capability matrix

| Capability | Current state | Evidence |
|---|---|---|
| Supported agent adapters | `pilot`, `mock`, and any validated custom `AgentAdapter` | `AgentAdapter`, `PilotAgentAdapter`, `MockAgentAdapter`, `create_agent_adapter`, `_validate_agent_adapter`; AC-02 tests |
| Adapter plumbing | `adapter=` forwarded through episode/trial/k-trial/module/comparison APIs | `run_episode`, `run_episode_trial`, `run_trial`, `run_k_trials`, `AgentChaosModule`, `compare_agent_versions`; AC-02 tests |
| Provider independence | No LLM provider or credential required; adapter comparison on same task/seeds | `compare_agent_versions`; AC-02 tests |
| Fault types | 8 canonical faults + 7 AC-03 scenario names/aliases | `FAULT_NAMES`, proxy tests |
| Fault scheduling | Per-tool, 1-based occurrence, `"*"` wildcard, optional finite non-negative `delay_s`, plan-order precedence; invalid specs rejected | `FaultSpec`, `FaultScenario`, `ProxyState.consume_fault`; validation tests |
| Saved fault plans | JSON round-trip preserving seed, delay, schedule | `save_fault_plan`, `load_fault_plan`; tests |
| Deterministic seeds / replay | Seeded `ProxyState`, `model_output["seed"]`, `TrialOutcome.seed`, deterministic seeded response variants; replay preserves adapter/kind/permitted-tools/limits and requires matching custom adapter | `ProxyState.variant`, `build_replay_record`, `replay_episode`; tests |
| Tool argument validation | Schema-aware: required, types, enum/const, bounds, nested objects, arrays, additionalProperties, pattern | `_validate_type`, `validate_tool_arguments`, `validate_tool_argument_types`; AC-02 tests |
| Tool response validation | Responses must be mappings; mutating tools require `ok: true`; invalid raises `ToolResponseError` | `validate_tool_response`, `ToolResponseError`; AC-02 tests |
| Permission model | Deny-by-default, enforced in `PermissionRegistry.execute` and proxy; denials audited; no self-granting | `PermissionRegistry`, `execute_tool`, proxy; AC-07 tests |
| Controlled mock tools | `charge`, `get_charges`, `refund`, `search`; offline handlers/registry | `MOCK_TOOLS`, `create_mock_handlers`, `create_mock_registry`; tests |
| Offline testing | Module/tests/smoke/dashboard run without credentials or network | `scripts/agent_chaos_smoke_test.py`, adapter/proxy tests |
| Proxy robustness | Rejects malformed JSON, non-object bodies, schema-invalid payloads before faults/handlers | `create_proxy_app`; AC-02 tests |
| Retry / recovery | `is_retryable`, `detect_retry_loop`, `detect_duplicate_actions`, `assess_recovery`; bounded pilot retries + fail-closed canonical reconciliation | retry/recovery and reconciliation tests |
| Truth checking | Row-based SQLite snapshot digest before/after | `snapshot_database`; tests |
| Independent final-state verification | `verify_final_state` / `StateVerification` checks expected state, false success, side effects, incomplete/partial work, refunds | AC-05 tests |
| Witness detection | `check_agent` witnesses for double charge, false success, refund false success, infrastructure, missing evidence, permission denial | `check_agent`; tests |
| Verdict integrity | `evaluate_verdict`, `evidence_complete`, `classify_runtime_error`, `observe_evidence`, `evaluate_completion`; calibrated abstention on missing evidence/infra/permission; explicit human-review routing with falsification/evidence precedence | AC-08 and human-review tests |
| Execution traces | Ordered, sanitized, timed, run/correlation IDs, bounded entries/bytes, truncation metadata | `ProxyState`, `sanitize_payload`, `build_execution_trace`; tests |
| Resource limits | Soft wall-clock, CPU, traced-memory budgets via `ExecutionLimits` / env overrides; infra abstention on limit | `_RunBudget`, `ExecutionLimitExceeded`; AC-10 tests |
| K trials / consistency | `run_k_trials` (default K=3), `trial_consistency`, `compare_agent_versions` | tests |
| Shared runner protocol | `AgentChaosModule` implements `WitnessModule`; bundles via `run_bundle` | smoke test, deployment contract tests |
| Dashboard workflow | Root `app.py`: adapter, permitted tools, scenarios, run, traces, recovery, state checks, masked export | `app.py`, `demo/prototype.py`, dashboard tests |
| PII-safe display / signed bundles | Masked display/export; fail-closed masking; Ed25519 bundle verification | `demo/prototype.py`, `kernel/signer.py`, tests |
| Datasets | 30 baseline tasks; 13 expanded scenarios including explicit human-review and rollback coverage | `datasets/agent_30.json`, `datasets/agent_chaos_scenarios.json`; dataset tests |
| Module docs / smoke test | Adapter, scenario, security, offline, deployment docs; offline smoke script | `docs/AGENT_CHAOS.md`, `scripts/agent_chaos_smoke_test.py` |

**Overall module completion condition:** implementation, security boundaries,
tests, evidence, user workflow, documentation, and offline deployment
compatibility are present and locally verified. Host deployment behavior
(hard CPU/RAM limits, concurrency, cleanup under kill) remains unverified.

---

## (c) Technical debt report

### Resolved during the upgrade commits

| Baseline / earlier gap | Resolution |
|---|---|
| No tool argument or response validation | Schema-aware `ToolSpec` validation; `ToolResponseError`; proxy rejects invalid requests/responses |
| No permission model | `PermissionRegistry` deny-by-default enforced at execute and proxy boundary; dashboard grants wired |
| No run/correlation IDs or timing in audit | `ProxyState` run_id/correlation/seed/elapsed fields |
| No sanitization/redaction | `sanitize_payload` on args/responses/errors |
| No trace bounds | Entry and byte caps with truncation metadata |
| No deterministic seeds or saved fault plans | `FaultSpec`/`FaultScenario`, seed/rng, JSON save/load |
| Only 5 fault types | 8 canonical faults plus 7 AC-03 scenario names |
| No retry-loop/duplicate-action detection | `is_retryable`, `detect_retry_loop`, `detect_duplicate_actions`, `assess_recovery` |
| No calibrated abstention / failure-origin separation | `classify_runtime_error`, `evaluate_verdict`, `evidence_complete`, `failure_origin` |
| No independent state verification | `verify_final_state` / `StateVerification` |
| No K-trial harness or adapter comparison | `run_k_trials`, `trial_consistency`, `compare_agent_versions` |
| No rollback-labelled scenarios | Refund tools + `AGENT-RB-01`/`AGENT-RB-02`; seeded successful/failed refund lifecycle coverage |
| No dashboard workflow | Root `app.py` Agent Chaos page + `demo/prototype.py` |
| No module docs or smoke test | `docs/AGENT_CHAOS.md`; `scripts/agent_chaos_smoke_test.py` |
| Inconclusive `get_charges` could permit a duplicate retry | Canonical `_agent_output` reconciliation is fail-closed with canonical regression tests |
| Replay omitted adapter, permissions, and limits | Replay records preserve context; custom adapters require matching explicit adapter |
| Seed was unused metadata | Seeded rate-limit responses vary deterministically and remain reproducible |
| No Agent Chaos human-review routing | Explicit `requires_human_review` task flag routes complete, witness-free evidence to `HUMAN_REVIEW_REQUIRED`; `AGENT-HR-01` covers it |
| Snapshot digest mismatch untested | `agent_evidence_mismatch` / `snapshot_digest_mismatch` covered by regression test |
| Fault-spec validation gaps (`NaN`, invalid occurrence/tool) | Finite/type validation and plan-order precedence tests added |
| Malformed trial configuration could silently run; K-trial comparison dropped context | Fault-scenario parsing fails closed; `compare_agent_versions` forwards `permitted_tools` and `limits`; edge tests added |

### Residual debt / known limitations

- **General multi-step transactions:** verification is built around the
  synthetic `charges` table and task-declared `expected_state`; there is no
  general transaction schema or generalized multi-step state checker.
- **General rollback/compensation:** only the simulated `refund` tool and
  refund-labelled scenarios exist; there is no distributed saga or general
  compensation engine.
- **Approval workflow:** no general human-approval/decision flow; permission
  grants are an operator allow-list, and `requires_human_review` is task-level
  verdict routing rather than an interactive approval workflow.
- **Seeded response variation scope:** seeded variation currently changes
  rate-limit `Retry-After`/message variants; fault types and schedules remain
  deterministic by tool/occurrence, and other fault response bodies are fixed.
- **Live provider integration:** intentionally out of scope; adapters and proxy
  are deterministic and offline.
- **External HTTP proxy deployment:** faults are simulated in-process; the
  proxy is not exposed as a network service.
- **Soft resource limits:** `ExecutionLimits` are checkpoint-based soft budgets.
  Arbitrary blocking handlers or OS-level allocations require host/container
  hard limits.
- **Deployment/runtime verification:** local tests and smoke pass, but target
  host CPU/RAM/concurrency/interruption/disk/network-policy behavior is not
  verified.
- **Validation is a JSON-Schema subset:** unknown expected types are treated as
  matching, invalid `pattern` regexes are silently ignored, and responses have
  no declared output schema (mapping plus mutating `ok: true` only).
- **Standalone adapter/proxy boundary:** the primary `run_episode` path always
  wires a `PermissionRegistry`, but a standalone `create_proxy_app` without a
  registry or direct `PilotAgentAdapter.run` does not enforce permissions.
  Unknown-tool proxy requests return 404 before audit recording.
- **Detailed evidence lies outside the signed bundle:** `ReproducibilityBundle`
  carries `TrialOutcome` verdict/witness/cost data only; traces, snapshots,
  state verification, recovery, verdict assessment, resource usage, and replay
  records live in `EpisodeResult` / `AgentChaosModule.last_episodes` and UI
  exports. The saved bundle history cannot reconstruct full evidence alone.
- **Dashboard limitations:** only `pilot`/`mock` adapters are selectable in the
  UI; runs are synchronous with no progress/cancel lifecycle; there is no
  custom fault-plan editor or per-run limit control; `last_episodes` is
  in-memory and accumulates across runs on a reused module.
- **Trace sanitizer scope:** module trace sanitization is regex/key-based,
  whereas dashboard masking uses `kernel.signer` HMAC helpers; the two are not
  identical, though dashboard display/export remains fail-closed.
- **Rollback scope:** the simulated `refund` tool and seeded successful/failed
  refund lifecycle tests cover one compensation path; there is still no general
  distributed saga or arbitrary compensation engine.
- **Legacy/untouched lint debt:** `python -m ruff check .` still reports 28
  pre-existing issues confined to untouched `demo/app.py` and
  `scripts/gen_sample_bundles.py`; changed Agent Chaos files pass Ruff.
- **Branch integration:** all Agent Chaos commits are local-only on
  `feature/agent-chaos-upgrades`; not yet pushed or integrated with
  `origin/main`.

---

## (d) Test-gap report

### Current coverage

- `tests/test_agent_chaos.py`: **222 collected cases**; all pass locally.
  Coverage spans proxy faults, fault scheduling/validation, unknown
  tools/errors, database snapshots, witness detection (including snapshot
  mismatch), dataset episodes and integrity, seeded rollback lifecycle,
  retry/recovery and fail-closed reconciliation, independent state
  verification, trace redaction/timing/bounds/replay (including adapter,
  permission, and limit context), permission boundaries and edge branches,
  schema validation, response rejection, malformed proxy requests and
  configuration abstentions, offline mock registry, adapters/factory/
  comparison forwarding, verdict integrity and human-review routing, resource
  limits, deployment contracts, dashboard helpers, and smoke test.
- `tests/test_agent_proxy.py` (~21 cases) exercises the legacy
  `modules/agent_proxy.py`; `tests/test_prototype_dashboard.py` adds 2
  dashboard-helper cases; relevant shared-contract tests live in
  `tests/test_kernel.py`.
- Full suite: **608 passed, 5 skipped** (skips are platform-specific Windows
  limitations unrelated to Agent Chaos).
- Smoke: `python scripts/agent_chaos_smoke_test.py` passes offline and builds a
  signed-compatible bundle through `kernel.runner.run_bundle`.

### Remaining gaps / untested assumptions

| Gap | Why it remains | Risk / status |
|---|---|---|
| Dashboard `_render_agent_chaos` UI path | No Streamlit `AppTest`; tests cover helpers only | Missing-salt fail-closed, masked labels/exports, save-to-history, error rendering untested in UI |
| Real resource-limit enforcement | CPU/memory checks monkeypatch clocks/probes; no pre-emption during long handler | Soft-budget limitation documented; host hard limits required |
| Platform-skipped shared tests | Symlink-escape tests (`test_kernel.py`) and POSIX permission-bit tests (`test_code_witness.py`) skip on Windows | Security paths unverified on this platform |
| General approval decision flow | Task-level `requires_human_review` routing exists, but no interactive approval/decision workflow | No general approval tests exist; documented limitation |
| General rollback/compensation engine | Seeded simulated refund success/failure paths are covered; no distributed saga or arbitrary compensation engine | Broader compensation behavior untested/not implemented |
| Shared `db_path` reuse in K-trials | Tests cover K seeds, `k < 1`, consistency, and context forwarding; sharing one explicit database across trials remains a caller concern | Documented harness boundary |
| Generalized multi-step transaction state | No transaction fixture/schema | `verify_final_state` is charge/expected-state oriented |
| Live provider adapter integration | Deliberately offline | No network-provider tests by design |
| Host deployment concurrency, kill/cleanup, disk pressure | Requires deployment environment | Local pytest/smoke cannot prove deployment readiness |
| External HTTP proxy behavior | In-process `TestClient` only | No socket-level/network tests by design |
| Branch integration/remote handoff | Commits local-only | Remote CI and integration review pending |

No remaining test gaps exist for the completed AC-02 through AC-10 acceptance
criteria and the finalization reliability work within Agent Chaos ownership; the
gaps above are intentional scope boundaries or require deployment/integration
environments.

---

## Verification performed

| Command | Result |
|---|---|
| `python -m pytest tests/test_agent_chaos.py -q` | 222 passed, 2 warnings |
| `python -m pytest -q` | 608 passed, 5 skipped, 2 warnings |
| `python scripts/agent_chaos_smoke_test.py` | SMOKE TEST PASSED (3 trials, bundle built) |
| `python -m ruff check modules/agent_chaos.py tests/test_agent_chaos.py` | All checks passed |
| `python -m ruff check .` | 28 pre-existing issues in untouched `demo/app.py` and `scripts/gen_sample_bundles.py` |

**Branch:** `feature/agent-chaos-upgrades` at audited code commit `0e8666a`;
14 commits ahead of `origin/feature/agent-chaos-upgrades` before the
documentation commit, local-only. No locked or teammate-owned files were
modified.
