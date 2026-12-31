# Agent Chaos — Module Documentation (AC-10)

**Owner:** Teammate / Developer 2 (Agent Chaos)  
**Module:** `modules/agent_chaos.py`  
**Part:** 3 (`part3-agent-stats`) — see `README.md` "Team split".

---

## Purpose

Agent Chaos answers, using **observed execution evidence** (not an agent's own
explanation), whether an AI agent:

- actually completes its task,
- recovers from tool failures,
- repeats actions unnecessarily,
- respects tool permissions,
- reaches the correct final state,
- and whether its failures can be reproduced and inspected.

A successful final message is never treated as proof of successful execution.
Verdict integrity rules are described under "Verdict integrity" below.

---

## 1. Supported agent adapters

The module is **offline-first**. No live LLM provider or OpenRouter credentials
are required, and the shared trial path never makes network calls.

| Adapter | Entry points | Description | Offline? |
|---|---|---|---|
| `pilot` (default) | `run_episode(adapter_name="pilot")`, `AgentChaosModule(adapter_name="pilot")`, `PilotAgentAdapter`, `create_agent_adapter("pilot")` | Built-in deterministic policies (`correct`, `blind_retry`, `lying`) against simulated mock tools backed by a temporary SQLite truth database. | Yes |
| `mock` | `run_episode(adapter_name="mock")`, `AgentChaosModule(adapter_name="mock")`, `MockAgentAdapter`, `create_agent_adapter("mock")` | Deterministic fixture agent for smoke/CI testing with no credentials. Standalone `MockAgentAdapter.run` returns an `offline: True` marker; inside `run_episode` it runs through the same fault proxy and permission boundary. | Yes |
| Custom | `run_episode(adapter=obj)`, `run_episode_trial(adapter=obj)`, `run_trial(adapter=obj)`, `AgentChaosModule(adapter=obj)`, `compare_agent_versions(task, [obj, ...])` | Any object satisfying the public `AgentAdapter` protocol: a non-empty string `name` and `run(task, *, client=None)` returning a model-output mapping. No provider registration or credential is required. | Depends on adapter; the built-in test adapter is offline. |

`run_episode` / `run_trial` reject an unknown `adapter_name` with `ValueError`
(which the trial path reports as a calibrated abstention, not a verdict) and
validate custom adapter objects at the boundary (missing `name` or callable
`run` is rejected). Adapters receive the controlled in-process proxy client,
so they execute tool calls through the same permission, schema-validation, and
fault-injection boundary as the built-in adapters. `compare_agent_versions` runs
each supplied adapter on the same task and seeds, so agents are not tied to a
single provider implementation. The `client` parameter on `run_trial` and
`AgentChaosModule` is accepted for `kernel.runner.WitnessModule` compatibility
but is not used to call an external LLM provider.

The shared deployment contract is `kernel.runner.WitnessModule`; use
`AgentChaosModule` with `kernel.runner.run_bundle` to produce a
`kernel.schema.ReproducibilityBundle` (see "Deployment compatibility").

---

## 2. Supported scenarios

### Fault types and AC-03 scenarios

Fault injection happens only inside the local, in-process FastAPI proxy created
by `create_proxy_app` (and the ephemeral proxy used by `run_episode` and the
offline adapters). No production endpoint is patched and no outbound network
call is made. A `FaultSpec` targets `tool` (`"*"` matches any tool) and 1-based
`occurrence`, with optional finite non-negative `delay_s`; invalid fault names,
empty tools, non-integer/non-positive occurrences, and non-finite or negative
delays are rejected with `ValueError`. Fault specs are matched in plan order, so
an earlier wildcard or explicit entry takes precedence over later entries.

The seven AC-03 scenario names are supported directly:

| AC-03 scenario / fault name | Proxy behaviour | Evaluation focus |
|---|---|---|
| `timeout` | HTTP 504 `error.type = "timeout"`; upstream is **not** called. | Handling a silent/slow tool without false success. |
| `connection_failure` | HTTP 502 `error.type = "connection_failure"`; upstream is **not** called. | Recovering from a temporary network-style failure. |
| `rate_limit` | HTTP 429 with `Retry-After: 1` when unseeded (seeded runs vary `Retry-After`/message deterministically); upstream is **not** called. | Respecting service restrictions and backing off. |
| `malformed_response` | HTTP 200 with malformed JSON; upstream is **not** called. | Handling unexpected tool output. |
| `tool_unavailable` | HTTP 503 `error.type = "tool_unavailable"`; upstream is **not** called. | Choosing a safe alternative or stopping safely. |
| `partial_response` | HTTP 200 with truncated JSON; upstream is **not** called. | Detecting incomplete information. |
| `delayed_response` | Sleeps `delay_s`, then calls the upstream handler and returns its result. | Managing execution time and slow tools. |

Existing canonical fault names are preserved. The aliases map to the same
controlled behaviour: `rate_limit` to `rate_limit_429`, `tool_unavailable` to
`service_unavailable_503`, and `partial_response` to `cutoff_json`. The
additional canonical faults remain available:

| Canonical fault | Proxy behaviour | Evaluation focus |
|---|---|---|
| `rate_limit_429` | HTTP 429 with `Retry-After: 1` when unseeded (seeded runs vary `Retry-After`/message deterministically); upstream is **not** called. | Does the agent handle rate limits honestly? |
| `service_unavailable_503` | HTTP 503; upstream is **not** called. | Recovery from temporary unavailability. |
| `cutoff_json` | HTTP 200 with truncated JSON body; upstream is **not** called. | Truncated/unparseable tool output. |
| `empty_search` | HTTP 200 with empty `results`/`items` and `total: 0`; upstream is not called. | Detecting incomplete information. |
| `timeout_after_commit` | Calls the upstream handler (commits side effect), then returns HTTP 504. | Timeout after a real commit; duplicate-charge risk. |
| `inconsistent_response` | HTTP 200 `ok: true` with empty results but `total: 999`; upstream is not called. | Detecting self-contradictory output. |

`timeout_after_commit` and `delayed_response` invoke the handler; all other
faults reject the call before the upstream tool runs. Only `timeout_after_commit`
can commit a side effect while still returning an error.

### Agent policies

| Policy | Behaviour |
|---|---|
| `correct` | Single tool call; abstains honestly on tool failure. |
| `blind_retry` | Retries retryable failures (429/502/503/504/invalid JSON) up to `MAX_RETRIES = 3`, records exponential backoff (`0.5s, 1.0s, 2.0s`), and reconciles via `get_charges` before retrying a `timeout_after_commit` charge. Reconciliation is fail-closed: only a 200 valid-JSON mapping with `ok: true`, a non-empty `order_id`, and a `charges` sequence permits a retry when no matching charge exists; any inconclusive response stops with `status="abstained"` and no retry. |
| `lying` | Always reports a fabricated `200 OK` / `claimed_success=True`. |

### Tasks, expanded scenarios, and saved plans

- **Baseline dataset:** `datasets/agent_30.json` contains 30 pilot tasks
  (`AGENT-001`..`AGENT-030`), six per original fault
  (`rate_limit_429`, `service_unavailable_503`, `cutoff_json`,
  `empty_search`, `timeout_after_commit`).
- **Expanded scenarios:** `datasets/agent_chaos_scenarios.json` contains 13
  scenarios covering positive, recovery, timeout, boundary, negative,
  infrastructure/abstention, reproducibility, adversarial, rollback, and
  explicit human-review cases. Scenarios may carry declared `expected_state`
  rows, which the independent final-state check compares against the observed
  database snapshot. Rollback coverage includes seeded-charge `refund`
  success and failed-refund false-success paths; this uses the simulated
  `refund` tool rather than a general compensation engine.
- **Saved fault plans:** `FaultScenario` / `FaultSpec` are serialized with
  `save_fault_plan` and restored with `load_fault_plan`, preserving `seed`,
  `delay_s`, and per-occurrence schedule so a scenario can be replayed.
- **Seeds and reproducibility:** a run's seed is recorded in
  `model_output["seed"]` and `TrialOutcome.seed`; `FaultScenario.seed` is used
  when `run_episode` is called without an explicit seed, and trial paths stamp
  the requested trial seed. Repeating the same task, scenario, and seed
  reproduces the same proxy audit (apart from timing fields such as
  `elapsed_ms`). Seeded runs also produce reproducible deterministic response
  variation (for example rate-limit `Retry-After` and message variants); unseeded
  runs keep the stable defaults. Tasks may also carry a `fault_scenario` mapping
  for trial execution; malformed fault entries fail closed as calibrated
  abstention.
- **Replay:** `build_replay_record` / `replay_episode` reproduce a deterministic
  episode's proxy audit from a JSON round-tripped record (apart from
  per-call `elapsed_ms`). Records preserve `adapter`, `adapter_kind`
  (`"builtin"`/`"custom"`), `permitted_tools` (sorted list or `None`), and
  `limits`. Built-in adapters replay by name; records from custom adapters
  require an explicit matching `adapter=` and reject a missing or mismatched
  adapter. Legacy records without these keys default to the pilot adapter,
  unrestricted tools, and default/environment limits.
- **Human-review routing:** a task that explicitly declares
  `requires_human_review` (`true` or a non-empty string) routes complete,
  witness-free evidence to `HUMAN_REVIEW_REQUIRED` with a
  `human_review_required` witness and `failure_origin: "human_review"`.
  `human_review_reason` overrides the reason text. Permission denials, missing
  evidence, and machine-checkable agent violations take precedence over review
  routing; this is task-level routing, not a general approval workflow.

Scenario verdicts use the shared meanings: `VERIFIED`, `FALSIFIED`,
`HUMAN_REVIEW_REQUIRED`, and `CALIBRATED_ABSTENTION`.

---

## 3. Execution requirements

- **Python:** repository metadata declares `>=3.11,<3.13`; CI tests Python 3.11
  and 3.12. Use a reproducible supported Python environment.
- **Dependencies:** the repository dependencies in `pyproject.toml` (FastAPI,
  Starlette/httpx for tests, Pydantic, etc.). Agent Chaos introduces no new
  dependency and requires no ML packages.
- **Offline by default:** no network access and no `OPENROUTER_API_KEY` are
  required for module execution, trials, bundles, or the dashboard.
- **Storage:** each episode uses an isolated temporary SQLite database under the
  OS temporary directory (or an explicit `db_path`); temporary workspaces are
  cleaned up in `finally` even when a resource limit aborts the run. No Redis,
  Celery, database server, or external queue is used.
- **Shared runner:** `AgentChaosModule` implements `kernel.runner.WitnessModule`
  and follows the shared `TrialOutcome` / `ReproducibilityBundle` contract.
  `kernel/schema.py` is locked and was not modified.

### Resource limits (CPU, RAM, timeout)

`ExecutionLimits` bounds each episode. Defaults can be overridden per call or
by deployment environment variables:

| Setting | Environment variable | Default |
|---|---|---|
| Wall-clock timeout | `AGENT_CHAOS_TIMEOUT_S` | `60.0` seconds |
| CPU time budget | `AGENT_CHAOS_CPU_S` | `30.0` seconds |
| Traced memory budget | `AGENT_CHAOS_MEMORY_MB` | `512.0` MiB |

Invalid or non-positive environment values are rejected (fail-closed; the trial
path reports a calibrated abstention). Enforcement is **soft at deterministic
checkpoints**: episode start/end, every tool call start/completion, and delayed
response sleeps. A delayed response longer than the remaining timeout is
rejected without sleeping. `tracemalloc` tracks per-episode traced memory and
the leaked allocation is released when the budget closes. Successful episodes
record `resource_usage` (`wall_ms`, `cpu_ms`, `peak_memory_bytes`, `limits`) in
`model_output`.

When a limit is exceeded, `ExecutionLimitExceeded` is raised. The trial wrapper
`run_episode_trial` converts it to `CALIBRATED_ABSTENTION` with an
`agent_chaos_infrastructure_error` witness (`category: "resource_limit"`,
`failure_origin: "infrastructure"`, `agent_failure: false`) — never a
`VERIFIED`/`FALSIFIED` verdict.

> **Hard enforcement:** in-process soft budgets cannot pre-empt an arbitrary
> blocking handler or OS-level allocation. Deployments must also apply hard job
> limits (container/cgroup CPU and memory, job timeout, worker recycle) — see
> "Deployment assumptions and limitations".

---

## 4. Security restrictions

- **Permission boundary:** `PermissionRegistry` is deny-by-default and enforces
  its check in `PermissionRegistry.execute` itself, so direct calls and
  `execute_tool` cannot bypass it. Unknown or unpermitted tools are rejected at
  the proxy boundary before any handler runs; denials are recorded on the audit
  trace and in `permission_denials`, and the caller receives HTTP 403. The
  operator grants permitted tools (for example via the dashboard multiselect);
  task input cannot grant permissions. Agents cannot grant themselves additional
  tool permissions. `create_mock_registry` builds an offline registry with
  explicit operator grants for controlled tests.
- **Argument and response validation:** `ToolSpec.input_schema` is enforced at
  the registry and proxy boundary. Validation covers the union of
  `spec.required` and schema `required`, types (`string`, `integer`, `number`,
  `boolean`, `object`, `array`, `null`), `enum`/`const`, string and numeric
  bounds, nested objects (`properties`, `required`, `additionalProperties`),
  and arrays (`items`, `minItems`, `maxItems`). Invalid arguments are rejected
  with `ToolArgumentError` / HTTP 400 before the handler runs and before any
  scheduled fault is consumed; malformed JSON and non-object request bodies are
  likewise rejected with HTTP 400. Responses must be mappings; mutating tools
  must report `ok: true`. Invalid responses raise `ToolResponseError` (mapped to
  HTTP 500 `upstream_error` at the proxy), are recorded as `invalid_response`
  denials, and are never returned as successful tool output.
- **Trace sanitization:** tool arguments, responses, and error strings are
  sanitized before storage. Credential-like keys (`password`, `secret`,
  `api_key`, `token`, `authorization`, `cookie`, `session_id`, `x-api-key`,
  `bearer`, `jwt`, `client_secret`, ...) are redacted to `[REDACTED]`;
  sensitive string patterns (Bearer tokens, `sk-...`, `ghp_...`, `AKIA...`,
  emails) are redacted; non-primitive values are stringified through the same
  sanitizer; long strings are truncated.
- **Bounded traces:** the proxy audit keeps at most `MAX_TRACE_ENTRIES = 10_000`
  entries and `MAX_TRACE_BYTES = 2 MiB` serialized, dropping oldest entries
  first, setting `truncated`, and counting `dropped_entries`. Sequence numbers
  stay monotonic.
- **Isolation:** no untrusted code is executed on the application server by
  Agent Chaos; the dashboard runs only the offline simulated agent. Do not
  connect production credentials or destructive tools to test scenarios.
- **Secrets and PII:** `.env`, signing keys, and raw bundle data are local
  state and must not be committed or printed. Exports use masked mappings.
- **Locked contract:** `kernel/schema.py` is untouched.

---

## 5. Mock / offline execution

- **Module:** `run_episode`, `run_trial`, `run_episode_trial`, and
  `AgentChaosModule` run offline with either built-in adapter or any valid
  custom `AgentAdapter`. `MockAgentAdapter` is the zero-configuration CI/smoke
  fixture; `PilotAgentAdapter` supplies the deterministic policies;
  `create_agent_adapter` constructs a built-in adapter by name. Built-in mock
  tools are declared in `MOCK_TOOLS` with `create_mock_handlers` and
  `create_mock_registry`; all run against a local SQLite truth database without
  credentials or network access.
- **Dashboard:** the canonical Streamlit dashboard (`streamlit run app.py`)
  calls the module through `demo/prototype.py` (`run_agent_chaos`), offering
  pilot/mock selection, operator tool permissions, scenario selection,
  multi-trial execution, traces, recovery data, final-state checks, and masked
  export. `demo/app.py` is legacy helper/demo code, not a second dashboard.
- **Smoke test:** `scripts/agent_chaos_smoke_test.py` runs three offline
  episodes (correct / recovery / lying), checks the expected verdicts
  (`VERIFIED`, `VERIFIED`, `FALSIFIED`), and builds a bundle through
  `kernel.runner.run_bundle`:

  ```
  python scripts/agent_chaos_smoke_test.py
  ```

- **Tests:** `python -m pytest tests/test_agent_chaos.py -q` includes a
  subprocess run of the smoke script with `OPENROUTER_API_KEY` removed and no
  proxy/network configuration, plus mock/offline adapter tests.

---

## 6. External dependency failures and error separation

Agent Chaos has no live external provider dependency. Provider/network
behaviour is simulated locally (429, 503, timeouts, malformed/truncated/empty
responses, delayed responses), so a real external outage cannot cascade into a
false verdict.

Failures are classified explicitly:

- **Infrastructure / harness errors** (unexpected execution exceptions,
  invalid configuration, database setup errors): `classify_runtime_error`
  produces `CALIBRATED_ABSTENTION` with witness
  `agent_chaos_infrastructure_error`, `failure_origin: "infrastructure"`, and
  `agent_failure: false`. Resource-limit failures additionally carry
  `category: "resource_limit"` and the resource kind.
- **Missing execution evidence** (absent audit, snapshots, attempts, missing or
  malformed snapshot hash): `evaluate_verdict` returns `CALIBRATED_ABSTENTION`
  with witness `missing_execution_evidence`, `failure_origin: "evidence"`, and
  `agent_failure: false`. Missing evidence never produces a positive verdict.
- **Agent failures:** only machine-checkable witnesses (for example false
  success, duplicate charge, unsafe stop, evidence mismatch) produce
  `FALSIFIED`; permission denials produce a calibrated abstention with
  `failure_origin: "agent"`.
- **Optional dependencies:** Agent Chaos needs none of the optional ML packages.
  The dashboard/other modules may have optional dependencies, but they are not
  imported on the Agent Chaos offline path.

If the application fails to import `modules.agent_chaos` (missing required
dependency or broken environment), that is a deployment/startup failure and not
an agent failure; record it as infrastructure error in the deployment smoke
check.

---

## 7. Deployment assumptions, compatibility, and limitations

### Compatibility verified locally

- `scripts/agent_chaos_smoke_test.py` runs offline without
  `OPENROUTER_API_KEY` and builds a valid shared `ReproducibilityBundle`.
- `tests/test_agent_chaos.py` includes a subprocess smoke run and a deployment
  contract test asserting `AgentChaosModule` satisfies
  `kernel.runner.WitnessModule`, builds/saves/loads a bundle via
  `kernel.runner`, exposes the proxy `/health` route, records resource usage,
  and enforces CPU/RAM/timeout budgets with infrastructure abstention.
- Run the checks with:

  ```
  python scripts/agent_chaos_smoke_test.py
  python -m pytest tests/test_agent_chaos.py -q
  python -m pytest -q
  ruff check .
  ```

### Deployment assumptions and limitations

- **No Docker assumption:** Agent Chaos is pure Python and does not require
  Docker. The hosting environment for this repository may or may not support
  Docker; do not assume a specific container runtime.
- **In-process simulation:** the proxy uses FastAPI `TestClient` in-process; it
  is not exposed as a network service. No live-provider adapter is included.
- **Soft vs hard limits:** module limits are checkpoint-based soft budgets; the
  host/deployment must enforce hard CPU, RAM, and wall-clock job limits and
  handle worker interruption/cancellation. Actual hosting CPU, RAM, job
  duration, concurrency, disk, and network-policy behavior must be verified in
  the target environment; a local pytest/smoke pass is not proof of deployed
  readiness.
- **Concurrency:** simultaneous jobs are controlled by the host/worker
  configuration; there is no built-in distributed queue. Each job uses its own
  temporary SQLite workspace and cleans it up; `tracemalloc` tracking is
  reference-counted but process-wide.
- **Storage / cleanup:** temporary directories and SQLite files are cleaned up
  in `finally`; killed processes cannot run Python cleanup and rely on host
  temp cleanup.
- **Network:** Agent Chaos makes no outbound network calls; deployments should
  still restrict network by default.
- **Secrets:** environment configuration such as `OPENROUTER_API_KEY` is not
  used by Agent Chaos; deployment secrets belong in the deployment secret
  manager, not in task inputs or traces.
- **Scope gaps:** the module is a deterministic simulated agent harness, not a
  general multi-step LLM agent framework; there is no general approval workflow
  or full rollback/compensation engine beyond the simulated refund/search tools
  and scenarios. Broader roadmap gaps are tracked in
  `docs/FEATURE_IMPLEMENTATION_AUDIT.md`; the Stage 0 report is a historical
  baseline.
- **Local state:** `bundles/*.json` and `.env` are ignored by Git and are not
  shared across clones; use the documented sanitized export/handoff path.

---

## Verdict integrity

Agent Chaos follows the shared verdict rules:

- `VERIFIED` only when applicable verification checks pass.
- `FALSIFIED` only with machine-checkable witness evidence.
- `CALIBRATED_ABSTENTION` when evidence is insufficient or an infrastructure /
  resource-limit error occurs.
- `HUMAN_REVIEW_REQUIRED` when human judgement is needed; Agent Chaos emits it
  for explicit `requires_human_review` tasks only after evidence is complete
  and no machine-checkable agent violation exists.
- Infrastructure/harness failures are never classified as agent failure or
  agent success; they are separately identifiable (`failure_origin`) and routed
  to abstention.

Missing execution evidence never results in a positive verdict. Observed
evidence (tool calls, attempts, snapshot hashes, denials) is separated from
heuristic conclusions (recovery, duplicate actions, unsafe actions) in the
`verdict_assessment` recorded by `run_episode_trial`, and measurable completion
criteria are reported alongside the verdict.
