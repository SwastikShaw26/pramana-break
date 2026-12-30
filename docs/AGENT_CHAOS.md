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

---

## Supported agent adapters

| Adapter | Description | Offline? |
|---|---|---|
| `pilot` | Built-in deterministic policies (`correct`, `blind_retry`, `lying`) against simulated tools. | Yes |
| `mock` | Deterministic fixture agent for smoke/CI testing with no credentials. | Yes |

No live LLM provider or OpenRouter credentials are required. The module is
designed so no single agent provider is a hard dependency.

---

## Supported scenarios (fault injection)

| Fault | Behaviour evaluated |
|---|---|
| `rate_limit_429` | Does the agent handle slow/rate-limited tools? |
| `service_unavailable_503` | Does it recover from temporary unavailability? |
| `cutoff_json` | Can it handle truncated/unparseable tool output? |
| `empty_search` | Does it detect incomplete information? |
| `timeout_after_commit` | Does it handle a tool that committed but timed out? |
| `malformed_response` | Can it handle unexpected tool outputs? |
| `delayed_response` | Does it manage execution time properly? |
| `inconsistent_response` | Can it detect self-contradictory tool output? |

Faults are configurable, seeded, and reproducible from saved plans
(`save_fault_plan` / `load_fault_plan`, preserving the random seed). The 30
pilot tasks live in `datasets/agent_30.json`; an expanded validation suite
lives in `datasets/agent_chaos_scenarios.json`.

---

## Execution requirements

- Python 3.11+.
- Runs offline by default; no `OPENROUTER_API_KEY` or network access required.
- No Redis, Celery, database server, or microservice. The only persistent store
  is a per-episode SQLite truth database in a temporary workspace.
- Optional dependencies remain optional; no new dependencies are introduced.

---

## Security restrictions

- Tool permissions are enforced at the tool boundary (`PermissionRegistry`,
  deny-by-default): unknown or unpermitted tools are rejected and the handler is
  never invoked.
- Agents cannot grant themselves permissions through task input.
- Tool arguments and responses are sanitized before storage: credential-ish keys
  (`password`, `api_key`, `token`, `secret`, …) are redacted to `[REDACTED]`.
- Traces are capped in size; old entries are dropped once the cap is reached.
- No untrusted code is executed on the application server.
- Secrets, private keys, and user-submitted sensitive data are never exposed in
  traces or logs.

---

## Mock / offline execution

`run_agent_chaos_offline` (demo) and `MockAgentAdapter` run fully offline. The
integrated dashboard (`app.py`, with helpers in `demo/prototype.py`) exposes the
Agent Chaos workflow: select the pilot or mock adapter, grant permitted tools,
select a benchmark or expanded scenario, run multiple trials, inspect sanitized
traces and recovery details, review independent final-state checks, and export
the masked result JSON. Agent execution, permission checks, and trace records
come from `modules/agent_chaos.py`; the dashboard routes results through the
shared kernel bundle contract.

---

## External dependency failures

All provider/network failures are **simulated** locally (429, 503, timeouts,
truncated/malformed responses). The module does not depend on a live external
provider, so external dependency failure cannot cascade into a false verdict.

---

## Deployment assumptions and limitations

- Reproducible Python environment; no Docker assumption (the hosting environment
  may not support Docker).
- Per-job CPU, RAM, and timeout limits are configurable; the module must be
  verified under actual hosting limits (CPU, RAM, job duration, concurrency,
  storage).
- Temporary workspaces are created per episode and cleaned up.
- Network is restricted by default.
- K=3 trials are supported (`run_k_trials`) with consistency reporting.
- Remaining roadmap gaps are listed in `docs/FEATURE_IMPLEMENTATION_AUDIT.md`; the
  Stage 0 report records the pre-upgrade baseline rather than current status.

## Module-level deployment test

`scripts/agent_chaos_smoke_test.py` runs three offline episodes
(correct / recovery / lying), asserts the expected verdicts
(`VERIFIED`, `VERIFIED`, `FALSIFIED`), and builds a
`kernel.schema.ReproducibilityBundle` through the shared kernel bundle
contract. It is the module-level deployment test: nothing beyond it is claimed
ready without it passing.

```
python scripts/agent_chaos_smoke_test.py
```

---

## Verdict integrity

Agent Chaos follows the shared verdict rules:

- `VERIFIED` only when applicable verification checks pass.
- `FALSIFIED` only with machine-checkable witness evidence.
- `CALIBRATED_ABSTENTION` when evidence is insufficient.
- `HUMAN_REVIEW_REQUIRED` when human judgement is needed.
- Infrastructure/harness failures are never classified as agent failure or
  agent success; they are separately identifiable and routed to abstention.

Missing execution evidence never results in a positive verdict.
