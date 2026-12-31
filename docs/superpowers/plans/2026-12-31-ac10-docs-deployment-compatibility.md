# AC-10 Documentation and Deployment Compatibility Plan

**Goal:** Document adapters, scenarios, execution requirements, security restrictions,
mock/offline execution, and external dependency failures; verify shared-deployment
compatibility; enforce CPU/RAM/timeout budgets safely.

**Tasks completed**

- [x] Audit `docs/AGENT_CHAOS.md` against the current module (adapters, 8 faults,
  baseline and expanded scenarios, permissions, redaction, trace bounds, resource limits).
- [x] Add `ExecutionLimits` (env-configurable `AGENT_CHAOS_TIMEOUT_S`,
  `AGENT_CHAOS_CPU_S`, `AGENT_CHAOS_MEMORY_MB`) and `_RunBudget` checkpoints
  (episode start/end, tool start/complete, delayed response sleeps).
- [x] Report resource-limit failures as `CALIBRATED_ABSTENTION` with an
  infrastructure-origin witness (`category="resource_limit"`), never a positive verdict.
- [x] Record `resource_usage` in episode output and include it in dashboard exports.
- [x] Add tests for env parsing/validation, resource usage, timeout/CPU/memory
  abstention, offline smoke subprocess, and shared kernel deployment compatibility
  (`WitnessModule`, bundle save/load, `/health`).
- [x] Run smoke script, focused tests, full test suite, and ruff.
