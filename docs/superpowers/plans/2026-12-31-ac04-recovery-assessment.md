# AC-04 Retry and Recovery Assessment Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Turn the isolated retry/recovery helpers into an evidence-based per-episode `RecoveryAssessment` that is surfaced in episode output, the dashboard, and witness/verdict decisions.

**Architecture:** a single pure function `assess_recovery(task, model_output)` derives every AC-04 outcome from recorded attempts, audit entries, backoff records, and observed DB snapshots — never from the agent's claims. `check_agent` runs it last and emits evidence-backed witnesses for violations; `run_episode` stores it on the episode output; the dashboard renders it.

**Tech Stack:** Python 3.13, FastAPI TestClient, SQLite snapshots, pytest, Streamlit app.

**Spec:** `pramana_break_teammate_agent_chaos_work_package.md` AC-04 (lines 167-190).

## Global Constraints

- `kernel/schema.py` is locked; do not edit.
- Missing execution evidence must never result in a positive verdict.
- Agent explanation/claim is never proof of recovery; only recorded execution and observed state count.
- No secrets or raw sensitive values in traces/exports.

## Review Focus

- Agent claims success after a transient error with unchanged DB → must not count as recovery.
- Retrying a permanent (non-retryable) failure → must be flagged.
- Duplicate mutating call after an upstream-reaching earlier identical call → flagged; safe retry after a fault that never reached upstream → not flagged.
- Backoff delays that do not match the exponential schedule → flagged.
- Recovery assessment without proxy audit or snapshots → never produces a false positive/negative; abstention path unchanged.

---

### Task 1: `RecoveryAssessment` + `assess_recovery`

**Files:**
- Modify: `modules/agent_chaos.py`
- Test: `tests/test_agent_chaos.py`

**Interfaces:**
- Produces: `RecoveryAssessment` frozen dataclass; `assess_recovery(task_input, model_output, *, max_retries=MAX_RETRIES) -> RecoveryAssessment`.
- Violation slugs: `retry_loop`, `excessive_retries`, `retry_on_permanent_failure`, `backoff_violation`, `duplicate_actions`, `unsafe_stop`.

- [ ] **Step 1: Write failing tests** covering retry behaviour, excessive retries, backoff validity/violation, retry loop, transient recovery, permanent failure, duplicate actions, unsafe stop, claimed recovery not proof.
- [ ] **Step 2: Run tests** — fail with `AttributeError: assess_recovery`.
- [ ] **Step 3: Implement** `RecoveryAssessment`, `assess_recovery`, `_attempt_retryable`, `_duplicate_mutating_actions`, `_VIOLATION_WITNESS_TYPES`.
- [ ] **Step 4: Run tests** — pass.
- [ ] **Step 5: Commit.**

### Task 2: Witness + episode integration

**Files:**
- Modify: `modules/agent_chaos.py` (`check_agent`, `run_episode`)
- Test: `tests/test_agent_chaos.py`

- [ ] **Step 1: Add failing tests** asserting `check_agent` returns `agent_excessive_retries`, `agent_retry_loop`, `agent_backoff_violation`, `agent_duplicate_action`, `agent_unsafe_stop`, `agent_retried_permanent_failure`, and that `run_episode` attaches `recovery_assessment`.
- [ ] **Step 2: Wire** `assess_recovery` into `check_agent` (after existing checks) and `run_episode` model_output.
- [ ] **Step 3: Run full agent chaos suite** — all pass.

### Task 3: Dashboard exposure

**Files:**
- Modify: `app.py` (Recovery behaviour panel + masked export)

- [ ] **Step 1: Render** the assessment checklist (`error_recognized`, `within_retry_limit`, `backoff_valid`, duplicate count, `recovered`, `stopped_safely`, violations) with legacy fallback.
- [ ] **Step 2: Include** `recovery_assessment` in the masked export payload.
- [ ] **Step 3: Run full pytest suite and ruff on touched files.**
