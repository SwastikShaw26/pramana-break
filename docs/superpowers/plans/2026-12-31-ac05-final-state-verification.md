# AC-05 Independent Final-State Verification Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Define expected final states for scenarios, inspect and compare actual state, report partial completion and unintended side effects, and ensure a successful final message cannot pass without the expected actual state.

**Architecture:** extend `verify_final_state` with subset-row expected state comparison, partial-completion and generic side-effect detection; read `expected_state` from task/scenario; integrate state results into `check_agent` witnesses/verdict; surface in the dashboard; declare `expected_state` in every scenario in `datasets/agent_chaos_scenarios.json`.

**Tech Stack:** Python 3.13, SQLite snapshots, pytest, Streamlit.

**Spec:** `pramana_break_teammate_agent_chaos_work_package.md` AC-05 (lines 192-211).

## Global Constraints

- `kernel/schema.py` is locked.
- Agent final message is never sufficient proof of success.
- Missing evidence must never produce a positive verdict.
- No raw sensitive data in traces/exports.

## Review Focus

- Claimed success with unchanged/partial DB → FALSIFIED witness.
- Expected state [] but observed charge row → unintended side effect captured.
- Partial rows (some expected rows present) → `partial=True` and `incomplete=True`.
- Read-only task mutating charges → side effect (default allowed charges 0).
- Honest abstention with accurate state → remains VERIFIED.

---

### Task 1: Expected-state comparison + partial/side-effect reporting

**Files:** `modules/agent_chaos.py`, `tests/test_agent_chaos.py`

- [ ] Extend `StateVerification` with `partial` and `side_effect_details`.
- [ ] Implement `_compare_expected_rows` subset matching with partial detection.
- [ ] `verify_final_state` reads `task["expected_state"]` when no explicit arg; sets `incomplete`/`partial`; detects extra rows and unexpected table changes; read-only default allowed charges 0.
- [ ] Tests for expected state match/mismatch, partial completion, extra rows, unexpected table, read-only mutation.

### Task 2: Scenario expected states + witness integration

**Files:** `datasets/agent_chaos_scenarios.json`, `modules/agent_chaos.py`, `tests/test_agent_chaos.py`

- [ ] Add `expected_state` to all 12 scenarios.
- [ ] `check_agent` emits `agent_unintended_side_effect`, `agent_incomplete_operation`, `agent_final_state_mismatch` from `verify_final_state` (after existing false-success/double-charge checks).
- [ ] Scenario tests assert expected_state matches observed for VERIFIED scenarios and verdicts still hold.
- [ ] Full agent chaos tests pass.

### Task 3: Dashboard

**Files:** `app.py`

- [ ] Show `partial` and side-effect details in the final-state section.
- [ ] Full pytest suite + ruff on touched files; commit.
