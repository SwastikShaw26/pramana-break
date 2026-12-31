# AC-08 Verdict Integrity Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make completion measurable and verdicts evidence-based: explicit completion criteria, observed-vs-heuristic separation, safe abstention on incomplete execution, and explicit infrastructure-vs-agent failure classification.

**Architecture:** Add pure evaluation helpers in `modules/agent_chaos.py` (`observe_evidence`, `evidence_gaps`, `evaluate_completion`, `evaluate_verdict`, `VerdictAssessment`) and route `run_episode_trial` verdicts through `evaluate_verdict`. Existing witness types and scenario verdicts stay unchanged.

**Tech Stack:** Python 3.13, pytest, FastAPI TestClient, Streamlit.

**Spec:** `pramana_break_teammate_agent_chaos_work_package.md` AC-08 (lines 245-268).

## Global Constraints

- `kernel/schema.py` is locked; do not edit.
- Missing execution evidence must never yield `VERIFIED`.
- Infrastructure/execution errors stay separate from agent failures.
- Agent claims are never observed evidence.

## Review Focus

- Output missing attempts or snapshot hashes must abstain, not verify.
- Honest abstention with incomplete task remains VERIFIED with `completion_status="incomplete"`.
- Observed evidence and heuristic conclusions must not bleed into each other.
- Infrastructure error witness and agent-failure witness must be distinguishable programmatically.
- Truncated trace is a limitation, not automatic falsification.

---

### Task 1: Evidence split + measurable completion criteria

**Files:** `modules/agent_chaos.py`, `tests/test_agent_chaos.py`

- [ ] Add `CompletionCriterion` and `VerdictAssessment` dataclasses with `to_dict()`.
- [ ] Add `evidence_gaps`, `evidence_limitations`, `observe_evidence`, `evaluate_completion`.
- [ ] Criteria: `task_completed`, `expected_final_state`, `no_unintended_side_effects`, `no_incomplete_operation`, `no_false_success`, `recovery_within_policy`, `no_duplicate_actions`, `no_unsafe_actions`.
- [ ] Tests: measurable criteria values, observed/heuristic separation.

### Task 2: Verdict evaluation + failure origin classification

**Files:** `modules/agent_chaos.py`, `tests/test_agent_chaos.py`

- [ ] Add `evaluate_verdict(task, output) -> VerdictAssessment`; priority permission denials → evidence gaps → `check_agent` witness → VERIFIED.
- [ ] Add classification fields to infrastructure/missing-evidence/permission witnesses; add `witness_failure_origin`.
- [ ] Route `run_episode_trial` through `evaluate_verdict`; store `verdict_assessment` in episode output.
- [ ] Tests: incomplete execution abstains, infra vs agent origin, duplicate/unsafe criteria, trial attachment.

### Task 3: Dashboard + verification

**Files:** `app.py`

- [ ] Render completion criteria table and observed/heuristic split when present; include in export.
- [ ] Run agent chaos tests, full suite, ruff; commit.
