# AC-06 Execution Traces and Replay Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Complete the execution-trace contract: correlation IDs on every audit entry, monotonic sequence and byte-bounded traces with dropped counts, hardened redaction, episode timing, a trace builder, and JSON-safe replay records.

**Architecture:** Extend the existing FastAPI proxy audit (`ProxyState.record`), `run_episode`, and `ExecutionTrace` in `modules/agent_chaos.py`. Reuse `sanitize_payload` and `replay_episode`; add a trace builder and replay-record builder. Surface IDs/timing/replay record in `app.py` exports.

**Tech Stack:** Python 3.13, FastAPI TestClient, pytest, Streamlit.

**Spec:** `pramana_break_teammate_agent_chaos_work_package.md` AC-06 (lines 213-226), section 4.3/4.5.

## Global Constraints

- `kernel/schema.py` is locked; do not edit.
- Secrets and PII must never appear in traces or exports.
- Trace storage must be bounded in both entry count and bytes.
- Replay must reproduce deterministic scenarios from saved records.

## Review Focus

- Correlation/run IDs must be on every entry and survive replay identically.
- A single oversized tool payload must not blow the trace byte cap.
- Dropping oldest entries must keep original sequence numbers and count drops.
- Credential/PII redaction must cover error strings and nested/non-string values.
- Replay from a JSON round-tripped record must rebuild explicit `fault_plan` runs.

---

### Task 1: Correlation IDs, timing, bounded monotonic trace

**Files:** `modules/agent_chaos.py`, `tests/test_agent_chaos.py`

- [ ] Add `correlation_id` to `ProxyState` / `create_proxy_app`; stamp `run_id` and `correlation_id` on entries; sanitize `error`.
- [ ] Add `MAX_TRACE_BYTES`, monotonic `sequence`, `dropped_entries`, byte+count trimming in `ProxyState.record`.
- [ ] Auto-generate `run_id` in `run_episode` when missing; derive default `correlation_id = f"{run_id}-corr"`; record episode `duration_ms`, `correlation_id`, `fault_plan`, `trace_dropped`, `trace_truncated`.
- [ ] Extend `EpisodeResult` with `run_id`, `correlation_id`, `duration_ms`, `trace_dropped`.
- [ ] Tests: IDs on entries/auto IDs, timing fields, byte cap drops oldest and keeps sequence, dropped count.

### Task 2: Hardened redaction

**Files:** `modules/agent_chaos.py`, `tests/test_agent_chaos.py`

- [ ] Expand `_CREDENTIAL_KEYS` (`cookie`, `set-cookie`, `session`, `session_id`, `x-api-key`, `auth`, `bearer`, `jwt`, `api_secret`).
- [ ] Add secret token patterns (`Bearer ...`, `sk-...`, `ghp_...`, `AKIA...`) to string redaction; sanitize fallback `str(value)`.
- [ ] Tests: new keys redacted, tokens redacted in args/responses/errors, objects stringified+sanitized.

### Task 3: ExecutionTrace builder + replay records

**Files:** `modules/agent_chaos.py`, `tests/test_agent_chaos.py`

- [ ] Extend `ExecutionTrace` with `dropped_entries`, `duration_ms`, `fault_plan`, `to_dict()`; add `build_execution_trace(value)` accepting `EpisodeResult` or mapping.
- [ ] Add `build_replay_record(task, result, ...)` producing JSON-safe record (`task`, `fault_plan`/`fault_scenario`, `seed`, `run_id`, `correlation_id`).
- [ ] Extend `replay_episode` to use `fault_plan` and `correlation_id` from record.
- [ ] Tests: trace builder shape, replay from JSON round-trip record matches audit incl. IDs/sequence (minus elapsed_ms), replay from explicit fault_plan.

### Task 4: Dashboard + verification

**Files:** `app.py`, `modules/agent_chaos.py`

- [ ] Show correlation ID and duration in trace caption; include `correlation_id`, `duration_ms`, `replay_record`, `trace_dropped` in masked export; add replay-record download.
- [ ] Run `python -m pytest tests/test_agent_chaos.py -q`, full `python -m pytest -q`, ruff on touched files; commit.
