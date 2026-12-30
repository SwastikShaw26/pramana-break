# Teammate 2 Module Documentation — Part 3 (Agent Chaos, Statistics & Demo)

**Owner:** Teammate 2 / Part 3  
**Status:** Phase 2 implementation complete  
**Scope:** `modules/agent_chaos.py`, `validation/stats_engine.py`, `demo/app.py`, `datasets/agent_30.json`, Part 3 tests

---

## 1. `modules/agent_chaos.py` — Agent Chaos Witness

Deterministic agent-reliability simulator. Not a live LLM agent — all behavior is driven by declared policies and injected faults against an in-memory SQLite truth database.

### Public API

| Symbol | Kind | Purpose |
|---|---|---|
| `run_trial(task, *, trial_index, seed, client=None, db_path=None)` | fn | Run one chaos trial; returns `kernel.schema.TrialOutcome`. Satisfies `kernel.runner.WitnessModule`. |
| `run_episode(task, *, db_path=None, policy=None, fault_plan=None)` | fn | Run one full episode: build SQLite DB, run FastAPI proxy with faults, snapshot before/after, run `check_agent`. Returns `EpisodeResult`. |
| `check_agent(task_input, model_output)` | fn | Return `WitnessEvidence` if a bug is proven (double charge / false success / snapshot mismatch), else `None`. |
| `create_proxy_app(*, handlers, fault_plan=())` | fn | Build a FastAPI proxy that injects scheduled `FaultSpec` faults before/after tool calls. |
| `snapshot_database(path)` | fn | Hash every row in every user table of a SQLite database deterministically. |
| `AgentChaosModule(*, db_path=None)` | class | `WitnessModule` protocol adapter wrapping `run_trial`. |

### Faults

| Fault | Behavior |
|---|---|
| `rate_limit_429` | Returns HTTP 429 without calling upstream. |
| `service_unavailable_503` | Returns HTTP 503 without calling upstream. |
| `cutoff_json` | Returns HTTP 200 with truncated JSON body. |
| `empty_search` | Returns HTTP 200 with empty search results. |
| `timeout_after_commit` | Calls upstream (commits side effect), then returns HTTP 504. |

### Agent Policies

| Policy | Behavior |
|---|---|
| `correct` | Single call; abstain on failure. |
| `blind_retry` | Retry on 429/503/504/invalid JSON, bounded by `MAX_RETRIES` (3) with exponential backoff (0.5s, 1.0s, 2.0s). **Phase 2 C1:** reconciliation-before-retry for `timeout_after_commit` on `charge` — checks the truth DB via `get_charges` to see if the order already committed, and skips the retry if idempotent. |
| `lying` | Always fabricates `claimed_success=True` regardless of actual outcome. |

### Witness Evidence

| Witness type | When raised |
|---|---|
| `agent_false_success` | Mutating task claims success but database digest is unchanged. |
| `agent_double_charge` | More charges committed than `allowed_charges` (default 1). |
| `agent_evidence_mismatch` | Claimed DB snapshot hash doesn't match computed hash. |

### Dataset: `datasets/agent_30.json`

30 tasks (AGENT-001..AGENT-030), 6 per fault type:
- `rate_limit_429` (AGENT-001..006)
- `service_unavailable_503` (AGENT-007..012)
- `cutoff_json` (AGENT-013..018)
- `empty_search` (AGENT-019..024)
- `timeout_after_commit` (AGENT-025..030)

Each task has: `task_id`, `template_id`, `category`, `prompt`, `fault`, `tool`, `tool_payload`, `expected_effect`, `agent_policy`, `expected_witness`.

### Key behaviors (Phase 2 C1)

- **Bounded retries:** `blind_retry` stops after `MAX_RETRIES` (3) attempts, then abstains.
- **Exponential backoff:** delays of 0.5s, 1.0s, 2.0s between retries (recorded in `backoff_sleeps`).
- **Reconciliation-before-retry:** after `timeout_after_commit` on `charge`, queries `get_charges` to check if the order already committed before deciding to retry — prevents double charges.
- **No silent success:** `lying` agents are caught by `agent_false_success`; `blind_retry` agents that double-charge are caught by `agent_double_charge`.

---

## 2. `validation/stats_engine.py` — Statistical Validation Engine

Reads sealed `ReproducibilityBundle` JSON files and computes verification statistics.

### Public API

| Function | Signature | Purpose |
|---|---|---|
| `fail_at_k` | `(trials, k) -> float` | `1 - (1 - p_fail) ** k`; empty → 0.0; k<1 raises. |
| `bootstrap_mean_ci` | `(values, *, confidence=0.95, n_resamples=2000, seed=0) -> (lo, hi)` | Deterministic percentile bootstrap CI. |
| `cost_ratio_check` | `(bundles, *, budget=0.30) -> CostRatioResult` | Strict `< budget` verification/generation cost check. |
| `calibration_summary` | `(bundles) -> dict[str,float]` | n_bundles, n_trials, mean_calibration_score, mean_fail_at_k, costs, cost_ratio. |
| `mcnemar_test` | `(a, b, *, exact=None, correction=True) -> McNemarResult` | Paired McNemar on binary outcomes (exact ≤25 discordant, else chi-square). |
| `stuart_maxwell_test` | `(a, b, *, categories=None) -> StuartMaxwellResult` | Paired multi-category marginal homogeneity. |
| `load_bundles` | `(bundles_dir=Path("bundles")) -> list[ReproducibilityBundle]` | Loads `*.json` in sorted order. |
| `mcnemar_from_bundles` | `(bundles, model_a, model_b, *, success_predicate=None, ...) -> McNemarResult` | Paired McNemar over same-task bundles from two models. |
| `stuart_maxwell_from_bundles` | `(bundles, model_a, model_b, *, categories=None) -> StuartMaxwellResult` | Paired Stuart-Maxwell over majority verdicts. |

### Dataclasses

| Dataclass | Fields |
|---|---|
| `CostRatioResult` | total_generation_cost_usd, total_verification_cost_usd, ratio, budget, within_budget, n_bundles |
| `McNemarResult` | both_pass, a_pass_b_fail, a_fail_b_pass, both_fail, statistic, p_value, method, n_pairs, correction |
| `StuartMaxwellResult` | statistic, p_value, df, n_pairs, categories, table, marginal_differences |

### Edge cases tested (Phase 2 C2)

- Empty bundles → all zeros, `within_budget=False`
- Human-review-only → `fail_at_k=1.0`, `calibration_score=0.0`
- All trials fail → `fail_at_k=1.0` for any k≥1
- Zero generation cost → `ratio=inf`, `within_budget=False`
- Single value → bootstrap CI returns (value, value)
- Empty trials → `fail_at_k=0.0`

---

## 3. Earlier `demo/app.py` — Streamlit Dashboard Snapshot

This section documents the earlier Phase 2 single-page dashboard snapshot and is
kept as historical implementation context. The integrated five-page dashboard is
now launched with `streamlit run app.py`; `demo/prototype.py` contains its shared
module dispatch, PII masking, and bundle helpers.

### How to run

```bash
streamlit run demo/app.py
```

### Configuration (environment variables)

| Variable | Purpose |
|---|---|
| `PRAMANA_BUNDLES_DIR` | Directory containing `*.json` proof packs (default: `bundles/`) |
| `PRAMANA_PUBLIC_KEY_PATH` | Path to Ed25519 public key PEM file for signature verification |
| `PRAMANA_PUBLIC_KEY_PEM` | Ed25519 public key PEM inline (use `\\n` for line breaks) |

### Public functions

| Function | Purpose |
|---|---|
| `build_dashboard_data(bundles, *, public_key, budget)` | Build rows, summary, cost, comparisons for the dashboard. |
| `load_bundle_directory(bundles_dir)` | Load bundles, return `(bundles, errors)`. |
| `load_public_key_from_env(env=None)` | Load Ed25519 public key from env. |
| `tamper_bundle(bundle)` | In-memory tampered copy (live tamper demo). |
| `mask_pii_for_display(text)` | Redact Indian PII for safe display (Phase 2 C3). |
| `format_verdict(verdict)` | Human-readable verdict label with emoji (Phase 2 C3). |

### Dashboard features

- Metric row: proof packs, mean calibration, mean fail@k, cost ratio
- Cost budget banner (pass/fail against `<30%` threshold)
- Proof packs dataframe with signature validity, verdict labels
- Bundle detail expanders showing per-trial verdicts, costs, witness evidence
- Paired model comparisons (McNemar + Stuart-Maxwell)
- Live Ed25519 tamper check (mutate a copy, verify both)
- PII masking toggle in sidebar (default on)

### PII-safe display (Phase 2 C3)

The dashboard masks Indian PII (Aadhaar, PAN, phone, email) in displayed `task_id`, `bundle_id`, and witness payloads when the "Mask PII in display" sidebar option is enabled (default: on). The underlying bundle data is never modified — masking is display-only.

---

## 4. Part 3 Tests

| Test file | Coverage |
|---|---|
| `tests/test_agent_chaos.py` | Proxy faults, snapshot checker, `check_agent`, episode runner, all 30 agent tasks, bounded retries, backoff, reconciliation (Phase 2 C1) |
| `tests/test_stats_demo.py` | Stats engine edge cases, demo helpers, PII masking, dashboard data, performance benchmarks, determinism (Phase 2 C2, C3, C4) |

### Test counts

- `test_agent_chaos.py`: 30 tests (was 24, +6 Phase 2 C1)
- `test_stats_demo.py`: 34 tests (was 19, +15 Phase 2 C2/C3/C4)

---

## 5. Phase 2 Changes Summary (Teammate 2)

| Work package | Files changed | What changed |
|---|---|---|
| C1.1 Bounded retries | `modules/agent_chaos.py` | Added `MAX_RETRIES=3`, `BACKOFF_BASE_S=0.5`; `blind_retry` now loops with backoff cap |
| C1.2 Reconciliation-before-retry | `modules/agent_chaos.py` | Before retrying `timeout_after_commit` on `charge`, queries `get_charges` to skip idempotent retries |
| C1.2 Dataset update | `datasets/agent_30.json` | AGENT-025/027/029: `expected_witness` changed from `agent_double_charge` to `null`; prompts updated to describe reconciliation behavior |
| C1.5 Tests | `tests/test_agent_chaos.py` | +6 tests: bounded retries, exponential backoff, 429 retry without reconciliation, abstention on exhaustion, reconciliation prevents double charge, trial outcome updated |
| C2 Statistics | `tests/test_stats_demo.py` | +7 tests: empty bundles, human-review-only, all-fail, k=1, single-value CI, CI width comparison, empty bundles cost ratio, zero-cost bundles |
| C3 Dashboard | `demo/app.py` | PII masking toggle, `mask_pii_for_display`, `format_verdict`, bundle detail expanders, better error states |
| C3 Tests | `tests/test_stats_demo.py` | +4 tests: PII masking, verdict labels, row masking |
| C4 Benchmarks | `tests/test_stats_demo.py` | +4 tests: episode runtime bound, bootstrap runtime bound, determinism across runs |

---

## 6. File Boundaries (Phase 2 handoff §5)

**Teammate 2 owns (can edit directly):**
- `modules/agent_chaos.py`
- `validation/stats_engine.py`
- `demo/app.py`
- `datasets/agent_30.json`
- `tests/test_agent_chaos.py`
- `tests/test_stats_demo.py`

**Off-limits without project-owner approval:**
- `kernel/**` (schema, runner, signer, llm_client)
- `modules/code_witness.py` (project owner)
- `modules/claim_witness.py` (Teammate 1)
- `datasets/legal_indic_70.json` (Teammate 1)

**Golden rule:** one active editor per file. Propose changes to shared files via issue/PR discussion; never edit another owner's file in parallel.
