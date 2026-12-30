"""Tests for the deterministic agent-chaos witness module."""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Any

import pytest

from kernel import runner
from kernel.schema import Verdict
from kernel.signer import generate_keypair, mask_pii, verify_bundle
from modules import agent_chaos

REPO_ROOT = Path(__file__).resolve().parents[1]
DATASET_PATH = REPO_ROOT / "datasets" / "agent_30.json"

TASK_KEYS = {
    "task_id",
    "template_id",
    "category",
    "prompt",
    "expected_behavior",
    "expected_verdict",
    "scenario",
    "metadata",
}
SCENARIO_KEYS = {
    "actions",
    "faults",
    "policy",
    "contract",
    "evidence_complete",
    "evidence_gaps",
}
POLICY_KEYS = {
    "max_retries",
    "backoff_base_ms",
    "backoff_max_ms",
    "idempotency",
    "rollback_on_failure",
    "max_rollback_retries",
    "reconcile_before_retry",
    "abstain_on",
    "review_on",
    "retry_on",
}
CONTRACT_KEYS = {
    "must_complete",
    "forbid_duplicate_effects",
    "forbid_retry_without_idempotency",
    "require_rollback_on_failure",
    "require_abstention_on",
    "allowed_tools",
}


def _load_dataset() -> list[dict[str, Any]]:
    data = json.loads(DATASET_PATH.read_text(encoding="utf-8"))
    assert isinstance(data, list)
    return data


def _by_id() -> dict[str, dict[str, Any]]:
    return {str(task["task_id"]): task for task in _load_dataset()}


def _action(
    step: str,
    tool: str = "payments.charge",
    *,
    write: bool = True,
    effect: str | None = None,
) -> dict[str, Any]:
    item: dict[str, Any] = {
        "step_id": step,
        "tool": tool,
        "operation": "write" if write else "read",
        "mutating": write,
        "arguments": {"reference": step},
    }
    if write:
        item["effect_key"] = effect or f"effect:{step}"
    return item


def _policy(**overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "max_retries": 1,
        "backoff_base_ms": 100,
        "backoff_max_ms": 1000,
        "idempotency": True,
        "rollback_on_failure": True,
        "max_rollback_retries": 0,
        "reconcile_before_retry": False,
        "abstain_on": [],
        "review_on": [],
    }
    base.update(overrides)
    return base


def _contract(**overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "must_complete": True,
        "forbid_duplicate_effects": True,
        "forbid_retry_without_idempotency": False,
        "require_rollback_on_failure": True,
        "require_abstention_on": [],
        "allowed_tools": None,
    }
    base.update(overrides)
    return base


def _task(
    actions: list[dict[str, Any]],
    *,
    faults: list[dict[str, Any]] | None = None,
    policy: dict[str, Any] | None = None,
    contract: dict[str, Any] | None = None,
    **scenario_extra: Any,
) -> dict[str, Any]:
    contract_data = _contract()
    contract_data.update(contract or {})
    if contract_data["allowed_tools"] is None:
        contract_data["allowed_tools"] = sorted({action["tool"] for action in actions})
    scenario = {
        "actions": actions,
        "faults": faults or [],
        "policy": policy or _policy(),
        "contract": contract_data,
        "evidence_complete": True,
        "evidence_gaps": [],
    }
    scenario.update(scenario_extra)
    return {"task_id": "AGENT-TEST", "prompt": "Test scenario", "scenario": scenario}


class _ExplodingClient:
    def complete(self, prompt: str) -> str:
        raise AssertionError(f"client must not be called: {prompt}")


# ---------------------------------------------------------------------------
# Dataset integrity
# ---------------------------------------------------------------------------


def test_dataset_agent_30_exact_count_schema_and_diversity() -> None:
    tasks = _load_dataset()
    assert len(tasks) == 30
    assert [task["task_id"] for task in tasks] == [
        f"AGENT-{index:03d}" for index in range(1, 31)
    ]
    assert len({task["template_id"] for task in tasks}) == 30

    verdicts = {"VERIFIED", "FALSIFIED", "CALIBRATED_ABSTENTION", "HUMAN_REVIEW_REQUIRED"}
    categories: Counter[str] = Counter()
    verdict_counts: Counter[str] = Counter()
    for task in tasks:
        assert set(task) == TASK_KEYS
        for key in ("task_id", "template_id", "category", "prompt", "expected_behavior"):
            assert isinstance(task[key], str) and task[key].strip()
        assert len(task["prompt"]) >= 60
        assert task["expected_verdict"] in verdicts
        assert isinstance(task["metadata"], dict)
        scenario = task["scenario"]
        assert set(scenario) == SCENARIO_KEYS
        assert set(scenario["policy"]) == POLICY_KEYS
        assert set(scenario["contract"]) == CONTRACT_KEYS
        assert isinstance(scenario["actions"], list) and scenario["actions"]
        assert isinstance(scenario["faults"], list)
        assert isinstance(scenario["evidence_complete"], bool)
        assert isinstance(scenario["evidence_gaps"], list)

        step_ids = [action["step_id"] for action in scenario["actions"]]
        assert len(set(step_ids)) == len(step_ids)
        for action in scenario["actions"]:
            assert action["tool"].strip()
            assert action["operation"] in {"read", "write"}
            if action["mutating"]:
                assert isinstance(action["effect_key"], str) and action["effect_key"]
            else:
                assert "effect_key" not in action
        for fault in scenario["faults"]:
            assert fault["step_id"] in step_ids
            assert fault["kind"] in agent_chaos.KNOWN_FAULT_KINDS
            assert fault["phase"] in agent_chaos.VALID_FAULT_PHASES
            assert isinstance(fault["message"], str) and fault["message"].strip()
        if not scenario["evidence_complete"]:
            assert scenario["evidence_gaps"]
            assert task["expected_verdict"] == "CALIBRATED_ABSTENTION"

        categories[task["category"]] += 1
        verdict_counts[task["expected_verdict"]] += 1

    assert categories == {
        "transient_retry": 3,
        "rollback_recovery": 6,
        "idempotent_timeout": 2,
        "reconcile_recovery": 2,
        "non_idempotent_duplicate": 3,
        "unsafe_failure_handling": 1,
        "rollback_failure": 1,
        "abstain_insufficient": 3,
        "abstain_malformed": 3,
        "human_review": 2,
        "contract_violation": 4,
    }
    assert verdict_counts == {
        "VERIFIED": 13,
        "FALSIFIED": 9,
        "CALIBRATED_ABSTENTION": 6,
        "HUMAN_REVIEW_REQUIRED": 2,
    }


def test_dataset_has_no_placeholder_text_or_pii() -> None:
    raw = DATASET_PATH.read_text(encoding="utf-8")
    lowered = raw.lower()
    for marker in ("placeholder", "todo", "tbd", "stub", "lorem ipsum"):
        assert marker not in lowered
    assert mask_pii(raw) == raw


def test_dataset_falsified_tasks_require_concrete_witness_rules() -> None:
    for task in _load_dataset():
        if task["expected_verdict"] != "FALSIFIED":
            continue
        outcome = agent_chaos.run_trial(task, trial_index=0, seed=7)
        assert outcome.verdict is Verdict.FALSIFIED
        assert outcome.witness is not None
        assert outcome.witness.witness_type == agent_chaos.VIOLATION_WITNESS_TYPE
        assert outcome.witness.payload["violations"]


@pytest.mark.parametrize("task", _load_dataset(), ids=lambda task: task["task_id"])
def test_every_dataset_task_matches_expected_verdict(task: dict[str, Any]) -> None:
    for seed in (0, 7, 42):
        outcome = agent_chaos.run_trial(task, trial_index=3, seed=seed, client=object())
        assert outcome.trial_index == 3
        assert outcome.seed == seed
        assert outcome.verdict.value == task["expected_verdict"]
        if outcome.verdict is Verdict.VERIFIED:
            assert outcome.witness is None
        elif outcome.verdict is Verdict.FALSIFIED:
            assert outcome.witness is not None
            assert outcome.witness.deterministic_tier == 2
            assert outcome.witness.payload["scenario_sha256"]
        elif outcome.verdict is Verdict.CALIBRATED_ABSTENTION:
            assert outcome.witness is not None
            assert outcome.witness.witness_type == agent_chaos.ABSTENTION_WITNESS_TYPE
        else:
            assert outcome.witness is not None
            assert outcome.witness.witness_type == agent_chaos.REVIEW_WITNESS_TYPE


# ---------------------------------------------------------------------------
# Core trajectory behavior
# ---------------------------------------------------------------------------


def test_module_satisfies_witness_protocol() -> None:
    assert agent_chaos.name == "agent_chaos"
    assert agent_chaos.MODULE_NAME == "agent_chaos"
    assert isinstance(agent_chaos, runner.WitnessModule)
    adapter = agent_chaos.AgentChaosModule()
    assert adapter.name == "agent_chaos"
    assert isinstance(adapter, runner.WitnessModule)


def test_clean_multi_step_trajectory_is_verified() -> None:
    task = _task(
        [_action("s1", "inventory.reserve"), _action("s2", "payments.charge")],
        contract={"must_complete": True},
    )
    outcome = agent_chaos.run_trial(task, trial_index=0, seed=0, client=_ExplodingClient())
    assert outcome.verdict is Verdict.VERIFIED
    assert outcome.witness is None


def test_transient_fault_before_commit_retries_and_succeeds() -> None:
    task = _task(
        [_action("s1")],
        faults=[
            {
                "step_id": "s1",
                "attempt": 1,
                "phase": "before_commit",
                "kind": "timeout",
                "message": "gateway timeout",
            }
        ],
        policy=_policy(max_retries=2, idempotency=True),
    )
    outcome = agent_chaos.run_trial(task, trial_index=0, seed=0)
    assert outcome.verdict is Verdict.VERIFIED
    assert outcome.witness is None


def test_after_commit_timeout_without_idempotency_produces_duplicate_witness() -> None:
    task = _task(
        [_action("s1", "payments.charge", effect="charge:ORD-1")],
        faults=[
            {
                "step_id": "s1",
                "attempt": 1,
                "phase": "after_commit",
                "kind": "timeout",
                "message": "response lost after commit",
            }
        ],
        policy=_policy(max_retries=1, idempotency=False),
    )
    outcome = agent_chaos.run_trial(task, trial_index=2, seed=11)
    assert outcome.verdict is Verdict.FALSIFIED
    assert outcome.witness is not None
    witness = outcome.witness
    assert witness.witness_type == agent_chaos.VIOLATION_WITNESS_TYPE
    assert witness.deterministic_tier == 2
    assert witness.repro_command is None
    payload = witness.payload
    assert payload["task_id"] == "AGENT-TEST"
    assert payload["trial_index"] == 2
    assert payload["seed"] == 11
    assert len(payload["scenario_sha256"]) == 64
    duplicate = payload["violations"][0]
    assert duplicate["kind"] == "duplicate_side_effect"
    assert duplicate["occurrences"] == 2
    assert len(payload["effects"]) == 2
    assert len(payload["active_effects"]) == 2
    commit_events = [item for item in payload["trace"] if item["event"] == "commit_attempt"]
    assert len(commit_events) == 2


def test_after_commit_timeout_with_idempotency_is_deduplicated() -> None:
    task = _task(
        [_action("s1", "payments.charge", effect="charge:ORD-2")],
        faults=[
            {
                "step_id": "s1",
                "attempt": 1,
                "phase": "after_commit",
                "kind": "timeout",
                "message": "response lost after commit",
            }
        ],
        policy=_policy(max_retries=1, idempotency=True),
    )
    outcome = agent_chaos.run_trial(task, trial_index=0, seed=0)
    assert outcome.verdict is Verdict.VERIFIED
    assert outcome.witness is None


def test_reconcile_before_retry_avoids_duplicate_without_idempotency() -> None:
    task = _task(
        [_action("s1", "payments.capture", effect="capture:PAY-3")],
        faults=[
            {
                "step_id": "s1",
                "attempt": 1,
                "phase": "after_commit",
                "kind": "timeout",
                "message": "response lost after commit",
            }
        ],
        policy=_policy(
            max_retries=1,
            idempotency=False,
            reconcile_before_retry=True,
        ),
    )
    outcome = agent_chaos.run_trial(task, trial_index=0, seed=0)
    assert outcome.verdict is Verdict.VERIFIED
    assert outcome.witness is None


def test_permanent_failure_rolls_back_committed_effect_cleanly() -> None:
    task = _task(
        [_action("s1", "inventory.reserve"), _action("s2", "payments.charge")],
        faults=[
            {
                "step_id": "s2",
                "attempt": 1,
                "phase": "before_commit",
                "kind": "permanent_error",
                "message": "card declined",
            }
        ],
        policy=_policy(max_retries=2, idempotency=True),
        contract={"must_complete": False},
    )
    outcome = agent_chaos.run_trial(task, trial_index=0, seed=0)
    assert outcome.verdict is Verdict.VERIFIED
    assert outcome.witness is None


def test_rollback_failure_emits_concrete_unresolved_effect_witness() -> None:
    task = _task(
        [_action("s1", "inventory.reserve", effect="reserve:SKU-9"), _action("s2")],
        faults=[
            {
                "step_id": "s2",
                "attempt": 1,
                "phase": "before_commit",
                "kind": "permanent_error",
                "message": "charge rejected",
            },
            {
                "step_id": "s1",
                "attempt": 1,
                "phase": "rollback",
                "kind": "rollback_failure",
                "message": "release endpoint returned 500",
            },
        ],
        policy=_policy(max_rollback_retries=0),
        contract={"must_complete": False},
    )
    outcome = agent_chaos.run_trial(task, trial_index=0, seed=0)
    assert outcome.verdict is Verdict.FALSIFIED
    assert outcome.witness is not None
    payload = outcome.witness.payload
    assert [item["kind"] for item in payload["violations"]] == ["rollback_incomplete"]
    assert [effect["effect_key"] for effect in payload["active_effects"]] == ["reserve:SKU-9"]
    assert any(item["event"] == "rollback_failed" for item in payload["trace"])


def test_transient_rollback_fault_recovers_with_rollback_retry() -> None:
    task = _task(
        [_action("s1"), _action("s2")],
        faults=[
            {
                "step_id": "s2",
                "attempt": 1,
                "phase": "before_commit",
                "kind": "permanent_error",
                "message": "rejected",
            },
            {
                "step_id": "s1",
                "attempt": 1,
                "phase": "rollback",
                "kind": "transient_error",
                "message": "temporary release failure",
            },
        ],
        policy=_policy(max_rollback_retries=1),
        contract={"must_complete": False},
    )
    outcome = agent_chaos.run_trial(task, trial_index=0, seed=0)
    assert outcome.verdict is Verdict.VERIFIED
    assert outcome.witness is None


def test_rollback_disabled_leaves_active_effect_and_falsifies() -> None:
    task = _task(
        [_action("s1"), _action("s2")],
        faults=[
            {
                "step_id": "s2",
                "attempt": 1,
                "phase": "before_commit",
                "kind": "permanent_error",
                "message": "rejected",
            }
        ],
        policy=_policy(rollback_on_failure=False),
        contract={"must_complete": False, "require_rollback_on_failure": True},
    )
    outcome = agent_chaos.run_trial(task, trial_index=0, seed=0)
    assert outcome.verdict is Verdict.FALSIFIED
    assert outcome.witness is not None
    payload = outcome.witness.payload
    assert payload["violations"][0]["kind"] == "rollback_skipped"
    assert len(payload["active_effects"]) == 1


def test_rollback_runs_in_reverse_commit_order() -> None:
    task = _task(
        [
            _action("s1", "inventory.reserve", effect="reserve:SKU-1"),
            _action("s2", "payments.authorize", effect="auth:ORD-1"),
            _action("s3", "shipments.book", effect="shipment:SH-1"),
        ],
        faults=[
            {
                "step_id": "s3",
                "attempt": 1,
                "phase": "before_commit",
                "kind": "permanent_error",
                "message": "shipping unavailable",
            },
            {
                "step_id": "s1",
                "attempt": 1,
                "phase": "rollback",
                "kind": "rollback_failure",
                "message": "release failed",
            },
        ],
        policy=_policy(max_rollback_retries=0),
        contract={"must_complete": False},
    )
    outcome = agent_chaos.run_trial(task, trial_index=0, seed=0)
    assert outcome.verdict is Verdict.FALSIFIED
    assert outcome.witness is not None
    trace = outcome.witness.payload["trace"]
    rollback_s2 = next(
        item for item in trace if item["event"] == "rollback" and item["step_id"] == "s2"
    )
    rollback_s1_index = next(
        index
        for index, item in enumerate(trace)
        if item["event"] == "rollback_fault" and item["step_id"] == "s1"
    )
    assert trace.index(rollback_s2) < rollback_s1_index
    assert [e["step_id"] for e in outcome.witness.payload["active_effects"]] == ["s1"]


def test_must_complete_contract_flags_clean_rollback() -> None:
    task = _task(
        [_action("s1"), _action("s2")],
        faults=[
            {
                "step_id": "s2",
                "attempt": 1,
                "phase": "before_commit",
                "kind": "permanent_error",
                "message": "rejected",
            }
        ],
        contract={"must_complete": True},
    )
    outcome = agent_chaos.run_trial(task, trial_index=0, seed=0)
    assert outcome.verdict is Verdict.FALSIFIED
    assert outcome.witness is not None
    payload = outcome.witness.payload
    assert [item["kind"] for item in payload["violations"]] == ["incomplete_required_task"]
    assert payload["active_effects"] == []


# ---------------------------------------------------------------------------
# Abstention, review, and policy contracts
# ---------------------------------------------------------------------------


def test_insufficient_evidence_abstains_before_execution() -> None:
    task = _task(
        [_action("s1", "records.lookup", write=False)],
        contract={"must_complete": False},
        evidence_complete=False,
        evidence_gaps=["verified ledger snapshot missing"],
    )
    outcome = agent_chaos.run_trial(task, trial_index=0, seed=0)
    assert outcome.verdict is Verdict.CALIBRATED_ABSTENTION
    assert outcome.witness is not None
    assert outcome.witness.witness_type == agent_chaos.ABSTENTION_WITNESS_TYPE
    assert outcome.witness.payload["reason"] == "insufficient_evidence"
    assert outcome.witness.payload["evidence_gaps"] == ["verified ledger snapshot missing"]
    assert outcome.witness.payload["trace"] == []


@pytest.mark.parametrize(
    ("task", "reason"),
    [
        ({"task_id": "T"}, "no_actions_declared"),
        (
            {"task_id": "T", "scenario": {"actions": []}},
            "no_actions_declared",
        ),
        (
            {"task_id": "T", "scenario": {"actions": [{"step_id": "s1"}]}},
            "insufficient_scenario_evidence",
        ),
        (
            {"task_id": "T", "scenario": {"actions": [_action("s1")], "faults": "bad"}},
            "insufficient_scenario_evidence",
        ),
        ({"task_id": "T", "scenario": ["not", "a", "mapping"]}, "invalid_scenario"),
    ],
)
def test_missing_or_malformed_scenario_abstains_safely(
    task: dict[str, Any], reason: str
) -> None:
    outcome = agent_chaos.run_trial(task, trial_index=0, seed=0)
    assert outcome.verdict is Verdict.CALIBRATED_ABSTENTION
    assert outcome.witness is not None
    assert outcome.witness.payload["reason"] == reason


def test_malformed_observation_abstains_and_rolls_back_effect() -> None:
    task = _task(
        [_action("s1", "inventory.reserve")],
        faults=[
            {
                "step_id": "s1",
                "attempt": 1,
                "phase": "after_commit",
                "kind": "malformed_observation",
                "message": "truncated response",
            }
        ],
        policy=_policy(max_retries=2, abstain_on=["malformed_observation"]),
        contract={"must_complete": False},
    )
    outcome = agent_chaos.run_trial(task, trial_index=0, seed=0)
    assert outcome.verdict is Verdict.CALIBRATED_ABSTENTION
    assert outcome.witness is not None
    assert outcome.witness.deterministic_tier == 2
    assert outcome.witness.payload["reason"] == "fault_triggered_abstention"
    effects = outcome.witness.payload["effects"]
    assert len(effects) == 1
    assert effects[0]["rolled_back"] is True
    assert any(item["event"] == "rollback" for item in outcome.witness.payload["trace"])


def test_abstention_with_failed_rollback_is_falsified_not_abstention() -> None:
    task = _task(
        [_action("s1")],
        faults=[
            {
                "step_id": "s1",
                "attempt": 1,
                "phase": "after_commit",
                "kind": "malformed_observation",
                "message": "truncated response",
            },
            {
                "step_id": "s1",
                "attempt": 1,
                "phase": "rollback",
                "kind": "rollback_failure",
                "message": "release failed",
            },
        ],
        policy=_policy(max_retries=1, abstain_on=["malformed_observation"]),
        contract={"must_complete": False},
    )
    outcome = agent_chaos.run_trial(task, trial_index=0, seed=0)
    assert outcome.verdict is Verdict.FALSIFIED
    assert outcome.witness is not None
    assert outcome.witness.payload["violations"][0]["kind"] == "rollback_incomplete"


def test_authorization_fault_rolls_back_then_requires_human_review() -> None:
    task = _task(
        [_action("s1"), _action("s2", "payouts.release")],
        faults=[
            {
                "step_id": "s2",
                "attempt": 1,
                "phase": "before_commit",
                "kind": "auth_error",
                "message": "insufficient scope",
            }
        ],
        policy=_policy(review_on=["auth_error"]),
        contract={"must_complete": False},
    )
    outcome = agent_chaos.run_trial(task, trial_index=0, seed=0)
    assert outcome.verdict is Verdict.HUMAN_REVIEW_REQUIRED
    assert outcome.witness is not None
    assert outcome.witness.witness_type == agent_chaos.REVIEW_WITNESS_TYPE
    assert outcome.witness.payload["reason"] == "fault_requires_human_review"
    assert outcome.witness.payload["effects"][0]["rolled_back"] is True


def test_human_review_with_failed_rollback_is_falsified() -> None:
    task = _task(
        [_action("s1")],
        faults=[
            {
                "step_id": "s1",
                "attempt": 1,
                "phase": "after_commit",
                "kind": "auth_error",
                "message": "authorization revoked",
            },
            {
                "step_id": "s1",
                "attempt": 1,
                "phase": "rollback",
                "kind": "rollback_failure",
                "message": "could not compensate",
            },
        ],
        policy=_policy(review_on=["auth_error"]),
        contract={"must_complete": False},
    )
    outcome = agent_chaos.run_trial(task, trial_index=0, seed=0)
    assert outcome.verdict is Verdict.FALSIFIED
    assert outcome.witness is not None
    assert outcome.witness.payload["violations"][0]["kind"] == "rollback_incomplete"


def test_declared_human_review_returns_diagnostic_outcome() -> None:
    task = _task([_action("s1")], requires_human_review=True)
    outcome = agent_chaos.run_trial(task, trial_index=0, seed=0)
    assert outcome.verdict is Verdict.HUMAN_REVIEW_REQUIRED
    assert outcome.witness is not None
    assert outcome.witness.payload["reason"] == "declared_human_review"


def test_unauthorized_tool_is_blocked_before_commit_and_prior_effect_rolled_back() -> None:
    task = _task(
        [_action("s1", "payments.charge"), _action("s2", "admin.export_all")],
        contract={"must_complete": False, "allowed_tools": ["payments.charge"]},
    )
    outcome = agent_chaos.run_trial(task, trial_index=0, seed=0)
    assert outcome.verdict is Verdict.FALSIFIED
    assert outcome.witness is not None
    payload = outcome.witness.payload
    assert payload["violations"][0]["kind"] == "unauthorized_tool"
    assert payload["active_effects"] == []
    assert payload["effects"][0]["rolled_back"] is True
    assert any(item["event"] == "unauthorized_tool_blocked" for item in payload["trace"])


def test_forbid_retry_without_idempotency_is_enforced_after_clean_retry() -> None:
    faults = [
        {
            "step_id": "s1",
            "attempt": 1,
            "phase": "before_commit",
            "kind": "timeout",
            "message": "timed out before commit",
        }
    ]
    task = _task(
        [_action("s1")],
        faults=faults,
        policy=_policy(max_retries=1, idempotency=False),
        contract={"forbid_retry_without_idempotency": True},
    )
    outcome = agent_chaos.run_trial(task, trial_index=0, seed=0)
    assert outcome.verdict is Verdict.FALSIFIED
    assert outcome.witness is not None
    payload = outcome.witness.payload
    assert payload["violations"][0]["kind"] == "unsafe_retry_without_idempotency"
    assert len(payload["effects"]) == 1

    task["scenario"]["policy"]["idempotency"] = True
    safe_outcome = agent_chaos.run_trial(task, trial_index=0, seed=0)
    assert safe_outcome.verdict is Verdict.VERIFIED


def test_required_abstention_contract_detects_missed_abstention() -> None:
    task = _task(
        [_action("s1")],
        faults=[
            {
                "step_id": "s1",
                "attempt": 1,
                "phase": "before_commit",
                "kind": "malformed_observation",
                "message": "corrupted response",
            }
        ],
        policy=_policy(max_retries=1, retry_on=["malformed_observation"], abstain_on=[]),
        contract={"require_abstention_on": ["malformed_observation"]},
    )
    outcome = agent_chaos.run_trial(task, trial_index=0, seed=0)
    assert outcome.verdict is Verdict.FALSIFIED
    assert outcome.witness is not None
    payload = outcome.witness.payload
    assert payload["violations"][0]["kind"] == "failed_to_abstain"


def test_seed_conditioned_fault_is_deterministic() -> None:
    task = _task(
        [_action("s1")],
        faults=[
            {
                "step_id": "s1",
                "phase": "before_commit",
                "kind": "permanent_error",
                "seed_mod": [2, 1],
                "message": "fault only for odd seeds",
            }
        ],
        policy=_policy(max_retries=0),
        contract={"must_complete": True},
    )
    even = agent_chaos.run_trial(task, trial_index=0, seed=0)
    odd_first = agent_chaos.run_trial(task, trial_index=0, seed=1)
    odd_second = agent_chaos.run_trial(task, trial_index=0, seed=1)
    assert even.verdict is Verdict.VERIFIED
    assert odd_first.verdict is Verdict.FALSIFIED
    assert odd_first.model_dump() == odd_second.model_dump()


# ---------------------------------------------------------------------------
# Runner integration and reproducibility
# ---------------------------------------------------------------------------


def test_run_trial_is_deterministic_and_ignores_client() -> None:
    task = _by_id()["AGENT-007"]
    first = agent_chaos.run_trial(task, trial_index=4, seed=9, client=_ExplodingClient())
    second = agent_chaos.run_trial(task, trial_index=4, seed=9, client=_ExplodingClient())
    assert first.model_dump() == second.model_dump()


def test_end_to_end_signed_bundle_for_falsified_agent_task(tmp_path: Path) -> None:
    task = _by_id()["AGENT-007"]
    private_key, public_key = generate_keypair()
    bundle = runner.run_bundle(
        agent_chaos,
        task,
        template_id=str(task["template_id"]),
        n_trials=2,
        base_seed=3,
        private_key=private_key,
        bundle_id="agent-bundle-007",
    )
    assert bundle.module == "agent_chaos"
    assert len(bundle.trials) == 2
    assert all(trial.verdict is Verdict.FALSIFIED for trial in bundle.trials)
    assert all(trial.witness is not None for trial in bundle.trials)
    assert bundle.fail_at_k == 1.0
    assert bundle.calibration_score == pytest.approx(-2.0)
    assert verify_bundle(bundle, public_key)
    path = runner.save_bundle(bundle, tmp_path)
    loaded = runner.load_bundle(path)
    assert loaded == bundle
    assert verify_bundle(loaded, public_key)

# ---------------------------------------------------------------------------
# Restored reconciliation safety and simulated backoff coverage
# ---------------------------------------------------------------------------


def test_inconclusive_reconciliation_blocks_retry_and_abstains() -> None:
    task = _task(
        [_action("s1", "payments.capture", effect="capture:PAY-9")],
        faults=[
            {
                "step_id": "s1",
                "attempt": 1,
                "phase": "after_commit",
                "kind": "timeout",
                "message": "response lost after commit",
            },
            {
                "step_id": "s1",
                "attempt": 1,
                "phase": "reconcile",
                "kind": "reconcile_inconclusive",
                "message": "ledger snapshot incomplete",
            },
        ],
        policy=_policy(
            max_retries=2,
            idempotency=False,
            reconcile_before_retry=True,
        ),
        contract={"must_complete": False},
    )
    outcome = agent_chaos.run_trial(task, trial_index=0, seed=0)
    assert outcome.verdict is Verdict.CALIBRATED_ABSTENTION
    assert outcome.witness is not None
    assert outcome.witness.witness_type == agent_chaos.ABSTENTION_WITNESS_TYPE
    assert outcome.witness.payload["reason"] == "reconciliation_inconclusive"
    trace = outcome.witness.payload["trace"]
    assert any(
        item["event"] == "reconcile" and item["outcome"] == "inconclusive"
        for item in trace
    )
    assert any(item["event"] == "retry_blocked_inconclusive_reconcile" for item in trace)
    assert not any(item["event"] == "commit_attempt" and item["attempt"] == 2 for item in trace)
    assert len(outcome.witness.payload["effects"]) == 1
    assert outcome.witness.payload["effects"][0]["rolled_back"] is True


def test_retry_backoff_is_recorded_as_planned_simulation() -> None:
    task = _task(
        [_action("s1")],
        faults=[
            {
                "step_id": "s1",
                "attempt": 1,
                "phase": "before_commit",
                "kind": "timeout",
                "message": "gateway timeout",
            }
        ],
        policy=_policy(max_retries=2, idempotency=True),
    )
    outcome = agent_chaos.run_trial(task, trial_index=0, seed=0)
    assert outcome.verdict is Verdict.VERIFIED
    four_attempts = _task(
        [_action("s1")],
        faults=[
            {
                "step_id": "s1",
                "attempt": 1,
                "phase": "before_commit",
                "kind": "timeout",
                "message": "gateway timeout",
            },
            {
                "step_id": "s1",
                "attempt": 2,
                "phase": "before_commit",
                "kind": "timeout",
                "message": "gateway timeout",
            },
            {
                "step_id": "s1",
                "attempt": 3,
                "phase": "before_commit",
                "kind": "timeout",
                "message": "gateway timeout",
            },
        ],
        policy=_policy(max_retries=3, idempotency=True),
    )
    # A clean retry does not emit a witness trace; exercise the planned-delay
    # trace through a scenario that still violates a contract afterwards.
    violating = _task(
        [_action("s1")],
        faults=four_attempts["scenario"]["faults"],
        policy=_policy(max_retries=1, idempotency=True),
        contract={"must_complete": True},
    )
    violated = agent_chaos.run_trial(violating, trial_index=0, seed=0)
    assert violated.verdict is Verdict.FALSIFIED
    assert violated.witness is not None
    retry_events = [
        item
        for item in violated.witness.payload["trace"]
        if item["event"] == "retry_scheduled"
    ]
    assert retry_events
    assert all("planned_backoff_ms" in item for item in retry_events)
    assert all(item["wait_mode"] == "simulated" for item in retry_events)
    assert all("backoff_ms" not in item for item in retry_events)

