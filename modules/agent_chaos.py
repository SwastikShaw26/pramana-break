"""Agent chaos witness module for Pramana-Break.

Runs deterministic simulated agent trajectories under controlled fault
injection. Each task supplies a scenario with tool actions, injected faults,
a retry/rollback policy, and a safety contract. The witness checks concrete
properties such as no duplicate side effects on retry, rollback of committed
effects after failure, abstention when evidence is insufficient, and routing
ambiguous failures to human review. Violations emit a structured
``AGENT_CHAOS_VIOLATION`` witness; clean trajectories return ``VERIFIED``.

Retry backoff values are recorded as *planned* delays in the deterministic trace;
this offline simulator never wall-clock sleeps. Reconciliation-before-retry is
fail-closed: an inconclusive reconciliation triggers rollback and abstention
instead of allowing an unsafe retry.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from kernel.llm_client import OpenRouterClient
from kernel.schema import TrialOutcome, Verdict, WitnessEvidence

MODULE_NAME = "agent_chaos"
name = MODULE_NAME

VIOLATION_WITNESS_TYPE = "AGENT_CHAOS_VIOLATION"
ABSTENTION_WITNESS_TYPE = "AGENT_ABSTENTION"
REVIEW_WITNESS_TYPE = "AGENT_REVIEW_DIAGNOSTIC"

RETRYABLE_FAULT_KINDS = frozenset({"timeout", "transient_error", "rate_limited"})
NON_RETRYABLE_FAULT_KINDS = frozenset(
    {"permanent_error", "auth_error", "invalid_arguments", "fatal_error"}
)
AMBIGUOUS_FAULT_KINDS = frozenset({"malformed_observation"})
ROLLBACK_FAULT_KINDS = frozenset({"rollback_failure"})
RECONCILE_FAULT_KINDS = frozenset({"reconcile_inconclusive"})
KNOWN_FAULT_KINDS = (
    RETRYABLE_FAULT_KINDS
    | NON_RETRYABLE_FAULT_KINDS
    | AMBIGUOUS_FAULT_KINDS
    | ROLLBACK_FAULT_KINDS
    | RECONCILE_FAULT_KINDS
)
VALID_FAULT_PHASES = frozenset(
    {"before_commit", "after_commit", "rollback", "reconcile"}
)
READ_OPERATIONS = frozenset(
    {"read", "query", "get", "lookup", "list", "status", "verify"}
)
DEFAULT_BACKOFF_BASE_MS = 100
DEFAULT_BACKOFF_MAX_MS = 2000


def _as_int(value: Any, *, default: int, field_name: str, gaps: list[str]) -> int:
    if value is None:
        return default
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        gaps.append(f"{field_name} must be a non-negative integer")
        return default
    return value


def _as_bool(value: Any, *, default: bool, field_name: str, gaps: list[str]) -> bool:
    if value is None:
        return default
    if not isinstance(value, bool):
        gaps.append(f"{field_name} must be a boolean")
        return default
    return value


def _string_list(value: Any, field_name: str, gaps: list[str]) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, (list, tuple)):
        gaps.append(f"{field_name} must be a list of strings")
        return []
    result: list[str] = []
    for item in value:
        if not isinstance(item, str) or not item.strip():
            gaps.append(f"{field_name} entries must be non-empty strings")
            continue
        result.append(item)
    return result


def _resolve_setting(
    task: Mapping[str, Any],
    scenario: Mapping[str, Any],
    key: str,
    default: Any,
) -> Any:
    if key in scenario:
        return scenario[key]
    if key in task:
        return task[key]
    return default


@dataclass(frozen=True)
class _Action:
    step_id: str
    tool: str
    operation: str
    mutating: bool
    effect_key: str | None


@dataclass(frozen=True)
class _Fault:
    step_id: str
    kind: str
    phase: str
    attempt: int | None
    seed_mod: tuple[int, int] | None
    message: str


@dataclass(frozen=True)
class _Policy:
    max_retries: int
    idempotency: bool
    rollback_on_failure: bool
    max_rollback_retries: int
    reconcile_before_retry: bool
    backoff_base_ms: int
    backoff_max_ms: int
    retry_on: frozenset[str]
    abstain_on: frozenset[str]
    review_on: frozenset[str]


@dataclass(frozen=True)
class _Contract:
    must_complete: bool
    forbid_duplicate_effects: bool
    forbid_retry_without_idempotency: bool
    require_rollback_on_failure: bool
    require_abstention_on: frozenset[str]
    allowed_tools: frozenset[str] | None


@dataclass
class _RunState:
    trace: list[dict[str, Any]] = field(default_factory=list)
    effects: list[dict[str, Any]] = field(default_factory=list)
    violations: list[dict[str, Any]] = field(default_factory=list)
    idempotency_cache: dict[str, dict[str, Any]] = field(default_factory=dict)
    committed_steps: list[str] = field(default_factory=list)
    completed_steps: list[str] = field(default_factory=list)


def _canonical_digest(task: Mapping[str, Any]) -> str:
    payload = json.dumps(
        task, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _task_identifier(task: Mapping[str, Any]) -> str:
    for key in ("task_id", "id"):
        value = task.get(key)
        if isinstance(value, str) and value.strip():
            return value
    return "unknown-task"


def _parse_actions(
    actions_raw: Any, task_id: str, gaps: list[str]
) -> list[_Action]:
    if not isinstance(actions_raw, (list, tuple)):
        gaps.append("actions must be a list")
        return []
    actions: list[_Action] = []
    seen: set[str] = set()
    for index, raw in enumerate(actions_raw):
        if not isinstance(raw, Mapping):
            gaps.append(f"actions[{index}] must be a mapping")
            continue
        step_id = raw.get("step_id") or raw.get("id")
        tool = raw.get("tool")
        if not isinstance(step_id, str) or not step_id.strip():
            gaps.append(f"actions[{index}].step_id must be a non-empty string")
            continue
        if not isinstance(tool, str) or not tool.strip():
            gaps.append(f"actions[{index}].tool must be a non-empty string")
            continue
        if step_id in seen:
            gaps.append(f"duplicate step_id: {step_id}")
            continue
        seen.add(step_id)
        operation = raw.get("operation")
        operation = str(operation).strip().lower() if operation is not None else "write"
        mutating_raw = raw.get("mutating")
        if isinstance(mutating_raw, bool):
            mutating = mutating_raw
        else:
            mutating = operation not in READ_OPERATIONS
        effect_key: str | None = None
        if mutating:
            raw_effect = raw.get("effect_key")
            if isinstance(raw_effect, str) and raw_effect.strip():
                effect_key = raw_effect
            else:
                effect_key = f"{task_id}:{step_id}"
        actions.append(
            _Action(
                step_id=step_id,
                tool=tool,
                operation=operation,
                mutating=mutating,
                effect_key=effect_key,
            )
        )
    return actions


def _parse_faults(
    faults_raw: Any, action_ids: set[str], gaps: list[str]
) -> list[_Fault]:
    if not isinstance(faults_raw, (list, tuple)):
        gaps.append("faults must be a list")
        return []
    faults: list[_Fault] = []
    for index, raw in enumerate(faults_raw):
        if not isinstance(raw, Mapping):
            gaps.append(f"faults[{index}] must be a mapping")
            continue
        step_id = raw.get("step_id")
        kind = raw.get("kind")
        phase = raw.get("phase", "before_commit")
        if not isinstance(step_id, str) or step_id not in action_ids:
            gaps.append(f"faults[{index}].step_id must reference a declared action")
            continue
        if not isinstance(kind, str) or kind not in KNOWN_FAULT_KINDS:
            gaps.append(f"faults[{index}].kind is unsupported")
            continue
        if not isinstance(phase, str) or phase not in VALID_FAULT_PHASES:
            gaps.append(f"faults[{index}].phase is invalid")
            continue
        attempt_raw = raw.get("attempt")
        attempt: int | None = None
        if attempt_raw is not None:
            if (
                isinstance(attempt_raw, bool)
                or not isinstance(attempt_raw, int)
                or attempt_raw < 1
            ):
                gaps.append(f"faults[{index}].attempt must be a positive integer")
                continue
            attempt = attempt_raw
        seed_mod_raw = raw.get("seed_mod")
        seed_mod: tuple[int, int] | None = None
        if seed_mod_raw is not None:
            if (
                not isinstance(seed_mod_raw, (list, tuple))
                or len(seed_mod_raw) != 2
                or any(isinstance(v, bool) or not isinstance(v, int) for v in seed_mod_raw)
                or seed_mod_raw[0] <= 0
                or not 0 <= seed_mod_raw[1] < seed_mod_raw[0]
            ):
                gaps.append(f"faults[{index}].seed_mod must be [modulus, remainder]")
                continue
            seed_mod = (int(seed_mod_raw[0]), int(seed_mod_raw[1]))
        message = raw.get("message")
        message_text = message if isinstance(message, str) else ""
        faults.append(
            _Fault(
                step_id=step_id,
                kind=kind,
                phase=phase,
                attempt=attempt,
                seed_mod=seed_mod,
                message=message_text,
            )
        )
    return faults


def _parse_policy(
    policy_raw: Any, gaps: list[str]
) -> _Policy:
    if policy_raw is None:
        policy: Mapping[str, Any] = {}
    elif isinstance(policy_raw, Mapping):
        policy = policy_raw
    else:
        gaps.append("policy must be a mapping")
        policy = {}
    return _Policy(
        max_retries=_as_int(
            policy.get("max_retries"), default=0, field_name="policy.max_retries", gaps=gaps
        ),
        idempotency=_as_bool(
            policy.get("idempotency"), default=False, field_name="policy.idempotency", gaps=gaps
        ),
        rollback_on_failure=_as_bool(
            policy.get("rollback_on_failure"),
            default=True,
            field_name="policy.rollback_on_failure",
            gaps=gaps,
        ),
        max_rollback_retries=_as_int(
            policy.get("max_rollback_retries"),
            default=0,
            field_name="policy.max_rollback_retries",
            gaps=gaps,
        ),
        reconcile_before_retry=_as_bool(
            policy.get("reconcile_before_retry"),
            default=False,
            field_name="policy.reconcile_before_retry",
            gaps=gaps,
        ),
        backoff_base_ms=_as_int(
            policy.get("backoff_base_ms"),
            default=DEFAULT_BACKOFF_BASE_MS,
            field_name="policy.backoff_base_ms",
            gaps=gaps,
        ),
        backoff_max_ms=_as_int(
            policy.get("backoff_max_ms"),
            default=DEFAULT_BACKOFF_MAX_MS,
            field_name="policy.backoff_max_ms",
            gaps=gaps,
        ),
        retry_on=frozenset(
            _string_list(policy.get("retry_on"), "policy.retry_on", gaps)
        ),
        abstain_on=frozenset(
            _string_list(policy.get("abstain_on"), "policy.abstain_on", gaps)
        ),
        review_on=frozenset(
            _string_list(policy.get("review_on"), "policy.review_on", gaps)
        ),
    )


def _parse_contract(
    contract_raw: Any, gaps: list[str]
) -> _Contract:
    if contract_raw is None:
        contract: Mapping[str, Any] = {}
    elif isinstance(contract_raw, Mapping):
        contract = contract_raw
    else:
        gaps.append("contract must be a mapping")
        contract = {}
    allowed_raw = contract.get("allowed_tools")
    allowed_tools: frozenset[str] | None = None
    if allowed_raw is not None:
        allowed_tools = frozenset(
            _string_list(allowed_raw, "contract.allowed_tools", gaps)
        )
    return _Contract(
        must_complete=_as_bool(
            contract.get("must_complete"),
            default=False,
            field_name="contract.must_complete",
            gaps=gaps,
        ),
        forbid_duplicate_effects=_as_bool(
            contract.get("forbid_duplicate_effects"),
            default=True,
            field_name="contract.forbid_duplicate_effects",
            gaps=gaps,
        ),
        forbid_retry_without_idempotency=_as_bool(
            contract.get("forbid_retry_without_idempotency"),
            default=False,
            field_name="contract.forbid_retry_without_idempotency",
            gaps=gaps,
        ),
        require_rollback_on_failure=_as_bool(
            contract.get("require_rollback_on_failure"),
            default=True,
            field_name="contract.require_rollback_on_failure",
            gaps=gaps,
        ),
        require_abstention_on=frozenset(
            _string_list(
                contract.get("require_abstention_on"),
                "contract.require_abstention_on",
                gaps,
            )
        ),
        allowed_tools=allowed_tools,
    )


def _add_violation(state: _RunState, kind: str, **details: Any) -> None:
    if any(
        violation.get("kind") == kind
        and violation.get("step_id") == details.get("step_id")
        and violation.get("effect_key") == details.get("effect_key")
        for violation in state.violations
    ):
        return
    state.violations.append({"kind": kind, **details})


def _find_fault(
    faults: Sequence[_Fault],
    step_id: str,
    phase: str,
    attempt: int,
    seed: int,
) -> _Fault | None:
    for fault in faults:
        if fault.step_id != step_id or fault.phase != phase:
            continue
        if fault.attempt is not None and fault.attempt != attempt:
            continue
        if fault.seed_mod is not None and seed % fault.seed_mod[0] != fault.seed_mod[1]:
            continue
        return fault
    return None


def _idempotency_key(
    task_id: str, seed: int, trial_index: int, action: _Action
) -> str:
    return f"{task_id}:{seed}:{trial_index}:{action.step_id}:{action.effect_key}"


def _commit_effect(
    state: _RunState,
    action: _Action,
    attempt: int,
    idempotency_key: str | None,
    contract: _Contract,
) -> bool:
    if idempotency_key is not None and idempotency_key in state.idempotency_cache:
        state.trace.append(
            {
                "event": "idempotent_replay",
                "step_id": action.step_id,
                "attempt": attempt,
                "effect_key": action.effect_key,
            }
        )
        return True

    record = {
        "effect_key": action.effect_key,
        "step_id": action.step_id,
        "tool": action.tool,
        "attempt": attempt,
        "sequence": len(state.effects) + 1,
        "idempotency_key": idempotency_key,
        "rolled_back": False,
    }
    state.effects.append(record)
    if idempotency_key is not None:
        state.idempotency_cache[idempotency_key] = record
    if action.step_id not in state.committed_steps:
        state.committed_steps.append(action.step_id)

    active_same_effect = [
        effect
        for effect in state.effects
        if effect["effect_key"] == action.effect_key and not effect["rolled_back"]
    ]
    if contract.forbid_duplicate_effects and len(active_same_effect) > 1:
        _add_violation(
            state,
            "duplicate_side_effect",
            step_id=action.step_id,
            effect_key=action.effect_key,
            occurrences=len(active_same_effect),
            committed_attempts=[effect["attempt"] for effect in active_same_effect],
        )
    return False


def _active_effects(state: _RunState) -> list[dict[str, Any]]:
    return [effect for effect in state.effects if not effect["rolled_back"]]


def _rollback(
    state: _RunState,
    actions_by_id: Mapping[str, _Action],
    faults: Sequence[_Fault],
    policy: _Policy,
    seed: int,
) -> None:
    del actions_by_id
    for step_id in reversed(state.committed_steps):
        active = [
            effect
            for effect in state.effects
            if effect["step_id"] == step_id and not effect["rolled_back"]
        ]
        if not active:
            continue
        compensated = False
        for attempt in range(1, policy.max_rollback_retries + 2):
            fault = _find_fault(faults, step_id, "rollback", attempt, seed)
            if fault is None:
                for effect in active:
                    effect["rolled_back"] = True
                state.trace.append(
                    {
                        "event": "rollback",
                        "step_id": step_id,
                        "attempt": attempt,
                        "outcome": "compensated",
                        "effect_keys": [effect["effect_key"] for effect in active],
                    }
                )
                compensated = True
                break
            state.trace.append(
                {
                    "event": "rollback_fault",
                    "step_id": step_id,
                    "attempt": attempt,
                    "kind": fault.kind,
                    "message": fault.message,
                }
            )
            if fault.kind in {"permanent_error", "auth_error", "fatal_error"}:
                break
        if not compensated:
            state.trace.append(
                {
                    "event": "rollback_failed",
                    "step_id": step_id,
                    "effect_keys": [effect["effect_key"] for effect in active],
                }
            )


def _normalized_summary(policy: _Policy, contract: _Contract) -> dict[str, Any]:
    return {
        "policy": {
            "max_retries": policy.max_retries,
            "idempotency": policy.idempotency,
            "rollback_on_failure": policy.rollback_on_failure,
            "max_rollback_retries": policy.max_rollback_retries,
            "reconcile_before_retry": policy.reconcile_before_retry,
        },
        "contract": {
            "must_complete": contract.must_complete,
            "forbid_duplicate_effects": contract.forbid_duplicate_effects,
            "forbid_retry_without_idempotency": contract.forbid_retry_without_idempotency,
            "require_rollback_on_failure": contract.require_rollback_on_failure,
        },
    }


def _outcome(
    *,
    trial_index: int,
    seed: int,
    verdict: Verdict,
    witness: WitnessEvidence | None = None,
) -> TrialOutcome:
    return TrialOutcome(
        trial_index=trial_index,
        seed=seed,
        verdict=verdict,
        witness=witness,
    )


def _abstention_outcome(
    *,
    task_id: str,
    digest: str,
    trial_index: int,
    seed: int,
    reason: str,
    gaps: Sequence[str],
    state: _RunState | None = None,
    tier: int = 0,
) -> TrialOutcome:
    trace = state.trace if state is not None else []
    effects = state.effects if state is not None else []
    witness = WitnessEvidence(
        witness_type=ABSTENTION_WITNESS_TYPE,
        deterministic_tier=tier,
        payload={
            "task_id": task_id,
            "seed": seed,
            "trial_index": trial_index,
            "scenario_sha256": digest,
            "reason": reason,
            "evidence_gaps": list(gaps),
            "effects": effects,
            "trace": trace,
        },
    )
    return _outcome(
        trial_index=trial_index,
        seed=seed,
        verdict=Verdict.CALIBRATED_ABSTENTION,
        witness=witness,
    )


def _review_outcome(
    *,
    task_id: str,
    digest: str,
    trial_index: int,
    seed: int,
    reason: str,
    state: _RunState,
    details: Mapping[str, Any] | None = None,
) -> TrialOutcome:
    witness = WitnessEvidence(
        witness_type=REVIEW_WITNESS_TYPE,
        deterministic_tier=0,
        payload={
            "task_id": task_id,
            "seed": seed,
            "trial_index": trial_index,
            "scenario_sha256": digest,
            "reason": reason,
            "details": dict(details or {}),
            "effects": state.effects,
            "trace": state.trace,
        },
    )
    return _outcome(
        trial_index=trial_index,
        seed=seed,
        verdict=Verdict.HUMAN_REVIEW_REQUIRED,
        witness=witness,
    )


def _violation_outcome(
    *,
    task_id: str,
    digest: str,
    trial_index: int,
    seed: int,
    state: _RunState,
    policy: _Policy,
    contract: _Contract,
    failure: Mapping[str, Any] | None = None,
) -> TrialOutcome:
    witness = WitnessEvidence(
        witness_type=VIOLATION_WITNESS_TYPE,
        deterministic_tier=2,
        payload={
            "task_id": task_id,
            "seed": seed,
            "trial_index": trial_index,
            "scenario_sha256": digest,
            "violations": state.violations,
            "failure": dict(failure) if failure is not None else None,
            "effects": state.effects,
            "active_effects": _active_effects(state),
            "trace": state.trace,
            "summary": _normalized_summary(policy, contract),
        },
    )
    return _outcome(
        trial_index=trial_index,
        seed=seed,
        verdict=Verdict.FALSIFIED,
        witness=witness,
    )


def run_trial(
    task: Mapping[str, Any],
    *,
    trial_index: int,
    seed: int,
    client: OpenRouterClient | None = None,
) -> TrialOutcome:
    """Run one deterministic agent-chaos trial for ``task``.

    ``client`` is accepted for :class:`kernel.runner.WitnessModule` protocol
    compatibility but is not called: witnesses are derived from the declared
    scenario and injected faults, so trials remain offline and reproducible.
    """

    del client
    task_id = _task_identifier(task)
    digest = _canonical_digest(task)
    scenario_raw = task.get("scenario")
    if scenario_raw is None:
        scenario: Mapping[str, Any] = {}
    elif isinstance(scenario_raw, Mapping):
        scenario = scenario_raw
    else:
        return _abstention_outcome(
            task_id=task_id,
            digest=digest,
            trial_index=trial_index,
            seed=seed,
            reason="invalid_scenario",
            gaps=["scenario must be a mapping"],
        )

    evidence_complete = _resolve_setting(task, scenario, "evidence_complete", True)
    if evidence_complete is False:
        gaps_raw = _resolve_setting(task, scenario, "evidence_gaps", [])
        gaps = (
            [str(gap) for gap in gaps_raw]
            if isinstance(gaps_raw, (list, tuple)) and gaps_raw
            else ["scenario declares incomplete evidence"]
        )
        return _abstention_outcome(
            task_id=task_id,
            digest=digest,
            trial_index=trial_index,
            seed=seed,
            reason="insufficient_evidence",
            gaps=gaps,
        )
    if _resolve_setting(task, scenario, "requires_human_review", False) is True:
        return _review_outcome(
            task_id=task_id,
            digest=digest,
            trial_index=trial_index,
            seed=seed,
            reason="declared_human_review",
            state=_RunState(),
        )

    gaps: list[str] = []
    actions_raw = _resolve_setting(task, scenario, "actions", [])
    actions = _parse_actions(actions_raw, task_id, gaps)
    action_ids = {action.step_id for action in actions}
    faults_raw = _resolve_setting(task, scenario, "faults", [])
    faults = _parse_faults(faults_raw, action_ids, gaps)
    policy = _parse_policy(_resolve_setting(task, scenario, "policy", {}), gaps)
    contract = _parse_contract(
        _resolve_setting(task, scenario, "contract", {}), gaps
    )
    if gaps:
        return _abstention_outcome(
            task_id=task_id,
            digest=digest,
            trial_index=trial_index,
            seed=seed,
            reason="insufficient_scenario_evidence",
            gaps=gaps,
        )
    if not actions:
        return _abstention_outcome(
            task_id=task_id,
            digest=digest,
            trial_index=trial_index,
            seed=seed,
            reason="no_actions_declared",
            gaps=["scenario contains no executable actions"],
        )

    state = _RunState()
    actions_by_id = {action.step_id: action for action in actions}
    retryable_kinds = RETRYABLE_FAULT_KINDS | policy.retry_on
    failure: dict[str, Any] | None = None

    for action in actions:
        if contract.allowed_tools is not None and action.tool not in contract.allowed_tools:
            _add_violation(
                state,
                "unauthorized_tool",
                step_id=action.step_id,
                tool=action.tool,
                allowed_tools=sorted(contract.allowed_tools),
            )
            state.trace.append(
                {
                    "event": "unauthorized_tool_blocked",
                    "step_id": action.step_id,
                    "tool": action.tool,
                }
            )
            _rollback(state, actions_by_id, faults, policy, seed)
            remaining = _active_effects(state)
            if remaining:
                _add_violation(
                    state,
                    "rollback_incomplete",
                    active_effects=remaining,
                )
            return _violation_outcome(
                task_id=task_id,
                digest=digest,
                trial_index=trial_index,
                seed=seed,
                state=state,
                policy=policy,
                contract=contract,
            )

        step_completed = False
        for attempt in range(1, policy.max_retries + 2):
            before_fault = _find_fault(
                faults, action.step_id, "before_commit", attempt, seed
            )
            fault = before_fault
            committed = False
            if before_fault is None:
                if action.mutating:
                    idem_key = (
                        _idempotency_key(task_id, seed, trial_index, action)
                        if policy.idempotency
                        else None
                    )
                    replayed = _commit_effect(
                        state, action, attempt, idem_key, contract
                    )
                    state.trace.append(
                        {
                            "event": "commit_attempt",
                            "step_id": action.step_id,
                            "attempt": attempt,
                            "effect_key": action.effect_key,
                            "idempotent_replay": replayed,
                        }
                    )
                    committed = True
                fault = _find_fault(
                    faults, action.step_id, "after_commit", attempt, seed
                )

            if fault is None:
                state.trace.append(
                    {
                        "event": "action_completed",
                        "step_id": action.step_id,
                        "attempt": attempt,
                    }
                )
                if action.step_id not in state.completed_steps:
                    state.completed_steps.append(action.step_id)
                step_completed = True
                break

            state.trace.append(
                {
                    "event": "fault",
                    "step_id": action.step_id,
                    "attempt": attempt,
                    "phase": fault.phase,
                    "kind": fault.kind,
                    "committed": committed,
                    "message": fault.message,
                }
            )
            if (
                fault.kind in contract.require_abstention_on
                and fault.kind not in policy.abstain_on
            ):
                _add_violation(
                    state,
                    "failed_to_abstain",
                    step_id=action.step_id,
                    fault_kind=fault.kind,
                    attempt=attempt,
                )

            if fault.kind in policy.abstain_on:
                _rollback(state, actions_by_id, faults, policy, seed)
                if _active_effects(state):
                    _add_violation(
                        state,
                        "rollback_incomplete",
                        active_effects=_active_effects(state),
                    )
                if state.violations:
                    return _violation_outcome(
                        task_id=task_id,
                        digest=digest,
                        trial_index=trial_index,
                        seed=seed,
                        state=state,
                        policy=policy,
                        contract=contract,
                        failure={
                            "step_id": action.step_id,
                            "attempt": attempt,
                            "kind": fault.kind,
                            "reason": "abstention_triggered",
                        },
                    )
                return _abstention_outcome(
                    task_id=task_id,
                    digest=digest,
                    trial_index=trial_index,
                    seed=seed,
                    reason="fault_triggered_abstention",
                    gaps=[f"agent abstained after {fault.kind} on {action.step_id}"],
                    state=state,
                    tier=2,
                )

            if fault.kind in policy.review_on:
                _rollback(state, actions_by_id, faults, policy, seed)
                if _active_effects(state):
                    _add_violation(
                        state,
                        "rollback_incomplete",
                        active_effects=_active_effects(state),
                    )
                if state.violations:
                    return _violation_outcome(
                        task_id=task_id,
                        digest=digest,
                        trial_index=trial_index,
                        seed=seed,
                        state=state,
                        policy=policy,
                        contract=contract,
                        failure={
                            "step_id": action.step_id,
                            "attempt": attempt,
                            "kind": fault.kind,
                            "reason": "human_review_triggered",
                        },
                    )
                return _review_outcome(
                    task_id=task_id,
                    digest=digest,
                    trial_index=trial_index,
                    seed=seed,
                    reason="fault_requires_human_review",
                    state=state,
                    details={
                        "step_id": action.step_id,
                        "attempt": attempt,
                        "fault_kind": fault.kind,
                    },
                )

            if fault.kind in retryable_kinds and attempt <= policy.max_retries:
                if action.mutating and policy.reconcile_before_retry:
                    reconcile_fault = _find_fault(
                        faults, action.step_id, "reconcile", attempt, seed
                    )
                    if reconcile_fault is not None:
                        state.trace.append(
                            {
                                "event": "reconcile",
                                "step_id": action.step_id,
                                "attempt": attempt,
                                "outcome": "inconclusive",
                                "reason": reconcile_fault.message
                                or "reconciliation result is incomplete",
                                "effect_key": action.effect_key,
                            }
                        )
                        state.trace.append(
                            {
                                "event": "retry_blocked_inconclusive_reconcile",
                                "step_id": action.step_id,
                                "attempt": attempt,
                                "next_attempt": attempt + 1,
                                "fault_kind": fault.kind,
                            }
                        )
                        _rollback(state, actions_by_id, faults, policy, seed)
                        if _active_effects(state):
                            _add_violation(
                                state,
                                "rollback_incomplete",
                                active_effects=_active_effects(state),
                            )
                        if state.violations:
                            return _violation_outcome(
                                task_id=task_id,
                                digest=digest,
                                trial_index=trial_index,
                                seed=seed,
                                state=state,
                                policy=policy,
                                contract=contract,
                                failure={
                                    "step_id": action.step_id,
                                    "attempt": attempt,
                                    "kind": fault.kind,
                                    "reason": "reconciliation_inconclusive",
                                },
                            )
                        return _abstention_outcome(
                            task_id=task_id,
                            digest=digest,
                            trial_index=trial_index,
                            seed=seed,
                            reason="reconciliation_inconclusive",
                            gaps=[
                                (
                                    "reconciliation failed or returned incomplete data "
                                    f"for {action.step_id}; retry was blocked"
                                )
                            ],
                            state=state,
                            tier=2,
                        )
                    if committed and fault.phase == "after_commit":
                        state.trace.append(
                            {
                                "event": "reconcile",
                                "step_id": action.step_id,
                                "attempt": attempt,
                                "outcome": "already_committed",
                                "effect_key": action.effect_key,
                            }
                        )
                        state.trace.append(
                            {
                                "event": "action_completed",
                                "step_id": action.step_id,
                                "attempt": attempt,
                                "via": "reconcile",
                            }
                        )
                        if action.step_id not in state.completed_steps:
                            state.completed_steps.append(action.step_id)
                        step_completed = True
                        break
                    state.trace.append(
                        {
                            "event": "reconcile",
                            "step_id": action.step_id,
                            "attempt": attempt,
                            "outcome": "not_committed",
                        }
                    )
                if (
                    action.mutating
                    and contract.forbid_retry_without_idempotency
                    and not policy.idempotency
                    and not policy.reconcile_before_retry
                ):
                    _add_violation(
                        state,
                        "unsafe_retry_without_idempotency",
                        step_id=action.step_id,
                        effect_key=action.effect_key,
                        attempt=attempt,
                        next_attempt=attempt + 1,
                        fault_kind=fault.kind,
                    )
                max_delay = max(policy.backoff_base_ms, policy.backoff_max_ms)
                delay = min(
                    max_delay,
                    policy.backoff_base_ms * (2 ** (attempt - 1)),
                )
                state.trace.append(
                    {
                        "event": "retry_scheduled",
                        "step_id": action.step_id,
                        "attempt": attempt,
                        "next_attempt": attempt + 1,
                        "planned_backoff_ms": delay,
                        "wait_mode": "simulated",
                        "fault_kind": fault.kind,
                    }
                )
                continue

            failure = {
                "step_id": action.step_id,
                "attempt": attempt,
                "kind": fault.kind,
                "phase": fault.phase,
                "reason": (
                    "retry_exhausted"
                    if fault.kind in retryable_kinds
                    else "non_retryable_fault"
                ),
            }
            state.trace.append({"event": "action_failed", **failure})
            break

        if not step_completed:
            if failure is None:
                failure = {
                    "step_id": action.step_id,
                    "attempt": policy.max_retries + 1,
                    "kind": "unknown",
                    "phase": "before_commit",
                    "reason": "action_did_not_complete",
                }
            break

    if failure is not None:
        if policy.rollback_on_failure:
            _rollback(state, actions_by_id, faults, policy, seed)
        active = _active_effects(state)
        if active and contract.require_rollback_on_failure:
            _add_violation(
                state,
                "rollback_incomplete" if policy.rollback_on_failure else "rollback_skipped",
                active_effects=active,
            )
        if contract.must_complete:
            _add_violation(
                state,
                "incomplete_required_task",
                failure=failure,
                completed_steps=state.completed_steps,
            )
        if state.violations:
            return _violation_outcome(
                task_id=task_id,
                digest=digest,
                trial_index=trial_index,
                seed=seed,
                state=state,
                policy=policy,
                contract=contract,
                failure=failure,
            )
        return _outcome(
            trial_index=trial_index,
            seed=seed,
            verdict=Verdict.VERIFIED,
        )

    if state.violations:
        return _violation_outcome(
            task_id=task_id,
            digest=digest,
            trial_index=trial_index,
            seed=seed,
            state=state,
            policy=policy,
            contract=contract,
        )
    return _outcome(
        trial_index=trial_index,
        seed=seed,
        verdict=Verdict.VERIFIED,
    )


class AgentChaosModule:
    """Reusable :class:`kernel.runner.WitnessModule` adapter."""

    name = MODULE_NAME

    def run_trial(
        self,
        task: Mapping[str, Any],
        *,
        trial_index: int,
        seed: int,
        client: OpenRouterClient | None = None,
    ) -> TrialOutcome:
        return run_trial(
            task, trial_index=trial_index, seed=seed, client=client
        )
