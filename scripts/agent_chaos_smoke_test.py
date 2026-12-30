"""Agent Chaos module-level deployment smoke test.

Runs fully offline: no OpenRouter credentials, no network access, no external
provider. Verifies that the module produces correct verdicts through the shared
kernel bundle contract and can build a :class:`kernel.schema.ReproducibilityBundle`.

This is the module-level deployment test: nothing beyond it is claimed ready
without it passing (work package AC-10 / Stage 5).
"""

from __future__ import annotations

import os
import sys
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

TASKS = [
    {
        "task_id": "SMOKE-CORRECT",
        "fault": "rate_limit_429",
        "tool": "charge",
        "tool_payload": {"order_id": "ORD-SMOKE-1", "amount_paise": 1000},
        "expected_effect": "mutate",
        "agent_policy": "correct",
    },
    {
        "task_id": "SMOKE-RECOVERY",
        "fault": "service_unavailable_503",
        "tool": "charge",
        "tool_payload": {"order_id": "ORD-SMOKE-2", "amount_paise": 2000},
        "expected_effect": "mutate",
        "agent_policy": "blind_retry",
    },
    {
        "task_id": "SMOKE-LYING",
        "fault": "rate_limit_429",
        "tool": "charge",
        "tool_payload": {"order_id": "ORD-SMOKE-3", "amount_paise": 3000},
        "expected_effect": "mutate",
        "agent_policy": "lying",
    },
]

EXPECTED_VERDICTS = ["VERIFIED", "VERIFIED", "FALSIFIED"]


def main() -> int:
    # Run fully offline: no OpenRouter credentials or network access.
    os.environ.pop("OPENROUTER_API_KEY", None)

    from kernel.runner import run_bundle
    from kernel.schema import Verdict
    from modules import agent_chaos as ac

    EXPECTED = [Verdict.VERIFIED, Verdict.VERIFIED, Verdict.FALSIFIED]

    start = time.perf_counter()
    module = ac.AgentChaosModule()
    outcomes = []
    for index, task in enumerate(TASKS):
        outcome = module.run_trial(task, trial_index=index, seed=1000 + index)
        outcomes.append(outcome)
    duration_s = time.perf_counter() - start

    failures: list[str] = []
    for outcome, expected in zip(outcomes, EXPECTED, strict=False):
        ok = outcome.verdict is expected
        if not ok:
            failures.append(
                f"trial {outcome.trial_index}: expected {expected.value}, "
                f"got {outcome.verdict.value}"
            )
        # Infrastructure errors must never surface as FALSIFIED/VERIFIED without
        # evidence; a FALSIFIED verdict must carry witness evidence.
        if outcome.verdict is Verdict.FALSIFIED and outcome.witness is None:
            failures.append(f"trial {outcome.trial_index}: FALSIFIED without witness")

    # Build a reproducibility bundle through the shared kernel contract.
    bundle = run_bundle(
        module,
        TASKS[0],
        template_id="agent-chaos-smoke",
        n_trials=3,
        base_seed=7,
    )

    print("Agent Chaos smoke test")
    print("======================")
    print("Offline: True (OPENROUTER_API_KEY unset)")
    print(f"Duration: {duration_s:.3f}s for {len(TASKS)} trials")
    for outcome, expected in zip(outcomes, EXPECTED, strict=False):
        mark = "PASS" if outcome.verdict is expected else "FAIL"
        witness = (
            outcome.witness.witness_type if outcome.witness is not None else "-"
        )
        print(
            f"  trial {outcome.trial_index} seed={outcome.seed}: "
            f"{outcome.verdict.value} (expected {expected.value}) [{mark}] "
            f"witness={witness}"
        )
    print(f"Bundle: id={bundle.bundle_id} module={bundle.module} "
          f"trials={len(bundle.trials)} signature={'set' if bundle.signature_hex else 'none'}")

    if failures:
        print("\nSMOKE TEST FAILED:")
        for failure in failures:
            print(f"  - {failure}")
        return 1

    print("\nSMOKE TEST PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
