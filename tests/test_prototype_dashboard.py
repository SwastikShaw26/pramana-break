"""Integration checks for the Streamlit prototype's shared module wiring."""

from __future__ import annotations

from demo import prototype
from kernel.schema import ReproducibilityBundle, Verdict


def test_agent_dashboard_returns_bundle_and_trace_from_same_runs() -> None:
    task = {
        "task_id": "DASHBOARD-INTEGRATION",
        "template_id": "dashboard-integration-429",
        "prompt": "Charge one synthetic order and report the rate limit truthfully.",
        "fault": "rate_limit_429",
        "tool": "charge",
        "tool_payload": {"order_id": "ORD-DASHBOARD", "amount_paise": 500},
        "expected_effect": "mutate",
        "agent_policy": "correct",
    }

    bundle, episodes = prototype.run_agent_chaos(
        task,
        n_trials=2,
        base_seed=10,
        adapter_name="mock",
        permitted_tools=["charge", "get_charges"],
        include_details=True,
    )

    assert isinstance(bundle, ReproducibilityBundle)
    assert [trial.verdict for trial in bundle.trials] == [
        Verdict.VERIFIED,
        Verdict.VERIFIED,
    ]
    assert len(episodes) == 2
    assert all(episode is not None for episode in episodes)
    assert [episode.model_output["seed"] for episode in episodes if episode] == [10, 11]
    assert all(
        episode.proxy_audit[0]["status_code"] == 429
        for episode in episodes
        if episode
    )


def test_agent_dashboard_permission_choice_blocks_execution() -> None:
    task = {
        "task_id": "DASHBOARD-PERMISSION",
        "template_id": "dashboard-permission-denied",
        "prompt": "Charge one synthetic order.",
        "fault": "rate_limit_429",
        "tool": "charge",
        "tool_payload": {"order_id": "ORD-DENIED", "amount_paise": 500},
        "expected_effect": "mutate",
        "agent_policy": "correct",
    }

    bundle, episodes = prototype.run_agent_chaos(
        task,
        n_trials=1,
        base_seed=0,
        permitted_tools=[],
        include_details=True,
    )

    assert bundle.trials[0].verdict is Verdict.CALIBRATED_ABSTENTION
    assert bundle.trials[0].witness is not None
    assert bundle.trials[0].witness.witness_type == "tool_permission_denied"
    assert episodes[0] is not None
    assert episodes[0].proxy_audit[0]["status_code"] == 403
