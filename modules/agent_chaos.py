"""Agent chaos witness module (owner: ``part3-agent-stats``) — typed stub.

Drives agent trajectories under controlled chaos (injected faults, perturbed
observations) inside the sandbox and records deterministic witnesses for
``datasets/agent_30.json``.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from kernel.llm_client import OpenRouterClient
from kernel.schema import TrialOutcome

MODULE_NAME = "agent_chaos"
name = MODULE_NAME


def run_trial(
    task: Mapping[str, Any],
    *,
    trial_index: int,
    seed: int,
    client: OpenRouterClient | None = None,
) -> TrialOutcome:
    """Run one chaos-agent trial for ``task``."""
    raise NotImplementedError("agent_chaos.run_trial is owned by part3-agent-stats")
