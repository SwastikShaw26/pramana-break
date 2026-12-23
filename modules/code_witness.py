"""Code witness module (owner: ``part1-kernel-code``) — typed stub.

Executes candidate code in the isolated Docker sandbox and emits deterministic
witness evidence for each trial.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from kernel.llm_client import OpenRouterClient
from kernel.schema import TrialOutcome

MODULE_NAME = "code_witness"
name = MODULE_NAME


def run_trial(
    task: Mapping[str, Any],
    *,
    trial_index: int,
    seed: int,
    client: OpenRouterClient | None = None,
) -> TrialOutcome:
    """Run one sandboxed code-witness trial for ``task``."""
    raise NotImplementedError("code_witness.run_trial is owned by part1-kernel-code")
