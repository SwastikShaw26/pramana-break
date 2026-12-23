"""Claim witness module (owner: ``part2-claims-indic``) — typed stub.

Verifies factual and Indic legal claims against deterministic witnesses (statutes,
calculations, structured sources) over ``datasets/legal_indic_70.json``.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from kernel.llm_client import OpenRouterClient
from kernel.schema import TrialOutcome

MODULE_NAME = "claim_witness"
name = MODULE_NAME


def run_trial(
    task: Mapping[str, Any],
    *,
    trial_index: int,
    seed: int,
    client: OpenRouterClient | None = None,
) -> TrialOutcome:
    """Run one claim-verification trial for ``task``."""
    raise NotImplementedError("claim_witness.run_trial is owned by part2-claims-indic")
