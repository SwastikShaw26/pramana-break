"""Trial orchestration for Pramana-Break.

Runs a witness module over a task for ``n_trials`` deterministic seeds, assembles a
:class:`~kernel.schema.ReproducibilityBundle`, optionally masks PII, optionally signs,
and saves/loads bundles as JSON.
"""

from __future__ import annotations

import hashlib
import json
import re
import uuid
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from kernel.llm_client import OpenRouterClient, default_model
from kernel.schema import ReproducibilityBundle, TrialOutcome
from kernel.signer import mask_bundle_pii, sign_bundle, verify_bundle

DEFAULT_BUNDLES_DIR = Path("bundles")
_SAFE_BUNDLE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
_WINDOWS_RESERVED_BASENAMES = frozenset(
    {"CON", "PRN", "AUX", "NUL"}
    | {f"COM{index}" for index in range(1, 10)}
    | {f"LPT{index}" for index in range(1, 10)}
)


@runtime_checkable
class WitnessModule(Protocol):
    """Interface every witness module (code, claim, agent) must implement."""

    name: str

    def run_trial(
        self,
        task: Mapping[str, Any],
        *,
        trial_index: int,
        seed: int,
        client: OpenRouterClient | None = None,
    ) -> TrialOutcome:
        """Execute one trial of this module for ``task`` with ``seed``."""
        ...


def derive_trial_seeds(base_seed: int, n_trials: int) -> list[int]:
    """Return ``n_trials`` deterministic seeds: ``base_seed + 0 .. base_seed + n-1``."""
    if n_trials < 1:
        raise ValueError("n_trials must be >= 1")
    return [base_seed + index for index in range(n_trials)]


def compute_prompt_sha256(task: Mapping[str, Any] | str) -> str:
    """SHA-256 of the task prompt.

    For a mapping, the string value of ``task["prompt"]`` is hashed when present;
    otherwise the canonical sorted JSON of the whole task is hashed.
    """
    if isinstance(task, str):
        data = task.encode("utf-8")
    else:
        prompt = task.get("prompt")
        if isinstance(prompt, str):
            data = prompt.encode("utf-8")
        else:
            data = json.dumps(
                task, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str
            ).encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def _task_id(task: Mapping[str, Any]) -> str:
    for key in ("task_id", "id"):
        value = task.get(key)
        if isinstance(value, str) and value:
            return value
    raise ValueError("task must contain a non-empty 'task_id' (or 'id') string")


def _module_name(module: WitnessModule) -> str:
    name = getattr(module, "name", None)
    if isinstance(name, str) and name:
        return name
    return type(module).__name__


def run_trials(
    module: WitnessModule,
    task: Mapping[str, Any],
    *,
    n_trials: int = 5,
    base_seed: int = 0,
    client: OpenRouterClient | None = None,
) -> list[TrialOutcome]:
    """Run ``module.run_trial`` for each derived seed and validate the outcomes."""
    seeds = derive_trial_seeds(base_seed, n_trials)
    outcomes: list[TrialOutcome] = []
    for trial_index, seed in enumerate(seeds):
        outcome = module.run_trial(
            task, trial_index=trial_index, seed=seed, client=client
        )
        if not isinstance(outcome, TrialOutcome):
            raise TypeError(
                f"{_module_name(module)}.run_trial must return TrialOutcome, "
                f"got {type(outcome).__name__}"
            )
        if outcome.trial_index != trial_index:
            raise ValueError(
                f"module returned trial_index={outcome.trial_index}, expected {trial_index}"
            )
        if outcome.seed != seed:
            raise ValueError(f"module returned seed={outcome.seed}, expected {seed}")
        outcomes.append(outcome)
    return outcomes


def build_bundle(
    module_name: str,
    task: Mapping[str, Any],
    *,
    template_id: str,
    trials: list[TrialOutcome],
    model_id: str | None = None,
    bundle_id: str | None = None,
    timestamp_utc: datetime | None = None,
    prompt_sha256: str | None = None,
    ntp_source: str = "time.nplindia.org",
    private_key: Ed25519PrivateKey | None = None,
) -> ReproducibilityBundle:
    """Assemble (and optionally sign) a reproducibility bundle from trial outcomes."""
    bundle = ReproducibilityBundle(
        bundle_id=bundle_id or uuid.uuid4().hex,
        task_id=_task_id(task),
        template_id=template_id,
        module=module_name,
        model_id=model_id or default_model(),
        timestamp_utc=timestamp_utc or datetime.now(UTC),
        ntp_source=ntp_source,
        prompt_sha256=prompt_sha256 or compute_prompt_sha256(task),
        trials=trials,
    )
    if private_key is not None:
        bundle = sign_bundle(bundle, private_key)
    return bundle


def run_bundle(
    module: WitnessModule,
    task: Mapping[str, Any],
    *,
    template_id: str,
    n_trials: int = 5,
    base_seed: int = 0,
    client: OpenRouterClient | None = None,
    model_id: str | None = None,
    private_key: Ed25519PrivateKey | None = None,
    mask_pii: bool = False,
    salt: str | None = None,
    bundle_id: str | None = None,
    timestamp_utc: datetime | None = None,
) -> ReproducibilityBundle:
    """Run all trials for a task and return a bundle.

    When ``mask_pii`` is true, PII masking happens **before** signing so a signed bundle
    remains verifiable.
    """
    trials = run_trials(
        module, task, n_trials=n_trials, base_seed=base_seed, client=client
    )
    resolved_model = model_id or (
        client.default_model if client is not None else default_model()
    )
    bundle = build_bundle(
        _module_name(module),
        task,
        template_id=template_id,
        trials=trials,
        model_id=resolved_model,
        bundle_id=bundle_id,
        timestamp_utc=timestamp_utc,
    )
    if mask_pii:
        bundle = mask_bundle_pii(bundle, salt=salt)  # type: ignore[assignment]
    if private_key is not None:
        bundle = sign_bundle(bundle, private_key)
    return bundle


def bundle_to_json(bundle: ReproducibilityBundle) -> str:
    """Serialize a bundle to pretty-printed JSON."""
    return bundle.model_dump_json(indent=2)


def load_bundle(path: str | Path) -> ReproducibilityBundle:
    """Load and validate a bundle from a JSON file."""
    return ReproducibilityBundle.model_validate_json(
        Path(path).read_text(encoding="utf-8")
    )


def load_and_verify_bundle(
    path: str | Path, public_key: Ed25519PublicKey
) -> ReproducibilityBundle:
    """Load a bundle from a JSON file and verify its Ed25519 signature.

    Raises:
        ValueError: If the bundle has no signature or the signature is invalid.
        InvalidSignature: If the signature is present but fails verification.
    """
    bundle = load_bundle(path)
    if not bundle.signature_hex:
        raise ValueError("Bundle has no signature to verify")
    if not verify_bundle(bundle, public_key):
        raise ValueError("Bundle signature verification failed")
    return bundle


def _validate_bundle_name(value: str, *, field: str) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError(f"{field} must be a non-empty safe filename")
    if value.endswith(".") or not _SAFE_BUNDLE_NAME_RE.fullmatch(value):
        raise ValueError(
            f"{field} must be a single safe filename without path separators"
        )
    if value.split(".", 1)[0].upper() in _WINDOWS_RESERVED_BASENAMES:
        raise ValueError(f"{field} must not use a reserved filename")
    return value


def save_bundle(
    bundle: ReproducibilityBundle,
    output_dir: str | Path = DEFAULT_BUNDLES_DIR,
    *,
    filename: str | None = None,
    mask_pii: bool = False,
    salt: str | None = None,
) -> Path:
    """Write a bundle to ``output_dir/<bundle_id>.json`` and return the path.

    If ``mask_pii`` is true the bundle is masked before writing, which clears
    ``signature_hex`` (re-sign before exporting if a signature is required).
    """
    bundle_id = _validate_bundle_name(bundle.bundle_id, field="bundle_id")
    safe_filename = (
        _validate_bundle_name(filename, field="filename")
        if filename is not None
        else f"{bundle_id}.json"
    )
    directory = Path(output_dir)
    target = directory / safe_filename
    try:
        resolved_directory = directory.resolve(strict=False)
        resolved_target = target.resolve(strict=False)
    except (OSError, RuntimeError) as exc:
        raise ValueError("bundle destination path could not be safely resolved") from exc
    try:
        relative_target = resolved_target.relative_to(resolved_directory)
    except ValueError as exc:
        raise ValueError("bundle destination escapes the output directory") from exc
    if relative_target.parts != (safe_filename,):
        raise ValueError(
            "bundle destination must resolve directly inside the output directory"
        )

    to_save = bundle
    if mask_pii:
        to_save = mask_bundle_pii(bundle, salt=salt)  # type: ignore[assignment]
    directory.mkdir(parents=True, exist_ok=True)
    resolved_target.write_text(bundle_to_json(to_save), encoding="utf-8")
    return target
