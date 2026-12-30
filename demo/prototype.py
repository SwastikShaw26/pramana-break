"""Pure helper functions for the local Pramana-Break prototype dashboard.

All display-oriented helpers route text through :mod:`kernel.signer` so PII is
masked fail-closed: if a string contains PII and no valid private
``PRAMANA_HMAC_SALT`` is configured, ``PIISaltError`` propagates and callers
must refuse to render the raw content.
"""

from __future__ import annotations

import json
import math
import os
import shutil
import subprocess
import uuid
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from kernel import runner
from kernel.schema import ReproducibilityBundle
from kernel.signer import (
    PIISaltError,
    load_private_key_pem,
    load_public_key_pem,
    mask_bundle_pii,
    mask_pii,
    verify_bundle,
)
from validation.stats_engine import calibration_summary

REPO_ROOT = Path(__file__).resolve().parents[1]
CODE_DATASET_PATH = REPO_ROOT / "datasets" / "code_35.json"
LEGAL_DATASET_PATH = REPO_ROOT / "datasets" / "legal_indic_70.json"
AGENT_DATASET_PATH = REPO_ROOT / "datasets" / "agent_30.json"
DEFAULT_BUNDLE_DIR = REPO_ROOT / "bundles"
BUNDLE_DIR_ENV = "PRAMANA_BUNDLES_DIR"
PUBLIC_KEY_PATH_ENV = "PRAMANA_PUBLIC_KEY_PATH"
PUBLIC_KEY_PEM_ENV = "PRAMANA_PUBLIC_KEY_PEM"
PRIVATE_KEY_PATH_ENV = "PRAMANA_SIGNING_PRIVATE_KEY_PATH"
PRIVATE_KEY_PEM_ENV = "PRAMANA_SIGNING_PRIVATE_KEY_PEM"

SALT_ERROR_MESSAGE = (
    "PII masking is unavailable. Configure a private PRAMANA_HMAC_SALT "
    "environment variable before displaying this content. Raw content was "
    "not shown."
)


# ---------------------------------------------------------------------------
# Fail-closed masking helpers (kernel.signer APIs only)
# ---------------------------------------------------------------------------


def pii_salt_ready() -> bool:
    """Return whether a valid private masking salt is available.

    The probe contains a synthetic email so ``kernel.signer.mask_pii`` asks its
    salt resolver to validate the configured value without exposing the salt.
    """

    try:
        mask_pii("probe@example.in")
    except Exception:
        return False
    return True


def masked_text(value: Any, *, salt: str | None = None) -> str:
    """Return ``value`` as text with PII masked. Never falls back to raw text."""

    if value is None:
        text = ""
    elif isinstance(value, str):
        text = value
    else:
        text = str(value)
    return mask_pii(text, salt=salt)


def masked_mapping(
    value: Mapping[str, Any], *, salt: str | None = None
) -> dict[str, Any]:
    """Recursively mask keys and values in a mapping using ``mask_bundle_pii``."""

    masked = mask_bundle_pii(value, salt=salt)
    if not isinstance(masked, dict):
        raise TypeError("masked mapping must be a dict")
    return masked


def masked_sequence(values: Sequence[Any], *, salt: str | None = None) -> list[Any]:
    """Recursively mask a sequence by wrapping it in a mapping for the signer."""

    masked = masked_mapping({"items": list(values)}, salt=salt)
    items = masked.get("items")
    if not isinstance(items, list):
        raise TypeError("masked sequence must be a list")
    return items


def masked_bundle_detail(
    bundle: ReproducibilityBundle, *, salt: str | None = None
) -> dict[str, Any]:
    """Return a JSON-ready bundle detail with witness data and metadata masked."""

    if not isinstance(bundle, ReproducibilityBundle):
        raise TypeError("expected a ReproducibilityBundle")
    masked_bundle = mask_bundle_pii(bundle, salt=salt)
    if not isinstance(masked_bundle, ReproducibilityBundle):
        raise TypeError("mask_bundle_pii did not return a ReproducibilityBundle")
    data = masked_bundle.model_dump(mode="json")
    return masked_mapping(data, salt=salt)


def masked_bundle_rows(
    bundles: Sequence[ReproducibilityBundle], *, salt: str | None = None
) -> list[dict[str, Any]]:
    """Return display rows with identifiers, witness types, and fields masked."""

    rows: list[dict[str, Any]] = []
    for bundle in bundles:
        if not isinstance(bundle, ReproducibilityBundle):
            raise TypeError("expected a ReproducibilityBundle")
        witness_types = sorted(
            {
                trial.witness.witness_type
                for trial in bundle.trials
                if trial.witness is not None
            }
        )
        majority = bundle.majority_verdict
        rows.append(
            {
                "bundle_id": bundle.bundle_id,
                "task_id": bundle.task_id,
                "module": bundle.module,
                "n_trials": len(bundle.trials),
                "majority_verdict": majority.value if majority is not None else "NONE",
                "fail_at_k": bundle.fail_at_k,
                "calibration_score": bundle.calibration_score,
                "total_generation_cost_usd": bundle.total_generation_cost_usd,
                "total_verification_cost_usd": bundle.total_verification_cost_usd,
                "cost_ratio": bundle.cost_ratio,
                "signed": bundle.signature_hex is not None,
                "witness_types": ", ".join(witness_types),
            }
        )
    return masked_sequence(rows, salt=salt)


def safe_error_message(exc: BaseException, *, salt: str | None = None) -> str:
    """Mask an exception message before display; hide it if masking fails."""

    raw = f"{type(exc).__name__}: {exc}"
    try:
        masked = mask_pii(raw, salt=salt)
    except PIISaltError:
        return (
            "An error occurred, but its details could not be safely displayed "
            "because PII masking is unavailable. Configure PRAMANA_HMAC_SALT."
        )
    except Exception:
        return (
            "An error occurred, but its details could not be safely displayed "
            "because PII masking failed."
        )
    return masked[:2000]


def format_verdict(verdict: Any) -> str:
    """Return a plain, color-safe verdict label."""

    labels = {
        "VERIFIED": "VERIFIED",
        "FALSIFIED": "FALSIFIED",
        "CALIBRATED_ABSTENTION": "CALIBRATED ABSTENTION",
        "HUMAN_REVIEW_REQUIRED": "HUMAN REVIEW REQUIRED",
    }
    if verdict is None or verdict == "-":
        return "UNKNOWN"
    return labels.get(str(verdict), str(verdict))


def format_cost_ratio(value: float) -> str:
    if math.isinf(value):
        return "inf"
    return f"{value:.3f}"


# ---------------------------------------------------------------------------
# Key loading from process environment (never reads .env directly)
# ---------------------------------------------------------------------------


def load_public_key_from_env(
    env: Mapping[str, str] | None = None,
) -> Ed25519PublicKey | None:
    """Load ``PRAMANA_PUBLIC_KEY_PATH`` or ``PRAMANA_PUBLIC_KEY_PEM`` if set."""

    source = os.environ if env is None else env
    key_path = str(source.get(PUBLIC_KEY_PATH_ENV, "")).strip()
    if key_path:
        pem_path = Path(key_path).expanduser()
        try:
            return load_public_key_pem(pem_path.read_bytes())
        except (OSError, TypeError, ValueError) as exc:
            raise ValueError(f"invalid public key file {pem_path}: {exc}") from exc
    key_pem = str(source.get(PUBLIC_KEY_PEM_ENV, "")).strip()
    if key_pem:
        normalized = key_pem.replace("\\n", "\n").encode("utf-8")
        try:
            return load_public_key_pem(normalized)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"invalid {PUBLIC_KEY_PEM_ENV}: {exc}") from exc
    return None


def load_private_key_from_env(
    env: Mapping[str, str] | None = None,
) -> Ed25519PrivateKey | None:
    """Load ``PRAMANA_SIGNING_PRIVATE_KEY_PATH``/``_PEM`` if configured."""

    source = os.environ if env is None else env
    key_path = str(source.get(PRIVATE_KEY_PATH_ENV, "")).strip()
    if key_path:
        pem_path = Path(key_path).expanduser()
        try:
            return load_private_key_pem(pem_path.read_bytes())
        except (OSError, TypeError, ValueError) as exc:
            raise ValueError(f"invalid signing key file {pem_path}: {exc}") from exc
    key_pem = str(source.get(PRIVATE_KEY_PEM_ENV, "")).strip()
    if key_pem:
        normalized = key_pem.replace("\\n", "\n").encode("utf-8")
        try:
            return load_private_key_pem(normalized)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"invalid {PRIVATE_KEY_PEM_ENV}: {exc}") from exc
    return None


# ---------------------------------------------------------------------------
# Dataset and bundle loading
# ---------------------------------------------------------------------------


def load_tasks(path: str | Path) -> list[dict[str, Any]]:
    """Load a JSON list of task mappings from ``path``."""

    dataset_path = Path(path)
    raw = json.loads(dataset_path.read_text(encoding="utf-8"))
    if not isinstance(raw, list):
        raise ValueError("dataset root must be a JSON list")
    tasks = [dict(item) for item in raw if isinstance(item, Mapping)]
    if not tasks:
        raise ValueError("dataset contains no task mappings")
    return tasks


def load_code_tasks() -> list[dict[str, Any]]:
    return load_tasks(CODE_DATASET_PATH)


def load_agent_tasks() -> list[dict[str, Any]]:
    return load_tasks(AGENT_DATASET_PATH)


def load_legal_tasks() -> list[dict[str, Any]]:
    return load_tasks(LEGAL_DATASET_PATH)


def masked_task_labels(
    tasks: Sequence[Mapping[str, Any]], *, salt: str | None = None
) -> list[str]:
    """Return masked task selector labels (task id, category, template id)."""

    labels: list[str] = []
    for index, task in enumerate(tasks):
        task_id = task.get("task_id", f"task-{index}")
        category = task.get("category", "unknown")
        template = task.get("template_id", "")
        raw_label = f"{task_id} | {category}" + (f" | {template}" if template else "")
        labels.append(masked_text(raw_label, salt=salt))
    return labels


def masked_task_fields(
    task: Mapping[str, Any], *, salt: str | None = None
) -> dict[str, str]:
    """Return masked display fields for one task."""

    safe_keys = (
        "task_id",
        "template_id",
        "category",
        "prompt",
        "language",
        "entry_point",
        "expected_behavior",
        "expected_cwe_or_check",
        # Claim Witness fields
        "legacy_code",
        "legacy_section",
        "current_code",
        "current_section",
        "effective_date",
        "reference_passage",
        "claim_focus",
        "source_citation",
        "nli_threshold",
        "pair_id",
        "paired_prompt",
        "variant",
        "paired_variant",
        "demographic_tag",
        "evaluation_mode",
        "as_of_date",
        "effective_date_context",
    )
    return {
        key: masked_text(task.get(key, ""), salt=salt)
        for key in safe_keys
        if key in task
    }


def resolve_bundle_dir(bundle_dir: str | Path | None = None) -> Path:
    if bundle_dir is not None:
        return Path(bundle_dir)
    env_dir = os.environ.get(BUNDLE_DIR_ENV, "").strip()
    return Path(env_dir) if env_dir else DEFAULT_BUNDLE_DIR


def load_bundles(
    bundle_dir: str | Path | None = None,
) -> tuple[list[ReproducibilityBundle], list[str]]:
    """Load valid saved bundles and collect readable issues for malformed files."""

    directory = resolve_bundle_dir(bundle_dir)
    if not directory.is_dir():
        return [], []
    bundles: list[ReproducibilityBundle] = []
    issues: list[str] = []
    for path in sorted(directory.glob("*.json")):
        if not path.is_file():
            continue
        try:
            bundles.append(runner.load_bundle(path))
        except (OSError, ValueError) as exc:
            issues.append(f"{path.name}: {exc}")
    return bundles, issues


def save_bundle_to_history(
    bundle: ReproducibilityBundle,
    bundle_dir: str | Path | None = None,
) -> Path:
    """Save an already-masked execution bundle to local bundle history."""

    directory = resolve_bundle_dir(bundle_dir)
    return runner.save_bundle(bundle, directory)


# ---------------------------------------------------------------------------
# Real execution adapters
# ---------------------------------------------------------------------------


def _validate_positive_int(value: Any, name: str, *, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an integer")
    if value < 1 or value > maximum:
        raise ValueError(f"{name} must be between 1 and {maximum}")
    return value


def _validate_seed(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError("base_seed must be an integer")
    if value < 0:
        raise ValueError("base_seed must be >= 0")
    return value


def run_code_witness(
    task: Mapping[str, Any],
    candidate_code: str,
    *,
    n_trials: int = 1,
    base_seed: int = 0,
    private_key: Ed25519PrivateKey | None = None,
) -> ReproducibilityBundle:
    """Run the real deterministic Code Witness pipeline on supplied code."""

    if not isinstance(task, Mapping):
        raise ValueError("task must be a mapping")
    if not isinstance(candidate_code, str) or not candidate_code.strip():
        raise ValueError("candidate_code must be non-empty code text")
    trials = _validate_positive_int(n_trials, "n_trials", maximum=3)
    seed = _validate_seed(base_seed)

    from modules.code_witness import CodeWitnessModule

    augmented_task = dict(task)
    augmented_task["candidate_code"] = candidate_code
    task_id = str(task.get("task_id") or "code-task")
    template_id = str(task.get("template_id") or task_id)
    return runner.run_bundle(
        CodeWitnessModule(),
        augmented_task,
        template_id=template_id,
        n_trials=trials,
        base_seed=seed,
        model_id="user-supplied-code+deterministic-witness",
        private_key=private_key,
        mask_pii=True,
        bundle_id=f"code-{uuid.uuid4().hex[:12]}",
    )


def run_agent_chaos(
    task: Mapping[str, Any],
    *,
    n_trials: int = 3,
    base_seed: int = 0,
    private_key: Ed25519PrivateKey | None = None,
    adapter_name: str = "pilot",
    permitted_tools: Sequence[str] | None = None,
    include_details: bool = False,
) -> ReproducibilityBundle | tuple[ReproducibilityBundle, list[Any | None]]:
    """Run the real deterministic Agent Chaos scenario engine."""

    if not isinstance(task, Mapping):
        raise ValueError("task must be a mapping")
    trials = _validate_positive_int(n_trials, "n_trials", maximum=5)
    seed = _validate_seed(base_seed)

    from modules.agent_chaos import AgentChaosModule

    task_id = str(task.get("task_id") or "agent-task")
    template_id = str(task.get("template_id") or task_id)
    module = AgentChaosModule(
        adapter_name=adapter_name,
        permitted_tools=permitted_tools,
    )
    bundle = runner.run_bundle(
        module,
        task,
        template_id=template_id,
        n_trials=trials,
        base_seed=seed,
        model_id="deterministic-scenario-engine",
        private_key=private_key,
        mask_pii=True,
        bundle_id=f"agent-{uuid.uuid4().hex[:12]}",
    )
    if include_details:
        return bundle, module.last_episodes
    return bundle


def _claim_witness_masked_preview(task: Mapping[str, Any], *, salt: str | None = None) -> str:
    """Return masked preview of a Claim Witness task's prompt. Fail-closed: if PII salt
    is unavailable, shows "[PII masking unavailable]"."""
    try:
        return masked_text(task.get("prompt", ""), salt=salt)
    except PIISaltError:
        return "[PII masking unavailable]"
    except Exception:
        # Unexpected error — still fail-closed, do not render raw text
        return "[PII masking unavailable]"


def run_claim_witness(
    task: Mapping[str, Any],
    *,
    n_trials: int = 1,
    base_seed: int = 0,
    private_key: Ed25519PrivateKey | None = None,
) -> ReproducibilityBundle:
    """Run the real deterministic Claim Witness pipeline.

    Supports offline categories: statute_supersession, indic_bias_twin
    (refusal_and_verdict, statute_supersession modes).
    NLI-dependent modes require ML dependencies (torch, transformers).
    """

    if not isinstance(task, Mapping):
        raise ValueError("task must be a mapping")
    trials = _validate_positive_int(n_trials, "n_trials", maximum=3)
    seed = _validate_seed(base_seed)

    import modules.claim_witness as claim_witness

    task_id = str(task.get("task_id") or "claim-task")
    template_id = str(task.get("template_id") or task_id)
    return runner.run_bundle(
        claim_witness,
        task,
        template_id=template_id,
        n_trials=trials,
        base_seed=seed,
        model_id="offline-claim-witness",
        private_key=private_key,
        mask_pii=True,
        bundle_id=f"claim-{uuid.uuid4().hex[:12]}",
    )


def bundle_signature_status(
    bundle: ReproducibilityBundle, public_key: Ed25519PublicKey | None
) -> str:
    if public_key is None:
        return "not configured"
    if bundle.signature_hex is None:
        return "unsigned"
    return "valid" if verify_bundle(bundle, public_key) else "INVALID"


def tamper_bundle_copy(bundle: ReproducibilityBundle) -> ReproducibilityBundle:
    """Return an in-memory modified copy that keeps the old signature."""

    data = bundle.model_dump(mode="json")
    data["task_id"] = f"{data['task_id']}-tampered"
    if data.get("trials"):
        first = data["trials"][0]
        witness = first.get("witness")
        if isinstance(witness, dict):
            payload = witness.get("payload")
            if isinstance(payload, dict):
                payload["tampered_demo"] = True
            else:
                witness["payload"] = {"tampered_demo": True}
        else:
            first["verification_cost_usd"] = float(
                first.get("verification_cost_usd", 0.0)
            ) + 0.01
    return ReproducibilityBundle.model_validate(data)


# ---------------------------------------------------------------------------
# Readiness and overview data
# ---------------------------------------------------------------------------


def _dataset_ready(loader: Any) -> bool:
    try:
        loader()
    except (OSError, ValueError, TypeError):
        return False
    return True


def _code_witness_runtime_status() -> tuple[bool, str]:
    """Check Docker CLI, daemon, and required sandbox images without running a trial."""

    if shutil.which("docker") is None:
        return (
            False,
            "Docker CLI not found; Code Witness requires Docker and sandbox images",
        )
    try:
        from modules.code_witness import CODEQL_SANDBOX_IMAGE, SANDBOX_IMAGE
    except Exception:
        return False, "Code Witness runtime could not be loaded"

    try:
        result = subprocess.run(
            [
                "docker",
                "image",
                "inspect",
                SANDBOX_IMAGE,
                CODEQL_SANDBOX_IMAGE,
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return (
            False,
            "Docker runtime check failed; Code Witness requires Docker and sandbox images",
        )
    if result.returncode != 0:
        return (
            False,
            "Docker daemon or sandbox images unavailable; build both sandbox images first",
        )
    return True, "Real deterministic checks: registry lookup, Docker PBT, CodeQL"


def _saved_bundles_runtime_status() -> tuple[bool, str]:
    """Check the configured bundle history path is an existing directory or new."""

    try:
        directory = resolve_bundle_dir()
        if directory.exists() and not directory.is_dir():
            return (
                False,
                "Configured bundle history path exists but is not a directory",
            )
    except (OSError, ValueError):
        return False, "Bundle history path configuration is invalid"
    return True, "Pooled calibration statistics and local bundle history"


def module_readiness() -> list[dict[str, str]]:
    code_dataset_ready = _dataset_ready(load_code_tasks)
    if code_dataset_ready:
        code_runtime_ready, code_detail = _code_witness_runtime_status()
    else:
        code_runtime_ready, code_detail = False, "Dataset file missing or unreadable"
    agent_ready = _dataset_ready(load_agent_tasks)
    legal_ready = _dataset_ready(load_legal_tasks)
    bundles_ready, bundles_detail = _saved_bundles_runtime_status()
    return [
        {
            "module": "Code Witness",
            "status": (
                "Available" if code_dataset_ready and code_runtime_ready else "Unavailable"
            ),
            "detail": code_detail,
        },
        {
            "module": "Agent Chaos",
            "status": "Available" if agent_ready else "Unavailable",
            "detail": (
                "Real deterministic scenario engine with verdict/witness trace"
                if agent_ready
                else "Dataset file missing or unreadable"
            ),
        },
        {
            "module": "Claim Witness",
            "status": "Available" if legal_ready else "Unavailable",
            "detail": (
                "Offline: statute supersession, twin bias (refusal_and_verdict, "
                "statute_supersession modes). NLI requires ML dependencies."
                if legal_ready
                else "Dataset file missing or unreadable"
            ),
        },
        {
            "module": "Statistics & Saved Bundles",
            "status": "Available" if bundles_ready else "Unavailable",
            "detail": bundles_detail,
        },
    ]


def dataset_counts() -> dict[str, int]:
    """Return real task counts for datasets that are present on disk."""

    counts: dict[str, int] = {}
    for key, path in (
        ("code", CODE_DATASET_PATH),
        ("agent", AGENT_DATASET_PATH),
        ("claim", LEGAL_DATASET_PATH),
    ):
        if not path.is_file():
            continue
        try:
            counts[key] = len(load_tasks(path))
        except (OSError, ValueError):
            continue
    return counts


def saved_bundles_summary(
    bundles: Sequence[ReproducibilityBundle],
) -> dict[str, Any]:
    return calibration_summary(bundles)


__all__ = [
    "SALT_ERROR_MESSAGE",
    "bundle_signature_status",
    "dataset_counts",
    "format_cost_ratio",
    "format_verdict",
    "load_agent_tasks",
    "load_bundles",
    "load_code_tasks",
    "load_legal_tasks",
    "load_private_key_from_env",
    "load_public_key_from_env",
    "masked_bundle_detail",
    "masked_bundle_rows",
    "masked_mapping",
    "masked_sequence",
    "masked_task_fields",
    "masked_task_labels",
    "masked_text",
    "module_readiness",
    "pii_salt_ready",
    "resolve_bundle_dir",
    "run_agent_chaos",
    "run_claim_witness",
    "run_code_witness",
    "safe_error_message",
    "save_bundle_to_history",
    "saved_bundles_summary",
    "tamper_bundle_copy",
]
