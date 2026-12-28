"""PII masking and reproducibility-bundle signing for Pramana-Break.

PII masking uses salted HMAC-SHA256 so that masked values are deterministic per salt
(duplicate mentions remain linkable for evaluation) but cannot be reversed without the
salt. Bundle signatures use Ed25519 over canonical sorted JSON with ``signature_hex``
excluded.

The HMAC key must be supplied through ``PRAMANA_HMAC_SALT`` or an explicit ``salt``
argument. Masking fails closed with :class:`PIISaltError` when PII is present and no
valid secret salt is configured; there is no public fallback salt.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
from collections.abc import Mapping
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from kernel.schema import ReproducibilityBundle

_INVALID_HMAC_SALTS = frozenset(
    {
        "pramana-dev-salt-change-me",
        "change-me-to-a-long-random-secret",
    }
)


class PIISaltError(ValueError):
    """Raised when PII masking lacks a valid non-public HMAC salt."""

    def __init__(self, message: str, *, code: str) -> None:
        super().__init__(message)
        self.code = code


# Single-pass alternation so masked tokens are never re-scanned. Order matters:
# email first, then PAN, then phone (so "+91 ..." is not partially read as Aadhaar),
# then Aadhaar.
_PII_PATTERN = re.compile(
    r"(?P<EMAIL>(?<![\w.+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}(?![\w-]))"
    r"|(?P<PAN>(?<![A-Za-z0-9])(?i:[A-Z]{5}[0-9]{4}[A-Z])(?![A-Za-z0-9]))"
    r"|(?P<PHONE>(?<![\dA-Za-z+])(?:\+91[\s-]?|0)?[6-9]\d{4}[\s-]?\d{5}(?!\d))"
    r"|(?P<AADHAAR>(?<![\dA-Za-z+])[2-9]\d{3}[\s-]?\d{4}[\s-]?\d{4}(?![\dA-Za-z]))"
)


def _validate_salt(value: object, *, source: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise PIISaltError(
            f"PII masking requires a non-empty secret salt for {source}; "
            "refusing to use a public fallback",
            code="invalid_hmac_salt",
        )
    if value.strip() in _INVALID_HMAC_SALTS:
        raise PIISaltError(
            f"PII masking salt for {source} is a known public placeholder; "
            "configure a private secret salt",
            code="public_hmac_salt",
        )
    return value


def _resolve_salt(salt: str | None) -> str:
    if salt is not None:
        return _validate_salt(salt, source="the explicit salt argument")
    env_salt = os.environ.get("PRAMANA_HMAC_SALT")
    if env_salt is None:
        raise PIISaltError(
            "PII masking requires PRAMANA_HMAC_SALT to be configured with a "
            "private secret salt (or pass salt explicitly); refusing to use a "
            "public fallback",
            code="missing_hmac_salt",
        )
    return _validate_salt(env_salt, source="PRAMANA_HMAC_SALT")


def _token(kind: str, normalized: str, salt: str) -> str:
    digest = hmac.new(
        salt.encode("utf-8"), normalized.encode("utf-8"), hashlib.sha256
    ).hexdigest()[:16]
    return f"[REDACTED:{kind}:{digest}]"


def _normalize(kind: str, raw: str) -> str:
    if kind == "EMAIL":
        return raw.strip().lower()
    if kind == "PAN":
        return raw.strip().upper()
    digits = re.sub(r"\D", "", raw)
    if kind == "PHONE":
        if len(digits) == 12 and digits.startswith("91"):
            digits = digits[2:]
        elif len(digits) == 11 and digits.startswith("0"):
            digits = digits[1:]
        return digits[-10:]
    if kind == "AADHAAR":
        return digits
    raise ValueError(f"unknown PII kind: {kind}")  # pragma: no cover


def mask_pii(text: str, *, salt: str | None = None) -> str:
    """Replace Indian Aadhaar, PAN, phone numbers, and emails with HMAC tokens.

    Tokens have the form ``[REDACTED:<KIND>:<16-hex-digest>]``. The same normalized
    value and salt always produce the same token.
    """

    resolved_salt: str | None = None

    def _replace(match: re.Match[str]) -> str:
        nonlocal resolved_salt
        if resolved_salt is None:
            resolved_salt = _resolve_salt(salt)
        kind = match.lastgroup or ""
        return _token(kind, _normalize(kind, match.group(0)), resolved_salt)

    return _PII_PATTERN.sub(_replace, text)


def _mask_value(value: Any, salt: str | None) -> Any:
    if isinstance(value, str):
        return mask_pii(value, salt=salt)
    if isinstance(value, Mapping):
        return {
            (mask_pii(str(k), salt=salt) if isinstance(k, str) else k): _mask_value(v, salt)
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [_mask_value(item, salt) for item in value]
    if isinstance(value, tuple):
        return tuple(_mask_value(item, salt) for item in value)
    return value


def mask_bundle_pii(
    bundle: ReproducibilityBundle | Mapping[str, Any],
    *,
    salt: str | None = None,
) -> ReproducibilityBundle | dict[str, Any]:
    """Recursively mask PII inside witness payloads and repro commands.

    For a :class:`ReproducibilityBundle`, metadata fields are left intact and every
    witness ``payload`` (recursively) and ``repro_command`` is masked. Masking changes
    the signed content, so ``signature_hex`` is cleared; re-sign after masking if needed
    (``kernel.runner.run_bundle`` masks before signing).

    A plain mapping is masked recursively and returned as a new ``dict``.
    """

    if isinstance(bundle, ReproducibilityBundle):
        data = bundle.model_dump(mode="python")
        for trial in data["trials"]:
            witness = trial.get("witness")
            if witness is None:
                continue
            witness["payload"] = _mask_value(witness.get("payload", {}), salt)
            command = witness.get("repro_command")
            if isinstance(command, str):
                witness["repro_command"] = mask_pii(command, salt=salt)
        data["signature_hex"] = None
        return ReproducibilityBundle.model_validate(data)
    if isinstance(bundle, Mapping):
        return _mask_value(dict(bundle), salt)
    raise TypeError("mask_bundle_pii expects a ReproducibilityBundle or a mapping")


def generate_keypair() -> tuple[Ed25519PrivateKey, Ed25519PublicKey]:
    """Generate a fresh Ed25519 signing keypair."""

    private_key = Ed25519PrivateKey.generate()
    return private_key, private_key.public_key()


def private_key_to_pem(private_key: Ed25519PrivateKey) -> bytes:
    """Serialize a private key to unencrypted PKCS#8 PEM bytes."""
    return private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )


def public_key_to_pem(public_key: Ed25519PublicKey) -> bytes:
    """Serialize a public key to SubjectPublicKeyInfo PEM bytes."""
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def load_private_key_pem(pem: bytes) -> Ed25519PrivateKey:
    """Load an Ed25519 private key from PKCS#8 PEM bytes."""
    key = serialization.load_pem_private_key(pem, password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise TypeError("PEM does not contain an Ed25519 private key")
    return key


def load_public_key_pem(pem: bytes) -> Ed25519PublicKey:
    """Load an Ed25519 public key from SubjectPublicKeyInfo PEM bytes."""
    key = serialization.load_pem_public_key(pem)
    if not isinstance(key, Ed25519PublicKey):
        raise TypeError("PEM does not contain an Ed25519 public key")
    return key


def canonical_bundle_json(bundle: ReproducibilityBundle) -> bytes:
    """Canonical sorted JSON bytes of a bundle, excluding ``signature_hex``."""
    payload = bundle.model_dump(mode="json", exclude={"signature_hex"})
    return json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def sign_bundle(
    bundle: ReproducibilityBundle, private_key: Ed25519PrivateKey
) -> ReproducibilityBundle:
    """Return a copy of ``bundle`` with ``signature_hex`` set to its Ed25519 signature."""
    signature = private_key.sign(canonical_bundle_json(bundle)).hex()
    return bundle.model_copy(update={"signature_hex": signature})


def verify_bundle(bundle: ReproducibilityBundle, public_key: Ed25519PublicKey) -> bool:
    """Return ``True`` iff ``bundle.signature_hex`` verifies under ``public_key``."""
    if not bundle.signature_hex:
        return False
    try:
        signature = bytes.fromhex(bundle.signature_hex)
        public_key.verify(signature, canonical_bundle_json(bundle))
    except (InvalidSignature, ValueError):
        return False
    return True
