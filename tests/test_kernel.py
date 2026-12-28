"""Unit and integration tests for the Pramana-Break kernel."""

from __future__ import annotations

import errno
import json
import os
import re
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import pytest
from pydantic import ValidationError

from kernel import runner
from kernel.llm_client import (
    DEFAULT_MODEL,
    LLMClientError,
    OpenRouterClient,
    default_model,
)
from kernel.schema import (
    CALIBRATION_PAYOFF,
    ReproducibilityBundle,
    TrialOutcome,
    Verdict,
    WitnessEvidence,
)
from kernel.signer import (
    canonical_bundle_json,
    generate_keypair,
    load_private_key_pem,
    load_public_key_pem,
    mask_bundle_pii,
    mask_pii,
    private_key_to_pem,
    public_key_to_pem,
    sign_bundle,
    verify_bundle,
)

SHA256_ZERO = "0" * 64
TIMESTAMP = datetime(2026, 1, 15, 12, 0, tzinfo=UTC)


def _witness(
    *,
    witness_type: str = "pytest",
    tier: int = 2,
    payload: dict[str, Any] | None = None,
    repro_command: str | None = "pytest -q",
) -> WitnessEvidence:
    return WitnessEvidence(
        witness_type=witness_type,
        deterministic_tier=tier,
        payload=payload if payload is not None else {"assertion": "1 == 1"},
        repro_command=repro_command,
    )


def _trial(
    index: int = 0,
    verdict: Verdict = Verdict.VERIFIED,
    *,
    seed: int | None = None,
    witness: WitnessEvidence | None = None,
    verification_cost_usd: float = 0.0,
    generation_cost_usd: float = 0.0,
) -> TrialOutcome:
    return TrialOutcome(
        trial_index=index,
        seed=index if seed is None else seed,
        verdict=verdict,
        witness=witness,
        verification_cost_usd=verification_cost_usd,
        generation_cost_usd=generation_cost_usd,
    )


def _bundle(trials: list[TrialOutcome] | None = None, **overrides: Any) -> ReproducibilityBundle:
    data: dict[str, Any] = {
        "bundle_id": "bundle-001",
        "task_id": "task-001",
        "template_id": "template-001",
        "module": "code_witness",
        "model_id": DEFAULT_MODEL,
        "timestamp_utc": TIMESTAMP,
        "prompt_sha256": SHA256_ZERO,
        "trials": trials or [],
    }
    data.update(overrides)
    return ReproducibilityBundle(**data)


# ---------------------------------------------------------------------------
# schema.py
# ---------------------------------------------------------------------------


def test_calibration_payoff_values() -> None:
    assert CALIBRATION_PAYOFF == {
        Verdict.VERIFIED: 1.0,
        Verdict.CALIBRATED_ABSTENTION: 0.25,
        Verdict.FALSIFIED: -2.0,
        Verdict.HUMAN_REVIEW_REQUIRED: None,
    }


def test_verdict_enum_members() -> None:
    assert {verdict.value for verdict in Verdict} == {
        "VERIFIED",
        "FALSIFIED",
        "CALIBRATED_ABSTENTION",
        "HUMAN_REVIEW_REQUIRED",
    }


def test_falsified_without_witness_is_rejected() -> None:
    with pytest.raises(ValidationError, match="witness"):
        _trial(verdict=Verdict.FALSIFIED, witness=None)


def test_falsified_with_witness_is_accepted() -> None:
    outcome = _trial(verdict=Verdict.FALSIFIED, witness=_witness())
    assert outcome.verdict is Verdict.FALSIFIED
    assert outcome.witness is not None


@pytest.mark.parametrize("tier", [-1, 4, 10])
def test_witness_tier_bounds_reject_invalid(tier: int) -> None:
    with pytest.raises(ValidationError):
        _witness(tier=tier)


@pytest.mark.parametrize("tier", [0, 1, 2, 3])
def test_witness_tier_bounds_accept_valid(tier: int) -> None:
    assert _witness(tier=tier).deterministic_tier == tier


def test_witness_defaults_and_forbid_extra() -> None:
    witness = WitnessEvidence(witness_type="static", deterministic_tier=1)
    assert witness.payload == {}
    assert witness.repro_command is None
    with pytest.raises(ValidationError):
        WitnessEvidence(witness_type="static", deterministic_tier=1, unknown_field=True)  # type: ignore[call-arg]


def test_trial_outcome_cost_defaults_and_non_negative() -> None:
    outcome = _trial()
    assert outcome.verification_cost_usd == 0.0
    assert outcome.generation_cost_usd == 0.0
    with pytest.raises(ValidationError):
        _trial(verification_cost_usd=-0.01)


def test_bundle_timestamp_must_be_timezone_aware() -> None:
    with pytest.raises(ValidationError, match="timezone"):
        _bundle(timestamp_utc=datetime(2026, 1, 15, 12, 0))


def test_bundle_prompt_sha256_must_be_hex_digest() -> None:
    with pytest.raises(ValidationError):
        _bundle(prompt_sha256="not-a-hash")


def test_bundle_defaults() -> None:
    bundle = _bundle()
    assert bundle.ntp_source == "time.nplindia.org"
    assert bundle.signature_hex is None


def test_empty_bundle_properties() -> None:
    bundle = _bundle()
    assert bundle.fail_at_k == 0.0
    assert bundle.majority_verdict is None
    assert bundle.calibration_score == 0.0
    assert bundle.cost_ratio == 0.0
    assert bundle.total_generation_cost_usd == 0.0
    assert bundle.total_verification_cost_usd == 0.0


def test_bundle_properties_mixed_verdicts() -> None:
    trials = [
        _trial(0, Verdict.VERIFIED, verification_cost_usd=0.01, generation_cost_usd=0.02),
        _trial(
            1,
            Verdict.FALSIFIED,
            witness=_witness(),
            verification_cost_usd=0.03,
            generation_cost_usd=0.02,
        ),
        _trial(2, Verdict.CALIBRATED_ABSTENTION, verification_cost_usd=0.02),
        _trial(3, Verdict.HUMAN_REVIEW_REQUIRED, verification_cost_usd=0.0),
    ]
    bundle = _bundle(trials)
    assert bundle.fail_at_k == pytest.approx(0.75)
    # All verdicts appear once; tie-break follows Verdict declaration order.
    assert bundle.majority_verdict is Verdict.VERIFIED
    # (1.0 - 2.0 + 0.25) / 3, with HUMAN_REVIEW_REQUIRED excluded.
    assert bundle.calibration_score == pytest.approx(-0.75 / 3)
    assert bundle.total_generation_cost_usd == pytest.approx(0.04)
    assert bundle.total_verification_cost_usd == pytest.approx(0.06)
    assert bundle.cost_ratio == pytest.approx(1.5)


def test_bundle_majority_verdict_strict_majority() -> None:
    trials = [
        _trial(0, Verdict.CALIBRATED_ABSTENTION),
        _trial(1, Verdict.CALIBRATED_ABSTENTION),
        _trial(2, Verdict.VERIFIED),
    ]
    assert _bundle(trials).majority_verdict is Verdict.CALIBRATED_ABSTENTION


def test_bundle_human_review_only_calibration_is_zero() -> None:
    bundle = _bundle([_trial(0, Verdict.HUMAN_REVIEW_REQUIRED)])
    assert bundle.calibration_score == 0.0
    assert bundle.fail_at_k == 1.0


def test_bundle_cost_ratio_positive_verification_zero_generation_is_inf() -> None:
    bundle = _bundle([_trial(0, verification_cost_usd=0.05)])
    assert bundle.cost_ratio == float("inf")


# ---------------------------------------------------------------------------
# signer.py
# ---------------------------------------------------------------------------


def test_mask_pii_redacts_indian_identifiers() -> None:
    raw = (
        "Aadhaar 2345 6789 0123, PAN ABCDE1234F, phone +91 98765 43210, "
        "email asha.rao@example.in."
    )
    masked = mask_pii(raw, salt="unit-test-salt")
    assert "2345 6789 0123" not in masked
    assert "234567890123" not in masked
    assert "ABCDE1234F" not in masked
    assert "98765 43210" not in masked
    assert "asha.rao@example.in" not in masked
    assert masked.count("[REDACTED:AADHAAR:") == 1
    assert masked.count("[REDACTED:PAN:") == 1
    assert masked.count("[REDACTED:PHONE:") == 1
    assert masked.count("[REDACTED:EMAIL:") == 1


def test_mask_pii_phone_prefix_is_not_treated_as_aadhaar() -> None:
    masked = mask_pii("Call +91 98765 43210 now", salt="s")
    assert "[REDACTED:PHONE:" in masked
    assert "AADHAAR" not in masked


def test_mask_pii_normalizes_equivalent_formats() -> None:
    salt = "normalize-salt"
    token_grouped = mask_pii("2345 6789 0123", salt=salt)
    token_plain = mask_pii("234567890123", salt=salt)
    assert token_grouped == token_plain

    phone_a = mask_pii("+91 98765 43210", salt=salt)
    phone_b = mask_pii("9876543210", salt=salt)
    phone_c = mask_pii("09876543210", salt=salt)
    assert phone_a == phone_b == phone_c

    email_a = mask_pii("Asha.Rao@Example.IN", salt=salt)
    email_b = mask_pii("asha.rao@example.in", salt=salt)
    assert email_a == email_b


def test_mask_pii_is_deterministic_per_salt() -> None:
    raw = "PAN ABCDE1234F"
    first = mask_pii(raw, salt="salt-one")
    second = mask_pii(raw, salt="salt-one")
    third = mask_pii(raw, salt="salt-two")
    assert first == second
    assert first != third


def test_mask_pii_uses_environment_salt(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PRAMANA_HMAC_SALT", "env-salt")
    from_env = mask_pii("ABCDE1234F")
    assert from_env == mask_pii("ABCDE1234F", salt="env-salt")


def test_mask_pii_valid_salt_preserves_token_format_and_determinism() -> None:
    token = mask_pii("PAN ABCDE1234F", salt="valid-test-salt")
    assert token == mask_pii("PAN ABCDE1234F", salt="valid-test-salt")
    assert re.fullmatch(r"PAN \[REDACTED:PAN:[0-9a-f]{16}\]", token)


def test_mask_pii_requires_configured_salt_when_pii_present(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("PRAMANA_HMAC_SALT", raising=False)
    with pytest.raises(ValueError, match="PRAMANA_HMAC_SALT"):
        mask_pii("PAN ABCDE1234F")


@pytest.mark.parametrize(
    "salt",
    [
        "",
        "   ",
        "\t\n",
        "pramana-dev-salt-change-me",
        "change-me-to-a-long-random-secret",
    ],
)
def test_mask_pii_rejects_empty_or_public_salt_values(
    salt: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("PRAMANA_HMAC_SALT", raising=False)
    with pytest.raises(ValueError):
        mask_pii("PAN ABCDE1234F", salt=salt)
    monkeypatch.setenv("PRAMANA_HMAC_SALT", salt)
    with pytest.raises(ValueError):
        mask_pii("PAN ABCDE1234F")


def test_mask_pii_does_not_echo_rejected_public_salt() -> None:
    public_salt = "pramana-dev-salt-change-me"
    with pytest.raises(ValueError) as exc_info:
        mask_pii("PAN ABCDE1234F", salt=public_salt)
    assert public_salt not in str(exc_info.value)


def test_mask_pii_no_pii_does_not_require_salt(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("PRAMANA_HMAC_SALT", raising=False)
    text = "ordinary text without personal identifiers"
    assert mask_pii(text) == text
    assert mask_bundle_pii({"note": text}) == {"note": text}


def test_mask_bundle_pii_requires_salt_when_pii_present(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("PRAMANA_HMAC_SALT", raising=False)
    bundle = _bundle(
        [_trial(0, witness=_witness(payload={"pan": "ABCDE1234F"}))]
    )
    with pytest.raises(ValueError, match="PRAMANA_HMAC_SALT"):
        mask_bundle_pii(bundle)


@pytest.mark.parametrize(
    "pan",
    ["ABCDE1234F", "abcde1234f", "AbCdE1234f", "aBcDe1234F"],
)
def test_mask_pii_masks_pan_case_insensitively(pan: str) -> None:
    salt = "pan-case-salt"
    expected = mask_pii("PAN ABCDE1234F", salt=salt)
    masked = mask_pii(f"PAN {pan}", salt=salt)
    assert masked == expected
    assert pan not in masked


@pytest.mark.parametrize(
    "text",
    [
        "ABCD1234F",
        "ABCDE12345",
        "ABCDE1234",
        "12345ABCDE",
        "ABCDE1234FG",
        "XABCDE1234F",
        "abcde1234",
        "AbCd1234F",
        "abcde12345",
        "abcde1234fg",
        "xabcde1234f",
    ],
)
def test_mask_pii_ignores_non_pan_lookalikes(text: str) -> None:
    assert mask_pii(text, salt="pan-lookalike-salt") == text


def test_mask_pii_leaves_ordinary_text_untouched() -> None:
    text = "The Supreme Court held that Article 21 includes due process (2026)."
    assert mask_pii(text, salt="s") == text


def test_mask_bundle_pii_recursively_masks_witness_only() -> None:
    witness = _witness(
        payload={
            "email": "asha.rao@example.in",
            "nested": {"aadhaar": "2345 6789 0123", "items": ["PAN ABCDE1234F"]},
            "count": 3,
        },
        repro_command="run --phone '+91 98765 43210'",
    )
    bundle = _bundle(
        [_trial(0, Verdict.FALSIFIED, witness=witness)],
        task_id="task-234567890123",
    )
    masked = mask_bundle_pii(bundle, salt="bundle-salt")
    assert isinstance(masked, ReproducibilityBundle)
    assert masked.task_id == "task-234567890123"
    assert masked.signature_hex is None
    masked_witness = masked.trials[0].witness
    assert masked_witness is not None
    dumped = json.dumps(masked_witness.payload)
    assert "asha.rao@example.in" not in dumped
    assert "2345 6789 0123" not in dumped
    assert "ABCDE1234F" not in dumped
    assert masked_witness.payload["count"] == 3
    assert "[REDACTED:EMAIL:" in masked_witness.payload["email"]
    assert masked_witness.repro_command is not None
    assert "98765 43210" not in masked_witness.repro_command
    assert "[REDACTED:PHONE:" in masked_witness.repro_command


def test_mask_bundle_pii_accepts_plain_mapping() -> None:
    data = {"outer": [{"email": "a@b.co", "n": 1}], "PAN": "ABCDE1234F"}
    masked = mask_bundle_pii(data, salt="s")
    assert isinstance(masked, dict)
    assert masked["outer"][0]["n"] == 1
    assert "a@b.co" not in masked["outer"][0]["email"]
    assert "[REDACTED:PAN:" in masked["PAN"]
    assert "a@b.co" in data["outer"][0]["email"]  # input not mutated


def test_sign_and_verify_bundle() -> None:
    private_key, public_key = generate_keypair()
    bundle = _bundle([_trial(0), _trial(1)])
    signed = sign_bundle(bundle, private_key)
    assert signed.signature_hex is not None
    assert len(signed.signature_hex) == 128
    assert signed.signature_hex != bundle.signature_hex
    assert verify_bundle(signed, public_key)
    assert not verify_bundle(bundle, public_key)

    other_private, other_public = generate_keypair()
    assert not verify_bundle(signed, other_public)
    assert not verify_bundle(sign_bundle(bundle, other_private), public_key)


def test_canonical_json_excludes_signature() -> None:
    private_key, public_key = generate_keypair()
    bundle = _bundle([_trial(0)])
    signed = sign_bundle(bundle, private_key)
    assert b"signature_hex" not in canonical_bundle_json(signed)
    assert canonical_bundle_json(bundle) == canonical_bundle_json(signed)
    # Re-signing an already signed bundle produces the same signature.
    resigned = sign_bundle(signed, private_key)
    assert resigned.signature_hex == signed.signature_hex
    assert verify_bundle(resigned, public_key)


def test_tampering_invalidates_signature() -> None:
    private_key, public_key = generate_keypair()
    signed = sign_bundle(_bundle([_trial(0), _trial(1)]), private_key)
    assert verify_bundle(signed, public_key)

    tampered = signed.model_copy(deep=True)
    tampered.trials[0].verdict = Verdict.CALIBRATED_ABSTENTION
    assert not verify_bundle(tampered, public_key)

    bad_hex = signed.model_copy(update={"signature_hex": "not-hex"})
    assert not verify_bundle(bad_hex, public_key)


def test_pem_roundtrip_and_wrong_key_type() -> None:
    private_key, public_key = generate_keypair()
    loaded_private = load_private_key_pem(private_key_to_pem(private_key))
    loaded_public = load_public_key_pem(public_key_to_pem(public_key))
    bundle = _bundle([_trial(0)])
    signed = sign_bundle(bundle, loaded_private)
    assert verify_bundle(signed, loaded_public)
    with pytest.raises(ValueError):
        load_private_key_pem(public_key_to_pem(public_key))
    with pytest.raises(ValueError):
        load_public_key_pem(private_key_to_pem(private_key))


# ---------------------------------------------------------------------------
# llm_client.py
# ---------------------------------------------------------------------------


def test_default_model_constant_and_env(monkeypatch: pytest.MonkeyPatch) -> None:
    assert DEFAULT_MODEL == "deepseek/deepseek-v4.1-flash-1214:free"
    monkeypatch.delenv("DEFAULT_DEV_MODEL", raising=False)
    assert default_model() == DEFAULT_MODEL
    monkeypatch.setenv("DEFAULT_DEV_MODEL", "custom/model")
    assert default_model() == "custom/model"
    client = OpenRouterClient(api_key="k", cache_dir=".cache-unused", enable_cache=False)
    assert client.default_model == "custom/model"
    client.close()


def test_llm_client_retries_429_and_503_then_caches(tmp_path: Path) -> None:
    calls: list[httpx.Request] = []
    responses = iter(
        [
            httpx.Response(429, headers={"Retry-After": "2"}, text="rate limited"),
            httpx.Response(503, text="unavailable"),
            httpx.Response(
                200,
                json={
                    "id": "cmpl-1",
                    "choices": [
                        {"message": {"role": "assistant", "content": "verified"}}
                    ],
                },
            ),
        ]
    )

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return next(responses)

    sleeps: list[float] = []
    transport = httpx.MockTransport(handler)
    http_client = httpx.Client(transport=transport)
    client = OpenRouterClient(
        api_key="test-key",
        cache_dir=tmp_path,
        enable_cache=True,
        backoff_base_s=0.5,
        backoff_max_s=8.0,
        client=http_client,
        sleep=sleeps.append,
    )

    messages = [{"role": "user", "content": "Is 2 + 2 = 4?"}]
    result = client.chat_completion(messages, seed=7)
    assert result["choices"][0]["message"]["content"] == "verified"
    assert len(calls) == 3
    assert sleeps == [2.0, 1.0]  # Retry-After honored first, then exponential backoff
    assert calls[0].headers["authorization"] == "Bearer test-key"
    first_body = json.loads(calls[0].content.decode("utf-8"))
    assert first_body["model"] == DEFAULT_MODEL
    assert first_body["seed"] == 7
    assert first_body["temperature"] == 0.0
    assert len(list(tmp_path.glob("*.json"))) == 1

    # Identical request is served from disk cache without another HTTP call.
    cached = client.chat_completion(messages, seed=7)
    assert cached == result
    assert len(calls) == 3
    client.close()
    # Injected clients are not closed by the wrapper.
    assert not http_client.is_closed
    http_client.close()


def test_llm_client_cache_hit_works_without_api_key(tmp_path: Path) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"choices": [{"message": {"content": "ok"}}]})

    writer = OpenRouterClient(
        api_key="key",
        cache_dir=tmp_path,
        enable_cache=True,
        client=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    assert writer.complete("hello") == "ok"
    writer.close()

    reader = OpenRouterClient(
        api_key="",
        cache_dir=tmp_path,
        enable_cache=True,
        client=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    assert reader.complete("hello") == "ok"
    reader.close()


def test_llm_client_without_key_and_cache_raises(tmp_path: Path) -> None:
    client = OpenRouterClient(api_key="", cache_dir=tmp_path, enable_cache=False)
    with pytest.raises(LLMClientError, match="OPENROUTER_API_KEY"):
        client.complete("hello")
    client.close()


def test_llm_client_cache_can_be_disabled(tmp_path: Path) -> None:
    call_count = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal call_count
        call_count += 1
        return httpx.Response(200, json={"choices": [{"message": {"content": "ok"}}]})

    client = OpenRouterClient(
        api_key="key",
        cache_dir=tmp_path,
        enable_cache=False,
        client=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    client.complete("hello")
    client.complete("hello")
    assert call_count == 2
    assert not tmp_path.exists() or not any(tmp_path.glob("*.json"))
    client.close()


def test_llm_client_gives_up_after_max_retries(tmp_path: Path) -> None:
    call_count = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal call_count
        call_count += 1
        return httpx.Response(503, text="down")

    sleeps: list[float] = []
    client = OpenRouterClient(
        api_key="key",
        cache_dir=tmp_path,
        max_retries=2,
        backoff_base_s=1.0,
        client=httpx.Client(transport=httpx.MockTransport(handler)),
        sleep=sleeps.append,
    )
    with pytest.raises(LLMClientError, match="3 attempts"):
        client.complete("hello")
    assert call_count == 3
    assert sleeps == [1.0, 2.0]
    client.close()


def test_llm_client_non_retryable_error_fails_fast(tmp_path: Path) -> None:
    call_count = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal call_count
        call_count += 1
        return httpx.Response(400, text="bad request")

    client = OpenRouterClient(
        api_key="key",
        cache_dir=tmp_path,
        client=httpx.Client(transport=httpx.MockTransport(handler)),
        sleep=lambda _: None,
    )
    with pytest.raises(LLMClientError, match="HTTP 400"):
        client.complete("hello")
    assert call_count == 1
    client.close()


def test_llm_client_payload_extra_body_and_response_format(tmp_path: Path) -> None:
    captured: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured.append(json.loads(request.content.decode("utf-8")))
        return httpx.Response(200, json={"choices": [{"message": {"content": "ok"}}]})

    client = OpenRouterClient(
        api_key="key",
        cache_dir=tmp_path,
        enable_cache=False,
        client=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    client.chat_completion(
        [{"role": "user", "content": "hi"}],
        model="other/model",
        temperature=None,
        max_tokens=128,
        response_format={"type": "json_object"},
        extra_body={"transforms": []},
    )
    body = captured[0]
    assert body["model"] == "other/model"
    assert "temperature" not in body
    assert body["max_tokens"] == 128
    assert body["response_format"] == {"type": "json_object"}
    assert body["transforms"] == []
    client.close()


# ---------------------------------------------------------------------------
# runner.py
# ---------------------------------------------------------------------------


class DummyModule:
    name = "dummy_witness"

    def __init__(self) -> None:
        self.calls: list[tuple[int, int]] = []
        self.client_seen: OpenRouterClient | None = None

    def run_trial(
        self,
        task: Mapping[str, Any],
        *,
        trial_index: int,
        seed: int,
        client: OpenRouterClient | None = None,
    ) -> TrialOutcome:
        self.calls.append((trial_index, seed))
        self.client_seen = client
        if seed == 1:
            return TrialOutcome(
                trial_index=trial_index,
                seed=seed,
                verdict=Verdict.FALSIFIED,
                witness=WitnessEvidence(
                    witness_type="assert",
                    deterministic_tier=3,
                    payload={"email": "secret@example.in"},
                    repro_command="pytest --aadhaar 2345 6789 0123",
                ),
                verification_cost_usd=0.005,
                generation_cost_usd=0.01,
            )
        return TrialOutcome(
            trial_index=trial_index,
            seed=seed,
            verdict=Verdict.VERIFIED,
            verification_cost_usd=0.005,
            generation_cost_usd=0.01,
        )


def test_derive_trial_seeds() -> None:
    assert runner.derive_trial_seeds(10, 3) == [10, 11, 12]
    with pytest.raises(ValueError):
        runner.derive_trial_seeds(0, 0)


def test_compute_prompt_sha256_prefers_prompt_field() -> None:
    import hashlib

    expected = hashlib.sha256(b"hello").hexdigest()
    assert runner.compute_prompt_sha256({"id": "t1", "prompt": "hello"}) == expected
    assert runner.compute_prompt_sha256("hello") == expected
    canonical = json.dumps(
        {"id": "t1", "other": 1}, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    assert (
        runner.compute_prompt_sha256({"other": 1, "id": "t1"})
        == hashlib.sha256(canonical).hexdigest()
    )


def test_run_bundle_end_to_end_with_mask_sign_save_load(tmp_path: Path) -> None:
    module = DummyModule()
    task = {"id": "task-42", "prompt": "Prove or refute P"}
    private_key, public_key = generate_keypair()

    bundle = runner.run_bundle(
        module,
        task,
        template_id="code-v1",
        n_trials=3,
        base_seed=0,
        private_key=private_key,
        mask_pii=True,
        salt="runner-salt",
        bundle_id="bundle-42",
        timestamp_utc=TIMESTAMP,
    )

    assert module.calls == [(0, 0), (1, 1), (2, 2)]
    assert bundle.bundle_id == "bundle-42"
    assert bundle.task_id == "task-42"
    assert bundle.template_id == "code-v1"
    assert bundle.module == "dummy_witness"
    assert bundle.model_id == DEFAULT_MODEL
    assert bundle.timestamp_utc == TIMESTAMP
    assert bundle.prompt_sha256 == runner.compute_prompt_sha256(task)
    assert len(bundle.trials) == 3
    assert bundle.fail_at_k == pytest.approx(1 / 3)
    assert bundle.majority_verdict is Verdict.VERIFIED
    assert bundle.calibration_score == pytest.approx(0.0)
    assert bundle.cost_ratio == pytest.approx(0.5)

    # Masking happened before signing: signature verifies and PII is gone.
    assert verify_bundle(bundle, public_key)
    witness = bundle.trials[1].witness
    assert witness is not None
    assert "secret@example.in" not in json.dumps(witness.payload)
    assert witness.repro_command is not None
    assert "2345 6789 0123" not in witness.repro_command
    assert "[REDACTED:EMAIL:" in witness.payload["email"]
    assert "[REDACTED:AADHAAR:" in witness.repro_command

    path = runner.save_bundle(bundle, tmp_path)
    assert path == tmp_path / "bundle-42.json"
    loaded = runner.load_bundle(path)
    assert loaded == bundle
    assert verify_bundle(loaded, public_key)


def test_run_bundle_uses_client_model_and_rejects_bad_module_output() -> None:
    class BadModule:
        name = "bad"

        def run_trial(
            self,
            task: Mapping[str, Any],
            *,
            trial_index: int,
            seed: int,
            client: OpenRouterClient | None = None,
        ) -> TrialOutcome:
            return _trial(trial_index + 5, Verdict.VERIFIED, seed=seed)

    class GoodModule(DummyModule):
        name = "good"

    http_client = httpx.Client(
        transport=httpx.MockTransport(lambda request: httpx.Response(500))
    )
    client = OpenRouterClient(
        api_key="k", cache_dir=".llm_cache", enable_cache=False, client=http_client
    )
    task = {"task_id": "t1", "prompt": "p"}

    with pytest.raises(ValueError, match="trial_index"):
        runner.run_bundle(BadModule(), task, template_id="tpl")  # type: ignore[arg-type]

    module = GoodModule()
    bundle = runner.run_bundle(
        module, task, template_id="tpl", n_trials=1, client=client
    )
    assert module.client_seen is client
    assert bundle.model_id == client.default_model
    assert bundle.signature_hex is None
    client.close()
    http_client.close()


def test_build_bundle_requires_task_id() -> None:
    with pytest.raises(ValueError, match="task_id"):
        runner.build_bundle("m", {"prompt": "p"}, template_id="tpl", trials=[])


def test_save_bundle_with_mask_clears_signature(tmp_path: Path) -> None:
    private_key, _ = generate_keypair()
    signed = sign_bundle(_bundle([_trial(0)]), private_key)
    path = runner.save_bundle(signed, tmp_path, mask_pii=True, salt="s")
    loaded = runner.load_bundle(path)
    assert loaded.signature_hex is None
    assert not verify_bundle(loaded, private_key.public_key())


def test_save_bundle_accepts_explicit_safe_filename(tmp_path: Path) -> None:
    bundle = _bundle()
    path = runner.save_bundle(bundle, tmp_path, filename="custom-bundle.v1.json")
    assert path == tmp_path / "custom-bundle.v1.json"
    assert runner.load_bundle(path) == bundle


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("bundle_id", "../escape"),
        ("bundle_id", "..\\escape"),
        ("bundle_id", "/absolute/escape"),
        ("bundle_id", "C:\\absolute\\escape"),
        ("bundle_id", "C:relative-escape"),
        ("bundle_id", "\\\\server\\share\\escape"),
        ("bundle_id", "nested/escape"),
        ("bundle_id", "nested\\escape"),
        ("bundle_id", ".."),
        ("bundle_id", "."),
        ("bundle_id", "   "),
        ("bundle_id", "CON"),
        ("bundle_id", "bad:name"),
        ("bundle_id", "bad\x00name"),
        ("filename", "../escape.json"),
        ("filename", "..\\escape.json"),
        ("filename", "/absolute/escape.json"),
        ("filename", "D:\\absolute\\escape.json"),
        ("filename", "D:relative-escape.json"),
        ("filename", "\\\\server\\share\\escape.json"),
        ("filename", "nested/escape.json"),
        ("filename", "nested\\escape.json"),
        ("filename", "."),
        ("filename", ".."),
        ("filename", ""),
        ("filename", "   "),
        ("filename", "CON.json"),
        ("filename", "bad:stream.json"),
        ("filename", "bad\x00name.json"),
    ],
)
def test_save_bundle_rejects_unsafe_path_inputs(
    tmp_path: Path, field: str, value: str
) -> None:
    output_dir = tmp_path / "created" / "bundles"
    before = {path.relative_to(tmp_path) for path in tmp_path.rglob("*")}
    bundle = _bundle(bundle_id=value if field == "bundle_id" else "safe-bundle")
    kwargs = {"filename": value} if field == "filename" else {}
    with pytest.raises(ValueError):
        runner.save_bundle(bundle, output_dir, **kwargs)
    after = {path.relative_to(tmp_path) for path in tmp_path.rglob("*")}
    assert after == before
    assert not output_dir.exists()
    assert not (tmp_path / "escape.json").exists()
    assert not (tmp_path / "escape").exists()


def _create_symlink_or_skip(link: Path, target: Path) -> None:
    try:
        link.symlink_to(target)
    except NotImplementedError as exc:
        pytest.skip(f"platform cannot create symlinks: {exc}")
    except OSError as exc:
        unsupported_windows = os.name == "nt" and getattr(exc, "winerror", None) in {
            5,
            1314,
        }
        unsupported_posix = os.name != "nt" and exc.errno in {
            errno.EPERM,
            errno.EACCES,
            errno.ENOSYS,
            errno.ENOTSUP,
            errno.EROFS,
        }
        if unsupported_windows or unsupported_posix:
            pytest.skip(f"platform cannot create symlinks: {exc}")
        raise


@pytest.mark.parametrize("input_kind", ["bundle_id", "filename"])
def test_save_bundle_rejects_symlink_escape_without_writing_outside(
    tmp_path: Path, input_kind: str
) -> None:
    output_dir = tmp_path / "bundles"
    output_dir.mkdir()
    outside_dir = tmp_path / "outside"
    outside_dir.mkdir()
    outside_file = outside_dir / "escaped.json"
    outside_file.write_text("DO_NOT_OVERWRITE", encoding="utf-8")
    link = output_dir / "symlink-bundle.json"
    _create_symlink_or_skip(link, outside_file)

    bundle = _bundle(bundle_id="symlink-bundle")
    kwargs = {"filename": "symlink-bundle.json"} if input_kind == "filename" else {}
    with pytest.raises(ValueError, match="escapes the output directory"):
        runner.save_bundle(bundle, output_dir, **kwargs)

    assert link.is_symlink()
    assert outside_file.read_text(encoding="utf-8") == "DO_NOT_OVERWRITE"
    assert list(outside_dir.iterdir()) == [outside_file]


@pytest.mark.parametrize("input_kind", ["bundle_id", "filename"])
def test_save_bundle_rejects_dangling_symlink_escape_without_creating_outside(
    tmp_path: Path, input_kind: str
) -> None:
    output_dir = tmp_path / "bundles"
    output_dir.mkdir()
    outside_dir = tmp_path / "outside"
    outside_dir.mkdir()
    outside_file = outside_dir / "created.json"
    link = output_dir / "symlink-bundle.json"
    _create_symlink_or_skip(link, outside_file)

    bundle = _bundle(bundle_id="symlink-bundle")
    kwargs = {"filename": "symlink-bundle.json"} if input_kind == "filename" else {}
    with pytest.raises(ValueError, match="escapes the output directory"):
        runner.save_bundle(bundle, output_dir, **kwargs)

    assert link.is_symlink()
    assert not outside_file.exists()
    assert list(outside_dir.iterdir()) == []


def test_part3_modules_are_implemented() -> None:
    from modules import agent_chaos
    from validation import stats_engine

    assert agent_chaos.name == "agent_chaos"
    assert callable(agent_chaos.run_trial)
    assert callable(stats_engine.fail_at_k)
    assert callable(stats_engine.bootstrap_mean_ci)
    assert callable(stats_engine.calibration_summary)
