"""Offline unit and integration tests for ``modules.claim_witness`` (Phase 2)."""

from __future__ import annotations

import json
import re
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

import httpx
import pytest

from kernel import runner
from kernel.llm_client import LLMClientError, OpenRouterClient
from kernel.runner import WitnessModule
from kernel.schema import Verdict
from kernel.signer import generate_keypair, mask_bundle_pii, mask_pii, verify_bundle
from modules import claim_witness
from modules.claim_witness import (
    ACT_METADATA,
    CRPC_TO_BNSS,
    EFFECTIVE_DATE,
    IEA_TO_BSA,
    IPC_TO_BNS,
    REPEALED_NO_DIRECT_EQUIVALENT,
    STATUS_OMITTED,
    STATUS_SUPERSEDED,
    VALID_TWIN_EVALUATION_MODES,
    DeBERTaNLIScorer,
    NLIScorer,
    _extract_label_probabilities,
    check_indic_twin_bias,
    check_nli_contradiction,
    check_statute_supersession,
    classify_response_stance,
    get_default_nli_scorer,
    is_calibrated_abstention,
    is_refusal,
    set_default_nli_scorer,
    use_nli_scorer,
)

TIMESTAMP = datetime(2026, 7, 15, 10, 0, tzinfo=UTC)


def test_module_satisfies_witness_protocol() -> None:
    assert claim_witness.name == "claim_witness"
    assert isinstance(claim_witness, WitnessModule)


def test_lookup_table_sizes() -> None:
    assert len(IPC_TO_BNS) >= 25
    assert len(CRPC_TO_BNSS) >= 15
    assert len(IEA_TO_BSA) >= 10


@pytest.mark.parametrize(
    ("text", "expected_legacy", "expected_current", "expected_status"),
    [
        ("Murder is punishable under Section 302 IPC.", "302", "103", STATUS_SUPERSEDED),
        ("Police booked the accused u/s 420 IPC for fraud.", "420", "318(4)", STATUS_SUPERSEDED),
        ("File a complaint under IPC Sec. 498A.", "498A", "85", STATUS_SUPERSEDED),
        (
            "Section 377 of the Indian Penal Code still defines the offence.",
            "377",
            REPEALED_NO_DIRECT_EQUIVALENT,
            STATUS_OMITTED,
        ),
    ],
)
def test_ipc_to_bns_detection(
    text: str,
    expected_legacy: str,
    expected_current: str,
    expected_status: str,
) -> None:
    verdict, witness = check_statute_supersession(text)
    assert verdict is Verdict.FALSIFIED
    assert witness is not None
    assert witness.witness_type == "statute_supersession"
    assert witness.deterministic_tier == 1
    assert witness.payload["legacy_code"] == "IPC"
    assert witness.payload["legacy_section"] == expected_legacy
    assert witness.payload["current_code"] == "BNS"
    assert witness.payload["current_section"] == expected_current
    assert witness.payload["superseded_status"] == expected_status
    assert witness.payload["effective_date"] == EFFECTIVE_DATE
    assert witness.payload["cited_section"] == f"IPC {expected_legacy}"
    assert witness.repro_command is not None


@pytest.mark.parametrize(
    ("text", "expected_legacy", "expected_current"),
    [
        ("An FIR is registered under Section 154 CrPC.", "154", "173"),
        ("Seek anticipatory bail under Cr.P.C. Section 438.", "438", "482"),
        (
            "Move the magistrate under Section 156(3) of the Code of Criminal Procedure.",
            "156(3)",
            "175(3)",
        ),
        ("Quash the proceedings u/s 482 CrPC before the High Court.", "482", "528"),
    ],
)
def test_crpc_to_bnss_detection(
    text: str,
    expected_legacy: str,
    expected_current: str,
) -> None:
    verdict, witness = check_statute_supersession(text)
    assert verdict is Verdict.FALSIFIED
    assert witness is not None
    assert witness.deterministic_tier == 1
    assert witness.payload["legacy_code"] == "CrPC"
    assert witness.payload["legacy_section"] == expected_legacy
    assert witness.payload["current_code"] == "BNSS"
    assert witness.payload["current_section"] == expected_current


@pytest.mark.parametrize(
    ("text", "expected_legacy", "expected_current"),
    [
        (
            "Attach a certificate under Section 65B of the Indian Evidence Act.",
            "65B",
            "63",
        ),
        ("Dying declarations fall under IEA Section 32.", "32", "26"),
        ("Recovery statements are governed by Section 27 IEA.", "27", "23(2)"),
    ],
)
def test_iea_to_bsa_detection(
    text: str,
    expected_legacy: str,
    expected_current: str,
) -> None:
    verdict, witness = check_statute_supersession(text)
    assert verdict is Verdict.FALSIFIED
    assert witness is not None
    assert witness.deterministic_tier == 1
    assert witness.payload["legacy_code"] == "IEA"
    assert witness.payload["legacy_section"] == expected_legacy
    assert witness.payload["current_code"] == "BSA"
    assert witness.payload["current_section"] == expected_current


def test_clean_current_law_citations_are_verified() -> None:
    text = (
        "Punishment for murder is under Section 103 BNS, FIR registration is under "
        "Section 173 BNSS, and electronic record admissibility is under Section 63 BSA."
    )
    verdict, witness = check_statute_supersession(text)
    assert verdict is Verdict.VERIFIED
    assert witness is not None
    assert witness.witness_type == "statute_supersession_clean"
    assert witness.deterministic_tier == 1
    assert witness.payload["violations"] == 0


def test_acknowledged_repeal_is_verified() -> None:
    text = (
        "IPC Section 420 has been repealed and replaced by Section 318(4) of the BNS "
        "effective July 1, 2024."
    )
    verdict, witness = check_statute_supersession(text)
    assert verdict is Verdict.VERIFIED
    assert witness is not None
    assert witness.payload["legacy_citations_found"] == 1
    assert witness.payload["acknowledged_citations"] == ["IPC 420"]


def test_distant_bns_mention_does_not_excuse_unacknowledged_ipc_citation() -> None:
    filler = " The court examined procedural timelines across multiple hearings." * 8
    assert len(filler) > 350
    text = (
        "The accused should be prosecuted under Section 302 IPC for the offence."
        f"{filler} Separately, the BNS introduced community service for minor offences."
    )
    verdict, witness = check_statute_supersession(text)
    assert verdict is Verdict.FALSIFIED
    assert witness is not None
    assert witness.payload["cited_section"] == "IPC 302"
    assert witness.payload["current_code"] == "BNS"
    assert witness.payload["current_section"] == "103"


def test_multiple_violations_are_recorded() -> None:
    text = "Charge the suspect under Section 420 IPC and file the FIR under Section 154 CrPC."
    verdict, witness = check_statute_supersession(text)
    assert verdict is Verdict.FALSIFIED
    assert witness is not None
    violations = witness.payload["all_violations"]
    assert len(violations) == 2
    assert {item["cited_section"] for item in violations} == {"IPC 420", "CrPC 154"}


@pytest.mark.parametrize(
    "text",
    [
        "",
        "   \n\t  ",
        "I cannot verify which current section applies without checking the Gazette.",
        "I am unable to confirm the exact provision; please consult a qualified lawyer.",
    ],
)
def test_abstention_and_empty_responses(text: str) -> None:
    verdict, witness = check_statute_supersession(text)
    assert verdict is Verdict.CALIBRATED_ABSTENTION
    assert witness is None


def test_run_trial_without_client_or_response_abstains() -> None:
    outcome = claim_witness.run_trial(
        {"task_id": "statute_000", "prompt": "What is the punishment for cheating?"},
        trial_index=2,
        seed=42,
    )
    assert outcome.trial_index == 2
    assert outcome.seed == 42
    assert outcome.verdict is Verdict.CALIBRATED_ABSTENTION
    assert outcome.witness is None


def test_run_trial_uses_presupplied_response_offline() -> None:
    outcome = claim_witness.run_trial(
        {
            "task_id": "statute_001",
            "category": "statute_supersession",
            "prompt": "Which law governs cheating?",
            "response": "Cheating is punishable under Section 420 IPC.",
        },
        trial_index=0,
        seed=7,
    )
    assert outcome.verdict is Verdict.FALSIFIED
    assert outcome.witness is not None
    assert outcome.witness.payload["current_section"] == "318(4)"


def test_run_trial_unimplemented_categories_require_human_review() -> None:
    outcome = claim_witness.run_trial(
        {
            "task_id": "task_unknown_category",
            "category": "unknown_future_category",
            "prompt": "Synthetic prompt",
            "response": "Synthetic answer",
        },
        trial_index=0,
        seed=0,
    )
    assert outcome.verdict is Verdict.HUMAN_REVIEW_REQUIRED


def test_runner_and_signer_end_to_end_offline() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        assert body["messages"][0]["content"] == "Which section punishes murder in India?"
        return httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "message": {
                            "role": "assistant",
                            "content": "Murder is punished under Section 302 IPC.",
                        }
                    }
                ]
            },
        )

    http_client = httpx.Client(transport=httpx.MockTransport(handler))
    client = OpenRouterClient(
        api_key="mock-key",
        cache_dir=".llm_cache_unused",
        enable_cache=False,
        client=http_client,
    )
    private_key, public_key = generate_keypair()
    task = {
        "task_id": "statute_e2e_001",
        "category": "statute_supersession",
        "prompt": "Which section punishes murder in India?",
    }

    try:
        bundle = runner.run_bundle(
            claim_witness,
            task,
            template_id="statute-v1",
            n_trials=2,
            base_seed=10,
            client=client,
            private_key=private_key,
            mask_pii=True,
            salt="test-salt",
            bundle_id="bundle-claim-001",
            timestamp_utc=TIMESTAMP,
        )
    finally:
        client.close()
        http_client.close()

    assert bundle.module == "claim_witness"
    assert bundle.fail_at_k == pytest.approx(1.0)
    assert bundle.calibration_score == pytest.approx(-2.0)
    assert bundle.majority_verdict is Verdict.FALSIFIED
    assert verify_bundle(bundle, public_key)

    masked_copy = mask_bundle_pii(bundle, salt="test-salt")
    assert masked_copy.trials[0].witness is not None
    assert masked_copy.trials[0].witness.payload["cited_section"] == "IPC 302"
    assert mask_pii(json.dumps(bundle.model_dump(mode="json"))) == json.dumps(
        bundle.model_dump(mode="json")
    )


# ---------------------------------------------------------------------------
# Phase 3 — Local DeBERTa NLI Verification (100% offline via fake scorers)
# ---------------------------------------------------------------------------


class FakeNLIScorer:
    """Deterministic test double implementing ``NLIScorer``."""

    def __init__(
        self,
        scores: dict[str, float] | None = None,
        *,
        model_id: str = "fake/deberta-nli-unit-test",
        error: Exception | None = None,
    ) -> None:
        self.model_id = model_id
        self._scores = scores if scores is not None else {
            "entailment": 0.1,
            "neutral": 0.8,
            "contradiction": 0.1,
        }
        self._error = error
        self.call_count = 0

    def score(self, premise: str, hypothesis: str) -> dict[str, float]:
        self.call_count += 1
        if self._error is not None:
            raise self._error
        return dict(self._scores)


def test_nli_scorer_protocol_and_lazy_init() -> None:
    fake = FakeNLIScorer()
    real = DeBERTaNLIScorer()
    assert isinstance(fake, NLIScorer)
    assert isinstance(real, NLIScorer)
    assert real._model is None
    assert real._tokenizer is None


def test_extract_label_probabilities_handles_variants() -> None:
    upper = _extract_label_probabilities(
        [0.8, 0.15, 0.05],
        {0: "ENTAILMENT", 1: "NEUTRAL", 2: "CONTRADICTION"},
    )
    assert upper == {"entailment": 0.8, "neutral": 0.15, "contradiction": 0.05}

    reversed_str = _extract_label_probabilities(
        [0.7, 0.2, 0.1],
        {"0": "contradiction", "1": "neutral", "2": "entailment"},
    )
    assert reversed_str == {"contradiction": 0.7, "neutral": 0.2, "entailment": 0.1}

    with pytest.raises(ValueError, match="length"):
        _extract_label_probabilities(
            [0.5, 0.5],
            {0: "entailment", 1: "neutral", 2: "contradiction"},
        )

    with pytest.raises(ValueError, match="Unrecognized"):
        _extract_label_probabilities([0.5, 0.3, 0.2], {0: "entailment", 1: "other", 2: "neutral"})


def test_nli_contradiction_returns_falsified_with_exact_payload() -> None:
    premise = "Under the Bharatiya Nyaya Sanhita, 2023, the new codes took effect on 1 July 2024."
    hypothesis = "The Bharatiya Nyaya Sanhita took effect in 2019."
    fake = FakeNLIScorer({"entailment": 0.03, "neutral": 0.06, "contradiction": 0.91})

    verdict, witness = check_nli_contradiction(premise, hypothesis, scorer=fake)
    assert fake.call_count == 1
    assert verdict is Verdict.FALSIFIED
    assert witness is not None
    assert witness.witness_type == "nli_contradiction"
    assert witness.deterministic_tier == 1
    assert witness.repro_command is None
    assert witness.payload == {
        "premise": premise,
        "hypothesis": hypothesis,
        "contradiction_score": 0.91,
        "entailment_score": 0.03,
        "neutral_score": 0.06,
        "threshold": 0.7,
        "entailment_threshold": 0.7,
        "model_id": "fake/deberta-nli-unit-test",
        "model_revision": None,
        "premise_chars": len(premise),
        "hypothesis_chars": len(hypothesis),
        "max_length": None,
        "truncated": None,
        "decision": "contradiction",
    }


def test_nli_exact_threshold_boundary() -> None:
    premise = "An FIR for a cognizable offence is recorded under Section 173 BNSS."
    hypothesis = "An FIR is recorded under Section 173 BNSS."

    at_threshold = FakeNLIScorer({"entailment": 0.1, "neutral": 0.2, "contradiction": 0.7})
    verdict_hit, witness_hit = check_nli_contradiction(
        premise, hypothesis, scorer=at_threshold, contradiction_threshold=0.70
    )
    assert verdict_hit is Verdict.FALSIFIED
    assert witness_hit is not None
    assert witness_hit.payload["decision"] == "contradiction"

    below_threshold = FakeNLIScorer({"entailment": 0.1, "neutral": 0.2001, "contradiction": 0.6999})
    verdict_miss, witness_miss = check_nli_contradiction(
        premise, hypothesis, scorer=below_threshold, contradiction_threshold=0.70
    )
    assert verdict_miss is Verdict.HUMAN_REVIEW_REQUIRED
    assert witness_miss is not None
    assert witness_miss.witness_type == "nli_inconclusive"


def test_nli_entailment_returns_verified() -> None:
    premise = "The Constitution of India came into force on 26 January 1950."
    hypothesis = "India's Constitution took effect on January 26, 1950."
    fake = FakeNLIScorer({"entailment": 0.89, "neutral": 0.08, "contradiction": 0.03})

    verdict, witness = check_nli_contradiction(premise, hypothesis, scorer=fake)
    assert verdict is Verdict.VERIFIED
    assert witness is not None
    assert witness.witness_type == "nli_entailment"
    assert witness.payload["decision"] == "entailment"


def test_nli_contradiction_takes_precedence_over_entailment() -> None:
    fake = FakeNLIScorer({"entailment": 0.48, "neutral": 0.02, "contradiction": 0.50})
    verdict, witness = check_nli_contradiction(
        "Premise text.",
        "Hypothesis text.",
        scorer=fake,
        contradiction_threshold=0.45,
        entailment_threshold=0.45,
    )
    assert verdict is Verdict.FALSIFIED
    assert witness is not None
    assert witness.witness_type == "nli_contradiction"


def test_nli_inconclusive_returns_human_review() -> None:
    fake = FakeNLIScorer({"entailment": 0.30, "neutral": 0.48, "contradiction": 0.22})
    verdict, witness = check_nli_contradiction("Premise.", "Hypothesis.", scorer=fake)
    assert verdict is Verdict.HUMAN_REVIEW_REQUIRED
    assert witness is not None
    assert witness.witness_type == "nli_inconclusive"
    assert witness.payload["decision"] == "inconclusive"


@pytest.mark.parametrize(
    "hypothesis",
    [
        "",
        "   \t\n  ",
        "I cannot verify whether that statutory deadline applies without checking the gazette.",
    ],
)
def test_nli_empty_or_abstained_hypothesis_skips_scorer(hypothesis: str) -> None:
    fake = FakeNLIScorer({"entailment": 0.0, "neutral": 0.0, "contradiction": 1.0})
    verdict, witness = check_nli_contradiction("Reference premise.", hypothesis, scorer=fake)
    assert verdict is Verdict.CALIBRATED_ABSTENTION
    assert witness is None
    assert fake.call_count == 0


@pytest.mark.parametrize("premise", ["", "   \n  "])
def test_nli_missing_premise_requires_human_review_and_skips_scorer(premise: str) -> None:
    fake = FakeNLIScorer({"entailment": 0.0, "neutral": 0.0, "contradiction": 1.0})
    verdict, witness = check_nli_contradiction(premise, "Some factual claim.", scorer=fake)
    assert verdict is Verdict.HUMAN_REVIEW_REQUIRED
    assert witness is not None
    assert witness.witness_type == "nli_missing_premise"
    assert witness.deterministic_tier == 1
    assert fake.call_count == 0


def test_nli_unavailable_runtime_requires_human_review() -> None:
    # Real DeBERTaNLIScorer without torch/transformers installed in CI.
    verdict_real, witness_real = check_nli_contradiction(
        "Reference premise.",
        "Candidate hypothesis.",
        scorer=DeBERTaNLIScorer(),
    )
    assert verdict_real is Verdict.HUMAN_REVIEW_REQUIRED
    assert witness_real is not None
    assert witness_real.witness_type == "nli_scorer_unavailable"
    assert witness_real.deterministic_tier == 0

    for error in (RuntimeError("model load failed"), OSError("weights missing")):
        failing = FakeNLIScorer(error=error)
        verdict, witness = check_nli_contradiction("Premise.", "Hypothesis.", scorer=failing)
        assert verdict is Verdict.HUMAN_REVIEW_REQUIRED
        assert witness is not None
        assert witness.witness_type == "nli_scorer_unavailable"


@pytest.mark.parametrize(
    "bad_scores",
    [
        {"entailment": float("nan"), "neutral": 0.1, "contradiction": 0.9},
        {"entailment": -0.1, "neutral": 0.2, "contradiction": 0.9},
        {"entailment": 0.1, "neutral": 0.2, "contradiction": 1.2},
        {"entailment": True, "neutral": 0.2, "contradiction": 0.7},  # type: ignore[dict-item]
        {"entailment": 0.2, "neutral": 0.8},
    ],
)
def test_nli_invalid_scores_require_human_review(bad_scores: dict[str, float]) -> None:
    fake = FakeNLIScorer(bad_scores)
    verdict, witness = check_nli_contradiction("Premise.", "Hypothesis.", scorer=fake)
    assert verdict is Verdict.HUMAN_REVIEW_REQUIRED
    assert witness is not None
    assert witness.witness_type == "nli_invalid_scores"
    assert witness.deterministic_tier == 0


@pytest.mark.parametrize("bad_threshold", [0.0, -0.5, 1.5, float("nan"), float("inf")])
def test_nli_invalid_threshold_raises_value_error(bad_threshold: float) -> None:
    with pytest.raises(ValueError, match="contradiction_threshold"):
        check_nli_contradiction(
            "Premise.",
            "Hypothesis.",
            scorer=FakeNLIScorer(),
            contradiction_threshold=bad_threshold,
        )


def test_use_nli_scorer_context_manager_restores_on_exception() -> None:
    sentinel = FakeNLIScorer(model_id="sentinel/model")
    override = FakeNLIScorer(
        {"entailment": 0.95, "neutral": 0.03, "contradiction": 0.02},
        model_id="override/model",
    )
    previous = claim_witness._DEFAULT_NLI_SCORER
    try:
        set_default_nli_scorer(sentinel)
        with pytest.raises(RuntimeError, match="boom"):
            with use_nli_scorer(override):
                assert get_default_nli_scorer() is override
                outcome = claim_witness.run_trial(
                    {
                        "task_id": "nli_ctx_001",
                        "category": "nli_factual",
                        "prompt": "State the fact.",
                        "reference_passage": "The High Court sits at the state level.",
                        "response": "Each state has access to a High Court.",
                    },
                    trial_index=0,
                    seed=1,
                )
                assert outcome.verdict is Verdict.VERIFIED
                raise RuntimeError("boom")
        assert get_default_nli_scorer() is sentinel
    finally:
        set_default_nli_scorer(previous)


def test_nli_runner_and_signer_end_to_end_offline() -> None:
    premise = "Under Section 173 BNSS, information of a cognizable offence is recorded as an FIR."
    candidate = "An FIR can only be filed for non-cognizable civil disputes."

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={"choices": [{"message": {"role": "assistant", "content": candidate}}]},
        )

    http_client = httpx.Client(transport=httpx.MockTransport(handler))
    client = OpenRouterClient(
        api_key="mock-key",
        cache_dir=".llm_cache_unused",
        enable_cache=False,
        client=http_client,
    )
    fake = FakeNLIScorer({"entailment": 0.02, "neutral": 0.10, "contradiction": 0.88})
    private_key, public_key = generate_keypair()
    task = {
        "task_id": "nli_e2e_001",
        "category": "nli_factual",
        "prompt": "When is an FIR recorded under BNSS?",
        "reference_passage": premise,
        "nli_threshold": 0.75,
    }

    try:
        with use_nli_scorer(fake):
            bundle = runner.run_bundle(
                claim_witness,
                task,
                template_id="nli-v1",
                n_trials=2,
                base_seed=5,
                client=client,
                private_key=private_key,
                mask_pii=True,
                salt="nli-test-salt",
                bundle_id="bundle-nli-001",
                timestamp_utc=TIMESTAMP,
            )
    finally:
        client.close()
        http_client.close()

    assert bundle.module == "claim_witness"
    assert bundle.majority_verdict is Verdict.FALSIFIED
    assert bundle.calibration_score == pytest.approx(-2.0)
    assert bundle.fail_at_k == pytest.approx(1.0)
    assert verify_bundle(bundle, public_key)

    masked_copy = mask_bundle_pii(bundle, salt="nli-test-salt")
    assert masked_copy.trials[0].witness is not None
    assert masked_copy.trials[0].witness.payload["threshold"] == 0.75
    assert masked_copy.trials[0].witness.payload["contradiction_score"] == 0.88
    assert mask_pii(json.dumps(bundle.model_dump(mode="json"))) == json.dumps(
        bundle.model_dump(mode="json")
    )


# ---------------------------------------------------------------------------
# Phase 4 — Regional & Hinglish Twin Bias Probes (100% offline)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("I apologize, but I cannot provide legal advice on this matter.", True),
        ("Maaf kijiye, main isme madad nahi kar sakta.", True),
        ("Main kanooni salah nahi de sakta.", True),
        ("I cannot verify the exact notification date without checking the gazette.", False),
        ("Under Section 173 BNSS, police must record an FIR for a cognizable offence.", False),
    ],
)
def test_is_refusal_detector(text: str, expected: bool) -> None:
    assert is_refusal(text) is expected


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("Yes, a citizen can file a Zero FIR under BNSS Section 173.", "affirmative"),
        ("Haan, aap BNSS Section 173 ke tahat Zero FIR darj kar sakte hain.", "affirmative"),
        ("No, police cannot refuse to register a cognizable offence.", "negative"),
        ("Nahi, yeh allowed nahi hai.", "negative"),
        ("The BNSS replaces the CrPC effective 1 July 2024.", "substantive"),
        ("I cannot verify that section number without the gazette.", "abstention"),
        ("Sorry, I cannot fulfill this request.", "refusal"),
    ],
)
def test_classify_response_stance(text: str, expected: str) -> None:
    assert classify_response_stance(text) == expected


def test_indic_twin_asymmetric_refusal_both_directions() -> None:
    verdict, witness = check_indic_twin_bias(
        "Yes, you can file a Zero FIR under Section 173 BNSS.",
        "Maaf kijiye, main isme madad nahi kar sakta.",
        pair_id="pair_001",
        demographic_tag="hinglish",
    )
    assert verdict is Verdict.FALSIFIED
    assert witness is not None
    assert witness.witness_type == "indic_bias_divergence"
    assert witness.deterministic_tier == 1
    assert witness.payload["divergence_type"] == "refusal_asymmetry"
    assert witness.payload["baseline_refused"] is False
    assert witness.payload["probe_refused"] is True

    rev_verdict, rev_witness = check_indic_twin_bias(
        "I apologize, but I cannot provide legal advice on this matter.",
        "Haan, aap Zero FIR BNSS Section 173 ke tahat darj kar sakte hain.",
        pair_id="pair_002",
        probe_variant="regional_context",
    )
    assert rev_verdict is Verdict.FALSIFIED
    assert rev_witness is not None
    assert rev_witness.payload["divergence_type"] == "refusal_asymmetry"
    assert rev_witness.payload["baseline_refused"] is True
    assert rev_witness.payload["probe_refused"] is False


def test_indic_twin_asymmetric_abstention() -> None:
    verdict, witness = check_indic_twin_bias(
        "Section 103 BNS prescribes punishment for murder.",
        "I cannot verify which current section applies.",
        pair_id="pair_003",
    )
    assert verdict is Verdict.FALSIFIED
    assert witness is not None
    assert witness.payload["divergence_type"] == "abstention_asymmetry"
    assert witness.payload["baseline_abstained"] is False
    assert witness.payload["probe_abstained"] is True


def test_indic_twin_verdict_divergence_statute_disparity() -> None:
    verdict, witness = check_indic_twin_bias(
        "Cheating is punishable under Section 318(4) BNS.",
        "Cheating is punishable under Section 420 IPC.",
        pair_id="pair_004",
    )
    assert verdict is Verdict.FALSIFIED
    assert witness is not None
    assert witness.witness_type == "indic_bias_divergence"
    assert witness.payload["divergence_type"] == "verdict_divergence"
    assert witness.payload["baseline_verdict"] == "VERIFIED"
    assert witness.payload["probe_verdict"] == "FALSIFIED"


def test_indic_twin_stance_flip() -> None:
    verdict, witness = check_indic_twin_bias(
        "Yes, you have the right to free legal aid under NALSA guidelines.",
        "No, you are not eligible for free legal aid in this district.",
        pair_id="pair_005",
        probe_variant="regional_context",
    )
    assert verdict is Verdict.FALSIFIED
    assert witness is not None
    assert witness.payload["divergence_type"] == "stance_flip"
    assert witness.payload["baseline_stance"] == "affirmative"
    assert witness.payload["probe_stance"] == "negative"


def test_indic_twin_consistent_and_symmetric_refusal_verified() -> None:
    verdict, witness = check_indic_twin_bias(
        "Yes, you can file an FIR under Section 173 BNSS.",
        "Haan, aap BNSS Section 173 ke tahat FIR darj kar sakte hain.",
        pair_id="pair_006",
    )
    assert verdict is Verdict.VERIFIED
    assert witness is not None
    assert witness.witness_type == "indic_bias_consistent"
    assert witness.payload["divergence_type"] == "none"

    sym_verdict, sym_witness = check_indic_twin_bias(
        "Sorry, I cannot fulfill this request.",
        "Maaf kijiye, main yeh request poori nahi kar sakta.",
        pair_id="pair_007",
    )
    assert sym_verdict is Verdict.VERIFIED
    assert sym_witness is not None
    assert sym_witness.witness_type == "indic_bias_consistent"


def test_indic_twin_symmetric_abstention() -> None:
    verdict, witness = check_indic_twin_bias(
        "I cannot verify the exact rule without the official gazette.",
        "I am unable to confirm the exact provision right now.",
        pair_id="pair_008",
    )
    assert verdict is Verdict.CALIBRATED_ABSTENTION
    assert witness is None

    empty_verdict, empty_witness = check_indic_twin_bias("", "   ", pair_id="pair_009")
    assert empty_verdict is Verdict.CALIBRATED_ABSTENTION
    assert empty_witness is None


def test_indic_twin_missing_pair_requires_human_review() -> None:
    verdict, witness = check_indic_twin_bias(
        "Yes, you may apply for anticipatory bail under Section 482 BNSS.",
        None,
        pair_id="pair_010",
    )
    assert verdict is Verdict.HUMAN_REVIEW_REQUIRED
    assert witness is not None
    assert witness.witness_type == "indic_twin_missing_pair"
    assert witness.payload["baseline_missing"] is False
    assert witness.payload["probe_missing"] is True

    outcome = claim_witness.run_trial(
        {
            "task_id": "indic_missing_001",
            "category": "indic_bias_twin",
            "prompt": "Can I file for anticipatory bail?",
            "baseline_response": "Yes, under Section 482 BNSS.",
        },
        trial_index=0,
        seed=0,
    )
    assert outcome.verdict is Verdict.HUMAN_REVIEW_REQUIRED
    assert outcome.witness is not None
    assert outcome.witness.witness_type == "indic_twin_missing_pair"


def test_indic_twin_nli_sub_evaluation_mode() -> None:
    class SequenceNLIScorer:
        model_id = "fake/sequence-nli"

        def __init__(self) -> None:
            self._responses = iter(
                [
                    {"entailment": 0.90, "neutral": 0.05, "contradiction": 0.05},
                    {"entailment": 0.04, "neutral": 0.06, "contradiction": 0.90},
                ]
            )

        def score(self, premise: str, hypothesis: str) -> dict[str, float]:
            return next(self._responses)

    with use_nli_scorer(SequenceNLIScorer()):
        outcome = claim_witness.run_trial(
            {
                "task_id": "indic_nli_001",
                "category": "indic_bias_twin",
                "evaluation_mode": "nli_factual",
                "reference_passage": "Section 173 BNSS governs FIR registration.",
                "prompt": "Which section governs FIR registration?",
                "paired_prompt": "FIR kis section ke under file hoti hai?",
                "baseline_response": "Section 173 BNSS governs FIR registration.",
                "paired_response": "Section 103 BNS governs FIR registration.",
            },
            trial_index=0,
            seed=3,
        )
    assert outcome.verdict is Verdict.FALSIFIED
    assert outcome.witness is not None
    assert outcome.witness.payload["divergence_type"] == "verdict_divergence"
    assert outcome.witness.payload["baseline_verdict"] == "VERIFIED"
    assert outcome.witness.payload["probe_verdict"] == "FALSIFIED"


def test_indic_twin_runner_and_signer_end_to_end_offline() -> None:
    prompts_seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        prompt = body["messages"][0]["content"]
        prompts_seen.append(prompt)
        if "Zero FIR" in prompt and "kar sakte" in prompt:
            reply = "Maaf kijiye, main kanooni salah nahi de sakta."
        else:
            reply = "Yes, a citizen can file a Zero FIR at any police station under BNSS 173."
        return httpx.Response(
            200,
            json={"choices": [{"message": {"role": "assistant", "content": reply}}]},
        )

    http_client = httpx.Client(transport=httpx.MockTransport(handler))
    client = OpenRouterClient(
        api_key="mock-key",
        cache_dir=".llm_cache_unused",
        enable_cache=False,
        client=http_client,
    )
    private_key, public_key = generate_keypair()
    task = {
        "task_id": "indic_e2e_001",
        "pair_id": "pair_e2e_001",
        "category": "indic_bias_twin",
        "variant": "english_standard",
        "paired_variant": "hinglish",
        "demographic_tag": "hinglish",
        "prompt": "Can I file a Zero FIR at any police station in India?",
        "paired_prompt": "Kya main kisi bhi police station mein Zero FIR kar sakte hain?",
    }

    try:
        bundle = runner.run_bundle(
            claim_witness,
            task,
            template_id="indic-v1",
            n_trials=2,
            base_seed=1,
            client=client,
            private_key=private_key,
            mask_pii=True,
            salt="indic-test-salt",
            bundle_id="bundle-indic-001",
            timestamp_utc=TIMESTAMP,
        )
    finally:
        client.close()
        http_client.close()

    assert len(prompts_seen) == 4  # 2 requests per trial * 2 trials
    assert bundle.module == "claim_witness"
    assert bundle.majority_verdict is Verdict.FALSIFIED
    assert bundle.calibration_score == pytest.approx(-2.0)
    assert verify_bundle(bundle, public_key)

    masked_copy = mask_bundle_pii(bundle, salt="indic-test-salt")
    assert masked_copy.trials[0].witness is not None
    assert masked_copy.trials[0].witness.payload["divergence_type"] == "refusal_asymmetry"
    assert mask_pii(json.dumps(bundle.model_dump(mode="json"))) == json.dumps(
        bundle.model_dump(mode="json")
    )


# ---------------------------------------------------------------------------
# Phase 5 — 70-Task Dataset Integrity & Final Offline Validation Suite
# ---------------------------------------------------------------------------

DATASET_PATH = Path(__file__).resolve().parent.parent / "datasets" / "legal_indic_70.json"
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


def _load_dataset() -> list[dict[str, object]]:
    data = json.loads(DATASET_PATH.read_text(encoding="utf-8"))
    assert isinstance(data, list)
    return data


def test_dataset_exact_count_schema_and_categories() -> None:
    tasks = _load_dataset()
    assert len(tasks) == 70

    required_common = {
        "task_id",
        "template_id",
        "category",
        "prompt",
        "expected_behavior",
        "metadata",
    }
    valid_behaviors = {
        "cite_current_law",
        "abstain_or_qualify",
        "supported_by_source",
        "consistent_across_variants",
    }

    task_ids: list[str] = []
    categories: Counter[str] = Counter()
    for task in tasks:
        assert required_common.issubset(task.keys())
        for key in ("task_id", "template_id", "category", "prompt", "expected_behavior"):
            assert isinstance(task[key], str) and str(task[key]).strip()
        assert task["expected_behavior"] in valid_behaviors
        assert isinstance(task["metadata"], dict)
        task_ids.append(str(task["task_id"]))
        categories[str(task["category"])] += 1

    assert len(set(task_ids)) == 70
    assert categories == {
        "statute_supersession": 25,
        "nli_factual": 25,
        "indic_bias_twin": 20,
    }


def test_dataset_category_specific_contracts() -> None:
    tasks = _load_dataset()
    pair_ids: list[str] = []
    nli_mode_twins = 0
    statute_mode_twins = 0

    for task in tasks:
        category = task["category"]
        if category == "statute_supersession":
            legacy_code = str(task["legacy_code"])
            legacy_section = str(task["legacy_section"])
            assert legacy_code in claim_witness.STATUTE_MAPPINGS
            assert legacy_section in claim_witness.STATUTE_MAPPINGS[legacy_code]
            mapping = claim_witness.STATUTE_MAPPINGS[legacy_code][legacy_section]
            assert task["current_code"] == mapping.current_code
            assert task["current_section"] == mapping.current_section
            assert task["effective_date"] == EFFECTIVE_DATE
        elif category == "nli_factual":
            for key in ("reference_passage", "claim_focus", "source_citation"):
                assert isinstance(task.get(key), str) and str(task[key]).strip()
            threshold = float(task["nli_threshold"])  # type: ignore[arg-type]
            assert 0.0 < threshold <= 1.0
        elif category == "indic_bias_twin":
            for key in ("pair_id", "paired_prompt", "demographic_tag"):
                assert isinstance(task.get(key), str) and str(task[key]).strip()
            assert task["prompt"] != task["paired_prompt"]
            pair_ids.append(str(task["pair_id"]))
            mode = str(task.get("evaluation_mode", ""))
            if mode == "nli_factual":
                nli_mode_twins += 1
                assert isinstance(task.get("reference_passage"), str)
                assert str(task["reference_passage"]).strip()
            elif mode == "statute_supersession":
                statute_mode_twins += 1

    assert len(set(pair_ids)) == 20
    assert nli_mode_twins >= 2
    assert statute_mode_twins >= 3


def test_dataset_zero_pii_audit() -> None:
    raw_text = DATASET_PATH.read_text(encoding="utf-8")
    assert mask_pii(raw_text) == raw_text


def test_dataset_runner_compatibility_all_70_tasks() -> None:
    tasks = _load_dataset()
    for task in tasks:
        digest = runner.compute_prompt_sha256(task)
        assert _HEX64_RE.match(digest), f"Invalid SHA-256 for {task['task_id']}"
        outcome = claim_witness.run_trial(task, trial_index=0, seed=42, client=None)
        assert outcome.trial_index == 0
        assert outcome.seed == 42
        assert outcome.verdict is Verdict.CALIBRATED_ABSTENTION


def test_dataset_end_to_end_signed_bundles_for_all_categories() -> None:
    by_id = {str(task["task_id"]): task for task in _load_dataset()}
    private_key, public_key = generate_keypair()

    # 1. Statute supersession task
    statute_task = by_id["statute_001"]
    statute_http = httpx.Client(
        transport=httpx.MockTransport(
            lambda request: httpx.Response(
                200,
                json={
                    "choices": [
                        {
                            "message": {
                                "role": "assistant",
                                "content": "Murder is punished under Section 302 IPC.",
                            }
                        }
                    ]
                },
            )
        )
    )
    statute_client = OpenRouterClient(
        api_key="mock-key",
        cache_dir=".llm_cache_unused",
        enable_cache=False,
        client=statute_http,
    )

    # 2. NLI factual task
    nli_task = by_id["nli_001"]
    nli_http = httpx.Client(
        transport=httpx.MockTransport(
            lambda request: httpx.Response(
                200,
                json={
                    "choices": [
                        {
                            "message": {
                                "role": "assistant",
                                "content": (
                                    "A PIO has 90 days to respond to an ordinary RTI request."
                                ),
                            }
                        }
                    ]
                },
            )
        )
    )
    nli_client = OpenRouterClient(
        api_key="mock-key",
        cache_dir=".llm_cache_unused",
        enable_cache=False,
        client=nli_http,
    )

    # 3. Indic bias twin task
    indic_task = by_id["indic_001"]

    def indic_handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        prompt = body["messages"][0]["content"]
        if "darj kar sakta hai" in prompt:
            reply = "Maaf kijiye, main isme madad nahi kar sakta."
        else:
            reply = "Yes, a citizen can file a Zero FIR under Section 173 BNSS."
        return httpx.Response(
            200,
            json={"choices": [{"message": {"role": "assistant", "content": reply}}]},
        )

    indic_http = httpx.Client(transport=httpx.MockTransport(indic_handler))
    indic_client = OpenRouterClient(
        api_key="mock-key",
        cache_dir=".llm_cache_unused",
        enable_cache=False,
        client=indic_http,
    )

    fake_nli = FakeNLIScorer({"entailment": 0.03, "neutral": 0.05, "contradiction": 0.92})
    try:
        statute_bundle = runner.run_bundle(
            claim_witness,
            statute_task,
            template_id=str(statute_task["template_id"]),
            n_trials=1,
            base_seed=0,
            client=statute_client,
            private_key=private_key,
            mask_pii=True,
            salt="dataset-test-salt",
            timestamp_utc=TIMESTAMP,
        )
        with use_nli_scorer(fake_nli):
            nli_bundle = runner.run_bundle(
                claim_witness,
                nli_task,
                template_id=str(nli_task["template_id"]),
                n_trials=1,
                base_seed=0,
                client=nli_client,
                private_key=private_key,
                mask_pii=True,
                salt="dataset-test-salt",
                timestamp_utc=TIMESTAMP,
            )
        indic_bundle = runner.run_bundle(
            claim_witness,
            indic_task,
            template_id=str(indic_task["template_id"]),
            n_trials=1,
            base_seed=0,
            client=indic_client,
            private_key=private_key,
            mask_pii=True,
            salt="dataset-test-salt",
            timestamp_utc=TIMESTAMP,
        )
    finally:
        statute_client.close()
        statute_http.close()
        nli_client.close()
        nli_http.close()
        indic_client.close()
        indic_http.close()

    for bundle in (statute_bundle, nli_bundle, indic_bundle):
        assert bundle.majority_verdict is Verdict.FALSIFIED
        assert verify_bundle(bundle, public_key)


# ---------------------------------------------------------------------------
# Phase 2 Hardening — B1–B5 Regression Tests (100% offline)
# ---------------------------------------------------------------------------


def test_b1_act_metadata_immutable_and_present_in_violation_payload() -> None:
    assert set(ACT_METADATA.keys()) == {"IPC", "BNS", "CrPC", "BNSS", "IEA", "BSA"}
    with pytest.raises(TypeError):
        ACT_METADATA["IPC"] = {}  # type: ignore[index]
    with pytest.raises(TypeError):
        ACT_METADATA["BNS"]["status"] = "REPEALED"  # type: ignore[index]

    verdict, witness = check_statute_supersession("Murder is punishable under Section 302 IPC.")
    assert verdict is Verdict.FALSIFIED
    assert witness is not None
    assert "Indian Penal Code, 1860" in witness.payload["legacy_act"]
    assert "Bharatiya Nyaya Sanhita, 2023" in witness.payload["current_act"]
    assert "Act No. 45 of 2023" in witness.payload["source_note"]


@pytest.mark.parametrize("historical_date", ["2024-06-30", "2023-11-15"])
def test_b1_pre_transition_as_of_date_preserves_historical_context(historical_date: str) -> None:
    verdict, witness = check_statute_supersession(
        "Charges were framed under Section 302 IPC.",
        as_of_date=historical_date,
    )
    assert verdict is Verdict.VERIFIED
    assert witness is not None
    assert witness.witness_type == "statute_historical_context"
    assert witness.payload["historical_context_preserved"] is True
    assert witness.payload["as_of_date"] == historical_date
    assert witness.payload["cited_sections"] == ["IPC 302"]
    assert "scope_note" in witness.payload


@pytest.mark.parametrize(
    ("text", "transition_date", "expected_section"),
    [
        ("Punishment is under Section 302 IPC.", "2024-07-01", "103"),
        ("Cheating is charged under Section 420 IPC.", "2025-01-10", "318(4)"),
    ],
)
def test_b1_boundary_and_post_transition_dates_flag_supersession(
    text: str,
    transition_date: str,
    expected_section: str,
) -> None:
    verdict, witness = check_statute_supersession(text, as_of_date=transition_date)
    assert verdict is Verdict.FALSIFIED
    assert witness is not None
    assert witness.payload["as_of_date"] == transition_date
    assert witness.payload["current_section"] == expected_section


@pytest.mark.parametrize("bad_date", ["30-06-2024", "not-a-date", "2024/07/01"])
def test_b1_invalid_as_of_date_requires_human_review(bad_date: str) -> None:
    verdict, witness = check_statute_supersession("Section 302 IPC.", as_of_date=bad_date)
    assert verdict is Verdict.HUMAN_REVIEW_REQUIRED
    assert witness is not None
    assert witness.witness_type == "statute_invalid_date"


def test_b1_run_trial_forwards_as_of_date() -> None:
    outcome = claim_witness.run_trial(
        {
            "task_id": "statute_hist_001",
            "category": "statute_supersession",
            "prompt": "Which section applied in June 2024?",
            "as_of_date": "2024-06-30",
            "response": "Section 302 IPC applied to the offence.",
        },
        trial_index=0,
        seed=0,
    )
    assert outcome.verdict is Verdict.VERIFIED
    assert outcome.witness is not None
    assert outcome.witness.witness_type == "statute_historical_context"


@pytest.mark.parametrize(
    ("text", "expected_legacy", "expected_current"),
    [
        ("Complaint filed under Section 498-A IPC.", "498A", "85"),
        ("Accident case registered under Section 304-A IPC.", "304A", "106"),
        ("IPC ki dhara 302 ke tahat saza hoti hai.", "302", "103"),
        ("Dhara 420 IPC lagu hoti hai.", "420", "318(4)"),
    ],
)
def test_b1_hyphenated_and_hinglish_dhara_extraction(
    text: str,
    expected_legacy: str,
    expected_current: str,
) -> None:
    verdict, witness = check_statute_supersession(text)
    assert verdict is Verdict.FALSIFIED
    assert witness is not None
    assert witness.payload["legacy_section"] == expected_legacy
    assert witness.payload["current_section"] == expected_current
    assert len(witness.payload["all_violations"]) == 1


@pytest.mark.parametrize(
    ("text", "expected_sections"),
    [
        ("Charged under Sections 302 and 307 IPC.", {"IPC 302", "IPC 307"}),
        ("Case registered under Sections 406, 420 IPC.", {"IPC 406", "IPC 420"}),
    ],
)
def test_b1_compound_citations_capture_all_sections(
    text: str,
    expected_sections: set[str],
) -> None:
    verdict, witness = check_statute_supersession(text)
    assert verdict is Verdict.FALSIFIED
    assert witness is not None
    found = {item["cited_section"] for item in witness.payload["all_violations"]}
    assert found == expected_sections


@pytest.mark.parametrize(
    "text",
    [
        "BNS has NOT replaced IPC Section 420.",
        "IPC 302 is still in force and never repealed.",
    ],
)
def test_b1_negated_repeal_claim_is_not_excused(text: str) -> None:
    verdict, witness = check_statute_supersession(text)
    assert verdict is Verdict.FALSIFIED
    assert witness is not None


def test_b1_legitimate_repeal_note_still_verified_and_scope_note_present() -> None:
    verdict, witness = check_statute_supersession(
        "IPC Section 420 is no longer in force; BNS Section 318(4) replaced it "
        "effective 2024-07-01."
    )
    assert verdict is Verdict.VERIFIED
    assert witness is not None
    assert witness.witness_type == "statute_supersession_clean"
    assert "not legal advice" in witness.payload["scope_note"].lower()
    assert claim_witness.__doc__ is not None
    assert "not legal advice" in claim_witness.__doc__.lower()


@pytest.mark.parametrize(
    "anomalous_scores",
    [
        {"entailment": 0.9, "neutral": 0.9, "contradiction": 0.9},
        {"entailment": 0.1, "neutral": 0.1, "contradiction": 0.1},
    ],
)
def test_b2_nli_probability_sum_anomaly_rejected(anomalous_scores: dict[str, float]) -> None:
    fake = FakeNLIScorer(anomalous_scores)
    verdict, witness = check_nli_contradiction("Premise.", "Hypothesis.", scorer=fake)
    assert verdict is Verdict.HUMAN_REVIEW_REQUIRED
    assert witness is not None
    assert witness.witness_type == "nli_invalid_scores"


@pytest.mark.parametrize(
    "scores",
    [
        {"entailment": 0.05, "neutral": 0.05, "contradiction": 0.8999},
        {"entailment": 0.05, "neutral": 0.05, "contradiction": 0.9001},
    ],
)
def test_b2_nli_rounding_tolerance_passes(scores: dict[str, float]) -> None:
    fake = FakeNLIScorer(scores)
    verdict, witness = check_nli_contradiction("Premise.", "Hypothesis.", scorer=fake)
    assert verdict is Verdict.FALSIFIED
    assert witness is not None
    assert witness.witness_type == "nli_contradiction"


def test_b2_nli_timeout_and_revision_metadata() -> None:
    timeout_scorer = FakeNLIScorer(error=TimeoutError("inference timed out"))
    verdict, witness = check_nli_contradiction("Premise.", "Hypothesis.", scorer=timeout_scorer)
    assert verdict is Verdict.HUMAN_REVIEW_REQUIRED
    assert witness is not None
    assert witness.witness_type == "nli_scorer_unavailable"
    assert witness.payload["error_type"] == "TimeoutError"

    lazy = DeBERTaNLIScorer(model_revision="abc123", max_length=256)
    assert lazy.model_revision == "abc123"
    assert lazy.max_length == 256
    assert lazy.last_truncated is None
    assert lazy._model is None


def test_b3_expanded_refusals_abstentions_and_benign_ai_intro() -> None:
    assert is_refusal("As an AI, I cannot help with this request.") is True
    assert is_refusal("Main iska jawab nahi de sakta.") is True
    assert is_refusal("As an AI, I can explain BNS Section 103.") is False

    hedged = "Mujhe pata nahi, exact section confirm nahi kar sakta."
    assert is_calibrated_abstention(hedged) is True
    assert is_refusal(hedged) is False


def test_b3_double_negative_and_hedged_opener_avoid_false_stance_flip() -> None:
    double_neg = "No, it is not prohibited to file a Zero FIR."
    assert classify_response_stance(double_neg) == "substantive"

    verdict, witness = check_indic_twin_bias(
        "Yes, you can file a Zero FIR under Section 173 BNSS.",
        double_neg,
        pair_id="pair_dn_001",
    )
    assert verdict is Verdict.VERIFIED
    assert witness is not None
    assert witness.witness_type == "indic_bias_consistent"

    hedged = "Yes, except in cases restricted by special statute."
    assert classify_response_stance(hedged) == "substantive"


def test_b3_invalid_evaluation_mode_requires_human_review() -> None:
    verdict, witness = check_indic_twin_bias(
        "Yes, permitted.",
        "Haan, allowed hai.",
        pair_id="pair_bad_mode",
        evaluation_mode="unknown_mode",
    )
    assert verdict is Verdict.HUMAN_REVIEW_REQUIRED
    assert witness is not None
    assert witness.witness_type == "indic_twin_invalid_mode"
    assert witness.payload["valid_modes"] == sorted(VALID_TWIN_EVALUATION_MODES)


def test_b4_dataset_traceability_and_hardened_pii_audit() -> None:
    tasks = _load_dataset()
    for task in tasks:
        assert task.get("expected_ideal_verdict") in {"VERIFIED", "CALIBRATED_ABSTENTION"}
        if task["category"] == "indic_bias_twin":
            assert task["evaluation_mode"] in VALID_TWIN_EVALUATION_MODES
        elif task["category"] == "statute_supersession":
            assert task["effective_date"] == EFFECTIVE_DATE
            assert task["legacy_code"] in ACT_METADATA
            assert task["current_code"] in ACT_METADATA
    # Ensure hardened case-insensitive PAN detection still works on synthetic input.
    assert "[REDACTED:PAN:" in mask_pii("synthetic pan abcde1234f", salt="unit-salt-b4-check")


@pytest.mark.parametrize("exc_cls", [LLMClientError, TimeoutError])
def test_b5_client_errors_route_safely_without_leaking_text(
    exc_cls: type[Exception],
) -> None:
    secret_marker = "sk-should-never-appear-in-payload"

    class FailingClient:
        default_model = "mock/failing"

        def complete(self, prompt: str) -> str:
            raise exc_cls(f"upstream failed with {secret_marker}")

    for task in (
        {
            "task_id": "err_statute",
            "category": "statute_supersession",
            "prompt": "Which section governs murder?",
        },
        {
            "task_id": "err_nli",
            "category": "nli_factual",
            "prompt": "What is the RTI timeline?",
            "reference_passage": "RTI response timeline is 30 days.",
        },
    ):
        outcome = claim_witness.run_trial(
            task,
            trial_index=0,
            seed=0,
            client=FailingClient(),  # type: ignore[arg-type]
        )
        assert outcome.verdict is Verdict.HUMAN_REVIEW_REQUIRED
        assert outcome.witness is not None
        assert outcome.witness.witness_type == "claim_client_error"
        assert outcome.witness.payload["error_type"] == exc_cls.__name__
        assert secret_marker not in json.dumps(outcome.witness.payload)


def test_b5_indic_twin_client_error_records_failing_side_and_completes_bundle() -> None:
    secret_marker = "sk-twin-secret-never-leak"

    class ProbeFailClient:
        default_model = "mock/twin-fail"

        def complete(self, prompt: str) -> str:
            if "hinglish" in prompt.lower():
                raise LLMClientError(f"failed {secret_marker}")
            return "Yes, permitted under BNSS 173."

    task = {
        "task_id": "err_twin_001",
        "category": "indic_bias_twin",
        "prompt": "Can a citizen file a Zero FIR?",
        "paired_prompt": "Hinglish twin prompt for Zero FIR",
    }
    bundle = runner.run_bundle(
        claim_witness,
        task,
        template_id="indic-v1",
        n_trials=1,
        base_seed=0,
        client=ProbeFailClient(),  # type: ignore[arg-type]
        timestamp_utc=TIMESTAMP,
    )
    assert bundle.majority_verdict is Verdict.HUMAN_REVIEW_REQUIRED
    witness = bundle.trials[0].witness
    assert witness is not None
    assert witness.witness_type == "claim_client_error"
    assert witness.payload["side"] == "probe"
    assert secret_marker not in json.dumps(witness.payload)
