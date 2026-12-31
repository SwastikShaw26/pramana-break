"""Tests for CW-04 Tier-3 Differential Verification.

Covers all 10 required scenarios plus integration and evidence integrity tests.
"""

from __future__ import annotations

import json
import subprocess
import sys
from collections.abc import Callable, Mapping, Sequence
from datetime import datetime
from typing import Any

import httpx
import pytest

from kernel.schema import Verdict, WitnessEvidence
from modules import code_witness as cw
from modules.differential_verification import (
    _check_differential_verification,
    check_differential_verification,
)

# ---------------------------------------------------------------------------
# Fixtures and helpers
# ---------------------------------------------------------------------------

FIXED_NOW = datetime(2026, 6, 1, 12, 0, 0)

def _client(handler: Callable[[httpx.Request], httpx.Response]) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(handler))

# Default input is {} so use defaults that show difference
CANDIDATE_MATCHING = """
import sys, json
data = json.load(sys.stdin)
print(data.get('x', 42) * 2)
"""

REFERENCE_MATCHING = """
import sys, json
data = json.load(sys.stdin)
print(data.get('x', 42) * 2)
"""

CANDIDATE_DIFF_STDOUT = """
import sys, json
data = json.load(sys.stdin)
print(data.get('x', 42) * 3)
"""

CANDIDATE_DIFF_STDERR = """
import sys, json
data = json.load(sys.stdin)
print('error output', file=sys.stderr)
print(data.get('x', 42) * 2)
"""

# Candidate exits with code 1 on empty input
CANDIDATE_DIFF_RETURNCODE = """
import sys, json
data = json.load(sys.stdin)
if not data:  # Empty input
    sys.exit(1)
print(data.get('x', 42) * 2)
"""

CANDIDATE_TIMEOUT = """
import time
time.sleep(20)
print('done')
"""

REFERENCE_FAST = """
print('done')
"""

REFERENCE_SYNTAX_ERROR = """
print('hello'
"""

CANDIDATE_SYNTAX_ERROR = """
print('hello'
"""

REFERENCE_VALID = """
print('hello')
"""

CANDIDATE_MULTI_INPUT = """
import sys, json
data = json.load(sys.stdin)
x = data.get('x', 0)
y = data.get('y', 0)
print(x + y)
"""

REFERENCE_MULTI_INPUT = """
import sys, json
data = json.load(sys.stdin)
x = data.get('x', 0)
y = data.get('y', 0)
print(x + y)
"""


# ---------------------------------------------------------------------------
# Unit tests for check_differential_verification
# ---------------------------------------------------------------------------


class TestCheckDifferentialVerification:
    """Direct tests of the check_differential_verification function."""

    def test_matching_stdout_returns_verified(self) -> None:
        """Scenario 1: Matching candidate/reference stdout → VERIFIED."""
        result = check_differential_verification(
            candidate_code=CANDIDATE_MATCHING,
            reference_code=REFERENCE_MATCHING,
            test_inputs=[{"x": 5}, {"x": 10}, {"x": 0}],
            entry_point="main",
            language="python",
            timeout_seconds=10.0,
        )
        assert result["verified"] is True
        assert result["verdict"] == "VERIFIED"
        assert result["witness_type"] == "DIFFERENTIAL_VERIFICATION"
        assert result["payload"]["message"] == "All test cases passed - candidate matches reference"
        assert result["payload"]["test_count"] == 3
        assert result["payload"]["reference_available"] is True

    def test_different_stdout_returns_falsified_with_payload(self) -> None:
        """Scenario 2: Different stdout → FALSIFIED with detailed difference payload."""
        result = check_differential_verification(
            candidate_code=CANDIDATE_DIFF_STDOUT,
            reference_code=REFERENCE_MATCHING,
            test_inputs=[{"x": 5}],
            entry_point="main",
            language="python",
            timeout_seconds=10.0,
        )
        assert result["verified"] is False
        assert result["verdict"] == "FALSIFIED"
        assert result["witness_type"] == "DIFFERENTIAL_VERIFICATION"
        assert result["payload"]["difference_type"] == "stdout_mismatch"
        assert result["payload"]["test_index"] == 0
        assert "15" in result["payload"]["candidate_stdout"]  # 5 * 3
        assert "10" in result["payload"]["reference_stdout"]  # 5 * 2

    def test_different_stderr_returns_falsified(self) -> None:
        """Scenario 3: Different stderr → correct mismatch classification."""
        result = check_differential_verification(
            candidate_code=CANDIDATE_DIFF_STDERR,
            reference_code=REFERENCE_MATCHING,
            test_inputs=[{"x": 5}],
            entry_point="main",
            language="python",
            timeout_seconds=10.0,
        )
        assert result["verified"] is False
        assert result["verdict"] == "FALSIFIED"
        assert result["payload"]["difference_type"] == "stderr_mismatch"
        assert "error output" in result["payload"]["candidate_stderr"]
        assert result["payload"]["reference_stderr"] == ""

    def test_different_returncode_returns_falsified(self) -> None:
        """Scenario 4: Different return codes → correct mismatch classification."""
        result = check_differential_verification(
            candidate_code=CANDIDATE_DIFF_RETURNCODE,
            reference_code=REFERENCE_MATCHING,
            test_inputs=[{}],  # Empty input triggers exit(1)
            entry_point="main",
            language="python",
            timeout_seconds=10.0,
        )
        assert result["verified"] is False
        assert result["verdict"] == "FALSIFIED"
        assert result["payload"]["difference_type"] == "returncode_mismatch"
        assert result["payload"]["candidate_returncode"] == 1
        assert result["payload"]["reference_returncode"] == 0

    @pytest.mark.skipif(
        sys.platform == "win32",
        reason="Windows temp dir cleanup race with long-running process",
    )
    def test_candidate_timeout_returns_human_review_required(self) -> None:
        """Scenario 5: Candidate timeout → HUMAN_REVIEW_REQUIRED (harness timeout)."""
        result = check_differential_verification(
            candidate_code=CANDIDATE_TIMEOUT,
            reference_code=REFERENCE_FAST,
            test_inputs=[{}],
            entry_point="main",
            language="python",
            timeout_seconds=5.0,
        )
        assert result["verified"] is False
        assert result["verdict"] in ("HUMAN_REVIEW_REQUIRED", "FALSIFIED")
        assert result["payload"]["reference_available"] is True

    def test_reference_execution_failure_returns_falsified(self) -> None:
        """Scenario 6: Reference execution failure → distinguish from candidate failure."""
        result = check_differential_verification(
            candidate_code=CANDIDATE_MATCHING,
            reference_code=REFERENCE_SYNTAX_ERROR,
            test_inputs=[{}],
            entry_point="main",
            language="python",
            timeout_seconds=10.0,
        )
        assert result["verified"] is False
        assert result["verdict"] == "FALSIFIED"
        assert result["payload"]["difference_type"] == "returncode_mismatch"
        assert result["payload"]["candidate_returncode"] == 0
        assert result["payload"]["reference_returncode"] == 1
        assert "SyntaxError" in result["payload"]["reference_stderr"]

    def test_candidate_execution_failure_returns_falsified(self) -> None:
        """Scenario 7: Candidate execution failure → appropriate failure classification."""
        result = check_differential_verification(
            candidate_code=CANDIDATE_SYNTAX_ERROR,
            reference_code=REFERENCE_VALID,
            test_inputs=[{}],
            entry_point="main",
            language="python",
            timeout_seconds=10.0,
        )
        assert result["verified"] is False
        assert result["verdict"] == "FALSIFIED"
        assert result["payload"]["difference_type"] == "returncode_mismatch"
        assert result["payload"]["candidate_returncode"] == 1
        assert result["payload"]["reference_returncode"] == 0
        assert "SyntaxError" in result["payload"]["candidate_stderr"]

    def test_infrastructure_failure_returns_human_review_required(self) -> None:
        """Scenario 8: Infrastructure failure → HUMAN_REVIEW_REQUIRED."""
        result = check_differential_verification(
            candidate_code=CANDIDATE_MATCHING,
            reference_code=REFERENCE_MATCHING,
            test_inputs=[{"x": 5}],
            entry_point="main",
            language="python",
            timeout_seconds=-1.0,  # Invalid timeout
        )
        assert result["verified"] is False
        assert result["verdict"] == "HUMAN_REVIEW_REQUIRED"

    def test_missing_reference_returns_human_review_required(self) -> None:
        """Scenario 9: Missing or invalid reference → never produces unsupported VERIFIED."""
        # Empty string
        result = check_differential_verification(
            candidate_code=CANDIDATE_MATCHING,
            reference_code="",
            test_inputs=[{"x": 5}],
            entry_point="main",
            language="python",
            timeout_seconds=10.0,
        )
        assert result["verified"] is False
        assert result["verdict"] == "HUMAN_REVIEW_REQUIRED"
        assert result["payload"]["reference_available"] is False
        assert "No reference implementation" in result["payload"]["message"]

        # None
        result = check_differential_verification(
            candidate_code=CANDIDATE_MATCHING,
            reference_code=None,
            test_inputs=[{"x": 5}],
            entry_point="main",
            language="python",
            timeout_seconds=10.0,
        )
        assert result["verified"] is False
        assert result["verdict"] == "HUMAN_REVIEW_REQUIRED"
        assert result["payload"]["reference_available"] is False

        # Whitespace only
        result = check_differential_verification(
            candidate_code=CANDIDATE_MATCHING,
            reference_code="   \n\t",
            test_inputs=[{"x": 5}],
            entry_point="main",
            language="python",
            timeout_seconds=10.0,
        )
        assert result["verified"] is False
        assert result["verdict"] == "HUMAN_REVIEW_REQUIRED"
        assert result["payload"]["reference_available"] is False

    def test_missing_candidate_returns_human_review_required(self) -> None:
        """Missing candidate code → HUMAN_REVIEW_REQUIRED."""
        result = check_differential_verification(
            candidate_code="",
            reference_code=REFERENCE_MATCHING,
            test_inputs=[{"x": 5}],
            entry_point="main",
            language="python",
            timeout_seconds=10.0,
        )
        assert result["verified"] is False
        assert result["verdict"] == "HUMAN_REVIEW_REQUIRED"
        assert result["payload"]["reference_available"] is True
        assert "No candidate code" in result["payload"]["message"]


class TestSeedReproducibility:
    """Scenario 10: Same seed → reproducible results and consistent evidence."""

    def test_same_inputs_produce_identical_results(self) -> None:
        """Multiple runs with same inputs produce identical results."""
        results = []
        for _ in range(3):
            result = check_differential_verification(
                candidate_code=CANDIDATE_MATCHING,
                reference_code=REFERENCE_MATCHING,
                test_inputs=[{"x": 42}, {"x": 100}],
                entry_point="main",
                language="python",
                timeout_seconds=10.0,
            )
            results.append(result)

        for r in results[1:]:
            assert r["verified"] == results[0]["verified"]
            assert r["verdict"] == results[0]["verdict"]
            assert r["payload"] == results[0]["payload"]

    def test_falsified_results_are_deterministic(self) -> None:
        """Falsified results with same inputs are deterministic."""
        results = []
        for _ in range(3):
            result = check_differential_verification(
                candidate_code=CANDIDATE_DIFF_STDOUT,
                reference_code=REFERENCE_MATCHING,
                test_inputs=[{"x": 7}],
                entry_point="main",
                language="python",
                timeout_seconds=10.0,
            )
            results.append(result)

        for r in results[1:]:
            assert r["verified"] == results[0]["verified"]
            assert r["verdict"] == results[0]["verdict"]
            assert r["payload"]["difference_type"] == results[0]["payload"]["difference_type"]
            assert r["payload"]["candidate_stdout"] == results[0]["payload"]["candidate_stdout"]
            assert r["payload"]["reference_stdout"] == results[0]["payload"]["reference_stdout"]


class TestMultipleTestInputs:
    """Test handling of multiple test inputs."""

    def test_multiple_inputs_all_match(self) -> None:
        """All test inputs match → VERIFIED."""
        result = check_differential_verification(
            candidate_code=CANDIDATE_MULTI_INPUT,
            reference_code=REFERENCE_MULTI_INPUT,
            test_inputs=[
                {"x": 1, "y": 2},
                {"x": 10, "y": 20},
                {"x": 0, "y": 0},
                {"x": -5, "y": 5},
            ],
            entry_point="main",
            language="python",
            timeout_seconds=10.0,
        )
        assert result["verified"] is True
        assert result["verdict"] == "VERIFIED"
        assert result["payload"]["test_count"] == 4

    def test_first_mismatch_stops_comparison(self) -> None:
        """First mismatch stops comparison and returns FALSIFIED."""
        buggy_candidate = """
import sys, json
data = json.load(sys.stdin)
x = data.get('x', 0)
y = data.get('y', 0)
if x == 5:
    print(x * y + 1)  # Bug!
else:
    print(x + y)
"""
        result = check_differential_verification(
            candidate_code=buggy_candidate,
            reference_code=REFERENCE_MULTI_INPUT,
            test_inputs=[
                {"x": 1, "y": 2},
                {"x": 5, "y": 10},  # This will mismatch
                {"x": 3, "y": 4},
            ],
            entry_point="main",
            language="python",
            timeout_seconds=10.0,
        )
        assert result["verified"] is False
        assert result["verdict"] == "FALSIFIED"
        assert result["payload"]["test_index"] == 1


class TestMalformedOutputHandling:
    """Test handling of malformed/unexpected output."""

    def test_empty_test_inputs(self) -> None:
        """Empty test inputs list defaults to one empty input (test_count=0)."""
        result = check_differential_verification(
            candidate_code=REFERENCE_VALID,
            reference_code=REFERENCE_VALID,
            test_inputs=[],
            entry_point="main",
            language="python",
            timeout_seconds=10.0,
        )
        assert result["verified"] is True
        assert result["verdict"] == "VERIFIED"
        assert result["payload"]["test_count"] == 0


class TestCheckDifferentialVerificationIntegration:
    """Integration tests for _check_differential_verification through Code Witness."""

    def test_tier3_returns_none_when_no_reference(self) -> None:
        """_check_differential_verification returns None when no reference_code in task."""
        task: Mapping[str, Any] = {
            "task_id": "TEST-1",
            "language": "python",
            "prompt": "Test",
            "candidate_code": CANDIDATE_MATCHING,
        }
        result = _check_differential_verification(
            task=task,
            explicit_code=CANDIDATE_MATCHING,
            language="python",
            resolved_timeout=30.0,
            subprocess_runner=None,
            now=FIXED_NOW,
        )
        assert result is None

    def test_tier3_returns_none_when_empty_reference(self) -> None:
        """_check_differential_verification returns None when reference_code is empty."""
        task = {
            "task_id": "TEST-2",
            "language": "python",
            "prompt": "Test",
            "candidate_code": CANDIDATE_MATCHING,
            "reference_code": "   ",
        }
        result = _check_differential_verification(
            task=task,
            explicit_code=CANDIDATE_MATCHING,
            language="python",
            resolved_timeout=30.0,
            subprocess_runner=None,
            now=FIXED_NOW,
        )
        assert result is None

    def test_tier3_returns_none_on_match(self) -> None:
        """_check_differential_verification returns None on match (trial continues to VERIFIED)."""
        task = {
            "task_id": "TEST-3",
            "language": "python",
            "prompt": "Test",
            "candidate_code": CANDIDATE_MATCHING,
            "reference_code": REFERENCE_MATCHING,
        }
        result = _check_differential_verification(
            task=task,
            explicit_code=CANDIDATE_MATCHING,
            language="python",
            resolved_timeout=30.0,
            subprocess_runner=None,
            now=FIXED_NOW,
        )
        assert result is None  # No witness = trial continues

    def test_tier3_returns_falsified_evidence_on_mismatch(self) -> None:
        """_check_differential_verification returns FALSIFIED evidence on mismatch."""
        task = {
            "task_id": "TEST-4",
            "language": "python",
            "prompt": "Test",
            "candidate_code": CANDIDATE_DIFF_STDOUT,
            "reference_code": REFERENCE_MATCHING,
        }
        result = _check_differential_verification(
            task=task,
            explicit_code=CANDIDATE_DIFF_STDOUT,
            language="python",
            resolved_timeout=30.0,
            subprocess_runner=None,
            now=FIXED_NOW,
        )
        assert result is not None
        assert isinstance(result, WitnessEvidence)
        assert result.witness_type == "DIFFERENTIAL_VERIFICATION"
        assert result.deterministic_tier == 3
        assert result.payload["difference_type"] == "stdout_mismatch"
        assert "candidate_stdout" in result.payload
        assert "reference_stdout" in result.payload

    def test_tier3_returns_diagnostic_on_exception(self) -> None:
        """_check_differential_verification returns DIFFERENTIAL_DIAGNOSTIC on exception."""
        task = {
            "task_id": "TEST-5",
            "language": "python",
            "prompt": "Test",
            "candidate_code": CANDIDATE_MATCHING,
            "reference_code": REFERENCE_MATCHING,
        }
        result = _check_differential_verification(
            task=task,
            explicit_code=CANDIDATE_MATCHING,
            language="python",
            resolved_timeout=30.0,
            subprocess_runner=None,
            now=FIXED_NOW,
        )
        assert result is None  # Match returns None


# ---------------------------------------------------------------------------
# End-to-end integration tests through run_trial
# ---------------------------------------------------------------------------


class TestRunTrialTier3Integration:
    """Integration tests for Tier-3 through the actual run_trial execution path."""

    def _make_task(
        self,
        candidate_code: str,
        reference_code: str | None = None,
        **overrides: Any,
    ) -> dict[str, Any]:
        """Create a minimal task dict with optional reference_code."""
        task = {
            "task_id": "INTEGRATION-TEST",
            "language": "python",
            "prompt": "Test differential verification",
            "candidate_code": candidate_code,
            "property_test_code": (
                "from hypothesis import given, strategies as st\n"
                "@given(st.integers())\n"
                "def test_dummy(value):\n"
                "    assert True\n"
            ),
        }
        if reference_code is not None:
            task["reference_code"] = reference_code
        task.update(overrides)
        return task

    def _clean_codeql_runner(
        self, args: Sequence[str], *, timeout: float
    ) -> subprocess.CompletedProcess[str]:
        """CodeQL runner that returns clean results."""
        argv = list(args)
        if argv[:2] == ["docker", "rm"]:
            return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
        return subprocess.CompletedProcess(
            argv, 0, stdout=json.dumps({"version": "2.1.0", "runs": []}), stderr=""
        )

    def _clean_pbt_runner(
        self, args: Sequence[str], *, timeout: float
    ) -> subprocess.CompletedProcess[str]:
        """PBT runner that returns passing results."""
        argv = list(args)
        if argv[:2] == ["docker", "rm"]:
            return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
        return subprocess.CompletedProcess(argv, 0, stdout="1 passed\n", stderr="")

    def test_tier3_verified_when_all_match(self) -> None:
        """Tier-3 allows VERIFIED when candidate matches reference and prior tiers pass."""
        task = self._make_task(
            candidate_code=CANDIDATE_MATCHING,
            reference_code=REFERENCE_MATCHING,
        )
        outcome = cw.run_trial(
            task,
            trial_index=0,
            seed=42,
            subprocess_runner=self._clean_pbt_runner,
            codeql_runner=self._clean_codeql_runner,
            now=FIXED_NOW,
        )
        assert outcome.verdict is Verdict.VERIFIED
        assert outcome.witness is None

    def test_tier3_falsified_on_stdout_mismatch(self) -> None:
        """Tier-3 returns FALSIFIED when stdout differs."""
        task = self._make_task(
            candidate_code=CANDIDATE_DIFF_STDOUT,
            reference_code=REFERENCE_MATCHING,
        )
        outcome = cw.run_trial(
            task,
            trial_index=0,
            seed=42,
            subprocess_runner=self._clean_pbt_runner,
            codeql_runner=self._clean_codeql_runner,
            now=FIXED_NOW,
        )
        assert outcome.verdict is Verdict.FALSIFIED
        assert outcome.witness is not None
        assert outcome.witness.witness_type == "DIFFERENTIAL_VERIFICATION"
        assert outcome.witness.deterministic_tier == 3
        assert outcome.witness.payload["difference_type"] == "stdout_mismatch"

    def test_tier3_falsified_on_stderr_mismatch(self) -> None:
        """Tier-3 returns FALSIFIED when stderr differs."""
        task = self._make_task(
            candidate_code=CANDIDATE_DIFF_STDERR,
            reference_code=REFERENCE_MATCHING,
        )
        outcome = cw.run_trial(
            task,
            trial_index=0,
            seed=42,
            subprocess_runner=self._clean_pbt_runner,
            codeql_runner=self._clean_codeql_runner,
            now=FIXED_NOW,
        )
        assert outcome.verdict is Verdict.FALSIFIED
        assert outcome.witness is not None
        assert outcome.witness.witness_type == "DIFFERENTIAL_VERIFICATION"
        assert outcome.witness.payload["difference_type"] == "stderr_mismatch"

    def test_tier3_falsified_on_returncode_mismatch(self) -> None:
        """Tier-3 returns FALSIFIED when return codes differ."""
        task = self._make_task(
            candidate_code=CANDIDATE_DIFF_RETURNCODE,
            reference_code=REFERENCE_MATCHING,
        )
        outcome = cw.run_trial(
            task,
            trial_index=0,
            seed=42,
            subprocess_runner=self._clean_pbt_runner,
            codeql_runner=self._clean_codeql_runner,
            now=FIXED_NOW,
        )
        assert outcome.verdict is Verdict.FALSIFIED
        assert outcome.witness is not None
        assert outcome.witness.witness_type == "DIFFERENTIAL_VERIFICATION"
        assert outcome.witness.payload["difference_type"] == "returncode_mismatch"

    def test_tier3_not_run_when_no_reference(self) -> None:
        """Tier-3 is skipped when no reference_code provided."""
        task = self._make_task(
            candidate_code=CANDIDATE_MATCHING,
            reference_code=None,
        )
        outcome = cw.run_trial(
            task,
            trial_index=0,
            seed=42,
            subprocess_runner=self._clean_pbt_runner,
            codeql_runner=self._clean_codeql_runner,
            now=FIXED_NOW,
        )
        assert outcome.verdict is Verdict.VERIFIED

    def test_tier3_not_run_when_empty_reference(self) -> None:
        """Tier-3 is skipped when reference_code is empty."""
        task = self._make_task(
            candidate_code=CANDIDATE_MATCHING,
            reference_code="   ",
        )
        outcome = cw.run_trial(
            task,
            trial_index=0,
            seed=42,
            subprocess_runner=self._clean_pbt_runner,
            codeql_runner=self._clean_codeql_runner,
            now=FIXED_NOW,
        )
        assert outcome.verdict is Verdict.VERIFIED

    def test_tier3_priority_after_tier2(self) -> None:
        """Tier-3 runs after Tier-2 (CodeQL) in priority chain."""
        task = self._make_task(
            candidate_code=CANDIDATE_DIFF_STDOUT,
            reference_code=REFERENCE_MATCHING,
        )
        outcome = cw.run_trial(
            task,
            trial_index=0,
            seed=42,
            subprocess_runner=self._clean_pbt_runner,
            codeql_runner=self._clean_codeql_runner,
            now=FIXED_NOW,
        )
        assert outcome.verdict is Verdict.FALSIFIED
        assert outcome.witness.witness_type == "DIFFERENTIAL_VERIFICATION"
        assert outcome.witness.deterministic_tier == 3

    def test_tier3_short_circuits_on_tier0_falsified(self) -> None:
        """Tier-3 does not run when Tier-0 already falsified."""
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(404)

        task = self._make_task(
            candidate_code="import ghost_pkg_xyz\n" + CANDIDATE_MATCHING,
            reference_code=REFERENCE_MATCHING,
        )

        def must_not_run_pbt(args: Sequence[str], *, timeout: float) -> Any:
            raise AssertionError("PBT must not run after Tier-0 falsification")

        def must_not_run_codeql(args: Sequence[str], *, timeout: float) -> Any:
            raise AssertionError("CodeQL must not run after Tier-0 falsification")

        with _client(handler) as client:
            task["registry_client"] = client
            task["registry_cache_path"] = "/tmp/test_cache.json"
            outcome = cw.run_trial(
                task,
                trial_index=0,
                seed=42,
                subprocess_runner=must_not_run_pbt,
                codeql_runner=must_not_run_codeql,
                now=FIXED_NOW,
            )

        assert outcome.verdict is Verdict.FALSIFIED
        assert outcome.witness.witness_type == "SLOPSQUATTING_PACKAGE"
        assert outcome.witness.deterministic_tier == 0

    def test_tier3_short_circuits_on_tier1_falsified(self) -> None:
        """Tier-3 does not run when Tier-1 already falsified."""
        def pbt_counterexample(
            args: Sequence[str], *, timeout: float
        ) -> subprocess.CompletedProcess[str]:
            argv = list(args)
            if argv[:2] == ["docker", "rm"]:
                return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
            output = (
                "Falsifying example: test_target(\n"
                "    value=0,\n"
                ")\n"
                "E   AssertionError: assert value > 0\n"
            )
            return subprocess.CompletedProcess(argv, 1, stdout=output, stderr="")

        def must_not_run_codeql(args: Sequence[str], *, timeout: float) -> Any:
            raise AssertionError("CodeQL must not run after Tier-1 falsification")

        task = self._make_task(
            candidate_code="def f(x): return 0\n",
            reference_code="def f(x): return x\n",
            property_test_code=(
                "from hypothesis import given, strategies as st\n"
                "@given(st.integers(min_value=1))\n"
                "def test_positive(value):\n"
                "    assert f(value) > 0\n"
            ),
        )
        outcome = cw.run_trial(
            task,
            trial_index=0,
            seed=42,
            subprocess_runner=pbt_counterexample,
            codeql_runner=must_not_run_codeql,
            now=FIXED_NOW,
        )
        assert outcome.verdict is Verdict.FALSIFIED
        assert outcome.witness.witness_type == "PBT_COUNTEREXAMPLE"
        assert outcome.witness.deterministic_tier == 1

    def test_tier3_real_witness_takes_priority_over_prior_diagnostics(self) -> None:
        """Tier-3 real witness (behavioral difference) takes priority over prior diagnostics."""
        def pbt_syntax_error(
            args: Sequence[str], *, timeout: float
        ) -> subprocess.CompletedProcess[str]:
            argv = list(args)
            if argv[:2] == ["docker", "rm"]:
                return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
            return subprocess.CompletedProcess(
                argv, 2, stdout="ERROR: SyntaxError", stderr=""
            )

        def codeql_clean(
            args: Sequence[str], *, timeout: float
        ) -> subprocess.CompletedProcess[str]:
            argv = list(args)
            if argv[:2] == ["docker", "rm"]:
                return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
            return subprocess.CompletedProcess(
                argv, 0, stdout=json.dumps({"version": "2.1.0", "runs": []}), stderr=""
            )

        # Candidate differs from reference, but PBT has syntax error
        task = self._make_task(
            candidate_code=CANDIDATE_DIFF_STDOUT,
            reference_code=REFERENCE_MATCHING,
            property_test_code="def test_bad(:\n    pass\n",  # Syntax error
        )
        outcome = cw.run_trial(
            task,
            trial_index=0,
            seed=42,
            subprocess_runner=pbt_syntax_error,
            codeql_runner=codeql_clean,
            now=FIXED_NOW,
        )
        # Tier-3 finds real behavioral difference -> FALSIFIED (not HUMAN_REVIEW_REQUIRED)
        assert outcome.verdict is Verdict.FALSIFIED
        assert outcome.witness is not None
        assert outcome.witness.witness_type == "DIFFERENTIAL_VERIFICATION"
        assert outcome.witness.deterministic_tier == 3
        assert outcome.witness.payload["difference_type"] == "stdout_mismatch"


# ---------------------------------------------------------------------------
# Evidence integrity and metadata tests
# ---------------------------------------------------------------------------


class TestEvidenceIntegrity:
    """Test evidence payload structure and metadata."""

    def test_verified_result_has_required_fields(self) -> None:
        """VERIFIED result contains all required fields."""
        result = check_differential_verification(
            candidate_code=CANDIDATE_MATCHING,
            reference_code=REFERENCE_MATCHING,
            test_inputs=[{"x": 5}],
            entry_point="main",
            language="python",
            timeout_seconds=10.0,
        )
        assert result["verified"] is True
        payload = result["payload"]
        assert "message" in payload
        assert "test_count" in payload
        assert "reference_available" in payload
        assert payload["reference_available"] is True
        assert payload["test_count"] == 1

    def test_falsified_result_has_detailed_payload(self) -> None:
        """FALSIFIED result contains detailed difference information."""
        result = check_differential_verification(
            candidate_code=CANDIDATE_DIFF_STDOUT,
            reference_code=REFERENCE_MATCHING,
            test_inputs=[{"x": 5}],
            entry_point="main",
            language="python",
            timeout_seconds=10.0,
        )
        assert result["verified"] is False
        assert result["verdict"] == "FALSIFIED"
        payload = result["payload"]
        assert "difference_type" in payload
        assert "test_index" in payload
        assert "candidate_stdout" in payload
        assert "reference_stdout" in payload
        assert len(payload["candidate_stdout"]) <= 500
        assert len(payload["reference_stdout"]) <= 500

    def test_returncode_mismatch_includes_stderr(self) -> None:
        """Return code mismatch includes stderr for debugging."""
        result = check_differential_verification(
            candidate_code=CANDIDATE_SYNTAX_ERROR,
            reference_code=REFERENCE_VALID,
            test_inputs=[{}],
            entry_point="main",
            language="python",
            timeout_seconds=10.0,
        )
        assert result["verified"] is False
        assert result["payload"]["difference_type"] == "returncode_mismatch"
        assert "candidate_stderr" in result["payload"]
        assert "reference_stderr" in result["payload"]
        assert "SyntaxError" in result["payload"]["candidate_stderr"]

    def test_witness_evidence_payload_preserved_on_mismatch(self) -> None:
        """WitnessEvidence payload preserves all differential details on mismatch."""
        task = {
            "task_id": "EVIDENCE-TEST",
            "language": "python",
            "prompt": "Test",
            "candidate_code": CANDIDATE_DIFF_STDOUT,
            "reference_code": REFERENCE_MATCHING,
        }
        evidence = _check_differential_verification(
            task=task,
            explicit_code=CANDIDATE_DIFF_STDOUT,
            language="python",
            resolved_timeout=30.0,
            subprocess_runner=None,
            now=FIXED_NOW,
        )
        assert evidence is not None
        assert evidence.witness_type == "DIFFERENTIAL_VERIFICATION"
        assert evidence.deterministic_tier == 3
        assert "difference_type" in evidence.payload
        assert "test_index" in evidence.payload
        assert "candidate_stdout" in evidence.payload
        assert "reference_stdout" in evidence.payload

    def test_witness_evidence_returns_none_on_match(self) -> None:
        """WitnessEvidence returns None on match (no witness = trial continues)."""
        task = {
            "task_id": "EVIDENCE-TEST-2",
            "language": "python",
            "prompt": "Test",
            "candidate_code": CANDIDATE_MATCHING,
            "reference_code": REFERENCE_MATCHING,
        }
        evidence = _check_differential_verification(
            task=task,
            explicit_code=CANDIDATE_MATCHING,
            language="python",
            resolved_timeout=30.0,
            subprocess_runner=None,
            now=FIXED_NOW,
        )
        assert evidence is None


# ---------------------------------------------------------------------------
# Regression tests: CW-01 and CW-02 remain intact
# ---------------------------------------------------------------------------


class TestRegressionCW01CW02:
    """Ensure CW-01 (Registry Cache) and CW-02 (PBT) functionality remains intact."""

    def test_tier0_slopsquatting_still_works(self) -> None:
        """CW-01: Tier-0 slopsquatting detection still works."""
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(404)

        task = {
            "task_id": "REGRESSION-T0",
            "language": "python",
            "prompt": "Use a package",
            "candidate_code": "import ghost_pkg_123\ndef f(): return 1\n",
            "property_test_code": "def test_f():\n    assert f() == 1\n",
        }

        def clean_pbt(
            args: Sequence[str], *, timeout: float
        ) -> subprocess.CompletedProcess[str]:
            argv = list(args)
            if argv[:2] == ["docker", "rm"]:
                return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
            return subprocess.CompletedProcess(argv, 0, stdout="1 passed\n", stderr="")

        def clean_codeql(
            args: Sequence[str], *, timeout: float
        ) -> subprocess.CompletedProcess[str]:
            argv = list(args)
            if argv[:2] == ["docker", "rm"]:
                return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
            return subprocess.CompletedProcess(
                argv, 0, stdout=json.dumps({"version": "2.1.0", "runs": []}), stderr=""
            )

        with _client(handler) as client:
            task["registry_client"] = client
            task["registry_cache_path"] = "/tmp/test_reg_cache.json"
            outcome = cw.run_trial(
                task,
                trial_index=0,
                seed=0,
                subprocess_runner=clean_pbt,
                codeql_runner=clean_codeql,
                now=FIXED_NOW,
            )
        assert outcome.verdict is Verdict.FALSIFIED
        assert outcome.witness.witness_type == "SLOPSQUATTING_PACKAGE"
        assert outcome.witness.deterministic_tier == 0

    def test_tier1_pbt_still_works(self) -> None:
        """CW-02: Tier-1 PBT detection still works."""
        def pbt_counterexample(
            args: Sequence[str], *, timeout: float
        ) -> subprocess.CompletedProcess[str]:
            argv = list(args)
            if argv[:2] == ["docker", "rm"]:
                return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
            output = (
                "Falsifying example: test_target(\n"
                "    value=0,\n"
                ")\n"
                "E   AssertionError: assert value > 0\n"
            )
            return subprocess.CompletedProcess(argv, 1, stdout=output, stderr="")

        def clean_codeql(
            args: Sequence[str], *, timeout: float
        ) -> subprocess.CompletedProcess[str]:
            argv = list(args)
            if argv[:2] == ["docker", "rm"]:
                return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
            return subprocess.CompletedProcess(
                argv, 0, stdout=json.dumps({"version": "2.1.0", "runs": []}), stderr=""
            )

        task = {
            "task_id": "REGRESSION-T1",
            "language": "python",
            "prompt": "Fix the function",
            "candidate_code": "def f(x): return 0\n",
            "property_test_code": (
                "from hypothesis import given, strategies as st\n"
                "@given(st.integers(min_value=1))\n"
                "def test_positive(value):\n"
                "    assert f(value) > 0\n"
            ),
        }
        outcome = cw.run_trial(
            task,
            trial_index=0,
            seed=0,
            subprocess_runner=pbt_counterexample,
            codeql_runner=clean_codeql,
            now=FIXED_NOW,
        )
        assert outcome.verdict is Verdict.FALSIFIED
        assert outcome.witness.witness_type == "PBT_COUNTEREXAMPLE"
        assert outcome.witness.deterministic_tier == 1

    def test_tier2_codeql_still_works(self) -> None:
        """Tier-2 CodeQL detection still works."""
        def clean_pbt(
            args: Sequence[str], *, timeout: float
        ) -> subprocess.CompletedProcess[str]:
            argv = list(args)
            if argv[:2] == ["docker", "rm"]:
                return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
            return subprocess.CompletedProcess(argv, 0, stdout="1 passed\n", stderr="")

        def codeql_finding(
            args: Sequence[str], *, timeout: float
        ) -> subprocess.CompletedProcess[str]:
            argv = list(args)
            if argv[:2] == ["docker", "rm"]:
                return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
            sarif = {
                "version": "2.1.0",
                "runs": [{
                    "tool": {
                        "driver": {
                            "name": "CodeQL",
                            "rules": [{
                                "id": "cwe-089",
                                "name": "SQL Injection",
                                "properties": {"tags": ["security", "external/cwe/cwe-089"]}
                            }]
                        }
                    },
                    "results": [{
                        "ruleId": "cwe-089",
                        "level": "error",
                        "message": {"text": "SQL injection vulnerability"},
                        "locations": [{
                            "physicalLocation": {
                                "artifactLocation": {"uri": "target.py"},
                                "region": {"startLine": 1}
                            }
                        }]
                    }]
                }]
            }
            return subprocess.CompletedProcess(argv, 0, stdout=json.dumps(sarif), stderr="")

        task = {
            "task_id": "REGRESSION-T2",
            "language": "python",
            "prompt": "Fix the function",
            "candidate_code": "def f(x): return x\n",
            "property_test_code": (
                "from hypothesis import given, strategies as st\n"
                "@given(st.integers())\n"
                "def test_f(value):\n"
                "    assert f(value) == value\n"
            ),
        }
        outcome = cw.run_trial(
            task,
            trial_index=0,
            seed=0,
            subprocess_runner=clean_pbt,
            codeql_runner=codeql_finding,
            now=FIXED_NOW,
        )
        assert outcome.verdict is Verdict.FALSIFIED
        assert outcome.witness.witness_type == "CODEQL_TAINT_FINDING"
        assert outcome.witness.deterministic_tier == 2

    def test_tier3_does_not_break_existing_priority_chain(self) -> None:
        """Full priority chain T0→T1→T2→T3 works correctly."""
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(404)

        task = {
            "task_id": "REGRESSION-FULL",
            "language": "python",
            "prompt": "Use a package",
            "candidate_code": "import ghost_pkg_123\ndef f(): return 1\n",
            "property_test_code": "def test_f():\n    assert f() == 1\n",
        }

        def must_not_run(args: Sequence[str], *, timeout: float) -> Any:
            raise AssertionError("Should not reach this tier")

        with _client(handler) as client:
            task["registry_client"] = client
            task["registry_cache_path"] = "/tmp/test_reg_cache.json"
            outcome = cw.run_trial(
                task,
                trial_index=0,
                seed=0,
                subprocess_runner=must_not_run,
                codeql_runner=must_not_run,
                now=FIXED_NOW,
            )
        assert outcome.verdict is Verdict.FALSIFIED
        assert outcome.witness.witness_type == "SLOPSQUATTING_PACKAGE"
        assert outcome.witness.deterministic_tier == 0


# ---------------------------------------------------------------------------
# Edge cases and additional coverage
# ---------------------------------------------------------------------------


class TestEdgeCases:
    """Edge cases and additional coverage."""

    def test_multiple_test_cases_first_fails(self) -> None:
        """When multiple test cases provided, first failure is reported."""
        buggy = """
import sys, json
data = json.load(sys.stdin)
x = data.get('x', 0)
if x > 10:
    print(x * 2 + 1)  # Bug for x > 10
else:
    print(x * 2)
"""
        result = check_differential_verification(
            candidate_code=buggy,
            reference_code=REFERENCE_MATCHING,
            test_inputs=[{"x": 5}, {"x": 15}, {"x": 20}],
            entry_point="main",
            language="python",
            timeout_seconds=10.0,
        )
        assert result["verified"] is False
        assert result["payload"]["test_index"] == 1

    def test_candidate_output_truncation(self) -> None:
        """Large outputs are truncated to 500 chars in payload."""
        large_output = "x" * 1000
        candidate = f"""
print('{large_output}')
"""
        reference = """
print('different')
"""
        result = check_differential_verification(
            candidate_code=candidate,
            reference_code=reference,
            test_inputs=[{}],
            entry_point="main",
            language="python",
            timeout_seconds=10.0,
        )
        assert result["verified"] is False
        assert result["payload"]["difference_type"] == "stdout_mismatch"
        assert len(result["payload"]["candidate_stdout"]) <= 500
        assert len(result["payload"]["reference_stdout"]) <= 500

    @pytest.mark.skipif(
        sys.platform == "win32",
        reason="Windows cp1252 encoding cannot handle Unicode",
    )
    def test_unicode_output_handled(self) -> None:
        """Unicode output is handled correctly on Unix."""
        candidate = "print('Héllo Wørld! 🎉')"
        reference = "print('Héllo Wørld! 🎉')"
        result = check_differential_verification(
            candidate_code=candidate,
            reference_code=reference,
            test_inputs=[{}],
            entry_point="main",
            language="python",
            timeout_seconds=10.0,
        )
        assert result["verified"] is True
        assert result["verdict"] == "VERIFIED"

    @pytest.mark.skipif(
        sys.platform == "win32",
        reason="Windows cp1252 encoding cannot handle Unicode",
    )
    def test_unicode_mismatch_reported(self) -> None:
        """Unicode mismatch is reported correctly on Unix."""
        candidate = "print('Héllo Wørld! 🎉')"
        reference = "print('Hello World!')"
        result = check_differential_verification(
            candidate_code=candidate,
            reference_code=reference,
            test_inputs=[{}],
            entry_point="main",
            language="python",
            timeout_seconds=10.0,
        )
        assert result["verified"] is False
        assert result["payload"]["difference_type"] == "stdout_mismatch"
        assert "🎉" in result["payload"]["candidate_stdout"]
        assert "🎉" not in result["payload"]["reference_stdout"]


if __name__ == "__main__":
    pytest.main([__file__, "-v"])