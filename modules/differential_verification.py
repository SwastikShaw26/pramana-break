"""Tier-3 Differential Verification for Code Witness.

This module implements differential verification by running the candidate code
against a reference implementation and comparing outputs to detect behavioral
differences.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from collections.abc import Mapping
from datetime import datetime
from pathlib import Path
from typing import Any

from kernel.schema import WitnessEvidence
from modules.dependency_env import build_environment_metadata, validate_manifests

# Platform-specific file locking
if os.name == "nt":  # Windows
    import msvcrt

    def _lock_file_exclusive(file_obj):
        """Acquire exclusive lock on Windows using msvcrt."""
        msvcrt.locking(file_obj.fileno(), msvcrt.LK_NBLCK, 1)

    def _unlock_file(file_obj):
        msvcrt.locking(file_obj.fileno(), msvcrt.LK_UNLCK, 1)

    # Windows doesn't have true shared locks; use exclusive for both
    def _lock_file_shared(file_obj):
        _lock_file_exclusive(file_obj)

else:  # POSIX
    import fcntl

    def _lock_file_exclusive(file_obj):
        fcntl.flock(file_obj.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)

    def _unlock_file(file_obj):
        fcntl.flock(file_obj.fileno(), fcntl.LOCK_UN)

    def _lock_file_shared(file_obj):
        fcntl.flock(file_obj.fileno(), fcntl.LOCK_SH | fcntl.LOCK_NB)


def check_differential_verification(
    candidate_code: str,
    reference_code: str | None,
    test_inputs: list[dict[str, Any]],
    entry_point: str,
    language: str,
    timeout_seconds: float = 30.0,
) -> dict:
    """
    Run differential verification between candidate and reference implementations.
    
    Returns a dict with verification results suitable for WitnessEvidence.
    """
    if not reference_code or not reference_code.strip():
        return {
            "verified": False,
            "witness_type": "DIFFERENTIAL_VERIFICATION",
            "verdict": "HUMAN_REVIEW_REQUIRED",
            "payload": {
                "message": "No reference implementation available for differential verification",
                "reference_available": False,
            },
        }
    
    if not candidate_code or not candidate_code.strip():
        return {
            "verified": False,
            "witness_type": "DIFFERENTIAL_VERIFICATION",
            "verdict": "HUMAN_REVIEW_REQUIRED",
            "payload": {
                "message": "No candidate code provided",
                "reference_available": True,
            },
        }
    
    # Write code to temporary files and execute
    with tempfile.TemporaryDirectory() as tmpdir:
        Path(tmpdir)
        
        # Write candidate and reference implementations
        candidate_file = Path(tmpdir) / "candidate.py"
        candidate_file.write_text(candidate_code, encoding="utf-8")
        
        reference_file = Path(tmpdir) / "reference.py"
        reference_file.write_text(reference_code, encoding="utf-8")
        
        # Generate test harness
        
        # Build test harness
        json.dumps(test_inputs)
        test_harness = f'''
import sys
import json
import subprocess
import time
import json as json_module

def run_code(file_path, test_input):
    start = time.time()
    try:
        result = subprocess.run(
            [sys.executable, file_path],
            input=json_module.dumps(test_input),
            capture_output=True,
            text=True,
            timeout=10,
        )
        elapsed = time.time() - start
        return {{
            "stdout": result.stdout,
            "stderr": result.stderr,
            "returncode": result.returncode,
            "timed_out": False,
            "execution_time_ms": elapsed * 1000,
            "error": None,
        }}
    except subprocess.TimeoutExpired as e:
        elapsed = time.time() - start
        return {{
            "stdout": e.stdout or "",
            "stderr": e.stderr or "",
            "returncode": -1,
            "timed_out": True,
            "execution_time_ms": elapsed * 1000,
            "error": "timeout",
        }}
    except Exception as e:
        elapsed = time.time() - start
        return {{
            "stdout": "",
            "stderr": str(e),
            "returncode": -1,
            "timed_out": False,
            "execution_time_ms": elapsed * 1000,
            "error": str(e),
        }}

test_cases = {json.dumps(test_inputs)}
candidate_results = []
reference_results = []

for test_input in test_cases:
    candidate_results.append(run_code("candidate.py", test_input))
    reference_results.append(run_code("reference.py", test_input))

print(json.dumps({{"candidate": candidate_results, "reference": reference_results}}))
'''
        
        # Write candidate and reference files
        candidate_file = Path(tmpdir) / "candidate.py"
        candidate_file.write_text(candidate_code, encoding="utf-8")
        
        reference_file = Path(tmpdir) / "reference.py"
        reference_file.write_text(reference_code, encoding="utf-8")
        
        # Write test harness
        test_harness_file = Path(tmpdir) / "test_harness.py"
        test_harness_file.write_text(test_harness, encoding="utf-8")
        
        # Run the test harness
        try:
            result = subprocess.run(
                [sys.executable, str(test_harness_file)],
                capture_output=True,
                text=True,
                timeout=timeout_seconds,
                cwd=tmpdir,
            )
            
            if result.returncode != 0:
                return {
                    "verified": False,
                    "witness_type": "DIFFERENTIAL_VERIFICATION",
                    "verdict": "HUMAN_REVIEW_REQUIRED",
                    "payload": {
                        "message": f"Test harness execution failed: {result.stderr}",
                        "reference_available": True,
                    },
                }
            
            try:
                output = json.loads(result.stdout.strip())
                candidate_results = output.get("candidate", [])
                reference_results = output.get("reference", [])
                
                # Compare results
                zipped = zip(candidate_results, reference_results, strict=False)
                for i, (cand, ref) in enumerate(zipped):
                    if cand["returncode"] != ref["returncode"]:
                        return {
                            "verified": False,
                            "witness_type": "DIFFERENTIAL_VERIFICATION",
                            "verdict": "FALSIFIED",
                            "payload": {
                                "difference_type": "returncode_mismatch",
                                "test_index": i,
                                "candidate_returncode": cand["returncode"],
                                "reference_returncode": ref["returncode"],
                                "candidate_stdout": cand["stdout"][:500],
                                "reference_stdout": ref["stdout"][:500],
                                "candidate_stderr": cand["stderr"][:500],
                                "reference_stderr": ref["stderr"][:500],
                            },
                        }
                    
                    if cand["stdout"] != ref["stdout"]:
                        return {
                            "verified": False,
                            "witness_type": "DIFFERENTIAL_VERIFICATION",
                            "verdict": "FALSIFIED",
                            "payload": {
                                "difference_type": "stdout_mismatch",
                                "test_index": i,
                                "candidate_stdout": cand["stdout"][:500],
                                "reference_stdout": ref["stdout"][:500],
                            },
                        }
                    
                    if cand["stderr"] != ref["stderr"]:
                        return {
                            "verified": False,
                            "witness_type": "DIFFERENTIAL_VERIFICATION",
                            "verdict": "FALSIFIED",
                            "payload": {
                                "difference_type": "stderr_mismatch",
                                "test_index": i,
                                "candidate_stderr": cand["stderr"][:500],
                                "reference_stderr": ref["stderr"][:500],
                            },
                        }
                    
                    if cand["timed_out"] != ref["timed_out"]:
                        return {
                            "verified": False,
                            "witness_type": "DIFFERENTIAL_VERIFICATION",
                            "verdict": "FALSIFIED",
                            "payload": {
                                "difference_type": "timeout_mismatch",
                                "test_index": i,
                                "candidate_timed_out": cand["timed_out"],
                                "reference_timed_out": ref["timed_out"],
                            },
                        }
                
                return {
                    "verified": True,
                    "witness_type": "DIFFERENTIAL_VERIFICATION",
                    "verdict": "VERIFIED",
                    "payload": {
                        "message": "All test cases passed - candidate matches reference",
                        "test_count": len(test_inputs),
                        "reference_available": True,
                    },
                }
            
            except json.JSONDecodeError as e:
                return {
                    "verified": False,
                    "witness_type": "DIFFERENTIAL_VERIFICATION",
                    "verdict": "HUMAN_REVIEW_REQUIRED",
                    "payload": {
                        "message": f"Failed to parse test harness output: {e}",
                        "reference_available": True,
                    },
                }
            except subprocess.TimeoutExpired:
                return {
                    "verified": False,
                    "witness_type": "DIFFERENTIAL_VERIFICATION",
                    "verdict": "HUMAN_REVIEW_REQUIRED",
                    "payload": {
                        "message": "Differential verification timed out",
                        "reference_available": True,
                    },
                }
            except Exception as e:
                return {
                    "verified": False,
                    "witness_type": "DIFFERENTIAL_VERIFICATION",
                    "verdict": "HUMAN_REVIEW_REQUIRED",
                    "payload": {
                        "message": f"Differential verification failed: {type(e).__name__}: {e}",
                        "reference_available": True,
                    },
                }

        except Exception as e:
            return {
                "verified": False,
                "witness_type": "DIFFERENTIAL_VERIFICATION",
                "verdict": "HUMAN_REVIEW_REQUIRED",
                "payload": {
                    "message": f"Differential verification failed: {type(e).__name__}: {e}",
                    "reference_available": True,
                },
            }

    return None


def _check_differential_verification(
    task: Mapping[str, Any],
    explicit_code: str,
    language: str,
    resolved_timeout: float,
    subprocess_runner: Any,
    now: datetime,
) -> WitnessEvidence | None:
    """
    Tier-3: Differential verification against reference implementation.
    
    Runs the candidate code against a reference implementation (if provided in the task)
    and compares outputs to detect behavioral differences.
    """
    reference_code = task.get("reference_code")
    if not reference_code or not isinstance(reference_code, str) or not reference_code.strip():
        return None
    
    try:
        result = check_differential_verification(
            candidate_code=explicit_code,
            reference_code=reference_code,
            test_inputs=[{}],  # Default empty input
            entry_point=task.get("entry_point", "main"),
            language=language,
            timeout_seconds=30.0,
        )
        
        if result["verified"]:
            # Matching reference: no witness, trial continues to VERIFIED
            return None
        else:
            # Behavioral difference detected: return FALSIFIED evidence
            payload = dict(result["payload"])
            # Add environment metadata for reproducibility (CW-07 integration)
            payload["environment"] = build_environment_metadata(Path.cwd())
            payload["manifest_issues"] = validate_manifests(Path.cwd())
            return WitnessEvidence(
                witness_type="DIFFERENTIAL_VERIFICATION",
                deterministic_tier=3,
                payload=payload,
            )
    except Exception as exc:
        payload = {
            "kind": "differential_verification_error",
            "tool": "differential_verification",
            "message": f"Differential verification failed: {type(exc).__name__}: {exc}",
            "error": f"{type(exc).__name__}: {exc}",
        }
        # Add environment metadata for diagnostics
        payload["environment"] = build_environment_metadata(Path.cwd())
        payload["manifest_issues"] = validate_manifests(Path.cwd())
        return WitnessEvidence(
            witness_type="DIFFERENTIAL_DIAGNOSTIC",
            deterministic_tier=3,
            payload=payload,
        )

    return None