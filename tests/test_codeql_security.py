"""Tests for CW-05 CodeQL and Security Analysis.

Covers:
- Vulnerable fixtures detection
- Unsupported languages handling
- Scanner failures (unavailable, timeout, malformed output)
- Path normalization issues
- Finding extraction, severity, source location
- Distinguishing static findings from runtime failures
- Preventing unsupported VERIFIED results
"""

from __future__ import annotations

import json
import subprocess
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

import httpx
import pytest

from kernel.schema import Verdict
from modules import code_witness as cw


def _client(handler: Callable[[httpx.Request], httpx.Response]) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(handler))


# ---------------------------------------------------------------------------
# Fixtures and helpers
# ---------------------------------------------------------------------------

FIXED_NOW = cw.datetime(2026, 6, 1, 12, 0, 0)

# Sample SARIF with various security findings
_SAMPLE_SARIF = {
    "version": "2.1.0",
    "runs": [
        {
            "tool": {
                "driver": {
                    "name": "CodeQL",
                    "rules": [
                        {
                            "id": "py/sql-injection",
                            "name": "SQL Injection",
                            "shortDescription": {"text": "Query built from user input"},
                            "properties": {
                                "security-severity": "8.8",
                                "tags": ["security", "external/cwe/cwe-089"],
                            },
                        },
                        {
                            "id": "py/command-line-injection",
                            "name": "Command Injection",
                            "shortDescription": {"text": "Command built from user input"},
                            "properties": {
                                "security-severity": "9.5",
                                "tags": ["security", "external/cwe/cwe-078"],
                            },
                        },
                        {
                            "id": "py/path-injection",
                            "name": "Path Traversal",
                            "shortDescription": {"text": "Path built from user input"},
                            "properties": {
                                "security-severity": "7.5",
                                "tags": ["security", "external/cwe/cwe-022"],
                            },
                        },
                        {
                            "id": "py/unsafe-deserialization",
                            "name": "Unsafe Deserialization",
                            "shortDescription": {"text": "Untrusted deserialization"},
                            "properties": {
                                "security-severity": "8.0",
                                "tags": ["security", "external/cwe/cwe-502"],
                            },
                        },
                        {
                            "id": "py/hardcoded-credentials",
                            "name": "Hardcoded Credentials",
                            "shortDescription": {"text": "Secret in source code"},
                            "properties": {
                                "security-severity": "6.5",
                                "tags": ["security", "external/cwe/cwe-798"],
                            },
                        },
                        {
                            "id": "py/unused-import",
                            "name": "Unused Import",
                            "shortDescription": {"text": "Import not used"},
                            "properties": {"tags": ["style"]},
                        },
                    ]
                }
            },
            "results": [
                {
                    "ruleId": "py/sql-injection",
                    "message": {"text": "Query built from user-controlled input"},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": "target.py"},
                                "region": {"startLine": 12, "endLine": 12}
                            }
                        }
                    ]
                },
                {
                    "ruleId": "py/command-line-injection",
                    "message": {"text": "Command built from user-controlled input"},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": "target.py"},
                                "region": {"startLine": 25, "endLine": 25}
                            }
                        }
                    ]
                },
                {
                    "ruleId": "py/path-injection",
                    "message": {"text": "Path built from user-controlled input"},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": "target.py"},
                                "region": {"startLine": 30}
                            }
                        }
                    ]
                },
                {
                    "ruleId": "py/unsafe-deserialization",
                    "message": {"text": "Untrusted pickle load"},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": "target.py"},
                                "region": {"startLine": 45, "endLine": 46}
                            }
                        }
                    ]
                },
                {
                    "ruleId": "py/hardcoded-credentials",
                    "message": {"text": "Hardcoded API key found"},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": "target.py"},
                                "region": {"startLine": 1}
                            }
                        }
                    ]
                },
                {
                    "ruleId": "py/unused-import",
                    "message": {"text": "Unused import 'os'"},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": "target.py"},
                                "region": {"startLine": 2}
                            }
                        }
                    ]
                },
            ]
        },
        {
            "tool": {
                "driver": {
                    "name": "CodeQL",
                    "rules": [
                        {
                            "id": "js/sql-injection",
                            "name": "JS SQL Injection",
                            "shortDescription": {"text": "JS query from user input"},
                            "properties": {
                                "security-severity": "9.0",
                                "tags": ["security", "external/cwe/cwe-089"],
                            },
                        }
                    ]
                }
            },
            "results": [
                {
                    "ruleId": "js/sql-injection",
                    "message": {"text": "Query built from user input"},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": "src/app.js"},
                                "region": {"startLine": 7, "endLine": 7}
                            }
                        }
                    ]
                }
            ]
        }
    ]
}


# Vulnerable code fixtures
PY_SQL_INJECTION = """
import sqlite3
def get_user(cursor, user_id):
    query = "SELECT * FROM users WHERE id = " + user_id
    return cursor.execute(query).fetchone()
"""

PY_COMMAND_INJECTION = """
import subprocess
def ping_host(host):
    return subprocess.run("ping " + host, shell=True)
"""

PY_PATH_TRAVERSAL = """
import os
def read_file(filename):
    return open("/data/" + filename).read()
"""

PY_UNSAFE_DESERIALIZATION = """
import pickle
def load_data(data):
    return pickle.loads(data)
"""

PY_HARDCODED_SECRET = """
API_KEY = "sk-1234567890abcdef"
def call_api():
    return API_KEY
"""

PY_CLEAN_CODE = """
def safe_query(cursor, user_id):
    query = "SELECT * FROM users WHERE id = ?"
    return cursor.execute(query, (user_id,)).fetchone()
"""

JS_SQL_INJECTION = """
const sql = require('mssql');
async function getUser(userId) {
    const query = "SELECT * FROM users WHERE id = " + userId;
    return await sql.query(query);
}
"""

JS_COMMAND_INJECTION = """
const { exec } = require('child_process');
function runCmd(cmd) {
    return exec(cmd);
}
"""

TS_UNSAFE_CODE = """
function processInput(input: string): void {
    eval(input); // Direct eval - security issue
}
"""

GO_SQL_INJECTION = """
package main
import "database/sql"
func getUser(db *sql.DB, id string) *User {
    query := "SELECT * FROM users WHERE id = " + id
    return queryRow(query)
}
"""

RUBY_COMMAND_INJECTION = """
def run_command(cmd)
  system(cmd)
end
"""


# ---------------------------------------------------------------------------
# Test Vulnerable Fixtures Detection
# ---------------------------------------------------------------------------


class TestVulnerableFixtures:
    """Test that CodeQL correctly detects known vulnerability patterns."""

    def _make_fake_runner(self, sarif_data: dict):
        """Create a fake runner that returns the given SARIF."""
        def runner(args: Sequence[str], *, timeout: float) -> subprocess.CompletedProcess[str]:
            argv = list(args)
            if argv[:2] == ["docker", "rm"]:
                return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
            return subprocess.CompletedProcess(argv, 0, stdout=json.dumps(sarif_data), stderr="")
        return runner

    def test_python_security_finding_returned(self) -> None:
        """Python code with security issues should return a finding."""
        runner = self._make_fake_runner(_SAMPLE_SARIF)
        evidence = cw.check_codeql(PY_SQL_INJECTION, filename="target.py", runner=runner)
        assert evidence is not None
        assert evidence.witness_type == "CODEQL_TAINT_FINDING"
        assert evidence.deterministic_tier == 2
        # check_codeql returns first finding - verify structure
        assert evidence.payload["ruleId"] == "py/sql-injection"
        assert evidence.payload["category"] == "sqli"
        assert evidence.payload["severity"] == "8.8"
        assert evidence.payload["line"] == 12
        assert evidence.payload["file"] == "target.py"

    def test_python_clean_code_no_findings(self) -> None:
        """Clean Python code should have no security findings."""
        # SARIF with only non-security findings
        clean_sarif = {
            "version": "2.1.0",
            "runs": [{
                "tool": {
                    "driver": {
                        "name": "CodeQL",
                        "rules": [{
                            "id": "py/unused-import",
                            "name": "Unused Import",
                            "properties": {"tags": ["style"]},
                        }]
                    }
                },
                "results": [{
                    "ruleId": "py/unused-import",
                    "message": {"text": "Unused import"},
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": {"uri": "target.py"},
                            "region": {"startLine": 1}
                        }
                    }]
                }]
            }]
        }
        runner = self._make_fake_runner(clean_sarif)
        evidence = cw.check_codeql(PY_CLEAN_CODE, filename="target.py", runner=runner)
        assert evidence is None  # No security findings

    def test_javascript_security_finding_returned(self) -> None:
        """JavaScript code with security issues should return a finding."""
        runner = self._make_fake_runner(_SAMPLE_SARIF)
        evidence = cw.check_codeql(
            JS_SQL_INJECTION, filename="src/app.js", language="javascript", runner=runner
        )
        assert evidence is not None
        assert evidence.witness_type == "CODEQL_TAINT_FINDING"
        assert evidence.deterministic_tier == 2
        # First finding in SARIF for this file is JS SQL injection
        assert evidence.payload["ruleId"] == "js/sql-injection"
        assert evidence.payload["category"] == "sqli"
        assert evidence.payload["file"] == "src/app.js"

    def test_multiple_files_batch_analysis(self) -> None:
        """Batch analysis of multiple files should work correctly."""
        sarif = _SAMPLE_SARIF
        def runner(args: Sequence[str], *, timeout: float) -> subprocess.CompletedProcess[str]:
            argv = list(args)
            if argv[:2] == ["docker", "rm"]:
                return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
            return subprocess.CompletedProcess(argv, 0, stdout=json.dumps(sarif), stderr="")

        files = {
            "target.py": PY_SQL_INJECTION,
            "src/app.js": JS_SQL_INJECTION,
            "utils.py": PY_CLEAN_CODE,
        }
        results = cw.run_codeql_batch(files, language="python", runner=runner)
        assert "target.py" in results
        assert "src/app.js" in results
        assert "utils.py" in results
        assert len(results["target.py"]) == 5  # 5 security findings
        assert len(results["src/app.js"]) == 1  # 1 JS finding
        assert results["utils.py"] == []  # No security findings


# ---------------------------------------------------------------------------
# Test Unsupported Languages
# ---------------------------------------------------------------------------


class TestUnsupportedLanguages:
    """Test handling of unsupported languages."""

    def test_unsupported_language_raises_error(self) -> None:
        """Unsupported language should raise ValueError."""
        with pytest.raises(ValueError, match="unsupported CodeQL language"):
            cw._codeql_language("rust")

    def test_unsupported_language_in_run_batch(self) -> None:
        """Unsupported language in run_codeql_batch should raise ValueError."""
        def dummy_runner(args: Sequence[str], *, timeout: float) -> Any:
            return subprocess.CompletedProcess(args, 0, stdout="{}", stderr="")

        with pytest.raises(ValueError, match="unsupported CodeQL language"):
            cw.run_codeql_batch({"target.rs": "fn main() {}"}, language="rust", runner=dummy_runner)

    def test_unsupported_language_in_check_codeql(self) -> None:
        """Unsupported language in check_codeql should raise ValueError."""
        def dummy_runner(args: Sequence[str], *, timeout: float) -> Any:
            return subprocess.CompletedProcess(args, 0, stdout="{}", stderr="")

        with pytest.raises(ValueError, match="unsupported CodeQL language"):
            cw.check_codeql(
                "fn main() {}", filename="target.rs", language="rust", runner=dummy_runner
            )

    def test_language_inference_from_filename(self) -> None:
        """Language should be inferred from filename when not specified."""
        assert cw._infer_codeql_language("target.py") == "python"
        assert cw._infer_codeql_language("script.js") == "javascript"
        assert cw._infer_codeql_language("app.ts") == "javascript"
        assert cw._infer_codeql_language("component.jsx") == "javascript"
        assert cw._infer_codeql_language("file.mjs") == "javascript"
        assert cw._infer_codeql_language("unknown.xyz") == "python"  # Default to python


# ---------------------------------------------------------------------------
# Test Path Normalization
# ---------------------------------------------------------------------------


class TestPathNormalization:
    """Test source-file and finding-path normalization."""

    def test_validate_relative_filename_safe(self) -> None:
        """Safe relative filenames should pass validation."""
        assert cw._validate_relative_filename("target.py") == "target.py"
        assert cw._validate_relative_filename("src/app.py") == "src/app.py"
        assert cw._validate_relative_filename("nested/deep/file.py") == "nested/deep/file.py"
        assert cw._validate_relative_filename("file-with-dashes.py") == "file-with-dashes.py"
        assert (
            cw._validate_relative_filename("file_with_underscores.py")
            == "file_with_underscores.py"
        )

    def test_validate_relative_filename_rejects_absolute(self) -> None:
        """Absolute paths should be rejected."""
        with pytest.raises(ValueError, match="must be a safe relative path"):
            cw._validate_relative_filename("/abs/path.py")
        with pytest.raises(ValueError, match="must be relative"):
            cw._validate_relative_filename("C:\\Windows\\file.py")

    def test_validate_relative_filename_rejects_traversal(self) -> None:
        """Directory traversal attempts should be rejected."""
        with pytest.raises(ValueError, match="must be a safe relative path"):
            cw._validate_relative_filename("../escape.py")
        with pytest.raises(ValueError, match="must be a safe relative path"):
            cw._validate_relative_filename("src/../escape.py")
        with pytest.raises(ValueError, match="must be a safe relative path"):
            cw._validate_relative_filename("./src/../escape.py")

    def test_validate_relative_filename_normalizes_windows(self) -> None:
        """Windows-style paths should be normalized."""
        assert cw._validate_relative_filename("src\\app.py") == "src/app.py"
        assert cw._validate_relative_filename("nested\\deep\\file.py") == "nested/deep/file.py"

    def test_normalize_uri_handles_file_scheme(self) -> None:
        """file:// URIs should be normalized correctly."""
        assert cw._normalize_uri("file:///work/src/app.py") == "/work/src/app.py"
        assert cw._normalize_uri("file:///C:/work/src/app.py") == "/C:/work/src/app.py"

    def test_uri_matches_target_various_formats(self) -> None:
        """URI matching should handle various path formats."""
        target = "src/app.py"
        assert cw._uri_matches_target("src/app.py", target)
        assert cw._uri_matches_target("file:///work/src/app.py", target)
        assert cw._uri_matches_target("/work/src/app.py", target)
        assert cw._uri_matches_target("./src/app.py", target)
        # Windows paths
        assert cw._uri_matches_target("src\\app.py", target)
        # Should not match different files
        assert not cw._uri_matches_target("other.py", target)
        assert not cw._uri_matches_target("src/other.py", target)

    def test_location_matches_with_region(self) -> None:
        """Location matching should extract line numbers correctly."""
        location = {
            "physicalLocation": {
                "artifactLocation": {"uri": "src/app.py"},
                "region": {"startLine": 42, "endLine": 45}
            }
        }
        ok, info = cw._location_matches(location, "src/app.py")
        assert ok is True
        assert info["region"]["startLine"] == 42
        assert info["region"]["endLine"] == 45

    def test_location_matches_missing_region(self) -> None:
        """Location matching should handle missing region gracefully."""
        location = {
            "physicalLocation": {
                "artifactLocation": {"uri": "src/app.py"}
            }
        }
        ok, info = cw._location_matches(location, "src/app.py")
        assert ok is True
        # When region is missing, it returns empty dict
        assert info["region"] == {}


# ---------------------------------------------------------------------------
# Test Finding Extraction, Severity, Source Location
# ---------------------------------------------------------------------------


class TestFindingExtraction:
    """Test SARIF finding extraction with proper severity and location."""

    def test_severity_from_security_severity_property(self) -> None:
        """Severity should be extracted from security-severity property."""
        sarif = {
            "version": "2.1.0",
            "runs": [{
                "tool": {
                    "driver": {
                        "name": "CodeQL",
                        "rules": [{
                            "id": "py/sql-injection",
                            "properties": {"security-severity": "9.5", "tags": ["security"]},
                        }]
                    }
                },
                "results": [{
                    "ruleId": "py/sql-injection",
                    "message": {"text": "SQL injection"},
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": {"uri": "target.py"},
                            "region": {"startLine": 10}
                        }
                    }]
                }]
            }]
        }
        findings = cw.parse_sarif_findings(sarif, "target.py")
        assert len(findings) == 1
        assert findings[0].payload["severity"] == "9.5"

    def test_severity_from_level_fallback(self) -> None:
        """Severity should fall back to result level."""
        sarif = {
            "version": "2.1.0",
            "runs": [{
                "tool": {
                    "driver": {
                        "name": "CodeQL",
                        "rules": [{
                            "id": "py/some-rule",
                            "properties": {"tags": ["security"]},
                        }]
                    }
                },
                "results": [{
                    "ruleId": "py/some-rule",
                    "level": "error",
                    "message": {"text": "Security issue"},
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": {"uri": "target.py"},
                            "region": {"startLine": 10}
                        }
                    }]
                }]
            }]
        }
        findings = cw.parse_sarif_findings(sarif, "target.py")
        assert len(findings) == 1
        assert findings[0].payload["severity"] == "error"

    def test_severity_from_properties_fallback(self) -> None:
        """Severity should fall back to properties severity."""
        sarif = {
            "version": "2.1.0",
            "runs": [{
                "tool": {
                    "driver": {
                        "name": "CodeQL",
                        "rules": [{
                            "id": "py/some-rule",
                            "properties": {"severity": "high", "tags": ["security"]},
                        }]
                    }
                },
                "results": [{
                    "ruleId": "py/some-rule",
                    "message": {"text": "Security issue"},
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": {"uri": "target.py"},
                            "region": {"startLine": 10}
                        }
                    }]
                }]
            }]
        }
        findings = cw.parse_sarif_findings(sarif, "target.py")
        assert len(findings) == 1
        assert findings[0].payload["severity"] == "high"

    def test_message_from_markdown_fallback(self) -> None:
        """Message should use markdown when text is not available."""
        sarif = {
            "version": "2.1.0",
            "runs": [{
                "tool": {
                    "driver": {
                        "name": "CodeQL",
                        "rules": [{
                            "id": "py/sql-injection",
                            "properties": {"tags": ["security"]},
                        }]
                    }
                },
                "results": [{
                    "ruleId": "py/sql-injection",
                    "message": {"markdown": "**SQL Injection** detected"},
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": {"uri": "target.py"},
                            "region": {"startLine": 10}
                        }
                    }]
                }]
            }]
        }
        findings = cw.parse_sarif_findings(sarif, "target.py")
        assert len(findings) == 1
        assert "**SQL Injection**" in findings[0].payload["message"]

    def test_message_from_rule_metadata_fallback(self) -> None:
        """Message should fall back to rule metadata descriptions."""
        sarif = {
            "version": "2.1.0",
            "runs": [{
                "tool": {
                    "driver": {
                        "name": "CodeQL",
                        "rules": [{
                            "id": "py/sql-injection",
                            "shortDescription": {"text": "SQL injection from user input"},
                            "fullDescription": {"text": "Full description of SQL injection"},
                            "properties": {"tags": ["security"]},
                        }]
                    }
                },
                "results": [{
                    "ruleId": "py/sql-injection",
                    "message": {},
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": {"uri": "target.py"},
                            "region": {"startLine": 10}
                        }
                    }]
                }]
            }]
        }
        findings = cw.parse_sarif_findings(sarif, "target.py")
        assert len(findings) == 1
        assert "SQL injection from user input" in findings[0].payload["message"]

    def test_end_line_included_when_available(self) -> None:
        """End line should be included in payload when available."""
        sarif = {
            "version": "2.1.0",
            "runs": [{
                "tool": {
                    "driver": {
                        "name": "CodeQL",
                        "rules": [{
                            "id": "py/sql-injection",
                            "properties": {"tags": ["security"]},
                        }]
                    }
                },
                "results": [{
                    "ruleId": "py/sql-injection",
                    "message": {"text": "SQL injection"},
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": {"uri": "target.py"},
                            "region": {"startLine": 10, "endLine": 15}
                        }
                    }]
                }]
            }]
        }
        findings = cw.parse_sarif_findings(sarif, "target.py")
        assert len(findings) == 1
        assert findings[0].payload["endLine"] == 15

    def test_artifact_uri_preserved(self) -> None:
        """Original artifact URI should be preserved in payload."""
        sarif = {
            "version": "2.1.0",
            "runs": [{
                "tool": {
                    "driver": {
                        "name": "CodeQL",
                        "rules": [{
                            "id": "py/sql-injection",
                            "properties": {"tags": ["security"]},
                        }]
                    }
                },
                "results": [{
                    "ruleId": "py/sql-injection",
                    "message": {"text": "SQL injection"},
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": {"uri": "file:///work/src/app.py"},
                            "region": {"startLine": 10}
                        }
                    }]
                }]
            }]
        }
        findings = cw.parse_sarif_findings(sarif, "src/app.py")
        assert len(findings) == 1
        assert findings[0].payload["artifact_uri"] == "file:///work/src/app.py"


# ---------------------------------------------------------------------------
# Test Scanner Failures
# ---------------------------------------------------------------------------


class TestScannerFailures:
    """Test handling of scanner unavailability, execution failures, and timeouts."""

    def test_docker_unavailable_raises_codeql_unavailable(self) -> None:
        """Missing Docker should raise CodeQLUnavailableError."""
        def missing_docker(args: Sequence[str], *, timeout: float) -> Any:
            raise FileNotFoundError("docker not found")

        with pytest.raises(cw.CodeQLUnavailableError) as exc_info:
            cw.check_codeql("x = 1", runner=missing_docker)
        diagnostic = exc_info.value.diagnostic
        assert diagnostic["kind"] == "codeql_unavailable"
        assert diagnostic["tool"] == "docker"
        assert "not found" in diagnostic["message"].lower()

    def test_permission_denied_raises_codeql_unavailable(self) -> None:
        """Permission denied should raise CodeQLUnavailableError."""
        def perm_denied(args: Sequence[str], *, timeout: float) -> Any:
            raise PermissionError("permission denied")

        with pytest.raises(cw.CodeQLUnavailableError) as exc_info:
            cw.check_codeql("x = 1", runner=perm_denied)
        diagnostic = exc_info.value.diagnostic
        assert diagnostic["kind"] == "codeql_unavailable"

    def test_os_error_raises_codeql_unavailable(self) -> None:
        """OS errors should raise CodeQLUnavailableError."""
        def os_err(args: Sequence[str], *, timeout: float) -> Any:
            raise OSError("docker daemon not running")

        with pytest.raises(cw.CodeQLUnavailableError) as exc_info:
            cw.check_codeql("x = 1", runner=os_err)
        diagnostic = exc_info.value.diagnostic
        assert diagnostic["kind"] == "codeql_unavailable"

    def test_timeout_raises_codeql_execution_error(self) -> None:
        """Timeout should raise CodeQLExecutionError with timeout kind."""
        def timing_out(args: Sequence[str], *, timeout: float) -> Any:
            raise subprocess.TimeoutExpired(args, timeout)

        with pytest.raises(cw.CodeQLExecutionError) as exc_info:
            cw.check_codeql("x = 1", timeout=0.25, runner=timing_out)
        diagnostic = exc_info.value.diagnostic
        assert diagnostic["kind"] == "codeql_timeout"
        assert diagnostic["timeout_seconds"] == 0.25

    def test_missing_image_raises_codeql_unavailable(self) -> None:
        """Missing Docker image should raise CodeQLUnavailableError."""
        def missing_image(
            args: Sequence[str], *, timeout: float
        ) -> subprocess.CompletedProcess[str]:
            argv = list(args)
            if argv[:2] == ["docker", "rm"]:
                return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
            return subprocess.CompletedProcess(
                argv,
                125,
                stdout="",
                stderr="Unable to find image 'pramana-codeql-sandbox:latest' locally",
            )

        with pytest.raises(cw.CodeQLUnavailableError) as exc_info:
            cw.check_codeql("x = 1", runner=missing_image)
        diagnostic = exc_info.value.diagnostic
        assert diagnostic["kind"] == "codeql_unavailable"

    def test_nonzero_exit_raises_codeql_execution_error(self) -> None:
        """Non-zero exit code should raise CodeQLExecutionError."""
        def failing(args: Sequence[str], *, timeout: float) -> subprocess.CompletedProcess[str]:
            argv = list(args)
            if argv[:2] == ["docker", "rm"]:
                return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
            return subprocess.CompletedProcess(
                argv, 1, stdout="", stderr="A fatal error occurred"
            )

        with pytest.raises(cw.CodeQLExecutionError) as exc_info:
            cw.check_codeql("x = 1", runner=failing)
        diagnostic = exc_info.value.diagnostic
        assert diagnostic["kind"] == "codeql_failed"
        assert diagnostic["exit_code"] == 1

    def test_invalid_sarif_raises_codeql_execution_error(self) -> None:
        """Invalid SARIF output should raise CodeQLExecutionError."""
        def invalid_sarif(
            args: Sequence[str], *, timeout: float
        ) -> subprocess.CompletedProcess[str]:
            argv = list(args)
            if argv[:2] == ["docker", "rm"]:
                return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
            return subprocess.CompletedProcess(argv, 0, stdout="not valid json", stderr="")

        with pytest.raises(cw.CodeQLExecutionError) as exc_info:
            cw.check_codeql("x = 1", runner=invalid_sarif)
        diagnostic = exc_info.value.diagnostic
        assert diagnostic["kind"] == "codeql_invalid_sarif"

    def test_missing_runs_raises_codeql_execution_error(self) -> None:
        """SARIF without runs should raise CodeQLExecutionError."""
        def missing_runs(
            args: Sequence[str], *, timeout: float
        ) -> subprocess.CompletedProcess[str]:
            argv = list(args)
            if argv[:2] == ["docker", "rm"]:
                return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
            return subprocess.CompletedProcess(
                argv, 0, stdout=json.dumps({"version": "2.1.0"}), stderr=""
            )

        with pytest.raises(cw.CodeQLExecutionError) as exc_info:
            cw.check_codeql("x = 1", runner=missing_runs)
        diagnostic = exc_info.value.diagnostic
        assert diagnostic["kind"] == "codeql_invalid_sarif"

    def test_cleanup_failure_raises_codeql_execution_error(self) -> None:
        """Container cleanup failure should raise CodeQLExecutionError."""
        def cleanup_fails(
            args: Sequence[str], *, timeout: float
        ) -> subprocess.CompletedProcess[str]:
            argv = list(args)
            if argv[:2] == ["docker", "rm"]:
                return subprocess.CompletedProcess(
                    argv, 1, stdout="", stderr="Error: cannot remove container"
                )
            return subprocess.CompletedProcess(
                argv, 0, stdout=json.dumps({"version": "2.1.0", "runs": []}), stderr=""
            )

        with pytest.raises(cw.CodeQLExecutionError) as exc_info:
            cw.check_codeql("x = 1", runner=cleanup_fails)
        diagnostic = exc_info.value.diagnostic
        assert diagnostic["kind"] == "codeql_cleanup_failed"
        assert diagnostic["cleanup"]["removed"] is False


# ---------------------------------------------------------------------------
# Test Distinguishing Static Findings from Runtime Failures
# ---------------------------------------------------------------------------


class TestStaticVsRuntime:
    """Test that static security findings are distinguished from runtime failures."""

    def test_codeql_findings_are_static_security(self) -> None:
        """CodeQL findings should be static security analysis, not runtime."""
        def runner(args: Sequence[str], *, timeout: float) -> subprocess.CompletedProcess[str]:
            argv = list(args)
            if argv[:2] == ["docker", "rm"]:
                return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
            return subprocess.CompletedProcess(
                argv, 0, stdout=json.dumps(_SAMPLE_SARIF), stderr=""
            )

        evidence = cw.check_codeql(PY_SQL_INJECTION, filename="target.py", runner=runner)
        assert evidence is not None
        # Should be a static analysis finding
        assert evidence.witness_type == "CODEQL_TAINT_FINDING"
        assert evidence.deterministic_tier == 2
        # Should have security category
        assert evidence.payload["category"] in {"sqli", "command_injection", "path_traversal", 
                                                  "unsafe_deserialization", "hardcoded_secrets"}

    def test_runtime_failure_produces_diagnostic_not_finding(self) -> None:
        """Runtime failures should produce diagnostics, not security findings."""
        def runtime_failure(
            args: Sequence[str], *, timeout: float
        ) -> subprocess.CompletedProcess[str]:
            argv = list(args)
            if argv[:2] == ["docker", "rm"]:
                return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
            return subprocess.CompletedProcess(
                argv, 1, stdout="", stderr="Traceback: ZeroDivisionError"
            )

        with pytest.raises(cw.CodeQLExecutionError) as exc_info:
            cw.check_codeql("x = 1", runner=runtime_failure)
        # Should be an execution error, not a security finding
        assert exc_info.value.diagnostic["kind"] == "codeql_failed"

    def test_invalid_codeql_input_produces_diagnostic(self) -> None:
        """Invalid input (bad filename/language) should produce structured diagnostic."""
        task = {
            "task_id": "TEST",
            "language": "python",
            "prompt": "Test",
            "candidate_code": "x = 1",
            "filename": "../bad.py",  # Invalid filename
        }
        outcome = cw.run_trial(
            task,
            trial_index=0,
            seed=0,
            codeql_runner=lambda *a, **k: subprocess.CompletedProcess(a, 0, stdout="{}", stderr=""),
            subprocess_runner=lambda *a, **k: subprocess.CompletedProcess(
                a, 0, stdout="1 passed", stderr=""
            ),
            now=FIXED_NOW,
        )
        # Should be HUMAN_REVIEW_REQUIRED with diagnostic
        assert outcome.verdict is Verdict.HUMAN_REVIEW_REQUIRED
        assert outcome.witness is not None
        assert outcome.witness.witness_type == "CODEQL_DIAGNOSTIC"
        assert outcome.witness.payload["kind"] == "codeql_invalid_input"
        assert outcome.witness.payload["field"] == "filename"


# ---------------------------------------------------------------------------
# Test Preventing Unsupported VERIFIED Results
# ---------------------------------------------------------------------------


class TestNoUnsupportedVerified:
    """Test that scanner failures cannot produce unsupported VERIFIED results."""

    def test_unavailable_codeql_prevents_verified(self) -> None:
        """CodeQL unavailability should prevent VERDICT.VERIFIED."""
        def missing_docker(args: Sequence[str], *, timeout: float) -> Any:
            raise FileNotFoundError("docker not found")

        task = {
            "task_id": "TEST",
            "language": "python",
            "prompt": "Test",
            "candidate_code": "def f(): return 1",
            "property_test_code": "",
        }
        outcome = cw.run_trial(
            task,
            trial_index=0,
            seed=0,
            codeql_runner=missing_docker,
            subprocess_runner=lambda *a, **k: subprocess.CompletedProcess(
                a, 0, stdout="1 passed", stderr=""
            ),
            now=FIXED_NOW,
        )
        assert outcome.verdict is Verdict.HUMAN_REVIEW_REQUIRED
        assert outcome.verdict is not Verdict.VERIFIED

    def test_codeql_timeout_prevents_verified(self) -> None:
        """CodeQL timeout should prevent VERDICT.VERIFIED."""
        def timeout_runner(args: Sequence[str], *, timeout: float) -> Any:
            raise subprocess.TimeoutExpired(args, timeout)

        task = {
            "task_id": "TEST",
            "language": "python",
            "prompt": "Test",
            "candidate_code": "def f(): return 1",
            "property_test_code": "",
        }
        outcome = cw.run_trial(
            task,
            trial_index=0,
            seed=0,
            codeql_runner=timeout_runner,
            subprocess_runner=lambda *a, **k: subprocess.CompletedProcess(
                a, 0, stdout="1 passed", stderr=""
            ),
            now=FIXED_NOW,
        )
        assert outcome.verdict is Verdict.HUMAN_REVIEW_REQUIRED
        assert outcome.verdict is not Verdict.VERIFIED

    def test_codeql_invalid_sarif_prevents_verified(self) -> None:
        """Invalid SARIF should prevent VERDICT.VERIFIED."""
        def invalid_sarif(
            args: Sequence[str], *, timeout: float
        ) -> subprocess.CompletedProcess[str]:
            argv = list(args)
            if argv[:2] == ["docker", "rm"]:
                return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
            return subprocess.CompletedProcess(argv, 0, stdout="not json", stderr="")

        task = {
            "task_id": "TEST",
            "language": "python",
            "prompt": "Test",
            "candidate_code": "def f(): return 1",
            "property_test_code": "",
        }
        outcome = cw.run_trial(
            task,
            trial_index=0,
            seed=0,
            codeql_runner=invalid_sarif,
            subprocess_runner=lambda *a, **k: subprocess.CompletedProcess(
                a, 0, stdout="1 passed", stderr=""
            ),
            now=FIXED_NOW,
        )
        assert outcome.verdict is Verdict.HUMAN_REVIEW_REQUIRED
        assert outcome.verdict is not Verdict.VERIFIED

    def test_clean_codeql_allows_verified(self) -> None:
        """Clean CodeQL (no findings) should allow VERDICT.VERIFIED when other tiers pass."""
        def clean_codeql(
            args: Sequence[str], *, timeout: float
        ) -> subprocess.CompletedProcess[str]:
            argv = list(args)
            if argv[:2] == ["docker", "rm"]:
                return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
            return subprocess.CompletedProcess(
                argv, 0, stdout=json.dumps({"version": "2.1.0", "runs": []}), stderr=""
            )

        def handler(request):
            return httpx.Response(
                200,
                json={"releases": {"1.0": [{"upload_time_iso_8601": "2020-01-01T00:00:00Z"}]}},
            )

        with _client(handler) as client:
            task = {
                "task_id": "TEST",
                "language": "python",
                "prompt": "Use requests",
                "candidate_code": "import requests\ndef ping(): return True",
                "property_test_code": (
                    "from hypothesis import given, strategies as st\n"
                    "@given(st.booleans())\n"
                    "def test_ping(x): assert ping() is True\n"
                ),
                "registry_client": client,
                "registry_cache_path": "/tmp/test_cache.json",
            }
            outcome = cw.run_trial(
                task,
                trial_index=0,
                seed=0,
                codeql_runner=clean_codeql,
                subprocess_runner=lambda *a, **k: subprocess.CompletedProcess(
                    a, 0, stdout="1 passed", stderr=""
                ),
                now=FIXED_NOW,
            )
            assert outcome.verdict is Verdict.VERIFIED


# ---------------------------------------------------------------------------
# Test Malformed Output Handling
# ---------------------------------------------------------------------------


class TestMalformedOutput:
    """Test handling of malformed SARIF output."""

    def test_empty_sarif_results(self) -> None:
        """Empty results should produce no findings."""
        sarif = {"version": "2.1.0", "runs": [{"results": []}]}
        findings = cw.parse_sarif_findings(sarif, "target.py")
        assert findings == []

    def test_missing_tool_driver(self) -> None:
        """Missing tool driver should be handled gracefully."""
        sarif = {"version": "2.1.0", "runs": [{}]}
        findings = cw.parse_sarif_findings(sarif, "target.py")
        assert findings == []

    def test_non_list_runs(self) -> None:
        """Non-list runs should be handled gracefully."""
        sarif = {"version": "2.1.0", "runs": "not-a-list"}
        findings = cw.parse_sarif_findings(sarif, "target.py")
        assert findings == []

    def test_non_list_results(self) -> None:
        """Non-list results should be handled gracefully."""
        sarif = {"version": "2.1.0", "runs": [{"results": "not-a-list"}]}
        findings = cw.parse_sarif_findings(sarif, "target.py")
        assert findings == []

    def test_non_mapping_result(self) -> None:
        """Non-mapping result should be skipped."""
        sarif = {"version": "2.1.0", "runs": [{"results": ["not-a-mapping"]}]}
        findings = cw.parse_sarif_findings(sarif, "target.py")
        assert findings == []

    def test_non_mapping_location(self) -> None:
        """Non-mapping location should be skipped."""
        sarif = {
            "version": "2.1.0",
            "runs": [{
                "tool": {"driver": {"name": "CodeQL", "rules": []}},
                "results": [{
                    "ruleId": "test",
                    "locations": ["not-a-mapping"]
                }]
            }]
        }
        findings = cw.parse_sarif_findings(sarif, "target.py")
        assert findings == []

    def test_non_mapping_physical_location(self) -> None:
        """Non-mapping physical location should be skipped."""
        sarif = {
            "version": "2.1.0",
            "runs": [{
                "tool": {"driver": {"name": "CodeQL", "rules": []}},
                "results": [{
                    "ruleId": "test",
                    "locations": [{
                        "physicalLocation": "not-a-mapping"
                    }]
                }]
            }]
        }
        findings = cw.parse_sarif_findings(sarif, "target.py")
        assert findings == []

    def test_rule_index_fallback(self) -> None:
        """Rule index should be used when ruleId is missing."""
        sarif = {
            "version": "2.1.0",
            "runs": [{
                "tool": {
                    "driver": {
                        "name": "CodeQL",
                        "rules": [{
                            "id": "py/sql-injection",
                            "properties": {"security-severity": "8.8", "tags": ["security"]},
                        }]
                    }
                },
                "results": [{
                    "ruleIndex": 0,
                    "message": {"text": "SQL injection"},
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": {"uri": "target.py"},
                            "region": {"startLine": 10}
                        }
                    }]
                }]
            }]
        }
        findings = cw.parse_sarif_findings(sarif, "target.py")
        assert len(findings) == 1
        assert findings[0].payload["ruleId"] == "py/sql-injection"


# ---------------------------------------------------------------------------
# Test Integration with Full Pipeline
# ---------------------------------------------------------------------------


class TestCodeQLIntegration:
    """Test CodeQL integration with full priority chain."""

    def test_tier2_codeql_falsifies_before_tier3(self) -> None:
        """Tier-2 CodeQL should run before Tier-3 differential verification (after Tier-1 PBT)."""
        codeql_falsified = False
        pbt_called = False
        
        def codeql_runner(
            args: Sequence[str], *, timeout: float
        ) -> subprocess.CompletedProcess[str]:
            nonlocal codeql_falsified
            argv = list(args)
            if argv[:2] == ["docker", "rm"]:
                return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
            codeql_falsified = True
            return subprocess.CompletedProcess(
                argv, 0, stdout=json.dumps(_SAMPLE_SARIF), stderr=""
            )

        def pbt_runner(args: Sequence[str], *, timeout: float) -> subprocess.CompletedProcess[str]:
            nonlocal pbt_called
            pbt_called = True
            argv = list(args)
            if argv[:2] == ["docker", "rm"]:
                return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
            # Return a passing result so Tier-1 doesn't falsify
            return subprocess.CompletedProcess(argv, 0, stdout="1 passed\n", stderr="")

        def must_not_run_diff(args: Sequence[str], *, timeout: float) -> Any:
            raise AssertionError("Differential should not run if CodeQL falsifies")

        task = {
            "task_id": "TEST",
            "language": "python",
            "prompt": "Test",
            "candidate_code": PY_SQL_INJECTION,
            "reference_code": PY_CLEAN_CODE,
            "property_test_code": (
                "from hypothesis import given, strategies as st\n"
                "@given(st.integers())\n"
                "def test_f(x): assert True"
            ),
        }
        outcome = cw.run_trial(
            task,
            trial_index=0,
            seed=0,
            subprocess_runner=pbt_runner,
            codeql_runner=codeql_runner,
            now=FIXED_NOW,
        )
        assert outcome.verdict is Verdict.FALSIFIED
        assert outcome.witness.witness_type == "CODEQL_TAINT_FINDING"
        assert outcome.witness.deterministic_tier == 2
        assert codeql_falsified is True
        assert pbt_called is True  # PBT runs before CodeQL

    def test_tier2_codeql_does_not_run_if_tier0_falsifies(self) -> None:
        """Tier-2 should not run if Tier-0 already falsifies."""
        import httpx
        
        codeql_called = False
        
        def codeql_runner(args: Sequence[str], *, timeout: float) -> Any:
            nonlocal codeql_called
            codeql_called = True
            return subprocess.CompletedProcess(args, 0, stdout="{}", stderr="")

        def handler(request):
            return httpx.Response(404)

        task = {
            "task_id": "TEST",
            "language": "python",
            "prompt": "Use a package",
            "candidate_code": "import ghost_pkg\ndef f(): return 1",
            "property_test_code": "def test_f(): assert f() == 1",
            "registry_cache_path": "/tmp/test_cache.json",
        }
        
        with _client(handler) as client:
            task["registry_client"] = client
            outcome = cw.run_trial(
                task,
                trial_index=0,
                seed=0,
                codeql_runner=codeql_runner,
                subprocess_runner=lambda *a, **k: subprocess.CompletedProcess(
                    a, 0, stdout="1 passed", stderr=""
                ),
                now=FIXED_NOW,
            )
        
        assert outcome.verdict is Verdict.FALSIFIED
        assert outcome.witness.witness_type == "SLOPSQUATTING_PACKAGE"
        assert codeql_called is False

    def test_tier2_codeql_does_not_run_if_tier1_falsifies(self) -> None:
        """Tier-2 should not run if Tier-1 already falsifies."""
        codeql_called = False
        
        def codeql_runner(args: Sequence[str], *, timeout: float) -> Any:
            nonlocal codeql_called
            codeql_called = True
            return subprocess.CompletedProcess(args, 0, stdout="{}", stderr="")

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

        task = {
            "task_id": "TEST",
            "language": "python",
            "prompt": "Test",
            "candidate_code": "def f(x): return 0",
            "property_test_code": (
                "from hypothesis import given, strategies as st\n"
                "@given(st.integers(min_value=1))\n"
                "def test_positive(value): assert f(value) > 0"
            ),
        }
        outcome = cw.run_trial(
            task,
            trial_index=0,
            seed=0,
            codeql_runner=codeql_runner,
            subprocess_runner=pbt_counterexample,
            now=FIXED_NOW,
        )
        assert outcome.verdict is Verdict.FALSIFIED
        assert outcome.witness.witness_type == "PBT_COUNTEREXAMPLE"
        assert codeql_called is False

    def test_diagnostic_aggregation_includes_codeql(self) -> None:
        """CodeQL diagnostics should be aggregated with other tier diagnostics."""
        def failing_registry(request):
            return httpx.Response(503, text="unavailable")

        def pbt_syntax(args: Sequence[str], *, timeout: float) -> subprocess.CompletedProcess[str]:
            argv = list(args)
            if argv[:2] == ["docker", "rm"]:
                return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
            return subprocess.CompletedProcess(
                argv, 2, stdout="ERROR: SyntaxError", stderr=""
            )

        def codeql_unavailable(args: Sequence[str], *, timeout: float) -> Any:
            raise FileNotFoundError("docker not found")

        with _client(failing_registry) as client:
            task = {
                "task_id": "TEST",
                "language": "python",
                "prompt": "Test",
                "candidate_code": "import flaky_pkg\ndef f(): return 1",
                "property_test_code": "def test_f(:\n    pass\n",
                "registry_client": client,
                "registry_cache_path": "/tmp/test_cache.json",
            }
            outcome = cw.run_trial(
                task,
                trial_index=0,
                seed=0,
                subprocess_runner=pbt_syntax,
                codeql_runner=codeql_unavailable,
                now=FIXED_NOW,
            )
        
        assert outcome.verdict is Verdict.HUMAN_REVIEW_REQUIRED
        assert outcome.witness is not None
        # Main witness should be SLOPSQUATTING_DIAGNOSTIC (tier 0)
        assert outcome.witness.witness_type == "SLOPSQUATTING_DIAGNOSTIC"
        assert outcome.witness.deterministic_tier == 0
        # Related diagnostics should include PBT and CodeQL
        payload = outcome.witness.payload
        related = payload.get("related_diagnostics", [])
        witness_types = [item["witness_type"] for item in related]
        assert "PBT_DIAGNOSTIC" in witness_types
        assert "CODEQL_DIAGNOSTIC" in witness_types


# ---------------------------------------------------------------------------
# Test Docker Command Hardening
# ---------------------------------------------------------------------------


class TestDockerCommandHardening:
    """Test that Docker commands have all required security hardening."""

    def test_codeql_command_has_all_hardened_flags(self, tmp_path: Path) -> None:
        """CodeQL Docker command should have all hardened flags."""
        command = cw.build_codeql_docker_command(
            tmp_path,
            language="python",
            container_name="pramana-codeql-test",
        )
        assert command[:3] == ["docker", "run", "--rm"]
        assert "--pull=never" in command
        assert command[command.index("--name") + 1] == "pramana-codeql-test"
        assert command[command.index("--network") + 1] == "none"
        assert "--read-only" in command
        assert command[command.index("--cap-drop") + 1] == "ALL"
        assert command[command.index("--security-opt") + 1] == "no-new-privileges"
        assert command[command.index("--pids-limit") + 1] == "128"
        assert command[command.index("--memory") + 1] == "2g"
        assert command[command.index("--memory-swap") + 1] == "2g"
        assert command[command.index("--cpus") + 1] == "1"
        assert command[command.index("--tmpfs") + 1].startswith("/tmp:rw,noexec")
        assert command[command.index("-v") + 1] == f"{tmp_path}:/work:ro"
        assert "codeql database create" in command[-1]
        assert "codeql database analyze" in command[-1]
        assert "--format=sarif-latest" in command[-1]

    def test_codeql_command_rejects_unsafe_filenames(self) -> None:
        """CodeQL should reject unsafe filenames in batch mode."""
        def dummy_runner(args: Sequence[str], *, timeout: float) -> Any:
            return subprocess.CompletedProcess(args, 0, stdout="{}", stderr="")

        with pytest.raises(ValueError):
            cw.run_codeql_batch({"../escape.py": "x = 1"}, runner=dummy_runner)
        with pytest.raises(ValueError):
            cw.run_codeql_batch({"/abs.py": "x = 1"}, runner=dummy_runner)
        with pytest.raises(ValueError):
            cw.run_codeql_batch({"C:\\Windows\\file.py": "x = 1"}, runner=dummy_runner)


# ---------------------------------------------------------------------------
# Regression Tests
# ---------------------------------------------------------------------------


class TestRegressionCW01CW02CW04:
    """Ensure CW-01, CW-02, and CW-04 functionality remains intact."""

    def test_cw01_slopsquatting_still_works(self) -> None:
        """CW-01: Tier-0 slopsquatting detection still works."""
        import httpx

        def handler(request):
            return httpx.Response(404)

        task = {
            "task_id": "REGRESSION-T0",
            "language": "python",
            "prompt": "Use a package",
            "candidate_code": "import ghost_pkg_123\ndef f(): return 1\n",
            "property_test_code": "def test_f():\n    assert f() == 1\n",
        }

        def clean_pbt(args: Sequence[str], *, timeout: float) -> subprocess.CompletedProcess[str]:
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

    def test_cw02_pbt_still_works(self) -> None:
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

    def test_cw04_differential_still_works(self) -> None:
        """CW-04: Tier-3 differential verification still works."""
        def clean_pbt(args: Sequence[str], *, timeout: float) -> subprocess.CompletedProcess[str]:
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

        # Matching code should verify
        task = {
            "task_id": "REGRESSION-T3-MATCH",
            "language": "python",
            "prompt": "Test",
            "candidate_code": "def f(x): return x * 2",
            "reference_code": "def f(x): return x * 2",
            "property_test_code": (
                "from hypothesis import given, strategies as st\n"
                "@given(st.integers())\n"
                "def test_f(x): assert f(x) == x * 2\n"
            ),
        }
        outcome = cw.run_trial(
            task,
            trial_index=0,
            seed=0,
            subprocess_runner=clean_pbt,
            codeql_runner=clean_codeql,
            now=FIXED_NOW,
        )
        assert outcome.verdict is Verdict.VERIFIED

        # Different code should falsify - use code that produces different stdout with empty input
        task2 = {
            "task_id": "REGRESSION-T3-DIFF",
            "language": "python",
            "prompt": "Test",
            "candidate_code": "print('candidate output')",
            "reference_code": "print('reference output')",
            "property_test_code": (
                "from hypothesis import given, strategies as st\n"
                "@given(st.integers())\n"
                "def test_f(x): assert True\n"
            ),
        }
        outcome2 = cw.run_trial(
            task2,
            trial_index=0,
            seed=0,
            subprocess_runner=clean_pbt,
            codeql_runner=clean_codeql,
            now=FIXED_NOW,
        )
        assert outcome2.verdict is Verdict.FALSIFIED
        assert outcome2.witness.witness_type == "DIFFERENTIAL_VERIFICATION"
        assert outcome2.witness.deterministic_tier == 3


if __name__ == "__main__":
    pytest.main([__file__, "-v"])