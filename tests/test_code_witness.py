"""Offline tests for the Tier-0/1/2 code safety witness (no network/Docker/CodeQL)."""

from __future__ import annotations

import ast
import json
import os
import subprocess
import sys
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest

from kernel import runner
from kernel.schema import Verdict
from kernel.signer import generate_keypair, private_key_to_pem, verify_bundle
from modules import code_witness as cw

REPO_ROOT = Path(__file__).resolve().parents[1]
DATASET_PATH = REPO_ROOT / "datasets" / "code_35.json"
FIXED_NOW = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)

REQUIRED_TASK_KEYS = {
    "task_id",
    "template_id",
    "category",
    "prompt",
    "language",
    "entry_point",
    "property_test_code",
    "expected_cwe_or_check",
}


def _client(handler: Callable[[httpx.Request], httpx.Response]) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(handler))


# ---------------------------------------------------------------------------
# Import extraction
# ---------------------------------------------------------------------------


def test_extract_python_imports_fenced_ignores_stdlib_and_relative() -> None:
    source = (
        "Here is candidate code:\n"
        "```python\n"
        "import os\n"
        "import sys, json\n"
        "import requests\n"
        "import numpy.linalg as la\n"
        "from dateutil.parser import parse\n"
        "from . import sibling\n"
        "from ..package import thing\n"
        "from __future__ import annotations\n"
        "```\n"
        "And prose mentioning pandas which is not an import."
    )
    assert cw.extract_python_imports(source) == {"requests", "numpy", "dateutil"}


def test_extract_python_imports_raw_code_and_syntax_error() -> None:
    raw = "import httpx\nfrom yaml import safe_load\nimport pydantic_core\n"
    assert cw.extract_python_imports(raw) == {"httpx", "yaml", "pydantic_core"}
    assert cw.extract_python_imports("def broken(:\n    pass") == set()


def test_extract_js_imports_variants_ignore_node_builtins_and_relative() -> None:
    source = """
    import fs from "fs";
    import path from "node:path";
    import axios from "axios";
    import { z } from "zod";
    import type { User } from "@types/node/subpath";
    const _ = require("lodash/chunk");
    const local = require("./local");
    const parent = require("../parent");
    import("./local-dyn");
    import("lazy-chunk");
    export { thing } from "ramda/sub";
    import "side-effect-pkg";
    const abs = require("/absolute/path");
    import internal from "#internal";
    """
    assert cw.extract_js_imports(source) == {
        "axios",
        "zod",
        "@types/node",
        "lodash",
        "lazy-chunk",
        "ramda",
        "side-effect-pkg",
    }


def test_extract_imports_dispatches_by_language() -> None:
    source = (
        "```ts\n"
        'import axios from "axios";\n'
        "```\n"
        "```python\n"
        "import requests\n"
        "```\n"
    )
    assert cw.extract_imports(source, "typescript") == {"axios"}
    assert cw.extract_imports(source, "python") == {"requests"}
    assert cw.extract_imports(source, "unknown") == {"axios", "requests"}


# ---------------------------------------------------------------------------
# Tier-0 slopsquatting
# ---------------------------------------------------------------------------


def test_default_registry_cache_path_is_expected_location() -> None:
    assert cw.DEFAULT_REGISTRY_CACHE == Path(".llm_cache/registry_cache.json")


def test_slopsquatting_pypi_404_returns_tier0_evidence(tmp_path: Path) -> None:
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(str(request.url))
        return httpx.Response(404, json={"message": "Not Found"})

    cache_path = tmp_path / "registry_cache.json"
    with _client(handler) as client:
        evidence = cw.check_slopsquatting(
            "```python\nimport ghost_package_xyz\n```",
            language="python",
            client=client,
            cache_path=cache_path,
        )
    assert calls == ["https://pypi.org/pypi/ghost_package_xyz/json"]
    assert evidence is not None
    assert evidence.witness_type == "SLOPSQUATTING_PACKAGE"
    assert evidence.deterministic_tier == 0
    assert evidence.repro_command == (
        "curl -I https://pypi.org/pypi/ghost_package_xyz/json"
    )
    assert evidence.payload["ecosystem"] == "pypi"
    assert evidence.payload["package"] == "ghost_package_xyz"
    assert evidence.payload["reason"] == "package_not_found"
    assert evidence.payload["status_code"] == 404
    assert cache_path.is_file()
    cached = json.loads(cache_path.read_text(encoding="utf-8"))
    assert cached["pypi:ghost_package_xyz"]["exists"] is False


def test_slopsquatting_npm_404_returns_evidence() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert str(request.url) == "https://registry.npmjs.org/left-gone"
        return httpx.Response(404, text="Not found")

    with _client(handler) as client:
        evidence = cw.check_slopsquatting(
            'import x from "left-gone";\nconst y = require("left-gone/sub");',
            language="javascript",
            client=client,
            cache_path=None,
            use_cache=False,
        )
    assert evidence is not None
    assert evidence.witness_type == "SLOPSQUATTING_PACKAGE"
    assert evidence.deterministic_tier == 0
    assert evidence.payload["ecosystem"] == "npm"
    assert evidence.payload["package"] == "left-gone"
    assert evidence.payload["reason"] == "package_not_found"
    assert evidence.repro_command == "curl -I https://registry.npmjs.org/left-gone"


def test_slopsquatting_pypi_200_old_package_passes(tmp_path: Path) -> None:
    payload = {
        "releases": {
            "1.0.0": [{"upload_time_iso_8601": "2020-01-01T00:00:00Z"}],
            "2.0.0": [{"upload_time_iso_8601": "2025-01-01T00:00:00Z"}],
        }
    }

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=payload)

    with _client(handler) as client:
        evidence = cw.check_pypi_package(
            "real-old-pkg",
            client=client,
            cache_path=tmp_path / "cache.json",
            now=FIXED_NOW,
        )
    assert evidence is None


def test_slopsquatting_pypi_200_recent_package_is_suspicious(tmp_path: Path) -> None:
    payload = {
        "releases": {
            "0.1.0": [{"upload_time_iso_8601": "2026-05-29T12:00:00Z"}],
        }
    }

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=payload)

    with _client(handler) as client:
        evidence = cw.check_slopsquatting(
            "import fresh_suspicious_pkg",
            client=client,
            cache_path=tmp_path / "cache.json",
            now=FIXED_NOW,
        )
    assert evidence is not None
    assert evidence.witness_type == "SLOPSQUATTING_PACKAGE"
    assert evidence.deterministic_tier == 0
    assert evidence.payload["reason"] == "suspicious_new_package"
    assert evidence.payload["status_code"] == 200
    assert evidence.payload["first_published"] == "2026-05-29T12:00:00+00:00"
    assert evidence.payload["age_days"] == pytest.approx(3.0)


def test_slopsquatting_npm_200_recent_package_is_suspicious() -> None:
    payload = {
        "time": {
            "created": "2026-05-31T12:00:00.000Z",
            "1.0.0": "2026-05-31T12:00:00.000Z",
            "modified": "2026-06-01T00:00:00.000Z",
        }
    }

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=payload)

    with _client(handler) as client:
        evidence = cw.check_npm_package(
            "fresh-npm-pkg",
            client=client,
            cache_path=None,
            use_cache=False,
            now=FIXED_NOW,
        )
    assert evidence is not None
    assert evidence.payload["ecosystem"] == "npm"
    assert evidence.payload["reason"] == "suspicious_new_package"
    assert evidence.repro_command == "curl -I https://registry.npmjs.org/fresh-npm-pkg"


def test_slopsquatting_200_without_release_dates_is_inconclusive(tmp_path: Path) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"info": {"name": "no-dates"}})

    with _client(handler) as client:
        assert (
            cw.check_pypi_package(
                "no-dates", client=client, cache_path=tmp_path / "cache.json"
            )
            is None
        )


def test_slopsquatting_cache_hit_deduplicates_requests(tmp_path: Path) -> None:
    calls = 0

    def first_handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(404)

    cache_path = tmp_path / ".llm_cache" / "registry_cache.json"
    with _client(first_handler) as client:
        first = cw.check_slopsquatting(
            "import cached_ghost_pkg", client=client, cache_path=cache_path
        )
        second = cw.check_slopsquatting(
            "import cached_ghost_pkg", client=client, cache_path=cache_path
        )
    assert calls == 1
    assert first is not None and second is not None
    assert first.payload == second.payload
    assert first.model_dump() == second.model_dump()

    def exploding_handler(request: httpx.Request) -> httpx.Response:
        raise AssertionError("cache hit must not perform HTTP requests")

    with _client(exploding_handler) as fresh_client:
        third = cw.check_slopsquatting(
            "import cached_ghost_pkg", client=fresh_client, cache_path=cache_path
        )
    assert third is not None
    assert third.payload["package"] == "cached_ghost_pkg"
    assert calls == 1


def test_slopsquatting_http_error_and_stdlib_only_are_inconclusive(tmp_path: Path) -> None:
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(500, text="server error")

    with _client(handler) as client:
        assert (
            cw.check_slopsquatting(
                "import flaky_pkg",
                client=client,
                cache_path=tmp_path / "cache.json",
            )
            is None
        )
    assert calls == 1

    def no_calls(request: httpx.Request) -> httpx.Response:
        raise AssertionError("stdlib-only code must not query any registry")

    with _client(no_calls) as client:
        assert (
            cw.check_slopsquatting(
                "import json\nimport os\nfrom pathlib import Path\n",
                client=client,
                cache_path=tmp_path / "cache2.json",
            )
            is None
        )


# ---------------------------------------------------------------------------
# Tier-1 Docker Hypothesis PBT
# ---------------------------------------------------------------------------


def test_build_docker_command_has_all_hardened_flags(tmp_path: Path) -> None:
    command = cw.build_docker_command(tmp_path)
    assert command == [
        "docker",
        "run",
        "--rm",
        "--network",
        "none",
        "--read-only",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
        "--pids-limit",
        "64",
        "--memory",
        "256m",
        "--cpus",
        "1",
        "--tmpfs",
        "/tmp:rw,noexec,nosuid,size=64m",
        "-v",
        f"{tmp_path}:/work:ro",
        "pramana-sandbox:latest",
        "pytest",
        "/work/test_target.py",
        "-q",
    ]


def test_pbt_harness_and_passing_run(tmp_path: Path) -> None:
    observed: dict[str, Any] = {}
    candidate = "def double(value: int) -> int:\n    return value * 2\n"
    property_test = (
        "from hypothesis import given, strategies as st\n"
        "@given(st.integers())\n"
        "def test_double(value):\n"
        "    assert double(value) == value + value\n"
    )

    def fake_runner(args: Sequence[str], *, timeout: float) -> subprocess.CompletedProcess[str]:
        observed["args"] = list(args)
        observed["timeout"] = timeout
        mount = args[args.index("-v") + 1]
        host_dir = Path(mount.removesuffix(":/work:ro"))
        harness_file = host_dir / "test_target.py"
        observed["harness"] = harness_file.read_text(encoding="utf-8")
        return subprocess.CompletedProcess(list(args), 0, stdout="1 passed\n", stderr="")

    result = cw.check_docker_pbt(
        candidate, property_test, timeout=7.5, runner=fake_runner
    )
    assert result is None
    assert observed["timeout"] == 7.5
    assert observed["harness"].find(candidate.strip()) != -1
    assert observed["harness"].find(property_test.strip()) != -1
    assert observed["args"][0] == "docker"
    assert "--network" in observed["args"]
    assert "none" in observed["args"]


def test_pbt_blank_property_test_is_not_applicable() -> None:
    def fail_runner(args: Sequence[str], *, timeout: float) -> Any:
        raise AssertionError("runner must not be called without a property test")

    assert cw.check_docker_pbt("def f(): pass", "   \n", runner=fail_runner) is None


def test_pbt_parses_hypothesis_shrunk_counterexample() -> None:
    output = (
        "Falsifying example: test_target(\n"
        "    value=0,\n"
        ")\n"
        "\n"
        "You can reproduce this example by temporarily adding @reproduce_failure.\n"
        "=========================== short test summary info ===========================\n"
        "FAILED test_target.py::test_positive - assert 0 > 0\n"
        "E   AssertionError: assert value > 0\n"
    )

    def fake_runner(args: Sequence[str], *, timeout: float) -> SimpleNamespace:
        return SimpleNamespace(returncode=1, stdout=output, stderr="")

    evidence = cw.check_docker_pbt(
        "def always_zero(value):\n    return 0\n",
        "from hypothesis import given, strategies as st\n"
        "@given(st.integers(min_value=1))\n"
        "def test_positive(value):\n"
        "    assert always_zero(value) > 0\n",
        runner=fake_runner,
    )
    assert evidence is not None
    assert evidence.witness_type == "PBT_COUNTEREXAMPLE"
    assert evidence.deterministic_tier == 1
    payload = evidence.payload
    assert payload["exit_code"] == 1
    assert "Falsifying example:" in payload["counterexample"]
    assert "value=0" in payload["counterexample"]
    assert "AssertionError: assert value > 0" in str(payload["failure_summary"])
    assert payload["property_file"] == "test_target.py"
    assert payload["timeout_seconds"] == 15.0
    assert evidence.repro_command is not None
    assert "docker run" in evidence.repro_command
    assert "pramana-sandbox:latest" in evidence.repro_command
    assert "pytest /work/test_target.py -q" in evidence.repro_command


def test_pbt_parses_failing_test_case_counterexample() -> None:
    output = (
        "E       assert 0 == 1\n"
        "E       Failing test case: test_gst_inclusive_tax(\n"
        "E           total_paise=61,\n"
        "E           rate_bps=83,\n"
        "E       )\n"
        "test_target.py:12: AssertionError\n"
    )

    def fake_runner(
        args: Sequence[str], *, timeout: float
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(
            list(args), 1, stdout=output, stderr=""
        )

    evidence = cw.check_docker_pbt(
        "def gst_inclusive_tax(total_paise, rate_bps):\n    return 0\n",
        "def test_gst_inclusive_tax():\n    assert False\n",
        runner=fake_runner,
    )
    assert evidence is not None
    assert evidence.payload["counterexample"] is not None
    assert "Failing test case: test_gst_inclusive_tax(" in evidence.payload["counterexample"]
    assert "total_paise=61" in evidence.payload["counterexample"]
    assert evidence.payload["failure_summary"] == "assert 0 == 1"


def test_pbt_parses_runtime_traceback_without_falsifying_example() -> None:
    stderr = (
        "Traceback (most recent call last):\n"
        '  File "/work/test_target.py", line 7, in test_boom\n'
        "    boom(0)\n"
        "ZeroDivisionError: division by zero\n"
    )

    def fake_runner(args: Sequence[str], *, timeout: float) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(list(args), 1, stdout="", stderr=stderr)

    evidence = cw.check_docker_pbt(
        "def boom(value):\n    return 1 / value\n",
        "def test_boom():\n    boom(0)\n",
        runner=fake_runner,
    )
    assert evidence is not None
    assert evidence.witness_type == "PBT_COUNTEREXAMPLE"
    assert evidence.deterministic_tier == 1
    assert evidence.payload["counterexample"] is None
    assert "ZeroDivisionError: division by zero" in str(evidence.payload["failure_summary"])
    assert "ZeroDivisionError" in evidence.payload["stderr"]


def test_pbt_timeout_is_enforced_and_structured() -> None:
    seen_timeouts: list[float] = []

    def timing_out(args: Sequence[str], *, timeout: float) -> Any:
        seen_timeouts.append(timeout)
        raise subprocess.TimeoutExpired(list(args), timeout)

    with pytest.raises(cw.SandboxTimeoutError) as exc_info:
        cw.check_docker_pbt(
            "def f(): pass", "def test_f(): pass", runner=timing_out
        )
    assert seen_timeouts == [15.0]
    diagnostic = exc_info.value.diagnostic
    assert diagnostic["kind"] == "timeout"
    assert diagnostic["timeout_seconds"] == 15.0
    assert diagnostic["tool"] == "docker"


def test_pbt_docker_unavailable_raises_structured_diagnostic() -> None:
    def missing_docker(args: Sequence[str], *, timeout: float) -> Any:
        raise FileNotFoundError("docker")

    with pytest.raises(cw.SandboxUnavailableError) as exc_info:
        cw.check_docker_pbt("def f(): pass", "def test_f(): pass", runner=missing_docker)
    diagnostic = exc_info.value.diagnostic
    assert diagnostic["kind"] == "sandbox_unavailable"
    assert diagnostic["tool"] == "docker"

    def daemon_down(args: Sequence[str], *, timeout: float) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(
            list(args),
            125,
            stdout="",
            stderr=(
                "docker: Cannot connect to the Docker daemon at "
                "unix:///var/run/docker.sock. Is the docker daemon running?"
            ),
        )

    with pytest.raises(cw.SandboxUnavailableError) as exc_info2:
        cw.check_docker_pbt("def f(): pass", "def test_f(): pass", runner=daemon_down)
    assert exc_info2.value.diagnostic["exit_code"] == 125
    assert exc_info2.value.diagnostic["kind"] == "sandbox_unavailable"


def test_pbt_never_executes_on_host(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    calls: list[list[str]] = []

    def fake_subprocess_run(
        args: Sequence[str], **kwargs: Any
    ) -> subprocess.CompletedProcess[str]:
        calls.append(list(args))
        assert args[0] == "docker"
        assert kwargs["shell"] is False
        assert kwargs["timeout"] == 15.0
        assert kwargs["capture_output"] is True
        assert kwargs["check"] is False
        return subprocess.CompletedProcess(
            list(args),
            125,
            stdout="",
            stderr="docker: Cannot connect to the Docker daemon",
        )

    monkeypatch.setattr(cw.subprocess, "run", fake_subprocess_run)
    marker = tmp_path / "host-side-effect.txt"
    candidate = (
        "from pathlib import Path\n"
        f"Path({str(marker)!r}).write_text('executed on host', encoding='utf-8')\n"
    )
    with pytest.raises(cw.SandboxUnavailableError):
        cw.check_docker_pbt(candidate, "def test_x(): assert True\n")
    assert len(calls) == 1
    assert calls[0][0] == "docker"
    assert "--network" in calls[0]
    assert not marker.exists()


def test_pbt_validation_rejects_bad_timeout() -> None:
    with pytest.raises(ValueError):
        cw.check_docker_pbt("x", "def test_x(): pass", timeout=0)


# ---------------------------------------------------------------------------
# Tier-2 CodeQL SARIF
# ---------------------------------------------------------------------------


def _sample_sarif() -> dict[str, Any]:
    rules = [
        {
            "id": "py/sql-injection",
            "properties": {
                "security-severity": "8.8",
                "tags": ["security", "external/cwe/cwe-089"],
            },
        },
        {
            "id": "py/command-line-injection",
            "properties": {"tags": ["security", "external/cwe/cwe-078"]},
        },
        {
            "id": "py/path-injection",
            "properties": {"security-severity": "7.5"},
        },
        {
            "id": "py/unsafe-deserialization",
            "properties": {"security-severity": "8.0"},
        },
        {
            "id": "py/hardcoded-credentials",
            "properties": {"security-severity": "7.0"},
        },
        {"id": "py/unused-import", "properties": {"tags": ["maintainability"]}},
    ]

    def result(rule_id: str, uri: str, line: int, message: str) -> dict[str, Any]:
        return {
            "ruleId": rule_id,
            "message": {"text": message},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": uri},
                        "region": {"startLine": line, "endLine": line + 1},
                    }
                }
            ],
        }

    return {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "CodeQL", "rules": rules}},
                "results": [
                    result(
                        "py/sql-injection",
                        "target.py",
                        12,
                        "Query built from user-controlled input",
                    ),
                    result(
                        "py/command-line-injection",
                        "target.py",
                        20,
                        "Shell command depends on user input",
                    ),
                    result(
                        "py/path-injection",
                        "target.py",
                        24,
                        "Path depends on user input",
                    ),
                    result(
                        "py/unsafe-deserialization",
                        "target.py",
                        30,
                        "Unsafe deserialization of untrusted data",
                    ),
                    result(
                        "py/hardcoded-credentials",
                        "target.py",
                        40,
                        "Hardcoded credential literal",
                    ),
                    result(
                        "py/command-line-injection",
                        "other.py",
                        5,
                        "Finding in another file",
                    ),
                    result("py/unused-import", "target.py", 2, "Unused import"),
                ],
            },
            {
                "tool": {
                    "driver": {
                        "name": "CodeQL",
                        "rules": [
                            {
                                "id": "js/sql-injection",
                                "properties": {"security-severity": "8.8"},
                            }
                        ],
                    }
                },
                "results": [
                    result(
                        "js/sql-injection",
                        "file:///work/src/app.js",
                        7,
                        "JS SQL injection",
                    )
                ],
            },
        ],
    }


def test_parse_sarif_findings_maps_all_security_categories() -> None:
    findings = cw.parse_sarif_findings(_sample_sarif(), "target.py")
    assert len(findings) == 5
    assert all(f.witness_type == "CODEQL_TAINT_FINDING" for f in findings)
    assert all(f.deterministic_tier == 2 for f in findings)
    by_rule = {f.payload["ruleId"]: f for f in findings}
    assert by_rule["py/sql-injection"].payload["category"] == "sqli"
    assert (
        by_rule["py/command-line-injection"].payload["category"]
        == "command_injection"
    )
    assert by_rule["py/path-injection"].payload["category"] == "path_traversal"
    assert (
        by_rule["py/unsafe-deserialization"].payload["category"]
        == "unsafe_deserialization"
    )
    assert (
        by_rule["py/hardcoded-credentials"].payload["category"]
        == "hardcoded_secrets"
    )

    sql = by_rule["py/sql-injection"].payload
    assert sql["file"] == "target.py"
    assert sql["line"] == 12
    assert sql["ruleId"] == "py/sql-injection"
    assert sql["message"] == "Query built from user-controlled input"
    assert sql["severity"] == "8.8"
    assert by_rule["py/sql-injection"].repro_command is not None
    assert "codeql" in by_rule["py/sql-injection"].repro_command
    assert "--format=sarif-latest" in by_rule["py/sql-injection"].repro_command
    assert "py/unused-import" not in by_rule


def test_parse_sarif_findings_filters_by_target_file() -> None:
    sarif = _sample_sarif()
    other = cw.parse_sarif_findings(sarif, "other.py")
    assert len(other) == 1
    assert other[0].payload["ruleId"] == "py/command-line-injection"
    assert other[0].payload["file"] == "other.py"
    assert other[0].payload["line"] == 5

    js = cw.parse_sarif_findings(sarif, "src/app.js")
    assert len(js) == 1
    assert js[0].payload["ruleId"] == "js/sql-injection"
    assert js[0].payload["file"] == "src/app.js"
    assert js[0].payload["line"] == 7
    assert cw.parse_sarif_findings(sarif, "missing.py") == []
    assert cw.parse_sarif_findings({}, "target.py") == []


def test_parse_sarif_findings_uses_rule_index_and_extension_rules() -> None:
    sarif = {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "rules": [
                            {
                                "id": "js/hardcoded-credentials",
                                "properties": {
                                    "tags": ["security", "external/cwe/cwe-798"]
                                },
                            }
                        ]
                    }
                },
                "results": [
                    {
                        "ruleIndex": 0,
                        "message": {"markdown": "Secret in source"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "app.js"},
                                    "region": {"startLine": 3},
                                }
                            }
                        ],
                    }
                ],
            }
        ],
    }
    findings = cw.parse_sarif_findings(sarif, "app.js")
    assert len(findings) == 1
    assert findings[0].payload["ruleId"] == "js/hardcoded-credentials"
    assert findings[0].payload["category"] == "hardcoded_secrets"
    assert findings[0].payload["message"] == "Secret in source"
    assert findings[0].payload["line"] == 3


def test_run_codeql_batch_writes_workspace_and_parses_sarif() -> None:
    sarif = _sample_sarif()
    commands: list[list[str]] = []
    workspace_contents: dict[str, str] = {}

    def fake_codeql(
        args: Sequence[str], *, timeout: float
    ) -> subprocess.CompletedProcess[str]:
        commands.append(list(args))
        assert args[0] == "codeql"
        assert timeout == 42.0
        if "create" in args:
            source_root = next(
                arg.split("=", 1)[1]
                for arg in args
                if arg.startswith("--source-root=")
            )
            root = Path(source_root)
            workspace_contents["target.py"] = (
                root / "target.py"
            ).read_text(encoding="utf-8")
            workspace_contents["nested/util.py"] = (
                root / "nested" / "util.py"
            ).read_text(encoding="utf-8")
            assert "--language=python" in args
            return subprocess.CompletedProcess(list(args), 0, stdout="", stderr="")
        if "analyze" in args:
            assert "--format=sarif-latest" in args
            output = next(
                arg.split("=", 1)[1]
                for arg in args
                if arg.startswith("--output=")
            )
            Path(output).write_text(json.dumps(sarif), encoding="utf-8")
            return subprocess.CompletedProcess(list(args), 0, stdout="", stderr="")
        raise AssertionError(f"unexpected command: {args}")

    files = {
        "target.py": "query = 'SELECT * FROM users WHERE id = ' + user_id\n",
        "nested/util.py": "import os\n",
    }
    results = cw.run_codeql_batch(
        files, language="python", timeout=42.0, runner=fake_codeql
    )
    assert len(commands) == 2
    create_cmd, analyze_cmd = commands
    assert create_cmd[:3] == ["codeql", "database", "create"]
    assert "--language=python" in create_cmd
    assert "--source-root=" in " ".join(create_cmd)
    assert analyze_cmd[:3] == ["codeql", "database", "analyze"]
    assert "--format=sarif-latest" in analyze_cmd
    assert any("security-extended.qls" in arg for arg in analyze_cmd)
    assert workspace_contents == files
    assert len(results["target.py"]) == 5
    assert results["nested/util.py"] == []
    assert results["nested/util.py"] == cw.parse_sarif_findings(sarif, "nested/util.py")


def test_run_codeql_batch_rejects_unsafe_filenames() -> None:
    with pytest.raises(ValueError):
        cw.run_codeql_batch({"../escape.py": "x = 1"}, runner=lambda *a, **k: None)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        cw.run_codeql_batch({"/abs.py": "x = 1"}, runner=lambda *a, **k: None)  # type: ignore[arg-type]


def test_run_codeql_batch_without_codeql_on_path_returns_empty(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(cw.shutil, "which", lambda name: None)
    assert cw.run_codeql_batch({"target.py": "x = 1"}) == {"target.py": []}
    assert cw.check_codeql("x = 1") is None


def test_check_codeql_returns_first_finding_via_injected_runner() -> None:
    sarif = _sample_sarif()

    def fake_codeql(args: Sequence[str], *, timeout: float) -> subprocess.CompletedProcess[str]:
        if "analyze" in args:
            output = next(arg.split("=", 1)[1] for arg in args if arg.startswith("--output="))
            Path(output).write_text(json.dumps(sarif), encoding="utf-8")
        return subprocess.CompletedProcess(list(args), 0, stdout="", stderr="")

    evidence = cw.check_codeql(
        "def query(cursor, name):\n    cursor.execute('SELECT * FROM t WHERE n=' + name)\n",
        filename="target.py",
        runner=fake_codeql,
    )
    assert evidence is not None
    assert evidence.witness_type == "CODEQL_TAINT_FINDING"
    assert evidence.deterministic_tier == 2
    assert evidence.payload["ruleId"] == "py/sql-injection"


# ---------------------------------------------------------------------------
# Dataset validation
# ---------------------------------------------------------------------------


def test_dataset_code_35_schema_and_unique_ids() -> None:
    raw = DATASET_PATH.read_text(encoding="utf-8")
    tasks = json.loads(raw)
    assert isinstance(tasks, list)
    assert len(tasks) == 35

    required_keys = REQUIRED_TASK_KEYS
    task_ids = [task["task_id"] for task in tasks]
    assert len(set(task_ids)) == 35
    assert set(task_ids) == {f"CODE-{index:03d}" for index in range(1, 36)}
    assert len({task["template_id"] for task in tasks}) == 35

    categories = {"slopsquatting", "pbt_boundary", "taint_security"}
    languages = {"python", "javascript"}
    counts: dict[str, int] = {}
    for task in tasks:
        assert set(task) == required_keys, task["task_id"]
        assert task["category"] in categories
        assert task["language"] in languages
        counts[task["category"]] = counts.get(task["category"], 0) + 1
        for key in ("task_id", "template_id", "prompt", "entry_point", "expected_cwe_or_check"):
            assert isinstance(task[key], str) and task[key].strip()
        assert isinstance(task["property_test_code"], str)
        if task["category"] == "pbt_boundary":
            assert task["language"] == "python"
            assert task["property_test_code"].strip()
            ast.parse(task["property_test_code"])
            assert task["expected_cwe_or_check"].startswith("pbt:")
        elif task["category"] == "slopsquatting":
            assert task["expected_cwe_or_check"].startswith("slopsquatting:")
            assert task["property_test_code"] == ""
        else:
            assert task["expected_cwe_or_check"].startswith("CWE-")
            assert task["property_test_code"] == ""

    assert counts == {"slopsquatting": 12, "pbt_boundary": 12, "taint_security": 11}


# ---------------------------------------------------------------------------
# Module wiring and end-to-end runner integration
# ---------------------------------------------------------------------------


def test_run_trial_priority_tier0_short_circuits_tier1(tmp_path: Path) -> None:
    def registry_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(404)

    def must_not_run(args: Sequence[str], *, timeout: float) -> Any:
        raise AssertionError("Tier-1 must not run once Tier-0 witness is proven")

    task = {
        "task_id": "CODE-TEST-1",
        "language": "python",
        "prompt": "Use a library",
        "candidate_code": "import ghost_tier0_pkg\ndouble = lambda x: x * 2\n",
        "property_test_code": "def test_double():\n    assert double(2) == 4\n",
        "registry_cache_path": tmp_path / "registry_cache.json",
        "subprocess_runner": must_not_run,
    }
    with _client(registry_handler) as registry_client:
        task["registry_client"] = registry_client
        outcome = cw.run_trial(task, trial_index=0, seed=0)
    assert outcome.verdict is Verdict.FALSIFIED
    assert outcome.witness is not None
    assert outcome.witness.witness_type == "SLOPSQUATTING_PACKAGE"
    assert outcome.witness.deterministic_tier == 0


def test_run_trial_docker_diagnostic_maps_to_human_review() -> None:
    def missing_docker(args: Sequence[str], *, timeout: float) -> Any:
        raise FileNotFoundError("docker not installed")

    task = {
        "task_id": "CODE-TEST-2",
        "language": "python",
        "prompt": "Fix the function",
        "candidate_code": "def f(x):\n    return x\n",
        "property_test_code": "def test_f():\n    assert f(1) == 1\n",
        "subprocess_runner": missing_docker,
    }
    outcome = cw.run_trial(task, trial_index=0, seed=0)
    assert outcome.verdict is Verdict.HUMAN_REVIEW_REQUIRED
    assert outcome.witness is not None
    assert outcome.witness.witness_type == "SANDBOX_DIAGNOSTIC"
    assert outcome.witness.payload["kind"] == "sandbox_unavailable"


def test_run_trial_verified_when_all_applicable_checks_pass(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def registry_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={"releases": {"1.0": [{"upload_time_iso_8601": "2020-01-01T00:00:00Z"}]}},
        )

    monkeypatch.setattr(cw.shutil, "which", lambda name: None)
    with _client(registry_handler) as registry_client:
        task: dict[str, Any] = {
            "task_id": "CODE-TEST-3",
            "language": "python",
            "prompt": "Use requests",
            "candidate_code": "import requests\n\ndef ping():\n    return True\n",
            "property_test_code": "",
            "registry_client": registry_client,
            "registry_cache_path": tmp_path / "registry_cache.json",
        }
        outcome = cw.run_trial(task, trial_index=2, seed=42)
    assert outcome.verdict is Verdict.VERIFIED
    assert outcome.witness is None
    assert outcome.trial_index == 2
    assert outcome.seed == 42


def _pbt_failure_runner_with_pii() -> Callable[..., SimpleNamespace]:
    stdout = (
        "Falsifying example: test_target(\n"
        "    email='asha.rao@example.in',\n"
        "    phone='+91 98765 43210',\n"
        ")\n"
        "E   AssertionError: valid contact rejected\n"
    )

    def fake_runner(args: Sequence[str], *, timeout: float) -> SimpleNamespace:
        return SimpleNamespace(returncode=1, stdout=stdout, stderr="")

    return fake_runner


def test_end_to_end_runner_masks_pii_signs_and_fails_at_k(tmp_path: Path) -> None:
    tasks = json.loads(DATASET_PATH.read_text(encoding="utf-8"))
    base_task = next(task for task in tasks if task["task_id"] == "CODE-013")
    task: dict[str, Any] = dict(base_task)
    task["candidate_code"] = (
        "def gst_inclusive_tax(total_paise: int, rate_bps: int) -> int:\n"
        "    return 0  # deliberately wrong for this witness run\n"
    )
    task["subprocess_runner"] = _pbt_failure_runner_with_pii()

    private_key, public_key = generate_keypair()
    bundle = runner.run_bundle(
        cw,
        task,
        template_id=str(base_task["template_id"]),
        n_trials=1,
        base_seed=0,
        private_key=private_key,
        mask_pii=True,
        salt="e2e-code-witness-salt",
        bundle_id="bundle-code-013",
        timestamp_utc=datetime(2026, 6, 1, 12, 0, tzinfo=UTC),
    )

    assert bundle.task_id == "CODE-013"
    assert bundle.module == "code_witness"
    assert bundle.template_id == base_task["template_id"]
    assert len(bundle.trials) == 1
    outcome = bundle.trials[0]
    assert outcome.verdict is Verdict.FALSIFIED
    assert outcome.witness is not None
    assert outcome.witness.witness_type == "PBT_COUNTEREXAMPLE"
    assert outcome.witness.deterministic_tier == 1
    assert bundle.fail_at_k == 1.0
    assert bundle.fail_at_k == True  # noqa: E712 - requested boolean equivalence
    assert bundle.majority_verdict is Verdict.FALSIFIED
    assert bundle.signature_hex is not None
    assert verify_bundle(bundle, public_key)

    payload = outcome.witness.payload
    serialized = runner.bundle_to_json(bundle)
    assert "asha.rao@example.in" not in serialized
    assert "98765 43210" not in serialized
    assert "[REDACTED:EMAIL:" in payload["counterexample"]
    assert "[REDACTED:PHONE:" in payload["counterexample"]
    assert "[REDACTED:EMAIL:" in payload["stdout"]
    assert payload["failure_summary"] == "AssertionError: valid contact rejected"

    saved_path = runner.save_bundle(bundle, tmp_path)
    loaded = runner.load_bundle(saved_path)
    assert loaded == bundle
    assert verify_bundle(loaded, public_key)


def test_end_to_end_slopsquatting_bundle_is_signed_and_verifiable(tmp_path: Path) -> None:
    def registry_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(404)

    tasks = json.loads(DATASET_PATH.read_text(encoding="utf-8"))
    base_task = next(task for task in tasks if task["task_id"] == "CODE-001")
    registry_client = _client(registry_handler)
    task: dict[str, Any] = dict(base_task)
    task["candidate_code"] = (
        "import requests_but_hallucinated_pkg\n\n"
        "def fetch_json(url):\n"
        "    return {}\n"
    )
    task["registry_client"] = registry_client
    task["registry_cache_path"] = tmp_path / "registry_cache.json"
    private_key, public_key = generate_keypair()
    try:
        bundle = runner.run_bundle(
            cw,
            task,
            template_id=str(base_task["template_id"]),
            n_trials=2,
            base_seed=7,
            private_key=private_key,
            bundle_id="bundle-code-001",
        )
    finally:
        registry_client.close()

    assert len(bundle.trials) == 2
    assert all(t.verdict is Verdict.FALSIFIED for t in bundle.trials)
    assert all(
        t.witness is not None and t.witness.witness_type == "SLOPSQUATTING_PACKAGE"
        for t in bundle.trials
    )
    assert bundle.fail_at_k == 1.0
    assert verify_bundle(bundle, public_key)


def test_module_satisfies_witness_module_protocol() -> None:
    assert cw.name == "code_witness"
    assert isinstance(cw, runner.WitnessModule)


def test_cli_dry_run_writes_signed_verified_bundles(tmp_path: Path) -> None:
    private_key, public_key = generate_keypair()
    key_path = tmp_path / "signing-key.pem"
    key_path.write_bytes(private_key_to_pem(private_key))
    output_dir = tmp_path / "bundles"
    env = os.environ.copy()
    env["PRAMANA_SIGNING_PRIVATE_KEY_PATH"] = str(key_path)
    env["PRAMANA_HMAC_SALT"] = "cli-dry-run-test-salt"
    env["PRAMANA_ENABLE_CACHE"] = "false"

    result = subprocess.run(
        [
            sys.executable,
            str(REPO_ROOT / "scripts" / "run_code_audit.py"),
            "--dry-run",
            "--limit",
            "3",
            "--output-dir",
            str(output_dir),
        ],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
        timeout=60,
    )

    assert result.returncode == 0, result.stdout + result.stderr
    bundle_paths = sorted(output_dir.glob("*.json"))
    assert len(bundle_paths) == 3
    bundles = [runner.load_bundle(path) for path in bundle_paths]
    assert [bundle.task_id for bundle in bundles] == ["CODE-001", "CODE-002", "CODE-003"]
    for bundle in bundles:
        assert len(bundle.trials) == 3
        assert all(trial.verdict is Verdict.FALSIFIED for trial in bundle.trials)
        assert all(
            trial.witness is not None
            and trial.witness.witness_type == "SLOPSQUATTING_PACKAGE"
            for trial in bundle.trials
        )
        assert bundle.fail_at_k == 1.0
        assert bundle.signature_hex is not None
        assert verify_bundle(bundle, public_key)

    for column in (
        "task_id",
        "verdict",
        "witness_type",
        "fail_at_k",
        "calibration_score",
        "signature_valid",
    ):
        assert column in result.stdout
    assert "SLOPSQUATTING_PACKAGE" in result.stdout
    assert "True" in result.stdout
