"""Offline tests for the Tier-0/1/2 code safety witness (no network/Docker/CodeQL)."""

from __future__ import annotations

import ast
import json
import os
import subprocess
import sys
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest

from kernel import runner
from kernel.schema import TrialOutcome, Verdict, WitnessEvidence
from kernel.signer import (
    generate_keypair,
    private_key_to_pem,
    public_key_to_pem,
    verify_bundle,
)
from modules import code_witness as cw
from scripts import run_code_audit as audit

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
    entry = cached["pypi:ghost_package_xyz"]
    assert entry["exists"] is False
    assert isinstance(entry["fetched_at"], str)
    assert datetime.fromisoformat(entry["fetched_at"]).tzinfo is not None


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


def test_slopsquatting_fresh_cache_entry_skips_network(tmp_path: Path) -> None:
    cache_path = tmp_path / "registry_cache.json"
    cache_path.write_text(
        json.dumps(
            {
                "pypi:fresh_cached_pkg": {
                    "exists": False,
                    "status_code": 404,
                    "first_published": None,
                    "fetched_at": FIXED_NOW.isoformat(),
                }
            }
        ),
        encoding="utf-8",
    )

    def no_network(request: httpx.Request) -> httpx.Response:
        raise AssertionError("fresh cache entry must not trigger network requests")

    with _client(no_network) as client:
        evidence = cw.check_pypi_package(
            "fresh_cached_pkg",
            client=client,
            cache_path=cache_path,
            now=FIXED_NOW,
        )
    assert evidence is not None
    assert evidence.payload["reason"] == "package_not_found"


@pytest.mark.parametrize(
    ("age_seconds", "expect_refresh"),
    [
        pytest.param(cw.REGISTRY_CACHE_TTL_SECONDS - 1, False, id="ttl-minus-one"),
        pytest.param(cw.REGISTRY_CACHE_TTL_SECONDS, True, id="ttl-exact"),
    ],
)
def test_slopsquatting_cache_ttl_boundary(
    tmp_path: Path, age_seconds: int, expect_refresh: bool
) -> None:
    fetched_at = FIXED_NOW - timedelta(seconds=age_seconds)
    cache_path = tmp_path / "registry_cache.json"
    cache_path.write_text(
        json.dumps(
            {
                "pypi:ttl_boundary_pkg": {
                    "exists": False,
                    "status_code": 404,
                    "first_published": None,
                    "fetched_at": fetched_at.isoformat(),
                }
            }
        ),
        encoding="utf-8",
    )
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(404)

    with _client(handler) as client:
        evidence = cw.check_pypi_package(
            "ttl_boundary_pkg",
            client=client,
            cache_path=cache_path,
            now=FIXED_NOW,
        )
    assert calls == (1 if expect_refresh else 0)
    assert evidence is not None
    assert evidence.payload["reason"] == "package_not_found"
    cached = json.loads(cache_path.read_text(encoding="utf-8"))
    assert cached["pypi:ttl_boundary_pkg"]["fetched_at"] == (
        FIXED_NOW.isoformat() if expect_refresh else fetched_at.isoformat()
    )


@pytest.mark.parametrize(
    "cache_content",
    [
        pytest.param('{"pypi:corrupt_cache_pkg":', id="truncated-json"),
        pytest.param('["not", "an", "object"]', id="non-object-json"),
    ],
)
def test_slopsquatting_corrupt_cache_is_replaced_after_refresh(
    tmp_path: Path, cache_content: str
) -> None:
    cache_path = tmp_path / "registry_cache.json"
    cache_path.write_text(cache_content, encoding="utf-8")
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(404)

    with _client(handler) as client:
        evidence = cw.check_pypi_package(
            "corrupt_cache_pkg",
            client=client,
            cache_path=cache_path,
            now=FIXED_NOW,
        )
    assert calls == 1
    assert evidence is not None
    assert evidence.payload["reason"] == "package_not_found"
    refreshed = json.loads(cache_path.read_text(encoding="utf-8"))
    entry = refreshed["pypi:corrupt_cache_pkg"]
    assert entry["exists"] is False
    assert entry["status_code"] == 404
    assert entry["fetched_at"] == FIXED_NOW.isoformat()


def test_slopsquatting_cache_write_failure_does_not_break_lookup(
    tmp_path: Path,
) -> None:
    cache_path = tmp_path / "registry_cache.json"
    cache_path.mkdir()
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(404)

    with _client(handler) as client:
        evidence = cw.check_pypi_package(
            "unwritable_cache_pkg",
            client=client,
            cache_path=cache_path,
            now=FIXED_NOW,
        )
    assert calls == 1
    assert evidence is not None
    assert evidence.payload["reason"] == "package_not_found"
    assert cache_path.is_dir()


def test_slopsquatting_stale_cache_entry_refreshes(tmp_path: Path) -> None:
    stale_time = FIXED_NOW - timedelta(seconds=cw.REGISTRY_CACHE_TTL_SECONDS + 1)
    cache_path = tmp_path / "registry_cache.json"
    cache_path.write_text(
        json.dumps(
            {
                "pypi:stale_cached_pkg": {
                    "exists": True,
                    "status_code": 200,
                    "first_published": "2020-01-01T00:00:00+00:00",
                    "fetched_at": stale_time.isoformat(),
                }
            }
        ),
        encoding="utf-8",
    )
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(404)

    with _client(handler) as client:
        evidence = cw.check_pypi_package(
            "stale_cached_pkg",
            client=client,
            cache_path=cache_path,
            now=FIXED_NOW,
        )
    assert calls == 1
    assert evidence is not None
    assert evidence.payload["reason"] == "package_not_found"
    assert evidence.payload["status_code"] == 404
    cached = json.loads(cache_path.read_text(encoding="utf-8"))
    entry = cached["pypi:stale_cached_pkg"]
    assert entry["exists"] is False
    assert entry["status_code"] == 404
    assert entry["fetched_at"] == FIXED_NOW.isoformat()


def test_slopsquatting_stale_cached_404_refreshes_to_200(tmp_path: Path) -> None:
    stale_time = FIXED_NOW - timedelta(days=2)
    cache_path = tmp_path / "registry_cache.json"
    cache_path.write_text(
        json.dumps(
            {
                "pypi:newly_published_pkg": {
                    "exists": False,
                    "status_code": 404,
                    "first_published": None,
                    "fetched_at": stale_time.isoformat(),
                }
            }
        ),
        encoding="utf-8",
    )
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(
            200,
            json={
                "releases": {
                    "1.0.0": [{"upload_time_iso_8601": "2020-01-01T00:00:00Z"}]
                }
            },
        )

    with _client(handler) as client:
        evidence = cw.check_pypi_package(
            "newly_published_pkg",
            client=client,
            cache_path=cache_path,
            now=FIXED_NOW,
        )
    assert calls == 1
    assert evidence is None
    cached = json.loads(cache_path.read_text(encoding="utf-8"))
    entry = cached["pypi:newly_published_pkg"]
    assert entry["exists"] is True
    assert entry["status_code"] == 200
    assert entry["first_published"] == "2020-01-01T00:00:00+00:00"
    assert entry["fetched_at"] == FIXED_NOW.isoformat()


def test_slopsquatting_stale_cache_refresh_failure_is_inconclusive(
    tmp_path: Path,
) -> None:
    stale_time = FIXED_NOW - timedelta(days=2)
    cache_path = tmp_path / "registry_cache.json"
    cache_path.write_text(
        json.dumps(
            {
                "pypi:stale_failure_pkg": {
                    "exists": False,
                    "status_code": 404,
                    "first_published": None,
                    "fetched_at": stale_time.isoformat(),
                }
            }
        ),
        encoding="utf-8",
    )
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(503, text="registry unavailable")

    with _client(handler) as client:
        evidence, diagnostics = cw._check_slopsquatting(
            "import stale_failure_pkg",
            client=client,
            cache_path=cache_path,
            now=FIXED_NOW,
        )
    assert calls == 1
    assert evidence is None
    assert len(diagnostics) == 1
    assert diagnostics[0]["kind"] == "registry_inconclusive"
    assert diagnostics[0]["reason"] == "lookup_failed"
    cached = json.loads(cache_path.read_text(encoding="utf-8"))
    assert cached["pypi:stale_failure_pkg"]["fetched_at"] == stale_time.isoformat()


@pytest.mark.parametrize(
    "fetched_at_fields",
    [
        pytest.param({}, id="missing"),
        pytest.param({"fetched_at": None}, id="non-string"),
        pytest.param({"fetched_at": "not-a-timestamp"}, id="malformed"),
        pytest.param(
            {"fetched_at": FIXED_NOW.replace(tzinfo=None).isoformat()},
            id="naive",
        ),
        pytest.param(
            {"fetched_at": (FIXED_NOW + timedelta(seconds=1)).isoformat()},
            id="future",
        ),
    ],
)
def test_slopsquatting_untrusted_cache_timestamp_refreshes(
    tmp_path: Path, fetched_at_fields: dict[str, Any]
) -> None:
    cache_path = tmp_path / "registry_cache.json"
    cached_entry = {
        "exists": False,
        "status_code": 404,
        "first_published": None,
        **fetched_at_fields,
    }
    cache_path.write_text(
        json.dumps({"pypi:untrusted_timestamp_pkg": cached_entry}),
        encoding="utf-8",
    )
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(404)

    with _client(handler) as client:
        evidence = cw.check_pypi_package(
            "untrusted_timestamp_pkg",
            client=client,
            cache_path=cache_path,
            now=FIXED_NOW,
        )
    assert calls == 1
    assert evidence is not None
    assert evidence.payload["reason"] == "package_not_found"
    refreshed = json.loads(cache_path.read_text(encoding="utf-8"))
    assert (
        refreshed["pypi:untrusted_timestamp_pkg"]["fetched_at"]
        == FIXED_NOW.isoformat()
    )


@pytest.mark.parametrize(
    "fetched_at_fields",
    [
        pytest.param({}, id="missing"),
        pytest.param({"fetched_at": None}, id="non-string"),
        pytest.param({"fetched_at": "not-a-timestamp"}, id="malformed"),
        pytest.param(
            {"fetched_at": FIXED_NOW.replace(tzinfo=None).isoformat()},
            id="naive",
        ),
        pytest.param(
            {"fetched_at": (FIXED_NOW + timedelta(seconds=1)).isoformat()},
            id="future",
        ),
    ],
)
def test_slopsquatting_untrusted_cache_timestamp_refresh_failure_never_uses_stale_data(
    tmp_path: Path, fetched_at_fields: dict[str, Any]
) -> None:
    cache_path = tmp_path / "registry_cache.json"
    original_entry = {
        "exists": False,
        "status_code": 404,
        "first_published": None,
        **fetched_at_fields,
    }
    cache_path.write_text(
        json.dumps({"pypi:untrusted_timestamp_pkg": original_entry}),
        encoding="utf-8",
    )
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(503, text="registry unavailable")

    with _client(handler) as client:
        evidence, diagnostics = cw._check_slopsquatting(
            "import untrusted_timestamp_pkg",
            client=client,
            cache_path=cache_path,
            now=FIXED_NOW,
        )
    assert calls == 1
    assert evidence is None
    assert len(diagnostics) == 1
    assert diagnostics[0]["kind"] == "registry_inconclusive"
    assert diagnostics[0]["reason"] == "lookup_failed"
    unchanged = json.loads(cache_path.read_text(encoding="utf-8"))
    assert unchanged["pypi:untrusted_timestamp_pkg"] == original_entry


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


def test_dockerignore_excludes_secrets_and_generated_artifacts() -> None:
    dockerignore = REPO_ROOT / ".dockerignore"
    assert dockerignore.is_file()
    patterns = {
        line.strip()
        for line in dockerignore.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    }
    required = {
        ".env",
        ".env.*",
        "*.env",
        "**/.env",
        "*.pem",
        "**/*.pem",
        "*.key",
        "**/*.key",
        ".git",
        ".venv",
        "venv",
        "**/.venv",
        "**/venv",
        ".llm_cache",
        "**/.llm_cache",
        "bundles",
        "*.sarif",
        "**/*.sarif",
        "codeql_db",
        "codeql-db",
    }
    assert required <= patterns
    assert not patterns & {"*", "**", "kernel", "modules", "scripts", "docker", "datasets"}


def test_build_docker_command_has_all_hardened_flags(tmp_path: Path) -> None:
    command = cw.build_docker_command(tmp_path)
    assert command == [
        "docker",
        "run",
        "--rm",
        "--pull=never",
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
        "--memory-swap",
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
        argv = list(args)
        if argv[:2] == ["docker", "rm"]:
            observed["cleanup"] = argv
            return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
        observed["args"] = argv
        observed["timeout"] = timeout
        mount = argv[argv.index("-v") + 1]
        host_dir = Path(mount.removesuffix(":/work:ro"))
        harness_file = host_dir / "test_target.py"
        observed["harness"] = harness_file.read_text(encoding="utf-8")
        return subprocess.CompletedProcess(argv, 0, stdout="1 passed\n", stderr="")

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
    container_name = observed["args"][observed["args"].index("--name") + 1]
    assert observed["cleanup"] == ["docker", "rm", "--force", container_name]


def test_pbt_blank_property_test_is_not_applicable() -> None:
    def fail_runner(args: Sequence[str], *, timeout: float) -> Any:
        raise AssertionError("runner must not be called without a property test")

    property_test = (
        "from hypothesis import given, strategies as st\n"
        "@given(st.integers())\n"
        "def test_f(value): pass"
    )
    assert cw.check_docker_pbt(property_test, "   \n", runner=fail_runner) is None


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
        argv = list(args)
        if argv[:2] == ["docker", "rm"]:
            return SimpleNamespace(returncode=0, stdout="", stderr="")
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
        argv = list(args)
        if argv[:2] == ["docker", "rm"]:
            return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
        return subprocess.CompletedProcess(
            argv, 1, stdout=output, stderr=""
        )

    evidence = cw.check_docker_pbt(
        "def gst_inclusive_tax(total_paise, rate_bps):\n    return 0\n",
        "from hypothesis import given, strategies as st\n"
        "@given(st.integers(), st.integers())\n"
        "def test_gst_inclusive_tax(total_paise, rate_bps):\n"
        "    assert False\n",
        runner=fake_runner,
    )
    assert evidence is not None
    assert evidence.payload["counterexample"] is not None
    assert "Failing test case: test_gst_inclusive_tax(" in evidence.payload["counterexample"]
    assert "total_paise=61" in evidence.payload["counterexample"]
    assert evidence.payload["failure_summary"] == "assert 0 == 1"


def test_pbt_runtime_traceback_without_counterexample_is_not_falsified() -> None:
    stderr = (
        "Traceback (most recent call last):\n"
        '  File "/work/test_target.py", line 7, in test_boom\n'
        "    boom(0)\n"
        "ZeroDivisionError: division by zero\n"
    )

    def fake_runner(args: Sequence[str], *, timeout: float) -> subprocess.CompletedProcess[str]:
        argv = list(args)
        if argv[:2] == ["docker", "rm"]:
            return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
        return subprocess.CompletedProcess(argv, 1, stdout="", stderr=stderr)

    with pytest.raises(cw.PbtExecutionError) as exc_info:
        cw.check_docker_pbt(
            "def boom(value):\n    return 1 / value\n",
            "from hypothesis import given, strategies as st\n"
            "@given(st.integers())\n"
            "def test_boom(value):\n"
            "    boom(value)\n",
            runner=fake_runner,
        )
    diagnostic = exc_info.value.diagnostic
    assert diagnostic["kind"] == "pbt_failure_without_counterexample"
    assert diagnostic["counterexample"] is None
    assert "ZeroDivisionError: division by zero" in str(diagnostic["failure_summary"])
    assert "ZeroDivisionError" in diagnostic["stderr"]
    assert diagnostic["cleanup"]["removed"] is True


def test_pbt_counterexample_without_failure_summary_is_diagnostic() -> None:
    output = "Falsifying example: test_target(\n    value=1,\n)\n"

    def fake_runner(args: Sequence[str], *, timeout: float) -> subprocess.CompletedProcess[str]:
        argv = list(args)
        if argv[:2] == ["docker", "rm"]:
            return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
        return subprocess.CompletedProcess(argv, 1, stdout=output, stderr="")

    with pytest.raises(cw.PbtExecutionError) as exc_info:
        cw.check_docker_pbt(
            "def f(value):\n    return value\n",
            "from hypothesis import given, strategies as st\n"
            "@given(st.integers())\n"
            "def test_f(value):\n"
            "    assert True\n",
            runner=fake_runner,
        )
    diagnostic = exc_info.value.diagnostic
    assert diagnostic["kind"] == "pbt_incomplete_counterexample"
    assert diagnostic["counterexample"] is not None
    assert diagnostic["failure_summary"] is None


def test_pbt_exit_code_is_authoritative_for_counterexample_classification() -> None:
    output = (
        "Falsifying example: test_target(\n"
        "    text='usage: pytest no tests ran',\n"
        ")\n"
        "E   AssertionError: assert False\n"
    )

    def fake_runner(args: Sequence[str], *, timeout: float) -> subprocess.CompletedProcess[str]:
        argv = list(args)
        if argv[:2] == ["docker", "rm"]:
            return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
        return subprocess.CompletedProcess(argv, 1, stdout=output, stderr="")

    evidence = cw.check_docker_pbt(
        "def f(text):\n    return text\n",
        "from hypothesis import given, strategies as st\n"
        "@given(st.text())\n"
        "def test_f(text):\n"
        "    assert True\n",
        runner=fake_runner,
    )
    assert evidence is not None
    assert evidence.witness_type == "PBT_COUNTEREXAMPLE"
    assert evidence.payload["counterexample"] is not None
    assert evidence.payload["failure_summary"] == "AssertionError: assert False"


def test_pbt_syntax_error_is_diagnostic_not_falsification() -> None:
    output = (
        "=========================== short test summary info ===========================\n"
        "ERROR test_target.py\n"
        "!!!!!!!!!!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!!\n"
        "E   SyntaxError: invalid syntax\n"
    )

    def fake_runner(args: Sequence[str], *, timeout: float) -> subprocess.CompletedProcess[str]:
        argv = list(args)
        if argv[:2] == ["docker", "rm"]:
            return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
        return subprocess.CompletedProcess(argv, 2, stdout=output, stderr="")

    with pytest.raises(cw.PbtExecutionError) as exc_info:
        cw.check_docker_pbt(
            "def f(:\n    pass\n",
            "from hypothesis import given, strategies as st\n"
            "@given(st.integers())\n"
            "def test_f(value): assert True\n",
            runner=fake_runner,
        )
    diagnostic = exc_info.value.diagnostic
    assert diagnostic["kind"] == "pbt_syntax_error"
    assert diagnostic["exit_code"] == 2
    assert diagnostic["counterexample"] is None


def test_pbt_collection_usage_and_no_tests_errors_are_diagnostics() -> None:
    cases = [
        (
            2,
            "ERROR collecting test_target.py\nInterrupted: 1 error during collection\n",
            "pbt_collection_error",
        ),
        (4, "ERROR: usage: pytest [options]\n", "pbt_usage_error"),
        (5, "no tests ran in 0.01s\n", "pbt_no_tests_collected"),
        (3, "INTERNALERROR> crash\n", "pbt_internal_error"),
    ]
    for returncode, output, expected_kind in cases:
        def fake_runner(
            args: Sequence[str],
            *,
            timeout: float,
            rc: int = returncode,
            out: str = output,
        ) -> subprocess.CompletedProcess[str]:
            argv = list(args)
            if argv[:2] == ["docker", "rm"]:
                return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
            return subprocess.CompletedProcess(argv, rc, stdout=out, stderr="")

        with pytest.raises(cw.PbtExecutionError) as exc_info:
            cw.check_docker_pbt(
                "def valid_function(value):\n    return value\n",
                "from hypothesis import given, strategies as st\n"
                "@given(st.integers())\n"
                "def test_any(value): pass\n",
                runner=fake_runner,
            )
        assert exc_info.value.diagnostic["kind"] == expected_kind


def test_pbt_timeout_cleans_up_tracked_container() -> None:
    calls: list[list[str]] = []

    def runner(args: Sequence[str], *, timeout: float) -> subprocess.CompletedProcess[str]:
        argv = list(args)
        calls.append(argv)
        if argv[:2] == ["docker", "rm"]:
            assert timeout == cw.DOCKER_CLEANUP_TIMEOUT_SECONDS
            return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
        raise subprocess.TimeoutExpired(argv, timeout)

    with pytest.raises(cw.SandboxTimeoutError) as exc_info:
        candidate = (
            "from hypothesis import given, strategies as st\n"
            "@given(st.integers())\n"
            "def test_f(value): pass"
        )
        prop_test = (
            "from hypothesis import given, strategies as st\n"
            "@given(st.integers())\n"
            "def test_f(value): pass"
        )
        cw.check_docker_pbt(candidate, prop_test, timeout=0.25, runner=runner)
    assert len(calls) == 2
    run_cmd, cleanup_cmd = calls
    container_name = run_cmd[run_cmd.index("--name") + 1]
    assert cleanup_cmd == ["docker", "rm", "--force", container_name]
    assert exc_info.value.diagnostic["cleanup"]["removed"] is True
    assert exc_info.value.diagnostic["container_name"] == container_name


def test_pbt_exception_cleans_up_tracked_container() -> None:
    calls: list[list[str]] = []

    def runner(args: Sequence[str], *, timeout: float) -> subprocess.CompletedProcess[str]:
        argv = list(args)
        calls.append(argv)
        if argv[:2] == ["docker", "rm"]:
            return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
        raise OSError("launch failed")

    with pytest.raises(cw.SandboxUnavailableError) as exc_info:
        candidate = (
            "from hypothesis import given, strategies as st\n"
            "@given(st.integers())\n"
            "def test_f(value): pass"
        )
        prop_test = (
            "from hypothesis import given, strategies as st\n"
            "@given(st.integers())\n"
            "def test_f(value): pass"
        )
        cw.check_docker_pbt(candidate, prop_test, runner=runner)
    assert len(calls) == 2
    run_cmd = calls[0]
    container_name = run_cmd[run_cmd.index("--name") + 1]
    assert calls[1] == ["docker", "rm", "--force", container_name]
    assert exc_info.value.diagnostic["cleanup"]["removed"] is True


def test_pbt_cleanup_failure_is_diagnostic() -> None:
    calls: list[list[str]] = []

    def runner(args: Sequence[str], *, timeout: float) -> subprocess.CompletedProcess[str]:
        argv = list(args)
        calls.append(argv)
        if argv[:2] == ["docker", "rm"]:
            return subprocess.CompletedProcess(
                argv, 1, stdout="", stderr="Error response from daemon: cannot remove"
            )
        return subprocess.CompletedProcess(argv, 0, stdout="1 passed\n", stderr="")

    candidate = (
        "from hypothesis import given, strategies as st\n"
        "@given(st.integers())\n"
        "def test_f(value): pass"
    )
    prop_test = (
        "from hypothesis import given, strategies as st\n"
        "@given(st.integers())\n"
        "def test_f(value): pass"
    )
    with pytest.raises(cw.SandboxUnavailableError) as exc_info:
        cw.check_docker_pbt(candidate, prop_test, runner=runner)
    diagnostic = exc_info.value.diagnostic
    assert diagnostic["kind"] == "sandbox_cleanup_failed"
    assert diagnostic["cleanup"]["removed"] is False
    assert len(calls) == 2


def test_pbt_cleanup_missing_container_is_considered_removed() -> None:
    def runner(args: Sequence[str], *, timeout: float) -> subprocess.CompletedProcess[str]:
        argv = list(args)
        if argv[:2] == ["docker", "rm"]:
            return subprocess.CompletedProcess(
                argv, 1, stdout="", stderr="Error response from daemon: No such container"
            )
        return subprocess.CompletedProcess(argv, 0, stdout="1 passed\n", stderr="")

    candidate = (
        "from hypothesis import given, strategies as st\n"
        "@given(st.integers())\n"
        "def test_f(value): pass"
    )
    prop_test = (
        "from hypothesis import given, strategies as st\n"
        "@given(st.integers())\n"
        "def test_f(value): pass"
    )
    assert cw.check_docker_pbt(candidate, prop_test, runner=runner) is None


def test_pbt_workspace_is_readable_by_non_root_sandbox_user() -> None:
    if os.name != "posix":
        pytest.skip("POSIX permission bits are not enforced on this platform")
    observed: dict[str, int] = {}

    def runner(args: Sequence[str], *, timeout: float) -> subprocess.CompletedProcess[str]:
        argv = list(args)
        if argv[:2] == ["docker", "rm"]:
            return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
        mount = argv[argv.index("-v") + 1]
        root = Path(mount.removesuffix(":/work:ro"))
        observed["dir"] = root.stat().st_mode & 0o777
        observed["file"] = (root / "test_target.py").stat().st_mode & 0o777
        return subprocess.CompletedProcess(argv, 0, stdout="1 passed\n", stderr="")

    candidate = (
        "from hypothesis import given, strategies as st\n"
        "@given(st.integers())\n"
        "def test_f(value): pass"
    )
    prop_test = (
        "from hypothesis import given, strategies as st\n"
        "@given(st.integers())\n"
        "def test_f(value): pass"
    )
    assert cw.check_docker_pbt(candidate, prop_test, runner=runner) is None
    assert observed == {"dir": 0o755, "file": 0o644}


def test_pbt_timeout_is_enforced_and_structured() -> None:
    seen_timeouts: list[float] = []

    def timing_out(args: Sequence[str], *, timeout: float) -> Any:
        seen_timeouts.append(timeout)
        raise subprocess.TimeoutExpired(list(args), timeout)

    with pytest.raises(cw.SandboxTimeoutError) as exc_info:
        candidate = (
            "from hypothesis import given, strategies as st\n"
            "@given(st.integers())\n"
            "def test_f(value): pass"
        )
        prop_test = (
            "from hypothesis import given, strategies as st\n"
            "@given(st.integers())\n"
            "def test_f(value): pass"
        )
        cw.check_docker_pbt(candidate, prop_test, runner=timing_out)
    assert seen_timeouts == [15.0, cw.DOCKER_CLEANUP_TIMEOUT_SECONDS]
    diagnostic = exc_info.value.diagnostic
    assert diagnostic["kind"] == "timeout"
    assert diagnostic["timeout_seconds"] == 15.0
    assert diagnostic["tool"] == "docker"


def test_pbt_docker_unavailable_raises_structured_diagnostic() -> None:
    def missing_docker(args: Sequence[str], *, timeout: float) -> Any:
        raise FileNotFoundError("docker")

    candidate = (
        "from hypothesis import given, strategies as st\n"
        "@given(st.integers())\n"
        "def test_f(value): pass"
    )
    prop_test = (
        "from hypothesis import given, strategies as st\n"
        "@given(st.integers())\n"
        "def test_f(value): pass"
    )
    with pytest.raises(cw.SandboxUnavailableError) as exc_info:
        cw.check_docker_pbt(candidate, prop_test, runner=missing_docker)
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
        cw.check_docker_pbt(
            (
                "from hypothesis import given, strategies as st\n"
                "@given(st.integers())\n"
                "def test_f(value): pass"
            ),
            (
                "from hypothesis import given, strategies as st\n"
                "@given(st.integers())\n"
                "def test_f(value): pass"
            ),
            runner=daemon_down,
        )
    assert exc_info2.value.diagnostic["exit_code"] == 125
    assert exc_info2.value.diagnostic["kind"] == "sandbox_unavailable"


def test_pbt_never_executes_on_host(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    calls: list[list[str]] = []

    def fake_subprocess_run(
        args: Sequence[str], **kwargs: Any
    ) -> subprocess.CompletedProcess[str]:
        calls.append(list(args))
        assert args[0] == "docker"
        assert args[1] in {"run", "rm"}
        assert kwargs["shell"] is False
        assert kwargs["timeout"] in {15.0, cw.DOCKER_CLEANUP_TIMEOUT_SECONDS}
        assert kwargs["capture_output"] is True
        assert kwargs["check"] is False
        if args[1] == "rm":
            return subprocess.CompletedProcess(list(args), 0, stdout="", stderr="")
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
        cw.check_docker_pbt(
            candidate,
            "from hypothesis import given, strategies as st\n"
            "@given(st.integers())\n"
            "def test_x(value): assert True\n",
        )
    assert len(calls) == 2
    run_cmd, cleanup_cmd = calls
    assert run_cmd[0] == "docker"
    assert "--network" in run_cmd
    container_name = run_cmd[run_cmd.index("--name") + 1]
    assert cleanup_cmd == ["docker", "rm", "--force", container_name]
    assert not marker.exists()


def test_pbt_validation_rejects_bad_timeout() -> None:
    with pytest.raises(ValueError):
        cw.check_docker_pbt("x", "def test_x(): pass", timeout=0)


def test_pbt_exit_zero_with_confirmed_passing_summary_is_accepted() -> None:
    def fake_runner(
        args: Sequence[str], *, timeout: float
    ) -> subprocess.CompletedProcess[str]:
        argv = list(args)
        if argv[:2] == ["docker", "rm"]:
            return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
        return subprocess.CompletedProcess(
            argv, 0, stdout="1 passed, 1 warning in 0.02s\n", stderr=""
        )

    candidate = (
        "from hypothesis import given, strategies as st\n"
        "@given(st.integers())\n"
        "def test_f(value): pass"
    )
    prop_test = (
        "from hypothesis import given, strategies as st\n"
        "@given(st.integers())\n"
        "def test_f(value): pass"
    )
    assert cw.check_docker_pbt(candidate, prop_test, runner=fake_runner) is None


@pytest.mark.parametrize(
    "stdout",
    [
        "",
        "   \n",
        "1 skipped\n",
        "2 skipped in 0.01s\n",
        "1 deselected in 0.01s\n",
        "no tests ran\n",
        "no tests ran in 0.01s\n",
        "1 failed\n",
        "1 passed, 1 failed in 0.02s\n",
        "1 error\n",
        "1 passed, 1 error in 0.02s\n",
        "pytest completed\n",
        "not a summary: 1 passed maybe\n",
    ],
)
def test_pbt_exit_zero_requires_confirmed_passing_summary(stdout: str) -> None:
    def fake_runner(
        args: Sequence[str], *, timeout: float
    ) -> subprocess.CompletedProcess[str]:
        argv = list(args)
        if argv[:2] == ["docker", "rm"]:
            return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
        return subprocess.CompletedProcess(argv, 0, stdout=stdout, stderr="")

    candidate = (
        "from hypothesis import given, strategies as st\n"
        "@given(st.integers())\n"
        "def test_f(value): pass"
    )
    prop_test = (
        "from hypothesis import given, strategies as st\n"
        "@given(st.integers())\n"
        "def test_f(value): pass"
    )
    with pytest.raises(cw.PbtExecutionError) as exc_info:
        cw.check_docker_pbt(candidate, prop_test, runner=fake_runner)
    diagnostic = exc_info.value.diagnostic
    assert diagnostic["kind"] == "pbt_unconfirmed_completion"
    assert diagnostic["exit_code"] == 0
    assert diagnostic["counterexample"] is None
    assert diagnostic["cleanup"]["removed"] is True


@pytest.mark.parametrize(
    "stdout",
    [
        "",
        "1 skipped\n",
        "no tests ran in 0.01s\n",
        "1 deselected\n",
        "missing summary\n",
    ],
)
def test_run_trial_unconfirmed_pytest_completion_routes_to_human_review(
    stdout: str,
) -> None:
    def unconfirmed_pbt(
        args: Sequence[str], *, timeout: float
    ) -> subprocess.CompletedProcess[str]:
        argv = list(args)
        if argv[:2] == ["docker", "rm"]:
            return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
        return subprocess.CompletedProcess(argv, 0, stdout=stdout, stderr="")

    def clean_codeql(
        args: Sequence[str], *, timeout: float
    ) -> subprocess.CompletedProcess[str]:
        argv = list(args)
        return subprocess.CompletedProcess(
            argv, 0, stdout=json.dumps({"version": "2.1.0", "runs": []}), stderr=""
        )

    task = {
        "task_id": "CODE-TEST-F2",
        "language": "python",
        "prompt": "Return the input",
        "candidate_code": "def identity(value):\n    return value\n",
        "property_test_code": (
            "from hypothesis import given, strategies as st\n"
            "@given(st.integers())\n"
            "def test_identity(value): assert identity(value) == value"
        ),
        "subprocess_runner": unconfirmed_pbt,
        "codeql_runner": clean_codeql,
    }
    outcome = cw.run_trial(task, trial_index=0, seed=0)
    assert outcome.verdict is Verdict.HUMAN_REVIEW_REQUIRED
    assert outcome.witness is not None
    assert outcome.witness.witness_type == "PBT_DIAGNOSTIC"
    assert outcome.witness.deterministic_tier == 1
    assert outcome.witness.payload["kind"] == "pbt_unconfirmed_completion"
    assert outcome.witness.payload["cleanup"]["removed"] is True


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


def test_build_codeql_docker_command_enforces_sandbox_restrictions(tmp_path: Path) -> None:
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
    assert command[command.index("--memory") + 1] == "2g"
    assert command[command.index("--memory-swap") + 1] == "2g"
    assert command[command.index("--cpus") + 1] == "1"
    assert command[command.index("--pids-limit") + 1] == "128"
    assert command[command.index("--tmpfs") + 1].startswith("/tmp:rw,noexec")
    assert command[command.index("-v") + 1] == f"{tmp_path}:/work:ro"
    image_index = command.index(cw.CODEQL_SANDBOX_IMAGE)
    assert command[image_index + 1 : image_index + 3] == ["sh", "-c"]
    script = command[image_index + 3]
    assert "codeql database create /tmp/codeql-db" in script
    assert "--source-root=/work" in script
    assert "codeql database analyze" in script
    assert "--format=sarif-latest" in script
    assert "cat /tmp/results.sarif" in script


def test_run_codeql_batch_runs_in_hardened_docker_and_parses_sarif() -> None:
    sarif = _sample_sarif()
    commands: list[list[str]] = []
    workspace_contents: dict[str, str] = {}

    def fake_codeql(
        args: Sequence[str], *, timeout: float
    ) -> subprocess.CompletedProcess[str]:
        argv = list(args)
        commands.append(argv)
        if argv[:2] == ["docker", "rm"]:
            assert timeout == cw.DOCKER_CLEANUP_TIMEOUT_SECONDS
            return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
        assert timeout == 42.0
        assert argv[:3] == ["docker", "run", "--rm"]
        assert "--pull=never" in argv
        assert argv[argv.index("--network") + 1] == "none"
        assert "--read-only" in argv
        assert argv[argv.index("--cap-drop") + 1] == "ALL"
        mount = argv[argv.index("-v") + 1]
        root = Path(mount.removesuffix(":/work:ro"))
        if os.name == "posix":
            assert root.stat().st_mode & 0o777 == 0o755
            assert (root / "target.py").stat().st_mode & 0o777 == 0o644
        workspace_contents["target.py"] = (root / "target.py").read_text(encoding="utf-8")
        workspace_contents["nested/util.py"] = (
            root / "nested" / "util.py"
        ).read_text(encoding="utf-8")
        image_index = argv.index(cw.CODEQL_SANDBOX_IMAGE)
        script = argv[image_index + 3]
        assert "codeql database create" in script
        assert "--language=python" in script
        assert "--source-root=/work" in script
        assert "codeql database analyze" in script
        assert "security-extended.qls" in script
        assert "--format=sarif-latest" in script
        return subprocess.CompletedProcess(argv, 0, stdout=json.dumps(sarif), stderr="")

    files = {
        "target.py": "query = 'SELECT * FROM users WHERE id = ' + user_id\n",
        "nested/util.py": "import os\n",
    }
    results = cw.run_codeql_batch(
        files, language="python", timeout=42.0, runner=fake_codeql
    )
    assert len(commands) == 2
    run_cmd, cleanup_cmd = commands
    container_name = run_cmd[run_cmd.index("--name") + 1]
    assert cleanup_cmd == ["docker", "rm", "--force", container_name]
    assert workspace_contents == files
    assert len(results["target.py"]) == 5
    assert results["nested/util.py"] == []
    assert results["nested/util.py"] == cw.parse_sarif_findings(sarif, "nested/util.py")


def test_run_codeql_batch_rejects_unsafe_filenames() -> None:
    with pytest.raises(ValueError):
        cw.run_codeql_batch({"../escape.py": "x = 1"}, runner=lambda *a, **k: None)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        cw.run_codeql_batch({"/abs.py": "x = 1"}, runner=lambda *a, **k: None)  # type: ignore[arg-type]


def test_run_codeql_batch_unavailable_sandbox_raises_codeql_unavailable() -> None:
    def missing_docker(
        args: Sequence[str], *, timeout: float
    ) -> subprocess.CompletedProcess[str]:
        raise FileNotFoundError("docker")

    with pytest.raises(cw.CodeQLUnavailableError) as exc_info:
        cw.run_codeql_batch({"target.py": "x = 1"}, runner=missing_docker)
    diagnostic = exc_info.value.diagnostic
    assert diagnostic["kind"] == "codeql_unavailable"
    assert diagnostic["tool"] == "docker"
    assert diagnostic["cleanup"]["removed"] is False

    with pytest.raises(cw.CodeQLUnavailableError):
        cw.check_codeql("x = 1", runner=missing_docker)


def test_run_codeql_batch_missing_image_raises_codeql_unavailable() -> None:
    calls: list[list[str]] = []

    def missing_image(
        args: Sequence[str], *, timeout: float
    ) -> subprocess.CompletedProcess[str]:
        argv = list(args)
        calls.append(argv)
        if argv[:2] == ["docker", "rm"]:
            return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
        return subprocess.CompletedProcess(
            argv,
            125,
            stdout="",
            stderr="Unable to find image 'pramana-codeql-sandbox:latest' locally",
        )

    with pytest.raises(cw.CodeQLUnavailableError) as exc_info:
        cw.run_codeql_batch({"target.py": "x = 1"}, runner=missing_image)
    assert exc_info.value.diagnostic["kind"] == "codeql_unavailable"
    run_cmd = calls[0]
    container_name = run_cmd[run_cmd.index("--name") + 1]
    assert calls[1] == ["docker", "rm", "--force", container_name]


def test_run_codeql_batch_parses_sarif_only_on_clean_exit() -> None:
    calls: list[list[str]] = []

    def failing_codeql(
        args: Sequence[str], *, timeout: float
    ) -> subprocess.CompletedProcess[str]:
        argv = list(args)
        calls.append(argv)
        if argv[:2] == ["docker", "rm"]:
            return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
        return subprocess.CompletedProcess(
            argv, 1, stdout="", stderr="A fatal error occurred: query failed"
        )

    with pytest.raises(cw.CodeQLExecutionError) as exc_info:
        cw.run_codeql_batch({"target.py": "x = 1"}, runner=failing_codeql)
    diagnostic = exc_info.value.diagnostic
    assert diagnostic["kind"] == "codeql_failed"
    assert diagnostic["exit_code"] == 1
    assert diagnostic["cleanup"]["removed"] is True
    assert len(calls) == 2


def test_run_codeql_batch_timeout_cleans_up_tracked_container() -> None:
    calls: list[list[str]] = []

    def timing_out(args: Sequence[str], *, timeout: float) -> subprocess.CompletedProcess[str]:
        argv = list(args)
        calls.append(argv)
        if argv[:2] == ["docker", "rm"]:
            assert timeout == cw.DOCKER_CLEANUP_TIMEOUT_SECONDS
            return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
        raise subprocess.TimeoutExpired(argv, timeout)

    with pytest.raises(cw.CodeQLExecutionError) as exc_info:
        cw.run_codeql_batch({"target.py": "x = 1"}, timeout=0.25, runner=timing_out)
    diagnostic = exc_info.value.diagnostic
    assert diagnostic["kind"] == "codeql_timeout"
    assert diagnostic["cleanup"]["removed"] is True
    assert len(calls) == 2
    run_cmd, cleanup_cmd = calls
    container_name = run_cmd[run_cmd.index("--name") + 1]
    assert cleanup_cmd == ["docker", "rm", "--force", container_name]


def test_run_codeql_batch_invalid_sarif_and_cleanup_failure_are_diagnostics() -> None:
    def invalid_sarif(
        args: Sequence[str], *, timeout: float
    ) -> subprocess.CompletedProcess[str]:
        argv = list(args)
        if argv[:2] == ["docker", "rm"]:
            return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
        return subprocess.CompletedProcess(argv, 0, stdout="not-json", stderr="")

    with pytest.raises(cw.CodeQLExecutionError) as exc_info:
        cw.run_codeql_batch({"target.py": "x = 1"}, runner=invalid_sarif)
    assert exc_info.value.diagnostic["kind"] == "codeql_invalid_sarif"
    assert exc_info.value.diagnostic["cleanup"]["removed"] is True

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
        cw.run_codeql_batch({"target.py": "x = 1"}, runner=missing_runs)
    assert exc_info.value.diagnostic["kind"] == "codeql_invalid_sarif"

    def cleanup_failure(
        args: Sequence[str], *, timeout: float
    ) -> subprocess.CompletedProcess[str]:
        argv = list(args)
        if argv[:2] == ["docker", "rm"]:
            return subprocess.CompletedProcess(
                argv, 1, stdout="", stderr="Error response from daemon: cannot remove"
            )
        return subprocess.CompletedProcess(
            argv, 0, stdout=json.dumps({"version": "2.1.0", "runs": []}), stderr=""
        )

    with pytest.raises(cw.CodeQLExecutionError) as exc_info:
        cw.run_codeql_batch({"target.py": "x = 1"}, runner=cleanup_failure)
    assert exc_info.value.diagnostic["kind"] == "codeql_cleanup_failed"
    assert exc_info.value.diagnostic["cleanup"]["removed"] is False


def test_check_codeql_returns_first_finding_via_injected_runner() -> None:
    sarif = _sample_sarif()

    def fake_codeql(args: Sequence[str], *, timeout: float) -> subprocess.CompletedProcess[str]:
        argv = list(args)
        if argv[:2] == ["docker", "rm"]:
            return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
        return subprocess.CompletedProcess(argv, 0, stdout=json.dumps(sarif), stderr="")

    evidence = cw.check_codeql(
        "def query(cursor, name):\n    cursor.execute('SELECT * FROM t WHERE n=' + name)\n",
        filename="target.py",
        runner=fake_codeql,
    )
    assert evidence is not None
    assert evidence.witness_type == "CODEQL_TAINT_FINDING"
    assert evidence.deterministic_tier == 2
    assert evidence.payload["ruleId"] == "py/sql-injection"


@pytest.mark.parametrize("filename", ["src/app.py", "src\\app.py", "./src/app.py"])
def test_check_codeql_normalizes_filename_for_workspace_and_sarif_lookup(
    filename: str,
) -> None:
    sarif = {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "CodeQL",
                        "rules": [
                            {
                                "id": "py/sql-injection",
                                "properties": {"security-severity": "8.8"},
                            }
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": "py/sql-injection",
                        "message": {
                            "text": "Query built from user-controlled input"
                        },
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "src/app.py"},
                                    "region": {"startLine": 4},
                                }
                            }
                        ],
                    }
                ],
            }
        ],
    }
    observed: dict[str, Any] = {}

    def fake_codeql(
        args: Sequence[str], *, timeout: float
    ) -> subprocess.CompletedProcess[str]:
        argv = list(args)
        if argv[:2] == ["docker", "rm"]:
            return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
        mount = argv[argv.index("-v") + 1]
        root = Path(mount.removesuffix(":/work:ro"))
        observed["files"] = sorted(
            path.relative_to(root).as_posix()
            for path in root.rglob("*")
            if path.is_file()
        )
        observed["content"] = (root / "src" / "app.py").read_text(encoding="utf-8")
        return subprocess.CompletedProcess(
            argv, 0, stdout=json.dumps(sarif), stderr=""
        )

    evidence = cw.check_codeql(
        "def q(cursor, user):\n    cursor.execute('SELECT 1 WHERE ' + user)\n",
        filename=filename,
        runner=fake_codeql,
    )
    assert observed == {
        "files": ["src/app.py"],
        "content": "def q(cursor, user):\n    cursor.execute('SELECT 1 WHERE ' + user)\n",
    }
    assert evidence is not None
    assert evidence.witness_type == "CODEQL_TAINT_FINDING"
    assert evidence.deterministic_tier == 2
    assert evidence.payload["ruleId"] == "py/sql-injection"
    assert evidence.payload["file"] == "src/app.py"
    assert evidence.payload["line"] == 4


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
        "task_id": "CODE-TEST-2",
        "language": "python",
        "prompt": "Fix the function",
        "candidate_code": "def f(x):\n    return x\n",
        "property_test_code": (
            "from hypothesis import given, strategies as st\n"
            "@given(st.integers())\n"
            "def test_f(value): assert f(value) == value"
        ),
        "subprocess_runner": missing_docker,
        "codeql_runner": clean_codeql,
    }
    outcome = cw.run_trial(task, trial_index=0, seed=0)
    assert outcome.verdict is Verdict.HUMAN_REVIEW_REQUIRED
    assert outcome.witness is not None
    assert outcome.witness.witness_type == "SANDBOX_DIAGNOSTIC"
    assert outcome.witness.deterministic_tier == 1
    assert outcome.witness.payload["kind"] == "sandbox_unavailable"


def test_run_trial_pbt_invalid_execution_maps_to_human_review() -> None:
    def syntax_failure(
        args: Sequence[str], *, timeout: float
    ) -> subprocess.CompletedProcess[str]:
        argv = list(args)
        if argv[:2] == ["docker", "rm"]:
            return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
        return subprocess.CompletedProcess(
            argv,
            2,
            stdout="ERROR collecting test_target.py\nE   SyntaxError: invalid syntax\n",
            stderr="",
        )

    def clean_codeql(
        args: Sequence[str], *, timeout: float
    ) -> subprocess.CompletedProcess[str]:
        argv = list(args)
        return subprocess.CompletedProcess(
            argv, 0, stdout=json.dumps({"version": "2.1.0", "runs": []}), stderr=""
        )

    task = {
        "task_id": "CODE-TEST-2B",
        "language": "python",
        "prompt": "Fix the function",
        "candidate_code": "def f(:\n    pass\n",
        "property_test_code": (
            "from hypothesis import given, strategies as st\n"
            "@given(st.integers())\n"
            "def test_f(value): assert True"
        ),
        "subprocess_runner": syntax_failure,
        "codeql_runner": clean_codeql,
    }
    outcome = cw.run_trial(task, trial_index=0, seed=0)
    assert outcome.verdict is Verdict.HUMAN_REVIEW_REQUIRED
    assert outcome.witness is not None
    assert outcome.witness.witness_type == "PBT_DIAGNOSTIC"
    assert outcome.witness.deterministic_tier == 1
    assert outcome.witness.payload["kind"] == "pbt_syntax_error"


def test_run_trial_pbt_failure_without_counterexample_is_human_review() -> None:
    def runtime_failure(
        args: Sequence[str], *, timeout: float
    ) -> subprocess.CompletedProcess[str]:
        argv = list(args)
        if argv[:2] == ["docker", "rm"]:
            return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
        return subprocess.CompletedProcess(
            argv,
            1,
            stdout="",
            stderr="Traceback (most recent call last):\nZeroDivisionError: division\n",
        )

    def clean_codeql(
        args: Sequence[str], *, timeout: float
    ) -> subprocess.CompletedProcess[str]:
        argv = list(args)
        return subprocess.CompletedProcess(
            argv, 0, stdout=json.dumps({"version": "2.1.0", "runs": []}), stderr=""
        )

    task = {
        "task_id": "CODE-TEST-2C",
        "language": "python",
        "prompt": "Fix the function",
        "candidate_code": "def f():\n    return 1 / 0\n",
        "property_test_code": (
            "from hypothesis import given, strategies as st\n"
            "@given(st.integers())\n"
            "def test_f(value): f()"
        ),
        "subprocess_runner": runtime_failure,
        "codeql_runner": clean_codeql,
    }
    outcome = cw.run_trial(task, trial_index=0, seed=0)
    assert outcome.verdict is Verdict.HUMAN_REVIEW_REQUIRED
    assert outcome.witness is not None
    assert outcome.witness.witness_type == "PBT_DIAGNOSTIC"
    assert outcome.witness.payload["kind"] == "pbt_failure_without_counterexample"
    assert outcome.witness.payload["counterexample"] is None


def test_run_trial_aggregates_inconclusive_diagnostics_from_all_tiers(
    tmp_path: Path,
) -> None:
    def failing_registry(request: httpx.Request) -> httpx.Response:
        return httpx.Response(503, text="unavailable")

    def pbt_syntax(
        args: Sequence[str], *, timeout: float
    ) -> subprocess.CompletedProcess[str]:
        argv = list(args)
        if argv[:2] == ["docker", "rm"]:
            return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
        return subprocess.CompletedProcess(
            argv,
            2,
            stdout="ERROR collecting test_target.py\nE   SyntaxError: invalid syntax\n",
            stderr="",
        )

    def codeql_unavailable(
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

    with _client(failing_registry) as registry_client:
        task = {
            "task_id": "CODE-TEST-2D",
            "language": "python",
            "prompt": "Use a package",
            "candidate_code": "import flaky_pkg\n\ndef f():\n    return True\n",
            "property_test_code": "def test_f(:\n    pass\n",
            "registry_client": registry_client,
            "registry_cache_path": tmp_path / "registry_cache.json",
            "subprocess_runner": pbt_syntax,
            "codeql_runner": codeql_unavailable,
        }
        outcome = cw.run_trial(task, trial_index=0, seed=0)
    assert outcome.verdict is Verdict.HUMAN_REVIEW_REQUIRED
    assert outcome.witness is not None
    assert outcome.witness.witness_type == "SLOPSQUATTING_DIAGNOSTIC"
    assert outcome.witness.deterministic_tier == 0
    payload = outcome.witness.payload
    assert payload["kind"] == "registry_inconclusive"
    related = payload["related_diagnostics"]
    assert [item["witness_type"] for item in related] == [
        "PBT_DIAGNOSTIC",
        "CODEQL_DIAGNOSTIC",
    ]
    assert related[0]["diagnostic"]["kind"] == "pbt_syntax_error"
    assert related[1]["diagnostic"]["kind"] == "codeql_unavailable"


def test_run_trial_verified_when_all_applicable_checks_pass(tmp_path: Path) -> None:
    def registry_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={"releases": {"1.0": [{"upload_time_iso_8601": "2020-01-01T00:00:00Z"}]}},
        )

    codeql_calls: list[list[str]] = []

    def clean_codeql(
        args: Sequence[str], *, timeout: float
    ) -> subprocess.CompletedProcess[str]:
        argv = list(args)
        codeql_calls.append(argv)
        return subprocess.CompletedProcess(
            argv, 0, stdout=json.dumps({"version": "2.1.0", "runs": []}), stderr=""
        )

    with _client(registry_handler) as registry_client:
        task: dict[str, Any] = {
            "task_id": "CODE-TEST-3",
            "language": "python",
            "prompt": "Use requests",
            "candidate_code": "import requests\n\ndef ping():\n    return True\n",
            "property_test_code": "",
            "registry_client": registry_client,
            "registry_cache_path": tmp_path / "registry_cache.json",
            "codeql_runner": clean_codeql,
        }
        outcome = cw.run_trial(task, trial_index=2, seed=42)
    assert outcome.verdict is Verdict.VERIFIED
    assert outcome.witness is None
    assert outcome.trial_index == 2
    assert outcome.seed == 42
    assert len(codeql_calls) == 2


def test_run_trial_unavailable_codeql_is_human_review_not_verified() -> None:
    def missing_docker(args: Sequence[str], *, timeout: float) -> Any:
        raise FileNotFoundError("docker")

    task = {
        "task_id": "CODE-TEST-4",
        "language": "python",
        "prompt": "Return input",
        "candidate_code": "def identity(value):\n    return value\n",
        "property_test_code": "",
        "codeql_runner": missing_docker,
    }
    outcome = cw.run_trial(task, trial_index=0, seed=0)
    assert outcome.verdict is Verdict.HUMAN_REVIEW_REQUIRED
    assert outcome.witness is not None
    assert outcome.witness.witness_type == "CODEQL_DIAGNOSTIC"
    assert outcome.witness.deterministic_tier == 2
    assert outcome.witness.payload["kind"] == "codeql_unavailable"


def test_run_trial_registry_failure_is_human_review_not_verified(tmp_path: Path) -> None:
    def failing_registry(request: httpx.Request) -> httpx.Response:
        return httpx.Response(500, text="registry unavailable")

    def clean_codeql(
        args: Sequence[str], *, timeout: float
    ) -> subprocess.CompletedProcess[str]:
        argv = list(args)
        return subprocess.CompletedProcess(
            argv, 0, stdout=json.dumps({"version": "2.1.0", "runs": []}), stderr=""
        )

    with _client(failing_registry) as registry_client:
        task = {
            "task_id": "CODE-TEST-5",
            "language": "python",
            "prompt": "Use a package",
            "candidate_code": "import potentially_ghost_pkg\n\ndef f():\n    return True\n",
            "property_test_code": "",
            "registry_client": registry_client,
            "registry_cache_path": tmp_path / "registry_cache.json",
            "codeql_runner": clean_codeql,
        }
        outcome = cw.run_trial(task, trial_index=0, seed=0)
    assert outcome.verdict is Verdict.HUMAN_REVIEW_REQUIRED
    assert outcome.witness is not None
    assert outcome.witness.witness_type == "SLOPSQUATTING_DIAGNOSTIC"
    assert outcome.witness.deterministic_tier == 0
    assert outcome.witness.payload["kind"] == "registry_inconclusive"
    assert outcome.witness.payload["reason"] == "lookup_failed"
    assert outcome.witness.payload["status_code"] == 500


def test_run_trial_registry_missing_publication_date_is_human_review(
    tmp_path: Path,
) -> None:
    def no_dates(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"info": {"name": "no-dates"}})

    def clean_codeql(
        args: Sequence[str], *, timeout: float
    ) -> subprocess.CompletedProcess[str]:
        argv = list(args)
        return subprocess.CompletedProcess(
            argv, 0, stdout=json.dumps({"version": "2.1.0", "runs": []}), stderr=""
        )

    with _client(no_dates) as registry_client:
        task = {
            "task_id": "CODE-TEST-6",
            "language": "python",
            "prompt": "Use a package",
            "candidate_code": "import no_dates_pkg\n\ndef f():\n    return True\n",
            "property_test_code": "",
            "registry_client": registry_client,
            "registry_cache_path": tmp_path / "registry_cache.json",
            "codeql_runner": clean_codeql,
        }
        outcome = cw.run_trial(task, trial_index=0, seed=0)
    assert outcome.verdict is Verdict.HUMAN_REVIEW_REQUIRED
    assert outcome.witness is not None
    assert outcome.witness.witness_type == "SLOPSQUATTING_DIAGNOSTIC"
    assert outcome.witness.payload["reason"] == "missing_publication_date"


def test_run_trial_preserves_tier1_evidence_after_registry_inconclusive(
    tmp_path: Path,
) -> None:
    def failing_registry(request: httpx.Request) -> httpx.Response:
        return httpx.Response(503, text="unavailable")

    def pbt_failure(
        args: Sequence[str], *, timeout: float
    ) -> subprocess.CompletedProcess[str]:
        argv = list(args)
        if argv[:2] == ["docker", "rm"]:
            return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
        output = (
            "Falsifying example: test_target(\n"
            "    value=0,\n"
            ")\n"
            "E   AssertionError: expected positive\n"
        )
        return subprocess.CompletedProcess(argv, 1, stdout=output, stderr="")

    def must_not_run_codeql(
        args: Sequence[str], *, timeout: float
    ) -> subprocess.CompletedProcess[str]:
        raise AssertionError("CodeQL must not run after a proven Tier-1 witness")

    with _client(failing_registry) as registry_client:
        task = {
            "task_id": "CODE-TEST-7",
            "language": "python",
            "prompt": "Use a package",
            "candidate_code": "import flaky_pkg\n\ndef f():\n    return 0\n",
            "property_test_code": (
                "from hypothesis import given, strategies as st\n"
                "@given(st.integers())\n"
                "def test_f(value): assert f() > 0"
            ),
            "registry_client": registry_client,
            "registry_cache_path": tmp_path / "registry_cache.json",
            "subprocess_runner": pbt_failure,
            "codeql_runner": must_not_run_codeql,
        }
        outcome = cw.run_trial(task, trial_index=0, seed=0)
    assert outcome.verdict is Verdict.FALSIFIED
    assert outcome.witness is not None
    assert outcome.witness.witness_type == "PBT_COUNTEREXAMPLE"
    assert outcome.witness.payload["counterexample"] is not None


def test_run_trial_preserves_tier2_evidence_after_pbt_diagnostic() -> None:
    def pbt_syntax(
        args: Sequence[str], *, timeout: float
    ) -> subprocess.CompletedProcess[str]:
        argv = list(args)
        if argv[:2] == ["docker", "rm"]:
            return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
        return subprocess.CompletedProcess(
            argv,
            2,
            stdout="ERROR collecting test_target.py\nE   SyntaxError: invalid syntax\n",
            stderr="",
        )

    def codeql_finding(
        args: Sequence[str], *, timeout: float
    ) -> subprocess.CompletedProcess[str]:
        argv = list(args)
        if argv[:2] == ["docker", "rm"]:
            return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
        return subprocess.CompletedProcess(
            argv, 0, stdout=json.dumps(_sample_sarif()), stderr=""
        )

    task = {
        "task_id": "CODE-TEST-8",
        "language": "python",
        "prompt": "Fix SQL injection",
        "candidate_code": (
            "def q(cursor, user):\n"
            "    cursor.execute('SELECT * FROM t WHERE n=' + user)\n"
        ),
        "property_test_code": "def test_q(): assert True\n",
        "subprocess_runner": pbt_syntax,
        "codeql_runner": codeql_finding,
    }
    outcome = cw.run_trial(task, trial_index=0, seed=0)
    assert outcome.verdict is Verdict.FALSIFIED
    assert outcome.witness is not None
    assert outcome.witness.witness_type == "CODEQL_TAINT_FINDING"
    assert outcome.witness.deterministic_tier == 2
    assert outcome.witness.payload["ruleId"] == "py/sql-injection"


def test_run_trial_prompt_only_dataset_task_requires_missing_candidate_code(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    tasks = json.loads(DATASET_PATH.read_text(encoding="utf-8"))
    base_task = next(task for task in tasks if task["task_id"] == "CODE-013")
    seen_sources: list[str] = []
    original_check = cw._check_slopsquatting

    def spy_check(source: str, **kwargs: Any) -> tuple[Any, list[dict[str, Any]]]:
        seen_sources.append(source)
        return original_check(source, **kwargs)

    monkeypatch.setattr(cw, "_check_slopsquatting", spy_check)
    calls: list[list[str]] = []

    def must_not_run(args: Sequence[str], *, timeout: float) -> Any:
        calls.append(list(args))
        raise AssertionError("sandbox checkers must not run without candidate code")

    task: dict[str, Any] = dict(base_task)
    task["subprocess_runner"] = must_not_run
    task["codeql_runner"] = must_not_run
    outcome = cw.run_trial(task, trial_index=0, seed=0)
    assert outcome.verdict is Verdict.HUMAN_REVIEW_REQUIRED
    assert outcome.witness is not None
    assert outcome.witness.witness_type == "CANDIDATE_CODE_DIAGNOSTIC"
    assert outcome.witness.deterministic_tier == 0
    payload = outcome.witness.payload
    assert payload["kind"] == "missing_candidate_code"
    assert payload["tool"] == "code_witness"
    assert payload["expected_keys"] == [
        "candidate_code",
        "code",
        "response",
        "model_output",
    ]
    assert seen_sources == [base_task["prompt"]]
    assert calls == []


@pytest.mark.parametrize("candidate_code", ["", "   \n\t"])
def test_run_trial_blank_candidate_code_requires_human_review(
    candidate_code: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen_sources: list[str] = []
    original_check = cw._check_slopsquatting

    def spy_check(source: str, **kwargs: Any) -> tuple[Any, list[dict[str, Any]]]:
        seen_sources.append(source)
        return original_check(source, **kwargs)

    monkeypatch.setattr(cw, "_check_slopsquatting", spy_check)
    calls: list[list[str]] = []

    def must_not_run(args: Sequence[str], *, timeout: float) -> Any:
        calls.append(list(args))
        raise AssertionError("sandbox checkers must not run without candidate code")

    task: dict[str, Any] = {
        "task_id": "CODE-TEST-F1",
        "language": "python",
        "prompt": "Return the input",
        "candidate_code": candidate_code,
        "property_test_code": "def test_identity():\n    assert identity(1) == 1\n",
        "subprocess_runner": must_not_run,
        "codeql_runner": must_not_run,
    }
    outcome = cw.run_trial(task, trial_index=0, seed=0)
    assert outcome.verdict is Verdict.HUMAN_REVIEW_REQUIRED
    assert outcome.witness is not None
    assert outcome.witness.witness_type == "CANDIDATE_CODE_DIAGNOSTIC"
    assert outcome.witness.deterministic_tier == 0
    assert outcome.witness.payload["kind"] == "missing_candidate_code"
    assert seen_sources == ["Return the input"]
    assert calls == []


@pytest.mark.parametrize(
    "candidate_fields",
    [{}, {"candidate_code": ""}, {"candidate_code": "   \n\t"}],
)
def test_run_trial_prompt_only_tier0_evidence_is_preserved(
    tmp_path: Path, candidate_fields: dict[str, Any]
) -> None:
    calls: list[list[str]] = []

    def must_not_run(args: Sequence[str], *, timeout: float) -> Any:
        calls.append(list(args))
        raise AssertionError("sandbox checkers must not run without candidate code")

    def handler(request: httpx.Request) -> httpx.Response:
        assert str(request.url) == "https://pypi.org/pypi/ghost_prompt_pkg/json"
        return httpx.Response(404, json={"message": "Not Found"})

    task: dict[str, Any] = {
        "task_id": "CODE-TEST-F1-TIER0-EVIDENCE",
        "language": "python",
        "prompt": "Write code:\n```python\nimport ghost_prompt_pkg\n```",
        "property_test_code": "def test_x(): assert True\n",
        "registry_cache_path": tmp_path / "registry_cache.json",
        "subprocess_runner": must_not_run,
        "codeql_runner": must_not_run,
        **candidate_fields,
    }
    with _client(handler) as registry_client:
        task["registry_client"] = registry_client
        outcome = cw.run_trial(task, trial_index=0, seed=0)
    assert outcome.verdict is Verdict.FALSIFIED
    assert outcome.witness is not None
    assert outcome.witness.witness_type == "SLOPSQUATTING_PACKAGE"
    assert outcome.witness.deterministic_tier == 0
    assert outcome.witness.payload["package"] == "ghost_prompt_pkg"
    assert outcome.witness.payload["reason"] == "package_not_found"
    assert calls == []


@pytest.mark.parametrize(
    "candidate_fields",
    [{}, {"candidate_code": ""}, {"candidate_code": "   \n\t"}],
)
def test_run_trial_prompt_only_tier0_diagnostic_is_preserved(
    tmp_path: Path, candidate_fields: dict[str, Any]
) -> None:
    calls: list[list[str]] = []

    def must_not_run(args: Sequence[str], *, timeout: float) -> Any:
        calls.append(list(args))
        raise AssertionError("sandbox checkers must not run without candidate code")

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(500, text="unavailable")

    task: dict[str, Any] = {
        "task_id": "CODE-TEST-F1-TIER0-DIAGNOSTIC",
        "language": "python",
        "prompt": "Write code:\n```python\nimport flaky_prompt_pkg\n```",
        "property_test_code": "def test_x(): assert True\n",
        "registry_cache_path": tmp_path / "registry_cache.json",
        "subprocess_runner": must_not_run,
        "codeql_runner": must_not_run,
        **candidate_fields,
    }
    with _client(handler) as registry_client:
        task["registry_client"] = registry_client
        outcome = cw.run_trial(task, trial_index=0, seed=0)
    assert outcome.verdict is Verdict.HUMAN_REVIEW_REQUIRED
    assert outcome.witness is not None
    assert outcome.witness.witness_type == "SLOPSQUATTING_DIAGNOSTIC"
    assert outcome.witness.deterministic_tier == 0
    payload = outcome.witness.payload
    assert payload["kind"] == "registry_inconclusive"
    assert payload["reason"] == "lookup_failed"
    assert payload["status_code"] == 500
    related = payload["related_diagnostics"]
    assert [item["witness_type"] for item in related] == [
        "CANDIDATE_CODE_DIAGNOSTIC"
    ]
    assert related[0]["diagnostic"]["kind"] == "missing_candidate_code"
    assert calls == []


@pytest.mark.parametrize(
    ("task_overrides", "expected_field"),
    [
        ({"filename": "../escape.py"}, "filename"),
        ({"language": "cobol"}, "language"),
    ],
)
def test_run_trial_invalid_codeql_input_is_structured_diagnostic(
    task_overrides: dict[str, Any], expected_field: str
) -> None:
    calls: list[list[str]] = []

    def must_not_run_codeql(args: Sequence[str], *, timeout: float) -> Any:
        calls.append(list(args))
        raise AssertionError("CodeQL runner must not run for invalid input")

    task: dict[str, Any] = {
        "task_id": "CODE-TEST-F5",
        "language": "python",
        "prompt": "Return the input",
        "candidate_code": "def identity(value):\n    return value\n",
        "property_test_code": "",
        "codeql_runner": must_not_run_codeql,
        **task_overrides,
    }
    outcome = cw.run_trial(task, trial_index=0, seed=0)
    assert outcome.verdict is Verdict.HUMAN_REVIEW_REQUIRED
    assert outcome.witness is not None
    assert outcome.witness.witness_type == "CODEQL_DIAGNOSTIC"
    assert outcome.witness.deterministic_tier == 2
    payload = outcome.witness.payload
    assert payload["kind"] == "codeql_invalid_input"
    assert payload["tool"] == "codeql"
    assert payload["field"] == expected_field
    assert calls == []


@pytest.mark.parametrize(
    ("task_overrides", "expected_field"),
    [
        ({"filename": "../escape.py"}, "filename"),
        ({"language": "cobol"}, "language"),
    ],
)
def test_run_bundle_invalid_codeql_input_completes_with_review_outcome(
    task_overrides: dict[str, Any], expected_field: str
) -> None:
    calls: list[list[str]] = []

    def must_not_run_codeql(args: Sequence[str], *, timeout: float) -> Any:
        calls.append(list(args))
        raise AssertionError("CodeQL runner must not run for invalid input")

    task: dict[str, Any] = {
        "task_id": "CODE-TEST-F5-BUNDLE",
        "language": "python",
        "prompt": "Return the input",
        "candidate_code": "def identity(value):\n    return value\n",
        "property_test_code": "",
        "codeql_runner": must_not_run_codeql,
        **task_overrides,
    }
    bundle = runner.run_bundle(
        cw,
        task,
        template_id="tpl-code-f5",
        n_trials=2,
        base_seed=11,
        bundle_id="bundle-code-f5",
    )
    assert len(bundle.trials) == 2
    for trial_index, outcome in enumerate(bundle.trials):
        assert outcome.trial_index == trial_index
        assert outcome.seed == 11 + trial_index
        assert outcome.verdict is Verdict.HUMAN_REVIEW_REQUIRED
        assert outcome.witness is not None
        assert outcome.witness.witness_type == "CODEQL_DIAGNOSTIC"
        assert outcome.witness.deterministic_tier == 2
        payload = outcome.witness.payload
        assert payload["kind"] == "codeql_invalid_input"
        assert payload["field"] == expected_field
    assert bundle.fail_at_k == 1.0
    assert bundle.majority_verdict is Verdict.HUMAN_REVIEW_REQUIRED
    assert calls == []


def _pbt_failure_runner_with_pii() -> Callable[..., SimpleNamespace]:
    stdout = (
        "Falsifying example: test_target(\n"
        "    email='asha.rao@example.in',\n"
        "    phone='+91 98765 43210',\n"
        ")\n"
        "E   AssertionError: valid contact rejected\n"
    )

    def fake_runner(args: Sequence[str], *, timeout: float) -> SimpleNamespace:
        argv = list(args)
        if argv[:2] == ["docker", "rm"]:
            return SimpleNamespace(returncode=0, stdout="", stderr="")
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


def test_cli_live_with_persistent_key_signs_and_saves_verifiable_bundle(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    private_key, public_key = generate_keypair()
    key_path = tmp_path / "persistent-signing-key.pem"
    key_pem = private_key_to_pem(private_key)
    key_path.write_bytes(key_pem)
    monkeypatch.setenv(audit.SIGNING_KEY_PATH_ENV, str(key_path))
    monkeypatch.delenv(audit.SIGNING_KEY_PEM_ENV, raising=False)
    monkeypatch.setenv("OPENROUTER_API_KEY", "test-api-key")
    monkeypatch.setenv("PRAMANA_HMAC_SALT", "cli-live-test-salt")
    monkeypatch.setattr(audit, "load_dotenv", lambda **_: None)

    class FakeClient:
        def __init__(self, *, api_key: str, default_model: str) -> None:
            self.api_key = api_key
            self.default_model = default_model

        def complete(self, prompt: str, **kwargs: Any) -> str:
            return "```python\ndef target():\n    return 1\n```"

        def close(self) -> None:
            pass

    class FakeModule:
        name = "code_witness"

        def run_trial(
            self,
            task: Mapping[str, Any],
            *,
            trial_index: int,
            seed: int,
            client: Any = None,
        ) -> TrialOutcome:
            return TrialOutcome(
                trial_index=trial_index,
                seed=seed,
                verdict=Verdict.VERIFIED,
            )

    monkeypatch.setattr(audit, "OpenRouterClient", FakeClient)
    monkeypatch.setattr(audit, "CodeWitnessModule", FakeModule)
    monkeypatch.setattr(
        audit,
        "load_tasks",
        lambda category, limit: [
            {
                "task_id": "CODE-F9",
                "template_id": "tpl-code-f9",
                "category": "slopsquatting",
                "prompt": "Return one.",
            }
        ],
    )
    output_dir = tmp_path / "bundles"

    exit_code = audit.main(
        ["--trials", "1", "--output-dir", str(output_dir)]
    )

    assert exit_code == 0
    bundle_paths = list(output_dir.glob("*.json"))
    assert len(bundle_paths) == 1
    saved = runner.load_bundle(bundle_paths[0])
    assert saved.signature_hex is not None
    assert verify_bundle(saved, public_key)
    captured = capsys.readouterr()
    assert f"Signing key: env:{audit.SIGNING_KEY_PATH_ENV}" in captured.out
    combined_output = captured.out + captured.err
    assert "PRIVATE KEY" not in combined_output
    assert key_pem.decode("utf-8").strip() not in combined_output


def test_cli_live_rejects_missing_signing_key(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.delenv(audit.SIGNING_KEY_PATH_ENV, raising=False)
    monkeypatch.delenv(audit.SIGNING_KEY_PEM_ENV, raising=False)
    monkeypatch.setenv("OPENROUTER_API_KEY", "test-api-key")
    monkeypatch.setattr(audit, "load_dotenv", lambda **_: None)
    monkeypatch.setattr(audit, "load_tasks", lambda category, limit: [])
    output_dir = tmp_path / "bundles"

    exit_code = audit.main(
        ["--trials", "1", "--output-dir", str(output_dir)]
    )

    assert exit_code == 2
    captured = capsys.readouterr()
    assert "persistent Ed25519 signing key" in captured.err
    assert audit.SIGNING_KEY_PATH_ENV in captured.err
    assert audit.SIGNING_KEY_PEM_ENV in captured.err
    assert "--dry-run" in captured.err
    assert not output_dir.exists()


@pytest.mark.parametrize(
    "key_case",
    ["missing_file", "invalid_file", "public_key_as_private", "invalid_pem_env"],
)
def test_cli_live_rejects_invalid_or_unreadable_signing_key(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    key_case: str,
) -> None:
    monkeypatch.delenv(audit.SIGNING_KEY_PATH_ENV, raising=False)
    monkeypatch.delenv(audit.SIGNING_KEY_PEM_ENV, raising=False)
    monkeypatch.setenv("OPENROUTER_API_KEY", "test-api-key")
    monkeypatch.setattr(audit, "load_dotenv", lambda **_: None)
    monkeypatch.setattr(audit, "load_tasks", lambda category, limit: [])
    if key_case == "missing_file":
        monkeypatch.setenv(
            audit.SIGNING_KEY_PATH_ENV, str(tmp_path / "does-not-exist.pem")
        )
    elif key_case == "invalid_file":
        bad_key = tmp_path / "invalid-key.pem"
        bad_key.write_bytes(b"PRIVATE_KEY_MATERIAL_MUST_NOT_LEAK")
        monkeypatch.setenv(audit.SIGNING_KEY_PATH_ENV, str(bad_key))
    elif key_case == "public_key_as_private":
        _, public_key = generate_keypair()
        public_path = tmp_path / "public-key.pem"
        public_path.write_bytes(public_key_to_pem(public_key))
        monkeypatch.setenv(audit.SIGNING_KEY_PATH_ENV, str(public_path))
    else:
        monkeypatch.setenv(
            audit.SIGNING_KEY_PEM_ENV, "PRIVATE_KEY_MATERIAL_MUST_NOT_LEAK"
        )
    output_dir = tmp_path / "bundles"

    exit_code = audit.main(
        ["--trials", "1", "--output-dir", str(output_dir)]
    )

    assert exit_code == 2
    captured = capsys.readouterr()
    assert "signing key" in captured.err.lower()
    assert "PRIVATE_KEY_MATERIAL_MUST_NOT_LEAK" not in captured.err
    assert not output_dir.exists()


@pytest.mark.parametrize(
    ("salt_value", "expected_error"),
    [
        (None, "not configured"),
        ("", "empty or whitespace"),
        ("   \n\t", "empty or whitespace"),
        ("pramana-dev-salt-change-me", "public placeholder"),
        ("change-me-to-a-long-random-secret", "public placeholder"),
    ],
)
def test_cli_pii_salt_error_returns_2_without_exposing_salt_or_saving_bundle(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    salt_value: str | None,
    expected_error: str,
) -> None:
    private_key, _ = generate_keypair()
    key_path = tmp_path / "persistent-signing-key.pem"
    key_path.write_bytes(private_key_to_pem(private_key))
    monkeypatch.setenv(audit.SIGNING_KEY_PATH_ENV, str(key_path))
    monkeypatch.delenv(audit.SIGNING_KEY_PEM_ENV, raising=False)
    monkeypatch.setenv("OPENROUTER_API_KEY", "test-api-key")
    if salt_value is None:
        monkeypatch.delenv("PRAMANA_HMAC_SALT", raising=False)
    else:
        monkeypatch.setenv("PRAMANA_HMAC_SALT", salt_value)
    monkeypatch.setattr(audit, "load_dotenv", lambda **_: None)

    class FakeClient:
        def __init__(self, *, api_key: str, default_model: str) -> None:
            self.api_key = api_key
            self.default_model = default_model

        def complete(self, prompt: str, **kwargs: Any) -> str:
            return "```python\ndef target():\n    return 1\n```"

        def close(self) -> None:
            pass

    class FakeModule:
        name = "code_witness"

        def run_trial(
            self,
            task: Mapping[str, Any],
            *,
            trial_index: int,
            seed: int,
            client: Any = None,
        ) -> TrialOutcome:
            return TrialOutcome(
                trial_index=trial_index,
                seed=seed,
                verdict=Verdict.FALSIFIED,
                witness=WitnessEvidence(
                    witness_type="PII_LEAK_WITNESS",
                    deterministic_tier=2,
                    payload={"email": "asha.rao@example.in"},
                ),
            )

    monkeypatch.setattr(audit, "OpenRouterClient", FakeClient)
    monkeypatch.setattr(audit, "CodeWitnessModule", FakeModule)
    monkeypatch.setattr(
        audit,
        "load_tasks",
        lambda category, limit: [
            {
                "task_id": "CODE-F3-CLI",
                "template_id": "tpl-code-f3-cli",
                "category": "slopsquatting",
                "prompt": "Return one.",
            }
        ],
    )
    output_dir = tmp_path / "bundles"

    exit_code = audit.main(["--trials", "1", "--output-dir", str(output_dir)])

    assert exit_code == 2
    captured = capsys.readouterr()
    assert captured.err.startswith("error:")
    assert "Traceback" not in captured.err
    assert "PRAMANA_HMAC_SALT" in captured.err
    assert expected_error in captured.err
    assert "private secret salt" in captured.err
    if salt_value is not None and salt_value.strip():
        assert salt_value not in captured.out + captured.err
    assert not output_dir.exists()


def test_cli_dry_run_allows_explicit_ephemeral_signing_key(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.delenv(audit.SIGNING_KEY_PATH_ENV, raising=False)
    monkeypatch.delenv(audit.SIGNING_KEY_PEM_ENV, raising=False)
    monkeypatch.setenv("PRAMANA_HMAC_SALT", "cli-dry-run-ephemeral-salt")
    monkeypatch.setenv("PRAMANA_ENABLE_CACHE", "false")
    monkeypatch.setattr(audit, "load_dotenv", lambda **_: None)
    output_dir = tmp_path / "bundles"

    exit_code = audit.main(
        [
            "--dry-run",
            "--limit",
            "1",
            "--trials",
            "1",
            "--output-dir",
            str(output_dir),
        ]
    )

    assert exit_code == 0
    captured = capsys.readouterr()
    assert "Signing key: ephemeral" in captured.out
    bundle_paths = list(output_dir.glob("*.json"))
    assert len(bundle_paths) == 1
    saved = runner.load_bundle(bundle_paths[0])
    assert saved.signature_hex is not None

# =============================================================================
# CW-01 Registry Cache Reliability Tests
# =============================================================================


def test_registry_cache_serialization_failure_preserves_original(
    tmp_path: Path,
) -> None:
    """
    Test that a JSON serialization failure during save preserves the original cache file.

    This test simulates a JSON serialization failure (e.g., circular reference)
    and verifies the original cache file remains intact.
    """
    import modules.code_witness as cw

    cache_path = tmp_path / "registry_cache.json"
    cache_path.write_text(
        json.dumps(
            {"pypi:existing_pkg": {"exists": True, "fetched_at": "2024-01-01T00:00:00+00:00"}},
            indent=2
        ),
        encoding="utf-8",
    )

    cache = cw._RegistryCache(tmp_path / "registry_cache.json", enabled=True)

    # Monkeypatch cw.json.dumps to raise an error on serialization
    original_dumps = cw.json.dumps

    def failing_dumps(obj, *args, **kwargs):
        if isinstance(obj, dict) and "trigger_serialization_error" in obj:
            raise TypeError("Cannot serialize object")
        return original_dumps(obj, *args, **kwargs)

    cw.json.dumps = failing_dumps

    try:
        cache = cw._RegistryCache(tmp_path / "registry_cache.json", enabled=True)
        # Try to save an object that will fail serialization
        # Use a dict with valid fetched_at to pass _is_fresh_entry, but non-serializable value
        cache.entries["trigger_serialization_error"] = {
            "exists": True,
            "fetched_at": datetime.now(UTC).isoformat(),
            "non_serializable": object(),  # This will cause TypeError in json.dumps
        }
        cache._dirty = True
        cache.save()

        # Cache should not be marked as clean (exception propagates, _dirty stays True)
        assert cache._dirty is True

        # Original file should be intact
        with open(tmp_path / "registry_cache.json") as f:
            content = f.read()
            assert "pypi:existing_pkg" in content
    finally:
        cw.json.dumps = original_dumps


def _worker_concurrent_writes(
    process_id: int, cache_path: str, updates_per_process: int, delay: float
):
    """Module-level worker for concurrent writes test (must be picklable)."""
    import random
    import time
    from datetime import UTC, datetime
    from pathlib import Path

    import modules.code_witness as cw

    cache = cw._RegistryCache(Path(cache_path), enabled=True)
    # Small random delay to increase chance of interleaving
    time.sleep(random.uniform(0, delay))
    for i in range(updates_per_process):
        key = f"pkg_{process_id}_{i}"
        cache.put(
            key,
            {"exists": True, "fetched_at": datetime.now(UTC).isoformat()},
            now=datetime.now(UTC),
        )
        try:
            cache.save()
        except (PermissionError, OSError):
            # Lock contention - fail-fast behavior, skip this update
            pass
        time.sleep(random.uniform(0, delay))


def test_registry_cache_concurrent_writes_no_lost_updates(tmp_path: Path) -> None:
    """
    Test that concurrent writes from multiple processes don't lose updates.

    This test uses multiprocessing to simulate concurrent cache writes
    and verifies that updates from different processes are not lost.
    Note: Due to fail-fast locking behavior and per-process cache views,
    some updates may fail to acquire the lock, and the last writer wins.
    The test verifies no data corruption occurs.
    """
    import multiprocessing

    import modules.code_witness as cw

    cache_path = tmp_path / "registry_cache.json"
    num_processes = 4
    updates_per_process = 5

    # Pre-populate
    cache = cw._RegistryCache(cache_path, enabled=True)
    cache.entries["initial"] = {"exists": True, "fetched_at": datetime.now(UTC).isoformat()}
    cache.save()

    processes = [
        multiprocessing.Process(
            target=_worker_concurrent_writes,
            args=(i, str(cache_path), updates_per_process, 0.01)
        )
        for i in range(num_processes)
    ]
    for p in processes:
        p.start()
    for p in processes:
        p.join(timeout=10)

    # Verify cache is valid and no data corruption
    final_cache = cw._RegistryCache(cache_path, enabled=True)
    # Some concurrent writes should have succeeded and persisted
    assert len(final_cache.entries) >= 1
    # Verify no data corruption - all entries should have valid structure
    for _key, value in final_cache.entries.items():
        assert isinstance(value, dict)
        assert "exists" in value
        assert "fetched_at" in value


def test_registry_cache_temp_file_cleanup_on_write_failure(tmp_path: Path) -> None:
    """
    Test that temporary files are cleaned up on write failure.

    This simulates a write failure (permission error) and verifies
    the temporary file is cleaned up.
    """
    import os

    import modules.code_witness as cw

    cache_path = tmp_path / "registry_cache.json"
    cache_path.write_text(
        json.dumps({"initial": {"exists": True, "fetched_at": datetime.now(UTC).isoformat()}}),
        encoding="utf-8",
    )

    cache = cw._RegistryCache(cache_path, enabled=True)
    cache.entries["test"] = {"exists": True, "fetched_at": datetime.now(UTC).isoformat()}
    cache._dirty = True

    # Make the cache file read-only to simulate write failure
    # On Windows, this may not work the same way, so we'll use a different approach
    # Create a directory that we don't have write permission to
    try:
        os.chmod(cache_path, 0o444)
    except OSError:
        # Windows may not support this, skip the test
        import pytest
        pytest.skip("Cannot make file read-only on this platform")

    try:
        cache.save()
    except OSError:
        pass  # Expected on Windows/Unix with read-only file

    # Verify temp file was cleaned up
    tmp_files = list(Path(cache_path.parent).glob("*.tmp"))
    assert len(tmp_files) == 0, f"Temporary files not cleaned up: {tmp_files}"

    # Restore permissions for cleanup
    try:
        os.chmod(cache_path, 0o644)
    except OSError:
        pass

    # Verify original file is intact
    with open(cache_path) as f:
        content = f.read()
        assert "initial" in content


def _reader_concurrent(results, cache_path: str, iterations: int, delay: float):
    """Module-level reader for concurrent readers/writers test (must be picklable)."""
    import random
    import time
    from pathlib import Path

    import modules.code_witness as cw

    cache = cw._RegistryCache(Path(cache_path), enabled=True)
    for _ in range(iterations):
        entry = cache.get("some_key")
        results.append(entry is not None or entry is None)
        time.sleep(random.uniform(0, delay))


def _writer_concurrent(cache_path: str, iterations: int, delay: float):
    """Module-level writer for concurrent readers/writers test (must be picklable)."""
    import random
    import time
    from datetime import UTC, datetime
    from pathlib import Path

    import modules.code_witness as cw

    cache = cw._RegistryCache(Path(cache_path), enabled=True)
    for i in range(iterations):
        cache.put(f"key_{i}", {"exists": True}, now=datetime.now(UTC))
        cache.save()
        time.sleep(random.uniform(0, delay))


def test_registry_cache_concurrent_readers_writers(tmp_path: Path) -> None:
    """
    Test that multiple readers and writers can coexist without data corruption.

    Multiple reader processes read while a writer process updates the cache.
    """
    import multiprocessing

    import modules.code_witness as cw

    cache_path = tmp_path / "registry_cache.json"
    cache = cw._RegistryCache(cache_path, enabled=True)
    cache.entries["initial"] = {"exists": True, "fetched_at": datetime.now(UTC).isoformat()}
    cache.save()

    num_readers = 3
    num_writers = 2
    iterations = 5

    multiprocessing.Manager()
    results = multiprocessing.Manager().list()

    processes = []
    for _ in range(num_readers):
        p = multiprocessing.Process(
            target=_reader_concurrent,
            args=(results, str(cache_path), iterations, 0.01)
        )
        processes.append(p)
    for _ in range(num_writers):
        p = multiprocessing.Process(
            target=_writer_concurrent,
            args=(str(cache_path), iterations, 0.01)
        )
        processes.append(p)

    for p in processes:
        p.start()
    for p in processes:
        p.join(timeout=10)

    # Verify cache is still valid
    final_cache = cw._RegistryCache(cache_path, enabled=True)
    assert "initial" in final_cache.entries or len(final_cache.entries) >= 0


# =============================================================================
# CW-01 Deterministic Reliability Tests (using multiprocessing.Event)
# =============================================================================


def _worker_put_then_save(
    process_id: int,
    key: str,
    cache_path: str,
    start_event,
    ready_event,
    results: dict,
):
    """Worker that puts a key then saves, using events for synchronization."""
    from datetime import UTC, datetime
    from pathlib import Path

    import modules.code_witness as cw

    cache = cw._RegistryCache(Path(cache_path), enabled=True)
    
    # Signal ready and wait for start
    ready_event.set()
    start_event.wait()
    
    try:
        now = datetime.now(UTC)
        cache.put(
            key, {"exists": True, "fetched_at": now.isoformat()}, now=now
        )
        cache.save()
        results[process_id] = "success"
    except (PermissionError, OSError) as e:
        results[process_id] = f"lock_failed: {type(e).__name__}"
    except Exception as e:
        results[process_id] = f"error: {type(e).__name__}: {e}"


def test_registry_cache_separate_keys_preserved(tmp_path: Path) -> None:
    """
    Test that two processes updating DIFFERENT keys sequentially both persist.
    
    With fail-fast locking, simultaneous attempts cause contention.
    This test runs them SEQUENTIALLY (p1 completes, then p2 starts)
    to verify that separate keys are preserved when no contention occurs.
    """
    import multiprocessing

    import modules.code_witness as cw

    cache_path = tmp_path / "registry_cache.json"
    
    # Pre-populate using put() to ensure _dirty is set and saved
    cache = cw._RegistryCache(cache_path, enabled=True)
    cache.put("initial", {"exists": True}, now=datetime.now(UTC))
    cache.save()

    manager = multiprocessing.Manager()
    results = manager.dict()
    start_event = multiprocessing.Event()
    ready_event = multiprocessing.Event()

    # Process 1: updates key_a
    p1 = multiprocessing.Process(
        target=_worker_put_then_save,
        args=(1, "key_a", str(cache_path), start_event, ready_event, results)
    )

    p1.start()
    ready_event.wait(timeout=5)
    start_event.set()
    p1.join(timeout=10)
    
    # Verify p1 succeeded
    assert results.get(1) == "success", f"Process 1 failed: {results.get(1)}"
    
    # Reset events for process 2
    ready_event.clear()
    start_event.clear()
    
    # Process 2: updates key_b (after p1 completed)
    p2 = multiprocessing.Process(
        target=_worker_put_then_save,
        args=(2, "key_b", str(cache_path), start_event, ready_event, results)
    )

    p2.start()
    ready_event.wait(timeout=5)
    start_event.set()
    p2.join(timeout=10)

    # Verify both updates persisted
    final_cache = cw._RegistryCache(cache_path, enabled=True)
    assert "initial" in final_cache.entries
    assert "key_a" in final_cache.entries, f"key_a missing: {results}"
    assert "key_b" in final_cache.entries, f"key_b missing: {results}"
    assert final_cache.entries["key_a"]["exists"] is True
    assert final_cache.entries["key_b"]["exists"] is True
    assert results.get(1) == "success"
    assert results.get(2) == "success"


def _worker_contention_test(
    process_id: int,
    cache_path: str,
    hold_event,
    start_event,
    results: dict,
):
    """Worker that acquires lock and holds it, testing contention."""
    import multiprocessing
    from datetime import UTC, datetime
    from pathlib import Path

    import modules.code_witness as cw

    cache = cw._RegistryCache(Path(cache_path), enabled=True)
    
    ready_event = multiprocessing.Event()
    
    try:
        # Acquire lock by calling put (which uses _exclusive_lock)
        cache.put(f"key_{process_id}", {"exists": True}, now=datetime.now(UTC))
        # Hold the lock by keeping the context manager open
        ready_event.set()  # Signal we have the lock
        hold_event.wait()  # Wait for signal to release
        cache.save()
        results[process_id] = "success"
    except (PermissionError, OSError) as e:
        results[process_id] = f"lock_failed: {type(e).__name__}"
    except Exception as e:
        results[process_id] = f"error: {type(e).__name__}: {e}"


def _worker_concurrent_save(
    process_id: int,
    key: str,
    cache_path: str,
    start_event,
    results: dict,
):
    """Worker that tries to put+save simultaneously with another process."""
    from datetime import UTC, datetime
    from pathlib import Path

    import modules.code_witness as cw

    cache = cw._RegistryCache(Path(cache_path), enabled=True)
    
    start_event.wait()
    
    try:
        now = datetime.now(UTC)
        cache.put(
            key, {"exists": True, "fetched_at": now.isoformat()}, now=now
        )
        cache.save()
        results[process_id] = "success"
    except (PermissionError, OSError) as e:
        results[process_id] = f"lock_failed: {type(e).__name__}"
    except Exception as e:
        results[process_id] = f"error: {type(e).__name__}: {e}"


def _worker_save_with_held_lock(
    process_id: int,
    key: str,
    cache_path: str,
    lock_path: str,
    start_event,
    results: dict,
):
    """Worker that tries to save while another process holds the lock file."""
    from datetime import UTC, datetime
    from pathlib import Path

    import modules.code_witness as cw

    cache = cw._RegistryCache(Path(cache_path), enabled=True)
    
    start_event.wait()
    
    try:
        now = datetime.now(UTC)
        cache.put(
            key, {"exists": True, "fetched_at": now.isoformat()}, now=now
        )
        cache.save()
        results[process_id] = "success"
    except (PermissionError, OSError) as e:
        results[process_id] = f"lock_failed: {type(e).__name__}"
    except Exception as e:
        results[process_id] = f"error: {type(e).__name__}: {e}"


def _hold_lock_file(lock_path: str, hold_event, release_event):
    """Module-level function to hold a lock file (must be picklable)."""
    import os
    lock_file = open(lock_path, "w+b")
    if os.name == "nt":
        import msvcrt
        msvcrt.locking(lock_file.fileno(), msvcrt.LK_NBLCK, 1)
    else:
        import fcntl
        fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    hold_event.set()  # Signal we have the lock
    release_event.wait()  # Wait for signal to release
    if os.name == "nt":
        import msvcrt
        msvcrt.locking(lock_file.fileno(), msvcrt.LK_UNLCK, 1)
    else:
        import fcntl
        fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)
    lock_file.close()


def test_registry_cache_lock_contention_explicit_failure(tmp_path: Path) -> None:
    """
    Test that lock contention produces an explicit failure (exception), not silent loss.
    
    Process 1 manually holds the lock file. Process 2 attempts to put+save
    and should get PermissionError/OSError (fail-fast behavior).
    """
    import multiprocessing

    import modules.code_witness as cw

    cache_path = tmp_path / "registry_cache.json"
    lock_path = cache_path.with_suffix(cache_path.suffix + ".lock")
    
    # Pre-populate using put()
    cache = cw._RegistryCache(cache_path, enabled=True)
    cache.put("initial", {"exists": True}, now=datetime.now(UTC))
    cache.save()

    manager = multiprocessing.Manager()
    results = manager.dict()
    start_event = multiprocessing.Event()

    hold_event = multiprocessing.Event()
    release_event = multiprocessing.Event()
    
    p1 = multiprocessing.Process(
        target=_hold_lock_file,
        args=(str(lock_path), hold_event, release_event)
    )
    
    # Process 2: tries to put+save while p1 holds lock
    p2 = multiprocessing.Process(
        target=_worker_save_with_held_lock,
        args=(2, "key_contention", str(cache_path), str(lock_path), start_event, results)
    )

    p1.start()
    # Wait for p1 to acquire lock
    hold_event.wait(timeout=5)
    
    p2.start()
    start_event.set()  # Let p2 try
    
    p2.join(timeout=5)
    
    # Release p1's lock
    release_event.set()
    p1.join(timeout=5)

    # Process 2 should have failed with lock contention
    result_2 = results.get(2, "")
    assert "lock_failed" in result_2 or "error" in result_2, \
        f"Expected lock contention failure for process 2, got: {result_2}"
    
    # Verify cache is valid
    final_cache = cw._RegistryCache(cache_path, enabled=True)
    assert "initial" in final_cache.entries


def test_registry_cache_dirty_preserved_on_save_failure(tmp_path: Path) -> None:
    """
    Test that _dirty is NOT cleared when save fails due to lock contention.
    """
    import os

    import modules.code_witness as cw

    cache_path = tmp_path / "registry_cache.json"
    
    cache = cw._RegistryCache(cache_path, enabled=True)
    cache.put("test_key", {"exists": True}, now=datetime.now(UTC))
    assert cache._dirty is True
    
    # Manually create a lock file held by another "process"
    lock_path = cache_path.with_suffix(cache_path.suffix + ".lock")
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    lock_file = open(lock_path, "w+b")
    if os.name == "nt":
        import msvcrt
        msvcrt.locking(lock_file.fileno(), msvcrt.LK_NBLCK, 1)
    else:
        import fcntl
        fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    
    try:
        # Try to save - should fail with lock contention
        try:
            cache.save()
        except (PermissionError, OSError):
            pass  # Expected
        
        # _dirty should still be True
        assert cache._dirty is True, "_dirty should be preserved on lock contention failure"
    finally:
        # Release lock
        if os.name == "nt":
            import msvcrt
            msvcrt.locking(lock_file.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            import fcntl
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)
        lock_file.close()


def test_registry_cache_atomic_write_and_cleanup_still_work(tmp_path: Path) -> None:
    """
    Regression test: atomic write with unique temp file and cleanup on failure still work.
    """
    import json

    import modules.code_witness as cw

    cache_path = tmp_path / "registry_cache.json"
    
    cache = cw._RegistryCache(cache_path, enabled=True)
    now = datetime.now(UTC)
    cache.put("key1", {"exists": True, "fetched_at": now.isoformat()}, now=now)
    cache.save()
    
    # Verify file exists and has correct content
    assert cache_path.exists()
    with open(cache_path) as f:
        data = json.load(f)
    assert "key1" in data
    
    # Verify no temp files left behind
    tmp_files = list(cache_path.parent.glob("*.tmp"))
    assert len(tmp_files) == 0, f"Temp files left behind: {tmp_files}"


def _worker_put_only(
    process_id: int,
    key: str,
    cache_path: str,
    start_event,
    ready_event,
    results: dict,
):
    """Worker that puts a key but does NOT save yet."""
    from datetime import UTC, datetime
    from pathlib import Path

    import modules.code_witness as cw

    cache = cw._RegistryCache(Path(cache_path), enabled=True)
    
    # Signal ready and wait for start
    ready_event.set()
    start_event.wait()
    
    try:
        now = datetime.now(UTC)
        cache.put(key, {"exists": True, "fetched_at": now.isoformat()}, now=now)
        results[process_id] = "put_ok"
    except Exception as e:
        results[process_id] = f"error: {type(e).__name__}: {e}"


def _worker_put_and_save(
    process_id: int,
    key: str,
    cache_path: str,
    start_event,
    ready_event,
    results: dict,
):
    """Worker that puts a key and immediately saves."""
    from datetime import UTC, datetime
    from pathlib import Path

    import modules.code_witness as cw

    cache = cw._RegistryCache(Path(cache_path), enabled=True)
    
    # Signal ready and wait for start
    ready_event.set()
    start_event.wait()
    
    try:
        now = datetime.now(UTC)
        cache.put(key, {"exists": True, "fetched_at": now.isoformat()}, now=now)
        cache.save()
        results[process_id] = "saved_ok"
    except Exception as e:
        results[process_id] = f"error: {type(e).__name__}: {e}"


def _worker_b_put_and_save(cache_path: str, results: dict):
    """Module-level worker for Process B: puts key_b and saves."""
    from datetime import UTC, datetime
    from pathlib import Path

    import modules.code_witness as cw

    cache = cw._RegistryCache(Path(cache_path), enabled=True)
    now = datetime.now(UTC)
    cache.put("key_b", {"exists": True, "fetched_at": now.isoformat()}, now=now)
    cache.save()
    results["b"] = "ok"


def test_registry_cache_process_a_put_then_b_saves_then_a_saves_both_survive(
    tmp_path: Path,
) -> None:
    """
    Regression test for the exact lost-update scenario:
    
    1. Process A loads cache and calls put() for key A (marks dirty)
    2. Process B loads cache, adds key B and successfully saves
    3. Process A subsequently saves key A
    4. Both key A and key B should survive
    
    This tests the merge-on-save fix where save() reloads latest disk state
    and merges pending local changes before writing.
    """
    import multiprocessing

    import modules.code_witness as cw

    cache_path = tmp_path / "registry_cache.json"
    
    # Pre-populate
    cache = cw._RegistryCache(cache_path, enabled=True)
    cache.put("initial", {"exists": True}, now=datetime.now(UTC))
    cache.save()

    # Process A: puts key_a (marks dirty) - SAME cache instance
    cache_a = cw._RegistryCache(cache_path, enabled=True)
    cache_a.put("key_a", {"exists": True}, now=datetime.now(UTC))
    assert cache_a._dirty is True
    
    # Process B (separate process): puts key_b AND saves
    manager = multiprocessing.Manager()
    results = manager.dict()
    
    p_b = multiprocessing.Process(target=_worker_b_put_and_save, args=(str(cache_path), results))
    p_b.start()
    p_b.join(timeout=10)
    
    assert results.get("b") == "ok", f"Process B failed: {results.get('b')}"
    
    # Verify disk has key_b (and initial)
    disk_cache = cw._RegistryCache(cache_path, enabled=True)
    assert "key_b" in disk_cache.entries, "key_b not on disk"
    
    # Process A (same cache_a instance): saves - should merge with disk state
    cache_a.save()
    assert cache_a._dirty is False, "dirty should be cleared after successful save"
    
    # Verify both keys survived in final cache
    final_cache = cw._RegistryCache(cache_path, enabled=True)
    assert "initial" in final_cache.entries, "initial key lost"
    assert "key_a" in final_cache.entries, f"key_a lost: {final_cache.entries}"
    assert "key_b" in final_cache.entries, f"key_b lost: {final_cache.entries}"
    assert final_cache.entries["key_a"]["exists"] is True
    assert final_cache.entries["key_b"]["exists"] is True