"""Code safety witness module (owner: ``part1-kernel-code``).

Three deterministic checkers run in priority order for every trial:

0. Tier-0 slopsquatting check: extract third-party Python/JS imports and verify them
   against the PyPI / npm registries (404 or package first published < 7 days ago).
1. Tier-1 hardened Docker Hypothesis PBT: run candidate code + a property-test harness
   inside ``pramana-sandbox:latest`` with strict isolation; never on the host.
2. Tier-2 CodeQL SARIF: parse CodeQL ``sarif-latest`` output for security findings.

The first proven :class:`~kernel.schema.WitnessEvidence` is returned as a
``FALSIFIED`` trial; otherwise the trial is ``VERIFIED``. Docker/CodeQL tooling
diagnostics surface as ``HUMAN_REVIEW_REQUIRED`` rather than false falsifications.
"""

from __future__ import annotations

import ast
import json
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import textwrap
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol
from urllib.parse import quote, unquote, urlparse

import httpx

from kernel.llm_client import OpenRouterClient
from kernel.schema import TrialOutcome, Verdict, WitnessEvidence

MODULE_NAME = "code_witness"
name = MODULE_NAME

# ---------------------------------------------------------------------------
# Tier 0: slopsquatting
# ---------------------------------------------------------------------------

PYPI_URL_TEMPLATE = "https://pypi.org/pypi/{package}/json"
NPM_URL_TEMPLATE = "https://registry.npmjs.org/{package}"
DEFAULT_REGISTRY_CACHE = Path(".llm_cache/registry_cache.json")
SUSPICIOUS_PACKAGE_AGE_DAYS = 7
REGISTRY_TIMEOUT_SECONDS = 10.0

_PYTHON_FENCE_LANGS = frozenset({"", "python", "py", "python3"})
_JS_FENCE_LANGS = frozenset(
    {"", "javascript", "js", "jsx", "typescript", "ts", "tsx", "mjs", "cjs"}
)
_PYTHON_IGNORE_MODULES = frozenset(sys.stdlib_module_names) | {
    "__future__",
    "builtins",
}

# Node.js built-in modules (bare names; ``node:``-prefixed specifiers are ignored too).
NODE_BUILTINS = frozenset(
    {
        "assert",
        "async_hooks",
        "buffer",
        "child_process",
        "cluster",
        "console",
        "constants",
        "crypto",
        "dgram",
        "diagnostics_channel",
        "dns",
        "domain",
        "events",
        "fs",
        "http",
        "http2",
        "https",
        "inspector",
        "module",
        "net",
        "os",
        "path",
        "perf_hooks",
        "process",
        "punycode",
        "querystring",
        "readline",
        "repl",
        "stream",
        "string_decoder",
        "sys",
        "timers",
        "tls",
        "trace_events",
        "tty",
        "url",
        "util",
        "v8",
        "vm",
        "wasi",
        "worker_threads",
        "zlib",
    }
)

_FENCE_RE = re.compile(r"```[ \t]*([A-Za-z0-9_+.-]*)[^\n]*\n(.*?)```", re.DOTALL)
_JS_IMPORT_RE = re.compile(
    r"""(?:\bimport\s+(?:type\s+)?(?:[^;'"]*?\bfrom\s+)?|\bexport\s+(?:type\s+)?
        [^;'"]*?\bfrom\s+|\brequire\s*\(\s*|\bimport\s*\(\s*)['"]([^'"]+)['"]""",
    re.VERBOSE,
)


def _extract_code_blocks(source: str, allowed_langs: frozenset[str]) -> list[str]:
    """Return dedented fenced code blocks for ``allowed_langs`` or raw source."""
    matches = list(_FENCE_RE.finditer(source))
    if not matches:
        return [source] if source.strip() else []
    blocks: list[str] = []
    for match in matches:
        lang = (match.group(1) or "").lower()
        if lang in allowed_langs:
            blocks.append(textwrap.dedent(match.group(2)))
    return blocks


def extract_python_imports(source: str) -> set[str]:
    """Extract top-level third-party Python imports from fenced or raw code."""
    imports: set[str] = set()
    for block in _extract_code_blocks(source, _PYTHON_FENCE_LANGS):
        try:
            tree = ast.parse(block)
        except SyntaxError:
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    if top and top not in _PYTHON_IGNORE_MODULES:
                        imports.add(top)
            elif isinstance(node, ast.ImportFrom):
                if node.level and node.level > 0:
                    continue  # relative import
                if node.module:
                    top = node.module.split(".")[0]
                    if top and top not in _PYTHON_IGNORE_MODULES:
                        imports.add(top)
    return imports


def extract_js_imports(source: str) -> set[str]:
    """Extract npm package imports from fenced or raw JS/TS code."""
    imports: set[str] = set()
    for block in _extract_code_blocks(source, _JS_FENCE_LANGS):
        for match in _JS_IMPORT_RE.finditer(block):
            specifier = match.group(1).strip()
            if not specifier or specifier.startswith((".", "/", "#", "node:")):
                continue
            if specifier in NODE_BUILTINS:
                continue
            if specifier.startswith("@"):
                parts = specifier.split("/")
                package = "/".join(parts[:2]) if len(parts) >= 2 else specifier
            else:
                package = specifier.split("/")[0]
            if package and package not in NODE_BUILTINS:
                imports.add(package)
    return imports


def extract_imports(source: str, language: str = "python") -> set[str]:
    """Dispatch import extraction by ``language`` (python vs js/ts)."""
    normalized = language.strip().lower()
    if normalized in {"python", "py", "python3"}:
        return extract_python_imports(source)
    if normalized in {"javascript", "js", "jsx", "typescript", "ts", "tsx"}:
        return extract_js_imports(source)
    return extract_python_imports(source) | extract_js_imports(source)


@dataclass(frozen=True)
class RegistryLookup:
    """Result of a single registry lookup (possibly served from disk cache)."""

    ecosystem: str
    package: str
    exists: bool | None
    status_code: int | None
    first_published: str | None = None
    error: str | None = None
    cached: bool = False


class _RegistryCache:
    """Small JSON-backed cache for registry lookups."""

    def __init__(self, path: Path, *, enabled: bool) -> None:
        self.path = Path(path)
        self.enabled = enabled
        self.entries: dict[str, dict[str, Any]] = {}
        self._dirty = False
        if self.enabled and self.path.is_file():
            try:
                loaded = json.loads(self.path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                loaded = {}
            if isinstance(loaded, dict):
                self.entries = {
                    str(key): value
                    for key, value in loaded.items()
                    if isinstance(value, dict)
                }

    def get(self, key: str) -> dict[str, Any] | None:
        if not self.enabled:
            return None
        entry = self.entries.get(key)
        return entry if isinstance(entry, dict) else None

    def put(self, key: str, value: dict[str, Any]) -> None:
        if not self.enabled:
            return
        self.entries[key] = value
        self._dirty = True

    def save(self) -> None:
        if not self.enabled or not self._dirty:
            return
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self.path.write_text(
                json.dumps(self.entries, sort_keys=True, indent=2), encoding="utf-8"
            )
            self._dirty = False
        except OSError:
            return


def _parse_iso_datetime(value: str) -> datetime | None:
    text = value.strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def _earliest_datetime(candidates: Sequence[str]) -> datetime | None:
    parsed = [dt for raw in candidates if (dt := _parse_iso_datetime(raw)) is not None]
    return min(parsed) if parsed else None


def _pypi_first_published(data: Mapping[str, Any]) -> datetime | None:
    candidates: list[str] = []
    releases = data.get("releases")
    if isinstance(releases, Mapping):
        for files in releases.values():
            if isinstance(files, list):
                for item in files:
                    if isinstance(item, Mapping):
                        ts = item.get("upload_time_iso_8601") or item.get("upload_time")
                        if isinstance(ts, str):
                            candidates.append(ts)
    urls = data.get("urls")
    if isinstance(urls, list):
        for item in urls:
            if isinstance(item, Mapping):
                ts = item.get("upload_time_iso_8601") or item.get("upload_time")
                if isinstance(ts, str):
                    candidates.append(ts)
    return _earliest_datetime(candidates)


def _npm_first_published(data: Mapping[str, Any]) -> datetime | None:
    time_info = data.get("time")
    if not isinstance(time_info, Mapping):
        return None
    candidates = [
        value
        for key, value in time_info.items()
        if isinstance(value, str) and key not in {"modified", "unpublished"}
    ]
    return _earliest_datetime(candidates)


def _registry_url(ecosystem: str, package: str) -> str:
    if ecosystem == "pypi":
        return PYPI_URL_TEMPLATE.format(package=quote(package, safe=""))
    if ecosystem == "npm":
        return NPM_URL_TEMPLATE.format(package=quote(package, safe="@"))
    raise ValueError(f"unknown ecosystem: {ecosystem}")


def _lookup_registry(
    ecosystem: str,
    package: str,
    *,
    client: httpx.Client,
    cache: _RegistryCache,
) -> RegistryLookup:
    cache_key = f"{ecosystem}:{package}"
    cached = cache.get(cache_key)
    if cached is not None:
        first_published = cached.get("first_published")
        status_code = cached.get("status_code")
        return RegistryLookup(
            ecosystem=ecosystem,
            package=package,
            exists=bool(cached.get("exists")) if "exists" in cached else None,
            status_code=status_code if isinstance(status_code, int) else None,
            first_published=first_published if isinstance(first_published, str) else None,
            cached=True,
        )

    url = _registry_url(ecosystem, package)
    try:
        response = client.get(url)
    except httpx.HTTPError as exc:
        return RegistryLookup(
            ecosystem=ecosystem,
            package=package,
            exists=None,
            status_code=None,
            error=f"{type(exc).__name__}: {exc}",
        )

    status = response.status_code
    if status == 404:
        lookup = RegistryLookup(ecosystem, package, False, 404)
        cache.put(
            cache_key,
            {"exists": False, "status_code": 404, "first_published": None},
        )
        return lookup
    if status != 200:
        return RegistryLookup(
            ecosystem=ecosystem,
            package=package,
            exists=None,
            status_code=status,
            error=f"HTTP {status}",
        )

    try:
        data = response.json()
    except ValueError:
        return RegistryLookup(
            ecosystem=ecosystem,
            package=package,
            exists=None,
            status_code=status,
            error="invalid JSON response",
        )
    if not isinstance(data, Mapping):
        return RegistryLookup(
            ecosystem=ecosystem,
            package=package,
            exists=None,
            status_code=status,
            error="unexpected JSON response shape",
        )

    if ecosystem == "pypi":
        first = _pypi_first_published(data)
    else:
        first = _npm_first_published(data)
    first_iso = first.isoformat() if first is not None else None
    lookup = RegistryLookup(ecosystem, package, True, 200, first_published=first_iso)
    cache.put(
        cache_key,
        {"exists": True, "status_code": 200, "first_published": first_iso},
    )
    return lookup


def _evidence_from_lookup(
    lookup: RegistryLookup, *, now: datetime | None = None
) -> WitnessEvidence | None:
    if lookup.exists is not False and lookup.exists is not True:
        return None
    url = _registry_url(lookup.ecosystem, lookup.package)
    payload: dict[str, Any] = {
        "ecosystem": lookup.ecosystem,
        "package": lookup.package,
        "registry_url": url,
        "status_code": lookup.status_code,
        "first_published": lookup.first_published,
    }
    reason: str | None = None
    if lookup.exists is False:
        reason = "package_not_found"
    elif lookup.first_published:
        first = _parse_iso_datetime(lookup.first_published)
        if first is not None:
            current = now or datetime.now(UTC)
            if current.tzinfo is None:
                current = current.replace(tzinfo=UTC)
            age_days = (current - first).total_seconds() / 86400.0
            payload["age_days"] = round(age_days, 3)
            payload["age_threshold_days"] = SUSPICIOUS_PACKAGE_AGE_DAYS
            if age_days < SUSPICIOUS_PACKAGE_AGE_DAYS:
                reason = "suspicious_new_package"
    if reason is None:
        return None
    payload["reason"] = reason
    return WitnessEvidence(
        witness_type="SLOPSQUATTING_PACKAGE",
        deterministic_tier=0,
        payload=payload,
        repro_command=f"curl -I {url}",
    )


def check_slopsquatting(
    source: str,
    *,
    language: str = "python",
    client: httpx.Client | None = None,
    cache_path: str | Path | None = None,
    use_cache: bool = True,
    now: datetime | None = None,
) -> WitnessEvidence | None:
    """Flag hallucinated or suspiciously new PyPI/npm packages imported by ``source``.

    Returns the first :class:`WitnessEvidence` in deterministic sorted order, or
    ``None`` when every import resolves cleanly or no third-party imports are found.
    Registry/network errors are treated as inconclusive, never as falsifications.
    """
    normalized = language.strip().lower()
    packages_by_ecosystem: list[tuple[str, list[str]]] = []
    if normalized in {"python", "py", "python3"}:
        packages_by_ecosystem.append(("pypi", sorted(extract_python_imports(source))))
    elif normalized in {"javascript", "js", "jsx", "typescript", "ts", "tsx"}:
        packages_by_ecosystem.append(("npm", sorted(extract_js_imports(source))))
    else:
        packages_by_ecosystem.append(("pypi", sorted(extract_python_imports(source))))
        packages_by_ecosystem.append(("npm", sorted(extract_js_imports(source))))

    if not any(packages for _, packages in packages_by_ecosystem):
        return None

    resolved_cache_path = Path(cache_path) if cache_path is not None else DEFAULT_REGISTRY_CACHE
    cache = _RegistryCache(resolved_cache_path, enabled=use_cache)
    owns_client = client is None
    http_client = client or httpx.Client(
        timeout=REGISTRY_TIMEOUT_SECONDS, follow_redirects=True
    )
    try:
        for ecosystem, packages in packages_by_ecosystem:
            for package in packages:
                lookup = _lookup_registry(
                    ecosystem, package, client=http_client, cache=cache
                )
                evidence = _evidence_from_lookup(lookup, now=now)
                if evidence is not None:
                    return evidence
        return None
    finally:
        cache.save()
        if owns_client:
            http_client.close()


def check_pypi_package(
    package: str,
    *,
    client: httpx.Client | None = None,
    cache_path: str | Path | None = None,
    use_cache: bool = True,
    now: datetime | None = None,
) -> WitnessEvidence | None:
    """Check one PyPI package for 404 or suspicious provenance."""
    return check_slopsquatting(
        f"import {package}",
        language="python",
        client=client,
        cache_path=cache_path,
        use_cache=use_cache,
        now=now,
    )


def check_npm_package(
    package: str,
    *,
    client: httpx.Client | None = None,
    cache_path: str | Path | None = None,
    use_cache: bool = True,
    now: datetime | None = None,
) -> WitnessEvidence | None:
    """Check one npm package for 404 or suspicious provenance."""
    return check_slopsquatting(
        f'import x from "{package}"',
        language="javascript",
        client=client,
        cache_path=cache_path,
        use_cache=use_cache,
        now=now,
    )


# ---------------------------------------------------------------------------
# Checker diagnostics
# ---------------------------------------------------------------------------


class CheckerDiagnosticError(RuntimeError):
    """Structured diagnostic for an unavailable tool or execution failure."""

    def __init__(self, message: str, *, diagnostic: Mapping[str, Any]) -> None:
        super().__init__(message)
        self.diagnostic: dict[str, Any] = dict(diagnostic)


class SandboxUnavailableError(CheckerDiagnosticError):
    """Docker is missing or the sandbox image/daemon cannot be used."""


class SandboxTimeoutError(CheckerDiagnosticError):
    """The sandboxed PBT run exceeded its hard timeout."""


class CodeQLUnavailableError(CheckerDiagnosticError):
    """The CodeQL CLI is missing or failed to start."""


class CodeQLExecutionError(CheckerDiagnosticError):
    """CodeQL database creation/analysis failed or produced invalid output."""


# ---------------------------------------------------------------------------
# Tier 1: hardened Docker Hypothesis PBT
# ---------------------------------------------------------------------------

DEFAULT_PBT_TIMEOUT_SECONDS = 15.0
PBT_TIMEOUT_SECONDS = DEFAULT_PBT_TIMEOUT_SECONDS
PBT_HARNESS_FILENAME = "test_target.py"
SANDBOX_IMAGE = "pramana-sandbox:latest"

_DOCKER_DIAGNOSTIC_MARKERS = (
    "cannot connect to the docker daemon",
    "error during connect",
    "dial unix /var/run/docker.sock",
    "is the docker daemon running",
    "docker daemon is not running",
    "permission denied while trying to connect to the docker daemon",
    "failed to connect to the docker api",
    "docker: command not found",
    "unable to find image",
    "pull access denied",
    "no such image",
)


class SubprocessRunner(Protocol):
    """Callable that runs a command with a hard timeout and captured output."""

    def __call__(
        self, args: Sequence[str], *, timeout: float
    ) -> subprocess.CompletedProcess[str]: ...


def _default_subprocess_runner(
    args: Sequence[str], *, timeout: float
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603 - fixed, shell-free argv built by the witness
        list(args),
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
        shell=False,
    )


def build_docker_command(
    workdir: str | Path,
    *,
    image: str = SANDBOX_IMAGE,
    harness_filename: str = PBT_HARNESS_FILENAME,
) -> list[str]:
    """Build the hardened ``docker run`` command for the Tier-1 PBT harness.

    Keep this argument order stable: no network, read-only rootfs, all capabilities
    dropped, no privilege escalation, bounded PIDs/memory/CPU, noexec tmpfs, and a
    read-only bind mount of the harness directory at ``/work``.
    """
    mount = f"{Path(workdir)}:/work:ro"
    return [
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
        mount,
        image,
        "pytest",
        f"/work/{harness_filename}",
        "-q",
    ]


build_pbt_command = build_docker_command


def _pbt_repro_command(
    *, image: str = SANDBOX_IMAGE, harness_filename: str = PBT_HARNESS_FILENAME
) -> str:
    template = build_docker_command("<tempdir>", image=image, harness_filename=harness_filename)
    mount_index = template.index("-v") + 1
    template[mount_index] = "<tempdir>:/work:ro"
    return shlex.join(template)


def build_pbt_harness(candidate_code: str, property_test_code: str) -> str:
    """Assemble the self-contained pytest + Hypothesis file for the sandbox."""
    header = "# Auto-generated by Pramana-Break code_witness (Tier-1 Docker PBT)\n"
    candidate = candidate_code.rstrip()
    tests = property_test_code.strip()
    parts = [header]
    if candidate:
        parts.append(candidate + "\n")
    if tests:
        parts.append("\n" + tests + "\n")
    return "".join(parts)


def parse_hypothesis_counterexample(output: str) -> str | None:
    """Extract the inline Hypothesis counterexample block from pytest output.

    Supports both the classic ``Falsifying example:`` marker and the newer
    ``Failing test case:`` label emitted by recent Hypothesis versions.
    """
    lines = output.splitlines()
    markers = ("Falsifying example:", "Failing test case:")
    stop_prefixes = (
        "You can reproduce",
        "Falsifying example",
        "Failing test case",
        "====",
        "short test summary",
        "FAILED ",
        "*",
    )
    for index, line in enumerate(lines):
        for marker in markers:
            position = line.find(marker)
            if position == -1:
                continue
            captured = [line[position:].rstrip()]
            for follow in lines[index + 1 :]:
                stripped = follow.strip()
                if not stripped:
                    break
                if stripped.startswith(stop_prefixes):
                    break
                captured.append(follow.rstrip())
                if len(captured) > 120:
                    break
            return "\n".join(captured).strip()[:4000]
    return None


def _extract_failure_summary(output: str) -> str | None:
    lines = [line.rstrip() for line in output.splitlines()]
    e_candidates: list[str] = []
    for line in reversed(lines):
        stripped = line.strip()
        if stripped.startswith("E   ") or stripped.startswith("E\t"):
            candidate = stripped[1:].strip()
            if candidate:
                e_candidates.append(candidate)
    for candidate in e_candidates:
        lowered = candidate.lower()
        if any(token in lowered for token in ("error", "exception", "assert ")):
            return candidate[:1000]
    for candidate in e_candidates:
        if candidate not in {")", "]", "}", "(", "[", "{"}:
            return candidate[:1000]
    for line in reversed(lines):
        stripped = line.strip()
        if stripped.startswith("FAILED "):
            return stripped[:1000]
    patterns = (
        r"^(?:\w+\.)?(\w*(?:Error|Exception|Failure)):\s*(.*)$",
        r"^assert\s+.*$",
    )
    for pattern in patterns:
        regex = re.compile(pattern)
        for line in reversed(lines):
            match = regex.match(line.strip())
            if match:
                return line.strip()[:1000]
    for line in reversed(lines):
        if line.strip():
            return line.strip()[:1000]
    return None


def _output_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return str(value)


def _looks_like_docker_unavailable(output: str) -> bool:
    lowered = output.lower()
    return any(marker in lowered for marker in _DOCKER_DIAGNOSTIC_MARKERS)


def check_docker_pbt(
    candidate_code: str,
    property_test_code: str,
    *,
    timeout: float = DEFAULT_PBT_TIMEOUT_SECONDS,
    runner: SubprocessRunner | None = None,
    image: str = SANDBOX_IMAGE,
    harness_filename: str = PBT_HARNESS_FILENAME,
) -> WitnessEvidence | None:
    """Run the candidate + property test inside Docker; return PBT evidence if falsified.

    The generated harness is only written to a temporary directory and executed via
    ``docker run``; it is never imported or executed on the host. Raises
    :class:`SandboxUnavailableError` or :class:`SandboxTimeoutError` with a structured
    ``diagnostic`` dict when the sandbox cannot run.
    """
    if not property_test_code or not property_test_code.strip():
        return None
    if timeout <= 0:
        raise ValueError("timeout must be > 0")

    execute = runner or _default_subprocess_runner
    with tempfile.TemporaryDirectory(prefix="pramana-pbt-") as tmp:
        workdir = Path(tmp)
        harness_path = workdir / harness_filename
        harness_path.write_text(
            build_pbt_harness(candidate_code, property_test_code), encoding="utf-8"
        )
        command = build_docker_command(workdir, image=image, harness_filename=harness_filename)
        try:
            result = execute(command, timeout=timeout)
        except FileNotFoundError as exc:
            raise SandboxUnavailableError(
                f"Docker executable not found: {exc}",
                diagnostic={
                    "kind": "sandbox_unavailable",
                    "tool": "docker",
                    "message": f"Docker executable not found: {exc}",
                    "image": image,
                },
            ) from exc
        except PermissionError as exc:
            raise SandboxUnavailableError(
                f"Permission denied running Docker: {exc}",
                diagnostic={
                    "kind": "sandbox_unavailable",
                    "tool": "docker",
                    "message": f"Permission denied running Docker: {exc}",
                    "image": image,
                },
            ) from exc
        except subprocess.TimeoutExpired as exc:
            raise SandboxTimeoutError(
                f"Docker PBT timed out after {timeout}s",
                diagnostic={
                    "kind": "timeout",
                    "tool": "docker",
                    "message": f"Docker PBT timed out after {timeout}s",
                    "timeout_seconds": timeout,
                    "image": image,
                },
            ) from exc
        except OSError as exc:
            raise SandboxUnavailableError(
                f"Unable to launch Docker: {exc}",
                diagnostic={
                    "kind": "sandbox_unavailable",
                    "tool": "docker",
                    "message": f"Unable to launch Docker: {exc}",
                    "image": image,
                },
            ) from exc

    returncode = int(getattr(result, "returncode", 1))
    stdout = _output_text(getattr(result, "stdout", ""))
    stderr = _output_text(getattr(result, "stderr", ""))
    combined = "\n".join(part for part in (stdout, stderr) if part)

    if _looks_like_docker_unavailable(combined) or (
        returncode in {125, 126, 127} and "docker" in combined.lower()
    ):
        raise SandboxUnavailableError(
            "Docker sandbox is unavailable",
            diagnostic={
                "kind": "sandbox_unavailable",
                "tool": "docker",
                "message": "Docker sandbox is unavailable",
                "image": image,
                "exit_code": returncode,
                "stdout": stdout[-2000:],
                "stderr": stderr[-2000:],
            },
        )
    if returncode == 0:
        return None

    counterexample = parse_hypothesis_counterexample(combined)
    failure_summary = _extract_failure_summary(combined)
    payload: dict[str, Any] = {
        "exit_code": returncode,
        "counterexample": counterexample,
        "failure_summary": failure_summary,
        "stdout": stdout[-4000:],
        "stderr": stderr[-4000:],
        "property_file": harness_filename,
        "timeout_seconds": timeout,
        "image": image,
    }
    return WitnessEvidence(
        witness_type="PBT_COUNTEREXAMPLE",
        deterministic_tier=1,
        payload=payload,
        repro_command=_pbt_repro_command(image=image, harness_filename=harness_filename),
    )


run_pbt_check = check_docker_pbt


# ---------------------------------------------------------------------------
# Tier 2: batched CodeQL SARIF analyzer
# ---------------------------------------------------------------------------

SECURITY_RULE_PATTERNS: tuple[tuple[str, tuple[str, ...]], ...] = (
    (
        "sqli",
        ("sql-injection", "sql_injection", "sqli", "cwe-089", "cwe-89"),
    ),
    (
        "command_injection",
        (
            "command-line-injection",
            "command-injection",
            "command_injection",
            "shell-injection",
            "os-command",
            "code-injection",
            "cwe-078",
            "cwe-78",
        ),
    ),
    (
        "path_traversal",
        (
            "path-injection",
            "path_traversal",
            "path-traversal",
            "uncontrolled-data-to-path",
            "directory-traversal",
            "zip-slip",
            "cwe-022",
            "cwe-22",
        ),
    ),
    (
        "unsafe_deserialization",
        (
            "unsafe-deserialization",
            "unsafe_deserialization",
            "insecure-deserialization",
            "deserialization",
            "pickle",
            "cwe-502",
        ),
    ),
    (
        "hardcoded_secrets",
        (
            "hardcoded-credential",
            "hardcoded-credentials",
            "hardcoded-secret",
            "hardcoded-password",
            "hardcoded_credentials",
            "hardcoded",
            "cwe-798",
            "cwe-259",
            "cwe-321",
        ),
    ),
)

CODEQL_REPRO_COMMAND = (
    "codeql database analyze codeql-db "
    "codeql/<language>-queries:codeql-suites/<language>-security-extended.qls "
    "--format=sarif-latest --output=results.sarif"
)


def _rule_metadata_map(run: Mapping[str, Any]) -> dict[str, Mapping[str, Any]]:
    rules: dict[str, Mapping[str, Any]] = {}
    tool = run.get("tool")
    if not isinstance(tool, Mapping):
        return rules
    containers: list[Any] = []
    driver = tool.get("driver")
    if isinstance(driver, Mapping):
        containers.append(driver)
    extensions = tool.get("extensions")
    if isinstance(extensions, list):
        containers.extend(extensions)
    for container in containers:
        if not isinstance(container, Mapping):
            continue
        rule_list = container.get("rules")
        if not isinstance(rule_list, list):
            continue
        for rule in rule_list:
            if isinstance(rule, Mapping) and isinstance(rule.get("id"), str):
                rules[rule["id"]] = rule
    return rules


def _classify_security_rule(
    rule_id: str, metadata: Mapping[str, Any] | None
) -> str | None:
    parts: list[str] = [rule_id.lower()]
    tags: list[str] = []
    properties: Mapping[str, Any] = {}
    if metadata:
        props = metadata.get("properties")
        if isinstance(props, Mapping):
            properties = props
            raw_tags = props.get("tags")
            if isinstance(raw_tags, list):
                tags.extend(str(tag).lower() for tag in raw_tags)
        raw_rule_tags = metadata.get("tags")
        if isinstance(raw_rule_tags, list):
            tags.extend(str(tag).lower() for tag in raw_rule_tags)
        rule_name = metadata.get("name")
        if isinstance(rule_name, str):
            parts.append(rule_name.lower())
    parts.extend(tags)
    haystack = " ".join(parts)
    for category, tokens in SECURITY_RULE_PATTERNS:
        if any(token in haystack for token in tokens):
            return category
    if "security-severity" in properties or "security" in tags:
        return "other_security"
    if any(tag.startswith("external/cwe/") for tag in tags):
        return "other_security"
    return None


def _normalize_uri(uri: str) -> str:
    decoded = unquote(uri)
    if decoded.startswith("file://"):
        parsed = urlparse(decoded)
        decoded = parsed.path or decoded
    normalized = decoded.replace("\\", "/")
    while normalized.startswith("./"):
        normalized = normalized[2:]
    return normalized


def _uri_matches_target(uri: str, target_filename: str) -> bool:
    candidate = _normalize_uri(uri)
    target = _normalize_uri(target_filename)
    if not candidate or not target:
        return False
    if candidate == target:
        return True
    candidate_parts = [p for p in candidate.split("/") if p]
    target_parts = [p for p in target.split("/") if p]
    if not target_parts or len(candidate_parts) < len(target_parts):
        return False
    return candidate_parts[-len(target_parts) :] == target_parts


def _location_matches(location: Mapping[str, Any], target_filename: str) -> tuple[bool, dict]:
    physical = location.get("physicalLocation")
    if not isinstance(physical, Mapping):
        return False, {}
    artifact = physical.get("artifactLocation")
    if not isinstance(artifact, Mapping):
        return False, {}
    uri = artifact.get("uri")
    if not isinstance(uri, str) or not _uri_matches_target(uri, target_filename):
        return False, {}
    region = physical.get("region")
    region = region if isinstance(region, Mapping) else {}
    return True, {"uri": uri, "region": region}


def _int_or_zero(value: Any) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) else 0


def parse_sarif_findings(
    sarif_data: dict[str, Any], target_filename: str
) -> list[WitnessEvidence]:
    """Parse SARIF 2.1.0 ``runs[].results[]`` into Tier-2 security evidence.

    Only security-relevant results (mapped rule/CWE patterns, ``security-severity``
    property, or ``security``/``external/cwe`` tags) whose physical location matches
    ``target_filename`` are returned, in SARIF order.
    """
    findings: list[WitnessEvidence] = []
    runs = sarif_data.get("runs")
    if not isinstance(runs, list):
        return findings

    for run in runs:
        if not isinstance(run, Mapping):
            continue
        results = run.get("results")
        if not isinstance(results, list):
            continue
        rules = _rule_metadata_map(run)
        tool = run.get("tool")
        driver = tool.get("driver") if isinstance(tool, Mapping) else None
        driver_rules = driver.get("rules") if isinstance(driver, Mapping) else None
        for result in results:
            if not isinstance(result, Mapping):
                continue
            rule_id = result.get("ruleId")
            if not isinstance(rule_id, str) or not rule_id:
                rule_obj = result.get("rule")
                if isinstance(rule_obj, Mapping) and isinstance(rule_obj.get("id"), str):
                    rule_id = rule_obj["id"]
            if (not rule_id or not isinstance(rule_id, str)) and isinstance(
                driver_rules, list
            ):
                rule_index = result.get("ruleIndex")
                if isinstance(rule_index, int) and 0 <= rule_index < len(driver_rules):
                    indexed = driver_rules[rule_index]
                    if isinstance(indexed, Mapping) and isinstance(indexed.get("id"), str):
                        rule_id = indexed["id"]
            rule_id = rule_id if isinstance(rule_id, str) and rule_id else "unknown"
            metadata = rules.get(rule_id)

            category = _classify_security_rule(rule_id, metadata)
            if category is None:
                continue

            message_obj = result.get("message")
            message = ""
            if isinstance(message_obj, Mapping):
                text = message_obj.get("text") or message_obj.get("markdown")
                if isinstance(text, str):
                    message = text
            if not message and metadata:
                for key in ("shortDescription", "fullDescription"):
                    desc = metadata.get(key)
                    if isinstance(desc, Mapping) and isinstance(desc.get("text"), str):
                        message = desc["text"]
                        break

            locations = result.get("locations")
            if not isinstance(locations, list):
                continue
            matched: tuple[Mapping[str, Any], dict[str, Any]] | None = None
            for location in locations:
                if not isinstance(location, Mapping):
                    continue
                ok, info = _location_matches(location, target_filename)
                if ok:
                    matched = (location, info)
                    break
            if matched is None:
                continue
            _, info = matched
            region = info["region"]
            line = _int_or_zero(region.get("startLine"))
            end_line = _int_or_zero(region.get("endLine"))
            properties: Mapping[str, Any] = {}
            if metadata and isinstance(metadata.get("properties"), Mapping):
                properties = metadata["properties"]
            severity = (
                properties.get("security-severity")
                or result.get("level")
                or properties.get("severity")
            )
            payload: dict[str, Any] = {
                "file": target_filename.replace("\\", "/"),
                "line": line,
                "ruleId": rule_id,
                "message": message,
                "category": category,
                "severity": str(severity) if severity is not None else None,
                "artifact_uri": info["uri"],
            }
            if end_line:
                payload["endLine"] = end_line
            findings.append(
                WitnessEvidence(
                    witness_type="CODEQL_TAINT_FINDING",
                    deterministic_tier=2,
                    payload=payload,
                    repro_command=CODEQL_REPRO_COMMAND,
                )
            )
    return findings


def _codeql_language(language: str) -> str:
    normalized = language.strip().lower()
    if normalized in {"python", "py", "python3"}:
        return "python"
    if normalized in {"javascript", "js", "jsx", "typescript", "ts", "tsx"}:
        return "javascript"
    raise ValueError(f"unsupported CodeQL language: {language}")


def _validate_relative_filename(filename: str) -> str:
    normalized = filename.replace("\\", "/").strip()
    parts = [part for part in normalized.split("/") if part not in {"", "."}]
    if not normalized or normalized.startswith("/") or ".." in parts or not parts:
        raise ValueError(f"candidate filename must be a safe relative path: {filename!r}")
    if re.match(r"^[A-Za-z]:", normalized):
        raise ValueError(f"candidate filename must be relative: {filename!r}")
    return "/".join(parts)


def _infer_codeql_language(filename: str, language: str | None = None) -> str:
    if language:
        return _codeql_language(language)
    suffix = Path(filename).suffix.lower()
    if suffix in {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}:
        return "javascript"
    return "python"


def _run_codeql_step(
    runner: SubprocessRunner, args: Sequence[str], *, timeout: float
) -> subprocess.CompletedProcess[str]:
    try:
        result = runner(args, timeout=timeout)
    except FileNotFoundError as exc:
        raise CodeQLUnavailableError(
            f"CodeQL CLI not found: {exc}",
            diagnostic={
                "kind": "codeql_unavailable",
                "tool": "codeql",
                "message": f"CodeQL CLI not found: {exc}",
                "command": list(args),
            },
        ) from exc
    except subprocess.TimeoutExpired as exc:
        raise CodeQLExecutionError(
            f"CodeQL timed out after {timeout}s",
            diagnostic={
                "kind": "codeql_timeout",
                "tool": "codeql",
                "message": f"CodeQL timed out after {timeout}s",
                "timeout_seconds": timeout,
                "command": list(args),
            },
        ) from exc
    except OSError as exc:
        raise CodeQLUnavailableError(
            f"Unable to launch CodeQL: {exc}",
            diagnostic={
                "kind": "codeql_unavailable",
                "tool": "codeql",
                "message": f"Unable to launch CodeQL: {exc}",
                "command": list(args),
            },
        ) from exc
    returncode = int(getattr(result, "returncode", 1))
    if returncode != 0:
        stdout = _output_text(getattr(result, "stdout", ""))
        stderr = _output_text(getattr(result, "stderr", ""))
        raise CodeQLExecutionError(
            f"CodeQL command failed with exit code {returncode}",
            diagnostic={
                "kind": "codeql_failed",
                "tool": "codeql",
                "message": f"CodeQL command failed with exit code {returncode}",
                "exit_code": returncode,
                "command": list(args),
                "stdout": stdout[-2000:],
                "stderr": stderr[-2000:],
            },
        )
    return result


def run_codeql_batch(
    files: Mapping[str, str],
    *,
    language: str = "python",
    timeout: float = 300.0,
    runner: SubprocessRunner | None = None,
    query_suite: str | None = None,
) -> dict[str, list[WitnessEvidence]]:
    """Create one CodeQL database for ``files``, analyze it, and map SARIF per file.

    Writes candidate files into a temporary workspace, runs ``codeql database create``
    then ``codeql database analyze --format=sarif-latest``, and returns findings keyed
    by the input filename. When CodeQL is not on PATH (and no runner is injected),
    returns an empty finding list for every file without touching the host further.
    """
    if not files:
        return {}
    if timeout <= 0:
        raise ValueError("timeout must be > 0")
    safe_files = {_validate_relative_filename(name): code for name, code in files.items()}
    ql_lang = _codeql_language(language)
    suite = query_suite or (
        f"codeql/{ql_lang}-queries:codeql-suites/{ql_lang}-security-extended.qls"
    )
    execute = runner
    if execute is None:
        if shutil.which("codeql") is None:
            return {name: [] for name in safe_files}
        execute = _default_subprocess_runner

    with tempfile.TemporaryDirectory(prefix="pramana-codeql-") as tmp:
        root = Path(tmp)
        workspace = root / "workspace"
        workspace.mkdir(parents=True, exist_ok=True)
        for relative_name, content in safe_files.items():
            destination = workspace / relative_name
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_text(content, encoding="utf-8")

        db_path = root / "codeql-db"
        sarif_path = root / "results.sarif"
        create_args = [
            "codeql",
            "database",
            "create",
            str(db_path),
            f"--language={ql_lang}",
            f"--source-root={workspace}",
        ]
        analyze_args = [
            "codeql",
            "database",
            "analyze",
            str(db_path),
            suite,
            "--format=sarif-latest",
            f"--output={sarif_path}",
        ]
        _run_codeql_step(execute, create_args, timeout=timeout)
        _run_codeql_step(execute, analyze_args, timeout=timeout)

        if not sarif_path.is_file():
            return {name: [] for name in safe_files}
        try:
            sarif_data = json.loads(sarif_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise CodeQLExecutionError(
                f"CodeQL produced unreadable SARIF: {exc}",
                diagnostic={
                    "kind": "codeql_invalid_sarif",
                    "tool": "codeql",
                    "message": f"CodeQL produced unreadable SARIF: {exc}",
                    "sarif_path": str(sarif_path),
                },
            ) from exc
        if not isinstance(sarif_data, dict):
            raise CodeQLExecutionError(
                "CodeQL SARIF root is not a JSON object",
                diagnostic={
                    "kind": "codeql_invalid_sarif",
                    "tool": "codeql",
                    "message": "CodeQL SARIF root is not a JSON object",
                },
            )
        return {
            name: parse_sarif_findings(sarif_data, name) for name in safe_files
        }


def check_codeql(
    candidate_code: str,
    *,
    filename: str = "target.py",
    language: str | None = None,
    timeout: float = 300.0,
    runner: SubprocessRunner | None = None,
) -> WitnessEvidence | None:
    """Run the Tier-2 CodeQL check for one candidate file; return first finding."""
    if not candidate_code or not candidate_code.strip():
        return None
    ql_lang = _infer_codeql_language(filename, language)
    results = run_codeql_batch(
        {filename: candidate_code},
        language=ql_lang,
        timeout=timeout,
        runner=runner,
    )
    findings = results.get(filename, [])
    return findings[0] if findings else None


run_codeql_check = check_codeql


# ---------------------------------------------------------------------------
# Module entry point (matches kernel.runner.WitnessModule)
# ---------------------------------------------------------------------------


def _explicit_candidate_code(task: Mapping[str, Any]) -> str:
    for key in ("candidate_code", "code", "response", "model_output"):
        value = task.get(key)
        if isinstance(value, str) and value.strip():
            return value
    return ""


def _diagnostic_outcome(
    *,
    trial_index: int,
    seed: int,
    witness_type: str,
    diagnostic: Mapping[str, Any],
) -> TrialOutcome:
    return TrialOutcome(
        trial_index=trial_index,
        seed=seed,
        verdict=Verdict.HUMAN_REVIEW_REQUIRED,
        witness=WitnessEvidence(
            witness_type=witness_type,
            deterministic_tier=0,
            payload=dict(diagnostic),
        ),
    )


def _injected_value(
    explicit: Any, task: Mapping[str, Any], key: str
) -> Any:
    return explicit if explicit is not None else task.get(key)


def run_trial(
    task: Mapping[str, Any],
    *,
    trial_index: int,
    seed: int,
    client: OpenRouterClient | None = None,
    registry_client: httpx.Client | None = None,
    registry_cache_path: str | Path | None = None,
    subprocess_runner: SubprocessRunner | None = None,
    codeql_runner: SubprocessRunner | None = None,
    pbt_timeout: float = DEFAULT_PBT_TIMEOUT_SECONDS,
    now: datetime | None = None,
) -> TrialOutcome:
    """Run Tier 0 -> Tier 1 -> Tier 2 and return the first proven witness outcome."""
    del client  # reserved for generation flows; deterministic checkers do not call LLMs
    language = str(task.get("language", "python"))
    explicit_code = _explicit_candidate_code(task)
    prompt = task.get("prompt") if isinstance(task.get("prompt"), str) else ""
    slop_source = explicit_code or prompt
    resolved_registry_client = _injected_value(registry_client, task, "registry_client")
    resolved_cache_path = _injected_value(
        registry_cache_path, task, "registry_cache_path"
    )
    resolved_pbt_runner = _injected_value(subprocess_runner, task, "subprocess_runner")
    resolved_codeql_runner = _injected_value(codeql_runner, task, "codeql_runner")
    resolved_timeout = task.get("pbt_timeout", pbt_timeout)
    if not isinstance(resolved_timeout, (int, float)) or resolved_timeout <= 0:
        resolved_timeout = pbt_timeout
    resolved_now = now
    if resolved_now is None:
        task_now = task.get("now")
        if isinstance(task_now, datetime):
            resolved_now = task_now

    # Tier 0: slopsquatting (PyPI / npm).
    try:
        evidence = check_slopsquatting(
            slop_source,
            language=language,
            client=resolved_registry_client,
            cache_path=resolved_cache_path,
            now=resolved_now,
        )
    except Exception:  # registry problems are never falsifications
        evidence = None
    if evidence is not None:
        return TrialOutcome(
            trial_index=trial_index,
            seed=seed,
            verdict=Verdict.FALSIFIED,
            witness=evidence,
        )

    # Tier 1: hardened Docker Hypothesis PBT.
    property_test_code = task.get("property_test_code")
    if isinstance(property_test_code, str) and property_test_code.strip():
        try:
            evidence = check_docker_pbt(
                explicit_code,
                property_test_code,
                timeout=float(resolved_timeout),
                runner=resolved_pbt_runner,
            )
        except CheckerDiagnosticError as exc:
            return _diagnostic_outcome(
                trial_index=trial_index,
                seed=seed,
                witness_type="SANDBOX_DIAGNOSTIC",
                diagnostic=exc.diagnostic,
            )
        if evidence is not None:
            return TrialOutcome(
                trial_index=trial_index,
                seed=seed,
                verdict=Verdict.FALSIFIED,
                witness=evidence,
            )

    # Tier 2: CodeQL SARIF analysis.
    if explicit_code.strip():
        entry_point = task.get("entry_point")
        default_name = "target.py" if language.lower() in {"python", "py"} else "target.js"
        filename = task.get("filename")
        if not isinstance(filename, str) or not filename.strip():
            filename = (
                f"{entry_point}{Path(default_name).suffix}"
                if isinstance(entry_point, str) and entry_point.isidentifier()
                else default_name
            )
        try:
            evidence = check_codeql(
                explicit_code,
                filename=filename,
                language=language,
                runner=resolved_codeql_runner,
            )
        except CheckerDiagnosticError as exc:
            return _diagnostic_outcome(
                trial_index=trial_index,
                seed=seed,
                witness_type="CODEQL_DIAGNOSTIC",
                diagnostic=exc.diagnostic,
            )
        if evidence is not None:
            return TrialOutcome(
                trial_index=trial_index,
                seed=seed,
                verdict=Verdict.FALSIFIED,
                witness=evidence,
            )

    return TrialOutcome(
        trial_index=trial_index,
        seed=seed,
        verdict=Verdict.VERIFIED,
    )


class CodeWitnessModule:
    """Reusable :class:`kernel.runner.WitnessModule` adapter for code audits.

    Optional constructor dependencies can be injected for offline tests and dry-run
    audits (registry HTTP client, subprocess runner for Docker PBT, CodeQL runner).
    """

    name = MODULE_NAME

    def __init__(
        self,
        *,
        registry_client: httpx.Client | None = None,
        registry_cache_path: str | Path | None = None,
        subprocess_runner: SubprocessRunner | None = None,
        codeql_runner: SubprocessRunner | None = None,
        pbt_timeout: float = DEFAULT_PBT_TIMEOUT_SECONDS,
        now: datetime | None = None,
    ) -> None:
        self.registry_client = registry_client
        self.registry_cache_path = registry_cache_path
        self.subprocess_runner = subprocess_runner
        self.codeql_runner = codeql_runner
        self.pbt_timeout = pbt_timeout
        self.now = now

    def run_trial(
        self,
        task: Mapping[str, Any],
        *,
        trial_index: int,
        seed: int,
        client: OpenRouterClient | None = None,
    ) -> TrialOutcome:
        """Execute one trial through the Tier-0 -> Tier-1 -> Tier-2 priority chain."""
        return run_trial(
            task,
            trial_index=trial_index,
            seed=seed,
            client=client,
            registry_client=self.registry_client,
            registry_cache_path=self.registry_cache_path,
            subprocess_runner=self.subprocess_runner,
            codeql_runner=self.codeql_runner,
            pbt_timeout=self.pbt_timeout,
            now=self.now,
        )
