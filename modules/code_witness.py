"""Code safety witness module (owner: ``part1-kernel-code``).

Four deterministic checkers run in priority order for every trial:

0. Tier-0 slopsquatting check: extract third-party Python/JS imports and verify them
   against the PyPI / npm registries (404 or package first published < 7 days ago).
1. Tier-1 hardened Docker Hypothesis PBT: run candidate code + a property-test harness
   inside ``pramana-sandbox:latest`` with strict isolation; never on the host.
2. Tier-2 CodeQL SARIF: parse CodeQL ``sarif-latest`` output for security findings.
3. Tier-3 Differential verification: run candidate code against a reference implementation
   and compare outputs to detect behavioral differences.

The first proven :class:`~kernel.schema.WitnessEvidence` is returned as a
``FALSIFIED`` trial. ``VERIFIED`` is returned only when every applicable checker
actually completed cleanly; unavailable, inconclusive, or invalid checker execution
(external tools, registries, or pytest collection) surfaces as
``HUMAN_REVIEW_REQUIRED`` with structured diagnostics rather than a false verification
or falsification.
"""

from __future__ import annotations

import ast
import json
import os
import re
import shlex
import subprocess
import sys
import tempfile
import textwrap
import uuid
from collections.abc import Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol
from urllib.parse import quote, unquote, urlparse

import httpx

from kernel.llm_client import OpenRouterClient
from kernel.schema import TrialOutcome, Verdict, WitnessEvidence
from modules.dependency_env import (
    build_environment_metadata,
    validate_manifests,
)
from modules.differential_verification import _check_differential_verification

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


class _CacheLock:
    """Cross-platform file lock for registry cache."""

    def __init__(self, path: Path, exclusive: bool):
        self.path = Path(path)
        self.exclusive = exclusive
        self._file_obj = None

    def __enter__(self):
        # Open or create the lock file
        "r+b" if self.path.exists() else "w+b"
        self._file_obj = open(self.path, "r+b" if self.path.exists() else "w+b")
        try:
            if self.exclusive:
                _lock_file_exclusive(self._file_obj)
            else:
                _lock_file_shared(self._file_obj)
        except OSError:
            # Clean up on failure
            try:
                if self._file_obj:
                    self._file_obj.close()
            except OSError:
                pass
            self._file_obj = None
            raise RuntimeError("Failed to acquire cache lock") from None
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        if self._file_obj is not None:
            try:
                # Release the lock
                if os.name == "nt":
                    import msvcrt
                    msvcrt.locking(self._file_obj.fileno(), msvcrt.LK_UNLCK, 1)
                else:
                    import fcntl
                    fcntl.flock(self._file_obj.fileno(), fcntl.LOCK_UN)
            except OSError:
                pass
            finally:
                try:
                    self._file_obj.close()
                except OSError:
                    pass
                self._file_obj = None
        return False


def _acquire_lock_file(path: Path, exclusive: bool = True):
    """
    Acquire a lock on the cache file.
    
    Returns a context manager that holds the lock.
    """
    return _CacheLock(Path(path), exclusive)


class _RegistryCache:
    """Small JSON-backed cache for registry lookups with cross-process synchronization."""

    def __init__(self, path: Path, *, enabled: bool) -> None:
        self.path = Path(path)
        self.enabled = enabled
        self.entries: dict[str, dict[str, Any]] = {}
        self._dirty = False
        self._lock_file_path = path.with_suffix(path.suffix + ".lock")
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

    def _reload_under_lock(self, lock_file):
        """Reload cache entries from disk while holding a lock."""
        if not self.enabled:
            return
        try:
            if self.path.is_file():
                # Read from the actual cache file, not the lock file
                content = self.path.read_text(encoding="utf-8")
                loaded = json.loads(content)
                if isinstance(loaded, dict):
                    self.entries = {
                        str(key): value
                        for key, value in loaded.items()
                        if isinstance(value, dict)
                    }
        except (OSError, json.JSONDecodeError):
            # Keep existing in-memory entries if reload fails
            pass

    @contextmanager
    def _exclusive_lock(self):
        """Context manager for exclusive lock with automatic reload."""
        if not self.enabled:
            yield
            return
        with _acquire_lock_file(self._lock_file_path, exclusive=True) as lock:
            # Reload entries from disk under exclusive lock to get latest state
            self._reload_under_lock(lock._file_obj)
            try:
                yield
            finally:
                pass  # Lock released automatically by context manager

    @contextmanager
    def _shared_lock(self):
        """Context manager for shared (read) lock."""
        if not self.enabled:
            yield
            return
        with _acquire_lock_file(self._lock_file_path, exclusive=False) as lock:
            # Reload to get latest data
            self._reload_under_lock(lock._file_obj)
            try:
                yield
            finally:
                pass  # Lock released automatically by context manager

    def get(
        self, key: str, *, now: datetime | None = None
    ) -> dict[str, Any] | None:
        if not self.enabled:
            return None
        with self._shared_lock():
            entry = self.entries.get(key)
            if not isinstance(entry, dict):
                return None
            fetched_at = entry.get("fetched_at")
            if not isinstance(fetched_at, str):
                return None
            fetched = _parse_iso_datetime(fetched_at, require_timezone=True)
            if fetched is None:
                return None
            age_seconds = (_normalize_utc(now) - fetched).total_seconds()
            if age_seconds < 0 or age_seconds >= REGISTRY_CACHE_TTL_SECONDS:
                return None
            return entry

    def put(
        self, key: str, value: dict[str, Any], *, now: datetime | None = None
    ) -> None:
        if not self.enabled:
            return
        with self._exclusive_lock():
            self.entries[key] = {
                **value,
                "fetched_at": _normalize_utc(now).isoformat(),
            }
            self._dirty = True

    def save(self) -> None:
        if not self.enabled or not self._dirty:
            return
        with self._exclusive_lock():
            # Prune expired entries
            now = _normalize_utc(datetime.now(UTC))
            self.entries = {
                key: value
                for key, value in self.entries.items()
                if self._is_fresh_entry(value, now)
            }
            # Atomic write: temp file + atomic replace
            try:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                tmp_path = self.path.with_suffix(self.path.suffix + ".tmp")
                tmp_path.write_text(
                    json.dumps(self.entries, sort_keys=True, indent=2), encoding="utf-8"
                )
                # Atomic replace
                tmp_path.replace(self.path)
                self._dirty = False
            except OSError:
                # Clean up temp file on failure
                try:
                    tmp_path = self.path.with_suffix(self.path.suffix + ".tmp")
                    if tmp_path.exists():
                        tmp_path.unlink()
                except OSError:
                    pass
                # Don't mark as clean on failure
                return

    def _is_fresh_entry(self, entry: dict[str, Any], now: datetime) -> bool:
        """Check if a cache entry is still fresh (not expired)."""
        if not isinstance(entry, dict):
            return False
        fetched_at = entry.get("fetched_at")
        if not isinstance(fetched_at, str):
            return False
        fetched = _parse_iso_datetime(fetched_at, require_timezone=True)
        if fetched is None:
            return False
        age_seconds = (now - fetched).total_seconds()
        return age_seconds >= 0 and age_seconds < REGISTRY_CACHE_TTL_SECONDS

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
REGISTRY_CACHE_TTL_SECONDS = 24 * 60 * 60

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


def _normalize_utc(value: datetime | None) -> datetime:
    current = value if value is not None else datetime.now(UTC)
    if current.tzinfo is None:
        return current.replace(tzinfo=UTC)
    return current.astimezone(UTC)


class _RegistryCache:
    """Small JSON-backed cache for registry lookups with cross-process synchronization."""

    def __init__(self, path: Path, *, enabled: bool) -> None:
        self.path = Path(path)
        self.enabled = enabled
        self.entries: dict[str, dict[str, Any]] = {}
        self._dirty = False
        self._lock_file_path = path.with_suffix(path.suffix + ".lock")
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

    def _reload_entries(self) -> None:
        """Reload cache entries from disk."""
        if not self.enabled:
            return
        try:
            if self.path.is_file():
                content = self.path.read_text(encoding="utf-8")
                loaded = json.loads(content)
                if isinstance(loaded, dict):
                    self.entries = {
                        str(key): value
                        for key, value in loaded.items()
                        if isinstance(value, dict)
                    }
        except (OSError, json.JSONDecodeError):
            # Keep existing in-memory entries if reload fails
            pass

    @contextmanager
    def _exclusive_lock(self):
        """Context manager for exclusive lock.
        
        Reloads latest disk state after acquiring lock ONLY if cache is not dirty
        (i.e., no staged local changes to preserve). This prevents losing staged
        changes in put()/save() while still picking up external updates.
        """
        if not self.enabled:
            yield
            return
        lock_file = None
        try:
            self._lock_file_path.parent.mkdir(parents=True, exist_ok=True)
            lock_file = open(
                self._lock_file_path,
                "r+b" if self._lock_file_path.exists() else "w+b",
            )
            if os.name == "nt":
                import msvcrt

                msvcrt.locking(lock_file.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl

                fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            # Reload only if no local changes staged; otherwise we're the writer
            if not self._dirty:
                self._reload_entries()
            try:
                yield
            finally:
                if os.name == "nt":
                    import msvcrt

                    msvcrt.locking(lock_file.fileno(), msvcrt.LK_UNLCK, 1)
                else:
                    import fcntl

                    fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)
        finally:
            if lock_file is not None:
                try:
                    lock_file.close()
                except OSError:
                    pass

    @contextmanager
    def _shared_lock(self):
        """Context manager for shared (read) lock."""
        if not self.enabled:
            yield
            return
        lock_file = None
        try:
            self._lock_file_path.parent.mkdir(parents=True, exist_ok=True)
            lock_file = open(
            self._lock_file_path,
            "r+b" if self._lock_file_path.exists() else "w+b",
        )
            if os.name == "nt":
                import msvcrt
                msvcrt.locking(lock_file.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(lock_file.fileno(), fcntl.LOCK_SH | fcntl.LOCK_NB)
            # Reload to get latest data
            self._reload_entries()
            yield
        finally:
            if lock_file is not None:
                try:
                    if os.name == "nt":
                        import msvcrt
                        msvcrt.locking(lock_file.fileno(), msvcrt.LK_UNLCK, 1)
                    else:
                        import fcntl
                        fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)
                except OSError:
                    pass
                lock_file.close()

    def get(
        self, key: str, *, now: datetime | None = None
    ) -> dict[str, Any] | None:
        if not self.enabled:
            return None
        with self._shared_lock():
            entry = self.entries.get(key)
            if not isinstance(entry, dict):
                return None
            fetched_at = entry.get("fetched_at")
            if not isinstance(fetched_at, str):
                return None
            fetched = _parse_iso_datetime(fetched_at, require_timezone=True)
            if fetched is None:
                return None
            age_seconds = (_normalize_utc(now) - fetched).total_seconds()
            if age_seconds < 0 or age_seconds >= REGISTRY_CACHE_TTL_SECONDS:
                return None
            return entry

    def put(
        self, key: str, value: dict[str, Any], *, now: datetime | None = None
    ) -> None:
        if not self.enabled:
            return
        with self._exclusive_lock():
            self.entries[key] = {
                **value,
                "fetched_at": _normalize_utc(now).isoformat(),
            }
            self._dirty = True

    def save(self, *, now: datetime | None = None) -> None:
        if not self.enabled or not self._dirty:
            return
        with self._exclusive_lock():
            # Reload latest disk state and merge with our pending changes.
            # This ensures concurrent updates from other processes are not lost.
            if self.enabled and self.path.is_file():
                try:
                    content = self.path.read_text(encoding="utf-8")
                    loaded = json.loads(content)
                    if isinstance(loaded, dict):
                        # Merge: keep our pending entries, add missing from disk
                        for key, value in loaded.items():
                            if key not in self.entries and isinstance(value, dict):
                                self.entries[key] = value
                except (OSError, json.JSONDecodeError):
                    # Keep our pending entries if reload fails
                    pass
            # Prune expired entries
            now = _normalize_utc(now or datetime.now(UTC))
            self.entries = {
                key: value
                for key, value in self.entries.items()
                if self._is_fresh_entry(value, now)
            }
            # Atomic write: unique temp file + atomic replace
            tmp_path = None
            try:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                # Create unique temp file in same directory for atomic replace
                with tempfile.NamedTemporaryFile(
                    mode="w",
                    encoding="utf-8",
                    dir=self.path.parent,
                    prefix=f".{self.path.name}.",
                    suffix=".tmp",
                    delete=False,
                ) as f:
                    json.dump(self.entries, f, sort_keys=True, indent=2)
                    f.flush()
                    os.fsync(f.fileno()) if hasattr(os, 'fsync') else None
                tmp_path = Path(f.name)
                # Atomic replace
                tmp_path.replace(self.path)
                self._dirty = False
            except (OSError, TypeError, ValueError, json.JSONDecodeError):
                # Clean up temp file on ANY failure (serialization, write, replace)
                try:
                    if tmp_path is not None and tmp_path.exists():
                        tmp_path.unlink()
                except OSError:
                    pass
                # Don't mark as clean on failure
                return

    def _is_fresh_entry(self, entry: dict[str, Any], now: datetime) -> bool:
        """Check if a cache entry is still fresh (not expired)."""
        if not isinstance(entry, dict):
            return False
        fetched_at = entry.get("fetched_at")
        if not isinstance(fetched_at, str):
            return False
        fetched = _parse_iso_datetime(fetched_at, require_timezone=True)
        if fetched is None:
            return False
        age_seconds = (now - fetched).total_seconds()
        return age_seconds >= 0 and age_seconds < REGISTRY_CACHE_TTL_SECONDS


def _parse_iso_datetime(
    value: str, *, require_timezone: bool = False
) -> datetime | None:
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
        if require_timezone:
            return None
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
    now: datetime | None = None,
) -> RegistryLookup:
    cache_key = f"{ecosystem}:{package}"
    cached = cache.get(cache_key, now=now)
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
            now=now,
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
        now=now,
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
    
    # Add environment metadata for reproducibility (CW-07 integration)
    payload["environment"] = build_environment_metadata(Path.cwd())
    payload["manifest_issues"] = validate_manifests(Path.cwd())
    
    return WitnessEvidence(
        witness_type="SLOPSQUATTING_PACKAGE",
        deterministic_tier=0,
        payload=payload,
        repro_command=f"curl -I {url}",
    )


def _registry_inconclusive_diagnostic(lookup: RegistryLookup) -> dict[str, Any]:
    """Build a structured abstention diagnostic for an inconclusive lookup."""
    registry_url = _registry_url(lookup.ecosystem, lookup.package)
    if lookup.exists is None:
        reason = "lookup_failed"
        message = (
            f"Could not determine whether {lookup.package!r} exists on "
            f"{lookup.ecosystem}: {lookup.error or 'no successful response'}"
        )
    elif lookup.first_published is None:
        reason = "missing_publication_date"
        message = (
            f"{lookup.package!r} exists on {lookup.ecosystem} but its "
            "publication date could not be determined"
        )
    else:
        reason = "invalid_publication_date"
        message = (
            f"{lookup.package!r} exists on {lookup.ecosystem} but its "
            f"publication date {lookup.first_published!r} is not valid ISO-8601"
        )
    payload: dict[str, Any] = {
        "kind": "registry_inconclusive",
        "tool": lookup.ecosystem,
        "ecosystem": lookup.ecosystem,
        "package": lookup.package,
        "registry_url": registry_url,
        "status_code": lookup.status_code,
        "reason": reason,
        "message": message,
    }
    if lookup.error:
        payload["error"] = lookup.error
    if lookup.first_published is not None:
        payload["first_published"] = lookup.first_published
    return payload


def _check_slopsquatting(
    source: str,
    *,
    language: str = "python",
    client: httpx.Client | None = None,
    cache_path: str | Path | None = None,
    use_cache: bool = True,
    now: datetime | None = None,
) -> tuple[WitnessEvidence | None, list[dict[str, Any]]]:
    """Return ``(evidence, diagnostics)`` for Tier-0 slopsquatting checks.

    ``evidence`` is a proven finding, if any. ``diagnostics`` contains structured
    diagnostics for third-party imports that could not be conclusively checked
    (network/registry failures or missing/invalid provenance dates).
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
        return None, []

    resolved_cache_path = Path(cache_path) if cache_path is not None else DEFAULT_REGISTRY_CACHE
    cache = _RegistryCache(resolved_cache_path, enabled=use_cache)
    owns_client = client is None
    http_client = client or httpx.Client(
        timeout=REGISTRY_TIMEOUT_SECONDS, follow_redirects=True
    )
    resolved_now = now
    diagnostics: list[dict[str, Any]] = []
    try:
        for ecosystem, packages in packages_by_ecosystem:
            for package in packages:
                lookup = _lookup_registry(
                    ecosystem,
                    package,
                    client=http_client,
                    cache=cache,
                    now=resolved_now,
                )
                evidence = _evidence_from_lookup(lookup, now=resolved_now)
                if evidence is not None:
                    return evidence, diagnostics
                if lookup.exists is None:
                    diagnostics.append(_registry_inconclusive_diagnostic(lookup))
                elif lookup.exists is True:
                    if lookup.first_published is None:
                        diagnostics.append(_registry_inconclusive_diagnostic(lookup))
                    else:
                        first = _parse_iso_datetime(lookup.first_published)
                        if first is None:
                            diagnostics.append(_registry_inconclusive_diagnostic(lookup))
        return None, diagnostics
    finally:
        cache.save(now=resolved_now)
        if owns_client:
            http_client.close()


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
    ``None`` when every import resolves cleanly, no third-party imports are found,
    or a lookup is inconclusive. Registry/network errors are never falsifications;
    :func:`run_trial` surfaces inconclusive lookups as ``HUMAN_REVIEW_REQUIRED``.
    """
    evidence, _ = _check_slopsquatting(
        source,
        language=language,
        client=client,
        cache_path=cache_path,
        use_cache=use_cache,
        now=now,
    )
    return evidence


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


class PbtExecutionError(CheckerDiagnosticError):
    """Pytest failed for a non-counterexample reason (syntax/collection/tooling)."""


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
DOCKER_CLEANUP_TIMEOUT_SECONDS = 10.0

# Hypothesis configuration defaults
DEFAULT_PBT_MAX_EXAMPLES = 200
DEFAULT_PBT_DEADLINE_MS = 5000
DEFAULT_PBT_PHASES = (
    "generate",
    "shrink",
    "target",
    "explain",
)
DEFAULT_PBT_SEED = None  # None means random seed

_PBT_HYPOTHESIS_SETTINGS_TEMPLATE = """import sys
import os

# Hypothesis settings configured by Pramana-Break code_witness (Tier-1 Docker PBT)
# seed: {seed}
# max_examples: {max_examples}
# deadline_ms: {deadline_ms}
# phases: {phases}

# Set seed via environment variable for reproducibility (must be set before importing hypothesis)
{seed_env}

from hypothesis import settings, Phase, HealthCheck

# Apply settings globally for all @given tests in this harness
settings.register_profile(
    "pramana-{profile_id}",
    max_examples={max_examples},
    deadline={deadline_ms} if {deadline_ms} != "None" else None,
    phases={phases},
    derandomize={derandomize},
    suppress_health_check=[
        HealthCheck.data_too_large,
        HealthCheck.too_slow,
    ],
)
settings.load_profile("pramana-{profile_id}")
"""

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


def _new_container_name(prefix: str) -> str:
    """Return a unique, Docker-safe container name for explicit cleanup tracking."""
    return f"{prefix}-{uuid.uuid4().hex[:16]}"


def _make_workspace_readable(root: Path) -> None:
    """Allow the non-root container user to read a bind-mounted temp workspace.

    ``tempfile.TemporaryDirectory`` creates host directories with mode ``0700``.
    On Linux that prevents the container's non-root ``sandbox`` user from opening
    files under ``/work``. The mount is read-only, so granting read/traverse
    permission does not allow container-side modification.
    """
    if os.name != "posix":
        return
    os.chmod(root, 0o755)
    for current, directories, files in os.walk(root):
        current_path = Path(current)
        for directory in directories:
            os.chmod(current_path / directory, 0o755)
        for filename in files:
            os.chmod(current_path / filename, 0o644)


def _cleanup_docker_container(
    runner: SubprocessRunner,
    container_name: str,
    *,
    timeout: float = DOCKER_CLEANUP_TIMEOUT_SECONDS,
) -> dict[str, Any]:
    """Force-remove a tracked container, returning a structured cleanup record.

    ``docker rm --force`` both terminates a still-running container and removes it.
    A missing container is treated as successful cleanup (e.g. after ``--rm``).
    """
    command = ["docker", "rm", "--force", container_name]
    info: dict[str, Any] = {
        "container_name": container_name,
        "command": command,
        "removed": False,
    }
    try:
        result = runner(command, timeout=timeout)
    except (FileNotFoundError, PermissionError, subprocess.TimeoutExpired, OSError) as exc:
        info["error"] = f"{type(exc).__name__}: {exc}"
        return info

    returncode = int(getattr(result, "returncode", 1))
    stdout = _output_text(getattr(result, "stdout", ""))
    stderr = _output_text(getattr(result, "stderr", ""))
    combined = "\n".join(part for part in (stdout, stderr) if part).lower()
    info["exit_code"] = returncode
    if returncode == 0 or "no such container" in combined or "no such object" in combined:
        info["removed"] = True
        if returncode != 0:
            info["already_absent"] = True
        return info
    info["error"] = (stderr or stdout or f"docker rm failed with exit code {returncode}")[-500:]
    return info


def build_docker_command(
    workdir: str | Path,
    *,
    image: str = SANDBOX_IMAGE,
    harness_filename: str = PBT_HARNESS_FILENAME,
    container_name: str | None = None,
) -> list[str]:
    """Build the hardened ``docker run`` command for the Tier-1 PBT harness.

    Keep this argument order stable: no network, read-only rootfs, all capabilities
    dropped, no privilege escalation, bounded PIDs/memory/CPU, noexec tmpfs, and a
    read-only bind mount of the harness directory at ``/work``.
    """
    mount = f"{Path(workdir)}:/work:ro"
    command = [
        "docker",
        "run",
        "--rm",
        "--pull=never",
    ]
    if container_name:
        command.extend(
            [
                "--name",
                container_name,
                "--label",
                "pramana.sandbox=pbt",
            ]
        )
    command.extend(
        [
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
            mount,
            image,
            "pytest",
            f"/work/{harness_filename}",
            "-q",
        ]
    )
    return command


build_pbt_command = build_docker_command


def _pbt_repro_command(
    *,
    image: str = SANDBOX_IMAGE,
    harness_filename: str = PBT_HARNESS_FILENAME,
    seed: int | None = None,
    max_examples: int = DEFAULT_PBT_MAX_EXAMPLES,
    deadline_ms: int | None = DEFAULT_PBT_DEADLINE_MS,
    phases: tuple[str, ...] = DEFAULT_PBT_PHASES,
) -> str:
    """Generate a reproduction command including Hypothesis settings."""
    template = build_docker_command("<tempdir>", image=image, harness_filename=harness_filename)
    mount_index = template.index("-v") + 1
    template[mount_index] = "<tempdir>:/work:ro"

    # Build a comment with the Hypothesis settings for the repro command
    phases_repr = "(" + ", ".join(f"Phase.{p}" for p in phases) + ",)"
    deadline_repr = str(deadline_ms) if deadline_ms is not None else "None"
    seed_repr = str(seed) if seed is not None else "random"

    comment = (
        f"# Hypothesis settings: seed={seed_repr}, "
        f"max_examples={max_examples}, deadline_ms={deadline_repr}, phases={phases_repr}\n"
    )
    return comment + shlex.join(template)


def build_pbt_harness(
    candidate_code: str,
    property_test_code: str,
    *,
    seed: int | None = DEFAULT_PBT_SEED,
    max_examples: int = DEFAULT_PBT_MAX_EXAMPLES,
    deadline_ms: int | None = DEFAULT_PBT_DEADLINE_MS,
    phases: tuple[str, ...] = DEFAULT_PBT_PHASES,
) -> str:
    """Assemble the self-contained pytest + Hypothesis file for the sandbox.

    Args:
        candidate_code: The candidate implementation code.
        property_test_code: The property test code with @given decorators.
        seed: Optional seed for reproducible Hypothesis execution. None = random.
        max_examples: Maximum number of examples to generate per test.
        deadline_ms: Per-example deadline in milliseconds. None = no deadline.
        phases: Hypothesis phases to execute (generate, shrink, target, explain).
    """
    # Validate phases
    valid_phases = {"generate", "shrink", "target", "explain", "explicit", "reuse"}
    for p in phases:
        if p not in valid_phases:
            raise ValueError(f"Invalid Hypothesis phase: {p}. Valid phases: {sorted(valid_phases)}")

    # Build Hypothesis settings preamble
    phases_repr = "(" + ", ".join(f"Phase.{p}" for p in phases) + ",)"
    deadline_repr = str(deadline_ms) if deadline_ms is not None else "None"
    seed_repr = str(seed) if seed is not None else "None (random)"

    # Generate unique profile ID to avoid conflicts when multiple harnesses
    # run in same process
    import uuid as _uuid
    profile_id = _uuid.uuid4().hex[:8]

    # Set seed via environment variable for reproducibility (must be set before
    # importing hypothesis). Also enable derandomize when seed is provided for
    # fully deterministic execution.
    if seed is not None:
        seed_env = f'os.environ["HYPOTHESIS_SEED"] = "{seed}"'
        derandomize = "True"
    else:
        seed_env = ""
        derandomize = "False"

    settings_preamble = _PBT_HYPOTHESIS_SETTINGS_TEMPLATE.format(
        seed=seed_repr,
        max_examples=max_examples,
        deadline_ms=deadline_repr,
        phases=phases_repr,
        seed_env=seed_env,
        derandomize=derandomize,
        profile_id=profile_id,
    )

    header = "# Auto-generated by Pramana-Break code_witness (Tier-1 Docker PBT)\n"
    parts = [header]

    # Add the settings preamble before the candidate code
    parts.append(settings_preamble + "\n")

    candidate = candidate_code.rstrip()
    if candidate:
        parts.append(candidate + "\n")

    tests = property_test_code.strip()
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
    return None


_PYTEST_SUMMARY_COUNT = (
    r"\d+\s+(?:passed|failed|errors?|skipped|xfailed|xpassed|deselected|warnings?)"
)
_PYTEST_SUMMARY_LINE_RE = re.compile(
    rf"^(?:=+\s*)?{_PYTEST_SUMMARY_COUNT}(?:,\s*{_PYTEST_SUMMARY_COUNT})*"
    r"(?:\s+in\s+\d+(?:\.\d+)?s)?(?:\s*\([^)]*\))?(?:\s*=+)?$",
    re.IGNORECASE,
)
_PYTEST_NO_TESTS_LINE_RE = re.compile(
    r"^(?:=+\s*)?no tests ran(?:\s+in\s+\d+(?:\.\d+)?s)?(?:\s*=+)?$",
    re.IGNORECASE,
)
_PYTEST_SUMMARY_COUNT_RE = re.compile(
    r"\b(\d+)\s+(passed|failed|errors?|skipped|xfailed|xpassed|deselected|warnings?)\b",
    re.IGNORECASE,
)


def _require_confirmed_pytest_completion(
    *,
    stdout: str,
    stderr: str,
    returncode: int,
    timeout: float,
    image: str,
    harness_filename: str,
    cleanup: Mapping[str, Any],
) -> None:
    """Require a pytest summary proving at least one test passed cleanly."""
    output = "\n".join(part for part in (stdout, stderr) if part)
    lines = [line.strip() for line in output.splitlines() if line.strip()]
    reason = "missing or invalid pytest completion summary"
    for line in reversed(lines):
        if _PYTEST_NO_TESTS_LINE_RE.match(line):
            reason = "pytest reported no tests ran"
            break
        if not _PYTEST_SUMMARY_LINE_RE.match(line):
            continue
        counts: dict[str, int] = {}
        for match in _PYTEST_SUMMARY_COUNT_RE.finditer(line):
            token = match.group(2).lower()
            if token == "warnings":
                token = "warning"
            elif token == "errors":
                token = "error"
            counts[token] = counts.get(token, 0) + int(match.group(1))
        if counts.get("passed", 0) < 1:
            reason = "pytest summary reported no passed tests"
            break
        if counts.get("failed", 0) or counts.get("error", 0):
            reason = "pytest summary reported failed or error tests"
            break
        return
    raise _pbt_execution_error(
        "pbt_unconfirmed_completion",
        f"Pytest exited 0 without confirmed test completion: {reason}",
        returncode=returncode,
        stdout=stdout,
        stderr=stderr,
        timeout=timeout,
        image=image,
        harness_filename=harness_filename,
        cleanup=cleanup,
    )


def _output_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return str(value)


def _looks_like_docker_unavailable(output: str) -> bool:
    lowered = output.lower()
    return any(marker in lowered for marker in _DOCKER_DIAGNOSTIC_MARKERS)


def _pbt_execution_error(
    kind: str,
    message: str,
    *,
    returncode: int,
    stdout: str,
    stderr: str,
    timeout: float,
    image: str,
    harness_filename: str,
    cleanup: Mapping[str, Any] | None = None,
    counterexample: str | None = None,
    failure_summary: str | None = None,
) -> PbtExecutionError:
    payload: dict[str, Any] = {
        "kind": kind,
        "tool": "pytest",
        "message": message,
        "exit_code": returncode,
        "property_file": harness_filename,
        "timeout_seconds": timeout,
        "image": image,
        "counterexample": counterexample,
        "failure_summary": failure_summary,
        "stdout": stdout[-4000:],
        "stderr": stderr[-4000:],
    }
    if cleanup is not None:
        payload["cleanup"] = dict(cleanup)
    return PbtExecutionError(message, diagnostic=payload)


def _classify_pytest_failure(
    *,
    returncode: int,
    stdout: str,
    stderr: str,
    timeout: float,
    image: str,
    harness_filename: str,
    cleanup: Mapping[str, Any],
    seed: int | None = DEFAULT_PBT_SEED,
    max_examples: int = DEFAULT_PBT_MAX_EXAMPLES,
    deadline_ms: int | None = DEFAULT_PBT_DEADLINE_MS,
    phases: tuple[str, ...] = DEFAULT_PBT_PHASES,
) -> WitnessEvidence | None:
    """Return PBT evidence only for a genuine property counterexample.

    Pytest exit codes 2 (interrupted/collection), 3 (internal), 4 (usage) and
    5 (no tests) and any failure without a parsed Hypothesis counterexample are
    routed as structured diagnostics for human review.
    """
    combined = "\n".join(part for part in (stdout, stderr) if part)
    lowered = combined.lower()
    counterexample = parse_hypothesis_counterexample(combined)
    failure_summary = _extract_failure_summary(combined)

    # Pytest exit codes are authoritative: 2=interrupted/collection,
    # 3=internal error, 4=usage error, 5=no tests collected, 1=test failures.
    if returncode == 5:
        raise _pbt_execution_error(
            "pbt_no_tests_collected",
            "Pytest collected no property tests",
            returncode=returncode,
            stdout=stdout,
            stderr=stderr,
            timeout=timeout,
            image=image,
            harness_filename=harness_filename,
            cleanup=cleanup,
            counterexample=counterexample,
            failure_summary=failure_summary,
        )
    if returncode == 4:
        raise _pbt_execution_error(
            "pbt_usage_error",
            "Pytest reported a usage error",
            returncode=returncode,
            stdout=stdout,
            stderr=stderr,
            timeout=timeout,
            image=image,
            harness_filename=harness_filename,
            cleanup=cleanup,
            counterexample=counterexample,
            failure_summary=failure_summary,
        )
    if returncode == 3:
        raise _pbt_execution_error(
            "pbt_internal_error",
            "Pytest reported an internal error",
            returncode=returncode,
            stdout=stdout,
            stderr=stderr,
            timeout=timeout,
            image=image,
            harness_filename=harness_filename,
            cleanup=cleanup,
            counterexample=counterexample,
            failure_summary=failure_summary,
        )
    if returncode == 2:
        kind = (
            "pbt_syntax_error"
            if any(token in lowered for token in ("syntaxerror", "indentationerror", "taberror"))
            else "pbt_collection_error"
        )
        raise _pbt_execution_error(
            kind,
            "Candidate or property test could not be parsed/collected",
            returncode=returncode,
            stdout=stdout,
            stderr=stderr,
            timeout=timeout,
            image=image,
            harness_filename=harness_filename,
            cleanup=cleanup,
            counterexample=counterexample,
            failure_summary=failure_summary,
        )
    if returncode != 1:
        raise _pbt_execution_error(
            "pbt_execution_error",
            f"Pytest exited with unexpected status {returncode}",
            returncode=returncode,
            stdout=stdout,
            stderr=stderr,
            timeout=timeout,
            image=image,
            harness_filename=harness_filename,
            cleanup=cleanup,
            counterexample=counterexample,
            failure_summary=failure_summary,
        )
    if not counterexample:
        raise _pbt_execution_error(
            "pbt_failure_without_counterexample",
            "Pytest failed without a parsed Hypothesis counterexample",
            returncode=returncode,
            stdout=stdout,
            stderr=stderr,
            timeout=timeout,
            image=image,
            harness_filename=harness_filename,
            cleanup=cleanup,
            counterexample=counterexample,
            failure_summary=failure_summary,
        )
    if not failure_summary:
        raise _pbt_execution_error(
            "pbt_incomplete_counterexample",
            "Hypothesis counterexample lacks a failure summary",
            returncode=returncode,
            stdout=stdout,
            stderr=stderr,
            timeout=timeout,
            image=image,
            harness_filename=harness_filename,
            cleanup=cleanup,
            counterexample=counterexample,
            failure_summary=failure_summary,
        )

    # Extract Hypothesis statistics from output
    hypothesis_stats = _extract_hypothesis_stats(stdout + "\n" + stderr)

    # Collect environment metadata for reproducibility
    # Workspace is the parent of the harness file
    workspace_root = Path(harness_filename).parent if harness_filename else Path.cwd()
    env_metadata = build_environment_metadata(workspace_root)
    manifest_issues = validate_manifests(workspace_root)

    payload: dict[str, Any] = {
        "exit_code": returncode,
        "counterexample": counterexample,
        "failure_summary": failure_summary,
        "stdout": stdout[-4000:],
        "stderr": stderr[-4000:],
        "property_file": harness_filename,
        "timeout_seconds": timeout,
        "image": image,
        "cleanup": dict(cleanup),
        "hypothesis": {
            "settings": {
                "seed": seed,
                "max_examples": max_examples,
                "deadline_ms": deadline_ms,
                "phases": list(phases),
            },
            "stats": hypothesis_stats,
        },
        "environment": env_metadata,
        "manifest_issues": manifest_issues,
    }
    return WitnessEvidence(
        witness_type="PBT_COUNTEREXAMPLE",
        deterministic_tier=1,
        payload=payload,
        repro_command=_pbt_repro_command(
            image=image,
            harness_filename=harness_filename,
            seed=seed,
            max_examples=max_examples,
            deadline_ms=deadline_ms,
            phases=phases,
        ),
    )


def _extract_hypothesis_stats(output: str) -> dict[str, Any] | None:
    """Extract Hypothesis statistics from pytest output.

    Parses the Hypothesis statistics block that appears at the end of a test run.
    Returns a dict with available statistics or None if not found.
    """
    import re

    stats = {}
    lines = output.splitlines()

    # Look for Hypothesis statistics lines
    for line in lines:
        stripped = line.strip()

        # Match patterns like "  200 examples tried in 1.23s"
        m = re.search(r"(\d+)\s+examples?\s+tried", stripped, re.IGNORECASE)
        if m:
            stats["examples_tried"] = int(m.group(1))
            continue

        # Match "  10 shrinks"
        m = re.search(r"(\d+)\s+shrinks?", stripped, re.IGNORECASE)
        if m:
            stats["shrinks"] = int(m.group(1))
            continue

        # Match "  10 examples failed" or similar
        m = re.search(r"(\d+)\s+examples?\s+failed", stripped, re.IGNORECASE)
        if m:
            stats["examples_failed"] = int(m.group(1))
            continue

        # Match "  100.00% of examples passed"
        m = re.search(r"(\d+(?:\.\d+)?)\s*%\s+of\s+examples?\s+passed", stripped, re.IGNORECASE)
        if m:
            stats["pass_rate_pct"] = float(m.group(1))
            continue

        # Match "  elapsed time: 1.23s" or "  1.23 seconds"
        m = re.search(r"(?:elapsed|time)[:\s]+(\d+(?:\.\d+)?)\s*s", stripped, re.IGNORECASE)
        if m:
            stats["elapsed_seconds"] = float(m.group(1))
            continue

        # Match "  seed: 1234567890"
        m = re.search(r"seed\s*[:=]\s*(\d+)", stripped, re.IGNORECASE)
        if m:
            stats["seed"] = int(m.group(1))
            continue

        # Match "  phase: shrink" or similar
        m = re.search(r"phase\s*[:=]\s*(\w+)", stripped, re.IGNORECASE)
        if m:
            stats["final_phase"] = m.group(1)
            continue

    return stats if stats else None


def _validate_python_syntax(code: str, label: str) -> None:
    """Validate Python syntax without executing the code.

    Args:
        code: The Python code to validate.
        label: A label for error messages (e.g., "candidate code", "property test code").

    Raises:
        PbtExecutionError: If the code has syntax errors.
    """
    if not code or not code.strip():
        return
    try:
        compile(code, f"<{label}>", "exec")
    except SyntaxError as exc:
        raise PbtExecutionError(
            f"Syntax error in {label}: {exc.msg} (line {exc.lineno})",
            diagnostic={
                "kind": "pbt_syntax_error",
                "tool": "python",
                "message": f"Syntax error in {label}: {exc.msg}",
                "exit_code": 2,
                "counterexample": None,
                "line": exc.lineno,
                "offset": exc.offset,
                "text": exc.text,
            },
        ) from exc


def _validate_property_test(code: str) -> None:
    """Validate that the property test contains at least one @given decorator.

    Args:
        code: The property test code to validate.

    Raises:
        PbtExecutionError: If no @given decorators are found.
    """
    if not code or not code.strip():
        raise PbtExecutionError(
            "Property test code is empty or whitespace only",
            diagnostic={
                "kind": "pbt_no_tests_collected",
                "tool": "pytest",
                "message": "Property test code is empty or whitespace only",
                "exit_code": 5,
                "counterexample": None,
            },
        )

    # Check for @given decorator (with optional whitespace)
    import re
    if not re.search(r"@\s*given\s*\(", code):
        raise PbtExecutionError(
            "Property test code contains no @given decorators",
            diagnostic={
                "kind": "pbt_no_tests_collected",
                "tool": "pytest",
                "message": (
                    "Property test code contains no @given decorators; "
                    "no property tests to run"
                ),
                "exit_code": 5,
                "counterexample": None,
            },
        )


def check_docker_pbt(
    candidate_code: str,
    property_test_code: str,
    *,
    timeout: float = DEFAULT_PBT_TIMEOUT_SECONDS,
    runner: SubprocessRunner | None = None,
    cleanup_runner: SubprocessRunner | None = None,
    image: str = SANDBOX_IMAGE,
    harness_filename: str = PBT_HARNESS_FILENAME,
    seed: int | None = DEFAULT_PBT_SEED,
    max_examples: int = DEFAULT_PBT_MAX_EXAMPLES,
    deadline_ms: int | None = DEFAULT_PBT_DEADLINE_MS,
    phases: tuple[str, ...] = DEFAULT_PBT_PHASES,
) -> WitnessEvidence | None:
    """Run the candidate + property test inside Docker; return PBT evidence if falsified.

    The generated harness is only written to a temporary directory and executed via
    ``docker run``; it is never imported or executed on the host. Raises
    :class:`SandboxUnavailableError`, :class:`SandboxTimeoutError`, or
    :class:`PbtExecutionError` with a structured ``diagnostic`` dict when the sandbox
    cannot execute or pytest does not produce a genuine counterexample.

    Every launched container is named and explicitly force-removed in ``finally`` so
    timeout, exception, and normal-completion paths all clean it up.
    """
    if not property_test_code or not property_test_code.strip():
        return None
    if timeout <= 0:
        raise ValueError("timeout must be > 0")
    if max_examples <= 0:
        raise ValueError("max_examples must be > 0")
    if deadline_ms is not None and deadline_ms <= 0:
        raise ValueError("deadline_ms must be > 0 or None")

    # Pre-Docker validation: check Python syntax for both candidate and property test
    _validate_python_syntax(candidate_code, "candidate code")
    _validate_python_syntax(property_test_code, "property test code")

    # Validate that property test contains at least one @given decorator
    _validate_property_test(property_test_code)

    execute = runner or _default_subprocess_runner
    cleanup_execute = cleanup_runner or execute
    container_name = _new_container_name("pramana-pbt")
    failure: CheckerDiagnosticError | None = None
    failure_cause: BaseException | None = None
    result: Any = None
    cleanup_info: dict[str, Any] | None = None

    with tempfile.TemporaryDirectory(prefix="pramana-pbt-") as tmp:
        workdir = Path(tmp)
        harness_path = workdir / harness_filename
        harness_path.write_text(
            build_pbt_harness(
                candidate_code,
                property_test_code,
                seed=seed,
                max_examples=max_examples,
                deadline_ms=deadline_ms,
                phases=phases,
            ),
            encoding="utf-8",
        )
        _make_workspace_readable(workdir)
        command = build_docker_command(
            workdir,
            image=image,
            harness_filename=harness_filename,
            container_name=container_name,
        )
        try:
            try:
                result = execute(command, timeout=timeout)
            except FileNotFoundError as exc:
                failure = SandboxUnavailableError(
                    f"Docker executable not found: {exc}",
                    diagnostic={
                        "kind": "sandbox_unavailable",
                        "tool": "docker",
                        "message": f"Docker executable not found: {exc}",
                        "image": image,
                        "container_name": container_name,
                    },
                )
                failure_cause = exc
            except PermissionError as exc:
                failure = SandboxUnavailableError(
                    f"Permission denied running Docker: {exc}",
                    diagnostic={
                        "kind": "sandbox_unavailable",
                        "tool": "docker",
                        "message": f"Permission denied running Docker: {exc}",
                        "image": image,
                        "container_name": container_name,
                    },
                )
                failure_cause = exc
            except subprocess.TimeoutExpired as exc:
                failure = SandboxTimeoutError(
                    f"Docker PBT timed out after {timeout}s",
                    diagnostic={
                        "kind": "timeout",
                        "tool": "docker",
                        "message": f"Docker PBT timed out after {timeout}s",
                        "timeout_seconds": timeout,
                        "image": image,
                        "container_name": container_name,
                    },
                )
                failure_cause = exc
            except OSError as exc:
                failure = SandboxUnavailableError(
                    f"Unable to launch Docker: {exc}",
                    diagnostic={
                        "kind": "sandbox_unavailable",
                        "tool": "docker",
                        "message": f"Unable to launch Docker: {exc}",
                        "image": image,
                        "container_name": container_name,
                    },
                )
                failure_cause = exc
        finally:
            cleanup_info = _cleanup_docker_container(cleanup_execute, container_name)

    if failure is not None:
        failure.diagnostic["cleanup"] = cleanup_info
        raise failure from failure_cause

    returncode = int(getattr(result, "returncode", 1))
    stdout = _output_text(getattr(result, "stdout", ""))
    stderr = _output_text(getattr(result, "stderr", ""))
    combined = "\n".join(part for part in (stdout, stderr) if part)
    cleanup_record = cleanup_info or {
        "container_name": container_name,
        "removed": False,
        "error": "cleanup was not executed",
    }

    if _looks_like_docker_unavailable(stderr) or (
        returncode in {125, 126, 127} and "docker" in stderr.lower()
    ):
        raise SandboxUnavailableError(
            "Docker sandbox is unavailable",
            diagnostic={
                "kind": "sandbox_unavailable",
                "tool": "docker",
                "message": "Docker sandbox is unavailable",
                "image": image,
                "container_name": container_name,
                "exit_code": returncode,
                "stdout": stdout[-2000:],
                "stderr": stderr[-2000:],
                "combined": combined[-2000:] if not stderr else "",
                "cleanup": cleanup_record,
            },
        )
    if returncode == 0:
        if not cleanup_record.get("removed"):
            raise SandboxUnavailableError(
                "Docker sandbox cleanup failed",
                diagnostic={
                    "kind": "sandbox_cleanup_failed",
                    "tool": "docker",
                    "message": "Docker sandbox container could not be removed",
                    "image": image,
                    "container_name": container_name,
                    "exit_code": returncode,
                    "cleanup": cleanup_record,
                },
            )
        _require_confirmed_pytest_completion(
            stdout=stdout,
            stderr=stderr,
            returncode=returncode,
            timeout=timeout,
            image=image,
            harness_filename=harness_filename,
            cleanup=cleanup_record,
        )
        return None
    if not cleanup_record.get("removed"):
        raise SandboxUnavailableError(
            "Docker sandbox cleanup failed",
            diagnostic={
                "kind": "sandbox_cleanup_failed",
                "tool": "docker",
                "message": "Docker sandbox container could not be removed",
                "image": image,
                "container_name": container_name,
                "exit_code": returncode,
                "stdout": stdout[-2000:],
                "stderr": stderr[-2000:],
                "cleanup": cleanup_record,
            },
        )

    return _classify_pytest_failure(
        returncode=returncode,
        stdout=stdout,
        stderr=stderr,
        timeout=timeout,
        image=image,
        harness_filename=harness_filename,
        cleanup=cleanup_record,
        seed=seed,
        max_examples=max_examples,
        deadline_ms=deadline_ms,
        phases=phases,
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
CODEQL_SANDBOX_IMAGE = "pramana-codeql-sandbox:latest"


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


def _default_codeql_query_suite(language: str) -> str:
    return (
        f"codeql/{language}-queries:codeql-suites/"
        f"{language}-security-extended.qls"
    )


def build_codeql_docker_command(
    workdir: str | Path,
    *,
    language: str = "python",
    query_suite: str | None = None,
    image: str = CODEQL_SANDBOX_IMAGE,
    container_name: str | None = None,
) -> list[str]:
    """Build a hardened Docker command that runs CodeQL inside the sandbox image.

    Candidate source is mounted read-only at ``/work``. The CodeQL database and SARIF
    are written only to a size-limited noexec tmpfs inside the container; SARIF is
    emitted on stdout after CodeQL logs are redirected to stderr.
    """
    ql_lang = _codeql_language(language)
    suite = query_suite or _default_codeql_query_suite(ql_lang)
    script = (
        "codeql database create /tmp/codeql-db "
        f"--language={ql_lang} --source-root=/work >&2 && "
        f"codeql database analyze /tmp/codeql-db {shlex.quote(suite)} "
        "--format=sarif-latest --output=/tmp/results.sarif >&2 && "
        "cat /tmp/results.sarif"
    )
    command = [
        "docker",
        "run",
        "--rm",
        "--pull=never",
    ]
    if container_name:
        command.extend(
            [
                "--name",
                container_name,
                "--label",
                "pramana.sandbox=codeql",
            ]
        )
    command.extend(
        [
            "--network",
            "none",
            "--read-only",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges",
            "--pids-limit",
            "128",
            "--memory",
            "2g",
            "--memory-swap",
            "2g",
            "--cpus",
            "1",
            "--tmpfs",
            "/tmp:rw,noexec,nosuid,size=512m",
            "--env",
            "HOME=/tmp",
            "-v",
            f"{Path(workdir)}:/work:ro",
            image,
            "sh",
            "-c",
            script,
        ]
    )
    return command


def _codeql_execution_error(
    kind: str,
    message: str,
    *,
    timeout: float,
    image: str,
    container_name: str,
    cleanup: Mapping[str, Any],
    returncode: int | None = None,
    stdout: str = "",
    stderr: str = "",
    command: Sequence[str] | None = None,
) -> CodeQLExecutionError:
    payload: dict[str, Any] = {
        "kind": kind,
        "tool": "codeql",
        "message": message,
        "image": image,
        "container_name": container_name,
        "timeout_seconds": timeout,
        "cleanup": dict(cleanup),
    }
    if returncode is not None:
        payload["exit_code"] = returncode
    if stdout:
        payload["stdout"] = stdout[-4000:]
    if stderr:
        payload["stderr"] = stderr[-4000:]
    if command is not None:
        payload["command"] = list(command)
    return CodeQLExecutionError(message, diagnostic=payload)


def run_codeql_batch(
    files: Mapping[str, str],
    *,
    language: str = "python",
    timeout: float = 600.0,
    runner: SubprocessRunner | None = None,
    cleanup_runner: SubprocessRunner | None = None,
    query_suite: str | None = None,
    image: str = CODEQL_SANDBOX_IMAGE,
) -> dict[str, list[WitnessEvidence]]:
    """Create and analyze a CodeQL database inside the hardened Docker sandbox.

    Candidate files are written to a temporary workspace and bind-mounted read-only
    at ``/work`` inside a network-disabled, read-only-rootfs container. The container
    runs ``codeql database create`` then ``codeql database analyze --format=sarif-latest``
    and emits SARIF on stdout for parsing. Missing Docker/CodeQL tooling raises
    :class:`CodeQLUnavailableError`; failed analysis or invalid SARIF raises
    :class:`CodeQLExecutionError`; neither is treated as a clean result.
    """
    if not files:
        return {}
    if timeout <= 0:
        raise ValueError("timeout must be > 0")
    safe_files = {_validate_relative_filename(name): code for name, code in files.items()}
    ql_lang = _codeql_language(language)
    execute = runner or _default_subprocess_runner
    cleanup_execute = cleanup_runner or execute
    container_name = _new_container_name("pramana-codeql")
    failure: CheckerDiagnosticError | None = None
    failure_cause: BaseException | None = None
    result: Any = None
    cleanup_info: dict[str, Any] | None = None
    command: list[str] = []

    with tempfile.TemporaryDirectory(prefix="pramana-codeql-") as tmp:
        workspace = Path(tmp) / "workspace"
        workspace.mkdir(parents=True, exist_ok=True)
        for relative_name, content in safe_files.items():
            destination = workspace / relative_name
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_text(content, encoding="utf-8")
        _make_workspace_readable(workspace.parent)

        command = build_codeql_docker_command(
            workspace,
            language=ql_lang,
            query_suite=query_suite,
            image=image,
            container_name=container_name,
        )
        try:
            try:
                result = execute(command, timeout=timeout)
            except FileNotFoundError as exc:
                failure = CodeQLUnavailableError(
                    f"Docker executable not found for CodeQL sandbox: {exc}",
                    diagnostic={
                        "kind": "codeql_unavailable",
                        "tool": "docker",
                        "message": f"Docker executable not found: {exc}",
                        "image": image,
                        "container_name": container_name,
                    },
                )
                failure_cause = exc
            except PermissionError as exc:
                failure = CodeQLUnavailableError(
                    f"Permission denied launching CodeQL sandbox: {exc}",
                    diagnostic={
                        "kind": "codeql_unavailable",
                        "tool": "docker",
                        "message": f"Permission denied running Docker: {exc}",
                        "image": image,
                        "container_name": container_name,
                    },
                )
                failure_cause = exc
            except subprocess.TimeoutExpired as exc:
                failure = CodeQLExecutionError(
                    f"CodeQL sandbox timed out after {timeout}s",
                    diagnostic={
                        "kind": "codeql_timeout",
                        "tool": "codeql",
                        "message": f"CodeQL timed out after {timeout}s",
                        "timeout_seconds": timeout,
                        "image": image,
                        "container_name": container_name,
                    },
                )
                failure_cause = exc
            except OSError as exc:
                failure = CodeQLUnavailableError(
                    f"Unable to launch CodeQL sandbox: {exc}",
                    diagnostic={
                        "kind": "codeql_unavailable",
                        "tool": "docker",
                        "message": f"Unable to launch Docker: {exc}",
                        "image": image,
                        "container_name": container_name,
                    },
                )
                failure_cause = exc
        finally:
            cleanup_info = _cleanup_docker_container(cleanup_execute, container_name)

    if failure is not None:
        failure.diagnostic["cleanup"] = cleanup_info
        raise failure from failure_cause

    returncode = int(getattr(result, "returncode", 1))
    stdout = _output_text(getattr(result, "stdout", ""))
    stderr = _output_text(getattr(result, "stderr", ""))
    cleanup_record = cleanup_info or {
        "container_name": container_name,
        "removed": False,
        "error": "cleanup was not executed",
    }

    if _looks_like_docker_unavailable(stderr) or (
        returncode in {125, 126, 127} and "docker" in stderr.lower()
    ):
        raise CodeQLUnavailableError(
            "CodeQL sandbox is unavailable",
            diagnostic={
                "kind": "codeql_unavailable",
                "tool": "docker",
                "message": "CodeQL sandbox image or Docker daemon is unavailable",
                "image": image,
                "container_name": container_name,
                "exit_code": returncode,
                "stdout": stdout[-2000:],
                "stderr": stderr[-2000:],
                "cleanup": cleanup_record,
            },
        )
    if not cleanup_record.get("removed"):
        raise _codeql_execution_error(
            "codeql_cleanup_failed",
            "CodeQL sandbox container could not be removed",
            timeout=timeout,
            image=image,
            container_name=container_name,
            cleanup=cleanup_record,
            returncode=returncode,
            stdout=stdout,
            stderr=stderr,
            command=command,
        )
    if returncode != 0:
        raise _codeql_execution_error(
            "codeql_failed",
            f"CodeQL sandbox command failed with exit code {returncode}",
            timeout=timeout,
            image=image,
            container_name=container_name,
            cleanup=cleanup_record,
            returncode=returncode,
            stdout=stdout,
            stderr=stderr,
            command=command,
        )

    try:
        sarif_data = json.loads(stdout)
    except json.JSONDecodeError as exc:
        raise _codeql_execution_error(
            "codeql_invalid_sarif",
            f"CodeQL produced unreadable SARIF: {exc}",
            timeout=timeout,
            image=image,
            container_name=container_name,
            cleanup=cleanup_record,
            returncode=returncode,
            stdout=stdout,
            stderr=stderr,
            command=command,
        ) from exc
    if not isinstance(sarif_data, dict):
        raise _codeql_execution_error(
            "codeql_invalid_sarif",
            "CodeQL SARIF root is not a JSON object",
            timeout=timeout,
            image=image,
            container_name=container_name,
            cleanup=cleanup_record,
            returncode=returncode,
            stdout=stdout,
            stderr=stderr,
            command=command,
        )
    if not isinstance(sarif_data.get("runs"), list):
        raise _codeql_execution_error(
            "codeql_invalid_sarif",
            "CodeQL SARIF object has no runs list",
            timeout=timeout,
            image=image,
            container_name=container_name,
            cleanup=cleanup_record,
            returncode=returncode,
            stdout=stdout,
            stderr=stderr,
            command=command,
        )
    # Collect environment metadata for reproducibility
    # safe_files is a dict mapping filenames to code
    first_file = next(iter(safe_files)) if safe_files else "target.py"
    workspace_root = Path(first_file).parent

    env_metadata = build_environment_metadata(workspace_root)
    manifest_issues = validate_manifests(workspace_root)

    findings_by_file = {}
    for name in safe_files:
        findings = parse_sarif_findings(sarif_data, name)
        # Add environment metadata to each finding
        for finding in findings:
            finding.payload["environment"] = env_metadata
            finding.payload["manifest_issues"] = manifest_issues
        findings_by_file[name] = findings

    return findings_by_file


def check_codeql(
    candidate_code: str,
    *,
    filename: str = "target.py",
    language: str | None = None,
    timeout: float = 600.0,
    runner: SubprocessRunner | None = None,
) -> WitnessEvidence | None:
    """Run the Tier-2 CodeQL check for one candidate file in the Docker sandbox."""
    if not candidate_code or not candidate_code.strip():
        return None
    normalized_filename = _validate_relative_filename(filename)
    ql_lang = _infer_codeql_language(normalized_filename, language)
    results = run_codeql_batch(
        {normalized_filename: candidate_code},
        language=ql_lang,
        timeout=timeout,
        runner=runner,
    )
    findings = results.get(normalized_filename, [])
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
    diagnostics: Sequence[tuple[str, int, Mapping[str, Any]]],
) -> TrialOutcome:
    witness_type, deterministic_tier, diagnostic = diagnostics[0]
    payload = dict(diagnostic)
    related = [
        {
            "witness_type": related_type,
            "deterministic_tier": related_tier,
            "diagnostic": dict(related_diagnostic),
        }
        for related_type, related_tier, related_diagnostic in diagnostics[1:]
    ]
    if related:
        payload["related_diagnostics"] = related
    return TrialOutcome(
        trial_index=trial_index,
        seed=seed,
        verdict=Verdict.HUMAN_REVIEW_REQUIRED,
        witness=WitnessEvidence(
            witness_type=witness_type,
            deterministic_tier=deterministic_tier,
            payload=payload,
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
    """Run Tier 0 -> Tier 1 -> Tier 2 in priority order.

    A proven witness from any tier yields ``FALSIFIED``. If no witness is proven and
    any applicable checker was unavailable or inconclusive, the trial abstains as
    ``HUMAN_REVIEW_REQUIRED`` with structured diagnostics; ``VERIFIED`` is returned
    only when every applicable checker actually completed cleanly.
    """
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

    diagnostics: list[tuple[str, int, Mapping[str, Any]]] = []

    # Tier 0: slopsquatting (PyPI / npm).
    try:
        evidence, registry_diagnostics = _check_slopsquatting(
            slop_source,
            language=language,
            client=resolved_registry_client,
            cache_path=resolved_cache_path,
            now=resolved_now,
        )
    except Exception as exc:  # never a falsification; surface for human review
        evidence = None
        registry_diagnostics = [
            {
                "kind": "registry_check_error",
                "tool": "registry",
                "message": f"Tier-0 registry check failed: {type(exc).__name__}: {exc}",
                "error": f"{type(exc).__name__}: {exc}",
            }
        ]
    if evidence is not None:
        return TrialOutcome(
            trial_index=trial_index,
            seed=seed,
            verdict=Verdict.FALSIFIED,
            witness=evidence,
        )
    for diagnostic in registry_diagnostics:
        diagnostics.append(("SLOPSQUATTING_DIAGNOSTIC", 0, diagnostic))

    if not explicit_code:
        diagnostics.append(
            (
                "CANDIDATE_CODE_DIAGNOSTIC",
                0,
                {
                    "kind": "missing_candidate_code",
                    "tool": "code_witness",
                    "message": (
                        "No explicit candidate code was provided; human review "
                        "is required before verification"
                    ),
                    "expected_keys": [
                        "candidate_code",
                        "code",
                        "response",
                        "model_output",
                    ],
                },
            )
        )
        return _diagnostic_outcome(
            trial_index=trial_index,
            seed=seed,
            diagnostics=diagnostics,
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
            witness_type = (
                "SANDBOX_DIAGNOSTIC"
                if isinstance(exc, (SandboxUnavailableError, SandboxTimeoutError))
                else "PBT_DIAGNOSTIC"
            )
            diagnostics.append((witness_type, 1, exc.diagnostic))
            evidence = None
        if evidence is not None:
            return TrialOutcome(
                trial_index=trial_index,
                seed=seed,
                verdict=Verdict.FALSIFIED,
                witness=evidence,
            )

    # Tier 2: CodeQL SARIF analysis inside the hardened sandbox.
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
        codeql_diagnostic: dict[str, Any] | None = None
        try:
            safe_filename = _validate_relative_filename(filename)
        except ValueError as exc:
            codeql_diagnostic = {
                "kind": "codeql_invalid_input",
                "tool": "codeql",
                "field": "filename",
                "message": str(exc),
                "filename": filename,
                "language": language,
            }
        else:
            try:
                safe_language = _infer_codeql_language(safe_filename, language)
            except ValueError as exc:
                codeql_diagnostic = {
                    "kind": "codeql_invalid_input",
                    "tool": "codeql",
                    "field": "language",
                    "message": str(exc),
                    "filename": safe_filename,
                    "language": language,
                }
        if codeql_diagnostic is not None:
            diagnostics.append(("CODEQL_DIAGNOSTIC", 2, codeql_diagnostic))
            evidence = None
        else:
            try:
                evidence = check_codeql(
                    explicit_code,
                    filename=safe_filename,
                    language=safe_language,
                    runner=resolved_codeql_runner,
                )
            except CheckerDiagnosticError as exc:
                diagnostics.append(("CODEQL_DIAGNOSTIC", 2, exc.diagnostic))
                evidence = None
        if evidence is not None:
            return TrialOutcome(
                trial_index=trial_index,
                seed=seed,
                verdict=Verdict.FALSIFIED,
                witness=evidence,
            )

    # Tier 3: Differential verification against reference implementation.
    reference_code = task.get("reference_code")
    if reference_code and isinstance(reference_code, str) and reference_code.strip():
        diff_evidence = _check_differential_verification(
            task=task,
            explicit_code=explicit_code,
            language=language,
            resolved_timeout=resolved_timeout,
            subprocess_runner=resolved_pbt_runner,
            now=resolved_now,
        )
        if diff_evidence is not None:
            if diff_evidence.witness_type == "DIFFERENTIAL_VERIFICATION":
                return TrialOutcome(
                    trial_index=trial_index,
                    seed=seed,
                    verdict=Verdict.FALSIFIED,
                    witness=diff_evidence,
                )
            # Diagnostic evidence from differential verification
            diagnostics.append(("DIFFERENTIAL_DIAGNOSTIC", 3, diff_evidence.payload))

    if diagnostics:
        return _diagnostic_outcome(
            trial_index=trial_index,
            seed=seed,
            diagnostics=diagnostics,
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
