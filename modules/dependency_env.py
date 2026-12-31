"""Dependency and Environment Reproducibility for Code Witness.

This module handles:
- Dependency manifest detection (requirements.txt, pyproject.toml,
  poetry.lock, Pipfile.lock, package.json, package-lock.json)
- Lockfile detection and parsing
- Runtime version recording (Python, Node.js, key tools)
- Dependency version recording
- Environment metadata for reproducibility
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
import tomllib
from pathlib import Path
from typing import Any

# Try to import tomli for Python < 3.11
try:
    import tomllib
except ImportError:
    import tomli as tomllib  # type: ignore[no-redef]

# No arbitrary network imports - this module must work offline


class ManifestType:
    """Supported dependency manifest types."""
    PY_REQUIREMENTS_TXT = "requirements.txt"
    PY_PYPROJECT_TOML = "pyproject.toml"
    PY_POETRY_LOCK = "poetry.lock"
    PY_PIPFILE = "Pipfile"
    PY_PIPFILE_LOCK = "Pipfile.lock"
    JS_PACKAGE_JSON = "package.json"
    JS_PACKAGE_LOCK_JSON = "package-lock.json"
    JS_YARN_LOCK = "yarn.lock"
    JS_PNPM_LOCK = "pnpm-lock.yaml"


class ManifestDetector:
    """Detects and parses dependency manifests in a workspace."""

    # Ordered by preference for Python projects
    PYTHON_MANIFESTS = [
        (ManifestType.PY_POETRY_LOCK, "poetry"),
        (ManifestType.PY_PIPFILE_LOCK, "pipenv"),
        (ManifestType.PY_PYPROJECT_TOML, "pyproject"),
        (ManifestType.PY_PIPFILE, "pipenv"),
        (ManifestType.PY_REQUIREMENTS_TXT, "pip"),
    ]

    # Ordered by preference for JavaScript/TypeScript projects
    JS_MANIFESTS = [
        (ManifestType.JS_PACKAGE_LOCK_JSON, "npm"),
        (ManifestType.JS_YARN_LOCK, "yarn"),
        (ManifestType.JS_PNPM_LOCK, "pnpm"),
        (ManifestType.JS_PACKAGE_JSON, "npm"),
    ]

    def __init__(self, workspace_root: Path):
        self.workspace_root = Path(workspace_root)

    def detect_python_manifests(self) -> list[tuple[str, str]]:
        """Detect Python manifests in workspace, returns [(manifest_type, manager)]."""
        found = []
        for manifest_type, manager in self.PYTHON_MANIFESTS:
            path = self.workspace_root / manifest_type
            if path.exists() and path.is_file():
                found.append((manifest_type, manager))
        return found

    def detect_js_manifests(self) -> list[tuple[str, str]]:
        """Detect JS/TS manifests in workspace, returns [(manifest_type, manager)]."""
        found = []
        for manifest_type, manager in self.JS_MANIFESTS:
            path = self.workspace_root / manifest_type
            if path.exists() and path.is_file():
                found.append((manifest_type, manager))
        return found

    def detect_all_manifests(self) -> dict[str, list[tuple[str, str]]]:
        """Detect all manifests, categorized by language."""
        return {
            "python": self.detect_python_manifests(),
            "javascript": self.detect_js_manifests(),
        }

    def get_primary_manifest(self, language: str) -> tuple[str, str] | None:
        """Get the highest-priority manifest for a language."""
        manifests = self.detect_all_manifests().get(language, [])
        return manifests[0] if manifests else None


def parse_requirements_txt(path: Path) -> list[dict[str, str]]:
    """Parse requirements.txt into list of {name, version, extras, marker}."""
    deps = []
    content = path.read_text(encoding="utf-8")
    for line in content.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or line.startswith("-"):
            continue
        # Handle editable installs (-e)
        if line.startswith("-e "):
            line = line[3:].strip()
        # Parse name[extras]==version;marker
        # Simple regex for common cases
        pattern = r"^([A-Za-z0-9_.-]+)(\[[^\]]+\])?\s*([=!<>~]=?)\s*([^;#\s]+)?(?:;([^#\s]+))?"
        match = re.match(pattern, line)
        if match:
            name, extras, op, version, marker = match.groups()
            deps.append({
                "name": name.lower(),
                "version_spec": f"{op}{version}" if version else "",
                "extras": extras.strip("[]") if extras else "",
                "marker": marker.strip() if marker else "",
            })
        else:
            # Fallback for complex lines
            ops = ["==", ">=", "<=", "~=", "!="]
            name = line
            for op in ops:
                name = name.split(op)[0]
            name = name.strip()
            deps.append({
                "name": name.lower(),
                "version_spec": "",
                "extras": "",
                "marker": "",
            })
    return deps


def parse_pyproject_toml(path: Path) -> dict[str, Any]:
    """Parse pyproject.toml for dependencies."""
    content = path.read_text(encoding="utf-8")
    data = tomllib.loads(content)
    result = {"dependencies": [], "optional_dependencies": {}}

    # PEP 621 dependencies
    project = data.get("project", {})
    for dep in project.get("dependencies", []):
        result["dependencies"].append(_parse_dep_string(dep))

    for extra_name, extra_deps in project.get("optional-dependencies", {}).items():
        result["optional_dependencies"][extra_name] = [_parse_dep_string(d) for d in extra_deps]

    # Poetry dependencies
    tool_poetry = data.get("tool", {}).get("poetry", {})
    for dep_name, dep_spec in tool_poetry.get("dependencies", {}).items():
        if dep_name != "python":
            result["dependencies"].append({"name": dep_name, "spec": dep_spec})

    for group_name, group_deps in tool_poetry.get("group", {}).items():
        for dep_name, dep_spec in group_deps.get("dependencies", {}).items():
            key = f"poetry:{group_name}"
            if key not in result["optional_dependencies"]:
                result["optional_dependencies"][key] = []
            result["optional_dependencies"][key].append({"name": dep_name, "spec": dep_spec})

    # Pipenv dependencies
    tool_pipenv = data.get("tool", {}).get("pipenv", {})
    for dep_name, dep_spec in tool_pipenv.get("dependencies", {}).items():
        result["dependencies"].append({"name": dep_name, "spec": dep_spec})

    return result


def _parse_dep_string(dep: str) -> dict[str, str]:
    """Parse a dependency string like 'requests>=2.28' or 'numpy'."""
    match = re.match(r"^([A-Za-z0-9_.-]+)(\s*[=!<>~]=?\s*[^;#\s]+)?(?:;([^#\s]+))?", dep)
    if match:
        name, version, marker = match.groups()
        return {
            "name": name.strip().lower(),
            "version_spec": version.strip() if version else "",
            "marker": marker.strip() if marker else "",
        }
    return {"name": dep.strip().lower(), "version_spec": "", "marker": ""}


def parse_poetry_lock(path: Path) -> list[dict[str, str]]:
    """Parse poetry.lock for exact versions."""
    content = path.read_text(encoding="utf-8")
    data = tomllib.loads(content)
    deps = []
    for pkg in data.get("package", []):
        deps.append({
            "name": pkg.get("name", "").lower(),
            "version": pkg.get("version", ""),
            "description": pkg.get("description", ""),
            "category": pkg.get("category", ""),
            "optional": pkg.get("optional", False),
        })
    return deps


def parse_pipfile_lock(path: Path) -> dict[str, list[dict[str, str]]]:
    """Parse Pipfile.lock for exact versions."""
    content = path.read_text(encoding="utf-8")
    data = json.loads(content)
    result = {"default": [], "develop": []}
    for section in ["default", "develop"]:
        for name, info in data.get(section, {}).items():
            dep = {"name": name.lower()}
            if "version" in info:
                dep["version"] = info["version"].removeprefix("==")
            if "ref" in info:
                dep["ref"] = info["ref"]
            if "hashes" in info:
                dep["hashes"] = info["hashes"]
            result[section].append(dep)
    return result


def parse_package_json(path: Path) -> dict[str, Any]:
    """Parse package.json for dependencies."""
    content = path.read_text(encoding="utf-8")
    data = json.loads(content)
    return {
        "name": data.get("name"),
        "version": data.get("version"),
        "dependencies": {k: v for k, v in data.get("dependencies", {}).items()},
        "devDependencies": {k: v for k, v in data.get("devDependencies", {}).items()},
        "optionalDependencies": {k: v for k, v in data.get("optionalDependencies", {}).items()},
        "engines": data.get("engines", {}),
    }


def parse_package_lock_json(path: Path) -> dict[str, Any]:
    """Parse package-lock.json for exact versions."""
    content = path.read_text(encoding="utf-8")
    data = json.loads(content)
    deps = {}
    for name, info in data.get("dependencies", {}).items():
        deps[name] = {
            "version": info.get("version", ""),
            "resolved": info.get("resolved", ""),
            "integrity": info.get("integrity", ""),
        }
    return {"lockfileVersion": data.get("lockfileVersion"), "dependencies": deps}


def parse_yarn_lock(path: Path) -> list[dict[str, str]]:
    """Parse yarn.lock for exact versions (basic parsing)."""
    content = path.read_text(encoding="utf-8")
    deps = []
    # Very basic yarn.lock parsing - just extract name@version patterns
    for match in re.finditer(r'^"([^"]+)"\s*:', content, re.MULTILINE):
        dep_str = match.group(1)
        # Parse name@version
        parts = dep_str.split("@")
        if len(parts) >= 2:
            name = parts[0]
            version = parts[-1]
            deps.append({"name": name, "version": version})
    return deps


def get_python_version() -> str:
    """Get the Python version as major.minor.patch."""
    return f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"


def get_python_implementation() -> str:
    """Get the Python implementation (CPython, PyPy, etc.)."""
    return sys.implementation.name


def get_platform_info() -> dict[str, str]:
    """Get platform information."""
    import platform
    return {
        "system": platform.system(),
        "release": platform.release(),
        "version": platform.version(),
        "machine": platform.machine(),
        "processor": platform.processor(),
    }


def get_runtime_versions() -> dict[str, str]:
    """Get versions of key runtimes and tools."""
    versions = {
        "python": get_python_version(),
        "python_implementation": get_python_implementation(),
    }

    # Try to get Node.js version
    try:
        result = subprocess.run(
            ["node", "--version"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        if result.returncode == 0:
            versions["node"] = result.stdout.strip()
    except (FileNotFoundError, subprocess.TimeoutExpired):
        pass

    # Try to get npm version
    try:
        result = subprocess.run(
            ["npm", "--version"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        if result.returncode == 0:
            versions["npm"] = result.stdout.strip()
    except (FileNotFoundError, subprocess.TimeoutExpired):
        pass

    # Try to get pip version
    try:
        result = subprocess.run(
            [sys.executable, "-m", "pip", "--version"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        if result.returncode == 0:
            # Output like "pip 24.0 from /path/to/pip (python 3.11)"
            match = re.search(r"pip\s+(\S+)", result.stdout)
            if match:
                versions["pip"] = match.group(1)
    except (FileNotFoundError, subprocess.TimeoutExpired):
        pass

    return versions


def collect_dependency_metadata(workspace_root: Path) -> dict[str, Any]:
    """Collect all dependency and environment metadata for a workspace."""
    detector = ManifestDetector(workspace_root)
    manifests = detector.detect_all_manifests()

    metadata = {
        "manifests_detected": {
            "python": [m[0] for m in manifests.get("python", [])],
            "javascript": [m[0] for m in manifests.get("javascript", [])],
        },
        "primary_manifests": {},
        "dependencies": {},
        "lockfile_dependencies": {},
    }

    # Parse primary Python manifest
    py_primary = detector.get_primary_manifest("python")
    if py_primary:
        manifest_type, manager = py_primary
        metadata["primary_manifests"]["python"] = {"type": manifest_type, "manager": manager}

        path = workspace_root / manifest_type
        if manifest_type == ManifestType.PY_REQUIREMENTS_TXT:
            metadata["dependencies"]["python"] = parse_requirements_txt(path)
        elif manifest_type == ManifestType.PY_PYPROJECT_TOML:
            metadata["dependencies"]["python"] = parse_pyproject_toml(path)
        elif manifest_type == ManifestType.PY_POETRY_LOCK:
            metadata["lockfile_dependencies"]["python"] = parse_poetry_lock(path)
        elif manifest_type == ManifestType.PY_PIPFILE_LOCK:
            metadata["lockfile_dependencies"]["python"] = parse_pipfile_lock(path)

    # Parse primary JS manifest
    js_primary = detector.get_primary_manifest("javascript")
    if js_primary:
        manifest_type, manager = js_primary
        metadata["primary_manifests"]["javascript"] = {"type": manifest_type, "manager": manager}

        path = workspace_root / manifest_type
        if manifest_type == ManifestType.JS_PACKAGE_JSON:
            metadata["dependencies"]["javascript"] = parse_package_json(path)
        elif manifest_type == ManifestType.JS_PACKAGE_LOCK_JSON:
            metadata["lockfile_dependencies"]["javascript"] = parse_package_lock_json(path)
        elif manifest_type == ManifestType.JS_YARN_LOCK:
            metadata["lockfile_dependencies"]["javascript"] = parse_yarn_lock(path)

    return metadata


def build_environment_metadata(workspace_root: Path) -> dict[str, Any]:
    """Build complete environment metadata for reproducibility."""
    return {
        "runtime_versions": get_runtime_versions(),
        "platform": get_platform_info(),
        "dependency_metadata": collect_dependency_metadata(workspace_root),
        "python_path": sys.executable,
        "cwd": str(Path.cwd()),
    }


def validate_manifests(workspace_root: Path) -> list[dict[str, str]]:
    """Validate manifests for common issues. Returns list of issues."""
    issues = []
    detector = ManifestDetector(workspace_root)
    manifests = detector.detect_all_manifests()

    # Check for conflicting Python managers
    py_managers = set(m[1] for m in manifests.get("python", []))
    if len(py_managers) > 1:
        issues.append({
            "severity": "warning",
            "code": "CONFLICTING_PYTHON_MANAGERS",
            "message": f"Multiple Python dependency managers detected: {', '.join(py_managers)}",
        })

    # Check for conflicting JS managers
    js_managers = set(m[1] for m in manifests.get("javascript", []))
    if len(js_managers) > 1:
        issues.append({
            "severity": "warning",
            "code": "CONFLICTING_JS_MANAGERS",
            "message": (
                f"Multiple JavaScript dependency managers detected: "
                f"{', '.join(js_managers)}"
            ),
        })

    # Check for missing lockfiles when manifest exists
    py_manifests = [m[0] for m in manifests.get("python", [])]
    if ManifestType.PY_PYPROJECT_TOML in py_manifests:
        has_lockfile = (
            ManifestType.PY_POETRY_LOCK in py_manifests
            or ManifestType.PY_PIPFILE_LOCK in py_manifests
            or ManifestType.PY_REQUIREMENTS_TXT in py_manifests
        )
        if not has_lockfile:
            issues.append({
                "severity": "info",
                "code": "MISSING_LOCKFILE",
                "message": (
                    "pyproject.toml found but no lockfile "
                    "(poetry.lock, Pipfile.lock, or requirements.txt)"
                ),
            })

    js_manifests = [m[0] for m in manifests.get("javascript", [])]
    if ManifestType.JS_PACKAGE_JSON in js_manifests:
        has_js_lockfile = (
            ManifestType.JS_PACKAGE_LOCK_JSON in js_manifests
            or ManifestType.JS_YARN_LOCK in js_manifests
            or ManifestType.JS_PNPM_LOCK in js_manifests
        )
        if not has_js_lockfile:
            issues.append({
                "severity": "info",
                "code": "MISSING_LOCKFILE",
                "message": (
                    "package.json found but no lockfile "
                    "(package-lock.json, yarn.lock, or pnpm-lock.yaml)"
                ),
            })

    return issues


__all__ = [
    "ManifestType",
    "ManifestDetector",
    "parse_requirements_txt",
    "parse_pyproject_toml",
    "parse_poetry_lock",
    "parse_pipfile_lock",
    "parse_package_json",
    "parse_package_lock_json",
    "parse_yarn_lock",
    "get_python_version",
    "get_python_implementation",
    "get_platform_info",
    "get_runtime_versions",
    "collect_dependency_metadata",
    "build_environment_metadata",
    "validate_manifests",
    "ManifestType",
]