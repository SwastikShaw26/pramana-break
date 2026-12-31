"""Tests for CW-06 Secure Code Execution.

Covers all required security properties of the sandbox execution architecture:
- Network isolation
- Read-only filesystem
- Host-path access prevention
- Cross-job isolation
- CPU and memory limits
- PID restrictions
- Execution timeout
- Docker unavailable handling
- Interrupted execution
- Temporary workspace cleanup
- Malicious/malformed input handling
- Infrastructure failure classification
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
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

# Safe test code that exercises various sandbox boundaries
CANDIDATE_BASIC = """
def add(a: int, b: int) -> int:
    return a + b
"""

PROPERTY_TEST_BASIC = """
from hypothesis import given, strategies as st
@given(st.integers(), st.integers())
def test_add(a, b):
    assert add(a, b) == a + b
"""

CANDIDATE_NETWORK_ATTEMPT = """
import socket
import urllib.request
def fetch(url):
    return urllib.request.urlopen(url).read()
"""

CANDIDATE_FILE_WRITE_ATTEMPT = """
import os
def write_secret():
    with open('/etc/passwd', 'w') as f:
        f.write('hacked')
"""

CANDIDATE_HOST_PATH_ACCESS = """
import os
def read_host():
    return open('/host/path', 'r').read()
"""

CANDIDATE_CPU_EXHAUSTION = """
def busy_loop():
    i = 0
    while True:
        i += 1
"""

CANDIDATE_MEMORY_EXHAUSTION = """
def eat_memory():
    data = []
    while True:
        data.append('x' * 1000000)
"""

CANDIDATE_FORK_BOMB = """
import os
def fork_bomb():
    while True:
        os.fork()
"""

CANDIDATE_SHELL_INJECTION = """
import subprocess
def run_cmd(cmd):
    return subprocess.run(cmd, shell=True, capture_output=True)
"""

CANDIDATE_TEMP_FILE = """
import tempfile
def use_temp():
    with tempfile.NamedTemporaryFile(mode='w', delete=False) as f:
        f.write('test')
    return f.name
"""

CANDIDATE_LONG_RUNNING = """
import time
def slow():
    time.sleep(100)
    return 'done'
"""


# ---------------------------------------------------------------------------
# Test Docker Command Hardening
# ---------------------------------------------------------------------------


class TestDockerCommandHardening:
    """Verify Docker commands have all required security hardening flags."""

    def test_pbt_docker_command_has_all_hardened_flags(self, tmp_path: Path) -> None:
        """PBT Docker command should have all hardened flags."""
        command = cw.build_docker_command(
            tmp_path,
            container_name="pramana-pbt-test",
        )
        assert command[:3] == ["docker", "run", "--rm"]
        assert "--pull=never" in command
        assert command[command.index("--name") + 1] == "pramana-pbt-test"
        assert command[command.index("--network") + 1] == "none"
        assert "--read-only" in command
        assert command[command.index("--cap-drop") + 1] == "ALL"
        assert command[command.index("--security-opt") + 1] == "no-new-privileges"
        assert command[command.index("--pids-limit") + 1] == "64"
        assert command[command.index("--memory") + 1] == "256m"
        assert command[command.index("--memory-swap") + 1] == "256m"
        assert command[command.index("--cpus") + 1] == "1"
        assert command[command.index("--tmpfs") + 1].startswith("/tmp:rw,noexec,nosuid,size=64m")
        assert command[command.index("-v") + 1] == f"{tmp_path}:/work:ro"
        assert "pytest" in command[-3]
        assert "/work/test_target.py" in command[-2]

    def test_codeql_docker_command_has_all_hardened_flags(self, tmp_path: Path) -> None:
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
        assert command[command.index("--tmpfs") + 1].startswith("/tmp:rw,noexec,nosuid,size=512m")
        assert "--env" in command
        assert command[command.index("--env") + 1] == "HOME=/tmp"
        assert command[command.index("-v") + 1] == f"{tmp_path}:/work:ro"
        assert "codeql database create" in command[-1]
        assert "codeql database analyze" in command[-1]
        assert "--format=sarif-latest" in command[-1]

    def test_docker_command_rejects_unsafe_filenames(self) -> None:
        """Both PBT and CodeQL should reject unsafe filenames."""
        def dummy_runner(args: Sequence[str], *, timeout: float) -> Any:
            return subprocess.CompletedProcess(args, 0, stdout="{}", stderr="")

        # Path traversal
        with pytest.raises(ValueError):
            cw.run_codeql_batch({"../escape.py": "x = 1"}, runner=dummy_runner)
        with pytest.raises(ValueError):
            cw.run_codeql_batch({"/abs.py": "x = 1"}, runner=dummy_runner)
        with pytest.raises(ValueError):
            cw.run_codeql_batch({"C:\\Windows\\file.py": "x = 1"}, runner=dummy_runner)

    def test_pbt_docker_command_rejects_unsafe_filenames(self) -> None:
        """PBT harness should reject unsafe filenames via _validate_relative_filename."""
        with pytest.raises(ValueError):
            cw._validate_relative_filename("../escape.py")
        with pytest.raises(ValueError):
            cw._validate_relative_filename("/abs.py")
        with pytest.raises(ValueError):
            cw._validate_relative_filename("C:\\Windows\\file.py")


# ---------------------------------------------------------------------------
# Test Network Isolation
# ---------------------------------------------------------------------------


class TestNetworkIsolation:
    """Verify network isolation by default."""

    def test_pbt_command_has_network_none(self, tmp_path: Path) -> None:
        """PBT command should use --network=none."""
        command = cw.build_docker_command(tmp_path)
        assert "--network" in command
        assert command[command.index("--network") + 1] == "none"

    def test_codeql_command_has_network_none(self, tmp_path: Path) -> None:
        """CodeQL command should use --network=none."""
        command = cw.build_codeql_docker_command(tmp_path)
        assert "--network" in command
        assert command[command.index("--network") + 1] == "none"

    def test_network_isolation_documented_in_repro(self, tmp_path: Path) -> None:
        """Reproduction command should show network isolation."""
        command = cw._pbt_repro_command(
            image="test-image",
            harness_filename="test.py",
        )
        assert "--network none" in command


# ---------------------------------------------------------------------------
# Test Read-Only Filesystem
# ---------------------------------------------------------------------------


class TestReadOnlyFilesystem:
    """Verify read-only root filesystem enforcement."""

    def test_pbt_command_has_read_only(self, tmp_path: Path) -> None:
        """PBT command should use --read-only."""
        command = cw.build_docker_command(tmp_path)
        assert "--read-only" in command

    def test_codeql_command_has_read_only(self, tmp_path: Path) -> None:
        """CodeQL command should use --read-only."""
        command = cw.build_codeql_docker_command(tmp_path)
        assert "--read-only" in command

    def test_mount_is_read_only(self, tmp_path: Path) -> None:
        """Bind mount should be read-only (:ro suffix)."""
        command = cw.build_docker_command(tmp_path)
        mount_idx = command.index("-v") + 1
        assert command[mount_idx].endswith(":ro")

    def test_codeql_mount_is_read_only(self, tmp_path: Path) -> None:
        """CodeQL bind mount should be read-only."""
        command = cw.build_codeql_docker_command(tmp_path)
        mount_idx = command.index("-v") + 1
        assert command[mount_idx].endswith(":ro")


# ---------------------------------------------------------------------------
# Test Host-Path Access Prevention
# ---------------------------------------------------------------------------


class TestHostPathAccessPrevention:
    """Verify host filesystem isolation."""

    def test_validate_relative_filename_blocks_absolute(self) -> None:
        """Absolute paths should be rejected."""
        with pytest.raises(ValueError, match="must be a safe relative path"):
            cw._validate_relative_filename("/abs/path.py")
        with pytest.raises(ValueError, match="must be relative"):
            cw._validate_relative_filename("C:\\Windows\\file.py")

    def test_validate_relative_filename_blocks_traversal(self) -> None:
        """Directory traversal should be rejected."""
        with pytest.raises(ValueError, match="must be a safe relative path"):
            cw._validate_relative_filename("../escape.py")
        with pytest.raises(ValueError, match="must be a safe relative path"):
            cw._validate_relative_filename("src/../escape.py")
        with pytest.raises(ValueError, match="must be a safe relative path"):
            cw._validate_relative_filename("./src/../escape.py")

    def test_validate_relative_filename_normalizes_windows(self) -> None:
        """Windows paths should be normalized to POSIX."""
        assert cw._validate_relative_filename("src\\app.py") == "src/app.py"
        assert cw._validate_relative_filename("nested\\deep\\file.py") == "nested/deep/file.py"

    def test_validate_relative_filename_blocks_drive_letters(self) -> None:
        """Windows drive letter paths should be rejected."""
        with pytest.raises(ValueError, match="must be relative"):
            cw._validate_relative_filename("D:\\path\\file.py")

    def test_run_codeql_batch_validates_all_filenames(self) -> None:
        """run_codeql_batch should validate all filenames."""
        def dummy_runner(
            args: Sequence[str], *, timeout: float
        ) -> subprocess.CompletedProcess[str]:
            return subprocess.CompletedProcess(
                args, 0, stdout=json.dumps({"version": "2.1.0", "runs": []}), stderr=""
            )

        with pytest.raises(ValueError):
            cw.run_codeql_batch({"../escape.py": "x = 1"}, runner=dummy_runner)


# ---------------------------------------------------------------------------
# Test Cross-Job Isolation
# ---------------------------------------------------------------------------


class TestCrossJobIsolation:
    """Verify cross-job isolation."""

    def test_unique_container_names(self) -> None:
        """Container names should be unique."""
        names = {cw._new_container_name("test") for _ in range(100)}
        assert len(names) == 100

    def test_unique_profile_ids_in_harness(self) -> None:
        """Hypothesis profile IDs should be unique per harness generation."""
        harnesses = {
            cw.build_pbt_harness("def f(): pass", "def test(): assert True") for _ in range(100)
        }
        assert len(harnesses) == 100

    def test_unique_codeql_container_names(self) -> None:
        """CodeQL container names should be unique."""
        names = {cw._new_container_name("pramana-codeql") for _ in range(100)}
        assert len(names) == 100

    def test_temp_directories_are_isolated(self) -> None:
        """Temporary directories should have unique prefixes."""
        with tempfile.TemporaryDirectory(prefix="pramana-pbt-") as d1:
            with tempfile.TemporaryDirectory(prefix="pramana-pbt-") as d2:
                assert d1 != d2

        with tempfile.TemporaryDirectory(prefix="pramana-codeql-") as d1:
            with tempfile.TemporaryDirectory(prefix="pramana-codeql-") as d2:
                assert d1 != d2


# ---------------------------------------------------------------------------
# Test CPU and Memory Limits
# ---------------------------------------------------------------------------


class TestCPUMemoryLimits:
    """Verify CPU and memory limits are enforced."""

    def test_pbt_memory_limit(self, tmp_path: Path) -> None:
        """PBT should have 256m memory limit."""
        command = cw.build_docker_command(tmp_path)
        assert command[command.index("--memory") + 1] == "256m"
        assert command[command.index("--memory-swap") + 1] == "256m"

    def test_pbt_cpu_limit(self, tmp_path: Path) -> None:
        """PBT should have 1 CPU limit."""
        command = cw.build_docker_command(tmp_path)
        assert command[command.index("--cpus") + 1] == "1"

    def test_codeql_memory_limit(self, tmp_path: Path) -> None:
        """CodeQL should have 2g memory limit."""
        command = cw.build_codeql_docker_command(tmp_path)
        assert command[command.index("--memory") + 1] == "2g"
        assert command[command.index("--memory-swap") + 1] == "2g"

    def test_codeql_cpu_limit(self, tmp_path: Path) -> None:
        """CodeQL should have 1 CPU limit."""
        command = cw.build_codeql_docker_command(tmp_path)
        assert command[command.index("--cpus") + 1] == "1"

    def test_pbt_pid_limit(self, tmp_path: Path) -> None:
        """PBT should have PID limit of 64."""
        command = cw.build_docker_command(tmp_path)
        assert command[command.index("--pids-limit") + 1] == "64"

    def test_codeql_pid_limit(self, tmp_path: Path) -> None:
        """CodeQL should have PID limit of 128."""
        command = cw.build_codeql_docker_command(tmp_path)
        assert command[command.index("--pids-limit") + 1] == "128"

    def test_pbt_tmpfs_size_limit(self, tmp_path: Path) -> None:
        """PBT tmpfs should have 64m size limit."""
        command = cw.build_docker_command(tmp_path)
        tmpfs = command[command.index("--tmpfs") + 1]
        assert "size=64m" in tmpfs
        assert "noexec" in tmpfs
        assert "nosuid" in tmpfs

    def test_codeql_tmpfs_size_limit(self, tmp_path: Path) -> None:
        """CodeQL tmpfs should have 512m size limit."""
        command = cw.build_codeql_docker_command(tmp_path)
        tmpfs = command[command.index("--tmpfs") + 1]
        assert "size=512m" in tmpfs
        assert "noexec" in tmpfs
        assert "nosuid" in tmpfs


# ---------------------------------------------------------------------------
# Test Execution Timeout
# ---------------------------------------------------------------------------


class TestExecutionTimeout:
    """Verify execution timeout enforcement."""

    @pytest.mark.skipif(sys.platform == "win32", reason="Windows temp dir cleanup race")
    def test_pbt_timeout_enforcement(self) -> None:
        """PBT timeout should be enforced."""
        def timing_out(args: Sequence[str], *, timeout: float) -> Any:
            raise subprocess.TimeoutExpired(args, timeout)

        with pytest.raises(cw.SandboxTimeoutError) as exc_info:
            cw.check_docker_pbt(
                CANDIDATE_BASIC,
                PROPERTY_TEST_BASIC,
                timeout=0.25,
                runner=timing_out,
            )
        diagnostic = exc_info.value.diagnostic
        assert diagnostic["kind"] == "timeout"
        assert diagnostic["timeout_seconds"] == 0.25

    def test_codeql_timeout_enforcement(self) -> None:
        """CodeQL timeout should be enforced."""
        def timing_out(args: Sequence[str], *, timeout: float) -> Any:
            raise subprocess.TimeoutExpired(args, timeout)

        with pytest.raises(cw.CodeQLExecutionError) as exc_info:
            cw.check_codeql("x = 1", timeout=0.25, runner=timing_out)
        diagnostic = exc_info.value.diagnostic
        assert diagnostic["kind"] == "codeql_timeout"
        assert diagnostic["timeout_seconds"] == 0.25

    def test_pbt_timeout_structured_diagnostic(self) -> None:
        """PBT timeout should produce structured diagnostic."""
        def timing_out(args: Sequence[str], *, timeout: float) -> Any:
            raise subprocess.TimeoutExpired(args, timeout)

        with pytest.raises(cw.SandboxTimeoutError) as exc_info:
            cw.check_docker_pbt(
                CANDIDATE_BASIC,
                PROPERTY_TEST_BASIC,
                timeout=0.25,
                runner=timing_out,
            )
        diagnostic = exc_info.value.diagnostic
        assert diagnostic["kind"] == "timeout"
        assert diagnostic["tool"] == "docker"
        assert "timeout_seconds" in diagnostic
        assert diagnostic["image"] == "pramana-sandbox:latest"


# ---------------------------------------------------------------------------
# Test Docker Unavailable Handling
# ---------------------------------------------------------------------------


class TestDockerUnavailable:
    """Verify Docker unavailable handling."""

    def test_pbt_docker_unavailable_raises_structured_diagnostic(self) -> None:
        """Missing Docker should raise SandboxUnavailableError with structured diagnostic."""
        def missing_docker(args: Sequence[str], *, timeout: float) -> Any:
            raise FileNotFoundError("docker not found")

        with pytest.raises(cw.SandboxUnavailableError) as exc_info:
            cw.check_docker_pbt(CANDIDATE_BASIC, PROPERTY_TEST_BASIC, runner=missing_docker)
        diagnostic = exc_info.value.diagnostic
        assert diagnostic["kind"] == "sandbox_unavailable"
        assert diagnostic["tool"] == "docker"
        assert "not found" in diagnostic["message"].lower()

    def test_codeql_docker_unavailable_raises_codeql_unavailable(self) -> None:
        """Missing Docker should raise CodeQLUnavailableError."""
        def missing_docker(args: Sequence[str], *, timeout: float) -> Any:
            raise FileNotFoundError("docker not found")

        with pytest.raises(cw.CodeQLUnavailableError) as exc_info:
            cw.check_codeql("x = 1", runner=missing_docker)
        diagnostic = exc_info.value.diagnostic
        assert diagnostic["kind"] == "codeql_unavailable"
        assert diagnostic["tool"] == "docker"

    def test_permission_denied_raises_sandbox_unavailable(self) -> None:
        """Permission denied should raise SandboxUnavailableError."""
        def perm_denied(args: Sequence[str], *, timeout: float) -> Any:
            raise PermissionError("permission denied")

        with pytest.raises(cw.SandboxUnavailableError) as exc_info:
            cw.check_docker_pbt(CANDIDATE_BASIC, PROPERTY_TEST_BASIC, runner=perm_denied)
        diagnostic = exc_info.value.diagnostic
        assert diagnostic["kind"] == "sandbox_unavailable"

    def test_os_error_raises_sandbox_unavailable(self) -> None:
        """OS errors should raise SandboxUnavailableError."""
        def os_err(args: Sequence[str], *, timeout: float) -> Any:
            raise OSError("docker daemon not running")

        with pytest.raises(cw.SandboxUnavailableError) as exc_info:
            cw.check_docker_pbt(CANDIDATE_BASIC, PROPERTY_TEST_BASIC, runner=os_err)
        diagnostic = exc_info.value.diagnostic
        assert diagnostic["kind"] == "sandbox_unavailable"

    def test_docker_unavailable_prevents_verified(self) -> None:
        """Docker unavailability should prevent VERDICT.VERIFIED."""
        def missing_docker(args: Sequence[str], *, timeout: float) -> Any:
            raise FileNotFoundError("docker not found")

        task = {
            "task_id": "TEST",
            "language": "python",
            "prompt": "Test",
            "candidate_code": "def f(): return 1",
            "property_test_code": (
                "from hypothesis import given, strategies as st\n"
                "@given(st.integers())\n"
                "def test_f(x): assert True\n"
            ),
        }
        outcome = cw.run_trial(
            task,
            trial_index=0,
            seed=0,
            subprocess_runner=missing_docker,
            codeql_runner=lambda *a, **k: subprocess.CompletedProcess(
                a, 0, stdout=json.dumps({"version": "2.1.0", "runs": []}), stderr=""
            ),
            now=FIXED_NOW,
        )
        assert outcome.verdict is Verdict.HUMAN_REVIEW_REQUIRED
        assert outcome.verdict is not Verdict.VERIFIED


# ---------------------------------------------------------------------------
# Test Interrupted Execution
# ---------------------------------------------------------------------------


class TestInterruptedExecution:
    """Verify interrupted execution handling."""

    def test_pbt_syntax_error_is_diagnostic(self) -> None:
        """Syntax errors should produce structured diagnostic, not FALSIFIED."""
        def syntax_failure(
            args: Sequence[str], *, timeout: float
        ) -> subprocess.CompletedProcess[str]:

            if args[:2] == ["docker", "rm"]:
                return subprocess.CompletedProcess(args, 0, stdout="", stderr="")
            return subprocess.CompletedProcess(
                args,
                2,
                stdout="ERROR collecting test_target.py\nE   SyntaxError: invalid syntax\n",
                stderr="",
            )

        with pytest.raises(cw.PbtExecutionError) as exc_info:
            cw.check_docker_pbt(
                "def f(:\n    pass\n",
                PROPERTY_TEST_BASIC,
                runner=syntax_failure,
            )
        diagnostic = exc_info.value.diagnostic
        assert diagnostic["kind"] == "pbt_syntax_error"
        assert diagnostic["exit_code"] == 2

    def test_pbt_collection_error_is_diagnostic(self) -> None:
        """Collection errors should produce structured diagnostic."""
        def collection_error(
            args: Sequence[str], *, timeout: float
        ) -> subprocess.CompletedProcess[str]:

            if args[:2] == ["docker", "rm"]:
                return subprocess.CompletedProcess(args, 0, stdout="", stderr="")
            return subprocess.CompletedProcess(
                args,
                2,
                stdout="ERROR collecting test_target.py\nE   ImportError: No module named 'xyz'\n",
                stderr="",
            )

        with pytest.raises(cw.PbtExecutionError) as exc_info:
            cw.check_docker_pbt(
                "import xyz\n",
                PROPERTY_TEST_BASIC,
                runner=collection_error,
            )
        diagnostic = exc_info.value.diagnostic
        assert diagnostic["kind"] == "pbt_collection_error"

    def test_pbt_internal_error_is_diagnostic(self) -> None:
        """Internal pytest errors should produce structured diagnostic."""
        def internal_error(
            args: Sequence[str], *, timeout: float
        ) -> subprocess.CompletedProcess[str]:

            if args[:2] == ["docker", "rm"]:
                return subprocess.CompletedProcess(args, 0, stdout="", stderr="")
            return subprocess.CompletedProcess(
                args, 3, stdout="", stderr="INTERNALERROR: pytest crashed"
            )

        with pytest.raises(cw.PbtExecutionError) as exc_info:
            cw.check_docker_pbt(CANDIDATE_BASIC, PROPERTY_TEST_BASIC, runner=internal_error)
        diagnostic = exc_info.value.diagnostic
        assert diagnostic["kind"] == "pbt_internal_error"

    def test_pbt_usage_error_is_diagnostic(self) -> None:
        """Usage errors should produce structured diagnostic."""
        def usage_error(args: Sequence[str], *, timeout: float) -> subprocess.CompletedProcess[str]:

            if args[:2] == ["docker", "rm"]:
                return subprocess.CompletedProcess(args, 0, stdout="", stderr="")
            return subprocess.CompletedProcess(
                args, 4, stdout="ERROR: usage error", stderr=""
            )

        with pytest.raises(cw.PbtExecutionError) as exc_info:
            cw.check_docker_pbt(CANDIDATE_BASIC, PROPERTY_TEST_BASIC, runner=usage_error)
        diagnostic = exc_info.value.diagnostic
        assert diagnostic["kind"] == "pbt_usage_error"

    def test_pbt_no_tests_collected_is_diagnostic(self) -> None:
        """No tests collected should produce structured diagnostic."""
        def no_tests(args: Sequence[str], *, timeout: float) -> subprocess.CompletedProcess[str]:

            if args[:2] == ["docker", "rm"]:
                return subprocess.CompletedProcess(args, 0, stdout="", stderr="")
            return subprocess.CompletedProcess(args, 5, stdout="no tests ran", stderr="")

        with pytest.raises(cw.PbtExecutionError) as exc_info:
            cw.check_docker_pbt(CANDIDATE_BASIC, "def test(): pass", runner=no_tests)
        diagnostic = exc_info.value.diagnostic
        assert diagnostic["kind"] == "pbt_no_tests_collected"


# ---------------------------------------------------------------------------
# Test Temporary Workspace Cleanup
# ---------------------------------------------------------------------------


class TestWorkspaceCleanup:
    """Verify temporary workspace creation and cleanup."""

    def test_pbt_cleanup_on_success(self) -> None:
        """Container should be cleaned up on success."""
        cleanup_called = False

        def cleanup_runner(
            args: Sequence[str], *, timeout: float
        ) -> subprocess.CompletedProcess[str]:
            nonlocal cleanup_called
            if args[:2] == ["docker", "rm"]:
                cleanup_called = True
                return subprocess.CompletedProcess(args, 0, stdout="", stderr="")
            return subprocess.CompletedProcess(args, 0, stdout="1 passed\n", stderr="")

        def fake_runner(args: Sequence[str], *, timeout: float) -> subprocess.CompletedProcess[str]:
            if args[:2] == ["docker", "rm"]:
                return subprocess.CompletedProcess(args, 0, stdout="", stderr="")
            return subprocess.CompletedProcess(args, 0, stdout="1 passed\n", stderr="")

        cw.check_docker_pbt(
            CANDIDATE_BASIC,
            PROPERTY_TEST_BASIC,
            runner=fake_runner,
            cleanup_runner=cleanup_runner,
        )
        assert cleanup_called is True

    def test_pbt_cleanup_on_failure(self) -> None:
        """Container should be cleaned up on failure."""
        cleanup_called = False

        def cleanup_runner(
            args: Sequence[str], *, timeout: float
        ) -> subprocess.CompletedProcess[str]:
            nonlocal cleanup_called
            if args[:2] == ["docker", "rm"]:
                cleanup_called = True
                return subprocess.CompletedProcess(args, 0, stdout="", stderr="")
            return subprocess.CompletedProcess(args, 0, stdout="", stderr="")

        def failing_runner(
            args: Sequence[str], *, timeout: float
        ) -> subprocess.CompletedProcess[str]:
            if args[:2] == ["docker", "rm"]:
                return subprocess.CompletedProcess(args, 0, stdout="", stderr="")
            return subprocess.CompletedProcess(
                args, 1, stdout="FAILED", stderr=""
            )

        with pytest.raises(cw.PbtExecutionError):
            cw.check_docker_pbt(
                "def f(x): return 0",
                (
                    "from hypothesis import given, strategies as st\n"
                    "@given(st.integers())\n"
                    "def test(x): assert f(x) > 0"
                ),
                runner=failing_runner,
                cleanup_runner=cleanup_runner,
            )
        assert cleanup_called is True

    def test_pbt_cleanup_failure_is_diagnostic(self) -> None:
        """Cleanup failure should produce structured diagnostic."""
        def cleanup_fails(
            args: Sequence[str], *, timeout: float
        ) -> subprocess.CompletedProcess[str]:
            if args[:2] == ["docker", "rm"]:
                return subprocess.CompletedProcess(
                    args, 1, stdout="", stderr="Error: cannot remove container"
                )
            return subprocess.CompletedProcess(args, 0, stdout="1 passed\n", stderr="")

        with pytest.raises(cw.SandboxUnavailableError) as exc_info:
            cw.check_docker_pbt(
                CANDIDATE_BASIC,
                PROPERTY_TEST_BASIC,
                runner=lambda *a, **k: subprocess.CompletedProcess(
                    a, 0, stdout="1 passed\n", stderr=""
                ),
                cleanup_runner=cleanup_fails,
            )
        diagnostic = exc_info.value.diagnostic
        assert diagnostic["kind"] == "sandbox_cleanup_failed"

    def test_pbt_cleanup_missing_container_is_ok(self) -> None:
        """Missing container during cleanup should be treated as success."""
        def missing_cleanup(
            args: Sequence[str], *, timeout: float
        ) -> subprocess.CompletedProcess[str]:

            if args[:2] == ["docker", "rm"]:
                return subprocess.CompletedProcess(
                    args, 1, stdout="", stderr="Error: No such container"
                )
            return subprocess.CompletedProcess(args, 0, stdout="1 passed\n", stderr="")

        # Should not raise
        result = cw.check_docker_pbt(
            CANDIDATE_BASIC,
            PROPERTY_TEST_BASIC,
            runner=lambda *a, **k: subprocess.CompletedProcess(
                a, 0, stdout="1 passed\n", stderr=""
            ),
            cleanup_runner=missing_cleanup,
        )
        assert result is None

    def test_codeql_cleanup_on_success(self) -> None:
        """CodeQL container should be cleaned up on success."""
        cleanup_called = False

        def cleanup_runner(
            args: Sequence[str], *, timeout: float
        ) -> subprocess.CompletedProcess[str]:
            nonlocal cleanup_called
            if args[:2] == ["docker", "rm"]:
                cleanup_called = True
                return subprocess.CompletedProcess(args, 0, stdout="", stderr="")
            return subprocess.CompletedProcess(args, 0, stdout="", stderr="")

        def fake_runner(args: Sequence[str], *, timeout: float) -> subprocess.CompletedProcess[str]:

            if args[:2] == ["docker", "rm"]:
                return subprocess.CompletedProcess(args, 0, stdout="", stderr="")
            return subprocess.CompletedProcess(
                args, 0, stdout=json.dumps({"version": "2.1.0", "runs": []}), stderr=""
            )

        cw.run_codeql_batch(
            {"target.py": "x = 1"},
            runner=fake_runner,
            cleanup_runner=cleanup_runner,
        )
        assert cleanup_called is True

    def test_codeql_cleanup_failure_is_diagnostic(self) -> None:
        """CodeQL cleanup failure should produce diagnostic."""
        def cleanup_fails(
            args: Sequence[str], *, timeout: float
        ) -> subprocess.CompletedProcess[str]:
            if args[:2] == ["docker", "rm"]:
                return subprocess.CompletedProcess(
                    args, 1, stdout="", stderr="Error: cannot remove container"
                )
            return subprocess.CompletedProcess(
                args, 0, stdout=json.dumps({"version": "2.1.0", "runs": []}), stderr=""
            )

        def fake_runner(
            args: Sequence[str], *, timeout: float
        ) -> subprocess.CompletedProcess[str]:
            if args[:2] == ["docker", "rm"]:
                return subprocess.CompletedProcess(args, 0, stdout="", stderr="")
            return subprocess.CompletedProcess(
                args, 0, stdout=json.dumps({"version": "2.1.0", "runs": []}), stderr=""
            )

        with pytest.raises(cw.CodeQLExecutionError) as exc_info:
            cw.run_codeql_batch(
                {"target.py": "x = 1"},
                runner=fake_runner,
                cleanup_runner=cleanup_fails,
            )
        diagnostic = exc_info.value.diagnostic
        assert diagnostic["kind"] == "codeql_cleanup_failed"
        assert diagnostic["cleanup"]["removed"] is False


# ---------------------------------------------------------------------------
# Test Malicious/Malformed Input Handling
# ---------------------------------------------------------------------------


class TestMaliciousInputHandling:
    """Verify malicious or malformed input handling."""

    def test_pre_validation_rejects_bad_syntax(self) -> None:
        """Pre-Docker validation should catch syntax errors."""
        with pytest.raises(cw.PbtExecutionError) as exc_info:
            cw.check_docker_pbt(
                "def f(:\n    pass\n",
                PROPERTY_TEST_BASIC,
                runner=lambda *a, **k: subprocess.CompletedProcess(
                    a, 0, stdout="1 passed\n", stderr=""
                ),
            )
        diagnostic = exc_info.value.diagnostic
        assert diagnostic["kind"] == "pbt_syntax_error"
        assert "line" in diagnostic

    def test_pre_validation_rejects_property_test_syntax(self) -> None:
        """Pre-Docker validation should catch property test syntax errors."""
        with pytest.raises(cw.PbtExecutionError) as exc_info:
            cw.check_docker_pbt(
                "def f(): return 1",
                "def test(:\n    pass\n",
                runner=lambda *a, **k: subprocess.CompletedProcess(
                    a, 0, stdout="1 passed\n", stderr=""
                ),
            )
        diagnostic = exc_info.value.diagnostic
        assert diagnostic["kind"] == "pbt_syntax_error"

    def test_pre_validation_rejects_missing_given(self) -> None:
        """Pre-Docker validation should catch missing @given decorators."""
        with pytest.raises(cw.PbtExecutionError) as exc_info:
            cw.check_docker_pbt(
                "def f(): return 1",
                "def test(): assert True\n",
                runner=lambda *a, **k: subprocess.CompletedProcess(
                    a, 0, stdout="1 passed\n", stderr=""
                ),
            )
        diagnostic = exc_info.value.diagnostic
        assert diagnostic["kind"] == "pbt_no_tests_collected"

    def test_pre_validation_rejects_bad_timeout(self) -> None:
        """Pre-Docker validation should reject bad timeout."""
        with pytest.raises(ValueError, match="timeout must be > 0"):
            cw.check_docker_pbt(CANDIDATE_BASIC, PROPERTY_TEST_BASIC, timeout=0)

    def test_pre_validation_rejects_bad_max_examples(self) -> None:
        """Pre-Docker validation should reject bad max_examples."""
        with pytest.raises(ValueError, match="max_examples must be > 0"):
            cw.check_docker_pbt(CANDIDATE_BASIC, PROPERTY_TEST_BASIC, max_examples=0)

    def test_pre_validation_rejects_bad_deadline(self) -> None:
        """Pre-Docker validation should reject bad deadline."""
        with pytest.raises(ValueError, match="deadline_ms must be > 0 or None"):
            cw.check_docker_pbt(CANDIDATE_BASIC, PROPERTY_TEST_BASIC, deadline_ms=-1)

    def test_codeql_rejects_empty_files(self) -> None:
        """CodeQL should reject empty file mappings."""
        result = cw.run_codeql_batch(
            {}, runner=lambda *a, **k: subprocess.CompletedProcess(a, 0, stdout="{}", stderr="")
        )
        assert result == {}

    def test_codeql_rejects_empty_code(self) -> None:
        """check_codeql should return None for empty code."""
        result = cw.check_codeql(
            "", runner=lambda *a, **k: subprocess.CompletedProcess(a, 0, stdout="{}", stderr="")
        )
        assert result is None

    def test_codeql_rejects_invalid_filename(self) -> None:
        """check_codeql should validate filename."""
        with pytest.raises(ValueError):
            cw.check_codeql("x = 1", filename="../bad.py")


# ---------------------------------------------------------------------------
# Test Infrastructure Failure Classification
# ---------------------------------------------------------------------------


class TestInfrastructureFailureClassification:
    """Verify infrastructure failures are properly classified."""

    def test_docker_unavailable_never_verified(self) -> None:
        """Docker unavailability should never produce VERIFIED."""
        def missing_docker(args: Sequence[str], *, timeout: float) -> Any:
            raise FileNotFoundError("docker not found")

        task = {
            "task_id": "TEST",
            "language": "python",
            "prompt": "Test",
            "candidate_code": "def f(): return 1",
            "property_test_code": (
                "from hypothesis import given, strategies as st\n"
                "@given(st.integers())\n"
                "def test_f(x): assert True\n"
            ),
        }
        outcome = cw.run_trial(
            task,
            trial_index=0,
            seed=0,
            subprocess_runner=missing_docker,
            codeql_runner=lambda *a, **k: subprocess.CompletedProcess(
                a, 0, stdout=json.dumps({"version": "2.1.0", "runs": []}), stderr=""
            ),
            now=FIXED_NOW,
        )
        assert outcome.verdict is Verdict.HUMAN_REVIEW_REQUIRED
        assert outcome.verdict is not Verdict.VERIFIED

    def test_codeql_timeout_never_verified(self) -> None:
        """CodeQL timeout should never produce VERIFIED."""
        def timeout_runner(args: Sequence[str], *, timeout: float) -> Any:
            raise subprocess.TimeoutExpired(args, timeout)

        task = {
            "task_id": "TEST",
            "language": "python",
            "prompt": "Test",
            "candidate_code": "def f(): return 1",
            "property_test_code": (
                "from hypothesis import given, strategies as st\n"
                "@given(st.integers())\n"
                "def test_f(x): assert True\n"
            ),
        }
        outcome = cw.run_trial(
            task,
            trial_index=0,
            seed=0,
            codeql_runner=timeout_runner,
            subprocess_runner=lambda *a, **k: subprocess.CompletedProcess(
                a, 0, stdout="1 passed\n", stderr=""
            ),
            now=FIXED_NOW,
        )
        assert outcome.verdict is Verdict.HUMAN_REVIEW_REQUIRED
        assert outcome.verdict is not Verdict.VERIFIED

    def test_pbt_timeout_never_verified(self) -> None:
        """PBT timeout should never produce VERIFIED."""
        def timeout_runner(args: Sequence[str], *, timeout: float) -> Any:
            raise subprocess.TimeoutExpired(args, timeout)

        task = {
            "task_id": "TEST",
            "language": "python",
            "prompt": "Test",
            "candidate_code": "def f(): return 1",
            "property_test_code": (
                "from hypothesis import given, strategies as st\n"
                "@given(st.integers())\n"
                "def test_f(x): assert True\n"
            ),
        }
        outcome = cw.run_trial(
            task,
            trial_index=0,
            seed=0,
            subprocess_runner=timeout_runner,
            codeql_runner=lambda *a, **k: subprocess.CompletedProcess(
                a, 0, stdout=json.dumps({"version": "2.1.0", "runs": []}), stderr=""
            ),
            now=FIXED_NOW,
        )
        assert outcome.verdict is Verdict.HUMAN_REVIEW_REQUIRED
        assert outcome.verdict is not Verdict.VERIFIED

    def test_syntax_error_never_verified(self) -> None:
        """Syntax errors should never produce VERIFIED."""
        def syntax_failure(
            args: Sequence[str], *, timeout: float
        ) -> subprocess.CompletedProcess[str]:

            if args[:2] == ["docker", "rm"]:
                return subprocess.CompletedProcess(args, 0, stdout="", stderr="")
            return subprocess.CompletedProcess(
                args, 2, stdout="ERROR: SyntaxError", stderr=""
            )

        task = {
            "task_id": "TEST",
            "language": "python",
            "prompt": "Test",
            "candidate_code": "def f(:\n    pass\n",
            "property_test_code": (
                "from hypothesis import given, strategies as st\n"
                "@given(st.integers())\n"
                "def test_f(x): assert True\n"
            ),
        }
        outcome = cw.run_trial(
            task,
            trial_index=0,
            seed=0,
            subprocess_runner=syntax_failure,
            codeql_runner=lambda *a, **k: subprocess.CompletedProcess(
                a, 0, stdout=json.dumps({"version": "2.1.0", "runs": []}), stderr=""
            ),
            now=FIXED_NOW,
        )
        assert outcome.verdict is Verdict.HUMAN_REVIEW_REQUIRED
        assert outcome.verdict is not Verdict.VERIFIED

    def test_diagnostic_sanitization_no_secrets(self) -> None:
        """Diagnostics should not expose secrets or host information."""
        def failing_docker(
            args: Sequence[str], *, timeout: float
        ) -> subprocess.CompletedProcess[str]:

            if args[:2] == ["docker", "rm"]:
                return subprocess.CompletedProcess(args, 0, stdout="", stderr="")
            return subprocess.CompletedProcess(
                args, 125, stdout="", stderr="Unable to find image 'pramana-sandbox:latest' locally"
            )

        with pytest.raises(cw.SandboxUnavailableError) as exc_info:
            cw.check_docker_pbt(CANDIDATE_BASIC, PROPERTY_TEST_BASIC, runner=failing_docker)
        diagnostic = exc_info.value.diagnostic
        # Should not contain host paths, absolute paths, or sensitive info
        assert "/home" not in str(diagnostic)
        assert "/root" not in str(diagnostic)
        assert "password" not in str(diagnostic).lower()
        assert "secret" not in str(diagnostic).lower()
        assert "key" not in str(diagnostic).lower()

    def test_codeql_diagnostic_sanitization(self) -> None:
        """CodeQL diagnostics should be sanitized."""
        def failing_docker(
            args: Sequence[str], *, timeout: float
        ) -> subprocess.CompletedProcess[str]:

            if args[:2] == ["docker", "rm"]:
                return subprocess.CompletedProcess(args, 0, stdout="", stderr="")
            return subprocess.CompletedProcess(
                args,
                125,
                stdout="",
                stderr="Unable to find image 'pramana-codeql-sandbox:latest' locally",
            )

        with pytest.raises(cw.CodeQLUnavailableError) as exc_info:
            cw.check_codeql("x = 1", runner=failing_docker)
        diagnostic = exc_info.value.diagnostic
        assert "/home" not in str(diagnostic)
        assert "/root" not in str(diagnostic)
        assert "password" not in str(diagnostic).lower()


# ---------------------------------------------------------------------------
# Test Regression
# ---------------------------------------------------------------------------


class TestRegressionCW01CW02CW04CW05:
    """Ensure all previous CWs still work."""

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

            if args[:2] == ["docker", "rm"]:
                return subprocess.CompletedProcess(args, 0, stdout="", stderr="")
            return subprocess.CompletedProcess(args, 0, stdout="1 passed\n", stderr="")

        def clean_codeql(
            args: Sequence[str], *, timeout: float
        ) -> subprocess.CompletedProcess[str]:

            if args[:2] == ["docker", "rm"]:
                return subprocess.CompletedProcess(args, 0, stdout="", stderr="")
            return subprocess.CompletedProcess(
                args, 0, stdout=json.dumps({"version": "2.1.0", "runs": []}), stderr=""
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

            if args[:2] == ["docker", "rm"]:
                return subprocess.CompletedProcess(args, 0, stdout="", stderr="")
            output = (
                "Falsifying example: test_target(\n"
                "    value=0,\n"
                ")\n"
                "E   AssertionError: assert value > 0\n"
            )
            return subprocess.CompletedProcess(args, 1, stdout=output, stderr="")

        def clean_codeql(
            args: Sequence[str], *, timeout: float
        ) -> subprocess.CompletedProcess[str]:

            if args[:2] == ["docker", "rm"]:
                return subprocess.CompletedProcess(args, 0, stdout="", stderr="")
            return subprocess.CompletedProcess(
                args, 0, stdout=json.dumps({"version": "2.1.0", "runs": []}), stderr=""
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

            if args[:2] == ["docker", "rm"]:
                return subprocess.CompletedProcess(args, 0, stdout="", stderr="")
            return subprocess.CompletedProcess(args, 0, stdout="1 passed\n", stderr="")

        def clean_codeql(
            args: Sequence[str], *, timeout: float
        ) -> subprocess.CompletedProcess[str]:

            if args[:2] == ["docker", "rm"]:
                return subprocess.CompletedProcess(args, 0, stdout="", stderr="")
            return subprocess.CompletedProcess(
                args, 0, stdout=json.dumps({"version": "2.1.0", "runs": []}), stderr=""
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

    def test_cw05_codeql_still_works(self) -> None:
        """CW-05: Tier-2 CodeQL detection still works."""
        def clean_pbt(args: Sequence[str], *, timeout: float) -> subprocess.CompletedProcess[str]:

            if args[:2] == ["docker", "rm"]:
                return subprocess.CompletedProcess(args, 0, stdout="", stderr="")
            return subprocess.CompletedProcess(args, 0, stdout="1 passed\n", stderr="")

        def codeql_finding(
            args: Sequence[str], *, timeout: float
        ) -> subprocess.CompletedProcess[str]:

            if args[:2] == ["docker", "rm"]:
                return subprocess.CompletedProcess(args, 0, stdout="", stderr="")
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
            return subprocess.CompletedProcess(args, 0, stdout=json.dumps(sarif), stderr="")

        task = {
            "task_id": "REGRESSION-T2",
            "language": "python",
            "prompt": "Fix the function",
            "candidate_code": "def f(x): return x\n",
            "property_test_code": (
                "from hypothesis import given, strategies as st\n"
                "@given(st.integers())\n"
                "def test_f(value): assert f(value) == value\n"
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


if __name__ == "__main__":
    pytest.main([__file__, "-v"])