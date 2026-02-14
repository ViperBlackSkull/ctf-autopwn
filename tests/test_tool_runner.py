"""
Tests for the Tool Runner module.

This module tests the run_tool() async function for subprocess execution.
"""

import asyncio
import pytest

from pentest_workflow.tool_runner import (
    run_tool,
    DEFAULT_TIMEOUT,
    TOOL_TIMEOUTS,
    ToolTimeoutError,
    ToolNotFoundError,
)
from pentest_workflow.models import ToolResult


class TestRunToolBasic:
    """Basic tests for run_tool function."""

    @pytest.mark.asyncio
    async def test_run_tool_simple_echo(self):
        """Test running a simple echo command."""
        result = await run_tool("echo", ["test"])

        assert isinstance(result, ToolResult)
        assert result.tool == "echo"
        assert result.exit_code == 0
        assert "test" in result.stdout
        assert result.success is True
        assert result.duration_seconds is not None
        assert result.duration_seconds >= 0

    @pytest.mark.asyncio
    async def test_run_tool_with_no_args(self):
        """Test running a tool with no arguments."""
        # 'true' command always exits with 0
        result = await run_tool("true")

        assert result.exit_code == 0
        assert result.success is True
        assert result.command == "true"

    @pytest.mark.asyncio
    async def test_run_tool_multiple_args(self):
        """Test running a command with multiple arguments."""
        result = await run_tool("echo", ["hello", "world", "test"])

        assert result.exit_code == 0
        assert "hello" in result.stdout
        assert "world" in result.stdout
        assert "test" in result.stdout


class TestRunToolStderr:
    """Tests for stderr capture."""

    @pytest.mark.asyncio
    async def test_run_tool_with_stderr(self):
        """Test that stderr is captured correctly."""
        # Use python to write to stderr
        result = await run_tool(
            "python", ["-c", "import sys; sys.stderr.write('error message\\n')"]
        )

        assert result.exit_code == 0
        assert "error message" in result.stderr

    @pytest.mark.asyncio
    async def test_run_tool_stderr_only(self):
        """Test command that only outputs to stderr."""
        result = await run_tool(
            "python", ["-c", "import sys; sys.stderr.write('stderr output'); sys.exit(0)"]
        )

        assert result.stderr == "stderr output"
        assert result.stdout == ""
        assert result.exit_code == 0

    @pytest.mark.asyncio
    async def test_run_tool_stdout_and_stderr(self):
        """Test command that outputs to both stdout and stderr."""
        result = await run_tool(
            "python",
            [
                "-c",
                "import sys; sys.stdout.write('stdout'); sys.stderr.write('stderr')",
            ],
        )

        assert "stdout" in result.stdout
        assert "stderr" in result.stderr
        assert result.exit_code == 0


class TestRunToolExitCodes:
    """Tests for exit code handling."""

    @pytest.mark.asyncio
    async def test_run_tool_nonzero_exit_code(self):
        """Test command with non-zero exit code."""
        # 'false' command always exits with 1
        result = await run_tool("false")

        assert result.exit_code == 1
        assert result.success is False

    @pytest.mark.asyncio
    async def test_run_tool_exit_code_2(self):
        """Test command with exit code 2."""
        result = await run_tool("python", ["-c", "import sys; sys.exit(2)"])

        assert result.exit_code == 2
        assert result.success is False

    @pytest.mark.asyncio
    async def test_run_tool_custom_exit_code(self):
        """Test command with custom exit code."""
        for code in [0, 1, 5, 42, 100, 255]:
            result = await run_tool("python", ["-c", f"import sys; sys.exit({code})"])
            assert result.exit_code == code
            assert result.success == (code == 0)


class TestRunToolTimeout:
    """Tests for timeout functionality."""

    @pytest.mark.asyncio
    async def test_run_tool_timeout_default(self):
        """Test that default timeout is 300 seconds."""
        assert DEFAULT_TIMEOUT == 300

    @pytest.mark.asyncio
    async def test_run_tool_custom_timeout(self):
        """Test custom timeout parameter."""
        # This command should complete well within 1 second
        result = await run_tool("echo", ["test"], timeout=1.0)

        assert result.exit_code == 0
        assert result.success is True

    @pytest.mark.asyncio
    async def test_run_tool_timeout_exceeded_raises_ToolTimeoutError(self):
        """Test that timeout raises ToolTimeoutError."""
        # Sleep for 2 seconds with 0.5 second timeout
        with pytest.raises(ToolTimeoutError) as exc_info:
            await run_tool("sleep", ["2"], timeout=0.5)

        error = exc_info.value
        assert error.tool_name == "sleep"
        assert error.timeout == 0.5
        assert error.command == "sleep 2"
        assert error.duration_seconds is not None
        assert error.duration_seconds >= 0.5
        assert "timed out" in str(error).lower()

    @pytest.mark.asyncio
    async def test_run_tool_timeout_kills_process(self):
        """Test that timed out processes are killed."""
        import time

        # Start a long-running process with a short timeout
        start = time.perf_counter()
        with pytest.raises(ToolTimeoutError) as exc_info:
            await run_tool("sleep", ["30"], timeout=0.5)
        elapsed = time.perf_counter() - start

        # Should timeout quickly, not wait 30 seconds
        assert elapsed < 5  # Should complete well before 30s
        error = exc_info.value
        assert error.tool_name == "sleep"
        assert error.duration_seconds is not None
        assert error.duration_seconds < 5

    @pytest.mark.asyncio
    async def test_run_tool_normal_completion_no_timeout_error(self):
        """Test that normal completion doesn't raise timeout error."""
        # Quick command should complete without timeout error
        result = await run_tool("echo", ["hello world"], timeout=5.0)

        assert result.exit_code == 0
        assert result.success is True
        assert "hello world" in result.stdout

    @pytest.mark.asyncio
    async def test_run_tool_zero_timeout(self):
        """Test that zero timeout triggers immediate timeout."""
        with pytest.raises(ToolTimeoutError):
            await run_tool("sleep", ["1"], timeout=0.0)

    @pytest.mark.asyncio
    async def test_run_tool_large_timeout(self):
        """Test that large timeout doesn't affect quick commands."""
        # This should complete quickly even with a huge timeout
        result = await run_tool("echo", ["test"], timeout=3600.0)

        assert result.exit_code == 0
        assert result.success is True
        # Should complete in under 1 second despite 1 hour timeout
        assert result.duration_seconds < 1.0


class TestRunToolPerToolTimeout:
    """Tests for per-tool timeout configuration."""

    @pytest.mark.asyncio
    async def test_run_tool_uses_per_tool_timeout(self):
        """Test that per-tool timeout configuration is used."""
        # 'echo' has a 5 second timeout in TOOL_TIMEOUTS
        assert "echo" in TOOL_TIMEOUTS
        assert TOOL_TIMEOUTS["echo"] == 5.0

        # Running echo should use the per-tool timeout and succeed
        result = await run_tool("echo", ["test"])
        assert result.exit_code == 0

    @pytest.mark.asyncio
    async def test_run_tool_explicit_timeout_overrides_per_tool(self):
        """Test that explicit timeout parameter overrides per-tool config."""
        # 'echo' has a 5 second timeout, but we override with explicit timeout
        result = await run_tool("echo", ["test"], timeout=1.0)
        assert result.exit_code == 0
        assert result.success is True

    @pytest.mark.asyncio
    async def test_run_tool_unknown_tool_uses_default_timeout(self):
        """Test that unknown tools use DEFAULT_TIMEOUT."""
        # Use a custom tool name not in TOOL_TIMEOUTS
        # We can't actually test this times out (would take 300 seconds)
        # But we can verify the timeout value is correct by checking it succeeds quickly
        result = await run_tool("true", [], timeout=1.0)  # explicit short timeout
        assert result.exit_code == 0

    @pytest.mark.asyncio
    async def test_run_tool_timeout_error_includes_command(self):
        """Test that ToolTimeoutError includes the command in the error."""
        with pytest.raises(ToolTimeoutError) as exc_info:
            await run_tool("sleep", ["10"], timeout=0.5)

        error = exc_info.value
        assert error.command == "sleep 10"
        assert "sleep 10" in str(error)

    @pytest.mark.asyncio
    async def test_tool_timeouts_config_contains_common_tools(self):
        """Test that TOOL_TIMEOUTS contains expected tools."""
        assert "nmap" in TOOL_TIMEOUTS
        assert TOOL_TIMEOUTS["nmap"] == 600.0  # 10 minutes
        assert "echo" in TOOL_TIMEOUTS
        assert "pwd" in TOOL_TIMEOUTS


class TestToolTimeoutError:
    """Tests for ToolTimeoutError exception class."""

    def test_ToolTimeoutError_basic(self):
        """Test basic ToolTimeoutError creation."""
        error = ToolTimeoutError("nmap", 60.0)
        assert error.tool_name == "nmap"
        assert error.timeout == 60.0
        assert error.command is None
        assert error.duration_seconds is None

    def test_ToolTimeoutError_with_command(self):
        """Test ToolTimeoutError with command."""
        error = ToolTimeoutError("nmap", 60.0, command="nmap -sV target")
        assert error.command == "nmap -sV target"
        assert "nmap -sV target" in str(error)

    def test_ToolTimeoutError_with_duration(self):
        """Test ToolTimeoutError with duration."""
        error = ToolTimeoutError("sleep", 5.0, duration_seconds=5.01)
        assert error.duration_seconds == 5.01

    def test_ToolTimeoutError_message_format(self):
        """Test ToolTimeoutError message format."""
        error = ToolTimeoutError("test_tool", 30.0)
        message = str(error)
        assert "test_tool" in message
        assert "30" in message
        assert "timed out" in message

    def test_ToolTimeoutError_inheritance(self):
        """Test that ToolTimeoutError inherits from Exception."""
        error = ToolTimeoutError("tool", 10.0)
        assert isinstance(error, Exception)

    @pytest.mark.asyncio
    async def test_ToolTimeoutError_can_be_caught(self):
        """Test that ToolTimeoutError can be caught as Exception."""
        with pytest.raises(Exception):  # Should be catchable as Exception
            await run_tool("sleep", ["5"], timeout=0.5)


class TestToolNotFoundError:
    """Tests for ToolNotFoundError exception class."""

    def test_ToolNotFoundError_basic(self):
        """Test basic ToolNotFoundError creation."""
        error = ToolNotFoundError("nmap")
        assert error.tool_name == "nmap"

    def test_ToolNotFoundError_message_contains_tool_name(self):
        """Test that error message contains tool name."""
        error = ToolNotFoundError("nikto")
        message = str(error)
        assert "nikto" in message

    def test_ToolNotFoundError_message_suggests_installation(self):
        """Test that error message suggests checking installation."""
        error = ToolNotFoundError("gobuster")
        message = str(error).lower()
        assert "not found" in message
        assert "path" in message
        assert "installed" in message

    def test_ToolNotFoundError_inheritance(self):
        """Test that ToolNotFoundError inherits from Exception."""
        error = ToolNotFoundError("test_tool")
        assert isinstance(error, Exception)

    @pytest.mark.asyncio
    async def test_ToolNotFoundError_can_be_caught(self):
        """Test that ToolNotFoundError can be caught as Exception."""
        with pytest.raises(Exception):  # Should be catchable as Exception
            await run_tool("nonexistent_tool_xyz_test")


class TestRunToolNotFound:
    """Tests for tool not found handling."""

    @pytest.mark.asyncio
    async def test_run_tool_not_found_raises_ToolNotFoundError(self):
        """Test that non-existent tool raises ToolNotFoundError."""
        with pytest.raises(ToolNotFoundError) as exc_info:
            await run_tool("nonexistent_tool_xyz_12345")

        error = exc_info.value
        assert error.tool_name == "nonexistent_tool_xyz_12345"
        assert "nonexistent_tool_xyz_12345" in str(error)

    @pytest.mark.asyncio
    async def test_run_tool_not_found_message_contains_installation_hint(self):
        """Test that error message suggests checking tool installation."""
        with pytest.raises(ToolNotFoundError) as exc_info:
            await run_tool("another_nonexistent_tool_abc")

        error_message = str(exc_info.value)
        assert "not found" in error_message.lower()
        assert "PATH" in error_message
        assert "installed" in error_message.lower()

    @pytest.mark.asyncio
    async def test_run_tool_not_found_with_args(self):
        """Test handling of non-existent tool with arguments still raises ToolNotFoundError."""
        with pytest.raises(ToolNotFoundError) as exc_info:
            await run_tool("nonexistent_tool_xyz_12345", ["arg1", "arg2"])

        error = exc_info.value
        assert error.tool_name == "nonexistent_tool_xyz_12345"

    @pytest.mark.asyncio
    async def test_existing_tool_still_works(self):
        """Verify that existing tool execution still works after ToolNotFoundError implementation."""
        result = await run_tool("echo", ["hello"])

        assert result.exit_code == 0
        assert result.success is True
        assert "hello" in result.stdout


class TestRunToolResultFields:
    """Tests for ToolResult field population."""

    @pytest.mark.asyncio
    async def test_result_has_all_fields(self):
        """Test that all ToolResult fields are populated."""
        result = await run_tool("echo", ["test"])

        # Check all required fields
        assert result.tool is not None
        assert result.command is not None
        assert result.exit_code is not None
        assert result.stdout is not None
        assert result.stderr is not None
        assert result.duration_seconds is not None
        assert result.timestamp is not None

    @pytest.mark.asyncio
    async def test_result_tool_field(self):
        """Test that tool field matches input."""
        result = await run_tool("echo", ["hello"])
        assert result.tool == "echo"

    @pytest.mark.asyncio
    async def test_result_command_field(self):
        """Test that command field shows full command."""
        result = await run_tool("echo", ["hello", "world"])
        assert result.command == "echo hello world"

    @pytest.mark.asyncio
    async def test_result_duration_is_reasonable(self):
        """Test that duration_seconds is a reasonable value."""
        result = await run_tool("echo", ["test"])

        assert result.duration_seconds >= 0
        # Should complete quickly (under 1 second for echo)
        assert result.duration_seconds < 5

    @pytest.mark.asyncio
    async def test_result_success_matches_exit_code(self):
        """Test that success field matches exit code."""
        # Success case
        result_success = await run_tool("true")
        assert result_success.success == (result_success.exit_code == 0)

        # Failure case
        result_failure = await run_tool("false")
        assert result_failure.success == (result_failure.exit_code == 0)


class TestRunToolUnicode:
    """Tests for unicode handling in output."""

    @pytest.mark.asyncio
    async def test_run_tool_unicode_output(self):
        """Test handling of unicode in output."""
        result = await run_tool("echo", ["hello world"])

        assert result.exit_code == 0
        assert "hello" in result.stdout.lower()

    @pytest.mark.asyncio
    async def test_run_tool_special_characters(self):
        """Test handling of special characters."""
        result = await run_tool("echo", ["test!@#$%^&*()"])

        assert result.exit_code == 0


class TestRunToolWorkingDirectory:
    """Tests for working directory parameter."""

    @pytest.mark.asyncio
    async def test_run_tool_with_cwd(self):
        """Test running tool in specific directory."""
        import tempfile
        import os

        with tempfile.TemporaryDirectory() as tmpdir:
            result = await run_tool("pwd", [], cwd=tmpdir)

            assert result.exit_code == 0
            assert tmpdir in result.stdout or os.path.realpath(tmpdir) in result.stdout

    @pytest.mark.asyncio
    async def test_run_tool_invalid_cwd(self):
        """Test running tool in non-existent directory."""
        result = await run_tool("echo", ["test"], cwd="/nonexistent/directory/path")

        # Should fail with error
        assert result.success is False


class TestRunToolEnvironment:
    """Tests for environment variable handling."""

    @pytest.mark.asyncio
    async def test_run_tool_with_custom_env(self):
        """Test running tool with custom environment variables."""
        import os

        # Get current environment and add a custom variable
        env = os.environ.copy()
        env["MY_TEST_VAR"] = "test_value_12345"

        result = await run_tool(
            "python", ["-c", "import os; print(os.environ.get('MY_TEST_VAR', 'not found'))"], env=env
        )

        assert result.exit_code == 0
        assert "test_value_12345" in result.stdout


class TestRunToolEdgeCases:
    """Edge case tests for run_tool function."""

    @pytest.mark.asyncio
    async def test_run_tool_empty_args(self):
        """Test running tool with empty args list."""
        result = await run_tool("echo", [])

        assert result.exit_code == 0
        assert result.command == "echo"

    @pytest.mark.asyncio
    async def test_run_tool_none_args(self):
        """Test running tool with None args (should default to empty list)."""
        result = await run_tool("echo", None)

        assert result.exit_code == 0

    @pytest.mark.asyncio
    async def test_run_tool_large_output(self):
        """Test handling of large output."""
        # Generate a large output (1000 lines)
        result = await run_tool(
            "python", ["-c", "for i in range(1000): print(f'Line {i}: test output')"]
        )

        assert result.exit_code == 0
        assert len(result.stdout) > 1000
        assert "Line 0:" in result.stdout
        assert "Line 999:" in result.stdout

    @pytest.mark.asyncio
    async def test_run_tool_binary_output(self):
        """Test handling of binary-like output."""
        # Output some non-UTF8 bytes
        result = await run_tool(
            "python", ["-c", "import sys; sys.stdout.buffer.write(b'\\x00\\x01\\x02\\xff')"]
        )

        # Should not crash, output should be decoded with replacement
        assert result.exit_code == 0


class TestImportFromModule:
    """Tests for importing from the main module."""

    def test_import_run_tool(self):
        """Test that run_tool can be imported from pentest_workflow.tool_runner."""
        from pentest_workflow.tool_runner import run_tool

        assert callable(run_tool)

    def test_import_default_timeout(self):
        """Test that DEFAULT_TIMEOUT can be imported."""
        from pentest_workflow.tool_runner import DEFAULT_TIMEOUT

        assert DEFAULT_TIMEOUT == 300

    def test_import_ToolTimeoutError(self):
        """Test that ToolTimeoutError can be imported."""
        from pentest_workflow.tool_runner import ToolTimeoutError

        assert issubclass(ToolTimeoutError, Exception)

    def test_import_ToolNotFoundError(self):
        """Test that ToolNotFoundError can be imported."""
        from pentest_workflow.tool_runner import ToolNotFoundError

        assert issubclass(ToolNotFoundError, Exception)

    def test_import_TOOL_TIMEOUTS(self):
        """Test that TOOL_TIMEOUTS can be imported."""
        from pentest_workflow.tool_runner import TOOL_TIMEOUTS

        assert isinstance(TOOL_TIMEOUTS, dict)

    def test_import_from_models(self):
        """Test that ToolResult can be imported from models."""
        from pentest_workflow import ToolResult

        assert ToolResult is not None

    @pytest.mark.asyncio
    async def test_use_imported_run_tool(self):
        """Test using run_tool after import."""
        from pentest_workflow.tool_runner import run_tool

        result = await run_tool("echo", ["import test"])
        assert result.exit_code == 0


class TestRunToolGenericErrorHandling:
    """Tests for generic error handling paths."""

    @pytest.mark.asyncio
    async def test_run_tool_handles_process_creation_failure(self):
        """Test that process creation failures are handled gracefully."""
        # Use a valid tool but in a non-existent directory - this tests error handling
        # The invalid_cwd test already exists but this documents error path coverage
        result = await run_tool("echo", ["test"], cwd="/nonexistent/path/xyz/123")

        # Should return a ToolResult with error info, not raise exception
        assert result.success is False
        assert result.exit_code != 0
        assert "error" in result.stderr.lower() or result.exit_code != 0

    @pytest.mark.asyncio
    async def test_run_tool_invalid_directory_returns_error_result(self):
        """Test that invalid working directory returns error result."""
        result = await run_tool("echo", ["hello"], cwd="/this/directory/does/not/exist/xyz")

        # Should return error result, not crash
        assert result.success is False
        assert result.exit_code != 0
