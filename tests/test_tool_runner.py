"""
Tests for the Tool Runner module.

This module tests the run_tool() async function for subprocess execution.
"""

import asyncio
import pytest

from pentest_workflow.tool_runner import run_tool, DEFAULT_TIMEOUT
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
    async def test_run_tool_timeout_exceeded(self):
        """Test that timeout is enforced."""
        # Sleep for 2 seconds with 0.5 second timeout
        result = await run_tool("sleep", ["2"], timeout=0.5)

        assert result.success is False
        assert result.exit_code == 124  # Standard timeout exit code
        assert "timed out" in result.stderr.lower()
        assert result.duration_seconds >= 0.5

    @pytest.mark.asyncio
    async def test_run_tool_timeout_kills_process(self):
        """Test that timed out processes are killed."""
        # Start a long-running process with a short timeout
        result = await run_tool("sleep", ["30"], timeout=0.5)

        # Should timeout quickly, not wait 30 seconds
        assert result.duration_seconds < 5  # Should complete well before 30s
        assert result.success is False
        assert result.exit_code == 124  # Standard timeout exit code


class TestRunToolNotFound:
    """Tests for tool not found handling."""

    @pytest.mark.asyncio
    async def test_run_tool_not_found(self):
        """Test handling of non-existent tool."""
        result = await run_tool("nonexistent_tool_xyz_12345")

        assert result.success is False
        assert result.exit_code == 127
        assert "not found" in result.stderr.lower()

    @pytest.mark.asyncio
    async def test_run_tool_not_found_with_args(self):
        """Test handling of non-existent tool with arguments."""
        result = await run_tool("nonexistent_tool_xyz_12345", ["arg1", "arg2"])

        assert result.success is False
        assert result.exit_code == 127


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
