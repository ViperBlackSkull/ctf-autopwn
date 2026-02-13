"""
Tests for the async install_tool() method in the Tool Registry.

This module tests the async installation logic for apt packages,
including permission handling, dry-run mode, and error handling.
"""

import asyncio
import os
import sys

import pytest

from pentest_workflow.tool_registry import (
    InstallResult,
    InstallType,
    ToolConfig,
    ToolRegistry,
)


class TestInstallResult:
    """Tests for the InstallResult dataclass."""

    def test_install_result_success(self):
        """Test creating a successful InstallResult."""
        result = InstallResult(
            success=True,
            output="Installation successful",
            error="",
            return_code=0,
            command="apt-get install -y nmap",
        )
        assert result.success is True
        assert result.output == "Installation successful"
        assert result.error == ""
        assert result.return_code == 0
        assert result.command == "apt-get install -y nmap"

    def test_install_result_failure(self):
        """Test creating a failed InstallResult."""
        result = InstallResult(
            success=False,
            output="",
            error="Permission denied",
            return_code=1,
        )
        assert result.success is False
        assert result.error == "Permission denied"
        assert result.return_code == 1

    def test_install_result_bool_conversion(self):
        """Test that InstallResult can be used in boolean context."""
        success_result = InstallResult(
            success=True,
            output="",
            error="",
            return_code=0,
        )
        failure_result = InstallResult(
            success=False,
            output="",
            error="Failed",
            return_code=1,
        )
        assert bool(success_result) is True
        assert bool(failure_result) is False
        assert success_result  # Truthy
        assert not failure_result  # Falsy


class TestInstallToolDryRun:
    """Tests for install_tool() with dry_run mode."""

    @pytest.fixture
    def registry(self):
        """Create a fresh registry for each test."""
        return ToolRegistry()

    @pytest.mark.asyncio
    async def test_dry_run_returns_would_execute_command(self, registry):
        """Test that dry_run mode returns what command would be executed."""
        result = await registry.install_tool("nmap", dry_run=True)

        assert result.success is True
        assert "apt-get install -y nmap" in result.output
        assert result.error == ""
        assert result.return_code == 0

    @pytest.mark.asyncio
    async def test_dry_run_for_pip_tool(self, registry):
        """Test dry_run mode for pip-installed tool."""
        result = await registry.install_tool("crackmapexec", dry_run=True)

        assert result.success is True
        # Now uses sys.executable -m pip
        assert "-m" in result.output
        assert "pip" in result.output
        assert "install" in result.output
        assert "crackmapexec" in result.output
        assert result.error == ""

    @pytest.mark.asyncio
    async def test_dry_run_for_wget_tool(self, registry):
        """Test dry_run mode for wget-installed tool."""
        result = await registry.install_tool("kerbrute", dry_run=True)

        assert result.success is True
        assert "wget" in result.output
        assert "github.com" in result.output

    @pytest.mark.asyncio
    async def test_dry_run_for_nonexistent_tool(self, registry):
        """Test dry_run mode for a tool that doesn't exist."""
        result = await registry.install_tool("nonexistent_tool", dry_run=True)

        assert result.success is False
        assert "not found in registry" in result.error
        assert result.return_code == -1


class TestInstallToolPermissionHandling:
    """Tests for permission error handling in install_tool()."""

    @pytest.fixture
    def registry(self):
        """Create a fresh registry for each test."""
        return ToolRegistry()

    @pytest.mark.asyncio
    async def test_apt_install_permission_check_as_non_root(self, registry, monkeypatch):
        """Test that apt install fails with proper error when not root."""
        # Mock is_installed to return False so the check proceeds
        monkeypatch.setattr(registry, "is_installed", lambda name: False)
        # Mock os.geteuid to return non-root
        monkeypatch.setattr(os, "geteuid", lambda: 1000)

        result = await registry.install_tool("nmap", dry_run=False)

        assert result.success is False
        assert "Permission denied" in result.error
        assert "root" in result.error.lower()

    @pytest.mark.asyncio
    async def test_apt_install_as_root_succeeds(self, registry, monkeypatch):
        """Test that apt install proceeds when running as root."""
        # Mock os.geteuid to return 0 (root)
        monkeypatch.setattr(os, "geteuid", lambda: 0)
        # Mock is_installed to return False so installation proceeds
        monkeypatch.setattr(registry, "is_installed", lambda name: False)

        # Create a mock subprocess that succeeds
        async def mock_create_subprocess_exec(*args, **kwargs):
            class MockProcess:
                returncode = 0

                async def communicate(self):
                    return b"Installing nmap...", b""

            return MockProcess()

        monkeypatch.setattr(
            asyncio, "create_subprocess_exec", mock_create_subprocess_exec
        )

        result = await registry.install_tool("nmap", dry_run=False)

        assert result.success is True
        assert "Installing nmap" in result.output


class TestInstallToolErrorHandling:
    """Tests for error handling in install_tool()."""

    @pytest.fixture
    def registry(self):
        """Create a fresh registry for each test."""
        return ToolRegistry()

    @pytest.mark.asyncio
    async def test_nonexistent_tool_returns_failure(self, registry):
        """Test that installing a nonexistent tool returns failure."""
        result = await registry.install_tool("nonexistent_tool")

        assert result.success is False
        assert "not found in registry" in result.error
        assert result.return_code == -1

    @pytest.mark.asyncio
    async def test_binary_tool_returns_manual_install_message(self, registry):
        """Test that binary tools return manual installation message."""
        # Add a binary tool to the registry for testing
        registry._tools["test_binary"] = ToolConfig(
            name="test_binary",
            description="A test binary tool",
            install_type=InstallType.BINARY,
            install_args="https://example.com/download",
            check_command="test_binary --version",
        )

        result = await registry.install_tool("test_binary")

        assert result.success is False
        assert "manual installation" in result.error.lower()

    @pytest.mark.asyncio
    async def test_command_not_found_error(self, registry, monkeypatch):
        """Test handling of FileNotFoundError when command doesn't exist."""
        monkeypatch.setattr(os, "geteuid", lambda: 0)
        monkeypatch.setattr(registry, "is_installed", lambda name: False)

        async def mock_create_subprocess_exec(*args, **kwargs):
            raise FileNotFoundError("apt-get not found")

        monkeypatch.setattr(
            asyncio, "create_subprocess_exec", mock_create_subprocess_exec
        )

        result = await registry.install_tool("nmap")

        assert result.success is False
        assert "Command not found" in result.error

    @pytest.mark.asyncio
    async def test_generic_exception_handling(self, registry, monkeypatch):
        """Test handling of generic exceptions during installation."""
        monkeypatch.setattr(os, "geteuid", lambda: 0)
        monkeypatch.setattr(registry, "is_installed", lambda name: False)

        async def mock_create_subprocess_exec(*args, **kwargs):
            raise RuntimeError("Unexpected error")

        monkeypatch.setattr(
            asyncio, "create_subprocess_exec", mock_create_subprocess_exec
        )

        result = await registry.install_tool("nmap")

        assert result.success is False
        assert "Failed to install" in result.error

    @pytest.mark.asyncio
    async def test_subprocess_failure_returns_failure(self, registry, monkeypatch):
        """Test that subprocess returning non-zero code returns failure."""
        monkeypatch.setattr(os, "geteuid", lambda: 0)
        monkeypatch.setattr(registry, "is_installed", lambda name: False)

        async def mock_create_subprocess_exec(*args, **kwargs):
            class MockProcess:
                returncode = 100

                async def communicate(self):
                    return b"", b"E: Unable to locate package"

            return MockProcess()

        monkeypatch.setattr(
            asyncio, "create_subprocess_exec", mock_create_subprocess_exec
        )

        result = await registry.install_tool("nmap")

        assert result.success is False
        assert result.return_code == 100
        assert "Unable to locate package" in result.error


class TestInstallToolAsyncExecution:
    """Tests for async execution behavior of install_tool()."""

    @pytest.fixture
    def registry(self):
        """Create a fresh registry for each test."""
        return ToolRegistry()

    @pytest.mark.asyncio
    async def test_install_tool_is_coroutine(self, registry):
        """Test that install_tool returns a coroutine."""
        coro = registry.install_tool("nmap", dry_run=True)
        assert asyncio.iscoroutine(coro)
        result = await coro
        assert isinstance(result, InstallResult)

    @pytest.mark.asyncio
    async def test_install_tool_uses_asyncio_subprocess(self, registry, monkeypatch):
        """Test that install_tool uses asyncio.create_subprocess_exec."""
        monkeypatch.setattr(os, "geteuid", lambda: 0)
        monkeypatch.setattr(registry, "is_installed", lambda name: False)

        subprocess_called = False

        async def mock_create_subprocess_exec(*args, **kwargs):
            nonlocal subprocess_called
            subprocess_called = True
            # Verify it's being called with correct args
            assert args[0] == "apt-get"
            assert args[1] == "install"
            assert args[2] == "-y"
            assert args[3] == "nmap"

            class MockProcess:
                returncode = 0

                async def communicate(self):
                    return b"Success", b""

            return MockProcess()

        monkeypatch.setattr(
            asyncio, "create_subprocess_exec", mock_create_subprocess_exec
        )

        result = await registry.install_tool("nmap")

        assert subprocess_called is True
        assert result.success is True

    @pytest.mark.asyncio
    async def test_pip_install_command_structure(self, registry, monkeypatch):
        """Test that pip install uses correct command structure."""
        monkeypatch.setattr(registry, "is_installed", lambda name: False)

        captured_args = None

        async def mock_create_subprocess_exec(*args, **kwargs):
            nonlocal captured_args
            captured_args = args

            class MockProcess:
                returncode = 0

                async def communicate(self):
                    return b"Successfully installed crackmapexec", b""

            return MockProcess()

        monkeypatch.setattr(
            asyncio, "create_subprocess_exec", mock_create_subprocess_exec
        )

        result = await registry.install_tool("crackmapexec")

        assert result.success is True
        assert captured_args is not None
        # pip now uses sys.executable -m pip for current Python environment
        assert captured_args[0] == sys.executable
        assert captured_args[1] == "-m"
        assert captured_args[2] == "pip"
        assert captured_args[3] == "install"
        assert captured_args[4] == "crackmapexec"


class TestInstallToolOutputCapture:
    """Tests for output capture in install_tool()."""

    @pytest.fixture
    def registry(self):
        """Create a fresh registry for each test."""
        return ToolRegistry()

    @pytest.mark.asyncio
    async def test_captures_stdout(self, registry, monkeypatch):
        """Test that stdout is captured in the result."""
        monkeypatch.setattr(os, "geteuid", lambda: 0)
        monkeypatch.setattr(registry, "is_installed", lambda name: False)

        async def mock_create_subprocess_exec(*args, **kwargs):
            class MockProcess:
                returncode = 0

                async def communicate(self):
                    return (
                        b"Reading package lists...\nBuilding dependency tree...\nInstalling nmap",
                        b"",
                    )

            return MockProcess()

        monkeypatch.setattr(
            asyncio, "create_subprocess_exec", mock_create_subprocess_exec
        )

        result = await registry.install_tool("nmap")

        assert result.success is True
        assert "Installing nmap" in result.output
        assert "Reading package lists" in result.output

    @pytest.mark.asyncio
    async def test_captures_stderr_on_failure(self, registry, monkeypatch):
        """Test that stderr is captured on failure."""
        monkeypatch.setattr(os, "geteuid", lambda: 0)
        monkeypatch.setattr(registry, "is_installed", lambda name: False)

        async def mock_create_subprocess_exec(*args, **kwargs):
            class MockProcess:
                returncode = 1

                async def communicate(self):
                    return b"", b"E: Unable to locate package nonexistent"

            return MockProcess()

        monkeypatch.setattr(
            asyncio, "create_subprocess_exec", mock_create_subprocess_exec
        )

        result = await registry.install_tool("nmap")

        assert result.success is False
        assert "Unable to locate package" in result.error

    @pytest.mark.asyncio
    async def test_command_included_in_result(self, registry, monkeypatch):
        """Test that the executed command is included in the result."""
        monkeypatch.setattr(os, "geteuid", lambda: 0)
        monkeypatch.setattr(registry, "is_installed", lambda name: False)

        async def mock_create_subprocess_exec(*args, **kwargs):
            class MockProcess:
                returncode = 0

                async def communicate(self):
                    return b"Success", b""

            return MockProcess()

        monkeypatch.setattr(
            asyncio, "create_subprocess_exec", mock_create_subprocess_exec
        )

        result = await registry.install_tool("nmap")

        assert result.success is True
        assert result.command == "apt-get install -y nmap"
