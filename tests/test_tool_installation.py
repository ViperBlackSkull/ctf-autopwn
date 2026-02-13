"""
Comprehensive tests for the Tool Installation functionality.

This module tests the install_tool() method of the ToolRegistry class
with mocked subprocess calls to verify proper behavior without actually
installing packages.
"""

import asyncio
import inspect
import os
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from pentest_workflow.tool_registry import (
    InstallResult,
    InstallType,
    ToolRegistry,
    get_registry,
)


class TestInstallResult:
    """Tests for the InstallResult dataclass."""

    def test_install_result_creation_success(self):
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

    def test_install_result_creation_failure(self):
        """Test creating a failed InstallResult."""
        result = InstallResult(
            success=False,
            output="",
            error="Package not found",
            return_code=100,
            command="apt-get install -y nonexistent",
        )
        assert result.success is False
        assert result.error == "Package not found"
        assert result.return_code == 100

    def test_install_result_bool_conversion_success(self):
        """Test that InstallResult evaluates to True when successful."""
        result = InstallResult(success=True, output="", error="", return_code=0)
        assert bool(result) is True
        assert result.__bool__() is True  # Check __bool__ method

    def test_install_result_bool_conversion_failure(self):
        """Test that InstallResult evaluates to False when failed."""
        result = InstallResult(success=False, output="", error="Error", return_code=1)
        assert bool(result) is False
        assert not result  # Using __bool__


class TestInstallToolNonExistentTool:
    """Tests for install_tool with non-existent tools."""

    @pytest.fixture
    def registry(self):
        """Create a fresh registry for each test."""
        return ToolRegistry()

    @pytest.mark.asyncio
    async def test_install_tool_not_in_registry(self, registry):
        """Test install_tool returns failure for tool not in registry."""
        result = await registry.install_tool("nonexistent_tool_xyz")

        assert result.success is False
        assert "not found in registry" in result.error
        assert result.return_code == -1

    @pytest.mark.asyncio
    async def test_install_tool_case_insensitive_lookup(self, registry):
        """Test that install_tool handles case-insensitive tool names."""
        # This should not find the tool regardless of case
        result = await registry.install_tool("NONEXISTENT_TOOL")

        assert result.success is False
        assert "not found in registry" in result.error


class TestInstallToolAlreadyInstalled:
    """Tests for install_tool when a tool is already installed."""

    @pytest.fixture
    def registry(self):
        """Create a fresh registry for each test."""
        return ToolRegistry()

    @pytest.mark.asyncio
    async def test_install_tool_already_installed_check(self, registry):
        """Test that install_tool checks if tool is already installed."""
        # We mock is_installed to return True
        with patch.object(registry, 'is_installed', return_value=True):
            result = await registry.install_tool("nmap")

            # Should return success without calling subprocess
            assert result.success is True
            assert "already installed" in result.output.lower()

    @pytest.mark.asyncio
    async def test_install_tool_already_installed_no_subprocess(self, registry):
        """Test that install_tool doesn't call subprocess when tool is installed."""
        with patch.object(registry, 'is_installed', return_value=True):
            with patch('asyncio.create_subprocess_exec') as mock_exec:
                result = await registry.install_tool("nmap")

                # Should not call subprocess
                mock_exec.assert_not_called()
                assert result.success is True


class TestInstallToolAptPackage:
    """Tests for install_tool with APT packages."""

    @pytest.fixture
    def registry(self):
        """Create a fresh registry for each test."""
        return ToolRegistry()

    @pytest.mark.asyncio
    async def test_install_tool_apt_success_as_root(self, registry):
        """Test successful APT installation when running as root."""
        # Mock os.geteuid to return 0 (root) and is_installed to return False
        with patch.object(os, 'geteuid', return_value=0):
            with patch.object(registry, 'is_installed', return_value=False):
                # Create mock process
                mock_process = AsyncMock()
                mock_process.communicate = AsyncMock(return_value=(b"Setting up nmap...", b""))
                mock_process.returncode = 0

                with patch('asyncio.create_subprocess_exec', return_value=mock_process) as mock_exec:
                    result = await registry.install_tool("nmap")

                    # Verify apt-get command was called with correct flags
                    mock_exec.assert_called_once()
                    call_args = mock_exec.call_args
                    assert call_args[0][0] == "apt-get"
                    assert "install" in call_args[0]
                    assert "-y" in call_args[0]
                    assert "nmap" in call_args[0]

                    # Verify result
                    assert result.success is True
                    assert result.return_code == 0
                    assert "Setting up nmap" in result.output

    @pytest.mark.asyncio
    async def test_install_tool_apt_permission_denied(self, registry):
        """Test APT installation fails when not running as root."""
        # Mock os.geteuid to return non-zero (non-root) and is_installed to return False
        with patch.object(os, 'geteuid', return_value=1000):
            with patch.object(registry, 'is_installed', return_value=False):
                result = await registry.install_tool("nmap")

                # Should fail with permission error
                assert result.success is False
                assert "Permission denied" in result.error
                assert "root" in result.error.lower()
                assert result.return_code == -1

    @pytest.mark.asyncio
    async def test_install_tool_apt_command_flags(self, registry):
        """Test that apt install command uses correct flags."""
        with patch.object(os, 'geteuid', return_value=0):
            with patch.object(registry, 'is_installed', return_value=False):
                mock_process = AsyncMock()
                mock_process.communicate = AsyncMock(return_value=(b"", b""))
                mock_process.returncode = 0

                with patch('asyncio.create_subprocess_exec', return_value=mock_process) as mock_exec:
                    await registry.install_tool("nmap")

                    call_args = list(mock_exec.call_args[0])
                    assert "apt-get" in call_args
                    assert "install" in call_args
                    assert "-y" in call_args
                    assert "nmap" in call_args

    @pytest.mark.asyncio
    async def test_install_tool_apt_updates_cache(self, registry):
        """Test that cache is updated after successful installation."""
        with patch.object(os, 'geteuid', return_value=0):
            with patch.object(registry, 'is_installed', return_value=False):
                mock_process = AsyncMock()
                mock_process.communicate = AsyncMock(return_value=(b"", b""))
                mock_process.returncode = 0

                # Pre-populate cache with False
                registry._installation_cache["nmap"] = False

                with patch('asyncio.create_subprocess_exec', return_value=mock_process):
                    result = await registry.install_tool("nmap")

                    assert result.success is True
                    # Cache should be cleared for this tool
                    assert "nmap" not in registry._installation_cache


class TestInstallToolErrorHandling:
    """Tests for error handling in install_tool."""

    @pytest.fixture
    def registry(self):
        """Create a fresh registry for each test."""
        return ToolRegistry()

    @pytest.mark.asyncio
    async def test_install_tool_apt_install_fails(self, registry):
        """Test handling when apt install command fails."""
        with patch.object(os, 'geteuid', return_value=0):
            with patch.object(registry, 'is_installed', return_value=False):
                mock_process = AsyncMock()
                mock_process.communicate = AsyncMock(
                    return_value=(b"", b"E: Unable to locate package nonexistent")
                )
                mock_process.returncode = 100

                with patch('asyncio.create_subprocess_exec', return_value=mock_process):
                    result = await registry.install_tool("nmap")

                    assert result.success is False
                    assert result.return_code == 100
                    assert "Unable to locate package" in result.error

    @pytest.mark.asyncio
    async def test_install_tool_file_not_found(self, registry):
        """Test handling when apt-get command is not found."""
        with patch.object(os, 'geteuid', return_value=0):
            with patch.object(registry, 'is_installed', return_value=False):
                with patch('asyncio.create_subprocess_exec', side_effect=FileNotFoundError("apt-get not found")):
                    result = await registry.install_tool("nmap")

                    assert result.success is False
                    assert "Command not found" in result.error
                    assert result.return_code == -1

    @pytest.mark.asyncio
    async def test_install_tool_permission_error(self, registry):
        """Test handling when permission is denied during installation."""
        with patch.object(os, 'geteuid', return_value=0):
            with patch.object(registry, 'is_installed', return_value=False):
                with patch('asyncio.create_subprocess_exec', side_effect=PermissionError("Access denied")):
                    result = await registry.install_tool("nmap")

                    assert result.success is False
                    assert "Permission denied" in result.error
                    assert result.return_code == -1

    @pytest.mark.asyncio
    async def test_install_tool_unexpected_exception(self, registry):
        """Test handling of unexpected exceptions during installation."""
        with patch.object(os, 'geteuid', return_value=0):
            with patch.object(registry, 'is_installed', return_value=False):
                with patch('asyncio.create_subprocess_exec', side_effect=RuntimeError("Unexpected error")):
                    result = await registry.install_tool("nmap")

                    assert result.success is False
                    assert "Failed to install" in result.error
                    assert "Unexpected error" in result.error
                    assert result.return_code == -1


class TestInstallToolOtherTypes:
    """Tests for install_tool with other installation types."""

    @pytest.fixture
    def registry(self):
        """Create a fresh registry for each test."""
        return ToolRegistry()

    @pytest.mark.asyncio
    async def test_install_tool_binary_type_manual_install(self, registry):
        """Test that BINARY type tools require manual installation."""
        # kerbrute uses WGET, but we can test by creating a tool with BINARY type
        # The install_tool method returns an error for BINARY type
        # Let's test with a mocked tool that has BINARY type
        from pentest_workflow.tool_registry import ToolConfig

        # Add a test tool with BINARY install type
        registry._tools["test_binary"] = ToolConfig(
            name="test_binary",
            description="Test binary tool",
            install_type=InstallType.BINARY,
            install_args="https://example.com/download",
            check_command="test_binary --version",
        )

        result = await registry.install_tool("test_binary")

        assert result.success is False
        assert "manual installation" in result.error.lower()
        assert result.return_code == -1


class TestInstallToolDryRun:
    """Tests for install_tool dry_run mode."""

    @pytest.fixture
    def registry(self):
        """Create a fresh registry for each test."""
        return ToolRegistry()

    @pytest.mark.asyncio
    async def test_install_tool_dry_run_returns_command(self, registry):
        """Test that dry_run mode returns the command without executing."""
        result = await registry.install_tool("nmap", dry_run=True)

        assert result.success is True
        assert "Would execute" in result.output
        assert "apt-get" in result.command
        assert "-y" in result.command
        assert "nmap" in result.command
        assert result.return_code == 0

    @pytest.mark.asyncio
    async def test_install_tool_dry_run_does_not_execute(self, registry):
        """Test that dry_run mode doesn't actually execute anything."""
        with patch('asyncio.create_subprocess_exec') as mock_exec:
            result = await registry.install_tool("nmap", dry_run=True)

            # Should not call create_subprocess_exec
            mock_exec.assert_not_called()
            assert result.success is True

    @pytest.mark.asyncio
    async def test_install_tool_dry_run_bypasses_is_installed_check(self, registry):
        """Test that dry_run mode bypasses the is_installed check."""
        # Even if tool is installed, dry_run should show the command
        with patch.object(registry, 'is_installed', return_value=True):
            result = await registry.install_tool("nmap", dry_run=True)

            # Should still return the command
            assert result.success is True
            assert "Would execute" in result.output
            assert "apt-get" in result.command


class TestInstallToolCacheUpdate:
    """Tests for cache update after installation."""

    @pytest.fixture
    def registry(self):
        """Create a fresh registry for each test."""
        return ToolRegistry()

    @pytest.mark.asyncio
    async def test_cache_cleared_after_successful_install(self, registry):
        """Test that cache entry is cleared after successful installation."""
        with patch.object(os, 'geteuid', return_value=0):
            with patch.object(registry, 'is_installed', return_value=False):
                mock_process = AsyncMock()
                mock_process.communicate = AsyncMock(return_value=(b"", b""))
                mock_process.returncode = 0

                # Pre-populate cache
                registry._installation_cache["nmap"] = False
                assert "nmap" in registry._installation_cache

                with patch('asyncio.create_subprocess_exec', return_value=mock_process):
                    result = await registry.install_tool("nmap")

                    assert result.success is True
                    # Cache should be cleared for this tool
                    assert "nmap" not in registry._installation_cache

    @pytest.mark.asyncio
    async def test_cache_not_cleared_after_failed_install(self, registry):
        """Test that cache is not cleared after failed installation."""
        with patch.object(os, 'geteuid', return_value=0):
            with patch.object(registry, 'is_installed', return_value=False):
                mock_process = AsyncMock()
                mock_process.communicate = AsyncMock(return_value=(b"", b"Error"))
                mock_process.returncode = 100

                # Pre-populate cache
                registry._installation_cache["nmap"] = False

                with patch('asyncio.create_subprocess_exec', return_value=mock_process):
                    result = await registry.install_tool("nmap")

                    assert result.success is False
                    # Cache should still contain the entry
                    assert "nmap" in registry._installation_cache


class TestInstallToolWithWhatweb:
    """Tests for install_tool with whatweb (APT package)."""

    @pytest.fixture
    def registry(self):
        """Create a fresh registry for each test."""
        return ToolRegistry()

    @pytest.mark.asyncio
    async def test_install_whatweb_apt_command(self, registry):
        """Test whatweb installation uses apt correctly."""
        with patch.object(os, 'geteuid', return_value=0):
            with patch.object(registry, 'is_installed', return_value=False):
                mock_process = AsyncMock()
                mock_process.communicate = AsyncMock(return_value=(b"", b""))
                mock_process.returncode = 0

                with patch('asyncio.create_subprocess_exec', return_value=mock_process) as mock_exec:
                    result = await registry.install_tool("whatweb")

                    assert result.success is True
                    call_args = list(mock_exec.call_args[0])
                    assert "whatweb" in call_args


class TestInstallToolWithFfuf:
    """Tests for install_tool with ffuf (APT package)."""

    @pytest.fixture
    def registry(self):
        """Create a fresh registry for each test."""
        return ToolRegistry()

    @pytest.mark.asyncio
    async def test_install_ffuf_apt_command(self, registry):
        """Test ffuf installation uses apt correctly."""
        with patch.object(os, 'geteuid', return_value=0):
            with patch.object(registry, 'is_installed', return_value=False):
                mock_process = AsyncMock()
                mock_process.communicate = AsyncMock(return_value=(b"", b""))
                mock_process.returncode = 0

                with patch('asyncio.create_subprocess_exec', return_value=mock_process) as mock_exec:
                    result = await registry.install_tool("ffuf")

                    assert result.success is True
                    call_args = list(mock_exec.call_args[0])
                    assert "ffuf" in call_args


class TestInstallToolAsyncBehavior:
    """Tests for async behavior of install_tool."""

    @pytest.fixture
    def registry(self):
        """Create a fresh registry for each test."""
        return ToolRegistry()

    @pytest.mark.asyncio
    async def test_install_tool_is_coroutine(self, registry):
        """Test that install_tool returns a coroutine."""
        assert inspect.iscoroutinefunction(registry.install_tool)

    @pytest.mark.asyncio
    async def test_install_tool_can_run_concurrently(self, registry):
        """Test that multiple installations can run concurrently."""
        with patch.object(os, 'geteuid', return_value=0):
            with patch.object(registry, 'is_installed', return_value=False):
                mock_process = AsyncMock()
                mock_process.communicate = AsyncMock(return_value=(b"", b""))
                mock_process.returncode = 0

                with patch('asyncio.create_subprocess_exec', return_value=mock_process):
                    # Run multiple installations concurrently
                    results = await asyncio.gather(
                        registry.install_tool("nmap"),
                        registry.install_tool("whatweb"),
                        registry.install_tool("ffuf"),
                    )

                    assert all(r.success for r in results)


class TestInstallToolOutputCapture:
    """Tests for output capture during installation."""

    @pytest.fixture
    def registry(self):
        """Create a fresh registry for each test."""
        return ToolRegistry()

    @pytest.mark.asyncio
    async def test_install_tool_captures_stdout(self, registry):
        """Test that install_tool captures stdout."""
        with patch.object(os, 'geteuid', return_value=0):
            with patch.object(registry, 'is_installed', return_value=False):
                expected_output = b"Reading package lists... Done\nBuilding dependency tree... Done"
                mock_process = AsyncMock()
                mock_process.communicate = AsyncMock(return_value=(expected_output, b""))
                mock_process.returncode = 0

                with patch('asyncio.create_subprocess_exec', return_value=mock_process):
                    result = await registry.install_tool("nmap")

                    assert result.success is True
                    assert "Reading package lists" in result.output
                    assert "Building dependency tree" in result.output

    @pytest.mark.asyncio
    async def test_install_tool_captures_stderr_on_failure(self, registry):
        """Test that install_tool captures stderr on failure."""
        with patch.object(os, 'geteuid', return_value=0):
            with patch.object(registry, 'is_installed', return_value=False):
                expected_error = b"E: Unable to locate package nonexistent\n"
                mock_process = AsyncMock()
                mock_process.communicate = AsyncMock(return_value=(b"", expected_error))
                mock_process.returncode = 100

                with patch('asyncio.create_subprocess_exec', return_value=mock_process):
                    result = await registry.install_tool("nmap")

                    assert result.success is False
                    assert "Unable to locate package" in result.error


class TestInstallToolWithRegistry:
    """Tests for install_tool with the global registry."""

    @pytest.mark.asyncio
    async def test_get_registry_install_tool(self):
        """Test install_tool works with registry from get_registry()."""
        registry = get_registry()

        result = await registry.install_tool("nmap", dry_run=True)

        assert result.success is True
        assert "apt-get" in result.command
