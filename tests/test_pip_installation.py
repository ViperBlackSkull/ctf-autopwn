"""
Comprehensive tests for pip package installation logic.

This module tests the install_tool() method specifically for pip packages,
including proper command structure, error handling, cache updates, and
verification that the current Python environment is used.

Tests use mocks to avoid actually installing packages during testing.
"""

import asyncio
import sys
from unittest.mock import AsyncMock, patch

import pytest

from pentest_workflow.tool_registry import (
    InstallResult,
    InstallType,
    ToolConfig,
    ToolRegistry,
    get_registry,
)


class TestPipInstallationCommandStructure:
    """Tests for verifying pip install command is called with correct flags."""

    @pytest.fixture
    def registry(self):
        """Create a fresh registry for each test."""
        return ToolRegistry()

    @pytest.mark.asyncio
    async def test_pip_install_uses_correct_command_structure(self, registry):
        """Test that pip install uses the correct command structure."""
        captured_args = None

        async def mock_create_subprocess_exec(*args, **kwargs):
            nonlocal captured_args
            captured_args = args

            class MockProcess:
                returncode = 0

                async def communicate(self):
                    return b"Successfully installed crackmapexec", b""

            return MockProcess()

        with patch('asyncio.create_subprocess_exec', side_effect=mock_create_subprocess_exec):
            result = await registry.install_tool("crackmapexec")

            assert result.success is True
            assert captured_args is not None
            # Should use sys.executable -m pip for current Python environment
            assert captured_args[0] == sys.executable
            assert captured_args[1] == "-m"
            assert captured_args[2] == "pip"
            assert captured_args[3] == "install"
            assert captured_args[4] == "crackmapexec"

    @pytest.mark.asyncio
    async def test_pip_install_command_includes_package_name(self, registry):
        """Test that pip install command includes the correct package name."""
        captured_args = None

        async def mock_create_subprocess_exec(*args, **kwargs):
            nonlocal captured_args
            captured_args = args

            class MockProcess:
                returncode = 0

                async def communicate(self):
                    return b"Successfully installed", b""

            return MockProcess()

        with patch('asyncio.create_subprocess_exec', side_effect=mock_create_subprocess_exec):
            result = await registry.install_tool("crackmapexec")

            assert result.success is True
            assert "crackmapexec" in captured_args

    @pytest.mark.asyncio
    async def test_pip_install_uses_current_python_environment(self, registry):
        """Test that pip installation uses the current Python interpreter."""
        captured_args = None

        async def mock_create_subprocess_exec(*args, **kwargs):
            nonlocal captured_args
            captured_args = args

            class MockProcess:
                returncode = 0

                async def communicate(self):
                    return b"Success", b""

            return MockProcess()

        with patch('asyncio.create_subprocess_exec', side_effect=mock_create_subprocess_exec):
            await registry.install_tool("crackmapexec")

            # Should use sys.executable to ensure current Python environment
            assert captured_args[0] == sys.executable
            assert "-m" in captured_args
            assert "pip" in captured_args

    @pytest.mark.asyncio
    async def test_dry_run_shows_correct_pip_command(self, registry):
        """Test that dry_run mode shows the correct pip command."""
        result = await registry.install_tool("crackmapexec", dry_run=True)

        assert result.success is True
        assert sys.executable in result.command
        assert "-m" in result.command
        assert "pip" in result.command
        assert "install" in result.command
        assert "crackmapexec" in result.command


class TestPipInstallationAlreadyInstalled:
    """Tests for checking if tool is already installed before installation."""

    @pytest.fixture
    def registry(self):
        """Create a fresh registry for each test."""
        return ToolRegistry()

    @pytest.mark.asyncio
    async def test_install_skips_if_already_installed(self, registry):
        """Test that install_tool skips installation if tool is already installed."""
        # Mock is_installed to return True
        with patch.object(registry, 'is_installed', return_value=True):
            with patch('asyncio.create_subprocess_exec') as mock_exec:
                result = await registry.install_tool("crackmapexec")

                # Should not call subprocess
                mock_exec.assert_not_called()
                assert result.success is True
                assert "already installed" in result.output.lower()

    @pytest.mark.asyncio
    async def test_install_attempts_if_not_installed(self, registry):
        """Test that install_tool attempts installation if tool is not installed."""
        # Mock is_installed to return False
        with patch.object(registry, 'is_installed', return_value=False):
            mock_process = AsyncMock()
            mock_process.communicate = AsyncMock(return_value=(b"Success", b""))
            mock_process.returncode = 0

            with patch('asyncio.create_subprocess_exec', return_value=mock_process) as mock_exec:
                result = await registry.install_tool("crackmapexec")

                # Should call subprocess
                mock_exec.assert_called_once()
                assert result.success is True

    @pytest.mark.asyncio
    async def test_already_installed_returns_success(self, registry):
        """Test that already installed check returns success result."""
        with patch.object(registry, 'is_installed', return_value=True):
            result = await registry.install_tool("crackmapexec")

            assert result.success is True
            assert result.return_code == 0
            assert result.error == ""


class TestPipInstallationErrorHandling:
    """Tests for error handling when pip install fails."""

    @pytest.fixture
    def registry(self):
        """Create a fresh registry for each test."""
        return ToolRegistry()

    @pytest.mark.asyncio
    async def test_pip_install_package_not_found(self, registry):
        """Test handling when pip cannot find the package."""
        with patch.object(registry, 'is_installed', return_value=False):
            mock_process = AsyncMock()
            mock_process.communicate = AsyncMock(
                return_value=(
                    b"",
                    b"ERROR: Could not find a version that satisfies the requirement nonexistent"
                )
            )
            mock_process.returncode = 1

            with patch('asyncio.create_subprocess_exec', return_value=mock_process):
                result = await registry.install_tool("crackmapexec")

                assert result.success is False
                assert result.return_code == 1
                assert "Could not find" in result.error or "requirement" in result.error.lower()

    @pytest.mark.asyncio
    async def test_pip_install_permission_denied(self, registry):
        """Test handling when pip install fails due to permission error."""
        with patch.object(registry, 'is_installed', return_value=False):
            with patch('asyncio.create_subprocess_exec', side_effect=PermissionError("Access denied")):
                result = await registry.install_tool("crackmapexec")

                assert result.success is False
                assert "Permission denied" in result.error
                assert result.return_code == -1

    @pytest.mark.asyncio
    async def test_pip_command_not_found(self, registry):
        """Test handling when pip is not available."""
        with patch.object(registry, 'is_installed', return_value=False):
            with patch('asyncio.create_subprocess_exec', side_effect=FileNotFoundError("pip not found")):
                result = await registry.install_tool("crackmapexec")

                assert result.success is False
                assert "Command not found" in result.error
                assert result.return_code == -1

    @pytest.mark.asyncio
    async def test_pip_install_network_error(self, registry):
        """Test handling when pip install fails due to network error."""
        with patch.object(registry, 'is_installed', return_value=False):
            mock_process = AsyncMock()
            mock_process.communicate = AsyncMock(
                return_value=(
                    b"",
                    b"ERROR: Could not fetch URL https://pypi.org/simple/crackmapexec/"
                )
            )
            mock_process.returncode = 1

            with patch('asyncio.create_subprocess_exec', return_value=mock_process):
                result = await registry.install_tool("crackmapexec")

                assert result.success is False
                assert result.return_code == 1

    @pytest.mark.asyncio
    async def test_pip_install_unexpected_exception(self, registry):
        """Test handling of unexpected exceptions during pip install."""
        with patch.object(registry, 'is_installed', return_value=False):
            with patch('asyncio.create_subprocess_exec', side_effect=RuntimeError("Unexpected error")):
                result = await registry.install_tool("crackmapexec")

                assert result.success is False
                assert "Failed to install" in result.error
                assert result.return_code == -1


class TestPipInstallationCacheUpdate:
    """Tests for verifying cache is updated after installation."""

    @pytest.fixture
    def registry(self):
        """Create a fresh registry for each test."""
        return ToolRegistry()

    @pytest.mark.asyncio
    async def test_cache_cleared_after_successful_install(self, registry):
        """Test that cache entry is cleared after successful pip installation."""
        with patch.object(registry, 'is_installed', return_value=False):
            mock_process = AsyncMock()
            mock_process.communicate = AsyncMock(return_value=(b"Success", b""))
            mock_process.returncode = 0

            # Pre-populate cache with False
            registry._installation_cache["crackmapexec"] = False
            assert "crackmapexec" in registry._installation_cache

            with patch('asyncio.create_subprocess_exec', return_value=mock_process):
                result = await registry.install_tool("crackmapexec")

                assert result.success is True
                # Cache should be cleared for this tool
                assert "crackmapexec" not in registry._installation_cache

    @pytest.mark.asyncio
    async def test_cache_not_cleared_after_failed_install(self, registry):
        """Test that cache is not cleared after failed pip installation."""
        with patch.object(registry, 'is_installed', return_value=False):
            mock_process = AsyncMock()
            mock_process.communicate = AsyncMock(return_value=(b"", b"Error"))
            mock_process.returncode = 1

            # Pre-populate cache
            registry._installation_cache["crackmapexec"] = False

            with patch('asyncio.create_subprocess_exec', return_value=mock_process):
                result = await registry.install_tool("crackmapexec")

                assert result.success is False
                # Cache should still contain the entry
                assert "crackmapexec" in registry._installation_cache
                assert registry._installation_cache["crackmapexec"] is False

    @pytest.mark.asyncio
    async def test_cache_not_modified_if_not_present(self, registry):
        """Test that cache operation handles missing entries gracefully."""
        with patch.object(registry, 'is_installed', return_value=False):
            mock_process = AsyncMock()
            mock_process.communicate = AsyncMock(return_value=(b"Success", b""))
            mock_process.returncode = 0

            # Ensure cache is empty
            assert "crackmapexec" not in registry._installation_cache

            with patch('asyncio.create_subprocess_exec', return_value=mock_process):
                result = await registry.install_tool("crackmapexec")

                assert result.success is True
                # Cache should still be empty (no error raised)
                assert "crackmapexec" not in registry._installation_cache


class TestPipInstallationWithCrackmapexec:
    """Tests specifically for crackmapexec installation (pip package)."""

    @pytest.fixture
    def registry(self):
        """Create a fresh registry for each test."""
        return ToolRegistry()

    @pytest.mark.asyncio
    async def test_crackmapexec_is_pip_package(self, registry):
        """Test that crackmapexec is configured as a pip package."""
        tool = registry.get_tool("crackmapexec")
        assert tool is not None
        assert tool.install_type == InstallType.PIP

    @pytest.mark.asyncio
    async def test_install_crackmapexec_success(self, registry):
        """Test successful installation of crackmapexec."""
        with patch.object(registry, 'is_installed', return_value=False):
            mock_process = AsyncMock()
            mock_process.communicate = AsyncMock(
                return_value=(b"Successfully installed crackmapexec-5.2.2", b"")
            )
            mock_process.returncode = 0

            with patch('asyncio.create_subprocess_exec', return_value=mock_process):
                result = await registry.install_tool("crackmapexec")

                assert result.success is True
                assert result.return_code == 0
                assert "Successfully installed" in result.output

    @pytest.mark.asyncio
    async def test_install_crackmapexec_case_insensitive(self, registry):
        """Test that crackmapexec installation works with different cases."""
        with patch.object(registry, 'is_installed', return_value=False):
            mock_process = AsyncMock()
            mock_process.communicate = AsyncMock(return_value=(b"Success", b""))
            mock_process.returncode = 0

            with patch('asyncio.create_subprocess_exec', return_value=mock_process) as mock_exec:
                # Test lowercase
                result = await registry.install_tool("crackmapexec")
                assert result.success is True

                # Test uppercase
                result = await registry.install_tool("CRACKMAPEXEC")
                assert result.success is True

                # Test mixed case
                result = await registry.install_tool("CrackMapExec")
                assert result.success is True

    @pytest.mark.asyncio
    async def test_install_crackmapexec_output_capture(self, registry):
        """Test that crackmapexec installation output is captured."""
        with patch.object(registry, 'is_installed', return_value=False):
            expected_output = b"Collecting crackmapexec\nDownloading crackmapexec-5.2.2\nInstalling collected packages\nSuccessfully installed crackmapexec-5.2.2"
            mock_process = AsyncMock()
            mock_process.communicate = AsyncMock(return_value=(expected_output, b""))
            mock_process.returncode = 0

            with patch('asyncio.create_subprocess_exec', return_value=mock_process):
                result = await registry.install_tool("crackmapexec")

                assert result.success is True
                assert "Collecting crackmapexec" in result.output
                assert "Successfully installed" in result.output


class TestPipInstallationSuccessStatus:
    """Tests for verifying success/failure status is returned correctly."""

    @pytest.fixture
    def registry(self):
        """Create a fresh registry for each test."""
        return ToolRegistry()

    @pytest.mark.asyncio
    async def test_success_result_has_correct_attributes(self, registry):
        """Test that successful installation returns correct InstallResult."""
        with patch.object(registry, 'is_installed', return_value=False):
            mock_process = AsyncMock()
            mock_process.communicate = AsyncMock(return_value=(b"Success", b""))
            mock_process.returncode = 0

            with patch('asyncio.create_subprocess_exec', return_value=mock_process):
                result = await registry.install_tool("crackmapexec")

                assert isinstance(result, InstallResult)
                assert result.success is True
                assert result.return_code == 0
                assert result.error == ""
                assert result.command != ""

    @pytest.mark.asyncio
    async def test_failure_result_has_correct_attributes(self, registry):
        """Test that failed installation returns correct InstallResult."""
        with patch.object(registry, 'is_installed', return_value=False):
            mock_process = AsyncMock()
            mock_process.communicate = AsyncMock(return_value=(b"", b"Error"))
            mock_process.returncode = 1

            with patch('asyncio.create_subprocess_exec', return_value=mock_process):
                result = await registry.install_tool("crackmapexec")

                assert isinstance(result, InstallResult)
                assert result.success is False
                assert result.return_code == 1
                assert result.error != ""

    @pytest.mark.asyncio
    async def test_result_bool_conversion(self, registry):
        """Test that InstallResult can be used in boolean context."""
        with patch.object(registry, 'is_installed', return_value=False):
            # Success case
            mock_process = AsyncMock()
            mock_process.communicate = AsyncMock(return_value=(b"Success", b""))
            mock_process.returncode = 0

            with patch('asyncio.create_subprocess_exec', return_value=mock_process):
                result = await registry.install_tool("crackmapexec")
                assert bool(result) is True
                assert result  # Truthy

        with patch.object(registry, 'is_installed', return_value=False):
            # Failure case
            mock_process = AsyncMock()
            mock_process.communicate = AsyncMock(return_value=(b"", b"Error"))
            mock_process.returncode = 1

            with patch('asyncio.create_subprocess_exec', return_value=mock_process):
                result = await registry.install_tool("crackmapexec")
                assert bool(result) is False
                assert not result  # Falsy


class TestPipInstallationNonExistentTool:
    """Tests for handling non-existent tool installation requests."""

    @pytest.fixture
    def registry(self):
        """Create a fresh registry for each test."""
        return ToolRegistry()

    @pytest.mark.asyncio
    async def test_nonexistent_tool_returns_failure(self, registry):
        """Test that installing a non-existent tool returns failure."""
        result = await registry.install_tool("nonexistent_pip_package_xyz")

        assert result.success is False
        assert "not found in registry" in result.error
        assert result.return_code == -1

    @pytest.mark.asyncio
    async def test_nonexistent_tool_does_not_call_subprocess(self, registry):
        """Test that non-existent tool doesn't attempt subprocess call."""
        with patch('asyncio.create_subprocess_exec') as mock_exec:
            await registry.install_tool("nonexistent_pip_package_xyz")

            mock_exec.assert_not_called()


class TestPipInstallationAsyncBehavior:
    """Tests for async behavior of pip installation."""

    @pytest.fixture
    def registry(self):
        """Create a fresh registry for each test."""
        return ToolRegistry()

    @pytest.mark.asyncio
    async def test_install_is_coroutine_function(self, registry):
        """Test that install_tool is a coroutine function."""
        import asyncio
        assert asyncio.iscoroutinefunction(registry.install_tool)

    @pytest.mark.asyncio
    async def test_install_uses_asyncio_subprocess(self, registry):
        """Test that pip installation uses asyncio subprocess."""
        with patch.object(registry, 'is_installed', return_value=False):
            mock_process = AsyncMock()
            mock_process.communicate = AsyncMock(return_value=(b"Success", b""))
            mock_process.returncode = 0

            with patch('asyncio.create_subprocess_exec', return_value=mock_process) as mock_exec:
                await registry.install_tool("crackmapexec")

                # Verify asyncio.create_subprocess_exec was called
                mock_exec.assert_called_once()
                # Verify it was called with stdout and stderr pipes
                call_kwargs = mock_exec.call_args[1]
                assert call_kwargs.get('stdout') == asyncio.subprocess.PIPE
                assert call_kwargs.get('stderr') == asyncio.subprocess.PIPE


class TestPipInstallationWithRegistry:
    """Tests for pip installation using global registry."""

    @pytest.mark.asyncio
    async def test_get_registry_install_pip_tool(self):
        """Test that global registry can install pip tools."""
        registry = get_registry()

        with patch.object(registry, 'is_installed', return_value=False):
            mock_process = AsyncMock()
            mock_process.communicate = AsyncMock(return_value=(b"Success", b""))
            mock_process.returncode = 0

            with patch('asyncio.create_subprocess_exec', return_value=mock_process):
                result = await registry.install_tool("crackmapexec")

                assert result.success is True


class TestPipInstallationCustomTool:
    """Tests for installing custom pip tools added to the registry."""

    @pytest.fixture
    def registry(self):
        """Create a fresh registry for each test."""
        return ToolRegistry()

    @pytest.mark.asyncio
    async def test_install_custom_pip_tool(self, registry):
        """Test installing a custom pip tool added to the registry."""
        # Add a custom pip tool
        registry._tools["custom_pip_tool"] = ToolConfig(
            name="custom_pip_tool",
            description="A custom pip tool for testing",
            install_type=InstallType.PIP,
            install_args="custom-package==1.0.0",
            check_command="custom_pip_tool --version",
        )

        with patch.object(registry, 'is_installed', return_value=False):
            captured_args = None

            async def mock_create_subprocess_exec(*args, **kwargs):
                nonlocal captured_args
                captured_args = args

                class MockProcess:
                    returncode = 0

                    async def communicate(self):
                        return b"Success", b""

                return MockProcess()

            with patch('asyncio.create_subprocess_exec', side_effect=mock_create_subprocess_exec):
                result = await registry.install_tool("custom_pip_tool")

                assert result.success is True
                assert captured_args is not None
                assert "custom-package==1.0.0" in captured_args
