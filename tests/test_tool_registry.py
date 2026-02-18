"""
Comprehensive tests for the Tool Registry module.

This module tests the ToolRegistry, ToolConfig, and InstallType classes
to ensure all 5 MVP tools are properly configured and accessible.
"""

import pytest
from pydantic import ValidationError

from pentest_workflow.tool_registry import (
    InstallResult,
    InstallType,
    MVP_TOOLS,
    TOOL_ALIASES,
    ToolConfig,
    ToolRegistry,
    get_registry,
)


class TestInstallType:
    """Tests for the InstallType enum."""

    def test_install_type_values(self):
        """Test that all expected install types exist."""
        assert InstallType.APT.value == "apt"
        assert InstallType.PIP.value == "pip"
        assert InstallType.WGET.value == "wget"
        assert InstallType.GO.value == "go"
        assert InstallType.BINARY.value == "binary"

    def test_install_type_from_string(self):
        """Test creating InstallType from string."""
        assert InstallType("apt") == InstallType.APT
        assert InstallType("pip") == InstallType.PIP
        assert InstallType("wget") == InstallType.WGET

    def test_install_type_invalid_string(self):
        """Test that invalid string raises error."""
        with pytest.raises(ValueError):
            InstallType("invalid")


class TestToolConfig:
    """Tests for the ToolConfig model."""

    @pytest.fixture
    def valid_tool_config(self):
        """Create a valid tool configuration for testing."""
        return {
            "name": "testtool",
            "description": "A test tool for testing",
            "install_type": InstallType.APT,
            "install_args": "testtool",
            "check_command": "testtool --version",
        }

    def test_tool_config_creation_minimal(self, valid_tool_config):
        """Test creating a ToolConfig with minimal required fields."""
        config = ToolConfig(**valid_tool_config)
        assert config.name == "testtool"
        assert config.description == "A test tool for testing"
        assert config.install_type == InstallType.APT
        assert config.install_args == "testtool"
        assert config.check_command == "testtool --version"
        assert config.version_flag == "--version"  # default
        assert config.category == "general"  # default

    def test_tool_config_creation_all_fields(self, valid_tool_config):
        """Test creating a ToolConfig with all fields."""
        config = ToolConfig(
            **valid_tool_config,
            version_flag="-V",
            category="scanner",
        )
        assert config.version_flag == "-V"
        assert config.category == "scanner"

    def test_tool_config_name_normalization(self, valid_tool_config):
        """Test that tool name is normalized to lowercase."""
        config = ToolConfig(**{**valid_tool_config, "name": "TESTTOOL"})
        assert config.name == "testtool"

        config = ToolConfig(**{**valid_tool_config, "name": "TestTool"})
        assert config.name == "testtool"

    def test_tool_config_empty_name_validation(self, valid_tool_config):
        """Test that empty name raises validation error."""
        with pytest.raises(ValidationError) as exc_info:
            ToolConfig(**{**valid_tool_config, "name": ""})
        # Pydantic min_length constraint triggers first for empty string
        assert "name" in str(exc_info.value).lower()
        assert "at least 1 character" in str(exc_info.value)

    def test_tool_config_whitespace_name_validation(self, valid_tool_config):
        """Test that whitespace-only name raises validation error."""
        with pytest.raises(ValidationError) as exc_info:
            ToolConfig(**{**valid_tool_config, "name": "   "})
        assert "Tool name cannot be empty" in str(exc_info.value)

    def test_tool_config_empty_check_command_validation(self, valid_tool_config):
        """Test that empty check_command raises validation error."""
        with pytest.raises(ValidationError) as exc_info:
            ToolConfig(**{**valid_tool_config, "check_command": ""})
        # Pydantic min_length constraint triggers first for empty string
        assert "check_command" in str(exc_info.value).lower()
        assert "at least 1 character" in str(exc_info.value)

    def test_tool_config_get_install_command_apt(self, valid_tool_config):
        """Test install command generation for APT."""
        config = ToolConfig(**valid_tool_config)
        cmd = config.get_install_command()
        assert cmd == "sudo apt-get install -y testtool"

    def test_tool_config_get_install_command_pip(self, valid_tool_config):
        """Test install command generation for PIP."""
        config = ToolConfig(**{**valid_tool_config, "install_type": InstallType.PIP})
        cmd = config.get_install_command()
        assert cmd == "pip install testtool"

    def test_tool_config_get_install_command_wget(self, valid_tool_config):
        """Test install command generation for WGET."""
        config = ToolConfig(
            **{
                **valid_tool_config,
                "install_type": InstallType.WGET,
                "install_args": "https://example.com/tool",
            }
        )
        cmd = config.get_install_command()
        assert cmd == "wget https://example.com/tool"

    def test_tool_config_get_install_command_go(self, valid_tool_config):
        """Test install command generation for GO."""
        config = ToolConfig(
            **{
                **valid_tool_config,
                "install_type": InstallType.GO,
                "install_args": "github.com/example/tool@latest",
            }
        )
        cmd = config.get_install_command()
        assert cmd == "go install github.com/example/tool@latest"

    def test_tool_config_get_install_command_binary(self, valid_tool_config):
        """Test install command generation for BINARY."""
        config = ToolConfig(
            **{
                **valid_tool_config,
                "install_type": InstallType.BINARY,
                "install_args": "https://example.com/download",
            }
        )
        cmd = config.get_install_command()
        assert cmd == "Download from: https://example.com/download"


class TestMVPTools:
    """Tests for the MVP tools configuration."""

    def test_mvp_tools_count(self):
        """Test that exactly 5 MVP tools are defined."""
        assert len(MVP_TOOLS) == 5

    def test_mvp_tools_names(self):
        """Test that all expected tool names are present."""
        expected_names = {"nmap", "crackmapexec", "whatweb", "ffuf", "kerbrute"}
        assert set(MVP_TOOLS.keys()) == expected_names

    def test_nmap_config(self):
        """Test nmap configuration."""
        config = MVP_TOOLS["nmap"]
        assert config["name"] == "nmap"
        assert config["install_type"] == InstallType.APT
        assert config["install_args"] == "nmap"
        assert "nmap --version" in config["check_command"]
        assert config["category"] == "scanner"

    def test_crackmapexec_config(self):
        """Test crackmapexec configuration."""
        config = MVP_TOOLS["crackmapexec"]
        assert config["name"] == "crackmapexec"
        assert config["install_type"] == InstallType.PIP
        assert config["install_args"] == "crackmapexec"
        assert config["category"] == "enumerator"

    def test_whatweb_config(self):
        """Test whatweb configuration."""
        config = MVP_TOOLS["whatweb"]
        assert config["name"] == "whatweb"
        assert config["install_type"] == InstallType.APT
        assert config["install_args"] == "whatweb"
        assert config["category"] == "scanner"

    def test_ffuf_config(self):
        """Test ffuf configuration."""
        config = MVP_TOOLS["ffuf"]
        assert config["name"] == "ffuf"
        assert config["install_type"] == InstallType.APT
        assert config["install_args"] == "ffuf"
        assert config["version_flag"] == "-V"
        assert config["category"] == "fuzzer"

    def test_kerbrute_config(self):
        """Test kerbrute configuration."""
        config = MVP_TOOLS["kerbrute"]
        assert config["name"] == "kerbrute"
        assert config["install_type"] == InstallType.WGET
        assert "github.com" in config["install_args"]
        assert config["category"] == "enumerator"

    def test_all_mvp_tools_have_required_fields(self):
        """Test that all MVP tools have all required fields."""
        required_fields = ["name", "description", "install_type", "install_args", "check_command"]

        for tool_name, config in MVP_TOOLS.items():
            for field in required_fields:
                assert field in config, f"{tool_name} missing field: {field}"
                assert config[field], f"{tool_name} has empty field: {field}"


class TestToolRegistry:
    """Tests for the ToolRegistry class."""

    @pytest.fixture
    def registry(self):
        """Create a fresh registry for each test."""
        return ToolRegistry()

    def test_registry_creation(self, registry):
        """Test creating a ToolRegistry instance."""
        assert isinstance(registry, ToolRegistry)
        assert registry.count() == 5

    def test_registry_has_all_mvp_tools(self, registry):
        """Test that registry contains all MVP tools."""
        expected_tools = ["nmap", "crackmapexec", "whatweb", "ffuf", "kerbrute"]
        for tool_name in expected_tools:
            assert registry.has_tool(tool_name), f"Missing tool: {tool_name}"

    def test_get_tool_by_name(self, registry):
        """Test getting a tool by name."""
        tool = registry.get_tool("nmap")
        assert tool is not None
        assert tool.name == "nmap"
        assert tool.install_type == InstallType.APT

    def test_get_tool_by_name_case_insensitive(self, registry):
        """Test that get_tool is case insensitive."""
        tool1 = registry.get_tool("nmap")
        tool2 = registry.get_tool("NMAP")
        tool3 = registry.get_tool("Nmap")

        assert tool1 is not None
        assert tool2 is not None
        assert tool3 is not None
        assert tool1.name == tool2.name == tool3.name

    def test_get_tool_not_found(self, registry):
        """Test getting a non-existent tool returns None."""
        tool = registry.get_tool("nonexistent")
        assert tool is None

    def test_get_all_tools(self, registry):
        """Test getting all tools."""
        tools = registry.get_all_tools()
        assert len(tools) == 5
        assert all(isinstance(t, ToolConfig) for t in tools)

    def test_get_tool_names(self, registry):
        """Test getting all tool names."""
        names = registry.get_tool_names()
        assert len(names) == 5
        assert "nmap" in names
        assert "crackmapexec" in names
        assert "whatweb" in names
        assert "ffuf" in names
        assert "kerbrute" in names

    def test_has_tool(self, registry):
        """Test has_tool method."""
        assert registry.has_tool("nmap") is True
        assert registry.has_tool("nonexistent") is False

    def test_has_tool_case_insensitive(self, registry):
        """Test that has_tool is case insensitive."""
        assert registry.has_tool("NMAP") is True
        assert registry.has_tool("Nmap") is True
        assert registry.has_tool("CRACKMAPEXEC") is True

    def test_count(self, registry):
        """Test count method."""
        assert registry.count() == 5

    def test_iterate_over_tools(self, registry):
        """Test iterating over all tools."""
        tool_names = [tool.name for tool in registry]
        assert len(tool_names) == 5
        assert "nmap" in tool_names
        assert "crackmapexec" in tool_names

    def test_len(self, registry):
        """Test __len__ method."""
        assert len(registry) == 5

    def test_contains(self, registry):
        """Test __contains__ method with 'in' operator."""
        assert "nmap" in registry
        assert "NMAP" in registry  # case insensitive
        assert "nonexistent" not in registry

    def test_getitem(self, registry):
        """Test __getitem__ method with bracket notation."""
        tool = registry["nmap"]
        assert tool.name == "nmap"

    def test_getitem_not_found(self, registry):
        """Test __getitem__ raises KeyError for non-existent tool."""
        with pytest.raises(KeyError) as exc_info:
            _ = registry["nonexistent"]
        assert "nonexistent" in str(exc_info.value)

    def test_tool_configs_are_valid(self, registry):
        """Test that all tool configs in registry are valid ToolConfig objects."""
        for tool in registry:
            assert isinstance(tool, ToolConfig)
            assert tool.name
            assert tool.description
            assert tool.install_type
            assert tool.install_args
            assert tool.check_command

    def test_each_tool_has_required_fields(self, registry):
        """Test that each registered tool has all required configuration fields."""
        for tool in registry:
            assert tool.name, f"Tool missing name"
            assert tool.description, f"Tool {tool.name} missing description"
            assert tool.install_type, f"Tool {tool.name} missing install_type"
            assert tool.install_args, f"Tool {tool.name} missing install_args"
            assert tool.check_command, f"Tool {tool.name} missing check_command"


class TestGetRegistry:
    """Tests for the get_registry convenience function."""

    def test_get_registry_returns_registry(self):
        """Test that get_registry returns a ToolRegistry instance."""
        registry = get_registry()
        assert isinstance(registry, ToolRegistry)

    def test_get_registry_returns_same_instance(self):
        """Test that get_registry returns the same instance (singleton)."""
        registry1 = get_registry()
        registry2 = get_registry()
        assert registry1 is registry2


class TestToolRegistryIntegration:
    """Integration tests for ToolRegistry with actual tool configurations."""

    @pytest.fixture
    def registry(self):
        """Create a fresh registry for integration tests."""
        return ToolRegistry()

    def test_nmap_install_command(self, registry):
        """Test nmap install command generation."""
        tool = registry.get_tool("nmap")
        assert tool is not None
        cmd = tool.get_install_command()
        assert "apt-get" in cmd
        assert "nmap" in cmd

    def test_crackmapexec_install_command(self, registry):
        """Test crackmapexec install command generation."""
        tool = registry.get_tool("crackmapexec")
        assert tool is not None
        cmd = tool.get_install_command()
        assert "pip" in cmd
        assert "crackmapexec" in cmd

    def test_kerbrute_install_command(self, registry):
        """Test kerbrute install command generation."""
        tool = registry.get_tool("kerbrute")
        assert tool is not None
        cmd = tool.get_install_command()
        assert "wget" in cmd
        assert "github.com" in cmd

    def test_tool_categories(self, registry):
        """Test that tools have appropriate categories."""
        scanners = ["nmap", "whatweb"]
        enumerators = ["crackmapexec", "kerbrute"]
        fuzzers = ["ffuf"]

        for name in scanners:
            tool = registry.get_tool(name)
            assert tool is not None
            assert tool.category == "scanner", f"{name} should be a scanner"

        for name in enumerators:
            tool = registry.get_tool(name)
            assert tool is not None
            assert tool.category == "enumerator", f"{name} should be an enumerator"

        for name in fuzzers:
            tool = registry.get_tool(name)
            assert tool is not None
            assert tool.category == "fuzzer", f"{name} should be a fuzzer"

    def test_all_tools_have_descriptions(self, registry):
        """Test that all tools have meaningful descriptions."""
        for tool in registry:
            assert len(tool.description) > 10, f"{tool.name} description too short"
            assert tool.description != tool.name, f"{tool.name} description same as name"


class TestImportFromModule:
    """Tests for importing from the main pentest_workflow module."""

    def test_import_from_main_module(self):
        """Test that tool registry can be imported from pentest_workflow."""
        from pentest_workflow import ToolRegistry, ToolConfig

        # Verify they're the correct classes
        assert ToolRegistry.__name__ == "ToolRegistry"
        assert ToolConfig.__name__ == "ToolConfig"

    def test_create_registry_from_import(self):
        """Test creating a registry after import from main module."""
        from pentest_workflow import ToolRegistry

        registry = ToolRegistry()
        assert registry.count() == 5

    def test_get_tool_from_imported_registry(self):
        """Test getting a tool from an imported registry."""
        from pentest_workflow import ToolRegistry

        registry = ToolRegistry()
        tool = registry.get_tool("nmap")
        assert tool is not None
        assert tool.name == "nmap"


class TestIsInstalled:
    """Tests for the is_installed() method with caching."""

    @pytest.fixture
    def registry(self):
        """Create a fresh registry for each test."""
        return ToolRegistry()

    def test_is_installed_returns_true_for_installed_tool(self, registry):
        """Test that is_installed returns True for a tool in PATH."""
        # python is typically installed on most systems
        result = registry.is_installed("python")
        assert result is True

    def test_is_installed_returns_false_for_nonexistent_tool(self, registry):
        """Test that is_installed returns False for a tool not in PATH."""
        result = registry.is_installed("nonexistent_tool_xyz_12345")
        assert result is False

    def test_is_installed_caches_results(self, registry):
        """Test that calling is_installed twice uses the cache."""
        # Clear any existing cache
        registry.clear_cache()

        # First call - should populate cache
        result1 = registry.is_installed("nonexistent_tool_xyz_12345")
        cached_tools = registry.get_cached_tools()

        # Verify the tool is in the cache
        assert "nonexistent_tool_xyz_12345" in cached_tools
        assert cached_tools["nonexistent_tool_xyz_12345"] is False

        # Second call - should use cache
        result2 = registry.is_installed("nonexistent_tool_xyz_12345")
        assert result1 == result2

    def test_is_installed_caches_installed_tool(self, registry):
        """Test that installed tools are cached correctly."""
        registry.clear_cache()

        # First call for python
        result1 = registry.is_installed("python")
        cached_tools = registry.get_cached_tools()

        # Verify the tool is in the cache
        assert "python" in cached_tools
        assert cached_tools["python"] is True
        assert result1 is True

    def test_clear_cache_removes_all_entries(self, registry):
        """Test that clear_cache removes all cached entries."""
        # Populate cache with some entries
        registry.is_installed("python")
        registry.is_installed("nonexistent_tool_xyz")

        # Verify cache has entries
        cached = registry.get_cached_tools()
        assert len(cached) > 0

        # Clear cache
        registry.clear_cache()

        # Verify cache is empty
        cached = registry.get_cached_tools()
        assert len(cached) == 0

    def test_clear_cache_allows_fresh_lookup(self, registry):
        """Test that after clearing cache, tools are looked up fresh."""
        # Populate cache
        registry.is_installed("python")

        # Clear cache
        registry.clear_cache()

        # Verify cache is empty
        cached = registry.get_cached_tools()
        assert len(cached) == 0

        # New lookup should repopulate cache
        registry.is_installed("python")
        cached = registry.get_cached_tools()
        assert "python" in cached

    def test_is_installed_handles_aliases(self, registry):
        """Test that is_installed handles tool aliases (e.g., python3 -> python)."""
        registry.clear_cache()

        # Check python3 which is an alias for python
        result_alias = registry.is_installed("python3")
        result_canonical = registry.is_installed("python")

        # Both should return the same result
        assert result_alias == result_canonical

        # Both should be cached
        cached = registry.get_cached_tools()
        assert "python3" in cached
        assert "python" in cached

    def test_is_installed_case_insensitive(self, registry):
        """Test that is_installed is case insensitive."""
        registry.clear_cache()

        result1 = registry.is_installed("PYTHON")
        result2 = registry.is_installed("Python")
        result3 = registry.is_installed("python")

        # All should return the same result
        assert result1 == result2 == result3

    def test_is_installed_unregistered_tool(self, registry):
        """Test is_installed for a tool not in the registry but in PATH."""
        registry.clear_cache()

        # 'ls' is not in our registry but is typically installed
        result = registry.is_installed("ls")
        assert result is True

        # Should be cached
        cached = registry.get_cached_tools()
        assert "ls" in cached

    def test_is_installed_registered_tool_not_in_path(self, registry):
        """Test is_installed for a registered tool that's not in PATH."""
        registry.clear_cache()

        # kerbrute is in our registry but likely not installed
        result = registry.is_installed("kerbrute")
        # Result depends on whether kerbrute is actually installed
        # Just verify it returns a boolean and is cached
        assert isinstance(result, bool)

        cached = registry.get_cached_tools()
        assert "kerbrute" in cached


class TestToolAliases:
    """Tests for tool alias functionality."""

    def test_tool_aliases_exist(self):
        """Test that TOOL_ALIASES contains expected aliases."""
        assert "python3" in TOOL_ALIASES
        assert "python2" in TOOL_ALIASES
        assert TOOL_ALIASES["python3"] == "python"
        assert TOOL_ALIASES["python2"] == "python"

    def test_is_installed_uses_aliases(self):
        """Test that is_installed properly uses tool aliases."""
        registry = ToolRegistry()
        registry.clear_cache()

        # python3 should resolve to python via alias
        result_python3 = registry.is_installed("python3")
        result_python = registry.is_installed("python")

        # Both should be the same
        assert result_python3 == result_python

        # Both should be cached with potentially same value
        cached = registry.get_cached_tools()
        assert "python3" in cached
        assert "python" in cached
        assert cached["python3"] == cached["python"]


class TestInstallTool:
    """Tests for the install_tool() async method."""

    @pytest.fixture
    def registry(self):
        """Create a fresh registry for each test."""
        return ToolRegistry()

    @pytest.mark.asyncio
    async def test_install_tool_not_found(self, registry):
        """Test installing a tool that doesn't exist in registry."""
        result = await registry.install_tool("nonexistent_tool")
        assert result.success is False
        assert "not found in registry" in result.error
        assert result.return_code == -1

    @pytest.mark.asyncio
    async def test_install_tool_dry_run_apt(self, registry):
        """Test dry-run mode for apt-based tools."""
        result = await registry.install_tool("nmap", dry_run=True)
        assert result.success is True
        assert "Would execute:" in result.output
        assert "apt-get" in result.command
        assert "nmap" in result.command
        assert "-y" in result.command
        assert result.return_code == 0

    @pytest.mark.asyncio
    async def test_install_tool_dry_run_pip(self, registry):
        """Test dry-run mode for pip-based tools."""
        result = await registry.install_tool("crackmapexec", dry_run=True)
        assert result.success is True
        assert "Would execute:" in result.output
        assert "pip" in result.command
        assert "crackmapexec" in result.command
        assert result.return_code == 0

    @pytest.mark.asyncio
    async def test_install_tool_dry_run_wget(self, registry):
        """Test dry-run mode for wget-based tools."""
        result = await registry.install_tool("kerbrute", dry_run=True)
        assert result.success is True
        assert "Would execute:" in result.output
        assert "wget" in result.command
        assert result.return_code == 0

    @pytest.mark.asyncio
    async def test_install_tool_binary_requires_manual_install(self, registry):
        """Test that binary install type requires manual installation."""
        # Create a mock tool with BINARY install type
        from unittest.mock import patch

        mock_tool = ToolConfig(
            name="test-binary",
            description="Test binary tool",
            install_type=InstallType.BINARY,
            install_args="https://example.com/download",
            check_command="test-binary --version",
        )

        with patch.object(registry, "get_tool", return_value=mock_tool):
            result = await registry.install_tool("test-binary")
            assert result.success is False
            assert "requires manual installation" in result.error
            assert result.return_code == -1

    @pytest.mark.asyncio
    async def test_install_tool_permission_denied_apt(self, registry):
        """Test that apt install fails when not running as root."""
        from unittest.mock import patch

        # Mock os.geteuid to return non-root user (uid != 0) and is_installed to return False
        with patch("pentest_workflow.tool_registry.os.geteuid", return_value=1000):
            with patch.object(registry, "is_installed", return_value=False):
                result = await registry.install_tool("nmap")
                assert result.success is False
                assert "Permission denied" in result.error
                assert "root privileges" in result.error
                assert result.return_code == -1


class TestInstallToolAsyncExecution:
    """Tests for async subprocess execution in install_tool()."""

    @pytest.fixture
    def registry(self):
        """Create a fresh registry for each test."""
        return ToolRegistry()

    @pytest.mark.asyncio
    async def test_install_tool_success_mocked(self, registry):
        """Test successful installation with mocked subprocess."""
        from unittest.mock import patch, AsyncMock, MagicMock

        # Create a mock process that returns success
        mock_process = AsyncMock()
        mock_process.communicate = AsyncMock(return_value=(b"Installation successful", b""))
        mock_process.returncode = 0

        # Mock os.geteuid to return root (0) and is_installed to return False
        with patch("pentest_workflow.tool_registry.os.geteuid", return_value=0):
            with patch.object(registry, "is_installed", return_value=False):
                with patch("asyncio.create_subprocess_exec", return_value=mock_process) as mock_exec:
                    result = await registry.install_tool("nmap")

                    # Verify create_subprocess_exec was called with correct args
                    mock_exec.assert_called_once()
                    call_args = mock_exec.call_args
                    assert "apt-get" in call_args[0]
                    assert "install" in call_args[0]
                    assert "-y" in call_args[0]
                    assert "nmap" in call_args[0]

                    # Verify result
                    assert result.success is True
                    assert result.return_code == 0
                    assert "Installation successful" in result.output
                    assert result.error == ""

    @pytest.mark.asyncio
    async def test_install_tool_failure_mocked(self, registry):
        """Test failed installation with mocked subprocess."""
        from unittest.mock import patch, AsyncMock

        # Create a mock process that returns failure
        mock_process = AsyncMock()
        mock_process.communicate = AsyncMock(return_value=(b"", b"E: Unable to locate package"))
        mock_process.returncode = 100

        with patch("pentest_workflow.tool_registry.os.geteuid", return_value=0):
            with patch.object(registry, "is_installed", return_value=False):
                with patch("asyncio.create_subprocess_exec", return_value=mock_process):
                    result = await registry.install_tool("nmap")

                    assert result.success is False
                    assert result.return_code == 100
                    assert "Unable to locate package" in result.error

    @pytest.mark.asyncio
    async def test_install_tool_handles_file_not_found(self, registry):
        """Test handling when apt-get command is not found."""
        from unittest.mock import patch

        with patch("pentest_workflow.tool_registry.os.geteuid", return_value=0):
            with patch.object(registry, "is_installed", return_value=False):
                with patch(
                    "asyncio.create_subprocess_exec",
                    side_effect=FileNotFoundError("apt-get not found"),
                ):
                    result = await registry.install_tool("nmap")

                    assert result.success is False
                    assert "Command not found" in result.error
                    assert result.return_code == -1

    @pytest.mark.asyncio
    async def test_install_tool_handles_permission_error(self, registry):
        """Test handling of PermissionError during execution."""
        from unittest.mock import patch

        with patch("pentest_workflow.tool_registry.os.geteuid", return_value=0):
            with patch.object(registry, "is_installed", return_value=False):
                with patch(
                    "asyncio.create_subprocess_exec",
                    side_effect=PermissionError("Permission denied"),
                ):
                    result = await registry.install_tool("nmap")

                    assert result.success is False
                    assert "Permission denied" in result.error
                    assert result.return_code == -1

    @pytest.mark.asyncio
    async def test_install_tool_handles_generic_exception(self, registry):
        """Test handling of generic exceptions during execution."""
        from unittest.mock import patch

        with patch("pentest_workflow.tool_registry.os.geteuid", return_value=0):
            with patch.object(registry, "is_installed", return_value=False):
                with patch(
                    "asyncio.create_subprocess_exec",
                    side_effect=RuntimeError("Unexpected error"),
                ):
                    result = await registry.install_tool("nmap")

                    assert result.success is False
                    assert "Failed to install" in result.error
                    assert result.return_code == -1


class TestInstallResult:
    """Tests for the InstallResult dataclass."""

    def test_install_result_success(self):
        """Test creating a successful InstallResult."""
        result = InstallResult(
            success=True,
            output="Installation complete",
            error="",
            return_code=0,
            command="apt-get install -y nmap",
        )
        assert result.success is True
        assert result.output == "Installation complete"
        assert result.error == ""
        assert result.return_code == 0
        assert result.command == "apt-get install -y nmap"

    def test_install_result_failure(self):
        """Test creating a failed InstallResult."""
        result = InstallResult(
            success=False,
            output="",
            error="Package not found",
            return_code=100,
        )
        assert result.success is False
        assert result.error == "Package not found"
        assert result.return_code == 100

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
            error="Error",
            return_code=1,
        )

        assert bool(success_result) is True
        assert bool(failure_result) is False

        # Test in if statement
        if success_result:
            passed = True
        else:
            passed = False
        assert passed is True

    def test_install_result_defaults(self):
        """Test InstallResult default values."""
        result = InstallResult(success=True, output="", error="", return_code=0)
        assert result.command == ""  # default value


class TestInstallToolPipExecution:
    """Tests for pip-based tool installation."""

    @pytest.fixture
    def registry(self):
        """Create a fresh registry for each test."""
        return ToolRegistry()

    @pytest.mark.asyncio
    async def test_install_tool_pip_success_mocked(self, registry):
        """Test successful pip installation with mocked subprocess."""
        from unittest.mock import patch, AsyncMock

        # Create a mock process that returns success
        mock_process = AsyncMock()
        mock_process.communicate = AsyncMock(
            return_value=(b"Successfully installed crackmapexec", b"")
        )
        mock_process.returncode = 0

        with patch.object(registry, "is_installed", return_value=False):
            with patch("asyncio.create_subprocess_exec", return_value=mock_process) as mock_exec:
                result = await registry.install_tool("crackmapexec")

                # Verify create_subprocess_exec was called with pip command
                mock_exec.assert_called_once()
                call_args = mock_exec.call_args[0]
                assert "pip" in call_args
                assert "install" in call_args
                assert "crackmapexec" in call_args

                # Verify result
                assert result.success is True
                assert result.return_code == 0


class TestInstallToolWgetExecution:
    """Tests for wget-based tool installation."""

    @pytest.fixture
    def registry(self):
        """Create a fresh registry for each test."""
        return ToolRegistry()

    @pytest.mark.asyncio
    async def test_install_tool_wget_success_mocked(self, registry):
        """Test successful wget download with mocked subprocess."""
        from unittest.mock import patch, AsyncMock

        # Create a mock process that returns success
        mock_process = AsyncMock()
        mock_process.communicate = AsyncMock(return_value=(b"Downloaded kerbrute", b""))
        mock_process.returncode = 0

        with patch.object(registry, "is_installed", return_value=False):
            with patch("asyncio.create_subprocess_exec", return_value=mock_process) as mock_exec:
                result = await registry.install_tool("kerbrute")

                # Verify create_subprocess_exec was called with wget command
                mock_exec.assert_called_once()
                call_args = mock_exec.call_args[0]
                assert "wget" in call_args
                assert "github.com" in " ".join(call_args)

                # Verify result
                assert result.success is True
                assert result.return_code == 0


class TestInstallToolCacheInvalidation:
    """Tests for cache invalidation after successful installation."""

    @pytest.fixture
    def registry(self):
        """Create a fresh registry for each test."""
        return ToolRegistry()

    @pytest.mark.asyncio
    async def test_successful_install_clears_cache(self, registry):
        """Test that successful installation clears the tool's cache entry."""
        from unittest.mock import patch, AsyncMock

        # Populate cache with existing entry
        registry._installation_cache["nmap"] = False

        # Create a mock process that returns success
        mock_process = AsyncMock()
        mock_process.communicate = AsyncMock(return_value=(b"Installation successful", b""))
        mock_process.returncode = 0

        with patch("pentest_workflow.tool_registry.os.geteuid", return_value=0):
            with patch.object(registry, "is_installed", return_value=False):
                with patch("asyncio.create_subprocess_exec", return_value=mock_process):
                    result = await registry.install_tool("nmap")

                    assert result.success is True
                    # Cache entry should be cleared after successful install
                    assert "nmap" not in registry._installation_cache

    @pytest.mark.asyncio
    async def test_failed_install_preserves_cache(self, registry):
        """Test that failed installation doesn't clear cache."""
        from unittest.mock import patch, AsyncMock

        # Populate cache with existing entry
        registry._installation_cache["nmap"] = False

        # Create a mock process that returns failure
        mock_process = AsyncMock()
        mock_process.communicate = AsyncMock(return_value=(b"", b"Error"))
        mock_process.returncode = 1

        with patch("pentest_workflow.tool_registry.os.geteuid", return_value=0):
            with patch.object(registry, "is_installed", return_value=False):
                with patch("asyncio.create_subprocess_exec", return_value=mock_process):
                    result = await registry.install_tool("nmap")

                    assert result.success is False
                    # Cache entry should still exist after failed install
                    assert "nmap" in registry._installation_cache
