"""
Comprehensive tests for the Tool Registry module.

This module tests the ToolRegistry, ToolConfig, and InstallType classes
to ensure all 5 MVP tools are properly configured and accessible.
"""

import pytest
from pydantic import ValidationError

from pentest_workflow.tool_registry import (
    InstallType,
    MVP_TOOLS,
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
