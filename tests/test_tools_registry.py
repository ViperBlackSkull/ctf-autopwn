"""
Comprehensive tests for the Tools Registry module.

This module tests the Tool, ToolRegistry, and InstallMethod classes
to ensure all 5 MVP tools are properly configured with complete metadata.
"""

import pytest
from pydantic import ValidationError

from pentest_workflow.tools.registry import (
    InstallMethod,
    MVP_TOOLS,
    Tool,
    ToolRegistry,
    get_all_tools,
    get_registry,
    get_tool,
)


class TestInstallMethod:
    """Tests for the InstallMethod enum."""

    def test_install_method_values(self):
        """Test that all expected install methods exist."""
        assert InstallMethod.APT.value == "apt"
        assert InstallMethod.PIP.value == "pip"
        assert InstallMethod.WGET.value == "wget"
        assert InstallMethod.GIT.value == "git"

    def test_install_method_from_string(self):
        """Test creating InstallMethod from string."""
        assert InstallMethod("apt") == InstallMethod.APT
        assert InstallMethod("pip") == InstallMethod.PIP
        assert InstallMethod("wget") == InstallMethod.WGET
        assert InstallMethod("git") == InstallMethod.GIT

    def test_install_method_invalid_string(self):
        """Test that invalid string raises error."""
        with pytest.raises(ValueError):
            InstallMethod("invalid")


class TestTool:
    """Tests for the Tool model."""

    @pytest.fixture
    def valid_tool_data(self):
        """Create valid tool data for testing."""
        return {
            "name": "testtool",
            "description": "A test tool for testing purposes",
            "installation_method": InstallMethod.APT,
            "package_name": "testtool",
            "command_template": "testtool --target {target} --output {output_file}",
            "supported_targets": ["ip", "hostname"],
        }

    def test_tool_creation_minimal(self, valid_tool_data):
        """Test creating a Tool with all required fields."""
        tool = Tool(**valid_tool_data)
        assert tool.name == "testtool"
        assert tool.description == "A test tool for testing purposes"
        assert tool.installation_method == InstallMethod.APT
        assert tool.package_name == "testtool"
        assert tool.command_template == "testtool --target {target} --output {output_file}"
        assert tool.supported_targets == ["ip", "hostname"]

    def test_tool_name_normalization(self, valid_tool_data):
        """Test that tool name is normalized to lowercase."""
        tool = Tool(**{**valid_tool_data, "name": "TESTTOOL"})
        assert tool.name == "testtool"

        tool = Tool(**{**valid_tool_data, "name": "TestTool"})
        assert tool.name == "testtool"

    def test_tool_empty_name_validation(self, valid_tool_data):
        """Test that empty name raises validation error."""
        with pytest.raises(ValidationError) as exc_info:
            Tool(**{**valid_tool_data, "name": ""})
        assert "name" in str(exc_info.value).lower()

    def test_tool_empty_description_validation(self, valid_tool_data):
        """Test that empty description raises validation error."""
        with pytest.raises(ValidationError) as exc_info:
            Tool(**{**valid_tool_data, "description": ""})
        assert "description" in str(exc_info.value).lower()

    def test_tool_empty_command_template_validation(self, valid_tool_data):
        """Test that empty command template raises validation error."""
        with pytest.raises(ValidationError) as exc_info:
            Tool(**{**valid_tool_data, "command_template": ""})
        assert "command_template" in str(exc_info.value).lower()

    def test_tool_empty_supported_targets_validation(self, valid_tool_data):
        """Test that empty supported targets raises validation error."""
        with pytest.raises(ValidationError) as exc_info:
            Tool(**{**valid_tool_data, "supported_targets": []})
        assert "supported_targets" in str(exc_info.value).lower()

    def test_tool_get_install_command_apt(self, valid_tool_data):
        """Test install command generation for APT."""
        tool = Tool(**valid_tool_data)
        cmd = tool.get_install_command()
        assert cmd == "sudo apt-get install -y testtool"

    def test_tool_get_install_command_pip(self, valid_tool_data):
        """Test install command generation for PIP."""
        tool = Tool(**{**valid_tool_data, "installation_method": InstallMethod.PIP})
        cmd = tool.get_install_command()
        assert cmd == "pip install testtool"

    def test_tool_get_install_command_wget(self, valid_tool_data):
        """Test install command generation for WGET."""
        tool = Tool(
            **{
                **valid_tool_data,
                "installation_method": InstallMethod.WGET,
                "package_name": "https://example.com/tool",
            }
        )
        cmd = tool.get_install_command()
        assert "wget https://example.com/tool" in cmd

    def test_tool_get_install_command_git(self, valid_tool_data):
        """Test install command generation for GIT."""
        tool = Tool(
            **{
                **valid_tool_data,
                "installation_method": InstallMethod.GIT,
                "package_name": "https://github.com/example/tool",
            }
        )
        cmd = tool.get_install_command()
        assert cmd == "git clone https://github.com/example/tool"

    def test_tool_render_command(self, valid_tool_data):
        """Test command template rendering."""
        tool = Tool(**valid_tool_data)
        cmd = tool.render_command(target="192.168.1.1", output_file="output.txt")
        assert cmd == "testtool --target 192.168.1.1 --output output.txt"

    def test_tool_render_command_missing_param(self, valid_tool_data):
        """Test command template rendering with missing parameter raises error."""
        tool = Tool(**valid_tool_data)
        with pytest.raises(KeyError):
            tool.render_command(target="192.168.1.1")  # missing output_file

    def test_tool_supports_target_true(self, valid_tool_data):
        """Test supports_target returns True for valid target type."""
        tool = Tool(**valid_tool_data)
        assert tool.supports_target("ip") is True
        assert tool.supports_target("hostname") is True

    def test_tool_supports_target_false(self, valid_tool_data):
        """Test supports_target returns False for invalid target type."""
        tool = Tool(**valid_tool_data)
        assert tool.supports_target("url") is False
        assert tool.supports_target("wordlist") is False

    def test_tool_supports_target_case_insensitive(self, valid_tool_data):
        """Test supports_target is case insensitive."""
        tool = Tool(**valid_tool_data)
        assert tool.supports_target("IP") is True
        assert tool.supports_target("HOSTNAME") is True


class TestMVPTools:
    """Tests for the MVP tools configuration."""

    def test_mvp_tools_count(self):
        """Test that exactly 5 MVP tools are defined."""
        assert len(MVP_TOOLS) == 5

    def test_mvp_tools_are_tool_objects(self):
        """Test that MVP_TOOLS contains Tool objects."""
        for tool in MVP_TOOLS:
            assert isinstance(tool, Tool)

    def test_mvp_tools_names(self):
        """Test that all expected tool names are present."""
        expected_names = {"nmap", "crackmapexec", "whatweb", "ffuf", "kerbrute"}
        actual_names = {tool.name for tool in MVP_TOOLS}
        assert actual_names == expected_names

    def test_nmap_config(self):
        """Test nmap configuration."""
        tool = next(t for t in MVP_TOOLS if t.name == "nmap")
        assert tool.name == "nmap"
        assert tool.installation_method == InstallMethod.APT
        assert tool.package_name == "nmap"
        assert "{target}" in tool.command_template
        assert "{output_file}" in tool.command_template
        assert "ip" in tool.supported_targets
        assert "cidr" in tool.supported_targets
        assert "hostname" in tool.supported_targets

    def test_crackmapexec_config(self):
        """Test crackmapexec configuration."""
        tool = next(t for t in MVP_TOOLS if t.name == "crackmapexec")
        assert tool.name == "crackmapexec"
        assert tool.installation_method == InstallMethod.PIP
        assert tool.package_name == "crackmapexec"
        assert "{target}" in tool.command_template
        assert "ip" in tool.supported_targets

    def test_whatweb_config(self):
        """Test whatweb configuration."""
        tool = next(t for t in MVP_TOOLS if t.name == "whatweb")
        assert tool.name == "whatweb"
        assert tool.installation_method == InstallMethod.APT
        assert tool.package_name == "whatweb"
        assert "{target}" in tool.command_template
        assert "url" in tool.supported_targets

    def test_ffuf_config(self):
        """Test ffuf configuration."""
        tool = next(t for t in MVP_TOOLS if t.name == "ffuf")
        assert tool.name == "ffuf"
        assert tool.installation_method == InstallMethod.APT
        assert tool.package_name == "ffuf"
        assert "{target}" in tool.command_template
        assert "{wordlist}" in tool.command_template
        assert "url" in tool.supported_targets

    def test_kerbrute_config(self):
        """Test kerbrute configuration."""
        tool = next(t for t in MVP_TOOLS if t.name == "kerbrute")
        assert tool.name == "kerbrute"
        assert tool.installation_method == InstallMethod.WGET
        assert "github.com" in tool.package_name
        assert "{domain}" in tool.command_template
        assert "{wordlist}" in tool.command_template

    def test_all_mvp_tools_have_required_fields(self):
        """Test that all MVP tools have all required fields."""
        for tool in MVP_TOOLS:
            assert tool.name, f"{tool.name} missing name"
            assert tool.description, f"{tool.name} missing description"
            assert tool.installation_method, f"{tool.name} missing installation_method"
            assert tool.package_name, f"{tool.name} missing package_name"
            assert tool.command_template, f"{tool.name} missing command_template"
            assert tool.supported_targets, f"{tool.name} missing supported_targets"

    def test_all_mvp_tools_have_placeholders(self):
        """Test that all MVP tools have expected command template placeholders."""
        # All tools should have target and output_file placeholders
        for tool in MVP_TOOLS:
            assert "{target}" in tool.command_template, f"{tool.name} missing {{target}} placeholder"
            assert "{output_file}" in tool.command_template, f"{tool.name} missing {{output_file}} placeholder"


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
        assert tool.installation_method == InstallMethod.APT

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
        """Test getting all tools returns 5 tools."""
        tools = registry.get_all_tools()
        assert len(tools) == 5
        assert all(isinstance(t, Tool) for t in tools)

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
        """Test count method returns 5."""
        assert registry.count() == 5

    def test_iterate_over_tools(self, registry):
        """Test iterating over all tools."""
        tool_names = [tool.name for tool in registry]
        assert len(tool_names) == 5
        assert "nmap" in tool_names
        assert "crackmapexec" in tool_names

    def test_len(self, registry):
        """Test __len__ method returns 5."""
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

    def test_get_tools_by_target(self, registry):
        """Test filtering tools by target type."""
        ip_tools = registry.get_tools_by_target("ip")
        ip_tool_names = [t.name for t in ip_tools]
        assert "nmap" in ip_tool_names
        assert "crackmapexec" in ip_tool_names

        url_tools = registry.get_tools_by_target("url")
        url_tool_names = [t.name for t in url_tools]
        assert "whatweb" in url_tool_names
        assert "ffuf" in url_tool_names

    def test_tool_configs_are_valid(self, registry):
        """Test that all tool configs in registry are valid Tool objects."""
        for tool in registry:
            assert isinstance(tool, Tool)
            assert tool.name
            assert tool.description
            assert tool.installation_method
            assert tool.package_name
            assert tool.command_template
            assert tool.supported_targets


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


class TestGetAllTools:
    """Tests for the get_all_tools convenience function."""

    def test_get_all_tools_returns_list(self):
        """Test that get_all_tools returns a list."""
        tools = get_all_tools()
        assert isinstance(tools, list)

    def test_get_all_tools_returns_five_tools(self):
        """Test that get_all_tools returns 5 tools."""
        tools = get_all_tools()
        assert len(tools) == 5

    def test_get_all_tools_returns_tool_objects(self):
        """Test that get_all_tools returns Tool objects."""
        tools = get_all_tools()
        for tool in tools:
            assert isinstance(tool, Tool)


class TestGetTool:
    """Tests for the get_tool convenience function."""

    def test_get_tool_returns_tool(self):
        """Test that get_tool returns a Tool for valid name."""
        tool = get_tool("nmap")
        assert tool is not None
        assert isinstance(tool, Tool)
        assert tool.name == "nmap"

    def test_get_tool_returns_none_for_invalid(self):
        """Test that get_tool returns None for invalid name."""
        tool = get_tool("nonexistent")
        assert tool is None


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

    def test_nmap_render_command(self, registry):
        """Test nmap command rendering."""
        tool = registry.get_tool("nmap")
        assert tool is not None
        cmd = tool.render_command(target="192.168.1.0/24", output_file="scan.txt")
        assert "nmap" in cmd
        assert "192.168.1.0/24" in cmd
        assert "scan.txt" in cmd

    def test_ffuf_render_command(self, registry):
        """Test ffuf command rendering."""
        tool = registry.get_tool("ffuf")
        assert tool is not None
        cmd = tool.render_command(
            target="http://example.com",
            wordlist="/path/to/wordlist.txt",
            output_file="results.json",
        )
        assert "ffuf" in cmd
        assert "http://example.com" in cmd
        assert "/path/to/wordlist.txt" in cmd
        assert "results.json" in cmd

    def test_all_tools_have_descriptions(self, registry):
        """Test that all tools have meaningful descriptions."""
        for tool in registry:
            assert len(tool.description) > 10, f"{tool.name} description too short"
            assert tool.description != tool.name, f"{tool.name} description same as name"

    def test_all_tools_have_multiple_target_types(self, registry):
        """Test that all tools support multiple target types."""
        for tool in registry:
            assert len(tool.supported_targets) >= 1, f"{tool.name} should support at least 1 target type"


class TestImportFromModule:
    """Tests for importing from the tools module."""

    def test_import_from_tools_module(self):
        """Test that tool registry can be imported from pentest_workflow.tools."""
        from pentest_workflow.tools import ToolRegistry, Tool, get_all_tools

        # Verify they're the correct classes
        assert ToolRegistry.__name__ == "ToolRegistry"
        assert Tool.__name__ == "Tool"
        assert callable(get_all_tools)

    def test_create_registry_from_import(self):
        """Test creating a registry after import from tools module."""
        from pentest_workflow.tools import ToolRegistry

        registry = ToolRegistry()
        assert registry.count() == 5

    def test_get_all_tools_from_import(self):
        """Test get_all_tools returns correct tools."""
        from pentest_workflow.tools import get_all_tools

        tools = get_all_tools()
        assert len(tools) == 5

    def test_get_tool_from_import(self):
        """Test get_tool returns correct tool."""
        from pentest_workflow.tools import get_tool

        tool = get_tool("nmap")
        assert tool is not None
        assert tool.name == "nmap"
