"""
Comprehensive tests for the Tool Selector module.

This module tests the ToolSelector class and its ability to select
appropriate tools based on task type and availability.
"""

import shutil
from unittest.mock import patch

import pytest

from pentest_workflow.models import TaskType
from pentest_workflow.tools.registry import ToolRegistry
from pentest_workflow.tools.selector import (
    TASK_TOOL_MAPPINGS,
    ToolMapping,
    ToolSelector,
    ToolSelectionResult,
    get_selector,
    select_tool,
)


class TestToolSelectionResult:
    """Tests for the ToolSelectionResult dataclass."""

    @pytest.fixture
    def registry(self):
        """Create a fresh registry for tests."""
        return ToolRegistry()

    def test_tool_selection_result_creation(self, registry):
        """Test creating a ToolSelectionResult."""
        tool = registry.get_tool("nmap")
        result = ToolSelectionResult(
            tool=tool,
            is_available=True,
            is_fallback=False,
            command_args={"target": "192.168.1.1", "output_file": "scan.txt"},
        )
        assert result.tool == tool
        assert result.is_available is True
        assert result.is_fallback is False
        assert result.fallback_reason is None

    def test_tool_selection_result_render_command(self, registry):
        """Test rendering command from ToolSelectionResult."""
        tool = registry.get_tool("nmap")
        result = ToolSelectionResult(
            tool=tool,
            is_available=True,
            is_fallback=False,
            command_args={"target": "192.168.1.1"},
        )
        cmd = result.render_command(output_file="output.txt")
        assert "nmap" in cmd
        assert "192.168.1.1" in cmd
        assert "output.txt" in cmd

    def test_tool_selection_result_with_fallback_reason(self, registry):
        """Test ToolSelectionResult with fallback reason."""
        tool = registry.get_tool("nmap")
        result = ToolSelectionResult(
            tool=tool,
            is_available=True,
            is_fallback=True,
            command_args={},
            fallback_reason="Primary tool not available",
        )
        assert result.is_fallback is True
        assert result.fallback_reason == "Primary tool not available"


class TestToolMapping:
    """Tests for the ToolMapping dataclass."""

    def test_tool_mapping_creation(self):
        """Test creating a ToolMapping."""
        mapping = ToolMapping(
            task_type=TaskType.NETWORK_DISCOVERY,
            primary_tools=["nmap"],
            fallback_tools=["masscan"],
            default_args={"output_file": "scan.txt"},
        )
        assert mapping.task_type == TaskType.NETWORK_DISCOVERY
        assert mapping.primary_tools == ["nmap"]
        assert mapping.fallback_tools == ["masscan"]
        assert mapping.default_args == {"output_file": "scan.txt"}

    def test_tool_mapping_defaults(self):
        """Test ToolMapping default values."""
        mapping = ToolMapping(
            task_type=TaskType.CUSTOM,
            primary_tools=["custom_tool"],
        )
        assert mapping.fallback_tools == []
        assert mapping.default_args == {}


class TestTaskToolMappings:
    """Tests for the predefined TASK_TOOL_MAPPINGS."""

    def test_mappings_exist_for_all_task_types(self):
        """Test that mappings exist for all TaskType values."""
        expected_types = [
            TaskType.NETWORK_DISCOVERY,
            TaskType.PORT_SCAN,
            TaskType.SMB_ENUM,
            TaskType.WEB_ENUM,
            TaskType.DIR_FUZZ,
            TaskType.KERBEROS_ENUM,
            TaskType.VALIDATION,
            TaskType.CUSTOM,
        ]
        for task_type in expected_types:
            assert task_type in TASK_TOOL_MAPPINGS, f"Missing mapping for {task_type}"

    def test_network_discovery_mapping(self):
        """Test network_discovery task mapping."""
        mapping = TASK_TOOL_MAPPINGS[TaskType.NETWORK_DISCOVERY]
        assert "nmap" in mapping.primary_tools
        assert "output_file" in mapping.default_args

    def test_port_scan_mapping(self):
        """Test port_scan task mapping."""
        mapping = TASK_TOOL_MAPPINGS[TaskType.PORT_SCAN]
        assert "nmap" in mapping.primary_tools
        assert "output_file" in mapping.default_args

    def test_smb_enum_mapping(self):
        """Test smb_enum task mapping."""
        mapping = TASK_TOOL_MAPPINGS[TaskType.SMB_ENUM]
        assert "crackmapexec" in mapping.primary_tools
        assert "output_file" in mapping.default_args
        assert "username" in mapping.default_args
        assert "password" in mapping.default_args

    def test_web_enum_mapping(self):
        """Test web_enum task mapping."""
        mapping = TASK_TOOL_MAPPINGS[TaskType.WEB_ENUM]
        assert "whatweb" in mapping.primary_tools
        assert "output_file" in mapping.default_args

    def test_kerberos_enum_mapping(self):
        """Test kerberos_enum task mapping."""
        mapping = TASK_TOOL_MAPPINGS[TaskType.KERBEROS_ENUM]
        assert "kerbrute" in mapping.primary_tools
        assert "output_file" in mapping.default_args
        assert "domain" in mapping.default_args
        assert "wordlist" in mapping.default_args

    def test_dir_fuzz_mapping(self):
        """Test dir_fuzz task mapping."""
        mapping = TASK_TOOL_MAPPINGS[TaskType.DIR_FUZZ]
        assert "ffuf" in mapping.primary_tools
        assert "wordlist" in mapping.default_args
        assert "output_file" in mapping.default_args


class TestTaskToolMappingsCommandTemplates:
    """Tests to verify command templates exist for all 6 main task type mappings."""

    @pytest.fixture
    def registry(self):
        """Create a fresh registry for tests."""
        return ToolRegistry()

    def test_network_discovery_has_command_template(self, registry):
        """Test that network_discovery maps to nmap with valid command template."""
        mapping = TASK_TOOL_MAPPINGS[TaskType.NETWORK_DISCOVERY]
        tool_name = mapping.primary_tools[0]
        tool = registry.get_tool(tool_name)
        assert tool is not None, f"Tool '{tool_name}' not found in registry"
        assert tool.command_template != ""
        assert "nmap" in tool.command_template
        assert "{target}" in tool.command_template
        assert "{output_file}" in tool.command_template

    def test_port_scan_has_command_template(self, registry):
        """Test that port_scan maps to nmap with valid command template."""
        mapping = TASK_TOOL_MAPPINGS[TaskType.PORT_SCAN]
        tool_name = mapping.primary_tools[0]
        tool = registry.get_tool(tool_name)
        assert tool is not None, f"Tool '{tool_name}' not found in registry"
        assert tool.command_template != ""
        assert "nmap" in tool.command_template
        assert "{target}" in tool.command_template
        assert "{output_file}" in tool.command_template

    def test_smb_enum_has_command_template(self, registry):
        """Test that smb_enum maps to crackmapexec with valid command template."""
        mapping = TASK_TOOL_MAPPINGS[TaskType.SMB_ENUM]
        tool_name = mapping.primary_tools[0]
        tool = registry.get_tool(tool_name)
        assert tool is not None, f"Tool '{tool_name}' not found in registry"
        assert tool.command_template != ""
        assert "crackmapexec" in tool.command_template
        assert "{target}" in tool.command_template
        assert "{output_file}" in tool.command_template

    def test_web_enum_has_command_template(self, registry):
        """Test that web_enum maps to whatweb with valid command template."""
        mapping = TASK_TOOL_MAPPINGS[TaskType.WEB_ENUM]
        tool_name = mapping.primary_tools[0]
        tool = registry.get_tool(tool_name)
        assert tool is not None, f"Tool '{tool_name}' not found in registry"
        assert tool.command_template != ""
        assert "whatweb" in tool.command_template
        assert "{target}" in tool.command_template
        assert "{output_file}" in tool.command_template

    def test_dir_fuzz_has_command_template(self, registry):
        """Test that dir_fuzz maps to ffuf with valid command template."""
        mapping = TASK_TOOL_MAPPINGS[TaskType.DIR_FUZZ]
        tool_name = mapping.primary_tools[0]
        tool = registry.get_tool(tool_name)
        assert tool is not None, f"Tool '{tool_name}' not found in registry"
        assert tool.command_template != ""
        assert "ffuf" in tool.command_template
        assert "{target}" in tool.command_template
        assert "{output_file}" in tool.command_template
        assert "{wordlist}" in tool.command_template

    def test_kerberos_enum_has_command_template(self, registry):
        """Test that kerberos_enum maps to kerbrute with valid command template."""
        mapping = TASK_TOOL_MAPPINGS[TaskType.KERBEROS_ENUM]
        tool_name = mapping.primary_tools[0]
        tool = registry.get_tool(tool_name)
        assert tool is not None, f"Tool '{tool_name}' not found in registry"
        assert tool.command_template != ""
        assert "kerbrute" in tool.command_template
        assert "{target}" in tool.command_template
        assert "{output_file}" in tool.command_template
        assert "{domain}" in tool.command_template
        assert "{wordlist}" in tool.command_template

    def test_all_six_task_types_have_tool_mappings(self, registry):
        """Test that all 6 required task types have complete tool mappings."""
        required_mappings = {
            TaskType.NETWORK_DISCOVERY: "nmap",
            TaskType.PORT_SCAN: "nmap",
            TaskType.SMB_ENUM: "crackmapexec",
            TaskType.WEB_ENUM: "whatweb",
            TaskType.DIR_FUZZ: "ffuf",
            TaskType.KERBEROS_ENUM: "kerbrute",
        }

        for task_type, expected_tool in required_mappings.items():
            mapping = TASK_TOOL_MAPPINGS.get(task_type)
            assert mapping is not None, f"No mapping found for {task_type}"
            assert expected_tool in mapping.primary_tools, (
                f"Expected '{expected_tool}' in primary tools for {task_type}, "
                f"got {mapping.primary_tools}"
            )
            # Verify the tool exists in registry
            tool = registry.get_tool(expected_tool)
            assert tool is not None, f"Tool '{expected_tool}' not found in registry"
            assert tool.command_template != "", f"Tool '{expected_tool}' has empty command template"


class TestToolSelector:
    """Tests for the ToolSelector class."""

    @pytest.fixture
    def selector(self):
        """Create a fresh ToolSelector for each test."""
        selector = ToolSelector()
        selector.clear_cache()
        return selector

    @pytest.fixture
    def registry(self):
        """Create a fresh registry for tests."""
        return ToolRegistry()

    def test_selector_creation(self, selector):
        """Test creating a ToolSelector instance."""
        assert isinstance(selector, ToolSelector)

    def test_selector_with_custom_registry(self, registry):
        """Test creating ToolSelector with custom registry."""
        selector = ToolSelector(registry=registry)
        assert selector._registry is registry

    def test_select_tool_smb_enum(self, selector):
        """Test selecting tool for smb_enum task."""
        with patch.object(selector, "_check_tool_availability", return_value=True):
            result = selector.select_tool(TaskType.SMB_ENUM)
            assert result is not None
            assert result.tool.name == "crackmapexec"
            assert result.is_available is True
            assert result.is_fallback is False

    def test_select_tool_web_enum_whatweb(self, selector):
        """Test selecting tool for web_enum task - whatweb first."""
        with patch.object(selector, "_check_tool_availability", return_value=True):
            result = selector.select_tool(TaskType.WEB_ENUM)
            assert result is not None
            assert result.tool.name == "whatweb"
            assert result.is_available is True

    def test_select_tool_dir_fuzz_ffuf(self, selector):
        """Test selecting tool for dir_fuzz task - ffuf."""
        with patch.object(selector, "_check_tool_availability", return_value=True):
            result = selector.select_tool(TaskType.DIR_FUZZ)
            assert result is not None
            assert result.tool.name == "ffuf"
            assert result.is_available is True

    def test_select_tool_network_discovery(self, selector):
        """Test selecting tool for network_discovery task."""
        with patch.object(selector, "_check_tool_availability", return_value=True):
            result = selector.select_tool(TaskType.NETWORK_DISCOVERY)
            assert result is not None
            assert result.tool.name == "nmap"
            assert result.is_available is True

    def test_select_tool_kerberos_enum(self, selector):
        """Test selecting tool for kerberos_enum task."""
        with patch.object(selector, "_check_tool_availability", return_value=True):
            result = selector.select_tool(TaskType.KERBEROS_ENUM)
            assert result is not None
            assert result.tool.name == "kerbrute"
            assert result.is_available is True

    def test_select_tool_dir_fuzz(self, selector):
        """Test selecting tool for dir_fuzz task."""
        with patch.object(selector, "_check_tool_availability", return_value=True):
            result = selector.select_tool(TaskType.DIR_FUZZ)
            assert result is not None
            assert result.tool.name == "ffuf"
            assert result.is_available is True

    def test_select_tool_with_context(self, selector):
        """Test selecting tool with context parameters."""
        context = {
            "target": "192.168.1.0/24",
            "output_file": "custom_scan.txt",
        }
        with patch.object(selector, "_check_tool_availability", return_value=True):
            result = selector.select_tool(TaskType.NETWORK_DISCOVERY, context)
            assert result is not None
            assert result.command_args["target"] == "192.168.1.0/24"
            assert result.command_args["output_file"] == "custom_scan.txt"

    def test_select_tool_tool_not_available(self, selector):
        """Test selecting tool when tool is not available."""
        with patch.object(selector, "_check_tool_availability", return_value=False):
            result = selector.select_tool(TaskType.SMB_ENUM)
            assert result is not None
            assert result.tool.name == "crackmapexec"
            assert result.is_available is False
            assert result.fallback_reason is not None
            assert "not installed" in result.fallback_reason

    def test_select_tool_unsupported_task_type(self, selector):
        """Test selecting tool for unsupported task type returns None."""
        # VALIDATION and CUSTOM have no tools mapped
        result = selector.select_tool(TaskType.VALIDATION)
        # Should return None or a result indicating no tools
        # Based on implementation, it returns None when no primary tools
        assert result is None or result.tool is None

    def test_check_tool_availability_caching(self, selector):
        """Test that tool availability is cached."""
        with patch("shutil.which") as mock_which:
            mock_which.return_value = "/usr/bin/nmap"

            # First call
            result1 = selector._check_tool_availability("nmap")
            assert result1 is True
            assert mock_which.call_count == 1

            # Second call should use cache
            result2 = selector._check_tool_availability("nmap")
            assert result2 is True
            assert mock_which.call_count == 1  # No additional call

    def test_clear_cache(self, selector):
        """Test clearing the availability cache."""
        with patch("shutil.which", return_value="/usr/bin/nmap"):
            selector._check_tool_availability("nmap")
            assert len(selector._availability_cache) > 0

        selector.clear_cache()
        assert len(selector._availability_cache) == 0

    def test_get_available_tools(self, selector):
        """Test getting all available tools for a task type."""
        with patch.object(selector, "_check_tool_availability") as mock_check:
            mock_check.side_effect = lambda name: name in ["nmap"]
            tools = selector.get_available_tools(TaskType.NETWORK_DISCOVERY)
            assert len(tools) == 1
            assert tools[0].name == "nmap"

    def test_get_supported_task_types(self, selector):
        """Test getting all supported task types."""
        task_types = selector.get_supported_task_types()
        assert TaskType.NETWORK_DISCOVERY in task_types
        assert TaskType.SMB_ENUM in task_types
        assert TaskType.WEB_ENUM in task_types
        assert TaskType.KERBEROS_ENUM in task_types

    def test_get_mapping(self, selector):
        """Test getting tool mapping for a task type."""
        mapping = selector.get_mapping(TaskType.SMB_ENUM)
        assert mapping is not None
        assert mapping.task_type == TaskType.SMB_ENUM
        assert "crackmapexec" in mapping.primary_tools

    def test_add_custom_mapping(self, selector):
        """Test adding a custom task type mapping."""
        selector.add_custom_mapping(
            task_type=TaskType.CUSTOM,
            primary_tools=["nmap"],
            fallback_tools=["masscan"],
            default_args={"output_file": "custom.txt"},
        )
        mapping = selector.get_mapping(TaskType.CUSTOM)
        assert mapping is not None
        assert "nmap" in mapping.primary_tools
        assert "masscan" in mapping.fallback_tools


class TestToolSelectorFallbackBehavior:
    """Tests for fallback behavior when primary tools unavailable."""

    @pytest.fixture
    def selector(self):
        """Create a fresh ToolSelector for each test."""
        selector = ToolSelector()
        selector.clear_cache()
        return selector

    def test_fallback_to_secondary_tool(self, selector):
        """Test falling back to secondary tool when primary unavailable."""
        # Add a mapping with fallback tools
        selector.add_custom_mapping(
            task_type=TaskType.CUSTOM,
            primary_tools=["nonexistent_primary"],
            fallback_tools=["nmap"],
        )

        with patch.object(selector, "_check_tool_availability") as mock_check:
            mock_check.side_effect = lambda name: name == "nmap"
            result = selector.select_tool(TaskType.CUSTOM)
            assert result is not None
            assert result.tool.name == "nmap"
            assert result.is_fallback is True
            assert "Primary tools" in result.fallback_reason

    def test_no_tools_available_returns_unavailable_result(self, selector):
        """Test that when no tools are available, returns result with is_available=False."""
        with patch.object(selector, "_check_tool_availability", return_value=False):
            result = selector.select_tool(TaskType.SMB_ENUM)
            assert result is not None
            assert result.is_available is False
            assert "not installed" in result.fallback_reason


class TestToolSelectorIntegration:
    """Integration tests using actual tool availability checks."""

    @pytest.fixture
    def selector(self):
        """Create a fresh ToolSelector for integration tests."""
        selector = ToolSelector()
        selector.clear_cache()
        return selector

    def test_select_tool_with_real_availability_check(self, selector):
        """Test selecting tool with real availability check."""
        # python is typically available on most systems
        result = selector.select_tool(TaskType.NETWORK_DISCOVERY)
        # Result depends on whether nmap is actually installed
        assert result is not None
        assert result.tool.name == "nmap"
        # is_available depends on actual system state

    def test_render_command_from_selection(self, selector):
        """Test rendering command from selected tool."""
        context = {
            "target": "192.168.1.100",
        }
        result = selector.select_tool(TaskType.NETWORK_DISCOVERY, context)
        if result and result.is_available:
            cmd = result.render_command(output_file="test_scan.txt")
            assert "nmap" in cmd
            assert "192.168.1.100" in cmd
            assert "test_scan.txt" in cmd


class TestGetSelector:
    """Tests for the get_selector convenience function."""

    def test_get_selector_returns_selector(self):
        """Test that get_selector returns a ToolSelector instance."""
        selector = get_selector()
        assert isinstance(selector, ToolSelector)

    def test_get_selector_returns_same_instance(self):
        """Test that get_selector returns the same instance (singleton)."""
        selector1 = get_selector()
        selector2 = get_selector()
        assert selector1 is selector2


class TestSelectToolConvenience:
    """Tests for the select_tool convenience function."""

    def test_select_tool_function(self):
        """Test the select_tool convenience function."""
        result = select_tool(TaskType.SMB_ENUM)
        assert result is not None
        assert result.tool.name == "crackmapexec"

    def test_select_tool_with_context(self):
        """Test select_tool with context parameter."""
        context = {"target": "192.168.1.1"}
        result = select_tool(TaskType.NETWORK_DISCOVERY, context)
        assert result is not None
        assert "target" in result.command_args


class TestAllSixTaskTypesMapping:
    """Comprehensive tests for all 6 required task type mappings."""

    @pytest.fixture
    def selector(self):
        """Create a fresh ToolSelector for each test."""
        selector = ToolSelector()
        selector.clear_cache()
        return selector

    def test_network_discovery_returns_nmap(self, selector):
        """Test that network_discovery returns nmap tool."""
        with patch.object(selector, "_check_tool_availability", return_value=True):
            result = selector.select_tool(TaskType.NETWORK_DISCOVERY)
            assert result is not None
            assert result.tool.name == "nmap"
            assert result.is_available is True

    def test_port_scan_returns_nmap(self, selector):
        """Test that port_scan returns nmap tool."""
        with patch.object(selector, "_check_tool_availability", return_value=True):
            result = selector.select_tool(TaskType.PORT_SCAN)
            assert result is not None
            assert result.tool.name == "nmap"
            assert result.is_available is True

    def test_smb_enum_returns_crackmapexec(self, selector):
        """Test that smb_enum returns crackmapexec tool."""
        with patch.object(selector, "_check_tool_availability", return_value=True):
            result = selector.select_tool(TaskType.SMB_ENUM)
            assert result is not None
            assert result.tool.name == "crackmapexec"
            assert result.is_available is True

    def test_web_enum_returns_whatweb(self, selector):
        """Test that web_enum returns whatweb tool."""
        with patch.object(selector, "_check_tool_availability", return_value=True):
            result = selector.select_tool(TaskType.WEB_ENUM)
            assert result is not None
            assert result.tool.name == "whatweb"
            assert result.is_available is True

    def test_dir_fuzz_returns_ffuf(self, selector):
        """Test that dir_fuzz returns ffuf tool."""
        with patch.object(selector, "_check_tool_availability", return_value=True):
            result = selector.select_tool(TaskType.DIR_FUZZ)
            assert result is not None
            assert result.tool.name == "ffuf"
            assert result.is_available is True

    def test_kerberos_enum_returns_kerbrute(self, selector):
        """Test that kerberos_enum returns kerbrute tool."""
        with patch.object(selector, "_check_tool_availability", return_value=True):
            result = selector.select_tool(TaskType.KERBEROS_ENUM)
            assert result is not None
            assert result.tool.name == "kerbrute"
            assert result.is_available is True


class TestInvalidTaskTypeAndNoToolAvailable:
    """Tests for invalid task types and tasks with no available tools."""

    @pytest.fixture
    def selector(self):
        """Create a fresh ToolSelector for each test."""
        selector = ToolSelector()
        selector.clear_cache()
        return selector

    def test_validation_task_type_returns_none_or_no_tool(self, selector):
        """Test that validation task type (no tools mapped) returns None."""
        result = selector.select_tool(TaskType.VALIDATION)
        # VALIDATION has no primary tools, so should return None
        assert result is None

    def test_custom_task_type_returns_none_or_no_tool(self, selector):
        """Test that custom task type (no tools mapped by default) returns None."""
        # Get a fresh selector and clear any modifications
        fresh_selector = ToolSelector()
        fresh_selector.clear_cache()
        # Reset CUSTOM mapping to empty (in case previous tests modified it)
        fresh_selector.add_custom_mapping(
            task_type=TaskType.CUSTOM,
            primary_tools=[],
            fallback_tools=[],
        )
        result = fresh_selector.select_tool(TaskType.CUSTOM)
        # CUSTOM has no primary tools, so should return None
        assert result is None

    def test_task_with_no_available_tool_returns_unavailable(self, selector):
        """Test that when a tool is not installed, is_available is False."""
        # Simulate tool not being installed
        with patch.object(selector, "_check_tool_availability", return_value=False):
            result = selector.select_tool(TaskType.NETWORK_DISCOVERY)
            assert result is not None
            assert result.tool.name == "nmap"  # Tool is still identified
            assert result.is_available is False  # But marked as unavailable
            assert result.fallback_reason is not None
            assert "not installed" in result.fallback_reason.lower()

    def test_all_six_tools_unavailable_scenario(self, selector):
        """Test all 6 task types when tools are not installed."""
        task_types = [
            TaskType.NETWORK_DISCOVERY,
            TaskType.PORT_SCAN,
            TaskType.SMB_ENUM,
            TaskType.WEB_ENUM,
            TaskType.DIR_FUZZ,
            TaskType.KERBEROS_ENUM,
        ]

        with patch.object(selector, "_check_tool_availability", return_value=False):
            for task_type in task_types:
                result = selector.select_tool(task_type)
                assert result is not None, f"No result for {task_type}"
                assert result.is_available is False, f"Tool should be unavailable for {task_type}"
                assert result.fallback_reason is not None, f"No fallback reason for {task_type}"

    def test_get_available_tools_returns_empty_when_none_available(self, selector):
        """Test that get_available_tools returns empty list when no tools available."""
        with patch.object(selector, "_check_tool_availability", return_value=False):
            tools = selector.get_available_tools(TaskType.NETWORK_DISCOVERY)
            assert tools == []

    def test_get_available_tools_returns_tool_when_available(self, selector):
        """Test that get_available_tools returns tool when available."""
        with patch.object(selector, "_check_tool_availability", return_value=True):
            tools = selector.get_available_tools(TaskType.NETWORK_DISCOVERY)
            assert len(tools) == 1
            assert tools[0].name == "nmap"


class TestCommandTemplateRendering:
    """Tests for rendering commands from tool selections."""

    @pytest.fixture
    def selector(self):
        """Create a fresh ToolSelector for each test."""
        selector = ToolSelector()
        selector.clear_cache()
        return selector

    def test_render_nmap_command_for_network_discovery(self, selector):
        """Test rendering nmap command for network discovery."""
        context = {"target": "192.168.1.0/24"}
        with patch.object(selector, "_check_tool_availability", return_value=True):
            result = selector.select_tool(TaskType.NETWORK_DISCOVERY, context)
            assert result is not None
            cmd = result.render_command(output_file="scan.txt")
            assert "nmap" in cmd
            assert "192.168.1.0/24" in cmd
            assert "scan.txt" in cmd

    def test_render_crackmapexec_command_for_smb_enum(self, selector):
        """Test rendering crackmapexec command for SMB enumeration."""
        context = {"target": "192.168.1.100", "username": "admin", "password": "pass"}
        with patch.object(selector, "_check_tool_availability", return_value=True):
            result = selector.select_tool(TaskType.SMB_ENUM, context)
            assert result is not None
            cmd = result.render_command(output_file="smb.txt")
            assert "crackmapexec" in cmd
            assert "192.168.1.100" in cmd
            assert "admin" in cmd
            assert "pass" in cmd

    def test_render_whatweb_command_for_web_enum(self, selector):
        """Test rendering whatweb command for web enumeration."""
        context = {"target": "http://example.com"}
        with patch.object(selector, "_check_tool_availability", return_value=True):
            result = selector.select_tool(TaskType.WEB_ENUM, context)
            assert result is not None
            cmd = result.render_command(output_file="web.json")
            assert "whatweb" in cmd
            assert "example.com" in cmd
            assert "web.json" in cmd

    def test_render_ffuf_command_for_dir_fuzz(self, selector):
        """Test rendering ffuf command for directory fuzzing."""
        context = {"target": "http://example.com", "wordlist": "/path/to/wordlist.txt"}
        with patch.object(selector, "_check_tool_availability", return_value=True):
            result = selector.select_tool(TaskType.DIR_FUZZ, context)
            assert result is not None
            cmd = result.render_command(output_file="ffuf.json")
            assert "ffuf" in cmd
            assert "example.com" in cmd
            assert "/path/to/wordlist.txt" in cmd

    def test_render_kerbrute_command_for_kerberos_enum(self, selector):
        """Test rendering kerbrute command for Kerberos enumeration."""
        context = {
            "target": "dc.example.com",
            "domain": "example.com",
            "wordlist": "/path/to/users.txt",
        }
        with patch.object(selector, "_check_tool_availability", return_value=True):
            result = selector.select_tool(TaskType.KERBEROS_ENUM, context)
            assert result is not None
            cmd = result.render_command(output_file="kerbrute.txt")
            assert "kerbrute" in cmd
            assert "dc.example.com" in cmd
            assert "example.com" in cmd
            assert "/path/to/users.txt" in cmd
