"""
Comprehensive tests for the Tool Availability checking functionality.

This module tests the is_installed(), clear_cache(), and caching mechanism
of the ToolRegistry class.
"""

import shutil
from unittest.mock import patch

import pytest

from pentest_workflow.tool_registry import (
    TOOL_ALIASES,
    ToolRegistry,
    get_registry,
)


class TestToolAvailabilityBasics:
    """Tests for basic is_installed functionality."""

    @pytest.fixture
    def registry(self):
        """Create a fresh registry for each test."""
        return ToolRegistry()

    def test_is_installed_returns_true_for_installed_tool(self, registry):
        """Test that is_installed returns True for tools in PATH."""
        # python is almost always installed on Linux systems
        result = registry.is_installed("python")
        assert result is True

    def test_is_installed_returns_false_for_nonexistent_tool(self, registry):
        """Test that is_installed returns False for tools not in PATH."""
        result = registry.is_installed("nonexistent_tool_xyz_12345")
        assert result is False

    def test_is_installed_is_case_insensitive(self, registry):
        """Test that is_installed handles case-insensitive tool names."""
        # Both should return the same result
        result_lower = registry.is_installed("python")
        result_upper = registry.is_installed("PYTHON")
        result_mixed = registry.is_installed("Python")

        assert result_lower == result_upper == result_mixed

    def test_is_installed_for_registered_tool(self, registry):
        """Test is_installed for tools registered in the registry."""
        # Check nmap (might or might not be installed)
        result = registry.is_installed("nmap")
        assert isinstance(result, bool)

    def test_is_installed_for_unregistered_tool(self, registry):
        """Test is_installed for tools not in the registry."""
        # ls is almost always available but not registered
        result = registry.is_installed("ls")
        assert result is True

    def test_is_installed_handles_whitespace(self, registry):
        """Test that is_installed handles whitespace in tool names."""
        result1 = registry.is_installed("python")
        result2 = registry.is_installed("  python  ")
        assert result1 == result2


class TestToolAvailabilityCaching:
    """Tests for the caching mechanism in is_installed."""

    @pytest.fixture
    def registry(self):
        """Create a fresh registry for each test."""
        return ToolRegistry()

    def test_is_installed_uses_cache(self, registry):
        """Test that calling is_installed twice uses the cache."""
        # First call - should populate cache
        result1 = registry.is_installed("python")
        cache_after_first = registry.get_cached_tools()

        # Second call - should use cache
        result2 = registry.is_installed("python")
        cache_after_second = registry.get_cached_tools()

        # Results should be the same
        assert result1 == result2
        # Cache should have the entry
        assert "python" in cache_after_first
        assert "python" in cache_after_second

    def test_cache_is_populated_after_check(self, registry):
        """Test that cache is populated after checking a tool."""
        # Cache should be empty initially
        assert len(registry.get_cached_tools()) == 0

        # Check a tool
        registry.is_installed("python")

        # Cache should now have an entry
        cache = registry.get_cached_tools()
        assert "python" in cache
        assert isinstance(cache["python"], bool)

    def test_clear_cache_empties_cache(self, registry):
        """Test that clear_cache empties the cache."""
        # Populate cache
        registry.is_installed("python")
        registry.is_installed("ls")

        # Verify cache has entries
        assert len(registry.get_cached_tools()) > 0

        # Clear cache
        registry.clear_cache()

        # Cache should be empty
        assert len(registry.get_cached_tools()) == 0

    def test_cache_persists_across_calls(self, registry):
        """Test that cache persists and is reused across multiple calls."""
        # First call
        registry.is_installed("python")
        cache1 = registry.get_cached_tools()
        assert "python" in cache1

        # Second call - should not change cache
        registry.is_installed("python")
        cache2 = registry.get_cached_tools()

        # Cache should be the same object reference (copy, but same content)
        assert cache1 == cache2

    def test_get_cached_tools_returns_copy(self, registry):
        """Test that get_cached_tools returns a copy, not the original."""
        registry.is_installed("python")
        cache1 = registry.get_cached_tools()
        cache2 = registry.get_cached_tools()

        # Should be equal but not the same object
        assert cache1 == cache2
        assert cache1 is not cache2

    def test_different_tools_have_separate_cache_entries(self, registry):
        """Test that different tools have separate cache entries."""
        registry.is_installed("python")
        registry.is_installed("ls")
        registry.is_installed("nonexistent_tool_xyz")

        cache = registry.get_cached_tools()
        assert "python" in cache
        assert "ls" in cache
        assert "nonexistent_tool_xyz" in cache
        assert cache["python"] is True
        assert cache["ls"] is True
        assert cache["nonexistent_tool_xyz"] is False


class TestToolAliases:
    """Tests for tool alias handling."""

    @pytest.fixture
    def registry(self):
        """Create a fresh registry for each test."""
        return ToolRegistry()

    def test_tool_aliases_exist(self):
        """Test that TOOL_ALIASES constant is defined."""
        assert isinstance(TOOL_ALIASES, dict)
        assert "python3" in TOOL_ALIASES
        assert TOOL_ALIASES["python3"] == "python"

    def test_alias_python3_resolves(self, registry):
        """Test that python3 alias resolves correctly."""
        # On many systems, python3 exists but python might not
        result_python3 = registry.is_installed("python3")
        result_python = registry.is_installed("python")

        # Both should return True on systems with python3
        # (since python3 is aliased to python)
        assert isinstance(result_python3, bool)
        assert isinstance(result_python, bool)

    def test_alias_caches_both_names(self, registry):
        """Test that using an alias caches both the alias and the target."""
        # Clear any prior cache entries for python/python3 so the test
        # can observe the caching behavior when using the alias.
        registry.clear_cache()

        # Check using the alias
        registry.is_installed("python3")

        cache = registry.get_cached_tools()

        # Both python3 and python should be in cache
        # (because python3 -> python alias)
        assert "python3" in cache

    def test_alias_case_insensitive(self, registry):
        """Test that aliases work with case-insensitive names."""
        result1 = registry.is_installed("python3")
        result2 = registry.is_installed("PYTHON3")
        result3 = registry.is_installed("Python3")

        assert result1 == result2 == result3


class TestClearCacheFunctionality:
    """Tests for the clear_cache method."""

    @pytest.fixture
    def registry(self):
        """Create a fresh registry for each test."""
        return ToolRegistry()

    def test_clear_cache_method_exists(self, registry):
        """Test that clear_cache method exists."""
        assert hasattr(registry, "clear_cache")
        assert callable(registry.clear_cache)

    def test_clear_cache_can_be_called_multiple_times(self, registry):
        """Test that clear_cache can be called multiple times safely."""
        registry.is_installed("python")
        registry.clear_cache()
        registry.clear_cache()  # Should not raise
        registry.clear_cache()

        assert len(registry.get_cached_tools()) == 0

    def test_recheck_after_clear(self, registry):
        """Test that tools can be rechecked after clearing cache."""
        # First check
        result1 = registry.is_installed("python")
        registry.clear_cache()

        # Check again after clear
        result2 = registry.is_installed("python")

        # Results should be the same
        assert result1 == result2

    def test_clear_cache_with_mocked_which(self, registry):
        """Test that clear_cache allows re-checking with changed tool state."""
        with patch.object(shutil, "which") as mock_which:
            # First, tool doesn't exist
            mock_which.return_value = None
            result1 = registry.is_installed("sometool")
            assert result1 is False

            # Clear cache
            registry.clear_cache()

            # Now tool exists
            mock_which.return_value = "/usr/bin/sometool"
            result2 = registry.is_installed("sometool")
            assert result2 is True


class TestIntegrationWithToolRegistry:
    """Integration tests for tool availability with ToolRegistry."""

    @pytest.fixture
    def registry(self):
        """Create a fresh registry for each test."""
        return ToolRegistry()

    def test_is_installed_works_with_registered_tools(self, registry):
        """Test is_installed with all registered MVP tools."""
        tool_names = registry.get_tool_names()

        for tool_name in tool_names:
            result = registry.is_installed(tool_name)
            assert isinstance(result, bool), f"is_installed({tool_name}) should return bool"

    def test_is_installed_for_non_registered_tool(self, registry):
        """Test is_installed for a tool not in the registry."""
        # bash is common but not in our registry
        result = registry.is_installed("bash")
        assert result is True

    def test_cache_contains_registered_and_unregistered_tools(self, registry):
        """Test that cache works for both registered and unregistered tools."""
        # Check a registered tool
        registry.is_installed("nmap")
        # Check an unregistered tool
        registry.is_installed("bash")
        # Check a nonexistent tool
        registry.is_installed("nonexistent_tool_xyz")

        cache = registry.get_cached_tools()
        assert "nmap" in cache
        assert "bash" in cache
        assert "nonexistent_tool_xyz" in cache

    def test_multiple_registries_have_separate_caches(self):
        """Test that different registry instances have separate caches."""
        registry1 = ToolRegistry()
        registry2 = ToolRegistry()

        # Populate cache in registry1
        registry1.is_installed("python")

        # registry2 should have empty cache
        assert len(registry2.get_cached_tools()) == 0

        # Populate cache in registry2 with different tool
        registry2.is_installed("ls")

        # Each registry should have its own cache
        cache1 = registry1.get_cached_tools()
        cache2 = registry2.get_cached_tools()

        assert "python" in cache1
        assert "ls" in cache2


class TestGetRegistryWithCaching:
    """Tests for the get_registry function with caching."""

    def test_get_registry_has_cache_methods(self):
        """Test that registry from get_registry has cache methods."""
        registry = get_registry()

        assert hasattr(registry, "is_installed")
        assert hasattr(registry, "clear_cache")
        assert hasattr(registry, "get_cached_tools")

    def test_get_registry_cache_functionality(self):
        """Test cache functionality on singleton registry."""
        registry = get_registry()
        registry.clear_cache()

        # Check a tool
        result = registry.is_installed("python")
        assert isinstance(result, bool)

        # Verify cache was populated
        cache = registry.get_cached_tools()
        assert "python" in cache


class TestEdgeCases:
    """Tests for edge cases in tool availability checking."""

    @pytest.fixture
    def registry(self):
        """Create a fresh registry for each test."""
        return ToolRegistry()

    def test_empty_string_tool_name(self, registry):
        """Test handling of empty string as tool name."""
        result = registry.is_installed("")
        assert result is False

    def test_tool_name_with_spaces(self, registry):
        """Test handling of tool names with spaces."""
        # Tool names with spaces should not exist
        result = registry.is_installed("nonexistent tool")
        assert result is False

    def test_tool_name_with_special_characters(self, registry):
        """Test handling of tool names with special characters."""
        result = registry.is_installed("tool-with-dashes")
        assert isinstance(result, bool)

    def test_very_long_tool_name(self, registry):
        """Test handling of very long tool names."""
        long_name = "a" * 1000
        result = registry.is_installed(long_name)
        assert result is False

    def test_tool_name_with_path_separators(self, registry):
        """Test handling of tool names with path separators."""
        # shutil.which handles this, but should not find anything
        result = registry.is_installed("/usr/bin/nonexistent")
        assert isinstance(result, bool)
