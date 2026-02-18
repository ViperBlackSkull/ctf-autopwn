"""Test the configuration module."""

import os
import sys
import tempfile
from pathlib import Path

import pytest
import yaml

# Add src directory to path
src_path = Path(__file__).parent.parent / "src"
sys.path.insert(0, str(src_path))

from pentest_workflow.config import (
    AppConfig,
    AppConfiguration,
    ToolPreferences,
    OutputPreferences,
    EngagementDefaults,
    LoggingConfig,
    ConfigError,
    get_config,
    reset_config,
)


class TestToolPreferences:
    """Test cases for ToolPreferences model."""

    def test_default_values(self):
        """Test that default values are set correctly."""
        prefs = ToolPreferences()
        assert prefs.default_port_scanner == "nmap"
        assert prefs.default_web_scanner == "nikto"
        assert prefs.default_smb_scanner == "enum4linux"
        assert prefs.install_missing_tools is False
        assert prefs.tool_timeout == 3600

    def test_custom_values(self):
        """Test that custom values can be set."""
        prefs = ToolPreferences(
            default_port_scanner="masscan",
            default_web_scanner="zap",
            install_missing_tools=True,
            tool_timeout=7200
        )
        assert prefs.default_port_scanner == "masscan"
        assert prefs.default_web_scanner == "zap"
        assert prefs.install_missing_tools is True
        assert prefs.tool_timeout == 7200

    def test_tool_timeout_validation(self):
        """Test that tool_timeout must be at least 60."""
        with pytest.raises(Exception):  # Pydantic ValidationError
            ToolPreferences(tool_timeout=30)


class TestOutputPreferences:
    """Test cases for OutputPreferences model."""

    def test_default_values(self):
        """Test that default values are set correctly."""
        prefs = OutputPreferences()
        assert prefs.default_output_dir == "./output"
        assert prefs.default_evidence_dir == "./evidence"
        assert prefs.default_report_format == "markdown"
        assert prefs.color_output is True
        assert prefs.verbose is False

    def test_custom_values(self):
        """Test that custom values can be set."""
        prefs = OutputPreferences(
            default_output_dir="/custom/output",
            color_output=False,
            verbose=True
        )
        assert prefs.default_output_dir == "/custom/output"
        assert prefs.color_output is False
        assert prefs.verbose is True


class TestEngagementDefaults:
    """Test cases for EngagementDefaults model."""

    def test_default_values(self):
        """Test that default values are set correctly."""
        defaults = EngagementDefaults()
        assert defaults.default_engagement_type == "network"
        assert defaults.auto_validate_findings is True
        assert defaults.max_concurrent_tasks == 5
        assert defaults.check_tools_on_init is True

    def test_custom_values(self):
        """Test that custom values can be set."""
        defaults = EngagementDefaults(
            default_engagement_type="web",
            max_concurrent_tasks=10,
            check_tools_on_init=False
        )
        assert defaults.default_engagement_type == "web"
        assert defaults.max_concurrent_tasks == 10
        assert defaults.check_tools_on_init is False

    def test_max_concurrent_tasks_validation(self):
        """Test that max_concurrent_tasks must be between 1 and 50."""
        with pytest.raises(Exception):  # Pydantic ValidationError
            EngagementDefaults(max_concurrent_tasks=0)

        with pytest.raises(Exception):  # Pydantic ValidationError
            EngagementDefaults(max_concurrent_tasks=100)


class TestLoggingConfig:
    """Test cases for LoggingConfig model."""

    def test_default_values(self):
        """Test that default values are set correctly."""
        config = LoggingConfig()
        assert config.log_level == "WARNING"
        assert config.log_file is None

    def test_custom_values(self):
        """Test that custom values can be set."""
        config = LoggingConfig(
            log_level="DEBUG",
            log_file="/var/log/pentest.log"
        )
        assert config.log_level == "DEBUG"
        assert config.log_file == "/var/log/pentest.log"

    def test_log_level_validation(self):
        """Test that log_level must be valid."""
        with pytest.raises(Exception):  # Pydantic ValidationError
            LoggingConfig(log_level="INVALID")

    def test_log_level_case_insensitive(self):
        """Test that log_level is case-insensitive."""
        config = LoggingConfig(log_level="debug")
        assert config.log_level == "DEBUG"


class TestAppConfig:
    """Test cases for AppConfig model."""

    def test_default_values(self):
        """Test that default values are set correctly."""
        config = AppConfig()
        assert isinstance(config.tools, ToolPreferences)
        assert isinstance(config.output, OutputPreferences)
        assert isinstance(config.engagement, EngagementDefaults)
        assert isinstance(config.logging, LoggingConfig)
        assert config.custom == {}

    def test_nested_custom_values(self):
        """Test that nested custom values can be set."""
        config = AppConfig(
            tools=ToolPreferences(default_port_scanner="masscan"),
            output=OutputPreferences(verbose=True),
            custom={"custom_key": "custom_value"}
        )
        assert config.tools.default_port_scanner == "masscan"
        assert config.output.verbose is True
        assert config.custom["custom_key"] == "custom_value"

    def test_get_project_config_path(self):
        """Test that project config path is correct."""
        with tempfile.TemporaryDirectory() as tmpdir:
            path = AppConfig.get_project_config_path(Path(tmpdir))
            assert path == Path(tmpdir) / ".pentest-workflow" / "config.yml"

    def test_get_user_config_path(self):
        """Test that user config path uses XDG_CONFIG_HOME or home directory."""
        path = AppConfig.get_user_config_path()
        # Should end with pentest-workflow/config.yml
        assert path.name == "config.yml"
        assert path.parent.name == "pentest-workflow"

    def test_get_system_config_path(self):
        """Test that system config path is correct."""
        path = AppConfig.get_system_config_path()
        assert path == Path("/etc/pentest-workflow/config.yml")

    def test_load_from_file_nonexistent(self):
        """Test loading from nonexistent file returns None."""
        with tempfile.TemporaryDirectory() as tmpdir:
            path = Path(tmpdir) / "nonexistent.yml"
            result = AppConfig.load_from_file(path)
            assert result is None

    def test_load_from_file_valid(self):
        """Test loading from a valid YAML file."""
        with tempfile.TemporaryDirectory() as tmpdir:
            path = Path(tmpdir) / "config.yml"
            config_data = {
                "tools": {"default_port_scanner": "masscan"},
                "output": {"verbose": True}
            }
            with open(path, "w") as f:
                yaml.dump(config_data, f)

            config = AppConfig.load_from_file(path)
            assert config is not None
            assert config.tools.default_port_scanner == "masscan"
            assert config.output.verbose is True

    def test_load_from_file_empty(self):
        """Test loading from an empty file returns default config."""
        with tempfile.TemporaryDirectory() as tmpdir:
            path = Path(tmpdir) / "config.yml"
            path.touch()

            config = AppConfig.load_from_file(path)
            assert config is not None
            assert isinstance(config, AppConfig)

    def test_load_from_file_invalid_yaml(self):
        """Test loading from invalid YAML raises ConfigError."""
        with tempfile.TemporaryDirectory() as tmpdir:
            path = Path(tmpdir) / "config.yml"
            with open(path, "w") as f:
                f.write("invalid: yaml: : :")

            with pytest.raises(ConfigError):
                AppConfig.load_from_file(path)

    def test_save_to_file(self):
        """Test saving configuration to a file."""
        with tempfile.TemporaryDirectory() as tmpdir:
            path = Path(tmpdir) / "config.yml"
            config = AppConfig(
                tools=ToolPreferences(default_port_scanner="masscan")
            )

            config.save_to_file(path)

            assert path.exists()
            with open(path) as f:
                data = yaml.safe_load(f)
            assert data["tools"]["default_port_scanner"] == "masscan"

    def test_save_creates_directory(self):
        """Test that save creates parent directories if needed."""
        with tempfile.TemporaryDirectory() as tmpdir:
            path = Path(tmpdir) / "subdir" / "another" / "config.yml"
            config = AppConfig()

            config.save_to_file(path)

            assert path.exists()
            assert path.parent.is_dir()

    def test_get_value_simple(self):
        """Test getting a simple configuration value."""
        config = AppConfig(tools=ToolPreferences(default_port_scanner="masscan"))
        value = config.get_value("tools.default_port_scanner")
        assert value == "masscan"

    def test_get_value_nested(self):
        """Test getting a nested configuration value."""
        config = AppConfig()
        value = config.get_value("output.default_output_dir")
        assert value == "./output"

    def test_get_value_custom(self):
        """Test getting a value from custom dict."""
        config = AppConfig(custom={"my_key": "my_value"})
        value = config.get_value("custom.my_key")
        assert value == "my_value"

    def test_get_value_invalid_key(self):
        """Test getting an invalid key raises ConfigError."""
        config = AppConfig()
        with pytest.raises(ConfigError):
            config.get_value("invalid.key.path")

    def test_set_value_simple(self):
        """Test setting a simple configuration value."""
        config = AppConfig()
        config.set_value("tools.default_port_scanner", "masscan")
        assert config.tools.default_port_scanner == "masscan"

    def test_set_value_nested(self):
        """Test setting a nested configuration value."""
        config = AppConfig()
        config.set_value("output.verbose", True)
        assert config.output.verbose is True

    def test_set_value_custom(self):
        """Test setting a value in custom dict."""
        config = AppConfig()
        config.set_value("custom.my_key", "my_value")
        assert config.custom["my_key"] == "my_value"

    def test_set_value_invalid_section(self):
        """Test setting a value with invalid section raises ConfigError."""
        config = AppConfig()
        with pytest.raises(ConfigError):
            config.set_value("invalid.key", "value")

    def test_set_value_invalid_key(self):
        """Test setting a value with invalid key raises ConfigError."""
        config = AppConfig()
        with pytest.raises(ConfigError):
            config.set_value("tools.invalid_key", "value")

    def test_to_display_dict(self):
        """Test converting config to display dictionary."""
        config = AppConfig()
        display = config.to_display_dict()

        assert "tools" in display
        assert "output" in display
        assert "engagement" in display
        assert "logging" in display
        assert "custom" in display

    def test_save_level_project(self):
        """Test saving at project level."""
        with tempfile.TemporaryDirectory() as tmpdir:
            config = AppConfig()
            path = config.save(level="project", project_dir=Path(tmpdir))

            expected_path = Path(tmpdir) / ".pentest-workflow" / "config.yml"
            assert path == expected_path
            assert path.exists()

    def test_save_level_user(self):
        """Test saving at user level."""
        with tempfile.TemporaryDirectory() as tmpdir:
            # Monkeypatch user config path
            original_get_user_config_path = AppConfig.get_user_config_path
            AppConfig.get_user_config_path = lambda self=None: Path(tmpdir) / "config.yml"

            try:
                config = AppConfig()
                path = config.save(level="user")

                assert path.exists()
            finally:
                AppConfig.get_user_config_path = original_get_user_config_path

    def test_save_level_invalid(self):
        """Test saving with invalid level raises ConfigError."""
        config = AppConfig()
        with pytest.raises(ConfigError):
            config.save(level="invalid")

    def test_deep_merge(self):
        """Test deep merge of dictionaries."""
        dict1 = {"a": 1, "b": {"c": 2, "d": 3}}
        dict2 = {"b": {"c": 10}, "e": 5}

        result = AppConfig._deep_merge(dict1, dict2)

        assert result["a"] == 1
        assert result["b"]["c"] == 10  # Overridden
        assert result["b"]["d"] == 3   # Preserved
        assert result["e"] == 5

    def test_load_merges_configs(self):
        """Test that load merges configs from multiple levels."""
        with tempfile.TemporaryDirectory() as tmpdir:
            project_dir = Path(tmpdir)

            # Create project config
            project_config_path = project_dir / ".pentest-workflow" / "config.yml"
            project_config_path.parent.mkdir(parents=True)
            with open(project_config_path, "w") as f:
                yaml.dump({"tools": {"default_port_scanner": "masscan"}}, f)

            # Mock user and system config paths to be nonexistent
            original_get_user_config_path = AppConfig.get_user_config_path
            original_get_system_config_path = AppConfig.get_system_config_path

            try:
                AppConfig.get_user_config_path = lambda: Path("/nonexistent/user/config.yml")
                AppConfig.get_system_config_path = lambda: Path("/nonexistent/system/config.yml")

                config = AppConfig.load(project_dir)
                assert config.tools.default_port_scanner == "masscan"

            finally:
                AppConfig.get_user_config_path = original_get_user_config_path
                AppConfig.get_system_config_path = original_get_system_config_path


class TestGlobalConfig:
    """Test cases for global configuration functions."""

    def test_get_config_returns_app_config(self):
        """Test that get_config returns AppConfig instance."""
        config = get_config()
        assert isinstance(config, AppConfig)

    def test_get_config_caches_instance(self):
        """Test that get_config caches the instance."""
        config1 = get_config()
        config2 = get_config()
        assert config1 is config2

    def test_get_config_reload(self):
        """Test that get_config with reload=True creates new instance."""
        config1 = get_config()
        config2 = get_config(reload=True)
        assert config1 is not config2

    def test_reset_config(self):
        """Test that reset_config clears the cached instance."""
        config1 = get_config()
        reset_config()
        config2 = get_config()
        assert config1 is not config2


class TestAppConfigurationAlias:
    """Test the AppConfiguration alias."""

    def test_alias_exists(self):
        """Test that AppConfiguration is an alias for AppConfig."""
        assert AppConfiguration is AppConfig


class TestConfigError:
    """Test cases for ConfigError."""

    def test_config_error_is_exception(self):
        """Test that ConfigError is an Exception."""
        assert issubclass(ConfigError, Exception)

    def test_config_error_message(self):
        """Test that ConfigError preserves message."""
        error = ConfigError("Test error message")
        assert str(error) == "Test error message"
