"""Test the logging configuration module."""

import logging
import os
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

import pytest

# Add src directory to path
src_path = Path(__file__).parent.parent / "src"
sys.path.insert(0, str(src_path))

from pentest_workflow.logging_config import (
    LogLevel,
    ColoredFormatter,
    configure_logging,
    get_logger,
    get_log_level_from_env,
    get_log_file_from_env,
    LEVEL_COLORS,
)
from pentest_workflow.cli import resolve_log_level


class TestLogLevel:
    """Test cases for LogLevel enum."""

    def test_log_level_values(self):
        """Test that LogLevel has expected values."""
        assert LogLevel.DEBUG.value == "DEBUG"
        assert LogLevel.INFO.value == "INFO"
        assert LogLevel.WARNING.value == "WARNING"
        assert LogLevel.ERROR.value == "ERROR"

    def test_log_level_from_string_valid(self):
        """Test converting valid strings to LogLevel."""
        assert LogLevel.from_string("DEBUG") == LogLevel.DEBUG
        assert LogLevel.from_string("debug") == LogLevel.DEBUG
        assert LogLevel.from_string("INFO") == LogLevel.INFO
        assert LogLevel.from_string("info") == LogLevel.INFO
        assert LogLevel.from_string("WARNING") == LogLevel.WARNING
        assert LogLevel.from_string("warning") == LogLevel.WARNING
        assert LogLevel.from_string("ERROR") == LogLevel.ERROR
        assert LogLevel.from_string("error") == LogLevel.ERROR

    def test_log_level_from_string_invalid(self):
        """Test that invalid strings raise ValueError."""
        with pytest.raises(ValueError):
            LogLevel.from_string("INVALID")
        with pytest.raises(ValueError):
            LogLevel.from_string("")

    def test_log_level_to_logging_level(self):
        """Test converting LogLevel to Python logging level."""
        assert LogLevel.DEBUG.to_logging_level() == logging.DEBUG
        assert LogLevel.INFO.to_logging_level() == logging.INFO
        assert LogLevel.WARNING.to_logging_level() == logging.WARNING
        assert LogLevel.ERROR.to_logging_level() == logging.ERROR


class TestColoredFormatter:
    """Test cases for ColoredFormatter."""

    def _reset_logging(self):
        """Reset logging configuration between tests."""
        for handler in logging.root.handlers[:]:
            logging.root.removeHandler(handler)
        logger = logging.getLogger("pentest_workflow")
        for handler in logger.handlers[:]:
            logger.removeHandler(handler)
        logging.root.setLevel(logging.WARNING)

    def test_colored_formatter_creation(self):
        """Test that ColoredFormatter can be created."""
        self._reset_logging()
        formatter = ColoredFormatter(
            fmt="%(message)s",
            use_colors=False
        )
        assert formatter is not None

    def test_colored_formatter_format(self):
        """Test that ColoredFormatter formats messages."""
        self._reset_logging()
        formatter = ColoredFormatter(
            fmt="%(levelname)s: %(message)s",
            use_colors=False
        )
        record = logging.LogRecord(
            name="test",
            level=logging.INFO,
            pathname="test.py",
            lineno=1,
            msg="Test message",
            args=(),
            exc_info=None,
        )
        formatted = formatter.format(record)
        assert "INFO" in formatted
        assert "Test message" in formatted


class TestConfigureLogging:
    """Test cases for configure_logging function."""

    def _reset_logging(self):
        """Reset logging configuration between tests."""
        for handler in logging.root.handlers[:]:
            logging.root.removeHandler(handler)
        logger = logging.getLogger("pentest_workflow")
        for handler in logger.handlers[:]:
            logger.removeHandler(handler)
        logging.root.setLevel(logging.WARNING)

    def test_configure_logging_default(self):
        """Test default logging configuration."""
        self._reset_logging()
        configure_logging(level="WARNING")
        logger = logging.getLogger("pentest_workflow")
        assert logger.level == logging.WARNING

    def test_configure_logging_debug(self):
        """Test DEBUG level logging configuration."""
        self._reset_logging()
        configure_logging(level="DEBUG")
        logger = logging.getLogger("pentest_workflow")
        assert logger.level == logging.DEBUG

    def test_configure_logging_info(self):
        """Test INFO level logging configuration."""
        self._reset_logging()
        configure_logging(level="INFO")
        logger = logging.getLogger("pentest_workflow")
        assert logger.level == logging.INFO

    def test_configure_logging_error(self):
        """Test ERROR level logging configuration."""
        self._reset_logging()
        configure_logging(level="ERROR")
        logger = logging.getLogger("pentest_workflow")
        assert logger.level == logging.ERROR

    def test_configure_logging_invalid_level_defaults_to_warning(self):
        """Test that invalid level defaults to WARNING."""
        self._reset_logging()
        configure_logging(level="INVALID")
        logger = logging.getLogger("pentest_workflow")
        assert logger.level == logging.WARNING

    def test_configure_logging_with_file(self):
        """Test logging configuration with file output."""
        self._reset_logging()
        with tempfile.NamedTemporaryFile(mode='w', suffix='.log', delete=False) as f:
            log_file = f.name

        try:
            configure_logging(level="DEBUG", log_file=log_file)
            logger = logging.getLogger("pentest_workflow")

            # Write a log message
            logger.debug("Test debug message")

            # Check that file was created and contains the message
            assert Path(log_file).exists()
            with open(log_file, 'r') as f:
                content = f.read()
                assert "Test debug message" in content
        finally:
            Path(log_file).unlink(missing_ok=True)

    def test_configure_logging_creates_log_directory(self):
        """Test that logging creates parent directories for log file."""
        self._reset_logging()
        with tempfile.TemporaryDirectory() as tmpdir:
            log_file = Path(tmpdir) / "logs" / "test.log"

            configure_logging(level="DEBUG", log_file=str(log_file))
            logger = logging.getLogger("pentest_workflow")

            logger.debug("Test message")

            assert log_file.parent.exists()
            assert log_file.exists()

    def test_configure_logging_has_console_handler(self):
        """Test that console handler is added."""
        self._reset_logging()
        configure_logging(level="DEBUG")
        logger = logging.getLogger("pentest_workflow")
        assert len(logger.handlers) > 0
        assert any(isinstance(h, logging.StreamHandler) for h in logger.handlers)


class TestGetLogger:
    """Test cases for get_logger function."""

    def _reset_logging(self):
        """Reset logging configuration between tests."""
        for handler in logging.root.handlers[:]:
            logging.root.removeHandler(handler)
        logger = logging.getLogger("pentest_workflow")
        for handler in logger.handlers[:]:
            logger.removeHandler(handler)

    def test_get_logger_returns_logger(self):
        """Test that get_logger returns a Logger instance."""
        self._reset_logging()
        logger = get_logger("test")
        assert isinstance(logger, logging.Logger)

    def test_get_logger_name_prefix(self):
        """Test that get_logger prefixes the name correctly."""
        self._reset_logging()
        logger = get_logger("cli")
        assert logger.name == "pentest_workflow.cli"

    def test_get_logger_nested_name(self):
        """Test get_logger with nested module names."""
        self._reset_logging()
        logger = get_logger("cli.init")
        assert logger.name == "pentest_workflow.cli.init"


class TestEnvironmentVariables:
    """Test cases for environment variable functions."""

    def test_get_log_level_from_env_set(self):
        """Test getting log level from environment variable."""
        with patch.dict(os.environ, {"PENTEST_WORKFLOW_LOG_LEVEL": "DEBUG"}):
            level = get_log_level_from_env()
            assert level == LogLevel.DEBUG

    def test_get_log_level_from_env_case_insensitive(self):
        """Test that environment variable is case-insensitive."""
        with patch.dict(os.environ, {"PENTEST_WORKFLOW_LOG_LEVEL": "info"}):
            level = get_log_level_from_env()
            assert level == LogLevel.INFO

    def test_get_log_level_from_env_not_set(self):
        """Test getting log level when env var is not set."""
        with patch.dict(os.environ, {}, clear=True):
            # Remove the env var if it exists
            os.environ.pop("PENTEST_WORKFLOW_LOG_LEVEL", None)
            level = get_log_level_from_env()
            assert level is None

    def test_get_log_level_from_env_invalid(self):
        """Test getting log level with invalid value."""
        with patch.dict(os.environ, {"PENTEST_WORKFLOW_LOG_LEVEL": "INVALID"}):
            level = get_log_level_from_env()
            assert level is None

    def test_get_log_file_from_env_set(self):
        """Test getting log file from environment variable."""
        with patch.dict(os.environ, {"PENTEST_WORKFLOW_LOG_FILE": "/var/log/test.log"}):
            log_file = get_log_file_from_env()
            assert log_file == "/var/log/test.log"

    def test_get_log_file_from_env_not_set(self):
        """Test getting log file when env var is not set."""
        with patch.dict(os.environ, {}, clear=True):
            os.environ.pop("PENTEST_WORKFLOW_LOG_FILE", None)
            log_file = get_log_file_from_env()
            assert log_file is None

    def test_get_log_file_from_env_empty(self):
        """Test getting log file with empty value."""
        with patch.dict(os.environ, {"PENTEST_WORKFLOW_LOG_FILE": ""}):
            log_file = get_log_file_from_env()
            assert log_file is None


class TestResolveLogLevel:
    """Test cases for resolve_log_level function."""

    def test_resolve_explicit_level(self):
        """Test that explicit log_level takes priority."""
        assert resolve_log_level("ERROR", False, False) == "ERROR"
        assert resolve_log_level("DEBUG", True, True) == "DEBUG"

    def test_resolve_debug_flag(self):
        """Test that debug flag sets DEBUG level."""
        assert resolve_log_level(None, False, True) == "DEBUG"

    def test_resolve_verbose_flag(self):
        """Test that verbose flag sets INFO level."""
        assert resolve_log_level(None, True, False) == "INFO"

    def test_resolve_debug_overrides_verbose(self):
        """Test that debug flag overrides verbose flag."""
        assert resolve_log_level(None, True, True) == "DEBUG"

    def test_resolve_default(self):
        """Test default log level is WARNING."""
        assert resolve_log_level(None, False, False) == "WARNING"

    def test_resolve_from_env(self):
        """Test resolving from environment variable."""
        with patch.dict(os.environ, {"PENTEST_WORKFLOW_LOG_LEVEL": "INFO"}):
            assert resolve_log_level(None, False, False) == "INFO"

    def test_resolve_priority(self):
        """Test priority order: explicit > debug > verbose > env > default."""
        with patch.dict(os.environ, {"PENTEST_WORKFLOW_LOG_LEVEL": "ERROR"}):
            # Explicit takes highest priority
            assert resolve_log_level("DEBUG", True, True) == "DEBUG"
            # Debug takes priority over verbose and env
            assert resolve_log_level(None, True, True) == "DEBUG"
            # Verbose takes priority over env
            assert resolve_log_level(None, True, False) == "INFO"
            # Env takes priority over default
            assert resolve_log_level(None, False, False) == "ERROR"


class TestLoggingIntegration:
    """Integration tests for logging functionality."""

    def _reset_logging(self):
        """Reset logging configuration between tests."""
        for handler in logging.root.handlers[:]:
            logging.root.removeHandler(handler)
        logger = logging.getLogger("pentest_workflow")
        for handler in logger.handlers[:]:
            logger.removeHandler(handler)
        logging.root.setLevel(logging.WARNING)

    def test_logging_messages_at_different_levels(self):
        """Test that log messages are filtered by level."""
        self._reset_logging()

        with tempfile.NamedTemporaryFile(mode='w', suffix='.log', delete=False) as f:
            log_file = f.name

        try:
            configure_logging(level="WARNING", log_file=log_file)
            logger = get_logger("test")

            logger.debug("Debug message")
            logger.info("Info message")
            logger.warning("Warning message")
            logger.error("Error message")

            with open(log_file, 'r') as f:
                content = f.read()

            # Debug and info should not appear at WARNING level
            assert "Debug message" not in content
            assert "Info message" not in content
            assert "Warning message" in content
            assert "Error message" in content
        finally:
            Path(log_file).unlink(missing_ok=True)

    def test_logging_format_includes_timestamp(self):
        """Test that log format includes timestamp."""
        self._reset_logging()

        with tempfile.NamedTemporaryFile(mode='w', suffix='.log', delete=False) as f:
            log_file = f.name

        try:
            configure_logging(level="DEBUG", log_file=log_file)
            logger = get_logger("test")

            logger.debug("Test message")

            with open(log_file, 'r') as f:
                content = f.read()

            # Check for timestamp pattern (YYYY-MM-DD HH:MM:SS)
            import re
            timestamp_pattern = r'\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}'
            assert re.search(timestamp_pattern, content) is not None
        finally:
            Path(log_file).unlink(missing_ok=True)

    def test_logging_format_includes_level(self):
        """Test that log format includes level."""
        self._reset_logging()

        with tempfile.NamedTemporaryFile(mode='w', suffix='.log', delete=False) as f:
            log_file = f.name

        try:
            configure_logging(level="DEBUG", log_file=log_file)
            logger = get_logger("test")

            logger.debug("Test message")

            with open(log_file, 'r') as f:
                content = f.read()

            assert "DEBUG" in content
        finally:
            Path(log_file).unlink(missing_ok=True)
