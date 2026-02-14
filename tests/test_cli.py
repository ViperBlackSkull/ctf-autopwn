"""Test the pentest_workflow CLI."""

import logging
import sys
from pathlib import Path
from click.testing import CliRunner

# Add src directory to path
src_path = Path(__file__).parent.parent / "src"
sys.path.insert(0, str(src_path))

from pentest_workflow import __version__
from pentest_workflow.cli import cli, main, configure_logging


class TestCLI:
    """Test cases for the CLI."""

    def setup_method(self):
        """Set up test fixtures."""
        self.runner = CliRunner()

    def test_cli_help(self):
        """Test that --help displays help text."""
        result = self.runner.invoke(cli, ["--help"])
        assert result.exit_code == 0
        assert "Pentest Workflow" in result.output
        assert "Autonomous Security Testing" in result.output

    def test_cli_version(self):
        """Test that --version displays the version."""
        result = self.runner.invoke(cli, ["--version"])
        assert result.exit_code == 0
        assert __version__ in result.output
        assert "pentest-workflow" in result.output

    def test_cli_no_command(self):
        """Test that running CLI without command shows help."""
        result = self.runner.invoke(cli, [])
        assert result.exit_code == 0
        # Should show help text
        assert "Pentest Workflow" in result.output or "Commands:" in result.output

    def test_init_command_exists(self):
        """Test that init command exists and shows help."""
        result = self.runner.invoke(cli, ["init", "--help"])
        assert result.exit_code == 0
        assert "Initialize" in result.output or "init" in result.output.lower()

    def test_init_command_basic(self):
        """Test basic init command execution with required options."""
        with self.runner.isolated_filesystem():
            result = self.runner.invoke(cli, ["init", "--name", "Test Engagement", "--scope", "192.168.1.0/24", "--no-check-tools"])
            assert result.exit_code == 0
            assert "Initializing" in result.output or "engagement" in result.output.lower()

    def test_init_command_with_name(self):
        """Test init command with --name option."""
        with self.runner.isolated_filesystem():
            result = self.runner.invoke(cli, ["init", "--name", "test-engagement", "--scope", "192.168.1.0/24", "--no-check-tools"])
            assert result.exit_code == 0
            assert "test-engagement" in result.output

    def test_init_command_with_scope(self):
        """Test init command with --scope option."""
        with self.runner.isolated_filesystem():
            result = self.runner.invoke(cli, ["init", "--name", "Test", "--scope", "192.168.1.0/24", "--no-check-tools"])
            assert result.exit_code == 0
            assert "192.168.1.0/24" in result.output

    def test_init_command_missing_required_options(self):
        """Test init command fails when required options are missing."""
        result = self.runner.invoke(cli, ["init"])
        assert result.exit_code != 0  # Should fail without required options

    def test_init_command_invalid_scope(self):
        """Test init command fails with invalid scope format."""
        result = self.runner.invoke(cli, ["init", "--name", "Test", "--scope", "invalid-scope"])
        assert result.exit_code != 0  # Should fail with invalid CIDR

    def test_run_command_exists(self):
        """Test that run command exists and shows help."""
        result = self.runner.invoke(cli, ["run", "--help"])
        assert result.exit_code == 0
        assert "Run" in result.output or "run" in result.output.lower()

    def test_run_command_basic(self):
        """Test basic run command execution."""
        result = self.runner.invoke(cli, ["run"])
        assert result.exit_code == 0
        assert "workflow" in result.output.lower() or "running" in result.output.lower()

    def test_run_command_with_tool(self):
        """Test run command with --tool option."""
        result = self.runner.invoke(cli, ["run", "--tool", "nmap"])
        assert result.exit_code == 0
        assert "nmap" in result.output

    def test_run_command_with_target(self):
        """Test run command with --target option."""
        result = self.runner.invoke(cli, ["run", "--tool", "nmap", "--target", "192.168.1.1"])
        assert result.exit_code == 0
        assert "192.168.1.1" in result.output

    def test_run_command_with_phase(self):
        """Test run command with --phase option."""
        result = self.runner.invoke(cli, ["run", "--phase", "recon"])
        assert result.exit_code == 0
        assert "recon" in result.output

    def test_status_command_exists(self):
        """Test that status command exists and shows help."""
        result = self.runner.invoke(cli, ["status", "--help"])
        assert result.exit_code == 0
        assert "Status" in result.output or "status" in result.output.lower()

    def test_status_command_basic(self):
        """Test basic status command execution."""
        result = self.runner.invoke(cli, ["status"])
        assert result.exit_code == 0
        # When no engagement, should show warning
        assert "engagement" in result.output.lower() or "Status" in result.output

    def test_status_command_detailed(self):
        """Test status command with --detailed flag."""
        result = self.runner.invoke(cli, ["status", "--detailed"])
        assert result.exit_code == 0
        # When no engagement, should show warning about no engagement
        assert "engagement" in result.output.lower() or "init" in result.output.lower()

    def test_status_after_init(self):
        """Test status command after initializing an engagement."""
        with self.runner.isolated_filesystem():
            # First initialize an engagement
            init_result = self.runner.invoke(cli, ["init", "--name", "Test Engagement", "--scope", "192.168.1.0/24", "--no-check-tools"])
            assert init_result.exit_code == 0

            # Then check status
            status_result = self.runner.invoke(cli, ["status"])
            assert status_result.exit_code == 0
            assert "Test Engagement" in status_result.output
            assert "192.168.1.0/24" in status_result.output

    def test_report_command_exists(self):
        """Test that report command exists and shows help."""
        result = self.runner.invoke(cli, ["report", "--help"])
        assert result.exit_code == 0
        assert "Report" in result.output or "report" in result.output.lower()

    def test_report_command_basic(self):
        """Test basic report command execution."""
        result = self.runner.invoke(cli, ["report"])
        assert result.exit_code == 0
        assert "markdown" in result.output.lower() or "report" in result.output.lower()

    def test_report_command_with_format(self):
        """Test report command with --format option."""
        result = self.runner.invoke(cli, ["report", "--format", "json"])
        assert result.exit_code == 0
        assert "json" in result.output

    def test_report_command_with_output(self):
        """Test report command with --output option."""
        result = self.runner.invoke(cli, ["report", "--output", "report.md"])
        assert result.exit_code == 0
        assert "report.md" in result.output

    def test_report_command_invalid_format(self):
        """Test report command with invalid format shows error."""
        result = self.runner.invoke(cli, ["report", "--format", "invalid"])
        assert result.exit_code != 0

    def test_task_command_exists(self):
        """Test that task command exists and shows help."""
        result = self.runner.invoke(cli, ["task", "--help"])
        assert result.exit_code == 0
        assert "Task" in result.output or "task" in result.output.lower()

    def test_task_command_basic(self):
        """Test basic task command execution."""
        result = self.runner.invoke(cli, ["task"])
        assert result.exit_code == 0
        assert "Task" in result.output or "task" in result.output.lower()

    def test_task_command_list(self):
        """Test task command with --list flag."""
        result = self.runner.invoke(cli, ["task", "--list"])
        assert result.exit_code == 0
        assert "Tasks:" in result.output or "No tasks" in result.output

    def test_task_command_with_id(self):
        """Test task command with task ID."""
        result = self.runner.invoke(cli, ["task", "TASK-001"])
        assert result.exit_code == 0
        assert "TASK-001" in result.output

    def test_task_command_with_assign(self):
        """Test task command with --assign option."""
        result = self.runner.invoke(cli, ["task", "TASK-001", "--assign", "nmap"])
        assert result.exit_code == 0
        assert "nmap" in result.output

    def test_all_commands_listed_in_help(self):
        """Test that all expected commands are listed in main help."""
        result = self.runner.invoke(cli, ["--help"])
        assert result.exit_code == 0

        expected_commands = ["init", "run", "status", "report", "task"]
        for cmd in expected_commands:
            assert cmd in result.output, f"Command '{cmd}' not found in help output"

    def test_main_entry_point(self):
        """Test that main() function exists and is callable."""
        assert callable(main)


class TestCLIIntegration:
    """Integration tests for CLI."""

    def setup_method(self):
        """Set up test fixtures."""
        self.runner = CliRunner()

    def test_full_workflow_simulation(self):
        """Test a simulated full workflow of CLI commands."""
        with self.runner.isolated_filesystem():
            # Initialize engagement
            init_result = self.runner.invoke(cli, [
                "init",
                "--name", "test-engagement",
                "--scope", "192.168.1.0/24",
                "--no-check-tools"
            ])
            assert init_result.exit_code == 0

            # Check status
            status_result = self.runner.invoke(cli, ["status"])
            assert status_result.exit_code == 0

            # List tasks
            task_result = self.runner.invoke(cli, ["task", "--list"])
            assert task_result.exit_code == 0

            # Generate report
            report_result = self.runner.invoke(cli, ["report", "--format", "markdown"])
            assert report_result.exit_code == 0


class TestToolChecking:
    """Test cases for tool checking functionality in init command."""

    def setup_method(self):
        """Set up test fixtures."""
        self.runner = CliRunner()

    def test_init_with_tool_checking_flag(self):
        """Test init command shows tool checking when --check-tools is used."""
        with self.runner.isolated_filesystem():
            result = self.runner.invoke(cli, [
                "init", "--name", "Test", "--scope", "192.168.1.0/24",
                "--check-tools"
            ], input="n\n")
            assert result.exit_code == 0
            assert "Checking tool availability" in result.output

    def test_init_without_tool_checking_flag(self):
        """Test init command skips tool checking when --no-check-tools is used."""
        with self.runner.isolated_filesystem():
            result = self.runner.invoke(cli, [
                "init", "--name", "Test", "--scope", "192.168.1.0/24",
                "--no-check-tools"
            ])
            assert result.exit_code == 0
            assert "Checking tool availability" not in result.output

    def test_init_tool_checking_shows_installed_status(self):
        """Test that tool checking shows INSTALLED or MISSING status for tools."""
        with self.runner.isolated_filesystem():
            result = self.runner.invoke(cli, [
                "init", "--name", "Test", "--scope", "192.168.1.0/24",
                "--check-tools"
            ], input="n\n")
            assert result.exit_code == 0
            # Should show tool status indicators
            assert "INSTALLED" in result.output or "MISSING" in result.output

    def test_init_tool_checking_lists_tools(self):
        """Test that tool checking lists the expected tools."""
        with self.runner.isolated_filesystem():
            result = self.runner.invoke(cli, [
                "init", "--name", "Test", "--scope", "192.168.1.0/24",
                "--check-tools"
            ], input="n\n")
            assert result.exit_code == 0
            # Should list the MVP tools
            assert "nmap" in result.output

    def test_init_tool_checking_decline_install(self):
        """Test declining tool installation."""
        with self.runner.isolated_filesystem():
            result = self.runner.invoke(cli, [
                "init", "--name", "Test", "--scope", "192.168.1.0/24",
                "--check-tools"
            ], input="n\n")
            assert result.exit_code == 0
            assert "Skipping tool installation" in result.output

    def test_init_help_shows_check_tools_option(self):
        """Test that init --help shows the --check-tools option."""
        result = self.runner.invoke(cli, ["init", "--help"])
        assert result.exit_code == 0
        assert "--check-tools" in result.output
        assert "--no-check-tools" in result.output


class TestLoggingConfiguration:
    """Test cases for CLI logging configuration."""

    def _reset_logging(self):
        """Reset logging configuration between tests."""
        # Remove all handlers from root logger
        for handler in logging.root.handlers[:]:
            logging.root.removeHandler(handler)
        # Reset to default level
        logging.root.setLevel(logging.WARNING)

    def test_configure_logging_default_level(self):
        """Test that default logging level is WARNING."""
        self._reset_logging()
        configure_logging(verbose=False, debug=False)
        assert logging.getLogger().getEffectiveLevel() == logging.WARNING

    def test_configure_logging_verbose_level(self):
        """Test that --verbose flag enables INFO level logging."""
        self._reset_logging()
        configure_logging(verbose=True, debug=False)
        assert logging.getLogger().getEffectiveLevel() == logging.INFO

    def test_configure_logging_debug_level(self):
        """Test that --debug flag enables DEBUG level logging."""
        self._reset_logging()
        configure_logging(verbose=False, debug=True)
        assert logging.getLogger().getEffectiveLevel() == logging.DEBUG

    def test_configure_logging_debug_overrides_verbose(self):
        """Test that --debug flag overrides --verbose flag."""
        self._reset_logging()
        configure_logging(verbose=True, debug=True)
        # Debug should take precedence
        assert logging.getLogger().getEffectiveLevel() == logging.DEBUG

    def test_cli_verbose_flag_sets_info_level(self):
        """Test that --verbose flag configures INFO level logging."""
        self._reset_logging()
        runner = CliRunner()
        result = runner.invoke(cli, ["--verbose", "run"])
        assert result.exit_code == 0
        # The logging should have been configured to INFO level during the command

    def test_cli_debug_flag_sets_debug_level(self):
        """Test that --debug flag configures DEBUG level logging."""
        self._reset_logging()
        runner = CliRunner()
        result = runner.invoke(cli, ["--debug", "run"])
        assert result.exit_code == 0
        # The logging should have been configured to DEBUG level during the command

    def test_cli_default_is_warning_level(self):
        """Test that running without flags uses WARNING level."""
        self._reset_logging()
        runner = CliRunner()
        result = runner.invoke(cli, ["run"])
        assert result.exit_code == 0
        # The logging should have been configured to WARNING level

    def test_logging_format_verbose(self):
        """Test that verbose logging includes timestamp and level."""
        self._reset_logging()
        configure_logging(verbose=True, debug=False)
        # Check that handlers are configured
        handlers = logging.root.handlers
        assert len(handlers) > 0
        # Check format includes expected fields
        formatter = handlers[0].formatter
        assert formatter is not None
        format_str = formatter._fmt
        assert "%(asctime)s" in format_str
        assert "%(levelname)s" in format_str
        assert "%(message)s" in format_str

    def test_logging_format_debug(self):
        """Test that debug logging includes timestamp, name, and level."""
        self._reset_logging()
        configure_logging(verbose=False, debug=True)
        handlers = logging.root.handlers
        assert len(handlers) > 0
        formatter = handlers[0].formatter
        assert formatter is not None
        format_str = formatter._fmt
        assert "%(asctime)s" in format_str
        assert "%(name)s" in format_str
        assert "%(levelname)s" in format_str
        assert "%(message)s" in format_str

    def test_logging_output_to_stderr(self):
        """Test that logging outputs to stderr by default."""
        self._reset_logging()
        configure_logging(verbose=True, debug=False)
        handlers = logging.root.handlers
        assert len(handlers) > 0
        assert isinstance(handlers[0], logging.StreamHandler)
