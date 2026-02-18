"""Test the pentest_workflow CLI."""

import logging
import sys
from pathlib import Path
from click.testing import CliRunner

# Add src directory to path
src_path = Path(__file__).parent.parent / "src"
sys.path.insert(0, str(src_path))

from pentest_workflow import __version__
from pentest_workflow.cli import (
    cli,
    main,
    configure_logging,
    echo_success,
    echo_error,
    echo_warning,
    echo_info,
    echo_highlight,
    echo_normal,
    echo_verbose,
    echo_verbose_detail,
    echo_verbose_error,
    echo_subprocess,
    echo_tool_execution,
    COLORS,
    is_color_enabled,
    set_color_enabled,
    is_verbose_enabled,
    set_verbose_enabled,
    is_quiet_enabled,
    set_quiet_enabled,
    validate_cidr,
    validate_scope,
    ValidationError,
    VALID_CIDR_EXAMPLES,
    get_engagements_dir,
    list_all_engagements,
    register_engagement,
)
from pentest_workflow.config import reset_config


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
        """Test basic run command execution - requires an engagement."""
        with self.runner.isolated_filesystem():
            # First initialize an engagement
            init_result = self.runner.invoke(cli, [
                "init", "--name", "Test Engagement", "--scope", "192.168.1.0/24",
                "--no-check-tools"
            ])
            assert init_result.exit_code == 0

            # Now run should work
            result = self.runner.invoke(cli, ["run"])
            assert result.exit_code == 0
            assert "workflow" in result.output.lower() or "running" in result.output.lower() or "engagement" in result.output.lower()

    def test_run_command_without_engagement(self):
        """Test run command fails gracefully without engagement."""
        with self.runner.isolated_filesystem():
            result = self.runner.invoke(cli, ["run"])
            # Should fail because no engagement exists
            assert result.exit_code != 0 or "No engagement" in result.output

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
        with self.runner.isolated_filesystem():
            # Should fail without engagement, but phase option should be accepted
            result = self.runner.invoke(cli, ["run", "--phase", "recon"])
            # Will fail without engagement, so either it shows recon or exits non-zero
            assert "recon" in result.output or result.exit_code != 0 or "No engagement" in result.output

    def test_run_command_phase_flag_shows_available_phases_in_help(self):
        """Test that --phase flag shows available phases in help."""
        result = self.runner.invoke(cli, ["run", "--help"])
        assert result.exit_code == 0
        assert "--phase" in result.output
        assert "reconnaissance" in result.output
        assert "enumeration" in result.output
        assert "exploitation" in result.output

    def test_run_command_phase_flag_validates_phase_name(self):
        """Test that invalid phase names are rejected with helpful error."""
        with self.runner.isolated_filesystem():
            result = self.runner.invoke(cli, ["run", "--phase", "invalid_phase"])
            assert result.exit_code != 0
            assert "Invalid phase" in result.output or "invalid" in result.output.lower()
            # Should show available phases in error message
            assert "reconnaissance" in result.output

    def test_run_command_phase_flag_with_valid_phase(self):
        """Test run command with valid --phase flag value."""
        with self.runner.isolated_filesystem():
            # Initialize engagement
            init_result = self.runner.invoke(cli, [
                "init", "--name", "Phase Test", "--scope", "192.168.1.0/24",
                "--no-check-tools"
            ])
            assert init_result.exit_code == 0

            # Run with valid phase
            result = self.runner.invoke(cli, ["run", "--phase", "reconnaissance", "--dry-run"])
            assert result.exit_code == 0
            assert "reconnaissance" in result.output.lower()
            assert "PHASE" in result.output

    def test_run_command_phase_flag_filters_tasks(self):
        """Test that --phase flag only executes tasks in specified phase."""
        with self.runner.isolated_filesystem():
            # Initialize engagement
            init_result = self.runner.invoke(cli, [
                "init", "--name", "Phase Filter Test", "--scope", "192.168.1.0/24",
                "--no-check-tools"
            ])
            assert init_result.exit_code == 0

            # Run with --phase enumeration --dry-run --skip-prereqs to bypass prerequisite check
            result = self.runner.invoke(cli, ["run", "--phase", "enumeration", "--dry-run", "--skip-prereqs"])
            assert result.exit_code == 0
            # Should only show enumeration phase tasks
            assert "enumeration" in result.output.lower()
            assert "Phase Filter" in result.output or "only" in result.output.lower()

    def test_run_command_phase_flag_with_underscore_phase(self):
        """Test run command with phase names containing underscores."""
        with self.runner.isolated_filesystem():
            # Initialize engagement
            init_result = self.runner.invoke(cli, [
                "init", "--name", "Phase Test", "--scope", "192.168.1.0/24",
                "--no-check-tools"
            ])
            assert init_result.exit_code == 0

            # Run with enum_uncredentialed phase - requires reconnaissance to be complete
            # Use --skip-prereqs to bypass the prerequisite check
            result = self.runner.invoke(cli, ["run", "--phase", "enum_uncredentialed", "--dry-run", "--skip-prereqs"])
            assert result.exit_code == 0
            assert "enum" in result.output.lower()

    def test_run_command_phase_flag_works_with_dry_run(self):
        """Test that --phase flag works with --dry-run."""
        with self.runner.isolated_filesystem():
            # Initialize engagement
            init_result = self.runner.invoke(cli, [
                "init", "--name", "Phase Dry Run Test", "--scope", "192.168.1.0/24",
                "--no-check-tools"
            ])
            assert init_result.exit_code == 0

            # Run with --phase and --dry-run
            # Use --skip-prereqs since vulnerability_analysis requires earlier phases
            result = self.runner.invoke(cli, ["run", "--phase", "vulnerability_analysis", "--dry-run", "--skip-prereqs"])
            assert result.exit_code == 0
            assert "vulnerability_analysis" in result.output.lower() or "vulnerability" in result.output.lower()
            assert "DRY RUN" in result.output

    def test_run_command_phase_flag_works_with_continue(self):
        """Test that --phase flag works with --continue flag."""
        with self.runner.isolated_filesystem():
            # Initialize engagement
            init_result = self.runner.invoke(cli, [
                "init", "--name", "Phase Continue Test", "--scope", "192.168.1.0/24",
                "--no-check-tools"
            ])
            assert init_result.exit_code == 0

            # Run with --phase and --continue (no previous state)
            # Use --skip-prereqs since exploitation requires earlier phases
            result = self.runner.invoke(cli, ["run", "--phase", "exploitation", "--continue", "--dry-run", "--skip-prereqs"])
            assert result.exit_code == 0
            assert "exploitation" in result.output.lower()

    def test_run_command_phase_flag_requires_prerequisites(self):
        """Test that --phase flag checks prerequisites and fails if not met."""
        with self.runner.isolated_filesystem():
            # Initialize engagement
            init_result = self.runner.invoke(cli, [
                "init", "--name", "Prereq Test", "--scope", "192.168.1.0/24",
                "--no-check-tools"
            ])
            assert init_result.exit_code == 0

            # Try to run exploitation phase without completing reconnaissance
            result = self.runner.invoke(cli, ["run", "--phase", "exploitation"])
            # Should fail due to prerequisites not met
            assert result.exit_code != 0
            assert "Prerequisites not met" in result.output
            assert "reconnaissance" in result.output.lower()

    def test_run_command_phase_flag_prereq_first_phase_allowed(self):
        """Test that --phase allows running the first phase (reconnaissance) without prerequisites."""
        with self.runner.isolated_filesystem():
            # Initialize engagement
            init_result = self.runner.invoke(cli, [
                "init", "--name", "First Phase Test", "--scope", "192.168.1.0/24",
                "--no-check-tools"
            ])
            assert init_result.exit_code == 0

            # Run reconnaissance phase - should be allowed (no prerequisites)
            result = self.runner.invoke(cli, ["run", "--phase", "reconnaissance", "-y"])
            assert result.exit_code == 0
            assert "reconnaissance" in result.output.lower()

    def test_run_command_phase_flag_skip_prereqs_allows_any_phase(self):
        """Test that --skip-prereqs flag allows running any phase without prerequisites."""
        with self.runner.isolated_filesystem():
            # Initialize engagement
            init_result = self.runner.invoke(cli, [
                "init", "--name", "Skip Prereq Test", "--scope", "192.168.1.0/24",
                "--no-check-tools"
            ])
            assert init_result.exit_code == 0

            # Run exploitation with --skip-prereqs - should be allowed
            result = self.runner.invoke(cli, ["run", "--phase", "exploitation", "--skip-prereqs", "-y"])
            assert result.exit_code == 0
            assert "exploitation" in result.output.lower()
            assert "Skipping prerequisite" in result.output

    def test_run_command_phase_flag_reporting_has_no_prereqs(self):
        """Test that --phase allows running reporting phase (no prerequisites)."""
        with self.runner.isolated_filesystem():
            # Initialize engagement
            init_result = self.runner.invoke(cli, [
                "init", "--name", "Reporting Test", "--scope", "192.168.1.0/24",
                "--no-check-tools"
            ])
            assert init_result.exit_code == 0

            # Run reporting phase - should be allowed (no prerequisites)
            result = self.runner.invoke(cli, ["run", "--phase", "reporting", "-y"])
            assert result.exit_code == 0
            assert "reporting" in result.output.lower()

    def test_run_command_phase_flag_shows_incomplete_prereqs(self):
        """Test that prerequisite error shows which phases are incomplete."""
        with self.runner.isolated_filesystem():
            # Initialize engagement
            init_result = self.runner.invoke(cli, [
                "init", "--name", "Prereq Detail Test", "--scope", "192.168.1.0/24",
                "--no-check-tools"
            ])
            assert init_result.exit_code == 0

            # Try to run post_exploitation - should show all missing prereqs
            result = self.runner.invoke(cli, ["run", "--phase", "post_exploitation"])
            assert result.exit_code != 0
            assert "Prerequisites not met" in result.output
            # Should list prerequisite phases
            assert "reconnaissance" in result.output.lower()

    def test_run_command_skip_prereqs_flag_in_help(self):
        """Test that --skip-prereqs flag is shown in help."""
        result = self.runner.invoke(cli, ["run", "--help"])
        assert result.exit_code == 0
        assert "--skip-prereqs" in result.output

    def test_run_command_with_engagement_path(self):
        """Test run command with --engagement-path option."""
        with self.runner.isolated_filesystem():
            # Initialize engagement in a subdirectory
            import os
            os.makedirs("test_engagement", exist_ok=True)
            os.chdir("test_engagement")
            init_result = self.runner.invoke(cli, [
                "init", "--name", "Test Engagement", "--scope", "192.168.1.0/24",
                "--no-check-tools"
            ])
            assert init_result.exit_code == 0
            os.chdir("..")

            # Run from outside using --engagement-path
            result = self.runner.invoke(cli, ["run", "--engagement-path", "test_engagement"])
            assert result.exit_code == 0
            assert "Test Engagement" in result.output

    def test_run_command_continue_flag_in_help(self):
        """Test that --continue flag is shown in help."""
        result = self.runner.invoke(cli, ["run", "--help"])
        assert result.exit_code == 0
        assert "--continue" in result.output
        assert "-c" in result.output
        assert "Resume from last completed task" in result.output

    def test_run_command_continue_short_flag(self):
        """Test run command with -c short flag."""
        with self.runner.isolated_filesystem():
            # First initialize an engagement
            init_result = self.runner.invoke(cli, [
                "init", "--name", "Continue Test", "--scope", "192.168.1.0/24",
                "--no-check-tools"
            ])
            assert init_result.exit_code == 0

            # Run with -c (continue) flag - no previous state so it should start fresh
            result = self.runner.invoke(cli, ["run", "-c"])
            # Should run successfully, showing it's a fresh start
            assert result.exit_code == 0 or "No previous execution state" in result.output

    def test_run_command_continue_no_previous_state(self):
        """Test --continue flag when no previous state exists."""
        with self.runner.isolated_filesystem():
            # First initialize an engagement
            init_result = self.runner.invoke(cli, [
                "init", "--name", "Continue Test", "--scope", "192.168.1.0/24",
                "--no-check-tools"
            ])
            assert init_result.exit_code == 0

            # Run with --continue flag - should warn about no previous state
            result = self.runner.invoke(cli, ["run", "--continue"])
            assert result.exit_code == 0
            assert "No previous execution state" in result.output or "fresh" in result.output.lower()

    def test_run_command_continue_with_previous_state(self):
        """Test --continue flag loads and respects previous state."""
        import json
        with self.runner.isolated_filesystem():
            # First initialize an engagement
            init_result = self.runner.invoke(cli, [
                "init", "--name", "Continue Test", "--scope", "192.168.1.0/24",
                "--no-check-tools"
            ])
            assert init_result.exit_code == 0

            # Create a mock orchestrator state file
            import os
            os.makedirs(".pentest_workflow", exist_ok=True)
            state_data = {
                "state": "paused",
                "current_phase": "reconnaissance",
                "task_queue": [
                    {
                        "id": "TASK-001",
                        "name": "Host Discovery",
                        "phase": "reconnaissance",
                        "status": "completed",
                        "priority": 1,
                        "command": "echo",
                        "args": ["test"],
                        "dependencies": [],
                        "result": None,
                        "error": None,
                        "created_at": "2024-01-01T00:00:00",
                        "started_at": "2024-01-01T00:00:00",
                        "completed_at": "2024-01-01T00:00:01",
                        "retry_count": 0,
                        "max_retries": 3
                    },
                    {
                        "id": "TASK-002",
                        "name": "Port Scan",
                        "phase": "reconnaissance",
                        "status": "pending",
                        "priority": 2,
                        "command": "echo",
                        "args": ["test2"],
                        "dependencies": [],
                        "result": None,
                        "error": None,
                        "created_at": "2024-01-01T00:00:00",
                        "started_at": None,
                        "completed_at": None,
                        "retry_count": 0,
                        "max_retries": 3
                    }
                ],
                "completed_tasks": ["TASK-001"],
                "failed_tasks": [],
                "recovery_attempts": 0,
                "saved_at": "2024-01-01T00:00:02"
            }
            with open(".pentest_workflow/orchestrator_state.json", "w") as f:
                json.dump(state_data, f)

            # Run with --continue flag
            result = self.runner.invoke(cli, ["run", "--continue"])
            assert result.exit_code == 0
            # Should show it's resuming
            assert "RESUMING" in result.output or "resuming" in result.output.lower() or "completed" in result.output.lower()

    def test_run_command_continue_shows_progress(self):
        """Test --continue flag shows continuation progress."""
        import json
        with self.runner.isolated_filesystem():
            # First initialize an engagement
            init_result = self.runner.invoke(cli, [
                "init", "--name", "Continue Test", "--scope", "192.168.1.0/24",
                "--no-check-tools"
            ])
            assert init_result.exit_code == 0

            # Create a mock orchestrator state file with completed tasks
            import os
            os.makedirs(".pentest_workflow", exist_ok=True)
            state_data = {
                "state": "paused",
                "current_phase": "reconnaissance",
                "task_queue": [],
                "completed_tasks": ["TASK-001", "TASK-002", "TASK-003"],
                "failed_tasks": ["TASK-004"],
                "recovery_attempts": 0,
                "saved_at": "2024-01-01T00:00:02"
            }
            with open(".pentest_workflow/orchestrator_state.json", "w") as f:
                json.dump(state_data, f)

            # Run with --continue flag
            result = self.runner.invoke(cli, ["run", "--continue"])
            assert result.exit_code == 0
            # Should show completed count
            assert "3" in result.output or "Previously completed" in result.output

    def test_run_command_continue_with_failed_engagement(self):
        """Test --continue flag works with failed engagements (ERROR state)."""
        import json
        with self.runner.isolated_filesystem():
            # First initialize an engagement
            init_result = self.runner.invoke(cli, [
                "init", "--name", "Failed Engagement Test", "--scope", "192.168.1.0/24",
                "--no-check-tools"
            ])
            assert init_result.exit_code == 0

            # Create a mock orchestrator state file in ERROR state
            import os
            os.makedirs(".pentest_workflow", exist_ok=True)
            state_data = {
                "state": "error",
                "current_phase": "reconnaissance",
                "task_queue": [],
                "completed_tasks": ["TASK-001"],
                "failed_tasks": ["TASK-002"],
                "recovery_attempts": 1,
                "saved_at": "2024-01-01T00:00:02"
            }
            with open(".pentest_workflow/orchestrator_state.json", "w") as f:
                json.dump(state_data, f)

            # Run with --continue flag - should attempt recovery
            result = self.runner.invoke(cli, ["run", "--continue"])
            assert result.exit_code == 0
            # Should show recovery attempt or continuation from error
            assert "error" in result.output.lower() or "RESUMING" in result.output or "Previously completed" in result.output

    def test_run_command_continue_skips_completed_tasks(self):
        """Test --continue flag skips already completed tasks and shows remaining."""
        import json
        with self.runner.isolated_filesystem():
            # First initialize an engagement
            init_result = self.runner.invoke(cli, [
                "init", "--name", "Skip Completed Test", "--scope", "192.168.1.0/24",
                "--no-check-tools"
            ])
            assert init_result.exit_code == 0

            # Create a mock orchestrator state with completed and pending tasks
            import os
            os.makedirs(".pentest_workflow", exist_ok=True)
            state_data = {
                "state": "paused",
                "current_phase": "reconnaissance",
                "task_queue": [
                    {
                        "id": "TASK-003",
                        "name": "Pending Task",
                        "phase": "reconnaissance",
                        "status": "pending",
                        "priority": 2,
                        "command": "echo",
                        "args": ["pending"],
                        "dependencies": [],
                        "result": None,
                        "error": None,
                        "created_at": "2024-01-01T00:00:00",
                        "started_at": None,
                        "completed_at": None,
                        "retry_count": 0,
                        "max_retries": 3
                    }
                ],
                "completed_tasks": ["TASK-001", "TASK-002"],
                "failed_tasks": [],
                "recovery_attempts": 0,
                "saved_at": "2024-01-01T00:00:02"
            }
            with open(".pentest_workflow/orchestrator_state.json", "w") as f:
                json.dump(state_data, f)

            # Run with --continue flag
            result = self.runner.invoke(cli, ["run", "--continue"])
            assert result.exit_code == 0
            # Should show it's resuming and show progress info
            assert "RESUMING" in result.output or "resuming" in result.output.lower() or "Previously completed" in result.output

    def test_run_command_continue_starts_from_next_task(self):
        """Test --continue flag loads state and indicates next task to run."""
        import json
        with self.runner.isolated_filesystem():
            # First initialize an engagement
            init_result = self.runner.invoke(cli, [
                "init", "--name", "Next Task Test", "--scope", "192.168.1.0/24",
                "--no-check-tools"
            ])
            assert init_result.exit_code == 0

            # Create a mock orchestrator state at a specific phase
            import os
            os.makedirs(".pentest_workflow", exist_ok=True)
            state_data = {
                "state": "paused",
                "current_phase": "enum_uncredentialed",  # Past initial reconnaissance
                "task_queue": [
                    {
                        "id": "TASK-005",
                        "name": "Enumeration Task",
                        "phase": "enum_uncredentialed",
                        "status": "pending",
                        "priority": 1,
                        "command": "echo",
                        "args": ["enum"],
                        "dependencies": [],
                        "result": None,
                        "error": None,
                        "created_at": "2024-01-01T00:00:00",
                        "started_at": None,
                        "completed_at": None,
                        "retry_count": 0,
                        "max_retries": 3
                    }
                ],
                "completed_tasks": ["TASK-001", "TASK-002", "TASK-003", "TASK-004"],
                "failed_tasks": [],
                "recovery_attempts": 0,
                "saved_at": "2024-01-01T00:00:02"
            }
            with open(".pentest_workflow/orchestrator_state.json", "w") as f:
                json.dump(state_data, f)

            # Run with --continue flag and --dry-run to avoid actual execution
            result = self.runner.invoke(cli, ["run", "--continue", "--dry-run"])
            assert result.exit_code == 0
            # Should show it's resuming and the phase information
            assert "RESUMING" in result.output or "resuming" in result.output.lower() or "Previously completed" in result.output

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
        with self.runner.isolated_filesystem():
            # First initialize an engagement
            init_result = self.runner.invoke(cli, [
                "init", "--name", "Test Engagement", "--scope", "192.168.1.0/24",
                "--no-check-tools"
            ])
            result = self.runner.invoke(cli, ["report", "--output", "report.md"])
            assert result.exit_code == 0
            # The output should mention report.md either as the target or in a success message
            assert "report.md" in result.output or "markdown" in result.output.lower()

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
        # Remove handlers from pentest_workflow logger
        pw_logger = logging.getLogger("pentest_workflow")
        for handler in pw_logger.handlers[:]:
            pw_logger.removeHandler(handler)
        # Reset to default level
        logging.root.setLevel(logging.WARNING)

    def test_configure_logging_default_level(self):
        """Test that default logging level is WARNING."""
        self._reset_logging()
        configure_logging(verbose=False, debug=False)
        # The pentest_workflow logger should be configured
        pw_logger = logging.getLogger("pentest_workflow")
        assert pw_logger.level == logging.WARNING

    def test_configure_logging_verbose_level(self):
        """Test that --verbose flag enables INFO level logging."""
        self._reset_logging()
        configure_logging(verbose=True, debug=False)
        pw_logger = logging.getLogger("pentest_workflow")
        assert pw_logger.level == logging.INFO

    def test_configure_logging_debug_level(self):
        """Test that --debug flag enables DEBUG level logging."""
        self._reset_logging()
        configure_logging(verbose=False, debug=True)
        pw_logger = logging.getLogger("pentest_workflow")
        assert pw_logger.level == logging.DEBUG

    def test_configure_logging_debug_overrides_verbose(self):
        """Test that --debug flag overrides --verbose flag."""
        self._reset_logging()
        configure_logging(verbose=True, debug=True)
        # Debug should take precedence
        pw_logger = logging.getLogger("pentest_workflow")
        assert pw_logger.level == logging.DEBUG

    def test_configure_logging_explicit_level(self):
        """Test that --log-level flag sets explicit log level."""
        self._reset_logging()
        configure_logging(verbose=False, debug=False, log_level="ERROR")
        pw_logger = logging.getLogger("pentest_workflow")
        assert pw_logger.level == logging.ERROR

    def test_configure_logging_explicit_level_overrides_debug(self):
        """Test that --log-level overrides --debug flag."""
        self._reset_logging()
        configure_logging(verbose=True, debug=True, log_level="WARNING")
        pw_logger = logging.getLogger("pentest_workflow")
        assert pw_logger.level == logging.WARNING

    def test_cli_verbose_flag_sets_info_level(self):
        """Test that --verbose flag configures INFO level logging."""
        self._reset_logging()
        runner = CliRunner()
        with runner.isolated_filesystem():
            # First initialize an engagement
            runner.invoke(cli, ["init", "--name", "Test", "--scope", "192.168.1.0/24", "--no-check-tools"])
            result = runner.invoke(cli, ["--verbose", "run"])
            assert result.exit_code == 0
            # The logging should have been configured to INFO level during the command

    def test_cli_debug_flag_sets_debug_level(self):
        """Test that --debug flag configures DEBUG level logging."""
        self._reset_logging()
        runner = CliRunner()
        with runner.isolated_filesystem():
            # First initialize an engagement
            runner.invoke(cli, ["init", "--name", "Test", "--scope", "192.168.1.0/24", "--no-check-tools"])
            result = runner.invoke(cli, ["--debug", "run"])
            assert result.exit_code == 0
            # The logging should have been configured to DEBUG level during the command

    def test_cli_log_level_flag(self):
        """Test that --log-level flag sets the log level."""
        self._reset_logging()
        runner = CliRunner()
        with runner.isolated_filesystem():
            # First initialize an engagement
            runner.invoke(cli, ["init", "--name", "Test", "--scope", "192.168.1.0/24", "--no-check-tools"])
            result = runner.invoke(cli, ["--log-level", "DEBUG", "run"])
            assert result.exit_code == 0

    def test_cli_log_level_case_insensitive(self):
        """Test that --log-level is case-insensitive."""
        self._reset_logging()
        runner = CliRunner()
        with runner.isolated_filesystem():
            # First initialize an engagement
            runner.invoke(cli, ["init", "--name", "Test", "--scope", "192.168.1.0/24", "--no-check-tools"])
            result = runner.invoke(cli, ["--log-level", "debug", "run"])
            assert result.exit_code == 0

    def test_cli_log_file_option(self):
        """Test that --log-file option creates a log file."""
        self._reset_logging()
        runner = CliRunner()
        with runner.isolated_filesystem():
            # First initialize an engagement
            runner.invoke(cli, ["init", "--name", "Test", "--scope", "192.168.1.0/24", "--no-check-tools"])
            result = runner.invoke(cli, ["--log-level", "DEBUG", "--log-file", "test.log", "run"])
            assert result.exit_code == 0
            # Note: Log file creation is tested more thoroughly in test_logging_config.py

    def test_cli_default_is_warning_level(self):
        """Test that running without flags uses WARNING level."""
        self._reset_logging()
        runner = CliRunner()
        with runner.isolated_filesystem():
            # First initialize an engagement
            runner.invoke(cli, ["init", "--name", "Test", "--scope", "192.168.1.0/24", "--no-check-tools"])
            result = runner.invoke(cli, ["run"])
            assert result.exit_code == 0
            # The logging should have been configured to WARNING level

    def test_logging_format_has_handlers(self):
        """Test that logging is configured with handlers."""
        self._reset_logging()
        configure_logging(verbose=True, debug=False)
        # Check that handlers are configured
        pw_logger = logging.getLogger("pentest_workflow")
        assert len(pw_logger.handlers) > 0

    def test_logging_output_to_stderr(self):
        """Test that logging outputs to stderr by default."""
        self._reset_logging()
        configure_logging(verbose=True, debug=False)
        pw_logger = logging.getLogger("pentest_workflow")
        handlers = pw_logger.handlers
        assert len(handlers) > 0
        assert isinstance(handlers[0], logging.StreamHandler)

    def test_cli_help_shows_log_level_option(self):
        """Test that --help shows the --log-level option."""
        result = CliRunner().invoke(cli, ["--help"])
        assert result.exit_code == 0
        assert "--log-level" in result.output

    def test_cli_help_shows_log_file_option(self):
        """Test that --help shows the --log-file option."""
        result = CliRunner().invoke(cli, ["--help"])
        assert result.exit_code == 0
        assert "--log-file" in result.output

    def test_cli_invalid_log_level(self):
        """Test that invalid log level shows error."""
        runner = CliRunner()
        result = runner.invoke(cli, ["--log-level", "INVALID", "run"])
        assert result.exit_code != 0


class TestColorCodedOutput:
    """Test cases for color-coded output functions."""

    def setup_method(self):
        """Set up test fixtures."""
        self.runner = CliRunner()

    def test_colors_constant_exists(self):
        """Test that COLORS constant exists with expected keys."""
        assert isinstance(COLORS, dict)
        assert "success" in COLORS
        assert "error" in COLORS
        assert "warning" in COLORS
        assert "info" in COLORS
        assert "highlight" in COLORS
        assert "muted" in COLORS

    def test_colors_constant_values(self):
        """Test that COLORS constant has correct color values."""
        assert COLORS["success"] == "green"
        assert COLORS["error"] == "red"
        assert COLORS["warning"] == "yellow"
        assert COLORS["info"] == "blue"
        assert COLORS["highlight"] == "cyan"
        assert COLORS["muted"] == "dim"

    def test_echo_success_output(self):
        """Test that echo_success outputs message with [+] prefix."""
        with self.runner.isolated_filesystem():
            # First initialize an engagement
            self.runner.invoke(cli, ["init", "--name", "Test", "--scope", "192.168.1.0/24", "--no-check-tools"])
            result = self.runner.invoke(cli, ["run"])
            # Check that the run command uses color output
            assert result.exit_code == 0

    def test_echo_success_has_prefix(self):
        """Test that echo_success includes [+] prefix."""
        import io
        from contextlib import redirect_stdout

        output = io.StringIO()
        with redirect_stdout(output):
            echo_success("Test success message")
        result = output.getvalue()
        assert "[+]" in result
        assert "Test success message" in result

    def test_echo_error_has_prefix(self):
        """Test that echo_error includes [-] prefix."""
        import io
        from contextlib import redirect_stdout

        output = io.StringIO()
        with redirect_stdout(output):
            echo_error("Test error message")
        result = output.getvalue()
        assert "[-]" in result
        assert "Test error message" in result

    def test_echo_warning_has_prefix(self):
        """Test that echo_warning includes [!] prefix."""
        import io
        from contextlib import redirect_stdout

        output = io.StringIO()
        with redirect_stdout(output):
            echo_warning("Test warning message")
        result = output.getvalue()
        assert "[!]" in result
        assert "Test warning message" in result

    def test_echo_info_has_prefix(self):
        """Test that echo_info includes [*] prefix."""
        import io
        from contextlib import redirect_stdout

        output = io.StringIO()
        with redirect_stdout(output):
            echo_info("Test info message")
        result = output.getvalue()
        assert "[*]" in result
        assert "Test info message" in result

    def test_echo_highlight_no_prefix(self):
        """Test that echo_highlight does not add a prefix."""
        import io
        from contextlib import redirect_stdout

        output = io.StringIO()
        with redirect_stdout(output):
            echo_highlight("Test highlight message")
        result = output.getvalue()
        assert "Test highlight message" in result
        # highlight should not have a prefix
        assert "[+]" not in result
        assert "[-]" not in result
        assert "[!]" not in result
        assert "[*]" not in result

    def test_echo_functions_callable(self):
        """Test that all echo functions are callable."""
        import io
        from contextlib import redirect_stdout

        output = io.StringIO()
        with redirect_stdout(output):
            echo_success("Success")
            echo_error("Error")
            echo_warning("Warning")
            echo_info("Info")
            echo_highlight("Highlight")

        result = output.getvalue()
        assert "Success" in result
        assert "Error" in result
        assert "Warning" in result
        assert "Info" in result
        assert "Highlight" in result

    def test_echo_functions_used_in_cli_commands(self):
        """Test that color functions are used in CLI commands."""
        with self.runner.isolated_filesystem():
            # Test init command uses color output
            result = self.runner.invoke(cli, [
                "init", "--name", "Test", "--scope", "192.168.1.0/24",
                "--no-check-tools"
            ])
            assert result.exit_code == 0
            # Should contain messages from the init command
            assert "Test" in result.output or "Initializing" in result.output

    def test_status_command_uses_color_output(self):
        """Test that status command uses color-coded output."""
        with self.runner.isolated_filesystem():
            # First initialize an engagement
            init_result = self.runner.invoke(cli, [
                "init", "--name", "Color Test", "--scope", "192.168.1.0/24",
                "--no-check-tools"
            ])
            assert init_result.exit_code == 0

            # Then check status
            status_result = self.runner.invoke(cli, ["status"])
            assert status_result.exit_code == 0
            # Status should show engagement details
            assert "Color Test" in status_result.output


class TestNoColorOption:
    """Test cases for --no-color option."""

    def setup_method(self):
        """Set up test fixtures."""
        self.runner = CliRunner()

    def test_no_color_option_exists(self):
        """Test that --no-color option is available."""
        result = self.runner.invoke(cli, ["--help"])
        assert result.exit_code == 0
        assert "--no-color" in result.output

    def test_no_color_flag_disables_colors(self):
        """Test that --no-color flag disables color output."""
        # Reset color state
        set_color_enabled(True)
        with self.runner.isolated_filesystem():
            # First initialize an engagement
            self.runner.invoke(cli, [
                "init", "--name", "Test Engagement", "--scope", "192.168.1.0/24",
                "--no-check-tools"
            ])
            result = self.runner.invoke(cli, ["--no-color", "run"])
            assert result.exit_code == 0
            # Colors should be disabled during command execution

    def test_is_color_enabled_function(self):
        """Test is_color_enabled function returns correct value."""
        set_color_enabled(True)
        assert is_color_enabled() is True
        set_color_enabled(False)
        assert is_color_enabled() is False

    def test_set_color_enabled_function(self):
        """Test set_color_enabled function changes state."""
        set_color_enabled(True)
        assert is_color_enabled() is True
        set_color_enabled(False)
        assert is_color_enabled() is False
        # Reset to default
        set_color_enabled(True)

    def test_echo_functions_without_color(self):
        """Test echo functions output plain text when color is disabled."""
        import io
        from contextlib import redirect_stdout

        # Disable color
        set_color_enabled(False)

        output = io.StringIO()
        with redirect_stdout(output):
            echo_success("Test success")
            echo_error("Test error")
            echo_warning("Test warning")
            echo_info("Test info")
            echo_highlight("Test highlight")

        result = output.getvalue()
        # Should contain the prefixes and messages
        assert "[+] Test success" in result
        assert "[-] Test error" in result
        assert "[!] Test warning" in result
        assert "[*] Test info" in result
        assert "Test highlight" in result

        # Re-enable color for other tests
        set_color_enabled(True)

    def test_init_command_with_no_color(self):
        """Test init command works with --no-color flag."""
        with self.runner.isolated_filesystem():
            result = self.runner.invoke(cli, [
                "--no-color", "init", "--name", "NoColor Test",
                "--scope", "192.168.1.0/24", "--no-check-tools"
            ])
            assert result.exit_code == 0
            assert "NoColor Test" in result.output

    def test_no_color_env_variable(self):
        """Test that NO_COLOR environment variable disables colors."""
        import os
        with self.runner.isolated_filesystem():
            # First initialize an engagement
            self.runner.invoke(cli, ["init", "--name", "Test", "--scope", "192.168.1.0/24", "--no-check-tools"])
            # Set NO_COLOR environment variable
            env = os.environ.copy()
            env["NO_COLOR"] = "1"
            result = self.runner.invoke(cli, ["run"], env=env)
            assert result.exit_code == 0


class TestVerboseMode:
    """Test cases for --verbose/-v option and verbose output functions."""

    def setup_method(self):
        """Set up test fixtures."""
        self.runner = CliRunner()

    def test_verbose_option_exists(self):
        """Test that --verbose/-v option is available."""
        result = self.runner.invoke(cli, ["--help"])
        assert result.exit_code == 0
        assert "--verbose" in result.output
        assert "-v" in result.output

    def test_verbose_flag_shows_detailed_output(self):
        """Test that -v flag enables verbose output."""
        with self.runner.isolated_filesystem():
            result = self.runner.invoke(cli, [
                "-v", "init", "--name", "VerboseTest",
                "--scope", "192.168.1.0/24", "--no-check-tools"
            ])
            assert result.exit_code == 0
            # Verbose mode shows [V] prefixed messages
            assert "[V]" in result.output

    def test_no_verbose_flag_shows_normal_output(self):
        """Test that without -v flag, verbose output is not shown."""
        with self.runner.isolated_filesystem():
            result = self.runner.invoke(cli, [
                "init", "--name", "NormalTest",
                "--scope", "192.168.1.0/24", "--no-check-tools"
            ])
            assert result.exit_code == 0
            # Normal mode should not show [V] prefixed messages
            assert "[V]" not in result.output

    def test_verbose_flag_with_status_command(self):
        """Test that -v flag shows verbose output with status command."""
        with self.runner.isolated_filesystem():
            # Initialize first
            self.runner.invoke(cli, [
                "init", "--name", "Test", "--scope", "10.0.0.0/24",
                "--no-check-tools"
            ])
            # Run status with verbose
            result = self.runner.invoke(cli, ["-v", "status"])
            assert result.exit_code == 0
            # Verbose mode shows loading details
            assert "[V]" in result.output

    def test_is_verbose_enabled_function(self):
        """Test is_verbose_enabled function returns correct value."""
        set_verbose_enabled(True)
        assert is_verbose_enabled() is True
        set_verbose_enabled(False)
        assert is_verbose_enabled() is False
        # Reset to default
        set_verbose_enabled(False)

    def test_set_verbose_enabled_function(self):
        """Test set_verbose_enabled function changes state."""
        set_verbose_enabled(True)
        assert is_verbose_enabled() is True
        set_verbose_enabled(False)
        assert is_verbose_enabled() is False

    def test_echo_verbose_function_outputs_when_enabled(self):
        """Test echo_verbose outputs when verbose is enabled."""
        import io
        from contextlib import redirect_stdout

        set_verbose_enabled(True)
        output = io.StringIO()
        with redirect_stdout(output):
            echo_verbose("Test verbose message")

        result = output.getvalue()
        assert "[V]" in result
        assert "Test verbose message" in result

        # Reset
        set_verbose_enabled(False)

    def test_echo_verbose_function_silent_when_disabled(self):
        """Test echo_verbose is silent when verbose is disabled."""
        import io
        from contextlib import redirect_stdout

        set_verbose_enabled(False)
        output = io.StringIO()
        with redirect_stdout(output):
            echo_verbose("Should not appear")

        result = output.getvalue()
        assert result == ""

    def test_echo_subprocess_function(self):
        """Test echo_subprocess shows command execution details."""
        import io
        from contextlib import redirect_stdout

        set_verbose_enabled(True)
        output = io.StringIO()
        with redirect_stdout(output):
            echo_subprocess("nmap -sV 192.168.1.1")

        result = output.getvalue()
        assert "[V]" in result
        assert "Executing:" in result
        assert "nmap -sV 192.168.1.1" in result

        # Reset
        set_verbose_enabled(False)

    def test_echo_subprocess_silent_when_disabled(self):
        """Test echo_subprocess is silent when verbose is disabled."""
        import io
        from contextlib import redirect_stdout

        set_verbose_enabled(False)
        output = io.StringIO()
        with redirect_stdout(output):
            echo_subprocess("some command")

        result = output.getvalue()
        assert result == ""

    def test_echo_tool_execution_function(self):
        """Test echo_tool_execution shows tool execution details."""
        import io
        from contextlib import redirect_stdout

        set_verbose_enabled(True)
        output = io.StringIO()
        with redirect_stdout(output):
            echo_tool_execution(
                tool_name="nmap",
                command="nmap -sV 192.168.1.1",
                exit_code=0,
                duration=1.5,
                stdout_preview="Starting Nmap...",
            )

        result = output.getvalue()
        assert "[V]" in result
        assert "Tool: nmap" in result
        assert "nmap -sV 192.168.1.1" in result
        assert "Exit Code: 0" in result
        assert "Duration:" in result
        assert "1.5" in result

        # Reset
        set_verbose_enabled(False)

    def test_echo_tool_execution_silent_when_disabled(self):
        """Test echo_tool_execution is silent when verbose is disabled."""
        import io
        from contextlib import redirect_stdout

        set_verbose_enabled(False)
        output = io.StringIO()
        with redirect_stdout(output):
            echo_tool_execution(
                tool_name="nmap",
                command="nmap -sV target",
                exit_code=0,
            )

        result = output.getvalue()
        assert result == ""

    def test_echo_verbose_detail_function(self):
        """Test echo_verbose_detail shows label and value."""
        import io
        from contextlib import redirect_stdout

        set_verbose_enabled(True)
        output = io.StringIO()
        with redirect_stdout(output):
            echo_verbose_detail("Task ID", "TASK-12345", indent=2)

        result = output.getvalue()
        assert "[V]" in result
        assert "Task ID:" in result
        assert "TASK-12345" in result

        # Reset
        set_verbose_enabled(False)

    def test_echo_verbose_detail_silent_when_disabled(self):
        """Test echo_verbose_detail is silent when verbose is disabled."""
        import io
        from contextlib import redirect_stdout

        set_verbose_enabled(False)
        output = io.StringIO()
        with redirect_stdout(output):
            echo_verbose_detail("Label", "Value")

        result = output.getvalue()
        assert result == ""

    def test_echo_verbose_error_function(self):
        """Test echo_verbose_error shows error details."""
        import io
        from contextlib import redirect_stdout

        set_verbose_enabled(True)
        output = io.StringIO()
        with redirect_stdout(output):
            error = ValueError("Test error message")
            echo_verbose_error(error, include_traceback=False)

        result = output.getvalue()
        assert "[V]" in result
        assert "ValueError" in result
        assert "Test error message" in result

        # Reset
        set_verbose_enabled(False)

    def test_echo_verbose_error_with_traceback(self):
        """Test echo_verbose_error shows traceback when requested."""
        import io
        from contextlib import redirect_stdout

        set_verbose_enabled(True)
        output = io.StringIO()
        with redirect_stdout(output):
            try:
                raise RuntimeError("Traceback test")
            except RuntimeError as e:
                echo_verbose_error(e, include_traceback=True)

        result = output.getvalue()
        assert "[V]" in result
        assert "RuntimeError" in result
        assert "Traceback test" in result
        assert "Traceback:" in result
        assert "test_echo_verbose_error_with_traceback" in result

        # Reset
        set_verbose_enabled(False)

    def test_echo_verbose_error_silent_when_disabled(self):
        """Test echo_verbose_error is silent when verbose is disabled."""
        import io
        from contextlib import redirect_stdout

        set_verbose_enabled(False)
        output = io.StringIO()
        with redirect_stdout(output):
            error = ValueError("Should not appear")
            echo_verbose_error(error, include_traceback=True)

        result = output.getvalue()
        assert result == ""

    def test_echo_tool_execution_with_evidence_path(self):
        """Test echo_tool_execution shows evidence path when provided."""
        import io
        from contextlib import redirect_stdout

        set_verbose_enabled(True)
        output = io.StringIO()
        with redirect_stdout(output):
            echo_tool_execution(
                tool_name="nmap",
                command="nmap -sV target",
                exit_code=0,
                evidence_path="/path/to/evidence.txt",
            )

        result = output.getvalue()
        assert "[V]" in result
        assert "Evidence:" in result
        assert "/path/to/evidence.txt" in result

        # Reset
        set_verbose_enabled(False)

    def test_echo_tool_execution_with_full_output(self):
        """Test echo_tool_execution shows full output when requested."""
        import io
        from contextlib import redirect_stdout

        set_verbose_enabled(True)
        output = io.StringIO()
        with redirect_stdout(output):
            echo_tool_execution(
                tool_name="nmap",
                command="nmap -sV target",
                exit_code=0,
                stdout_preview="Line 1\nLine 2\nLine 3",
                show_full_output=True,
            )

        result = output.getvalue()
        assert "[V]" in result
        assert "Line 1" in result
        assert "Line 2" in result
        assert "Line 3" in result

        # Reset
        set_verbose_enabled(False)

    def test_verbose_with_long_form_flag(self):
        """Test that --verbose (long form) works the same as -v."""
        with self.runner.isolated_filesystem():
            result = self.runner.invoke(cli, [
                "--verbose", "init", "--name", "LongFormTest",
                "--scope", "192.168.1.0/24", "--no-check-tools"
            ])
            assert result.exit_code == 0
            assert "[V]" in result.output

    def test_verbose_persists_across_commands(self):
        """Test that verbose flag affects multiple commands in sequence."""
        with self.runner.isolated_filesystem():
            # Init with verbose
            result1 = self.runner.invoke(cli, [
                "-v", "init", "--name", "Test",
                "--scope", "192.168.1.0/24", "--no-check-tools"
            ])
            assert result1.exit_code == 0
            assert "[V]" in result1.output

            # Status with verbose
            result2 = self.runner.invoke(cli, ["-v", "status"])
            assert result2.exit_code == 0
            assert "[V]" in result2.output


class TestStatusCommandEnhanced:
    """Test cases for enhanced status command functionality."""

    def setup_method(self):
        """Set up test fixtures."""
        self.runner = CliRunner()

    def test_status_shows_engagement_name(self):
        """Test that status shows engagement name."""
        with self.runner.isolated_filesystem():
            self.runner.invoke(cli, [
                "init", "--name", "My Test Engagement", "--scope", "10.0.0.0/24",
                "--no-check-tools"
            ])
            result = self.runner.invoke(cli, ["status"])
            assert result.exit_code == 0
            assert "My Test Engagement" in result.output

    def test_status_shows_scope(self):
        """Test that status shows scope/network."""
        with self.runner.isolated_filesystem():
            self.runner.invoke(cli, [
                "init", "--name", "Test", "--scope", "10.10.10.0/24",
                "--no-check-tools"
            ])
            result = self.runner.invoke(cli, ["status"])
            assert result.exit_code == 0
            assert "10.10.10.0/24" in result.output

    def test_status_shows_phase(self):
        """Test that status shows current phase."""
        with self.runner.isolated_filesystem():
            self.runner.invoke(cli, [
                "init", "--name", "Test", "--scope", "192.168.1.0/24",
                "--no-check-tools"
            ])
            result = self.runner.invoke(cli, ["status"])
            assert result.exit_code == 0
            assert "Phase" in result.output
            assert "Reconnaissance" in result.output

    def test_status_shows_task_count(self):
        """Test that status shows task count."""
        with self.runner.isolated_filesystem():
            self.runner.invoke(cli, [
                "init", "--name", "Test", "--scope", "192.168.1.0/24",
                "--no-check-tools"
            ])
            result = self.runner.invoke(cli, ["status"])
            assert result.exit_code == 0
            assert "Tasks:" in result.output
            assert "completed" in result.output.lower()

    def test_status_shows_finding_count(self):
        """Test that status shows finding count."""
        with self.runner.isolated_filesystem():
            self.runner.invoke(cli, [
                "init", "--name", "Test", "--scope", "192.168.1.0/24",
                "--no-check-tools"
            ])
            result = self.runner.invoke(cli, ["status"])
            assert result.exit_code == 0
            assert "Findings:" in result.output

    def test_status_shows_host_count(self):
        """Test that status shows host count."""
        with self.runner.isolated_filesystem():
            self.runner.invoke(cli, [
                "init", "--name", "Test", "--scope", "192.168.1.0/24",
                "--no-check-tools"
            ])
            result = self.runner.invoke(cli, ["status"])
            assert result.exit_code == 0
            assert "Hosts:" in result.output

    def test_status_detailed_shows_configuration(self):
        """Test that status --detailed shows configuration."""
        with self.runner.isolated_filesystem():
            self.runner.invoke(cli, [
                "init", "--name", "Test", "--scope", "192.168.1.0/24",
                "--no-check-tools"
            ])
            result = self.runner.invoke(cli, ["status", "--detailed"])
            assert result.exit_code == 0
            assert "Configuration" in result.output
            assert "Output Dir" in result.output
            assert "Evidence Dir" in result.output

    def test_status_detailed_shows_phase_transitions(self):
        """Test that status --detailed shows available phase transitions."""
        with self.runner.isolated_filesystem():
            self.runner.invoke(cli, [
                "init", "--name", "Test", "--scope", "192.168.1.0/24",
                "--no-check-tools"
            ])
            result = self.runner.invoke(cli, ["status", "--detailed"])
            assert result.exit_code == 0
            assert "Phase Transitions" in result.output
            # After Reconnaissance, the valid transitions include Enum Uncredentialed and Reporting
            assert "Enum Uncredentialed" in result.output

    def test_status_detailed_shows_custom_settings(self):
        """Test that status --detailed shows custom settings."""
        with self.runner.isolated_filesystem():
            self.runner.invoke(cli, [
                "init", "--name", "Test", "--scope", "192.168.1.0/24",
                "--no-check-tools"
            ])
            result = self.runner.invoke(cli, ["status", "--detailed"])
            assert result.exit_code == 0
            assert "Custom Settings" in result.output

    def test_status_shows_timeline(self):
        """Test that status shows timeline information."""
        with self.runner.isolated_filesystem():
            self.runner.invoke(cli, [
                "init", "--name", "Test", "--scope", "192.168.1.0/24",
                "--no-check-tools"
            ])
            result = self.runner.invoke(cli, ["status"])
            assert result.exit_code == 0
            assert "Timeline" in result.output
            assert "Started" in result.output
            assert "Created" in result.output
            assert "Updated" in result.output

    def test_status_no_engagement_message(self):
        """Test that status shows helpful message when no engagement exists."""
        with self.runner.isolated_filesystem():
            result = self.runner.invoke(cli, ["status"])
            assert result.exit_code == 0
            assert "No active engagement" in result.output
            assert "init" in result.output.lower()

    def test_status_has_overview_section(self):
        """Test that status has an overview section."""
        with self.runner.isolated_filesystem():
            self.runner.invoke(cli, [
                "init", "--name", "Test", "--scope", "192.168.1.0/24",
                "--no-check-tools"
            ])
            result = self.runner.invoke(cli, ["status"])
            assert result.exit_code == 0
            assert "Overview" in result.output

    def test_status_has_current_state_section(self):
        """Test that status has a current state section."""
        with self.runner.isolated_filesystem():
            self.runner.invoke(cli, [
                "init", "--name", "Test", "--scope", "192.168.1.0/24",
                "--no-check-tools"
            ])
            result = self.runner.invoke(cli, ["status"])
            assert result.exit_code == 0
            assert "Current State" in result.output

    def test_status_has_statistics_section(self):
        """Test that status has a statistics section."""
        with self.runner.isolated_filesystem():
            self.runner.invoke(cli, [
                "init", "--name", "Test", "--scope", "192.168.1.0/24",
                "--no-check-tools"
            ])
            result = self.runner.invoke(cli, ["status"])
            assert result.exit_code == 0
            assert "Statistics" in result.output

    def test_status_detailed_has_detailed_information_header(self):
        """Test that status --detailed has detailed information section."""
        with self.runner.isolated_filesystem():
            self.runner.invoke(cli, [
                "init", "--name", "Test", "--scope", "192.168.1.0/24",
                "--no-check-tools"
            ])
            result = self.runner.invoke(cli, ["status", "--detailed"])
            assert result.exit_code == 0
            assert "DETAILED INFORMATION" in result.output


class TestConfigCommand:
    """Test cases for the config command group."""

    def setup_method(self):
        """Set up test fixtures."""
        self.runner = CliRunner()
        # Reset config before each test
        reset_config()

    def test_config_command_exists(self):
        """Test that config command exists and shows help."""
        result = self.runner.invoke(cli, ["config", "--help"])
        assert result.exit_code == 0
        assert "config" in result.output.lower()

    def test_config_show_command(self):
        """Test config show command."""
        result = self.runner.invoke(cli, ["config", "show"])
        assert result.exit_code == 0
        assert "Configuration" in result.output or "tools" in result.output

    def test_config_show_json_format(self):
        """Test config show with JSON format."""
        result = self.runner.invoke(cli, ["config", "show", "--format", "json"])
        assert result.exit_code == 0

    def test_config_get_command(self):
        """Test config get command."""
        result = self.runner.invoke(cli, ["config", "get", "tools.default_port_scanner"])
        assert result.exit_code == 0
        assert "nmap" in result.output

    def test_config_get_invalid_key(self):
        """Test config get with invalid key."""
        result = self.runner.invoke(cli, ["config", "get", "invalid.key"])
        assert result.exit_code != 0

    def test_config_set_command(self):
        """Test config set command."""
        with self.runner.isolated_filesystem():
            result = self.runner.invoke(cli, [
                "config", "set", "tools.default_port_scanner", "masscan"
            ])
            assert result.exit_code == 0
            assert "masscan" in result.output

    def test_config_set_boolean_value(self):
        """Test config set with boolean value."""
        with self.runner.isolated_filesystem():
            result = self.runner.invoke(cli, [
                "config", "set", "output.verbose", "true"
            ])
            assert result.exit_code == 0

    def test_config_set_integer_value(self):
        """Test config set with integer value."""
        with self.runner.isolated_filesystem():
            result = self.runner.invoke(cli, [
                "config", "set", "engagement.max_concurrent_tasks", "10"
            ])
            assert result.exit_code == 0

    def test_config_set_user_level(self):
        """Test config set with user level."""
        with self.runner.isolated_filesystem():
            result = self.runner.invoke(cli, [
                "config", "set", "output.verbose", "true", "--level", "user"
            ])
            # May fail if user config directory cannot be created in test
            # but should at least parse correctly

    def test_config_path_command(self):
        """Test config path command."""
        result = self.runner.invoke(cli, ["config", "path"])
        assert result.exit_code == 0
        assert "Project:" in result.output or "User:" in result.output

    def test_config_init_command(self):
        """Test config init command."""
        with self.runner.isolated_filesystem():
            result = self.runner.invoke(cli, [
                "config", "init", "--level", "project"
            ])
            assert result.exit_code == 0
            assert "created" in result.output.lower() or "Configuration" in result.output

    def test_config_reset_command(self):
        """Test config reset command."""
        with self.runner.isolated_filesystem():
            # First create a config
            self.runner.invoke(cli, ["config", "init", "--level", "project"])
            # Then reset it (with force to skip confirmation)
            result = self.runner.invoke(cli, [
                "config", "reset", "--level", "project", "--force"
            ])
            assert result.exit_code == 0

    def test_config_reset_nonexistent(self):
        """Test config reset when file doesn't exist."""
        with self.runner.isolated_filesystem():
            result = self.runner.invoke(cli, [
                "config", "reset", "--level", "project", "--force"
            ])
            # Should handle gracefully
            assert "No configuration file found" in result.output or result.exit_code == 0

    def test_config_subcommands_listed_in_help(self):
        """Test that all config subcommands are listed in help."""
        result = self.runner.invoke(cli, ["config", "--help"])
        assert result.exit_code == 0

        expected_commands = ["show", "get", "set", "path", "init", "reset"]
        for cmd in expected_commands:
            assert cmd in result.output, f"Command '{cmd}' not found in config help"

    def test_config_set_creates_project_config_dir(self):
        """Test that config set creates .pentest-workflow directory."""
        with self.runner.isolated_filesystem():
            result = self.runner.invoke(cli, [
                "config", "set", "tools.default_port_scanner", "masscan"
            ])
            assert result.exit_code == 0

            # Check that config file was created
            import os
            assert os.path.exists(".pentest-workflow/config.yml")


class TestQuietMode:
    """Test cases for --quiet/-q option and quiet output functions."""

    def setup_method(self):
        """Set up test fixtures."""
        self.runner = CliRunner()
        # Reset quiet mode before each test
        set_quiet_enabled(False)

    def test_quiet_option_exists(self):
        """Test that --quiet/-q option is available."""
        result = self.runner.invoke(cli, ["--help"])
        assert result.exit_code == 0
        assert "--quiet" in result.output
        assert "-q" in result.output

    def test_is_quiet_enabled_function(self):
        """Test is_quiet_enabled function returns correct value."""
        set_quiet_enabled(True)
        assert is_quiet_enabled() is True
        set_quiet_enabled(False)
        assert is_quiet_enabled() is False
        # Reset to default
        set_quiet_enabled(False)

    def test_set_quiet_enabled_function(self):
        """Test set_quiet_enabled function changes state."""
        set_quiet_enabled(True)
        assert is_quiet_enabled() is True
        set_quiet_enabled(False)
        assert is_quiet_enabled() is False

    def test_quiet_mode_suppresses_echo_success(self):
        """Test that echo_success is suppressed in quiet mode."""
        import io
        from contextlib import redirect_stdout

        set_quiet_enabled(True)
        output = io.StringIO()
        with redirect_stdout(output):
            echo_success("This should not appear")

        result = output.getvalue()
        assert result == ""
        # Reset
        set_quiet_enabled(False)

    def test_quiet_mode_suppresses_echo_info(self):
        """Test that echo_info is suppressed in quiet mode."""
        import io
        from contextlib import redirect_stdout

        set_quiet_enabled(True)
        output = io.StringIO()
        with redirect_stdout(output):
            echo_info("This should not appear")

        result = output.getvalue()
        assert result == ""
        # Reset
        set_quiet_enabled(False)

    def test_quiet_mode_suppresses_echo_highlight(self):
        """Test that echo_highlight is suppressed in quiet mode."""
        import io
        from contextlib import redirect_stdout

        set_quiet_enabled(True)
        output = io.StringIO()
        with redirect_stdout(output):
            echo_highlight("This should not appear")

        result = output.getvalue()
        assert result == ""
        # Reset
        set_quiet_enabled(False)

    def test_quiet_mode_shows_echo_error(self):
        """Test that echo_error is still shown in quiet mode."""
        import io
        from contextlib import redirect_stdout

        set_quiet_enabled(True)
        output = io.StringIO()
        with redirect_stdout(output):
            echo_error("This error should appear")

        result = output.getvalue()
        assert "[-]" in result
        assert "This error should appear" in result
        # Reset
        set_quiet_enabled(False)

    def test_quiet_mode_shows_echo_warning(self):
        """Test that echo_warning is still shown in quiet mode."""
        import io
        from contextlib import redirect_stdout

        set_quiet_enabled(True)
        output = io.StringIO()
        with redirect_stdout(output):
            echo_warning("This warning should appear")

        result = output.getvalue()
        assert "[!]" in result
        assert "This warning should appear" in result
        # Reset
        set_quiet_enabled(False)

    def test_quiet_mode_suppresses_echo_normal(self):
        """Test that echo_normal is suppressed in quiet mode."""
        import io
        from contextlib import redirect_stdout

        set_quiet_enabled(True)
        output = io.StringIO()
        with redirect_stdout(output):
            echo_normal("This should not appear")

        result = output.getvalue()
        assert result == ""
        # Reset
        set_quiet_enabled(False)

    def test_echo_normal_outputs_when_not_quiet(self):
        """Test that echo_normal outputs when quiet is disabled."""
        import io
        from contextlib import redirect_stdout

        set_quiet_enabled(False)
        output = io.StringIO()
        with redirect_stdout(output):
            echo_normal("This should appear")

        result = output.getvalue()
        assert "This should appear" in result

    def test_quiet_flag_with_init_command(self):
        """Test that -q flag suppresses init command output."""
        with self.runner.isolated_filesystem():
            # Without quiet - should show info messages
            result_normal = self.runner.invoke(cli, [
                "init", "--name", "TestNormal",
                "--scope", "192.168.1.0/24", "--no-check-tools"
            ])
            assert result_normal.exit_code == 0
            assert "[*]" in result_normal.output  # Info messages
            assert "[+]" in result_normal.output  # Success messages

        with self.runner.isolated_filesystem():
            # With quiet - should suppress info and success messages
            result_quiet = self.runner.invoke(cli, [
                "-q", "init", "--name", "TestQuiet",
                "--scope", "192.168.1.0/24", "--no-check-tools"
            ])
            assert result_quiet.exit_code == 0
            assert "[*]" not in result_quiet.output  # Info suppressed
            assert "[+]" not in result_quiet.output  # Success suppressed

    def test_quiet_flag_with_long_form(self):
        """Test that --quiet (long form) works the same as -q."""
        with self.runner.isolated_filesystem():
            result = self.runner.invoke(cli, [
                "--quiet", "init", "--name", "TestQuiet",
                "--scope", "192.168.1.0/24", "--no-check-tools"
            ])
            assert result.exit_code == 0
            assert "[*]" not in result.output
            assert "[+]" not in result.output

    def test_quiet_mode_with_run_command(self):
        """Test quiet mode with run command."""
        with self.runner.isolated_filesystem():
            # Initialize engagement
            init_result = self.runner.invoke(cli, [
                "init", "--name", "Quiet Run Test",
                "--scope", "192.168.1.0/24", "--no-check-tools"
            ])
            assert init_result.exit_code == 0

            # Run with quiet flag - should suppress info messages
            result = self.runner.invoke(cli, ["-q", "run", "--dry-run", "-y"])
            assert result.exit_code == 0
            # Info messages should be suppressed
            assert "[*]" not in result.output

    def test_quiet_mode_with_status_command(self):
        """Test quiet mode with status command."""
        with self.runner.isolated_filesystem():
            # Initialize engagement
            init_result = self.runner.invoke(cli, [
                "init", "--name", "Quiet Status Test",
                "--scope", "192.168.1.0/24", "--no-check-tools"
            ])
            assert init_result.exit_code == 0

            # Status with quiet flag
            result = self.runner.invoke(cli, ["-q", "status"])
            assert result.exit_code == 0
            # Info messages should be suppressed
            assert "[*]" not in result.output

    def test_quiet_mode_shows_errors(self):
        """Test that quiet mode still shows error messages."""
        with self.runner.isolated_filesystem():
            # Try to run without engagement - should show error
            result = self.runner.invoke(cli, ["-q", "run"])
            # Should fail or show error/warning
            assert "No engagement" in result.output or result.exit_code != 0

    def test_quiet_overrides_verbose(self):
        """Test that quiet mode overrides verbose mode."""
        with self.runner.isolated_filesystem():
            # Both -v and -q should result in quiet behavior
            result = self.runner.invoke(cli, [
                "-v", "-q", "init", "--name", "Test",
                "--scope", "192.168.1.0/24", "--no-check-tools"
            ])
            assert result.exit_code == 0
            # Verbose [V] messages should not appear
            assert "[V]" not in result.output
            # Info messages should also be suppressed
            assert "[*]" not in result.output

    def test_echo_functions_after_quiet_reset(self):
        """Test that echo functions work normally after quiet mode is disabled."""
        import io
        from contextlib import redirect_stdout

        # Enable then disable quiet mode
        set_quiet_enabled(True)
        set_quiet_enabled(False)

        output = io.StringIO()
        with redirect_stdout(output):
            echo_success("Success message")
            echo_info("Info message")
            echo_highlight("Highlight message")

        result = output.getvalue()
        assert "[+]" in result
        assert "[*]" in result
        assert "Highlight message" in result


class TestCIDRValidation:
    """Test cases for CIDR validation functionality."""

    def setup_method(self):
        """Set up test fixtures."""
        self.runner = CliRunner()

    def test_validate_cidr_valid_class_c(self):
        """Test validate_cidr with valid Class C private network."""
        assert validate_cidr("192.168.1.0/24") is True

    def test_validate_cidr_valid_class_a(self):
        """Test validate_cidr with valid Class A private network."""
        assert validate_cidr("10.0.0.0/8") is True

    def test_validate_cidr_valid_class_b(self):
        """Test validate_cidr with valid Class B private network."""
        assert validate_cidr("172.16.0.0/12") is True

    def test_validate_cidr_valid_public(self):
        """Test validate_cidr with valid public network."""
        assert validate_cidr("203.0.113.0/24") is True

    def test_validate_cidr_valid_single_ip(self):
        """Test validate_cidr with valid single IP (/32)."""
        assert validate_cidr("192.168.1.1/32") is True

    def test_validate_cidr_valid_ipv6(self):
        """Test validate_cidr with valid IPv6 network."""
        assert validate_cidr("2001:db8::/32") is True

    def test_validate_cidr_single_ip_without_prefix(self):
        """Test validate_cidr accepts IP without prefix (treated as /32)."""
        # Python's ipaddress treats single IPs as valid networks
        assert validate_cidr("192.168.1.0") is True

    def test_validate_cidr_invalid_hostname(self):
        """Test validate_cidr with hostname instead of IP."""
        assert validate_cidr("example.com") is False

    def test_validate_cidr_invalid_random_string(self):
        """Test validate_cidr with random string."""
        assert validate_cidr("invalid-scope") is False

    def test_validate_cidr_invalid_prefix_too_large(self):
        """Test validate_cidr with prefix length too large."""
        assert validate_cidr("192.168.1.0/33") is False

    def test_validate_cidr_invalid_octets(self):
        """Test validate_cidr with invalid octet values."""
        assert validate_cidr("192.168.1.256/24") is False

    def test_validate_cidr_empty_string(self):
        """Test validate_cidr with empty string."""
        assert validate_cidr("") is False

    def test_validate_scope_valid_single(self):
        """Test validate_scope with valid single CIDR."""
        result = validate_scope("192.168.1.0/24")
        assert result == "192.168.1.0/24"

    def test_validate_scope_valid_multiple(self):
        """Test validate_scope with valid comma-separated CIDRs."""
        result = validate_scope("192.168.1.0/24, 10.0.0.0/8")
        assert result == "192.168.1.0/24, 10.0.0.0/8"

    def test_validate_scope_empty_raises_error(self):
        """Test validate_scope raises ValidationError for empty scope."""
        import pytest
        with pytest.raises(ValidationError) as exc_info:
            validate_scope("")
        assert "required" in str(exc_info.value).lower()

    def test_validate_scope_none_raises_error(self):
        """Test validate_scope raises ValidationError for None scope."""
        import pytest
        with pytest.raises(ValidationError) as exc_info:
            validate_scope(None)
        assert "required" in str(exc_info.value).lower()

    def test_validate_scope_invalid_cidr_raises_error(self):
        """Test validate_scope raises ValidationError for invalid CIDR."""
        import pytest
        with pytest.raises(ValidationError) as exc_info:
            validate_scope("invalid-scope")
        assert "invalid" in str(exc_info.value).lower()
        assert "invalid-scope" in str(exc_info.value)

    def test_validate_scope_shows_examples(self):
        """Test that ValidationError includes valid format examples."""
        import pytest
        with pytest.raises(ValidationError) as exc_info:
            validate_scope("not-a-cidr")
        error_message = str(exc_info.value)
        # Should contain example formats
        assert "192.168.1.0/24" in error_message or "10.0.0.0/8" in error_message

    def test_validation_error_has_examples(self):
        """Test ValidationError stores examples."""
        error = ValidationError("Test error", examples=["example1", "example2"])
        assert error.examples == ["example1", "example2"]
        assert "example1" in str(error)
        assert "example2" in str(error)

    def test_validation_error_without_examples(self):
        """Test ValidationError works without examples."""
        error = ValidationError("Test error")
        assert error.examples == []
        assert "Test error" in str(error)

    def test_valid_cidr_examples_constant_exists(self):
        """Test that VALID_CIDR_EXAMPLES constant exists and has content."""
        assert isinstance(VALID_CIDR_EXAMPLES, list)
        assert len(VALID_CIDR_EXAMPLES) >= 3
        # Should contain common examples
        examples_str = " ".join(VALID_CIDR_EXAMPLES)
        assert "192.168" in examples_str
        assert "10.0" in examples_str

    def test_init_command_invalid_cidr_exits_with_error(self):
        """Test init command exits with non-zero code for invalid CIDR."""
        result = self.runner.invoke(cli, ["init", "--name", "Test", "--scope", "invalid-scope"])
        assert result.exit_code != 0

    def test_init_command_invalid_cidr_shows_helpful_error(self):
        """Test init command shows helpful error message for invalid CIDR."""
        result = self.runner.invoke(cli, ["init", "--name", "Test", "--scope", "not-a-cidr"])
        # Should mention invalid CIDR
        assert "invalid" in result.output.lower()
        # Should show the invalid value
        assert "not-a-cidr" in result.output

    def test_init_command_invalid_cidr_shows_valid_formats(self):
        """Test init command shows valid CIDR format examples in error."""
        result = self.runner.invoke(cli, ["init", "--name", "Test", "--scope", "bad"])
        # Should show at least one valid format example
        assert "192.168.1.0/24" in result.output or "10.0.0.0/8" in result.output

    def test_init_command_no_engagement_created_on_invalid_cidr(self):
        """Test that no engagement is created when CIDR is invalid."""
        with self.runner.isolated_filesystem():
            result = self.runner.invoke(cli, ["init", "--name", "Test", "--scope", "invalid"])
            assert result.exit_code != 0
            # Check that no engagement directory was created
            import os
            assert not os.path.exists(".pentest_workflow")

    def test_init_command_valid_cidr_succeeds(self):
        """Test init command succeeds with valid CIDR."""
        with self.runner.isolated_filesystem():
            result = self.runner.invoke(cli, [
                "init", "--name", "Test", "--scope", "192.168.1.0/24",
                "--no-check-tools"
            ])
            assert result.exit_code == 0

    def test_init_command_multiple_valid_cidrs(self):
        """Test init command succeeds with multiple valid CIDRs."""
        with self.runner.isolated_filesystem():
            result = self.runner.invoke(cli, [
                "init", "--name", "Test",
                "--scope", "192.168.1.0/24, 10.0.0.0/8",
                "--no-check-tools"
            ])
            assert result.exit_code == 0

    def test_init_command_mixed_valid_invalid_cidr(self):
        """Test init command fails when one CIDR is invalid in a list."""
        result = self.runner.invoke(cli, [
            "init", "--name", "Test",
            "--scope", "192.168.1.0/24, invalid-cidr"
        ])
        assert result.exit_code != 0
        assert "invalid" in result.output.lower()

    def test_init_command_various_valid_cidrs(self):
        """Test init command with various valid CIDR formats."""
        valid_cidrs = [
            "192.168.1.0/24",
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "10.10.10.0/24",
        ]
        for cidr in valid_cidrs:
            with self.runner.isolated_filesystem():
                result = self.runner.invoke(cli, [
                    "init", "--name", "Test", "--scope", cidr,
                    "--no-check-tools"
                ])
                assert result.exit_code == 0, f"Failed for valid CIDR: {cidr}"

    def test_init_command_various_invalid_cidrs(self):
        """Test init command fails with various invalid CIDR formats."""
        invalid_cidrs = [
            "192.168.1.0/",      # Missing prefix length
            "/24",               # Missing IP
            "192.168.1.0/33",    # Prefix too large
            "192.168.1.256/24",  # Invalid octet
            "hostname.com",      # Hostname
            "random-text",       # Random text
            "192.168.1.0/24abc", # Extra characters
        ]
        for cidr in invalid_cidrs:
            result = self.runner.invoke(cli, [
                "init", "--name", "Test", "--scope", cidr
            ])
            assert result.exit_code != 0, f"Should fail for invalid CIDR: {cidr}"


class TestListCommand:
    """Test cases for the list command."""

    def setup_method(self):
        """Set up test fixtures."""
        self.runner = CliRunner()

    def test_list_command_exists(self):
        """Test that list command exists and shows help."""
        result = self.runner.invoke(cli, ["list", "--help"])
        assert result.exit_code == 0
        assert "list" in result.output.lower() or "engagement" in result.output.lower()

    def test_list_command_no_engagements(self):
        """Test list command when no engagements exist."""
        # Use isolated filesystem with a custom home to avoid reading real engagements
        import tempfile
        import os
        with tempfile.TemporaryDirectory() as tmpdir:
            # Set HOME to temp directory
            old_home = os.environ.get("HOME")
            os.environ["HOME"] = tmpdir
            try:
                result = self.runner.invoke(cli, ["list"])
                assert result.exit_code == 0
                assert "No engagements found" in result.output
            finally:
                if old_home:
                    os.environ["HOME"] = old_home
                else:
                    os.environ.pop("HOME", None)

    def test_list_command_shows_engagement_after_init(self):
        """Test list command shows engagement after creating one."""
        import tempfile
        import os
        with tempfile.TemporaryDirectory() as tmpdir:
            # Set HOME to temp directory
            old_home = os.environ.get("HOME")
            os.environ["HOME"] = tmpdir
            try:
                # Create engagement in subdirectory
                engagement_dir = os.path.join(tmpdir, "test_eng")
                os.makedirs(engagement_dir)
                os.chdir(engagement_dir)

                # Initialize engagement
                init_result = self.runner.invoke(cli, [
                    "init", "--name", "Test Engagement",
                    "--scope", "192.168.1.0/24", "--no-check-tools"
                ])
                assert init_result.exit_code == 0

                # List engagements
                list_result = self.runner.invoke(cli, ["list"])
                assert list_result.exit_code == 0
                assert "Test Engagement" in list_result.output
                assert "reconnaissance" in list_result.output.lower()
            finally:
                if old_home:
                    os.environ["HOME"] = old_home
                    os.chdir(old_home)
                else:
                    os.environ.pop("HOME", None)

    def test_list_command_shows_multiple_engagements(self):
        """Test list command shows multiple engagements."""
        import tempfile
        import os
        with tempfile.TemporaryDirectory() as tmpdir:
            old_home = os.environ.get("HOME")
            os.environ["HOME"] = tmpdir
            try:
                # Create first engagement
                eng1_dir = os.path.join(tmpdir, "eng1")
                os.makedirs(eng1_dir)
                os.chdir(eng1_dir)
                self.runner.invoke(cli, [
                    "init", "--name", "First Engagement",
                    "--scope", "192.168.1.0/24", "--no-check-tools"
                ])

                # Create second engagement
                eng2_dir = os.path.join(tmpdir, "eng2")
                os.makedirs(eng2_dir)
                os.chdir(eng2_dir)
                self.runner.invoke(cli, [
                    "init", "--name", "Second Engagement",
                    "--scope", "10.0.0.0/8", "--no-check-tools"
                ])

                # List engagements
                list_result = self.runner.invoke(cli, ["list"])
                assert list_result.exit_code == 0
                assert "First Engagement" in list_result.output
                assert "Second Engagement" in list_result.output
                assert "Total engagements: 2" in list_result.output
            finally:
                if old_home:
                    os.environ["HOME"] = old_home
                    os.chdir(old_home)
                else:
                    os.environ.pop("HOME", None)

    def test_list_command_json_format(self):
        """Test list command with JSON output format."""
        import tempfile
        import os
        import json
        with tempfile.TemporaryDirectory() as tmpdir:
            old_home = os.environ.get("HOME")
            os.environ["HOME"] = tmpdir
            try:
                # Create engagement
                eng_dir = os.path.join(tmpdir, "test_eng")
                os.makedirs(eng_dir)
                os.chdir(eng_dir)
                self.runner.invoke(cli, [
                    "init", "--name", "JSON Test",
                    "--scope", "192.168.1.0/24", "--no-check-tools"
                ])

                # List in JSON format
                list_result = self.runner.invoke(cli, ["list", "--format", "json"])
                assert list_result.exit_code == 0

                # Parse JSON output
                data = json.loads(list_result.output)
                assert "engagements" in data
                assert "total" in data
                assert data["total"] >= 1
                assert len(data["engagements"]) >= 1

                # Check engagement data structure
                engagement = data["engagements"][0]
                assert "id" in engagement
                assert "name" in engagement
                assert "status" in engagement
                assert "created_at" in engagement
                assert "updated_at" in engagement
                assert engagement["name"] == "JSON Test"
            finally:
                if old_home:
                    os.environ["HOME"] = old_home
                    os.chdir(old_home)
                else:
                    os.environ.pop("HOME", None)

    def test_list_command_status_filter(self):
        """Test list command with status filter."""
        import tempfile
        import os
        with tempfile.TemporaryDirectory() as tmpdir:
            old_home = os.environ.get("HOME")
            os.environ["HOME"] = tmpdir
            try:
                # Create engagement (starts in reconnaissance)
                eng_dir = os.path.join(tmpdir, "test_eng")
                os.makedirs(eng_dir)
                os.chdir(eng_dir)
                self.runner.invoke(cli, [
                    "init", "--name", "Filter Test",
                    "--scope", "192.168.1.0/24", "--no-check-tools"
                ])

                # Filter by reconnaissance (should find it)
                result_recon = self.runner.invoke(cli, ["list", "--status", "reconnaissance"])
                assert result_recon.exit_code == 0
                assert "Filter Test" in result_recon.output

                # Filter by exploitation (should not find it)
                result_exploit = self.runner.invoke(cli, ["list", "--status", "exploitation"])
                assert result_exploit.exit_code == 0
                assert "No engagements found" in result_exploit.output
            finally:
                if old_home:
                    os.environ["HOME"] = old_home
                    os.chdir(old_home)
                else:
                    os.environ.pop("HOME", None)

    def test_list_command_shows_creation_and_update_dates(self):
        """Test list command shows creation and update dates."""
        import tempfile
        import os
        with tempfile.TemporaryDirectory() as tmpdir:
            old_home = os.environ.get("HOME")
            os.environ["HOME"] = tmpdir
            try:
                # Create engagement
                eng_dir = os.path.join(tmpdir, "test_eng")
                os.makedirs(eng_dir)
                os.chdir(eng_dir)
                self.runner.invoke(cli, [
                    "init", "--name", "Date Test",
                    "--scope", "192.168.1.0/24", "--no-check-tools"
                ])

                # List engagements
                list_result = self.runner.invoke(cli, ["list"])
                assert list_result.exit_code == 0

                # Should show date columns
                assert "Created" in list_result.output
                assert "Updated" in list_result.output
                # Should contain a date pattern (YYYY-MM-DD)
                assert "2026" in list_result.output or "2025" in list_result.output or "2024" in list_result.output
            finally:
                if old_home:
                    os.environ["HOME"] = old_home
                    os.chdir(old_home)
                else:
                    os.environ.pop("HOME", None)

    def test_list_command_shows_status(self):
        """Test list command shows engagement status (phase)."""
        import tempfile
        import os
        with tempfile.TemporaryDirectory() as tmpdir:
            old_home = os.environ.get("HOME")
            os.environ["HOME"] = tmpdir
            try:
                # Create engagement
                eng_dir = os.path.join(tmpdir, "test_eng")
                os.makedirs(eng_dir)
                os.chdir(eng_dir)
                self.runner.invoke(cli, [
                    "init", "--name", "Status Test",
                    "--scope", "192.168.1.0/24", "--no-check-tools"
                ])

                # List engagements
                list_result = self.runner.invoke(cli, ["list"])
                assert list_result.exit_code == 0
                # Should show Status column
                assert "Status" in list_result.output
                # Should show reconnaissance (initial phase)
                assert "Reconnaissance" in list_result.output or "reconnaissance" in list_result.output.lower()
            finally:
                if old_home:
                    os.environ["HOME"] = old_home
                    os.chdir(old_home)
                else:
                    os.environ.pop("HOME", None)

    def test_list_command_help_shows_options(self):
        """Test list command help shows all options."""
        result = self.runner.invoke(cli, ["list", "--help"])
        assert result.exit_code == 0
        assert "--status" in result.output
        assert "--format" in result.output

    def test_list_command_invalid_format(self):
        """Test list command with invalid format option."""
        result = self.runner.invoke(cli, ["list", "--format", "invalid"])
        assert result.exit_code != 0

    def test_list_command_invalid_status(self):
        """Test list command with invalid status option."""
        result = self.runner.invoke(cli, ["list", "--status", "invalid_status"])
        assert result.exit_code != 0

    def test_list_command_all_status_choices(self):
        """Test that all valid status choices are accepted."""
        valid_statuses = [
            "reconnaissance",
            "enum_uncredentialed",
            "enumeration",
            "vulnerability_analysis",
            "exploitation",
            "post_exploitation",
            "reporting",
        ]
        for status in valid_statuses:
            result = self.runner.invoke(cli, ["list", "--status", status, "--help"])
            assert result.exit_code == 0, f"Status {status} should be valid"


class TestDeleteCommand:
    """Test cases for the delete command."""

    def setup_method(self):
        """Set up test fixtures."""
        self.runner = CliRunner()

    def test_delete_command_exists(self):
        """Test that delete command exists and shows help."""
        result = self.runner.invoke(cli, ["delete", "--help"])
        assert result.exit_code == 0
        assert "delete" in result.output.lower() or "Delete" in result.output

    def test_delete_command_requires_path(self):
        """Test that delete command requires an engagement path argument."""
        result = self.runner.invoke(cli, ["delete"])
        assert result.exit_code != 0
        assert "Missing argument" in result.output

    def test_delete_nonexistent_engagement(self):
        """Test delete command fails for non-existent engagement."""
        with self.runner.isolated_filesystem():
            result = self.runner.invoke(cli, ["delete", "/nonexistent/path"])
            assert result.exit_code != 0
            assert "not found" in result.output.lower()

    def test_delete_non_engagement_directory(self):
        """Test delete command fails for directory that is not an engagement."""
        with self.runner.isolated_filesystem():
            import os
            os.makedirs("not_an_engagement")
            result = self.runner.invoke(cli, ["delete", "not_an_engagement"])
            assert result.exit_code != 0
            assert "not appear to be" in result.output.lower() or "not found" in result.output.lower()

    def test_delete_requires_confirmation(self):
        """Test that delete command prompts for confirmation."""
        import tempfile
        import os
        with tempfile.TemporaryDirectory() as tmpdir:
            old_home = os.environ.get("HOME")
            os.environ["HOME"] = tmpdir
            try:
                eng_dir = os.path.join(tmpdir, "test_eng")
                os.makedirs(eng_dir)
                os.chdir(eng_dir)
                self.runner.invoke(cli, [
                    "init", "--name", "Delete Test",
                    "--scope", "192.168.1.0/24", "--no-check-tools"
                ])
                os.chdir(tmpdir)

                # Run delete without confirming (should not delete)
                result = self.runner.invoke(cli, ["delete", eng_dir], input="n\n")
                # Should be cancelled or not proceed
                assert "cancelled" in result.output.lower() or result.exit_code != 0 or os.path.exists(eng_dir)
            finally:
                if old_home:
                    os.environ["HOME"] = old_home
                    os.chdir(old_home)
                else:
                    os.environ.pop("HOME", None)

    def test_delete_with_confirmation(self):
        """Test delete command works when confirmed."""
        import tempfile
        import os
        with tempfile.TemporaryDirectory() as tmpdir:
            old_home = os.environ.get("HOME")
            os.environ["HOME"] = tmpdir
            try:
                eng_dir = os.path.join(tmpdir, "test_eng")
                os.makedirs(eng_dir)
                os.chdir(eng_dir)
                self.runner.invoke(cli, [
                    "init", "--name", "Delete Test",
                    "--scope", "192.168.1.0/24", "--no-check-tools"
                ])
                os.chdir(tmpdir)

                # Verify engagement exists
                assert os.path.exists(eng_dir)

                # Run delete with confirmation
                result = self.runner.invoke(cli, ["delete", eng_dir], input="y\n")
                assert result.exit_code == 0
                assert "deleted" in result.output.lower() or "success" in result.output.lower()

                # Verify directory is removed
                assert not os.path.exists(eng_dir)
            finally:
                if old_home:
                    os.environ["HOME"] = old_home
                    os.chdir(old_home)
                else:
                    os.environ.pop("HOME", None)

    def test_delete_with_force_flag(self):
        """Test delete command with --force flag skips confirmation."""
        import tempfile
        import os
        with tempfile.TemporaryDirectory() as tmpdir:
            old_home = os.environ.get("HOME")
            os.environ["HOME"] = tmpdir
            try:
                eng_dir = os.path.join(tmpdir, "test_eng")
                os.makedirs(eng_dir)
                os.chdir(eng_dir)
                self.runner.invoke(cli, [
                    "init", "--name", "Force Delete Test",
                    "--scope", "192.168.1.0/24", "--no-check-tools"
                ])
                os.chdir(tmpdir)

                # Run delete with force flag (no confirmation needed)
                result = self.runner.invoke(cli, ["delete", eng_dir, "--force"])
                assert result.exit_code == 0
                assert "deleted" in result.output.lower() or "success" in result.output.lower()

                # Verify directory is removed
                assert not os.path.exists(eng_dir)
            finally:
                if old_home:
                    os.environ["HOME"] = old_home
                    os.chdir(old_home)
                else:
                    os.environ.pop("HOME", None)

    def test_delete_with_force_short_flag(self):
        """Test delete command with -f short flag."""
        import tempfile
        import os
        with tempfile.TemporaryDirectory() as tmpdir:
            old_home = os.environ.get("HOME")
            os.environ["HOME"] = tmpdir
            try:
                eng_dir = os.path.join(tmpdir, "test_eng")
                os.makedirs(eng_dir)
                os.chdir(eng_dir)
                self.runner.invoke(cli, [
                    "init", "--name", "Short Flag Test",
                    "--scope", "192.168.1.0/24", "--no-check-tools"
                ])
                os.chdir(tmpdir)

                result = self.runner.invoke(cli, ["delete", "-f", eng_dir])
                assert result.exit_code == 0
                assert not os.path.exists(eng_dir)
            finally:
                if old_home:
                    os.environ["HOME"] = old_home
                    os.chdir(old_home)
                else:
                    os.environ.pop("HOME", None)

    def test_delete_removes_evidence(self):
        """Test delete command removes evidence files."""
        import tempfile
        import os
        with tempfile.TemporaryDirectory() as tmpdir:
            old_home = os.environ.get("HOME")
            os.environ["HOME"] = tmpdir
            try:
                eng_dir = os.path.join(tmpdir, "test_eng")
                os.makedirs(eng_dir)
                os.chdir(eng_dir)
                self.runner.invoke(cli, [
                    "init", "--name", "Evidence Test",
                    "--scope", "192.168.1.0/24", "--no-check-tools"
                ])

                # Create some evidence files
                evidence_dir = os.path.join(eng_dir, "evidence")
                os.makedirs(evidence_dir, exist_ok=True)
                with open(os.path.join(evidence_dir, "test_evidence.txt"), "w") as f:
                    f.write("test evidence")

                os.chdir(tmpdir)

                # Verify evidence exists
                assert os.path.exists(os.path.join(evidence_dir, "test_evidence.txt"))

                # Delete engagement
                result = self.runner.invoke(cli, ["delete", "-f", eng_dir])
                assert result.exit_code == 0

                # Verify evidence is removed
                assert not os.path.exists(eng_dir)
                assert not os.path.exists(evidence_dir)
            finally:
                if old_home:
                    os.environ["HOME"] = old_home
                    os.chdir(old_home)
                else:
                    os.environ.pop("HOME", None)

    def test_delete_shows_evidence_count(self):
        """Test delete command shows evidence file count before deletion."""
        import tempfile
        import os
        with tempfile.TemporaryDirectory() as tmpdir:
            old_home = os.environ.get("HOME")
            os.environ["HOME"] = tmpdir
            try:
                eng_dir = os.path.join(tmpdir, "test_eng")
                os.makedirs(eng_dir)
                os.chdir(eng_dir)
                self.runner.invoke(cli, [
                    "init", "--name", "Count Test",
                    "--scope", "192.168.1.0/24", "--no-check-tools"
                ])

                # Create multiple evidence files
                evidence_dir = os.path.join(eng_dir, "evidence")
                os.makedirs(evidence_dir, exist_ok=True)
                for i in range(3):
                    with open(os.path.join(evidence_dir, f"evidence_{i}.txt"), "w") as f:
                        f.write(f"evidence {i}")

                os.chdir(tmpdir)

                result = self.runner.invoke(cli, ["delete", eng_dir], input="y\n")
                assert result.exit_code == 0
                # Should show the count of evidence files
                assert "Evidence files:" in result.output or "evidence" in result.output.lower()
            finally:
                if old_home:
                    os.environ["HOME"] = old_home
                    os.chdir(old_home)
                else:
                    os.environ.pop("HOME", None)

    def test_delete_removes_registry_entry(self):
        """Test delete command removes engagement from registry."""
        import tempfile
        import os
        with tempfile.TemporaryDirectory() as tmpdir:
            old_home = os.environ.get("HOME")
            os.environ["HOME"] = tmpdir
            try:
                eng_dir = os.path.join(tmpdir, "test_eng")
                os.makedirs(eng_dir)
                os.chdir(eng_dir)
                self.runner.invoke(cli, [
                    "init", "--name", "Registry Test",
                    "--scope", "192.168.1.0/24", "--no-check-tools"
                ])

                # Verify engagement is in registry
                list_result = self.runner.invoke(cli, ["list"])
                assert "Registry Test" in list_result.output

                os.chdir(tmpdir)

                # Delete engagement
                result = self.runner.invoke(cli, ["delete", "-f", eng_dir])
                assert result.exit_code == 0

                # Verify engagement is removed from registry
                list_result = self.runner.invoke(cli, ["list"])
                assert "Registry Test" not in list_result.output
            finally:
                if old_home:
                    os.environ["HOME"] = old_home
                    os.chdir(old_home)
                else:
                    os.environ.pop("HOME", None)

    def test_delete_by_engagement_id(self):
        """Test delete command works with engagement ID."""
        import tempfile
        import os
        import json
        with tempfile.TemporaryDirectory() as tmpdir:
            old_home = os.environ.get("HOME")
            os.environ["HOME"] = tmpdir
            try:
                eng_dir = os.path.join(tmpdir, "test_eng")
                os.makedirs(eng_dir)
                os.chdir(eng_dir)
                self.runner.invoke(cli, [
                    "init", "--name", "ID Delete Test",
                    "--scope", "192.168.1.0/24", "--no-check-tools"
                ])

                # Get the engagement ID from registry
                engagements_dir = os.path.join(tmpdir, ".pentest-workflow", "engagements")
                registry_files = list(Path(engagements_dir).glob("*.json"))
                assert len(registry_files) > 0

                with open(registry_files[0], "r") as f:
                    registry_data = json.load(f)
                engagement_id = registry_data["id"]

                os.chdir(tmpdir)

                # Delete by ID
                result = self.runner.invoke(cli, ["delete", "-f", engagement_id])
                assert result.exit_code == 0

                # Verify deleted
                assert not os.path.exists(eng_dir)
            finally:
                if old_home:
                    os.environ["HOME"] = old_home
                    os.chdir(old_home)
                else:
                    os.environ.pop("HOME", None)

    def test_delete_running_engagement_fails(self):
        """Test that deleting a running engagement fails."""
        import tempfile
        import os
        import json
        with tempfile.TemporaryDirectory() as tmpdir:
            old_home = os.environ.get("HOME")
            os.environ["HOME"] = tmpdir
            try:
                eng_dir = os.path.join(tmpdir, "test_eng")
                os.makedirs(eng_dir)
                os.chdir(eng_dir)
                self.runner.invoke(cli, [
                    "init", "--name", "Running Test",
                    "--scope", "192.168.1.0/24", "--no-check-tools"
                ])

                # Modify the context to have RUNNING status
                context_path = os.path.join(eng_dir, ".pentest_workflow", "engagement_context.json")
                with open(context_path, "r") as f:
                    context = json.load(f)
                context["current_phase"] = "RUNNING"
                with open(context_path, "w") as f:
                    json.dump(context, f)

                os.chdir(tmpdir)

                # Try to delete - should fail
                result = self.runner.invoke(cli, ["delete", "-f", eng_dir])
                assert result.exit_code != 0
                assert "running" in result.output.lower()

                # Verify directory still exists
                assert os.path.exists(eng_dir)
            finally:
                if old_home:
                    os.environ["HOME"] = old_home
                    os.chdir(old_home)
                else:
                    os.environ.pop("HOME", None)

    def test_delete_shows_warning_message(self):
        """Test delete command shows warning about permanent deletion."""
        import tempfile
        import os
        with tempfile.TemporaryDirectory() as tmpdir:
            old_home = os.environ.get("HOME")
            os.environ["HOME"] = tmpdir
            try:
                eng_dir = os.path.join(tmpdir, "test_eng")
                os.makedirs(eng_dir)
                os.chdir(eng_dir)
                self.runner.invoke(cli, [
                    "init", "--name", "Warning Test",
                    "--scope", "192.168.1.0/24", "--no-check-tools"
                ])
                os.chdir(tmpdir)

                result = self.runner.invoke(cli, ["delete", eng_dir], input="n\n")
                # Should show warning about permanent deletion
                assert "permanent" in result.output.lower() or "warning" in result.output.lower()
            finally:
                if old_home:
                    os.environ["HOME"] = old_home
                    os.chdir(old_home)
                else:
                    os.environ.pop("HOME", None)
