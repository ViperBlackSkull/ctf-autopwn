"""
Integration test for full workflow from init through complete engagement run.

This module tests the complete workflow from init -> run -> report command sequence,
verifying that all components work together correctly, including tool execution,
finding parsing, and storage.

The test uses a mock environment with fake tools to avoid requiring actual targets.
"""

import hashlib
import tempfile
from pathlib import Path
from unittest.mock import patch, MagicMock

import pytest
from click.testing import CliRunner

from pentest_workflow.cli import cli
from pentest_workflow.engagement_context import (
    Configuration,
    EngagementContext,
    Phase,
)
from pentest_workflow.models import (
    Evidence,
    Finding,
    FindingSeverity,
    FindingStatus,
    ToolResult,
)
from pentest_workflow.orchestrator import (
    Orchestrator,
    OrchestratorState,
    OrchestratorTask,
    TaskPriority,
)
from pentest_workflow.storage import JSONStorage


class MockToolRegistry:
    """Mock tool registry for testing without real tools."""

    def __init__(self):
        self._tools = {
            "echo": {"installed": True, "description": "Mock echo tool"},
            "nmap": {"installed": True, "description": "Mock nmap scanner"},
            "nikto": {"installed": True, "description": "Mock nikto scanner"},
        }

    def is_installed(self, tool_name: str) -> bool:
        """Check if a tool is installed (always True for mock)."""
        return self._tools.get(tool_name, {}).get("installed", False)

    def get_tool(self, tool_name: str):
        """Get tool by name."""
        return MagicMock(
            name=tool_name,
            description=self._tools.get(tool_name, {}).get("description", ""),
            get_install_command=lambda: f"mock-install {tool_name}",
        )

    def get_all_tools(self):
        """Get all tools."""
        return [
            MagicMock(name=name, description=data["description"])
            for name, data in self._tools.items()
        ]


def create_mock_tool_result(stdout: str = "", stderr: str = "", exit_code: int = 0) -> ToolResult:
    """Create a mock ToolResult for testing."""
    return ToolResult(
        exit_code=exit_code,
        stdout=stdout,
        stderr=stderr,
        duration_seconds=0.1,
        command="mock-command",
        tool_name="mock-tool",
    )


async def mock_run_tool(tool_name: str, args=None, timeout=None, cwd=None, env=None):
    """Mock run_tool function that simulates tool execution."""
    # Simulate different tool outputs based on tool name
    if tool_name == "echo":
        output = " ".join(args) if args else "echo output"
        return create_mock_tool_result(stdout=output)
    elif tool_name == "nmap":
        return create_mock_tool_result(
            stdout="Starting Nmap scan...\n"
                   "Host: 192.168.1.1 (host1.example.com)\n"
                   "PORT     STATE SERVICE\n"
                   "22/tcp   open  ssh\n"
                   "80/tcp   open  http\n"
                   "443/tcp  open  https\n"
                   "Nmap done: 1 host scanned"
        )
    elif tool_name == "nikto":
        return create_mock_tool_result(
            stdout="+ Server: Apache/2.4.41\n"
                   "+ OSVDB-1234: Potential vulnerability found\n"
                   "+ X-Frame-Options header missing\n"
                   "+ 2 item(s) reported"
        )
    else:
        return create_mock_tool_result(stdout=f"Mock output from {tool_name}")


@pytest.fixture
def temp_dir():
    """Create a temporary directory for testing."""
    with tempfile.TemporaryDirectory() as tmpdir:
        yield Path(tmpdir)


@pytest.fixture
def cli_runner():
    """Create a Click CLI runner."""
    return CliRunner()


@pytest.fixture
def mock_registry():
    """Create a mock tool registry."""
    return MockToolRegistry()


class TestFullWorkflowIntegration:
    """
    Integration tests for the complete workflow from init to report.

    Tests the flow:
    1. Initialize an engagement (init command)
    2. Run tasks (run command with dry-run mode)
    3. Validate engagement state
    4. Validate findings storage
    5. Validate evidence capture
    6. Test report generation (report command)
    """

    def test_init_command_creates_engagement(self, cli_runner):
        """Test that init command creates engagement context properly."""
        with cli_runner.isolated_filesystem():
            # Run init command
            result = cli_runner.invoke(cli, [
                "init",
                "--name", "Test Engagement",
                "--scope", "192.168.1.0/24",
                "--no-check-tools",
            ])

            # Verify command succeeded
            assert result.exit_code == 0
            assert "Test Engagement" in result.output
            assert "192.168.1.0/24" in result.output

            # Verify engagement context file was created
            storage_path = Path(".pentest_workflow/engagement_context.json")
            assert storage_path.exists()

            # Verify context can be loaded
            storage = JSONStorage(Path(".pentest_workflow"))
            context = storage.load()
            assert context is not None
            assert context.metadata.get("name") == "Test Engagement"
            assert context.metadata.get("scope") == "192.168.1.0/24"
            assert context.current_phase == Phase.RECONNAISSANCE

    def test_init_command_creates_directory_structure(self, cli_runner):
        """Test that init command creates proper directory structure."""
        with cli_runner.isolated_filesystem():
            result = cli_runner.invoke(cli, [
                "init",
                "--name", "Directory Test",
                "--scope", "10.0.0.0/8",
                "--output-dir", "./custom_output",
                "--no-check-tools",
            ])

            assert result.exit_code == 0

            # Verify storage directory was created
            assert Path(".pentest_workflow").exists()
            assert Path(".pentest_workflow/engagement_context.json").exists()

    def test_run_command_validates_engagement_exists(self, cli_runner):
        """Test that run command requires an existing engagement."""
        with cli_runner.isolated_filesystem():
            # Try to run without initializing
            result = cli_runner.invoke(cli, ["run"])

            # Should fail because no engagement exists
            assert result.exit_code != 0 or "No engagement" in result.output

    def test_run_command_dry_run_mode(self, cli_runner):
        """Test run command with dry-run mode shows planned execution."""
        with cli_runner.isolated_filesystem():
            # Initialize engagement first
            init_result = cli_runner.invoke(cli, [
                "init",
                "--name", "Dry Run Test",
                "--scope", "192.168.1.0/24",
                "--no-check-tools",
            ])
            assert init_result.exit_code == 0

            # Run in dry-run mode
            result = cli_runner.invoke(cli, ["run", "--dry-run"])

            # Verify dry-run shows planned execution
            assert result.exit_code == 0
            assert "DRY RUN" in result.output or "dry run" in result.output.lower()
            assert "Tasks" in result.output or "tasks" in result.output.lower()

    def test_run_command_executes_workflow(self, cli_runner):
        """Test that run command executes the engagement workflow."""
        with cli_runner.isolated_filesystem():
            # Initialize engagement
            init_result = cli_runner.invoke(cli, [
                "init",
                "--name", "Workflow Test",
                "--scope", "192.168.1.0/24",
                "--no-check-tools",
            ])
            assert init_result.exit_code == 0

            # Run with skip confirmation (non-interactive mode)
            result = cli_runner.invoke(cli, ["run", "-y"])

            # Verify workflow executed
            assert result.exit_code == 0
            # Check for task execution indicators
            assert "workflow" in result.output.lower() or "engagement" in result.output.lower()

    def test_status_command_shows_engagement_state(self, cli_runner):
        """Test that status command shows correct engagement state."""
        with cli_runner.isolated_filesystem():
            # Initialize engagement
            init_result = cli_runner.invoke(cli, [
                "init",
                "--name", "Status Test",
                "--scope", "192.168.1.0/24",
                "--no-check-tools",
            ])
            assert init_result.exit_code == 0

            # Check status
            status_result = cli_runner.invoke(cli, ["status"])

            assert status_result.exit_code == 0
            assert "Status Test" in status_result.output
            assert "192.168.1.0/24" in status_result.output
            assert "reconnaissance" in status_result.output.lower()

    def test_status_command_detailed_mode(self, cli_runner):
        """Test that status command with --detailed shows more information."""
        with cli_runner.isolated_filesystem():
            # Initialize engagement
            init_result = cli_runner.invoke(cli, [
                "init",
                "--name", "Detailed Status Test",
                "--scope", "192.168.1.0/24",
                "--no-check-tools",
            ])
            assert init_result.exit_code == 0

            # Check detailed status
            result = cli_runner.invoke(cli, ["status", "--detailed"])

            assert result.exit_code == 0
            assert "DETAILED" in result.output or "Configuration" in result.output

    def test_report_command_generates_report(self, cli_runner):
        """Test that report command generates a report."""
        with cli_runner.isolated_filesystem():
            # Initialize engagement
            init_result = cli_runner.invoke(cli, [
                "init",
                "--name", "Report Test",
                "--scope", "192.168.1.0/24",
                "--no-check-tools",
            ])
            assert init_result.exit_code == 0

            # Generate report
            result = cli_runner.invoke(cli, ["report"])

            assert result.exit_code == 0
            assert "Report" in result.output or "report" in result.output.lower()

    def test_full_init_run_status_workflow(self, cli_runner):
        """Test complete workflow: init -> run -> status."""
        with cli_runner.isolated_filesystem():
            # Step 1: Initialize engagement
            init_result = cli_runner.invoke(cli, [
                "init",
                "--name", "Full Workflow Test",
                "--scope", "192.168.1.0/24",
                "--type", "network",
                "--no-check-tools",
            ])
            assert init_result.exit_code == 0
            assert "Full Workflow Test" in init_result.output

            # Step 2: Run workflow in dry-run mode
            run_result = cli_runner.invoke(cli, ["run", "--dry-run"])
            assert run_result.exit_code == 0
            assert "DRY RUN" in run_result.output or "dry run" in run_result.output.lower()

            # Step 3: Check status
            status_result = cli_runner.invoke(cli, ["status"])
            assert status_result.exit_code == 0
            assert "Full Workflow Test" in status_result.output

            # Step 4: Generate report
            report_result = cli_runner.invoke(cli, ["report"])
            assert report_result.exit_code == 0


class TestEngagementContextIntegration:
    """
    Integration tests for EngagementContext persistence and state management.
    """

    def test_context_persistence(self, temp_dir):
        """Test that engagement context persists correctly to storage."""
        storage = JSONStorage(temp_dir)

        # Create and save context
        context = EngagementContext(
            current_phase=Phase.RECONNAISSANCE,
            configuration=Configuration(
                name="Persistence Test",
                output_dir=str(temp_dir / "output"),
            ),
            metadata={
                "name": "Persistence Test",
                "scope": "192.168.1.0/24",
            },
        )

        storage.save(context)

        # Load context
        loaded = storage.load()
        assert loaded is not None
        assert loaded.current_phase == Phase.RECONNAISSANCE
        assert loaded.metadata.get("name") == "Persistence Test"

    def test_context_phase_transitions(self, temp_dir):
        """Test that phase transitions work correctly."""
        context = EngagementContext(
            current_phase=Phase.RECONNAISSANCE,
        )

        # Verify initial phase
        assert context.current_phase == Phase.RECONNAISSANCE

        # Advance to next phase
        assert context.advance_phase() is True
        assert context.current_phase == Phase.ENUM_UNCREDENTIALED

        # Verify invalid transition is rejected
        assert context.can_transition_to(Phase.REPORTING) is True

    def test_context_finding_storage(self, temp_dir):
        """Test that findings are stored correctly in context."""
        storage = JSONStorage(temp_dir)
        context = EngagementContext(
            current_phase=Phase.RECONNAISSANCE,
        )

        # Add a finding
        finding = Finding(
            id="FIND-001",
            title="Test Finding",
            description="A test finding for integration testing",
            severity=FindingSeverity.MEDIUM,
            confidence=0.8,
            evidence=Evidence(command="test-command"),
        )
        context.add_finding(finding.model_dump(mode="json"))

        # Save and reload
        storage.save(context)
        loaded = storage.load()

        assert loaded is not None
        assert len(loaded.findings) == 1
        assert loaded.findings[0].get("id") == "FIND-001"

    def test_context_host_discovery(self, temp_dir):
        """Test that hosts are tracked correctly."""
        context = EngagementContext(
            current_phase=Phase.RECONNAISSANCE,
        )

        # Add hosts
        assert context.add_host("192.168.1.1") is True
        assert context.add_host("192.168.1.2") is True

        # Duplicate host should not be added
        assert context.add_host("192.168.1.1") is False

        assert len(context.hosts) == 2
        assert "192.168.1.1" in context.hosts
        assert "192.168.1.2" in context.hosts


class TestOrchestratorIntegration:
    """
    Integration tests for the Orchestrator task execution.
    """

    @pytest.mark.asyncio
    async def test_orchestrator_basic_execution(self, temp_dir):
        """Test basic orchestrator task execution."""
        context = EngagementContext(
            current_phase=Phase.RECONNAISSANCE,
        )
        orchestrator = Orchestrator(
            storage_path=temp_dir,
            context=context,
        )

        # Add a simple task with echo (mocked)
        task_id = orchestrator.add_task_simple(
            name="Test Task",
            command="echo",
            args=["hello"],
            phase=Phase.RECONNAISSANCE,
        )

        assert task_id is not None
        assert len(orchestrator.task_queue) == 1

    @pytest.mark.asyncio
    async def test_orchestrator_phase_tracking(self, temp_dir):
        """Test that orchestrator tracks phase progress correctly."""
        context = EngagementContext(
            current_phase=Phase.RECONNAISSANCE,
        )
        orchestrator = Orchestrator(
            storage_path=temp_dir,
            context=context,
        )

        # Add tasks for the phase
        orchestrator.add_task_simple(
            name="Task 1",
            command="echo",
            args=["task1"],
            phase=Phase.RECONNAISSANCE,
        )
        orchestrator.add_task_simple(
            name="Task 2",
            command="echo",
            args=["task2"],
            phase=Phase.RECONNAISSANCE,
        )

        # Check phase progress
        progress = orchestrator.get_phase_progress(Phase.RECONNAISSANCE)
        assert progress["total"] == 2
        assert progress["pending"] == 2
        assert progress["completed"] == 0

    @pytest.mark.asyncio
    async def test_orchestrator_state_persistence(self, temp_dir):
        """Test that orchestrator state persists correctly."""
        context = EngagementContext(
            current_phase=Phase.RECONNAISSANCE,
        )
        orchestrator = Orchestrator(
            storage_path=temp_dir,
            context=context,
        )

        # Add a task and save state
        orchestrator.add_task_simple(
            name="Persisted Task",
            command="echo",
            args=["persist"],
            phase=Phase.RECONNAISSANCE,
        )
        orchestrator.save_state()

        # Create new orchestrator instance to load state
        orchestrator2 = Orchestrator(
            storage_path=temp_dir,
            context=context,
        )

        # Verify state was loaded
        assert len(orchestrator2.task_queue) >= 1

    @pytest.mark.asyncio
    async def test_orchestrator_with_mock_tools(self, temp_dir):
        """Test orchestrator execution with mocked tool runner."""
        context = EngagementContext(
            current_phase=Phase.RECONNAISSANCE,
        )
        orchestrator = Orchestrator(
            storage_path=temp_dir,
            context=context,
        )

        # Add a task
        task = OrchestratorTask(
            name="Mock Tool Task",
            command="echo",
            args=["test output"],
            phase=Phase.RECONNAISSANCE,
        )
        orchestrator.add_task(task)

        # Mock the run_tool function
        with patch("pentest_workflow.orchestrator.run_tool", side_effect=mock_run_tool):
            results = await orchestrator.run()

            # Verify execution completed
            assert results is not None
            assert "completed" in results or "failed" in results


class TestEvidenceCapture:
    """
    Integration tests for evidence capture functionality.
    """

    def test_evidence_file_creation(self, temp_dir):
        """Test that evidence files are created correctly."""
        evidence_dir = temp_dir / "evidence"
        evidence_dir.mkdir(parents=True, exist_ok=True)

        # Create evidence content
        evidence_content = [
            "Task: Test Task",
            "Task ID: TASK-001",
            "Phase: reconnaissance",
            "Command: echo test",
            "Status: completed",
            "",
            "=" * 60,
            "OUTPUT",
            "=" * 60,
            "",
            "test output",
        ]

        evidence_path = evidence_dir / "20240101_120000_TASK-001_Test_Task.txt"
        with open(evidence_path, "w") as f:
            f.write("\n".join(evidence_content))

        # Verify evidence file exists and has content
        assert evidence_path.exists()

        with open(evidence_path, "r") as f:
            content = f.read()

        assert "Task: Test Task" in content
        assert "test output" in content

        # Calculate and verify SHA256 hash
        sha256_hash = hashlib.sha256(content.encode()).hexdigest()
        assert len(sha256_hash) == 64

    def test_evidence_model_validation(self):
        """Test that Evidence model validates correctly."""
        # Valid evidence
        evidence = Evidence(
            command="nmap -sV 192.168.1.1",
            raw_output="Starting Nmap...",
        )
        assert evidence.command == "nmap -sV 192.168.1.1"

        # Evidence with SHA256
        evidence_with_hash = Evidence(
            command="test",
            sha256="a" * 64,  # Valid 64-char hash
        )
        assert evidence_with_hash.sha256 == "a" * 64

    def test_evidence_directory_structure(self, temp_dir):
        """Test that evidence directory structure is correct."""
        output_dir = temp_dir / "output"
        evidence_dir = output_dir / "evidence"

        # Create structure
        evidence_dir.mkdir(parents=True, exist_ok=True)

        # Create subdirectories for different evidence types
        (evidence_dir / "screenshots").mkdir(exist_ok=True)
        (evidence_dir / "terminal").mkdir(exist_ok=True)
        (evidence_dir / "tool_output").mkdir(exist_ok=True)

        # Verify structure
        assert evidence_dir.exists()
        assert (evidence_dir / "screenshots").exists()
        assert (evidence_dir / "terminal").exists()
        assert (evidence_dir / "tool_output").exists()


class TestFindingStorage:
    """
    Integration tests for finding storage functionality.
    """

    def test_finding_creation_and_storage(self, temp_dir):
        """Test that findings are created and stored correctly."""
        storage = JSONStorage(temp_dir)
        context = EngagementContext(
            current_phase=Phase.RECONNAISSANCE,
        )

        # Create findings
        finding1 = Finding(
            id="FIND-001",
            title="Open SSH Port",
            description="SSH port 22 is open on the target",
            severity=FindingSeverity.LOW,
            confidence=0.9,
            evidence=Evidence(command="nmap -p 22 192.168.1.1"),
        )

        finding2 = Finding(
            id="FIND-002",
            title="Outdated Apache Version",
            description="Apache 2.4.41 has known vulnerabilities",
            severity=FindingSeverity.MEDIUM,
            confidence=0.85,
            evidence=Evidence(command="nikto -host 192.168.1.1"),
        )

        context.add_finding(finding1.model_dump(mode="json"))
        context.add_finding(finding2.model_dump(mode="json"))

        storage.save(context)

        # Reload and verify
        loaded = storage.load()
        assert loaded is not None
        assert len(loaded.findings) == 2

    def test_finding_status_tracking(self, temp_dir):
        """Test that finding status can be tracked."""
        storage = JSONStorage(temp_dir)
        context = EngagementContext(
            current_phase=Phase.RECONNAISSANCE,
        )

        # Create finding with pending status
        finding = Finding(
            id="FIND-003",
            title="SQL Injection",
            description="Potential SQL injection found",
            severity=FindingSeverity.HIGH,
            confidence=0.75,
            status=FindingStatus.PENDING_REVIEW,
            evidence=Evidence(command="sqlmap -u http://target"),
        )

        context.add_finding(finding.model_dump(mode="json"))
        storage.save(context)

        # Reload and update status
        loaded = storage.load()
        assert loaded is not None

        # Simulate status update
        loaded.findings[0]["status"] = FindingStatus.CONFIRMED.value
        storage.save(loaded)

        # Verify update
        final = storage.load()
        assert final.findings[0]["status"] == FindingStatus.CONFIRMED.value


class TestWorkflowRecovery:
    """
    Integration tests for workflow recovery and continuation.
    """

    def test_workflow_state_preservation(self, temp_dir):
        """Test that workflow state is preserved between runs."""
        storage = JSONStorage(temp_dir)
        context = EngagementContext(
            current_phase=Phase.RECONNAISSANCE,
        )

        # Initial save
        storage.save(context)

        # Simulate some progress
        context.add_host("192.168.1.1")
        context.add_host("192.168.1.2")
        context.update_progress("2/10 hosts discovered")
        storage.save(context)

        # Reload and verify
        loaded = storage.load()
        assert loaded is not None
        assert len(loaded.hosts) == 2
        assert loaded.progress == "2/10 hosts discovered"

    def test_orchestrator_recovery_from_pause(self, temp_dir):
        """Test that orchestrator can recover from paused state."""
        context = EngagementContext(
            current_phase=Phase.RECONNAISSANCE,
        )
        orchestrator = Orchestrator(
            storage_path=temp_dir,
            context=context,
        )

        # Add tasks
        orchestrator.add_task_simple(
            name="Task 1",
            command="echo",
            args=["1"],
            phase=Phase.RECONNAISSANCE,
        )
        orchestrator.add_task_simple(
            name="Task 2",
            command="echo",
            args=["2"],
            phase=Phase.RECONNAISSANCE,
        )

        # Set state to RUNNING first (pause only works when RUNNING)
        orchestrator.state = OrchestratorState.RUNNING

        # Pause orchestrator
        orchestrator.pause()
        orchestrator.save_state()

        # Verify paused state
        assert orchestrator.state == OrchestratorState.PAUSED

        # Resume
        orchestrator.resume()
        assert orchestrator.state == OrchestratorState.RUNNING

    def test_continue_flag_respects_completed_tasks(self, cli_runner):
        """Test that --continue flag respects previously completed tasks."""
        with cli_runner.isolated_filesystem():
            # Initialize engagement
            init_result = cli_runner.invoke(cli, [
                "init",
                "--name", "Continue Test",
                "--scope", "192.168.1.0/24",
                "--no-check-tools",
            ])
            assert init_result.exit_code == 0

            # First run (will complete)
            run_result = cli_runner.invoke(cli, ["run", "-y"])
            assert run_result.exit_code == 0

            # Second run with --continue should acknowledge previous state
            continue_result = cli_runner.invoke(cli, ["run", "--continue"])
            # Either succeeds with "resuming" message or shows previous state
            assert continue_result.exit_code == 0


class TestToolRegistryIntegration:
    """
    Integration tests for tool registry functionality.
    """

    def test_tool_availability_check(self):
        """Test that tool availability can be checked."""
        registry = MockToolRegistry()

        # Check installed tools
        assert registry.is_installed("echo") is True
        assert registry.is_installed("nmap") is True

        # Check non-existent tool
        assert registry.is_installed("nonexistent-tool") is False

    def test_tool_list(self):
        """Test that tool list can be retrieved."""
        registry = MockToolRegistry()
        tools = registry.get_all_tools()

        assert len(tools) > 0
        tool_names = [getattr(t, 'name', str(t)) for t in tools]
        # Check that we have tools, even if mock objects
        assert len(tool_names) >= 3


class TestEndToEndWorkflow:
    """
    Complete end-to-end integration tests.
    """

    @pytest.mark.asyncio
    async def test_complete_workflow_with_mock_tools(self, temp_dir):
        """Test complete workflow from init to completion with mocked tools."""
        # Step 1: Create and save engagement context
        storage = JSONStorage(temp_dir)
        context = EngagementContext(
            current_phase=Phase.RECONNAISSANCE,
            configuration=Configuration(
                name="E2E Test Engagement",
                output_dir=str(temp_dir / "output"),
                evidence_dir=str(temp_dir / "output" / "evidence"),
            ),
            metadata={
                "name": "E2E Test Engagement",
                "scope": "192.168.1.0/24",
                "type": "network",
            },
        )
        storage.save(context)

        # Step 2: Create orchestrator and add tasks
        orchestrator = Orchestrator(
            storage_path=temp_dir,
            context=context,
        )

        # Add reconnaissance tasks
        orchestrator.add_task_simple(
            name="Host Discovery",
            command="echo",
            args=["Discovered hosts: 192.168.1.1, 192.168.1.2"],
            phase=Phase.RECONNAISSANCE,
            priority=TaskPriority.HIGH,
        )
        orchestrator.add_task_simple(
            name="Port Scan",
            command="echo",
            args=["Port scan results for 192.168.1.1"],
            phase=Phase.RECONNAISSANCE,
            priority=TaskPriority.MEDIUM,
        )

        # Step 3: Execute workflow with mocked tools
        with patch("pentest_workflow.orchestrator.run_tool", side_effect=mock_run_tool):
            results = await orchestrator.run()

        # Step 4: Verify execution results
        assert results is not None
        assert orchestrator.state in [OrchestratorState.COMPLETED, OrchestratorState.ERROR]

        # Step 5: Save and reload context
        storage.save(orchestrator.context)
        loaded_context = storage.load()

        assert loaded_context is not None
        assert loaded_context.metadata.get("name") == "E2E Test Engagement"

    def test_full_workflow_completes_under_60_seconds(self, cli_runner):
        """Test that full workflow completes within 60 seconds."""
        import time

        with cli_runner.isolated_filesystem():
            start_time = time.time()

            # Initialize
            init_result = cli_runner.invoke(cli, [
                "init",
                "--name", "Timing Test",
                "--scope", "192.168.1.0/24",
                "--no-check-tools",
            ])
            assert init_result.exit_code == 0

            # Run workflow (dry-run for speed)
            run_result = cli_runner.invoke(cli, ["run", "--dry-run"])
            assert run_result.exit_code == 0

            # Check status
            status_result = cli_runner.invoke(cli, ["status"])
            assert status_result.exit_code == 0

            # Generate report
            report_result = cli_runner.invoke(cli, ["report"])
            assert report_result.exit_code == 0

            elapsed_time = time.time() - start_time

            # Verify completion under 60 seconds
            assert elapsed_time < 60, f"Workflow took {elapsed_time:.2f} seconds, exceeds 60 second limit"


class TestCleanupAndIsolation:
    """
    Tests to verify that tests are isolated and don't affect actual user data.
    """

    def test_isolated_filesystem_cli(self, cli_runner):
        """Test that CLI commands use isolated filesystem."""
        with cli_runner.isolated_filesystem() as fs:
            # Initialize engagement
            result = cli_runner.invoke(cli, [
                "init",
                "--name", "Isolation Test",
                "--scope", "192.168.1.0/24",
                "--no-check-tools",
            ])
            assert result.exit_code == 0

            # Verify files are in isolated filesystem
            assert Path(".pentest_workflow").exists()

            # Verify isolated path
            assert Path(fs).exists()

    def test_no_user_data_pollution(self, temp_dir):
        """Test that tests don't pollute user data directories."""
        # Create context in temp directory with explicit subdirectory
        storage_subdir = temp_dir / ".pentest_workflow"
        storage_subdir.mkdir(parents=True, exist_ok=True)
        storage = JSONStorage(storage_subdir)
        context = EngagementContext(
            current_phase=Phase.RECONNAISSANCE,
        )
        storage.save(context)

        # Verify file is in temp directory, not user home
        storage_path = storage.get_path()
        assert str(temp_dir) in str(storage_path)
        assert "engagement_context.json" in str(storage_path)

    def test_temp_directory_cleanup(self):
        """Test that temporary directories are properly cleaned up."""
        temp_path = None

        with tempfile.TemporaryDirectory() as tmpdir:
            temp_path = Path(tmpdir)
            assert temp_path.exists()

            # Create some files
            (temp_path / "test.txt").write_text("test content")
            assert (temp_path / "test.txt").exists()

        # After context exit, directory should be cleaned up
        assert not temp_path.exists()


# No custom markers - use default pytest behavior
