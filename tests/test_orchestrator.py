"""
Tests for the Orchestrator module.

This module tests the Orchestrator class including:
- State machine transitions
- Task execution coordination
- State persistence
- Error handling and recovery
- Progress tracking
"""

import asyncio
import json
import tempfile
from datetime import datetime
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from pentest_workflow.orchestrator import (
    Orchestrator,
    OrchestratorState,
    OrchestratorTask,
    TaskPriority,
    OrchestratorError,
    PhaseTransitionError,
    TaskExecutionError,
)
from pentest_workflow.engagement_context import Phase, EngagementContext
from pentest_workflow.models import TaskStatus
from pentest_workflow.tool_runner import NetworkError


class TestOrchestratorTask:
    """Tests for the OrchestratorTask dataclass."""

    def test_task_creation_default_id(self):
        """Test that task gets a default ID."""
        task = OrchestratorTask(name="Test Task")
        assert task.id.startswith("TASK-")
        assert len(task.id) == 13  # TASK- + 8 hex chars

    def test_task_creation_with_custom_id(self):
        """Test task creation with custom ID."""
        task = OrchestratorTask(id="CUSTOM-001", name="Test")
        assert task.id == "CUSTOM-001"

    def test_task_default_status(self):
        """Test that default status is PENDING."""
        task = OrchestratorTask(name="Test")
        assert task.status == TaskStatus.PENDING

    def test_task_default_phase(self):
        """Test that default phase is RECONNAISSANCE."""
        task = OrchestratorTask(name="Test")
        assert task.phase == Phase.RECONNAISSANCE

    def test_task_priority_comparison(self):
        """Test task priority ordering."""
        low_task = OrchestratorTask(name="Low", priority=TaskPriority.LOW)
        high_task = OrchestratorTask(name="High", priority=TaskPriority.HIGH)
        critical_task = OrchestratorTask(name="Critical", priority=TaskPriority.CRITICAL)

        assert critical_task < high_task
        assert high_task < low_task

    def test_task_dependencies_check(self):
        """Test dependency satisfaction check."""
        task = OrchestratorTask(name="Test", dependencies=["TASK-001", "TASK-002"])

        # No dependencies completed
        assert task.can_execute(set()) is False

        # Partial dependencies
        assert task.can_execute({"TASK-001"}) is False

        # All dependencies completed
        assert task.can_execute({"TASK-001", "TASK-002"}) is True

    def test_task_no_dependencies(self):
        """Test task with no dependencies can always execute."""
        task = OrchestratorTask(name="Test", dependencies=[])
        assert task.can_execute(set()) is True

    def test_task_to_dict(self):
        """Test task serialization to dictionary."""
        task = OrchestratorTask(
            id="TASK-001",
            name="Test Task",
            phase=Phase.ENUMERATION,
            status=TaskStatus.COMPLETED,
            priority=TaskPriority.HIGH,
            command="nmap",
            args=["-sV", "target"],
        )
        data = task.to_dict()

        assert data["id"] == "TASK-001"
        assert data["name"] == "Test Task"
        assert data["phase"] == "enumeration"
        assert data["status"] == "completed"
        assert data["priority"] == 1
        assert data["command"] == "nmap"
        assert data["args"] == ["-sV", "target"]

    def test_task_from_dict(self):
        """Test task deserialization from dictionary."""
        data = {
            "id": "TASK-001",
            "name": "Test Task",
            "phase": "enumeration",
            "status": "completed",
            "priority": 1,
            "command": "nmap",
            "args": ["-sV", "target"],
            "dependencies": ["TASK-000"],
            "created_at": "2024-01-01T00:00:00",
            "retry_count": 0,
            "max_retries": 3,
        }
        task = OrchestratorTask.from_dict(data)

        assert task.id == "TASK-001"
        assert task.name == "Test Task"
        assert task.phase == Phase.ENUMERATION
        assert task.status == TaskStatus.COMPLETED
        assert task.priority == TaskPriority.HIGH
        assert task.command == "nmap"
        assert task.args == ["-sV", "target"]
        assert task.dependencies == ["TASK-000"]


class TestOrchestratorInstantiation:
    """Tests for Orchestrator instantiation."""

    def test_instantiation_with_string_path(self):
        """Test instantiation with string path."""
        with tempfile.TemporaryDirectory() as tmpdir:
            orchestrator = Orchestrator(tmpdir)
            assert orchestrator.state == OrchestratorState.IDLE
            assert orchestrator.storage is not None

    def test_instantiation_with_path_object(self):
        """Test instantiation with Path object."""
        with tempfile.TemporaryDirectory() as tmpdir:
            orchestrator = Orchestrator(Path(tmpdir))
            assert orchestrator.state == OrchestratorState.IDLE

    def test_instantiation_with_context(self):
        """Test instantiation with existing context."""
        with tempfile.TemporaryDirectory() as tmpdir:
            context = EngagementContext(current_phase=Phase.ENUMERATION)
            orchestrator = Orchestrator(tmpdir, context=context)
            assert orchestrator.context.current_phase == Phase.ENUMERATION

    def test_instantiation_creates_storage_directory(self):
        """Test that instantiation creates storage directory."""
        with tempfile.TemporaryDirectory() as tmpdir:
            new_dir = Path(tmpdir) / "orchestrator_storage"
            assert not new_dir.exists()

            orchestrator = Orchestrator(new_dir)

            assert new_dir.exists()


class TestOrchestratorTaskManagement:
    """Tests for task management."""

    @pytest.fixture
    def orchestrator(self):
        """Create an orchestrator instance."""
        with tempfile.TemporaryDirectory() as tmpdir:
            yield Orchestrator(tmpdir)

    def test_add_task(self, orchestrator):
        """Test adding a task to the queue."""
        task = OrchestratorTask(name="Test Task", command="echo", args=["hello"])
        task_id = orchestrator.add_task(task)

        assert task_id == task.id
        assert len(orchestrator.task_queue) == 1
        assert orchestrator.task_queue[0].name == "Test Task"

    def test_add_task_simple(self, orchestrator):
        """Test adding a simple command task."""
        task_id = orchestrator.add_task_simple(
            name="Port Scan",
            command="nmap",
            args=["-sV", "target"],
            phase=Phase.RECONNAISSANCE,
        )

        assert task_id is not None
        assert len(orchestrator.task_queue) == 1
        task = orchestrator.task_queue[0]
        assert task.name == "Port Scan"
        assert task.command == "nmap"
        assert task.args == ["-sV", "target"]

    def test_get_task_by_id(self, orchestrator):
        """Test getting a task by ID."""
        task = OrchestratorTask(name="Test", command="echo")
        task_id = orchestrator.add_task(task)

        found = orchestrator.get_task_by_id(task_id)
        assert found is not None
        assert found.name == "Test"

    def test_get_task_by_id_not_found(self, orchestrator):
        """Test getting a non-existent task."""
        found = orchestrator.get_task_by_id("NONEXISTENT")
        assert found is None

    def test_get_pending_tasks(self, orchestrator):
        """Test getting pending tasks."""
        orchestrator.add_task(OrchestratorTask(name="Task 1"))
        orchestrator.add_task(OrchestratorTask(name="Task 2"))

        pending = orchestrator.get_pending_tasks()
        assert len(pending) == 2

    def test_get_completed_tasks(self, orchestrator):
        """Test getting completed tasks."""
        task = OrchestratorTask(name="Completed Task", status=TaskStatus.COMPLETED)
        orchestrator.task_queue.append(task)
        orchestrator.completed_tasks.add(task.id)

        completed = orchestrator.get_completed_tasks()
        assert len(completed) == 1
        assert completed[0].name == "Completed Task"

    def test_clear_queue(self, orchestrator):
        """Test clearing the task queue."""
        orchestrator.add_task(OrchestratorTask(name="Task 1"))
        orchestrator.add_task(OrchestratorTask(name="Task 2"))

        count = orchestrator.clear_queue()
        assert count == 2
        assert len(orchestrator.get_pending_tasks()) == 0


class TestOrchestratorPhaseTransitions:
    """Tests for phase transitions."""

    @pytest.fixture
    def orchestrator(self):
        """Create an orchestrator instance."""
        with tempfile.TemporaryDirectory() as tmpdir:
            yield Orchestrator(tmpdir)

    def test_initial_phase(self, orchestrator):
        """Test that initial phase is RECONNAISSANCE."""
        assert orchestrator.context.current_phase == Phase.RECONNAISSANCE

    def test_valid_phase_transition(self, orchestrator):
        """Test valid phase transition."""
        result = orchestrator.transition_to_phase(Phase.ENUM_UNCREDENTIALED)
        assert result is True
        assert orchestrator.context.current_phase == Phase.ENUM_UNCREDENTIALED

    def test_invalid_phase_transition(self, orchestrator):
        """Test invalid phase transition raises error."""
        with pytest.raises(PhaseTransitionError):
            orchestrator.transition_to_phase(Phase.EXPLOITATION)

    def test_advance_phase(self, orchestrator):
        """Test advancing to next phase."""
        result = orchestrator.advance_phase()
        assert result is True
        assert orchestrator.context.current_phase == Phase.ENUM_UNCREDENTIALED

    def test_advance_phase_to_reporting(self, orchestrator):
        """Test that REPORTING is terminal phase."""
        orchestrator.context.current_phase = Phase.REPORTING
        result = orchestrator.advance_phase()
        assert result is False

    def test_can_transition_to(self, orchestrator):
        """Test checking valid transitions."""
        assert orchestrator.can_transition_to(Phase.ENUM_UNCREDENTIALED) is True
        assert orchestrator.can_transition_to(Phase.EXPLOITATION) is False

    def test_get_valid_transitions(self, orchestrator):
        """Test getting valid transitions."""
        transitions = orchestrator.get_valid_transitions()
        assert Phase.ENUM_UNCREDENTIALED in transitions
        assert Phase.REPORTING in transitions

    def test_phase_change_callback(self, orchestrator):
        """Test phase change callback is called."""
        callback_calls = []

        def on_change(old, new):
            callback_calls.append((old, new))

        orchestrator.on_phase_change = on_change
        orchestrator.transition_to_phase(Phase.ENUM_UNCREDENTIALED)

        assert len(callback_calls) == 1
        assert callback_calls[0] == (Phase.RECONNAISSANCE, Phase.ENUM_UNCREDENTIALED)


class TestOrchestratorStatePersistence:
    """Tests for state persistence."""

    @pytest.fixture
    def temp_dir(self):
        """Create a temporary directory."""
        with tempfile.TemporaryDirectory() as tmpdir:
            yield Path(tmpdir)

    def test_save_state_creates_file(self, temp_dir):
        """Test that save_state creates a file."""
        orchestrator = Orchestrator(temp_dir)
        orchestrator.add_task(OrchestratorTask(name="Test"))

        result_path = orchestrator.save_state()

        assert result_path.exists()
        assert result_path.name == "orchestrator_state.json"

    def test_save_state_contains_data(self, temp_dir):
        """Test that saved state contains expected data."""
        orchestrator = Orchestrator(temp_dir)
        orchestrator.add_task(OrchestratorTask(name="Test Task"))

        result_path = orchestrator.save_state()

        with open(result_path, "r") as f:
            data = json.load(f)

        assert data["state"] == "idle"
        assert data["current_phase"] == "reconnaissance"
        assert len(data["task_queue"]) == 1
        assert data["task_queue"][0]["name"] == "Test Task"

    def test_load_state_restores_tasks(self, temp_dir):
        """Test that loading state restores tasks."""
        # Create and save state
        orchestrator1 = Orchestrator(temp_dir)
        orchestrator1.add_task(OrchestratorTask(name="Task 1"))
        orchestrator1.add_task(OrchestratorTask(name="Task 2"))
        orchestrator1.save_state()

        # Create new orchestrator to load state
        orchestrator2 = Orchestrator(temp_dir)

        assert len(orchestrator2.task_queue) == 2

    def test_load_state_restores_completed_tasks(self, temp_dir):
        """Test that loading state restores completed tasks."""
        # Create and save state
        orchestrator1 = Orchestrator(temp_dir)
        task = OrchestratorTask(name="Completed", status=TaskStatus.COMPLETED)
        orchestrator1.task_queue.append(task)
        orchestrator1.completed_tasks.add(task.id)
        orchestrator1.save_state()

        # Create new orchestrator
        orchestrator2 = Orchestrator(temp_dir)

        assert task.id in orchestrator2.completed_tasks


class TestOrchestratorTaskExecution:
    """Tests for task execution."""

    @pytest.fixture
    def orchestrator(self):
        """Create an orchestrator instance."""
        with tempfile.TemporaryDirectory() as tmpdir:
            yield Orchestrator(tmpdir)

    @pytest.mark.asyncio
    async def test_execute_task_with_command(self, orchestrator):
        """Test executing a task with a command."""
        task = OrchestratorTask(name="Echo Test", command="echo", args=["hello"])
        result = await orchestrator.execute_task(task)

        assert task.status == TaskStatus.COMPLETED
        assert task.id in orchestrator.completed_tasks

    @pytest.mark.asyncio
    async def test_execute_task_with_handler(self, orchestrator):
        """Test executing a task with a custom handler."""
        handler_called = []

        async def custom_handler():
            handler_called.append(True)
            return "custom result"

        task = OrchestratorTask(name="Custom Handler", handler=custom_handler)
        result = await orchestrator.execute_task(task)

        assert len(handler_called) == 1
        assert task.status == TaskStatus.COMPLETED
        assert result == "custom result"

    @pytest.mark.asyncio
    async def test_execute_task_failure(self, orchestrator):
        """Test handling task execution failure with max retries exceeded."""
        # Set max_retries to 0 so task fails immediately
        task = OrchestratorTask(name="Fail Test", command="nonexistent_tool_xyz", max_retries=0)

        with pytest.raises(TaskExecutionError):
            await orchestrator.execute_task(task)

        assert task.status == TaskStatus.FAILED
        assert task.id in orchestrator.failed_tasks

    @pytest.mark.asyncio
    async def test_execute_task_callback(self, orchestrator):
        """Test task completion callback."""
        callback_tasks = []

        def on_complete(task):
            callback_tasks.append(task)

        orchestrator.on_task_complete = on_complete

        task = OrchestratorTask(name="Callback Test", command="echo", args=["test"])
        await orchestrator.execute_task(task)

        assert len(callback_tasks) == 1
        assert callback_tasks[0].name == "Callback Test"


class TestOrchestratorRun:
    """Tests for orchestrator run method."""

    @pytest.fixture
    def orchestrator(self):
        """Create an orchestrator instance."""
        with tempfile.TemporaryDirectory() as tmpdir:
            yield Orchestrator(tmpdir)

    @pytest.mark.asyncio
    async def test_run_empty_queue(self, orchestrator):
        """Test running with empty queue."""
        results = await orchestrator.run()

        assert results["completed"] == 0
        assert results["failed"] == 0
        assert orchestrator.state == OrchestratorState.COMPLETED

    @pytest.mark.asyncio
    async def test_run_single_task(self, orchestrator):
        """Test running a single task."""
        orchestrator.add_task_simple(name="Echo", command="echo", args=["test"])

        results = await orchestrator.run()

        assert results["completed"] == 1
        assert results["failed"] == 0

    @pytest.mark.asyncio
    async def test_run_multiple_tasks(self, orchestrator):
        """Test running multiple tasks."""
        orchestrator.add_task_simple(name="Task 1", command="echo", args=["1"])
        orchestrator.add_task_simple(name="Task 2", command="echo", args=["2"])
        orchestrator.add_task_simple(name="Task 3", command="echo", args=["3"])

        results = await orchestrator.run()

        assert results["completed"] == 3

    @pytest.mark.asyncio
    async def test_run_with_dependencies(self, orchestrator):
        """Test running tasks with dependencies."""
        task1 = OrchestratorTask(name="First", command="echo", args=["1"])
        orchestrator.add_task(task1)

        task2 = OrchestratorTask(
            name="Second",
            command="echo",
            args=["2"],
            dependencies=[task1.id]
        )
        orchestrator.add_task(task2)

        results = await orchestrator.run()

        assert results["completed"] == 2

    @pytest.mark.asyncio
    async def test_run_with_priority(self, orchestrator):
        """Test that high priority tasks run first."""
        execution_order = []

        def track_execution(task_name):
            async def handler():
                execution_order.append(task_name)
                return "done"
            return handler

        # Add low priority first
        orchestrator.add_task(OrchestratorTask(
            name="Low",
            handler=track_execution("Low"),
            priority=TaskPriority.LOW
        ))
        # Add high priority second
        orchestrator.add_task(OrchestratorTask(
            name="High",
            handler=track_execution("High"),
            priority=TaskPriority.HIGH
        ))

        await orchestrator.run()

        # High priority task should execute first
        assert execution_order == ["High", "Low"]


class TestOrchestratorPauseResume:
    """Tests for pause and resume functionality."""

    @pytest.fixture
    def orchestrator(self):
        """Create an orchestrator instance."""
        with tempfile.TemporaryDirectory() as tmpdir:
            yield Orchestrator(tmpdir)

    def test_pause(self, orchestrator):
        """Test pausing the orchestrator."""
        orchestrator.state = OrchestratorState.RUNNING
        orchestrator.pause()

        assert orchestrator.state == OrchestratorState.PAUSED

    def test_resume(self, orchestrator):
        """Test resuming the orchestrator."""
        orchestrator.state = OrchestratorState.PAUSED
        orchestrator.resume()

        assert orchestrator.state == OrchestratorState.RUNNING

    def test_pause_only_when_running(self, orchestrator):
        """Test that pause only works when running."""
        orchestrator.state = OrchestratorState.IDLE
        orchestrator.pause()

        assert orchestrator.state == OrchestratorState.IDLE


class TestOrchestratorRecovery:
    """Tests for error recovery."""

    @pytest.fixture
    def orchestrator(self):
        """Create an orchestrator instance."""
        with tempfile.TemporaryDirectory() as tmpdir:
            yield Orchestrator(tmpdir)

    def test_recovery_from_error_state(self, orchestrator):
        """Test recovery from error state."""
        orchestrator.state = OrchestratorState.ERROR
        orchestrator._recovery_attempts = 0

        result = asyncio.run(orchestrator.recover())

        assert result is True
        assert orchestrator.state == OrchestratorState.RUNNING

    def test_recovery_max_attempts(self, orchestrator):
        """Test that recovery fails after max attempts."""
        orchestrator.state = OrchestratorState.ERROR
        orchestrator._recovery_attempts = orchestrator._max_recovery_attempts

        result = asyncio.run(orchestrator.recover())

        assert result is False

    @pytest.mark.asyncio
    async def test_recovery_resets_failed_tasks(self, orchestrator):
        """Test that recovery resets failed tasks for retry."""
        task = OrchestratorTask(
            name="Failed Task",
            command="echo",
            status=TaskStatus.FAILED,
            retry_count=0
        )
        orchestrator.task_queue.append(task)
        orchestrator.state = OrchestratorState.ERROR

        await orchestrator.recover()

        # Task should be reset to pending
        assert task.status == TaskStatus.PENDING


class TestOrchestratorProgress:
    """Tests for progress tracking."""

    @pytest.fixture
    def orchestrator(self):
        """Create an orchestrator instance."""
        with tempfile.TemporaryDirectory() as tmpdir:
            yield Orchestrator(tmpdir)

    def test_get_progress_empty(self, orchestrator):
        """Test progress with no tasks."""
        progress = orchestrator.get_progress()

        assert progress["total_tasks"] == 0
        assert progress["completed"] == 0
        assert progress["progress_percent"] == 0

    def test_get_progress_with_tasks(self, orchestrator):
        """Test progress with tasks."""
        orchestrator.add_task(OrchestratorTask(name="Task 1"))
        orchestrator.add_task(OrchestratorTask(name="Task 2"))
        task3 = OrchestratorTask(name="Task 3", status=TaskStatus.COMPLETED)
        orchestrator.task_queue.append(task3)
        orchestrator.completed_tasks.add(task3.id)

        progress = orchestrator.get_progress()

        assert progress["total_tasks"] == 3
        assert progress["completed"] == 1
        assert progress["pending"] == 2
        assert progress["progress_percent"] == pytest.approx(33.33, rel=0.01)

    def test_get_progress_includes_state(self, orchestrator):
        """Test that progress includes orchestrator state."""
        progress = orchestrator.get_progress()

        assert "state" in progress
        assert progress["state"] == "idle"

    def test_get_progress_includes_phase(self, orchestrator):
        """Test that progress includes current phase."""
        progress = orchestrator.get_progress()

        assert "phase" in progress
        assert progress["phase"] == "reconnaissance"


class TestOrchestratorReset:
    """Tests for reset functionality."""

    @pytest.fixture
    def orchestrator(self):
        """Create an orchestrator instance."""
        with tempfile.TemporaryDirectory() as tmpdir:
            yield Orchestrator(tmpdir)

    def test_reset_clears_tasks(self, orchestrator):
        """Test that reset clears all tasks."""
        orchestrator.add_task(OrchestratorTask(name="Task 1"))
        orchestrator.add_task(OrchestratorTask(name="Task 2"))

        orchestrator.reset()

        assert len(orchestrator.task_queue) == 0

    def test_reset_clears_state(self, orchestrator):
        """Test that reset clears state."""
        orchestrator.state = OrchestratorState.COMPLETED

        orchestrator.reset()

        assert orchestrator.state == OrchestratorState.IDLE

    def test_reset_clears_completed_tasks(self, orchestrator):
        """Test that reset clears completed tasks."""
        task = OrchestratorTask(name="Done", status=TaskStatus.COMPLETED)
        orchestrator.completed_tasks.add(task.id)

        orchestrator.reset()

        assert len(orchestrator.completed_tasks) == 0


class TestOrchestratorExceptions:
    """Tests for custom exceptions."""

    def test_orchestrator_error_is_exception(self):
        """Test that OrchestratorError is an Exception."""
        assert issubclass(OrchestratorError, Exception)

    def test_phase_transition_error_is_orchestrator_error(self):
        """Test PhaseTransitionError is OrchestratorError."""
        assert issubclass(PhaseTransitionError, OrchestratorError)

    def test_task_execution_error_is_orchestrator_error(self):
        """Test TaskExecutionError is OrchestratorError."""
        assert issubclass(TaskExecutionError, OrchestratorError)


class TestOrchestratorImports:
    """Tests for module imports."""

    def test_import_orchestrator_from_package(self):
        """Test importing from pentest_workflow."""
        # The orchestrator should be importable (will need to add to __init__.py)
        from pentest_workflow.orchestrator import Orchestrator
        assert Orchestrator is not None

    def test_import_all_classes(self):
        """Test importing all classes."""
        from pentest_workflow.orchestrator import (
            Orchestrator,
            OrchestratorState,
            OrchestratorTask,
            TaskPriority,
            OrchestratorError,
            PhaseTransitionError,
            TaskExecutionError,
        )

        assert all([
            Orchestrator,
            OrchestratorState,
            OrchestratorTask,
            TaskPriority,
            OrchestratorError,
            PhaseTransitionError,
            TaskExecutionError,
        ])


class TestOrchestratorNetworkError:
    """Tests for NetworkError handling in orchestrator."""

    @pytest.fixture
    def orchestrator(self):
        """Create an orchestrator instance."""
        with tempfile.TemporaryDirectory() as tmpdir:
            yield Orchestrator(tmpdir)

    @pytest.mark.asyncio
    async def test_network_error_marks_task_failed(self, orchestrator):
        """Test that NetworkError marks task as failed."""
        # Create a task that will raise NetworkError
        async def failing_handler():
            raise NetworkError("192.168.1.1", tool_name="nmap", original_error="network is unreachable")

        task = OrchestratorTask(name="Network Test", handler=failing_handler)
        orchestrator.add_task(task)

        with pytest.raises(TaskExecutionError):
            await orchestrator.execute_task(task)

        assert task.status == TaskStatus.FAILED
        assert task.id in orchestrator.failed_tasks

    @pytest.mark.asyncio
    async def test_network_error_updates_context(self, orchestrator):
        """Test that NetworkError updates context with error status."""
        async def failing_handler():
            raise NetworkError("10.0.0.1", tool_name="nmap", original_error="no route to host")

        task = OrchestratorTask(name="Network Test", handler=failing_handler)
        orchestrator.add_task(task)

        with pytest.raises(TaskExecutionError):
            await orchestrator.execute_task(task)

        # Check context was updated
        assert "Network error" in orchestrator.context.progress
        assert len(orchestrator.context.errors) == 1
        assert orchestrator.context.errors[0]["error_type"] == "network"
        assert orchestrator.context.errors[0]["network_address"] == "10.0.0.1"

    @pytest.mark.asyncio
    async def test_network_error_continues_next_task(self, orchestrator):
        """Test that NetworkError allows execution to continue with next task."""
        execution_order = []

        async def failing_handler():
            execution_order.append("first")
            raise NetworkError("192.168.1.1", tool_name="nmap", original_error="network unreachable")

        async def success_handler():
            execution_order.append("second")
            return "success"

        # Add tasks with same priority - first will fail with NetworkError
        task1 = OrchestratorTask(name="Failing Task", handler=failing_handler)
        task2 = OrchestratorTask(name="Success Task", handler=success_handler)
        orchestrator.add_task(task1)
        orchestrator.add_task(task2)

        # Run the orchestrator
        results = await orchestrator.run()

        # First task should fail, but second should still run
        assert "first" in execution_order
        assert "second" in execution_order
        assert results["failed"] == 1
        assert results["completed"] == 1

    @pytest.mark.asyncio
    async def test_network_error_callback(self, orchestrator):
        """Test that on_task_error callback is called for NetworkError."""
        error_tasks = []

        def on_error(task, error):
            error_tasks.append((task, error))

        orchestrator.on_task_error = on_error

        async def failing_handler():
            raise NetworkError("192.168.1.1", tool_name="nmap", original_error="host unreachable")

        task = OrchestratorTask(name="Network Test", handler=failing_handler)
        orchestrator.add_task(task)

        with pytest.raises(TaskExecutionError):
            await orchestrator.execute_task(task)

        assert len(error_tasks) == 1
        assert isinstance(error_tasks[0][1], NetworkError)

    @pytest.mark.asyncio
    async def test_network_error_logs_error(self, orchestrator):
        """Test that NetworkError is logged and error is captured in task."""
        async def failing_handler():
            raise NetworkError("192.168.1.50", tool_name="nmap", original_error="network unreachable")

        task = OrchestratorTask(name="Network Test", handler=failing_handler)
        orchestrator.add_task(task)

        with pytest.raises(TaskExecutionError):
            await orchestrator.execute_task(task)

        # Verify error is captured in task error message (this confirms the error path was taken)
        assert "Network unreachable" in task.error
        assert "192.168.1.50" in task.error

        # Verify error is recorded in context errors list
        assert len(orchestrator.context.errors) == 1
        assert orchestrator.context.errors[0]["error_type"] == "network"

    @pytest.mark.asyncio
    async def test_network_error_error_message_includes_address(self, orchestrator):
        """Test that NetworkError includes network address in task error."""
        async def failing_handler():
            raise NetworkError("192.168.100.1", tool_name="nmap", original_error="network unreachable")

        task = OrchestratorTask(name="Network Test", handler=failing_handler)
        orchestrator.add_task(task)

        with pytest.raises(TaskExecutionError):
            await orchestrator.execute_task(task)

        assert "192.168.100.1" in task.error
        assert "Network unreachable" in task.error
