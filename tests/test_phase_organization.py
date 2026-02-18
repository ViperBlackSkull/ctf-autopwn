"""
Tests for phase-based task organization in the Orchestrator.

This module tests:
- Tasks grouped by phase
- Phase transition only after all tasks complete
- Cannot start new phase if current phase has failures
- Phase progress tracking in context
- ENUM_UNCREDENTIALED phase support (MVP)
"""

import asyncio
import tempfile
from pathlib import Path
from unittest.mock import AsyncMock

import pytest

from pentest_workflow.orchestrator import (
    Orchestrator,
    OrchestratorState,
    OrchestratorTask,
    TaskPriority,
    TaskExecutionError,
    PhaseTransitionError,
)
from pentest_workflow.engagement_context import Phase, EngagementContext
from pentest_workflow.models import TaskStatus


class TestPhaseEnum:
    """Tests for the Phase enum including ENUM_UNCREDENTIALED."""

    def test_enum_uncredentialed_exists(self):
        """Test that ENUM_UNCREDENTIALED phase exists."""
        assert hasattr(Phase, "ENUM_UNCREDENTIALED")
        assert Phase.ENUM_UNCREDENTIALED.value == "enum_uncredentialed"

    def test_phase_order(self):
        """Test that phases are in expected order."""
        phases = list(Phase)
        assert phases.index(Phase.RECONNAISSANCE) < phases.index(Phase.ENUM_UNCREDENTIALED)
        assert phases.index(Phase.ENUM_UNCREDENTIALED) < phases.index(Phase.ENUMERATION)

    def test_valid_phase_transitions_include_enum_uncredentialed(self):
        """Test that valid transitions include ENUM_UNCREDENTIALED."""
        from pentest_workflow.engagement_context import VALID_PHASE_TRANSITIONS

        # RECONNAISSANCE should transition to ENUM_UNCREDENTIALED
        assert Phase.ENUM_UNCREDENTIALED in VALID_PHASE_TRANSITIONS[Phase.RECONNAISSANCE]

        # ENUM_UNCREDENTIALED should transition to ENUMERATION
        assert Phase.ENUMERATION in VALID_PHASE_TRANSITIONS[Phase.ENUM_UNCREDENTIALED]


class TestEngagementContextPhaseTracking:
    """Tests for phase progress tracking in EngagementContext."""

    def test_register_phase_task(self):
        """Test registering a task for a phase."""
        context = EngagementContext()
        context.register_phase_task(Phase.ENUM_UNCREDENTIALED, "TASK-001")

        progress = context.get_phase_progress(Phase.ENUM_UNCREDENTIALED)
        assert progress["total"] == 1
        assert progress["pending"] == 1

    def test_mark_phase_task_completed(self):
        """Test marking a task as completed in a phase."""
        context = EngagementContext()
        context.register_phase_task(Phase.ENUM_UNCREDENTIALED, "TASK-001")
        context.mark_phase_task_completed(Phase.ENUM_UNCREDENTIALED)

        progress = context.get_phase_progress(Phase.ENUM_UNCREDENTIALED)
        assert progress["completed"] == 1
        assert progress["pending"] == 0

    def test_mark_phase_task_failed(self):
        """Test marking a task as failed in a phase."""
        context = EngagementContext()
        context.register_phase_task(Phase.ENUM_UNCREDENTIALED, "TASK-001")
        context.mark_phase_task_failed(Phase.ENUM_UNCREDENTIALED)

        progress = context.get_phase_progress(Phase.ENUM_UNCREDENTIALED)
        assert progress["failed"] == 1

    def test_has_phase_failures(self):
        """Test checking if phase has failures."""
        context = EngagementContext()
        context.register_phase_task(Phase.ENUM_UNCREDENTIALED, "TASK-001")

        assert context.has_phase_failures(Phase.ENUM_UNCREDENTIALED) is False

        context.mark_phase_task_failed(Phase.ENUM_UNCREDENTIALED)
        assert context.has_phase_failures(Phase.ENUM_UNCREDENTIALED) is True

    def test_is_phase_complete(self):
        """Test checking if phase is complete."""
        context = EngagementContext()
        context.register_phase_task(Phase.ENUM_UNCREDENTIALED, "TASK-001")

        # Not complete initially
        assert context.is_phase_complete(Phase.ENUM_UNCREDENTIALED) is False

        # Complete when all tasks done
        context.mark_phase_task_completed(Phase.ENUM_UNCREDENTIALED)
        assert context.is_phase_complete(Phase.ENUM_UNCREDENTIALED) is True

    def test_is_phase_complete_with_failure(self):
        """Test that phase is not complete if there are failures."""
        context = EngagementContext()
        context.register_phase_task(Phase.ENUM_UNCREDENTIALED, "TASK-001")
        context.mark_phase_task_failed(Phase.ENUM_UNCREDENTIALED)

        # Not complete if there are failures
        assert context.is_phase_complete(Phase.ENUM_UNCREDENTIALED) is False

    def test_can_advance_from_phase(self):
        """Test checking if phase can be advanced from."""
        context = EngagementContext()
        context.register_phase_task(Phase.ENUM_UNCREDENTIALED, "TASK-001")

        # Cannot advance if not all tasks done
        assert context.can_advance_from_phase(Phase.ENUM_UNCREDENTIALED) is False

        # Can advance when all tasks completed
        context.mark_phase_task_completed(Phase.ENUM_UNCREDENTIALED)
        assert context.can_advance_from_phase(Phase.ENUM_UNCREDENTIALED) is True

    def test_can_advance_from_phase_with_failure(self):
        """Test that phase cannot be advanced from if there are failures."""
        context = EngagementContext()
        context.register_phase_task(Phase.ENUM_UNCREDENTIALED, "TASK-001")
        context.mark_phase_task_failed(Phase.ENUM_UNCREDENTIALED)

        # Cannot advance if there are failures
        assert context.can_advance_from_phase(Phase.ENUM_UNCREDENTIALED) is False

    def test_multiple_tasks_in_phase(self):
        """Test tracking multiple tasks in a phase."""
        context = EngagementContext()
        context.register_phase_task(Phase.ENUM_UNCREDENTIALED, "TASK-001")
        context.register_phase_task(Phase.ENUM_UNCREDENTIALED, "TASK-002")
        context.register_phase_task(Phase.ENUM_UNCREDENTIALED, "TASK-003")

        progress = context.get_phase_progress(Phase.ENUM_UNCREDENTIALED)
        assert progress["total"] == 3
        assert progress["pending"] == 3

        context.mark_phase_task_completed(Phase.ENUM_UNCREDENTIALED)
        progress = context.get_phase_progress(Phase.ENUM_UNCREDENTIALED)
        assert progress["completed"] == 1
        assert progress["pending"] == 2


class TestOrchestratorPhaseOrganization:
    """Tests for phase-based task organization in the Orchestrator."""

    @pytest.fixture
    def orchestrator(self):
        """Create an orchestrator instance."""
        with tempfile.TemporaryDirectory() as tmpdir:
            yield Orchestrator(tmpdir)

    def test_add_task_registers_with_phase(self, orchestrator):
        """Test that adding a task registers it with the phase."""
        task = OrchestratorTask(name="Test", phase=Phase.ENUM_UNCREDENTIALED)
        orchestrator.add_task(task)

        progress = orchestrator.get_phase_progress(Phase.ENUM_UNCREDENTIALED)
        assert progress["total"] == 1

    def test_get_tasks_by_phase(self, orchestrator):
        """Test getting tasks by phase."""
        orchestrator.add_task(OrchestratorTask(name="Task 1", phase=Phase.RECONNAISSANCE))
        orchestrator.add_task(OrchestratorTask(name="Task 2", phase=Phase.ENUM_UNCREDENTIALED))
        orchestrator.add_task(OrchestratorTask(name="Task 3", phase=Phase.ENUM_UNCREDENTIALED))

        enum_tasks = orchestrator.get_tasks_by_phase(Phase.ENUM_UNCREDENTIALED)
        assert len(enum_tasks) == 2

        recon_tasks = orchestrator.get_tasks_by_phase(Phase.RECONNAISSANCE)
        assert len(recon_tasks) == 1

    def test_get_current_phase_tasks(self, orchestrator):
        """Test getting tasks for current phase."""
        orchestrator.context.current_phase = Phase.ENUM_UNCREDENTIALED
        orchestrator.add_task(OrchestratorTask(name="Task 1", phase=Phase.ENUM_UNCREDENTIALED))
        orchestrator.add_task(OrchestratorTask(name="Task 2", phase=Phase.RECONNAISSANCE))

        current_tasks = orchestrator.get_current_phase_tasks()
        assert len(current_tasks) == 1
        assert current_tasks[0].phase == Phase.ENUM_UNCREDENTIALED

    def test_can_advance_phase(self, orchestrator):
        """Test checking if phase can be advanced."""
        orchestrator.context.current_phase = Phase.ENUM_UNCREDENTIALED
        task = OrchestratorTask(
            name="Test",
            phase=Phase.ENUM_UNCREDENTIALED,
            status=TaskStatus.COMPLETED
        )
        orchestrator.task_queue.append(task)
        orchestrator.context.register_phase_task(Phase.ENUM_UNCREDENTIALED, task.id)
        orchestrator.context.mark_phase_task_completed(Phase.ENUM_UNCREDENTIALED)

        assert orchestrator.can_advance_phase() is True

    def test_get_progress_includes_phase_progress(self, orchestrator):
        """Test that get_progress includes phase progress."""
        # Set current phase to ENUM_UNCREDENTIALED so task is registered to that phase
        orchestrator.context.current_phase = Phase.ENUM_UNCREDENTIALED
        orchestrator.add_task(OrchestratorTask(name="Test", phase=Phase.ENUM_UNCREDENTIALED))

        progress = orchestrator.get_progress()
        assert "phase_progress" in progress
        # Phase progress should show 1 task for current phase
        assert progress["phase_progress"]["total"] == 1


class TestOrchestratorPhaseBasedExecution:
    """Tests for phase-based execution flow."""

    @pytest.fixture
    def orchestrator(self):
        """Create an orchestrator instance."""
        with tempfile.TemporaryDirectory() as tmpdir:
            yield Orchestrator(tmpdir)

    @pytest.mark.asyncio
    async def test_tasks_execute_in_phase_order(self, orchestrator):
        """Test that tasks execute in phase order."""
        execution_order = []

        def track_handler(name):
            async def handler():
                execution_order.append(name)
                return "done"
            return handler

        # Start in RECONNAISSANCE phase
        orchestrator.context.current_phase = Phase.RECONNAISSANCE

        # Add tasks to RECONNAISSANCE phase
        orchestrator.add_task(OrchestratorTask(
            name="Recon Task",
            phase=Phase.RECONNAISSANCE,
            handler=track_handler("Recon Task")
        ))

        # Add tasks to ENUM_UNCREDENTIALED phase
        orchestrator.add_task(OrchestratorTask(
            name="Enum Task",
            phase=Phase.ENUM_UNCREDENTIALED,
            handler=track_handler("Enum Task")
        ))

        # Run orchestrator - should execute Recon Task first, then advance phase
        results = await orchestrator.run()

        # Recon task should execute first
        assert execution_order[0] == "Recon Task"

    @pytest.mark.asyncio
    async def test_all_phase_tasks_execute_before_transition(self, orchestrator):
        """Test that all tasks in a phase execute before phase transition."""
        execution_log = []

        def track_handler(name, phase):
            async def handler():
                execution_log.append((name, phase))
                return "done"
            return handler

        # Start in RECONNAISSANCE phase
        orchestrator.context.current_phase = Phase.RECONNAISSANCE

        # Add multiple tasks to RECONNAISSANCE phase
        orchestrator.add_task(OrchestratorTask(
            name="Recon 1",
            phase=Phase.RECONNAISSANCE,
            handler=track_handler("Recon 1", "reconnaissance")
        ))
        orchestrator.add_task(OrchestratorTask(
            name="Recon 2",
            phase=Phase.RECONNAISSANCE,
            handler=track_handler("Recon 2", "reconnaissance")
        ))

        # Add task to ENUM_UNCREDENTIALED phase
        orchestrator.add_task(OrchestratorTask(
            name="Enum 1",
            phase=Phase.ENUM_UNCREDENTIALED,
            handler=track_handler("Enum 1", "enum_uncredentialed")
        ))

        # Run orchestrator
        results = await orchestrator.run()

        # All recon tasks should complete before any enum task
        recon_tasks_done = [
            i for i, (name, phase) in enumerate(execution_log)
            if phase == "reconnaissance"
        ]
        enum_tasks_done = [
            i for i, (name, phase) in enumerate(execution_log)
            if phase == "enum_uncredentialed"
        ]

        if recon_tasks_done and enum_tasks_done:
            assert max(recon_tasks_done) < min(enum_tasks_done)

    @pytest.mark.asyncio
    async def test_failure_stops_phase_transition(self, orchestrator):
        """Test that failure in phase stops execution."""
        # Start in ENUM_UNCREDENTIALED phase
        orchestrator.context.current_phase = Phase.ENUM_UNCREDENTIALED

        # Add a task that will fail
        orchestrator.add_task(OrchestratorTask(
            name="Failing Task",
            phase=Phase.ENUM_UNCREDENTIALED,
            command="nonexistent_command_xyz",
            max_retries=0
        ))

        # Run orchestrator
        results = await orchestrator.run()

        # Should have failures
        assert results["failed"] > 0

        # Should be in ERROR state
        assert orchestrator.state == OrchestratorState.ERROR

    @pytest.mark.asyncio
    async def test_phase_updated_in_context(self, orchestrator):
        """Test that phase is updated in context after transition."""
        # Start in RECONNAISSANCE phase
        orchestrator.context.current_phase = Phase.RECONNAISSANCE

        # Add a task to RECONNAISSANCE phase
        orchestrator.add_task(OrchestratorTask(
            name="Recon Task",
            phase=Phase.RECONNAISSANCE,
            command="echo",
            args=["test"]
        ))

        # Run orchestrator
        results = await orchestrator.run()

        # After completion, phase should have advanced
        assert orchestrator.context.current_phase == Phase.ENUM_UNCREDENTIALED

    @pytest.mark.asyncio
    async def test_phase_progress_in_results(self, orchestrator):
        """Test that phase progress is included in run results."""
        # Start in RECONNAISSANCE phase
        orchestrator.context.current_phase = Phase.RECONNAISSANCE

        # Add a task
        orchestrator.add_task(OrchestratorTask(
            name="Recon Task",
            phase=Phase.RECONNAISSANCE,
            command="echo",
            args=["test"]
        ))

        # Run orchestrator
        results = await orchestrator.run()

        # Results should include phase_progress
        assert "phase_progress" in results


class TestEnumUncredentialedPhase:
    """Tests specifically for the ENUM_UNCREDENTIALED phase (MVP)."""

    @pytest.fixture
    def orchestrator(self):
        """Create an orchestrator instance starting in ENUM_UNCREDENTIALED."""
        with tempfile.TemporaryDirectory() as tmpdir:
            context = EngagementContext(current_phase=Phase.ENUM_UNCREDENTIALED)
            yield Orchestrator(tmpdir, context=context)

    @pytest.mark.asyncio
    async def test_enum_uncredentialed_tasks_execute(self, orchestrator):
        """Test that tasks in ENUM_UNCREDENTIALED phase execute."""
        # Add tasks to enum_uncredentialed phase
        orchestrator.add_task(OrchestratorTask(
            name="Nmap Scan",
            phase=Phase.ENUM_UNCREDENTIALED,
            command="echo",
            args=["nmap scan"]
        ))
        orchestrator.add_task(OrchestratorTask(
            name="SMB Enum",
            phase=Phase.ENUM_UNCREDENTIALED,
            command="echo",
            args=["smb enum"]
        ))

        # Run orchestrator
        results = await orchestrator.run()

        # All tasks should complete
        assert results["completed"] == 2
        assert results["failed"] == 0

    @pytest.mark.asyncio
    async def test_enum_uncredentialed_phase_transition_after_complete(self, orchestrator):
        """Test phase transitions after ENUM_UNCREDENTIALED completes."""
        # Add task to enum_uncredentialed phase
        orchestrator.add_task(OrchestratorTask(
            name="Enum Task",
            phase=Phase.ENUM_UNCREDENTIALED,
            command="echo",
            args=["test"]
        ))

        # Run orchestrator
        await orchestrator.run()

        # Phase should advance to ENUMERATION
        assert orchestrator.context.current_phase == Phase.ENUMERATION

    @pytest.mark.asyncio
    async def test_enum_uncredentialed_with_dependencies(self, orchestrator):
        """Test tasks with dependencies in ENUM_UNCREDENTIALED phase."""
        task1 = OrchestratorTask(
            name="First",
            phase=Phase.ENUM_UNCREDENTIALED,
            command="echo",
            args=["first"]
        )
        orchestrator.add_task(task1)

        task2 = OrchestratorTask(
            name="Second",
            phase=Phase.ENUM_UNCREDENTIALED,
            command="echo",
            args=["second"],
            dependencies=[task1.id]
        )
        orchestrator.add_task(task2)

        # Run orchestrator
        results = await orchestrator.run()

        # Both tasks should complete
        assert results["completed"] == 2

    @pytest.mark.asyncio
    async def test_enum_uncredentialed_failure_blocks_transition(self, orchestrator):
        """Test that failure in ENUM_UNCREDENTIALED blocks phase transition."""
        # Add a failing task
        orchestrator.add_task(OrchestratorTask(
            name="Failing Task",
            phase=Phase.ENUM_UNCREDENTIALED,
            command="nonexistent_command_xyz",
            max_retries=0
        ))

        # Run orchestrator
        await orchestrator.run()

        # Should stay in ENUM_UNCREDENTIALED phase (or ERROR state)
        assert (
            orchestrator.context.current_phase == Phase.ENUM_UNCREDENTIALED or
            orchestrator.state == OrchestratorState.ERROR
        )


class TestOrchestratorGetNextTaskPhaseFiltering:
    """Tests for _get_next_task phase filtering."""

    @pytest.fixture
    def orchestrator(self):
        """Create an orchestrator instance."""
        with tempfile.TemporaryDirectory() as tmpdir:
            yield Orchestrator(tmpdir)

    def test_get_next_task_only_returns_current_phase_tasks(self, orchestrator):
        """Test that _get_next_task only returns tasks for current phase."""
        orchestrator.context.current_phase = Phase.RECONNAISSANCE

        # Add task to different phase
        task = OrchestratorTask(
            name="Enum Task",
            phase=Phase.ENUM_UNCREDENTIALED,
            status=TaskStatus.PENDING
        )
        orchestrator.task_queue.append(task)

        # Should not return task from different phase
        next_task = orchestrator._get_next_task()
        assert next_task is None

    def test_get_next_task_returns_current_phase_task(self, orchestrator):
        """Test that _get_next_task returns tasks for current phase."""
        orchestrator.context.current_phase = Phase.RECONNAISSANCE

        # Add task to current phase
        task = OrchestratorTask(
            name="Recon Task",
            phase=Phase.RECONNAISSANCE,
            status=TaskStatus.PENDING
        )
        orchestrator.task_queue.append(task)

        # Should return task from current phase
        next_task = orchestrator._get_next_task()
        assert next_task is not None
        assert next_task.name == "Recon Task"


class TestPhaseTransitionAfterCompletion:
    """Tests for phase transition behavior after phase completion."""

    @pytest.fixture
    def orchestrator(self):
        """Create an orchestrator instance."""
        with tempfile.TemporaryDirectory() as tmpdir:
            yield Orchestrator(tmpdir)

    @pytest.mark.asyncio
    async def test_phase_transitions_through_all_phases(self, orchestrator):
        """Test that orchestrator transitions through phases."""
        # Start in RECONNAISSANCE
        orchestrator.context.current_phase = Phase.RECONNAISSANCE

        # Add a task to RECONNAISSANCE
        orchestrator.add_task(OrchestratorTask(
            name="Recon",
            phase=Phase.RECONNAISSANCE,
            command="echo",
            args=["recon"]
        ))

        # Run until completion
        await orchestrator.run()

        # Should have transitioned to next phase
        assert orchestrator.context.current_phase == Phase.ENUM_UNCREDENTIALED
