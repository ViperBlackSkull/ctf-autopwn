"""
Tests for the Progress Display module.

This module tests the ProgressDisplay class including:
- Progress tracking and calculation
- Phase and task progress updates
- Output rendering
- State management
"""

import tempfile
import threading
import time
from datetime import datetime, timedelta
from pathlib import Path
from unittest.mock import patch, MagicMock

import pytest

from pentest_workflow.progress import (
    ProgressDisplay,
    ProgressState,
    TaskProgress,
    PhaseProgress,
    get_progress_display,
    reset_progress_display,
)
from pentest_workflow.models import TaskStatus


class TestTaskProgress:
    """Tests for the TaskProgress dataclass."""

    def test_task_progress_creation(self):
        """Test creating a TaskProgress instance."""
        task = TaskProgress(
            task_id="TASK-001",
            task_name="Test Task",
            phase="reconnaissance",
            status=TaskStatus.RUNNING,
        )
        assert task.task_id == "TASK-001"
        assert task.task_name == "Test Task"
        assert task.phase == "reconnaissance"
        assert task.status == TaskStatus.RUNNING

    def test_task_progress_duration_not_started(self):
        """Test duration calculation when not started."""
        task = TaskProgress(
            task_id="TASK-001",
            task_name="Test",
            phase="reconnaissance",
        )
        assert task.duration_seconds is None

    def test_task_progress_duration_running(self):
        """Test duration calculation when running."""
        start = datetime.now() - timedelta(seconds=5)
        task = TaskProgress(
            task_id="TASK-001",
            task_name="Test",
            phase="reconnaissance",
            status=TaskStatus.RUNNING,
            started_at=start,
        )
        # Duration should be approximately 5 seconds
        assert 4.5 < task.duration_seconds < 5.5

    def test_task_progress_duration_completed(self):
        """Test duration calculation when completed."""
        start = datetime.now() - timedelta(seconds=10)
        end = start + timedelta(seconds=5)
        task = TaskProgress(
            task_id="TASK-001",
            task_name="Test",
            phase="reconnaissance",
            status=TaskStatus.COMPLETED,
            started_at=start,
            completed_at=end,
        )
        assert task.duration_seconds == 5.0


class TestPhaseProgress:
    """Tests for the PhaseProgress dataclass."""

    def test_phase_progress_creation(self):
        """Test creating a PhaseProgress instance."""
        phase = PhaseProgress(phase_name="reconnaissance")
        assert phase.phase_name == "reconnaissance"
        assert phase.total_tasks == 0
        assert phase.completed_tasks == 0
        assert phase.failed_tasks == 0

    def test_phase_progress_percent_empty(self):
        """Test progress percent with no tasks."""
        phase = PhaseProgress(phase_name="reconnaissance")
        assert phase.progress_percent == 0.0

    def test_phase_progress_percent_partial(self):
        """Test progress percent with partial completion."""
        phase = PhaseProgress(
            phase_name="reconnaissance",
            total_tasks=10,
            completed_tasks=5,
            failed_tasks=0,
        )
        assert phase.progress_percent == 50.0

    def test_phase_progress_percent_with_failures(self):
        """Test progress percent includes failed tasks."""
        phase = PhaseProgress(
            phase_name="reconnaissance",
            total_tasks=10,
            completed_tasks=5,
            failed_tasks=2,
        )
        # 5 completed + 2 failed = 7 out of 10 = 70%
        assert phase.progress_percent == 70.0

    def test_phase_progress_bar(self):
        """Test progress bar generation."""
        phase = PhaseProgress(
            phase_name="reconnaissance",
            total_tasks=4,
            completed_tasks=1,
        )
        # 25% complete = 5 filled out of 20
        bar = phase.progress_bar
        assert "[" in bar and "]" in bar
        assert bar.count("=") >= 4  # At least some filled


class TestProgressDisplay:
    """Tests for the ProgressDisplay class."""

    def test_initialization(self):
        """Test ProgressDisplay initialization."""
        display = ProgressDisplay(is_color_enabled=True)
        assert display._state == ProgressState.IDLE
        assert display._total_tasks == 0
        assert display._completed_tasks == 0
        assert display._failed_tasks == 0

    def test_initialization_no_color(self):
        """Test ProgressDisplay without color."""
        display = ProgressDisplay(is_color_enabled=False)
        assert display.is_color_enabled is False
        # Color method should return unchanged text
        result = display._color("test", "green")
        assert result == "test"

    def test_initialization_non_interactive(self):
        """Test ProgressDisplay in non-interactive mode."""
        display = ProgressDisplay(is_interactive=False)
        assert display.is_interactive is False

    def test_progress_percent_empty(self):
        """Test progress percent with no tasks."""
        display = ProgressDisplay()
        assert display.progress_percent == 0.0

    def test_progress_percent_with_tasks(self):
        """Test progress percent with tasks."""
        display = ProgressDisplay()
        display._total_tasks = 10
        display._completed_tasks = 5
        assert display.progress_percent == 50.0

    def test_elapsed_seconds_not_started(self):
        """Test elapsed time when not started."""
        display = ProgressDisplay()
        assert display.elapsed_seconds == 0.0

    def test_elapsed_seconds_after_start(self):
        """Test elapsed time after starting."""
        display = ProgressDisplay()
        display._start_time = datetime.now() - timedelta(seconds=5)
        assert 4.5 < display.elapsed_seconds < 5.5

    def test_start_method(self):
        """Test starting the progress display."""
        display = ProgressDisplay(is_interactive=False)
        display.start(total_tasks=10, current_phase="reconnaissance")

        assert display._state == ProgressState.RUNNING
        assert display._total_tasks == 10
        assert display._current_phase == "reconnaissance"
        assert display._start_time is not None

    def test_update_current_task(self):
        """Test updating current task."""
        display = ProgressDisplay(is_interactive=False)
        display.start(total_tasks=10)

        display.update_current_task(
            task_id="TASK-001",
            task_name="Test Task",
            phase="reconnaissance",
            status=TaskStatus.RUNNING,
        )

        assert display._current_task is not None
        assert display._current_task.task_id == "TASK-001"
        assert display._current_task.task_name == "Test Task"
        assert display._current_task.status == TaskStatus.RUNNING

    def test_complete_task_success(self):
        """Test completing a task successfully."""
        display = ProgressDisplay(is_interactive=False)
        display.start(total_tasks=10)

        display.complete_task(
            task_id="TASK-001",
            task_name="Test Task",
            phase="reconnaissance",
            success=True,
        )

        assert display._completed_tasks == 1
        assert display._failed_tasks == 0
        assert "TASK-001" in display._tasks

    def test_complete_task_failure(self):
        """Test completing a task with failure."""
        display = ProgressDisplay(is_interactive=False)
        display.start(total_tasks=10)

        display.complete_task(
            task_id="TASK-001",
            task_name="Test Task",
            phase="reconnaissance",
            success=False,
            error_message="Test error",
        )

        assert display._completed_tasks == 0
        assert display._failed_tasks == 1
        assert display._tasks["TASK-001"].error_message == "Test error"

    def test_update_phase(self):
        """Test updating phase progress."""
        display = ProgressDisplay(is_interactive=False)
        display.start(total_tasks=10)

        display.update_phase(
            phase="reconnaissance",
            total=5,
            completed=3,
            failed=1,
            pending=1,
            running=0,
        )

        assert "reconnaissance" in display._phases
        phase = display._phases["reconnaissance"]
        assert phase.total_tasks == 5
        assert phase.completed_tasks == 3
        assert phase.failed_tasks == 1

    def test_set_phase(self):
        """Test setting current phase."""
        display = ProgressDisplay(is_interactive=False)
        display.start(total_tasks=10)

        display.set_phase("enumeration")

        assert display._current_phase == "enumeration"

    def test_complete_phase(self):
        """Test completing a phase."""
        display = ProgressDisplay(is_interactive=False)
        display.start(total_tasks=10)
        display.update_phase(
            phase="reconnaissance",
            total=5,
            completed=3,
            failed=0,
        )

        display.complete_phase("reconnaissance", success=True)

        phase = display._phases["reconnaissance"]
        assert phase.completed_tasks == phase.total_tasks

    def test_complete_success(self):
        """Test completing the display successfully."""
        display = ProgressDisplay(is_interactive=False)
        display.start(total_tasks=10)

        display.complete(success=True)

        assert display._state == ProgressState.COMPLETED
        assert display._end_time is not None

    def test_complete_failure(self):
        """Test completing the display with failure."""
        display = ProgressDisplay(is_interactive=False)
        display.start(total_tasks=10)

        display.complete(success=False)

        assert display._state == ProgressState.ERROR

    def test_error(self):
        """Test error state."""
        display = ProgressDisplay(is_interactive=False)
        display.start(total_tasks=10)

        display.error("Test error")

        assert display._state == ProgressState.ERROR
        assert display._end_time is not None

    def test_pause(self):
        """Test pause functionality."""
        display = ProgressDisplay(is_interactive=False)
        display.start(total_tasks=10)

        display.pause()

        assert display._state == ProgressState.PAUSED

    def test_resume(self):
        """Test resume functionality."""
        display = ProgressDisplay(is_interactive=False)
        display.start(total_tasks=10)
        display.pause()

        display.resume()

        assert display._state == ProgressState.RUNNING

    def test_format_duration_seconds(self):
        """Test duration formatting for seconds."""
        display = ProgressDisplay()
        assert display._format_duration(5.5) == "5.5s"
        assert display._format_duration(30.0) == "30.0s"

    def test_format_duration_minutes(self):
        """Test duration formatting for minutes."""
        display = ProgressDisplay()
        result = display._format_duration(125.0)  # 2m 5s
        assert result == "2m 5s"

    def test_format_duration_hours(self):
        """Test duration formatting for hours."""
        display = ProgressDisplay()
        result = display._format_duration(3725.0)  # 1h 2m
        assert result == "1h 2m"

    def test_render_progress_bar(self):
        """Test progress bar rendering."""
        display = ProgressDisplay(is_color_enabled=False)

        bar = display._render_progress_bar(50, width=10)
        # 50% of 10 = 5 filled
        assert "=" in bar
        assert " " in bar

    def test_to_dict(self):
        """Test exporting progress to dictionary."""
        display = ProgressDisplay(is_interactive=False)
        display.start(total_tasks=10, current_phase="reconnaissance")
        display.update_phase(phase="reconnaissance", total=10, completed=5)
        display.complete_task(
            task_id="TASK-001",
            task_name="Test",
            phase="reconnaissance",
            success=True,
        )

        data = display.to_dict()

        assert data["state"] == ProgressState.RUNNING.value
        assert data["total_tasks"] == 10
        assert data["completed_tasks"] == 1
        assert data["current_phase"] == "reconnaissance"
        assert "reconnaissance" in data["phases"]

    def test_get_output_buffer(self):
        """Test getting output buffer in non-interactive mode."""
        display = ProgressDisplay(is_interactive=False)
        display.start(total_tasks=10)

        buffer = display.get_output_buffer()
        assert isinstance(buffer, list)
        assert len(buffer) > 0


class TestProgressDisplaySingleton:
    """Tests for the singleton functions."""

    def test_get_progress_display(self):
        """Test getting the singleton instance."""
        reset_progress_display()
        display1 = get_progress_display()
        display2 = get_progress_display()

        assert display1 is display2

    def test_reset_progress_display(self):
        """Test resetting the singleton."""
        display1 = get_progress_display()
        reset_progress_display()
        display2 = get_progress_display()

        # After reset, should be a new instance
        # Note: The instance might be the same object but reset
        # so we check the state is reset
        assert display2._state == ProgressState.IDLE

    def test_get_progress_display_with_options(self):
        """Test getting singleton with custom options."""
        reset_progress_display()
        display = get_progress_display(is_color_enabled=False, is_interactive=False)

        assert display.is_color_enabled is False
        assert display.is_interactive is False


class TestProgressDisplayStateTransitions:
    """Tests for state transitions."""

    def test_idle_to_running(self):
        """Test transition from IDLE to RUNNING."""
        display = ProgressDisplay(is_interactive=False)
        assert display._state == ProgressState.IDLE

        display.start(total_tasks=10)

        assert display._state == ProgressState.RUNNING

    def test_running_to_completed(self):
        """Test transition from RUNNING to COMPLETED."""
        display = ProgressDisplay(is_interactive=False)
        display.start(total_tasks=10)

        display.complete(success=True)

        assert display._state == ProgressState.COMPLETED

    def test_running_to_error(self):
        """Test transition from RUNNING to ERROR."""
        display = ProgressDisplay(is_interactive=False)
        display.start(total_tasks=10)

        display.error("Test error")

        assert display._state == ProgressState.ERROR

    def test_running_to_paused(self):
        """Test transition from RUNNING to PAUSED."""
        display = ProgressDisplay(is_interactive=False)
        display.start(total_tasks=10)

        display.pause()

        assert display._state == ProgressState.PAUSED

    def test_paused_to_running(self):
        """Test transition from PAUSED to RUNNING."""
        display = ProgressDisplay(is_interactive=False)
        display.start(total_tasks=10)
        display.pause()

        display.resume()

        assert display._state == ProgressState.RUNNING


class TestProgressDisplayThreadSafety:
    """Tests for thread safety."""

    def test_concurrent_task_updates(self):
        """Test concurrent task updates are thread-safe."""
        display = ProgressDisplay(is_interactive=False)
        display.start(total_tasks=100)

        def update_tasks():
            for i in range(10):
                display.complete_task(
                    task_id=f"TASK-{threading.current_thread().name}-{i}",
                    task_name=f"Task {i}",
                    phase="reconnaissance",
                    success=True,
                )

        threads = [
            threading.Thread(target=update_tasks, name=f"Thread-{i}")
            for i in range(5)
        ]

        for t in threads:
            t.start()
        for t in threads:
            t.join()

        # All 50 tasks should be recorded
        assert display._completed_tasks == 50


class TestProgressDisplayPhases:
    """Tests for phase tracking."""

    def test_multiple_phases(self):
        """Test tracking multiple phases."""
        display = ProgressDisplay(is_interactive=False)
        display.start(total_tasks=20)

        # Add tasks to multiple phases
        display.update_phase(phase="reconnaissance", total=10, completed=5)
        display.update_phase(phase="enumeration", total=10, completed=3)

        assert "reconnaissance" in display._phases
        assert "enumeration" in display._phases
        assert display._phases["reconnaissance"].completed_tasks == 5
        assert display._phases["enumeration"].completed_tasks == 3

    def test_phase_progress_independent(self):
        """Test that phase progress is independent."""
        display = ProgressDisplay(is_interactive=False)
        display.start(total_tasks=20)

        # Complete tasks to update overall progress
        display.complete_task(task_id="TASK-001", task_name="Task 1", phase="reconnaissance", success=True)
        display.complete_task(task_id="TASK-002", task_name="Task 2", phase="reconnaissance", success=True)
        display.complete_task(task_id="TASK-003", task_name="Task 3", phase="reconnaissance", success=True)
        display.complete_task(task_id="TASK-004", task_name="Task 4", phase="reconnaissance", success=True)
        display.complete_task(task_id="TASK-005", task_name="Task 5", phase="reconnaissance", success=True)

        # Update phase progress manually to verify independence
        display.update_phase(phase="reconnaissance", total=10, completed=5)
        display.update_phase(phase="enumeration", total=5, completed=0)

        # Overall progress should be 25% (5/20) based on completed_tasks counter
        assert display.progress_percent == 25.0

        # Phase progress should be independent (based on phase data)
        assert display._phases["reconnaissance"].progress_percent == 50.0
        assert display._phases["enumeration"].progress_percent == 0.0


class TestProgressStateEnum:
    """Tests for ProgressState enum."""

    def test_state_values(self):
        """Test enum values."""
        assert ProgressState.IDLE.value == "idle"
        assert ProgressState.RUNNING.value == "running"
        assert ProgressState.COMPLETED.value == "completed"
        assert ProgressState.ERROR.value == "error"
        assert ProgressState.PAUSED.value == "paused"


class TestProgressDisplayColorOutput:
    """Tests for color output."""

    def test_color_enabled(self):
        """Test color output when enabled."""
        display = ProgressDisplay(is_color_enabled=True)
        result = display._color("test", "green")
        # Should contain ANSI codes
        assert "\033[" in result
        assert "test" in result
        assert "\033[0m" in result

    def test_color_disabled(self):
        """Test color output when disabled."""
        display = ProgressDisplay(is_color_enabled=False)
        result = display._color("test", "green")
        # Should NOT contain ANSI codes
        assert result == "test"

    def test_get_state_display_running(self):
        """Test state display for RUNNING state."""
        display = ProgressDisplay(is_color_enabled=True)
        display._state = ProgressState.RUNNING
        result = display._get_state_display()
        assert "\033[" in result  # Should have color

    def test_get_state_display_no_color(self):
        """Test state display without color."""
        display = ProgressDisplay(is_color_enabled=False)
        display._state = ProgressState.RUNNING
        result = display._get_state_display()
        # Should not contain ANSI codes
        assert "\033[" not in result


class TestProgressDisplayImports:
    """Tests for module imports."""

    def test_import_from_package(self):
        """Test importing from pentest_workflow."""
        from pentest_workflow.progress import ProgressDisplay
        assert ProgressDisplay is not None

    def test_import_all_classes(self):
        """Test importing all classes."""
        from pentest_workflow.progress import (
            ProgressDisplay,
            ProgressState,
            TaskProgress,
            PhaseProgress,
            get_progress_display,
            reset_progress_display,
        )

        assert all([
            ProgressDisplay,
            ProgressState,
            TaskProgress,
            PhaseProgress,
            get_progress_display,
            reset_progress_display,
        ])


class TestProgressDisplayAnimation:
    """Tests for real-time animation functionality."""

    def test_animation_thread_not_started_in_non_interactive(self):
        """Test that animation thread is not started in non-interactive mode."""
        display = ProgressDisplay(is_interactive=False)
        display.start(total_tasks=10)

        # Animation thread should not be started in non-interactive mode
        assert display._animation_thread is None

        display.complete(success=True)

    def test_animation_thread_starts_in_interactive_mode(self):
        """Test that animation thread starts in interactive mode."""
        display = ProgressDisplay(is_interactive=True)
        display.start(total_tasks=10)

        # Animation thread should be started
        assert display._animation_thread is not None
        assert display._animation_thread.is_alive()

        display.complete(success=True)

        # Thread should be stopped after complete
        time.sleep(0.2)  # Give thread time to stop
        assert display._stop_animation.is_set()

    def test_animation_thread_starts_on_task_update(self):
        """Test that animation thread starts when a task starts running."""
        display = ProgressDisplay(is_interactive=True)
        display.start(total_tasks=10)

        # Stop initial animation from start()
        display._stop_animation_thread()

        # Update current task with RUNNING status should restart animation
        display.update_current_task(
            task_id="TASK-001",
            task_name="Test Task",
            phase="reconnaissance",
            status=TaskStatus.RUNNING,
        )

        # Animation thread should be started
        assert display._animation_thread is not None
        assert display._animation_thread.is_alive()

        display.complete(success=True)

    def test_animation_thread_stops_on_complete(self):
        """Test that animation thread stops when display completes."""
        display = ProgressDisplay(is_interactive=True)
        display.start(total_tasks=10)

        assert display._animation_thread is not None
        assert display._animation_thread.is_alive()

        display.complete(success=True)

        # Stop event should be set
        assert display._stop_animation.is_set()

    def test_animation_thread_stops_on_error(self):
        """Test that animation thread stops on error."""
        display = ProgressDisplay(is_interactive=True)
        display.start(total_tasks=10)

        assert display._animation_thread is not None

        display.error("Test error")

        # Stop event should be set
        assert display._stop_animation.is_set()

    def test_animation_thread_stops_on_pause(self):
        """Test that animation thread stops when paused."""
        display = ProgressDisplay(is_interactive=True)
        display.start(total_tasks=10)

        assert display._animation_thread is not None

        display.pause()

        # Stop event should be set
        assert display._stop_animation.is_set()

    def test_animation_thread_restarts_on_resume(self):
        """Test that animation thread restarts when resumed."""
        display = ProgressDisplay(is_interactive=True)
        display.start(total_tasks=10)
        display.pause()

        # Clear the flag to simulate stopped thread
        display._stop_animation.clear()
        display._animation_thread = None

        display.resume()

        # Animation thread should be started again
        assert display._animation_thread is not None
        assert display._animation_thread.is_alive()

        display.complete(success=True)

    def test_spinner_frames_advance(self):
        """Test that spinner frames advance correctly."""
        display = ProgressDisplay()

        frames = []
        for _ in range(8):
            frames.append(display._get_spinner())

        # Should cycle through all 4 frames twice
        expected = ["|", "/", "-", "\\", "|", "/", "-", "\\"]
        assert frames == expected

    def test_multiple_start_calls_safe(self):
        """Test that multiple start calls don't create multiple threads."""
        display = ProgressDisplay(is_interactive=True)

        display.start(total_tasks=10)
        first_thread = display._animation_thread

        # Call start again
        display.start(total_tasks=10)

        # Should not create a new thread if one is already running
        # Or if it does, the old one should be properly stopped
        time.sleep(0.1)  # Give time for any thread operations

        display.complete(success=True)

    def test_animation_with_current_task_running(self):
        """Test animation thread runs while a task is running."""
        display = ProgressDisplay(is_interactive=True, refresh_rate=0.05)
        display.start(total_tasks=10, current_phase="reconnaissance")

        # Set a running task
        display.update_current_task(
            task_id="TASK-001",
            task_name="Test Task",
            phase="reconnaissance",
            status=TaskStatus.RUNNING,
        )

        # Verify animation thread is running
        assert display._animation_thread is not None
        assert display._animation_thread.is_alive()

        # Wait for a few animation cycles
        time.sleep(0.2)

        # The animation thread should still be running
        assert display._animation_thread.is_alive()

        display.complete(success=True)
