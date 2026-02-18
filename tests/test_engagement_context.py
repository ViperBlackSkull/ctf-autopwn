"""
Comprehensive tests for EngagementContext dataclass.

This module tests the EngagementContext dataclass including:
- Instantiation and default values
- Phase transitions and state machine rules
- Adding findings, tasks, and hosts
- Progress and current task tracking
- Thread-safety operations
- Configuration handling
"""

import pytest
from datetime import datetime
from unittest.mock import patch
import time
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed

from pentest_workflow.engagement_context import (
    EngagementContext,
    Phase,
    Configuration,
    VALID_PHASE_TRANSITIONS,
)


class TestPhaseEnum:
    """Tests for the Phase enum."""

    def test_phase_values(self):
        """Test that Phase enum has all expected values."""
        assert Phase.RECONNAISSANCE.value == "reconnaissance"
        assert Phase.ENUM_UNCREDENTIALED.value == "enum_uncredentialed"
        assert Phase.ENUMERATION.value == "enumeration"
        assert Phase.VULNERABILITY_ANALYSIS.value == "vulnerability_analysis"
        assert Phase.EXPLOITATION.value == "exploitation"
        assert Phase.POST_EXPLOITATION.value == "post_exploitation"
        assert Phase.REPORTING.value == "reporting"

    def test_phase_count(self):
        """Test that there are exactly 7 phases."""
        assert len(Phase) == 7


class TestConfiguration:
    """Tests for the Configuration model."""

    def test_default_configuration(self):
        """Test default configuration values."""
        config = Configuration()
        assert config.name == "Default Engagement"
        assert config.output_dir == "./output"
        assert config.evidence_dir == "./evidence"
        assert config.max_concurrent_tasks == 5
        assert config.timeout_seconds == 3600
        assert config.auto_validate_findings is True
        assert config.verbose is False
        assert config.custom_settings == {}

    def test_custom_configuration(self):
        """Test creating a configuration with custom values."""
        config = Configuration(
            name="Test Engagement",
            output_dir="/tmp/test",
            max_concurrent_tasks=10,
            verbose=True,
            custom_settings={"key": "value"},
        )
        assert config.name == "Test Engagement"
        assert config.output_dir == "/tmp/test"
        assert config.max_concurrent_tasks == 10
        assert config.verbose is True
        assert config.custom_settings == {"key": "value"}


class TestEngagementContextInstantiation:
    """Tests for EngagementContext instantiation."""

    def test_default_instantiation(self):
        """Test that EngagementContext instantiates with default values."""
        context = EngagementContext()
        assert context.current_phase == Phase.RECONNAISSANCE
        assert context.current_task is None
        assert context.progress == ""
        assert context.findings == []
        assert context.tasks == []
        assert context.hosts == []
        assert isinstance(context.configuration, Configuration)
        assert isinstance(context.created_at, datetime)
        assert isinstance(context.updated_at, datetime)
        assert context.metadata == {}

    def test_instantiation_with_parameters(self):
        """Test instantiation with custom parameters."""
        config = Configuration(name="Custom Config")
        findings = [{"id": "FIND-001"}]
        tasks = [{"id": "TASK-001"}]
        hosts = ["192.168.1.1"]

        context = EngagementContext(
            current_phase=Phase.ENUMERATION,
            current_task="TASK-001",
            progress="2/5 tasks completed",
            findings=findings,
            tasks=tasks,
            hosts=hosts,
            configuration=config,
            metadata={"key": "value"},
        )

        assert context.current_phase == Phase.ENUMERATION
        assert context.current_task == "TASK-001"
        assert context.progress == "2/5 tasks completed"
        assert context.findings == findings
        assert context.tasks == tasks
        assert context.hosts == hosts
        assert context.configuration == config
        assert context.metadata == {"key": "value"}

    def test_is_dataclass(self):
        """Test that EngagementContext is a dataclass."""
        from dataclasses import is_dataclass

        assert is_dataclass(EngagementContext)
        assert is_dataclass(EngagementContext())


class TestPhaseTransitions:
    """Tests for phase transitions and state machine rules."""

    def test_initial_phase_is_reconnaissance(self):
        """Test that initial phase defaults to reconnaissance."""
        context = EngagementContext()
        assert context.current_phase == Phase.RECONNAISSANCE

    def test_valid_transition_reconnaissance_to_enum_uncredentialed(self):
        """Test valid transition from reconnaissance to enum_uncredentialed."""
        context = EngagementContext()
        result = context.transition_to(Phase.ENUM_UNCREDENTIALED)
        assert result is True
        assert context.current_phase == Phase.ENUM_UNCREDENTIALED

    def test_valid_transition_enumeration_to_vulnerability_analysis(self):
        """Test valid transition from enumeration to vulnerability analysis."""
        context = EngagementContext(current_phase=Phase.ENUMERATION)
        result = context.transition_to(Phase.VULNERABILITY_ANALYSIS)
        assert result is True
        assert context.current_phase == Phase.VULNERABILITY_ANALYSIS

    def test_valid_transition_to_reporting_from_any_phase(self):
        """Test that reporting can be reached from any phase that allows it."""
        # Reporting can be reached from reconnaissance, enumeration,
        # vulnerability_analysis, exploitation, and post_exploitation
        for phase in [
            Phase.RECONNAISSANCE,
            Phase.ENUMERATION,
            Phase.VULNERABILITY_ANALYSIS,
            Phase.EXPLOITATION,
            Phase.POST_EXPLOITATION,
        ]:
            context = EngagementContext(current_phase=phase)
            if Phase.REPORTING in VALID_PHASE_TRANSITIONS[phase]:
                result = context.transition_to(Phase.REPORTING)
                assert result is True, f"Failed to transition from {phase} to REPORTING"

    def test_invalid_transition_skip_phases(self):
        """Test that skipping phases is not allowed."""
        context = EngagementContext()  # Starts at RECONNAISSANCE
        # Cannot skip directly to EXPLOITATION
        result = context.transition_to(Phase.EXPLOITATION)
        assert result is False
        assert context.current_phase == Phase.RECONNAISSANCE

    def test_invalid_transition_from_reporting(self):
        """Test that no transitions are valid from reporting phase."""
        context = EngagementContext(current_phase=Phase.REPORTING)
        for phase in Phase:
            if phase != Phase.REPORTING:
                result = context.transition_to(phase)
                assert result is False

    def test_transition_updates_timestamp(self):
        """Test that successful transitions update the timestamp."""
        context = EngagementContext()
        original_updated_at = context.updated_at

        # Small delay to ensure timestamp difference
        time.sleep(0.01)

        context.transition_to(Phase.ENUM_UNCREDENTIALED)
        assert context.updated_at > original_updated_at

    def test_transition_with_string_raises_error(self):
        """Test that passing a string instead of Phase raises ValueError."""
        context = EngagementContext()
        with pytest.raises(ValueError, match="must be a Phase enum value"):
            context.transition_to("enumeration")

    def test_can_transition_to_method(self):
        """Test the can_transition_to method."""
        context = EngagementContext()
        assert context.can_transition_to(Phase.ENUM_UNCREDENTIALED) is True
        assert context.can_transition_to(Phase.EXPLOITATION) is False

    def test_get_valid_transitions(self):
        """Test getting valid transitions from current phase."""
        context = EngagementContext()
        valid = context.get_valid_transitions()
        assert Phase.ENUM_UNCREDENTIALED in valid
        assert Phase.REPORTING in valid
        assert Phase.EXPLOITATION not in valid

    def test_full_workflow_transitions(self):
        """Test a complete workflow following proper phase transitions."""
        context = EngagementContext()

        # Recon -> Enum Uncredentialed
        assert context.transition_to(Phase.ENUM_UNCREDENTIALED) is True

        # Enum Uncredentialed -> Enum
        assert context.transition_to(Phase.ENUMERATION) is True

        # Enum -> Vuln Analysis
        assert context.transition_to(Phase.VULNERABILITY_ANALYSIS) is True

        # Vuln Analysis -> Exploitation
        assert context.transition_to(Phase.EXPLOITATION) is True

        # Exploitation -> Post Exploitation
        assert context.transition_to(Phase.POST_EXPLOITATION) is True

        # Post Exploitation -> Reporting
        assert context.transition_to(Phase.REPORTING) is True

    def test_backward_transitions(self):
        """Test that backward transitions work where allowed."""
        context = EngagementContext(current_phase=Phase.VULNERABILITY_ANALYSIS)

        # Can go back to enumeration
        result = context.transition_to(Phase.ENUMERATION)
        assert result is True

    def test_reporting_is_terminal(self):
        """Test that reporting phase has no valid outgoing transitions."""
        assert VALID_PHASE_TRANSITIONS[Phase.REPORTING] == []


class TestAddFinding:
    """Tests for adding findings to the context."""

    def test_add_finding_dict(self):
        """Test adding a finding as a dictionary."""
        context = EngagementContext()
        finding = {"id": "FIND-001", "title": "Test Finding"}

        context.add_finding(finding)

        assert len(context.findings) == 1
        assert context.findings[0] == finding

    def test_add_multiple_findings(self):
        """Test adding multiple findings."""
        context = EngagementContext()

        for i in range(3):
            context.add_finding({"id": f"FIND-{i:03d}"})

        assert len(context.findings) == 3

    def test_add_finding_updates_timestamp(self):
        """Test that adding a finding updates the timestamp."""
        context = EngagementContext()
        original_updated_at = context.updated_at

        time.sleep(0.01)
        context.add_finding({"id": "FIND-001"})

        assert context.updated_at > original_updated_at

    def test_get_finding_by_id_dict(self):
        """Test getting a finding by ID when findings are dictionaries."""
        context = EngagementContext()
        context.add_finding({"id": "FIND-001", "title": "Test"})
        context.add_finding({"id": "FIND-002", "title": "Test 2"})

        finding = context.get_finding_by_id("FIND-001")
        assert finding == {"id": "FIND-001", "title": "Test"}

    def test_get_finding_by_id_not_found(self):
        """Test getting a non-existent finding returns None."""
        context = EngagementContext()
        assert context.get_finding_by_id("NONEXISTENT") is None


class TestAddTask:
    """Tests for adding tasks to the context."""

    def test_add_task_dict(self):
        """Test adding a task as a dictionary."""
        context = EngagementContext()
        task = {"id": "TASK-001", "type": "port_scan"}

        context.add_task(task)

        assert len(context.tasks) == 1
        assert context.tasks[0] == task

    def test_add_multiple_tasks(self):
        """Test adding multiple tasks."""
        context = EngagementContext()

        for i in range(5):
            context.add_task({"id": f"TASK-{i:03d}"})

        assert len(context.tasks) == 5

    def test_add_task_updates_timestamp(self):
        """Test that adding a task updates the timestamp."""
        context = EngagementContext()
        original_updated_at = context.updated_at

        time.sleep(0.01)
        context.add_task({"id": "TASK-001"})

        assert context.updated_at > original_updated_at

    def test_get_task_by_id_dict(self):
        """Test getting a task by ID when tasks are dictionaries."""
        context = EngagementContext()
        context.add_task({"id": "TASK-001", "type": "scan"})
        context.add_task({"id": "TASK-002", "type": "enum"})

        task = context.get_task_by_id("TASK-001")
        assert task == {"id": "TASK-001", "type": "scan"}

    def test_get_task_by_id_not_found(self):
        """Test getting a non-existent task returns None."""
        context = EngagementContext()
        assert context.get_task_by_id("NONEXISTENT") is None


class TestAddHost:
    """Tests for adding hosts to the context."""

    def test_add_host(self):
        """Test adding a host."""
        context = EngagementContext()

        result = context.add_host("192.168.1.1")

        assert result is True
        assert "192.168.1.1" in context.hosts

    def test_add_duplicate_host(self):
        """Test that adding a duplicate host returns False."""
        context = EngagementContext()
        context.add_host("192.168.1.1")

        result = context.add_host("192.168.1.1")

        assert result is False
        assert len(context.hosts) == 1

    def test_add_multiple_hosts(self):
        """Test adding multiple hosts."""
        context = EngagementContext()

        hosts = ["192.168.1.1", "192.168.1.2", "192.168.1.3"]
        for host in hosts:
            context.add_host(host)

        assert len(context.hosts) == 3
        for host in hosts:
            assert host in context.hosts

    def test_add_host_updates_timestamp(self):
        """Test that adding a host updates the timestamp."""
        context = EngagementContext()
        original_updated_at = context.updated_at

        time.sleep(0.01)
        context.add_host("192.168.1.1")

        assert context.updated_at > original_updated_at

    def test_add_duplicate_host_does_not_update_timestamp(self):
        """Test that adding a duplicate host does not update timestamp."""
        context = EngagementContext()
        context.add_host("192.168.1.1")
        original_updated_at = context.updated_at

        time.sleep(0.01)
        context.add_host("192.168.1.1")

        assert context.updated_at == original_updated_at


class TestRemoveHost:
    """Tests for removing hosts from the context."""

    def test_remove_existing_host(self):
        """Test removing an existing host."""
        context = EngagementContext()
        context.add_host("192.168.1.1")

        result = context.remove_host("192.168.1.1")

        assert result is True
        assert "192.168.1.1" not in context.hosts

    def test_remove_nonexistent_host(self):
        """Test removing a non-existent host returns False."""
        context = EngagementContext()

        result = context.remove_host("192.168.1.1")

        assert result is False

    def test_remove_host_updates_timestamp(self):
        """Test that removing a host updates the timestamp."""
        context = EngagementContext()
        context.add_host("192.168.1.1")
        original_updated_at = context.updated_at

        time.sleep(0.01)
        context.remove_host("192.168.1.1")

        assert context.updated_at > original_updated_at


class TestClearMethods:
    """Tests for clearing findings and tasks."""

    def test_clear_findings(self):
        """Test clearing all findings."""
        context = EngagementContext()
        context.add_finding({"id": "FIND-001"})
        context.add_finding({"id": "FIND-002"})

        count = context.clear_findings()

        assert count == 2
        assert len(context.findings) == 0

    def test_clear_empty_findings(self):
        """Test clearing findings when there are none."""
        context = EngagementContext()

        count = context.clear_findings()

        assert count == 0

    def test_clear_tasks(self):
        """Test clearing all tasks."""
        context = EngagementContext()
        context.add_task({"id": "TASK-001"})
        context.add_task({"id": "TASK-002"})
        context.add_task({"id": "TASK-003"})

        count = context.clear_tasks()

        assert count == 3
        assert len(context.tasks) == 0

    def test_clear_updates_timestamp(self):
        """Test that clearing updates the timestamp."""
        context = EngagementContext()
        context.add_finding({"id": "FIND-001"})
        original_updated_at = context.updated_at

        time.sleep(0.01)
        context.clear_findings()

        assert context.updated_at > original_updated_at


class TestRepr:
    """Tests for string representation."""

    def test_repr_default_context(self):
        """Test string representation of default context."""
        context = EngagementContext()
        repr_str = repr(context)

        assert "EngagementContext" in repr_str
        assert "phase=reconnaissance" in repr_str
        assert "findings=0" in repr_str
        assert "tasks=0" in repr_str
        assert "hosts=0" in repr_str

    def test_repr_with_data(self):
        """Test string representation with data."""
        context = EngagementContext(current_phase=Phase.ENUMERATION)
        context.add_finding({"id": "FIND-001"})
        context.add_task({"id": "TASK-001"})
        context.add_host("192.168.1.1")

        repr_str = repr(context)

        assert "phase=enumeration" in repr_str
        assert "findings=1" in repr_str
        assert "tasks=1" in repr_str
        assert "hosts=1" in repr_str


class TestPhaseTransitionsMatrix:
    """Tests for the complete phase transition matrix."""

    def test_reconnaissance_valid_transitions(self):
        """Test valid transitions from reconnaissance."""
        valid = VALID_PHASE_TRANSITIONS[Phase.RECONNAISSANCE]
        assert Phase.ENUM_UNCREDENTIALED in valid
        assert Phase.REPORTING in valid
        assert len(valid) == 2

    def test_enum_uncredentialed_valid_transitions(self):
        """Test valid transitions from enum_uncredentialed."""
        valid = VALID_PHASE_TRANSITIONS[Phase.ENUM_UNCREDENTIALED]
        assert Phase.ENUMERATION in valid
        assert Phase.RECONNAISSANCE in valid
        assert Phase.REPORTING in valid
        assert len(valid) == 3

    def test_enumeration_valid_transitions(self):
        """Test valid transitions from enumeration."""
        valid = VALID_PHASE_TRANSITIONS[Phase.ENUMERATION]
        assert Phase.VULNERABILITY_ANALYSIS in valid
        assert Phase.RECONNAISSANCE in valid
        assert Phase.REPORTING in valid
        assert len(valid) == 3

    def test_vulnerability_analysis_valid_transitions(self):
        """Test valid transitions from vulnerability analysis."""
        valid = VALID_PHASE_TRANSITIONS[Phase.VULNERABILITY_ANALYSIS]
        assert Phase.EXPLOITATION in valid
        assert Phase.ENUMERATION in valid
        assert Phase.REPORTING in valid
        assert len(valid) == 3

    def test_exploitation_valid_transitions(self):
        """Test valid transitions from exploitation."""
        valid = VALID_PHASE_TRANSITIONS[Phase.EXPLOITATION]
        assert Phase.POST_EXPLOITATION in valid
        assert Phase.VULNERABILITY_ANALYSIS in valid
        assert Phase.REPORTING in valid
        assert len(valid) == 3

    def test_post_exploitation_valid_transitions(self):
        """Test valid transitions from post exploitation."""
        valid = VALID_PHASE_TRANSITIONS[Phase.POST_EXPLOITATION]
        assert Phase.EXPLOITATION in valid
        assert Phase.REPORTING in valid
        assert len(valid) == 2

    def test_reporting_valid_transitions(self):
        """Test that reporting has no valid transitions (terminal state)."""
        valid = VALID_PHASE_TRANSITIONS[Phase.REPORTING]
        assert len(valid) == 0


class TestAdvancePhase:
    """Tests for the advance_phase method."""

    def test_advance_from_reconnaissance(self):
        """Test advancing from reconnaissance to enum_uncredentialed."""
        context = EngagementContext()
        assert context.current_phase == Phase.RECONNAISSANCE

        result = context.advance_phase()

        assert result is True
        assert context.current_phase == Phase.ENUM_UNCREDENTIALED

    def test_advance_through_all_phases(self):
        """Test advancing through all phases in order."""
        context = EngagementContext()
        expected_phases = [
            Phase.ENUM_UNCREDENTIALED,
            Phase.ENUMERATION,
            Phase.VULNERABILITY_ANALYSIS,
            Phase.EXPLOITATION,
            Phase.POST_EXPLOITATION,
            Phase.REPORTING,
        ]

        for expected_phase in expected_phases:
            result = context.advance_phase()
            assert result is True
            assert context.current_phase == expected_phase

    def test_advance_from_reporting_returns_false(self):
        """Test that advancing from reporting returns False (terminal phase)."""
        context = EngagementContext(current_phase=Phase.REPORTING)

        result = context.advance_phase()

        assert result is False
        assert context.current_phase == Phase.REPORTING

    def test_advance_updates_timestamp(self):
        """Test that advance_phase updates the timestamp."""
        context = EngagementContext()
        original_updated_at = context.updated_at

        time.sleep(0.01)
        context.advance_phase()

        assert context.updated_at > original_updated_at


class TestUpdateProgress:
    """Tests for the update_progress method."""

    def test_update_progress(self):
        """Test updating progress string."""
        context = EngagementContext()

        context.update_progress("5/10 tasks completed")

        assert context.progress == "5/10 tasks completed"

    def test_update_progress_empty_string(self):
        """Test updating progress with empty string."""
        context = EngagementContext(progress="initial")

        context.update_progress("")

        assert context.progress == ""

    def test_update_progress_updates_timestamp(self):
        """Test that update_progress updates the timestamp."""
        context = EngagementContext()
        original_updated_at = context.updated_at

        time.sleep(0.01)
        context.update_progress("new progress")

        assert context.updated_at > original_updated_at


class TestSetCurrentTask:
    """Tests for the set_current_task method."""

    def test_set_current_task(self):
        """Test setting current task ID."""
        context = EngagementContext()

        context.set_current_task("TASK-001")

        assert context.current_task == "TASK-001"

    def test_set_current_task_none(self):
        """Test clearing current task by setting to None."""
        context = EngagementContext(current_task="TASK-001")

        context.set_current_task(None)

        assert context.current_task is None

    def test_set_current_task_updates_timestamp(self):
        """Test that set_current_task updates the timestamp."""
        context = EngagementContext()
        original_updated_at = context.updated_at

        time.sleep(0.01)
        context.set_current_task("TASK-002")

        assert context.updated_at > original_updated_at


class TestGetState:
    """Tests for the get_state method."""

    def test_get_state_default(self):
        """Test getting state from default context."""
        context = EngagementContext()

        state = context.get_state()

        assert state["phase"] == "reconnaissance"
        assert state["current_task"] is None
        assert state["progress"] == ""
        assert state["findings_count"] == 0
        assert state["tasks_count"] == 0
        assert state["hosts_count"] == 0
        assert "updated_at" in state

    def test_get_state_with_data(self):
        """Test getting state with data populated."""
        context = EngagementContext()
        context.add_finding({"id": "FIND-001"})
        context.add_task({"id": "TASK-001"})
        context.add_host("192.168.1.1")
        context.update_progress("1/5")
        context.set_current_task("TASK-001")
        context.advance_phase()

        state = context.get_state()

        assert state["phase"] == "enum_uncredentialed"
        assert state["current_task"] == "TASK-001"
        assert state["progress"] == "1/5"
        assert state["findings_count"] == 1
        assert state["tasks_count"] == 1
        assert state["hosts_count"] == 1


class TestThreadSafety:
    """Tests for thread-safe operations."""

    def test_concurrent_add_hosts(self):
        """Test concurrent add_host operations are thread-safe."""
        context = EngagementContext()
        num_threads = 10
        hosts_per_thread = 100

        def add_hosts(thread_id):
            for i in range(hosts_per_thread):
                host = f"192.168.{thread_id}.{i}"
                context.add_host(host)

        threads = []
        for i in range(num_threads):
            t = threading.Thread(target=add_hosts, args=(i,))
            threads.append(t)
            t.start()

        for t in threads:
            t.join()

        # Should have exactly num_threads * hosts_per_thread unique hosts
        assert len(context.hosts) == num_threads * hosts_per_thread

    def test_concurrent_add_findings(self):
        """Test concurrent add_finding operations are thread-safe."""
        context = EngagementContext()
        num_threads = 10
        findings_per_thread = 50

        def add_findings(thread_id):
            for i in range(findings_per_thread):
                finding = {"id": f"FIND-{thread_id:02d}-{i:03d}"}
                context.add_finding(finding)

        threads = []
        for i in range(num_threads):
            t = threading.Thread(target=add_findings, args=(i,))
            threads.append(t)
            t.start()

        for t in threads:
            t.join()

        assert len(context.findings) == num_threads * findings_per_thread

    def test_concurrent_phase_transitions(self):
        """Test concurrent phase transitions are thread-safe."""
        context = EngagementContext()
        results = []
        lock = threading.Lock()

        def try_transition(target_phase):
            # Try to transition to a specific phase
            result = context.transition_to(target_phase)
            with lock:
                results.append(result)

        # Try to transition to same target from multiple threads
        # Only one should succeed
        threads = []
        for _ in range(5):
            t = threading.Thread(target=try_transition, args=(Phase.ENUM_UNCREDENTIALED,))
            threads.append(t)
            t.start()

        for t in threads:
            t.join()

        # Only one should succeed since all tried to go to same phase
        successful_transitions = sum(1 for r in results if r)
        # After transition, we should be at ENUM_UNCREDENTIALED
        assert context.current_phase == Phase.ENUM_UNCREDENTIALED
        assert successful_transitions == 1

    def test_concurrent_update_progress(self):
        """Test concurrent progress updates are thread-safe."""
        context = EngagementContext()
        num_updates = 100
        values = []

        def update_progress(value):
            context.update_progress(f"progress-{value}")
            values.append(value)

        with ThreadPoolExecutor(max_workers=10) as executor:
            futures = [executor.submit(update_progress, i) for i in range(num_updates)]
            for future in as_completed(futures):
                future.result()

        # Progress should be one of the values we set
        assert context.progress.startswith("progress-")
        # All updates should have been applied
        assert len(values) == num_updates

    def test_concurrent_read_write(self):
        """Test concurrent reads and writes are thread-safe."""
        context = EngagementContext()
        errors = []

        def writer():
            for i in range(100):
                context.add_host(f"192.168.1.{i % 256}")
                context.update_progress(f"iteration-{i}")

        def reader():
            for _ in range(100):
                try:
                    state = context.get_state()
                    assert isinstance(state, dict)
                    assert "phase" in state
                except Exception as e:
                    errors.append(e)

        threads = []
        for _ in range(5):
            threads.append(threading.Thread(target=writer))
            threads.append(threading.Thread(target=reader))

        for t in threads:
            t.start()
        for t in threads:
            t.join()

        assert len(errors) == 0

    def test_threadsafe_get_finding_by_id(self):
        """Test get_finding_by_id is thread-safe."""
        context = EngagementContext()
        num_findings = 100

        # Add findings
        for i in range(num_findings):
            context.add_finding({"id": f"FIND-{i:03d}"})

        errors = []

        def find_finding(finding_id):
            try:
                result = context.get_finding_by_id(finding_id)
                if result is None:
                    errors.append(f"Finding {finding_id} not found")
            except Exception as e:
                errors.append(e)

        threads = []
        for i in range(num_findings):
            t = threading.Thread(target=find_finding, args=(f"FIND-{i:03d}",))
            threads.append(t)
            t.start()

        for t in threads:
            t.join()

        assert len(errors) == 0


class TestAddError:
    """Tests for the add_error method."""

    def test_add_error_basic(self):
        """Test basic error addition."""
        context = EngagementContext()

        context.add_error(
            error_type="network",
            message="Network unreachable",
            network_address="192.168.1.1",
        )

        assert len(context.errors) == 1
        assert context.errors[0]["error_type"] == "network"
        assert context.errors[0]["message"] == "Network unreachable"
        assert context.errors[0]["network_address"] == "192.168.1.1"

    def test_add_error_with_task_id(self):
        """Test adding error with task ID."""
        context = EngagementContext()

        context.add_error(
            error_type="timeout",
            message="Task timed out",
            task_id="TASK-001",
        )

        assert context.errors[0]["task_id"] == "TASK-001"

    def test_add_error_with_details(self):
        """Test adding error with details."""
        context = EngagementContext()

        context.add_error(
            error_type="network",
            message="Connection failed",
            network_address="10.0.0.1",
            details={"tool_name": "nmap", "retry_count": 3},
        )

        assert context.errors[0]["details"]["tool_name"] == "nmap"
        assert context.errors[0]["details"]["retry_count"] == 3

    def test_add_error_timestamp(self):
        """Test that add_error sets timestamp."""
        context = EngagementContext()

        context.add_error(error_type="test", message="test error")

        assert "timestamp" in context.errors[0]

    def test_add_error_updates_timestamp(self):
        """Test that add_error updates the context timestamp."""
        context = EngagementContext()
        original_updated_at = context.updated_at

        time.sleep(0.01)
        context.add_error(error_type="test", message="test error")

        assert context.updated_at > original_updated_at

    def test_add_multiple_errors(self):
        """Test adding multiple errors."""
        context = EngagementContext()

        context.add_error(error_type="network", message="Error 1")
        context.add_error(error_type="timeout", message="Error 2")
        context.add_error(error_type="tool_not_found", message="Error 3")

        assert len(context.errors) == 3

    def test_get_state_includes_errors_count(self):
        """Test that get_state includes errors_count."""
        context = EngagementContext()

        context.add_error(error_type="network", message="test")
        state = context.get_state()

        assert "errors_count" in state
        assert state["errors_count"] == 1

    def test_errors_default_empty_list(self):
        """Test that errors defaults to empty list."""
        context = EngagementContext()

        assert context.errors == []

