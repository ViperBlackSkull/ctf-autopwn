"""
Comprehensive tests for EngagementContext dataclass.

This module tests the EngagementContext dataclass including:
- Instantiation and default values
- Phase transitions and state machine rules
- Adding findings, tasks, and hosts
- Configuration handling
"""

import pytest
from datetime import datetime
from unittest.mock import patch
import time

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
        assert Phase.ENUMERATION.value == "enumeration"
        assert Phase.VULNERABILITY_ANALYSIS.value == "vulnerability_analysis"
        assert Phase.EXPLOITATION.value == "exploitation"
        assert Phase.POST_EXPLOITATION.value == "post_exploitation"
        assert Phase.REPORTING.value == "reporting"

    def test_phase_count(self):
        """Test that there are exactly 6 phases."""
        assert len(Phase) == 6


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
            findings=findings,
            tasks=tasks,
            hosts=hosts,
            configuration=config,
            metadata={"key": "value"},
        )

        assert context.current_phase == Phase.ENUMERATION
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

    def test_valid_transition_reconnaissance_to_enumeration(self):
        """Test valid transition from reconnaissance to enumeration."""
        context = EngagementContext()
        result = context.transition_to(Phase.ENUMERATION)
        assert result is True
        assert context.current_phase == Phase.ENUMERATION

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

        context.transition_to(Phase.ENUMERATION)
        assert context.updated_at > original_updated_at

    def test_transition_with_string_raises_error(self):
        """Test that passing a string instead of Phase raises ValueError."""
        context = EngagementContext()
        with pytest.raises(ValueError, match="must be a Phase enum value"):
            context.transition_to("enumeration")

    def test_can_transition_to_method(self):
        """Test the can_transition_to method."""
        context = EngagementContext()
        assert context.can_transition_to(Phase.ENUMERATION) is True
        assert context.can_transition_to(Phase.EXPLOITATION) is False

    def test_get_valid_transitions(self):
        """Test getting valid transitions from current phase."""
        context = EngagementContext()
        valid = context.get_valid_transitions()
        assert Phase.ENUMERATION in valid
        assert Phase.REPORTING in valid
        assert Phase.EXPLOITATION not in valid

    def test_full_workflow_transitions(self):
        """Test a complete workflow following proper phase transitions."""
        context = EngagementContext()

        # Recon -> Enum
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
        assert Phase.ENUMERATION in valid
        assert Phase.REPORTING in valid
        assert len(valid) == 2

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
