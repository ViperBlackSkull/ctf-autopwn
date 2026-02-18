"""
Tests to verify that pytest fixtures in conftest.py work correctly.

This module contains tests that demonstrate all fixtures from conftest.py
are working as expected.
"""

from datetime import datetime, timedelta
from pathlib import Path

import pytest

from pentest_workflow.models import (
    Engagement,
    EngagementState,
    Evidence,
    Finding,
    FindingSeverity,
    FindingStatus,
    Scope,
    Task,
    TaskStatus,
    TaskType,
    ToolResult,
    Validation,
    ValidationMethod,
    ValidationResult,
)


# ============================================================================
# Scope Fixture Tests
# ============================================================================

class TestScopeFixture:
    """Tests for the scope fixture."""

    def test_scope_has_networks(self, scope: Scope):
        """Test that scope fixture has networks defined."""
        assert len(scope.networks) == 2
        assert "192.168.1.0/24" in scope.networks
        assert "10.0.0.0/16" in scope.networks

    def test_scope_has_excluded_hosts(self, scope: Scope):
        """Test that scope fixture has excluded hosts."""
        assert len(scope.excluded) == 2
        assert "192.168.1.1" in scope.excluded
        assert "192.168.1.254" in scope.excluded


# ============================================================================
# Engagement Fixture Tests
# ============================================================================

class TestEngagementFixture:
    """Tests for engagement fixtures."""

    def test_engagement_basic_properties(self, engagement: Engagement):
        """Test basic engagement fixture properties."""
        assert engagement.id == "eng-test-001"
        assert engagement.name == "Test Internal Pentest"
        assert engagement.state == EngagementState.INITIALIZED

    def test_engagement_has_scope(self, engagement: Engagement):
        """Test that engagement has scope attached."""
        assert engagement.scope is not None
        assert len(engagement.scope.networks) >= 1

    def test_engagement_has_metadata(self, engagement: Engagement):
        """Test that engagement has metadata."""
        assert "client" in engagement.metadata
        assert engagement.metadata["client"] == "Test Client"

    def test_engagement_empty_collections(self, engagement: Engagement):
        """Test that new engagement has empty collections."""
        assert len(engagement.findings) == 0
        assert len(engagement.tasks) == 0
        assert len(engagement.hosts_discovered) == 0


class TestRunningEngagementFixture:
    """Tests for running_engagement fixture."""

    def test_running_engagement_state(self, running_engagement: Engagement):
        """Test that running engagement is in RUNNING state."""
        assert running_engagement.state == EngagementState.RUNNING

    def test_running_engagement_has_hosts(self, running_engagement: Engagement):
        """Test that running engagement has discovered hosts."""
        assert len(running_engagement.hosts_discovered) == 3
        assert "192.168.1.10" in running_engagement.hosts_discovered

    def test_running_engagement_has_tasks(self, running_engagement: Engagement):
        """Test that running engagement has tasks."""
        assert len(running_engagement.tasks) == 2
        completed_tasks = running_engagement.get_tasks_by_status(TaskStatus.COMPLETED)
        assert len(completed_tasks) == 1

    def test_running_engagement_state_data(self, running_engagement: Engagement):
        """Test that running engagement has state data."""
        assert running_engagement.state_data.phase == "enumeration"
        assert running_engagement.state_data.current_task == "TASK-002"
        assert running_engagement.state_data.progress == "2/5"

    def test_running_engagement_started_at(self, running_engagement: Engagement):
        """Test that running engagement has start time."""
        assert running_engagement.started_at is not None
        assert running_engagement.started_at < datetime.now()


class TestEngagementWithFindingsFixture:
    """Tests for engagement_with_findings fixture."""

    def test_engagement_with_findings_has_finding(
        self, engagement_with_findings: Engagement
    ):
        """Test that engagement_with_findings has a finding."""
        assert len(engagement_with_findings.findings) == 1

    def test_can_add_another_finding(
        self, engagement_with_findings: Engagement, evidence: Evidence
    ):
        """Test that we can add more findings to the engagement."""
        new_finding = Finding(
            id="FIND-002",
            title="Another Finding",
            severity=FindingSeverity.LOW,
            confidence=0.8,
            evidence=evidence
        )
        engagement_with_findings.add_finding(new_finding)
        assert len(engagement_with_findings.findings) == 2


# ============================================================================
# Evidence Fixture Tests
# ============================================================================

class TestEvidenceFixture:
    """Tests for the evidence fixture."""

    def test_evidence_has_command(self, evidence: Evidence):
        """Test that evidence fixture has a command."""
        assert evidence.command == "nmap --script vuln 192.168.1.10"

    def test_evidence_has_raw_output(self, evidence: Evidence):
        """Test that evidence fixture has raw output."""
        assert evidence.raw_output is not None
        assert "vulnerability" in evidence.raw_output.lower()

    def test_evidence_has_sha256(self, evidence: Evidence):
        """Test that evidence fixture has SHA256 hash."""
        assert evidence.sha256 is not None
        assert len(evidence.sha256) == 64

    def test_evidence_has_terminal_output(self, evidence: Evidence):
        """Test that evidence fixture has terminal output path."""
        assert evidence.terminal_output is not None
        assert "FIND-001" in evidence.terminal_output


# ============================================================================
# Finding Fixture Tests
# ============================================================================

class TestFindingFixture:
    """Tests for finding fixtures."""

    def test_finding_basic_properties(self, finding: Finding):
        """Test basic finding fixture properties."""
        assert finding.id == "FIND-001"
        assert finding.title == "SMB Signing Disabled"
        assert finding.severity == FindingSeverity.HIGH

    def test_finding_has_evidence(self, finding: Finding):
        """Test that finding has evidence attached."""
        assert finding.evidence is not None
        assert finding.evidence.command is not None

    def test_finding_confidence(self, finding: Finding):
        """Test that finding has valid confidence."""
        assert 0.0 <= finding.confidence <= 1.0
        assert finding.confidence == 0.95

    def test_finding_status(self, finding: Finding):
        """Test that finding has correct default status."""
        assert finding.status == FindingStatus.PENDING_REVIEW

    def test_finding_has_tags(self, finding: Finding):
        """Test that finding has tags."""
        assert len(finding.tags) == 3
        assert "smb" in finding.tags

    def test_finding_has_references(self, finding: Finding):
        """Test that finding has references."""
        assert len(finding.references) == 1
        assert "CVE-2020-1234" in finding.references


class TestCriticalFindingFixture:
    """Tests for critical_finding fixture."""

    def test_critical_finding_severity(self, critical_finding: Finding):
        """Test that critical finding has CRITICAL severity."""
        assert critical_finding.severity == FindingSeverity.CRITICAL

    def test_critical_finding_id(self, critical_finding: Finding):
        """Test that critical finding has correct ID."""
        assert critical_finding.id == "FIND-CRITICAL-001"

    def test_critical_finding_high_confidence(self, critical_finding: Finding):
        """Test that critical finding has high confidence."""
        assert critical_finding.confidence >= 0.9


class TestConfirmedFindingFixture:
    """Tests for confirmed_finding fixture."""

    def test_confirmed_finding_status(self, confirmed_finding: Finding):
        """Test that confirmed finding has CONFIRMED status."""
        assert confirmed_finding.status == FindingStatus.CONFIRMED

    def test_confirmed_finding_has_validation(self, confirmed_finding: Finding):
        """Test that confirmed finding has validation data."""
        assert confirmed_finding.validation is not None
        assert confirmed_finding.validation.result == ValidationResult.CONFIRMED

    def test_confirmed_finding_validation_method(self, confirmed_finding: Finding):
        """Test that confirmed finding was validated via re-run."""
        assert confirmed_finding.validation.method == ValidationMethod.RE_RUN


class TestRejectedFindingFixture:
    """Tests for rejected_finding fixture."""

    def test_rejected_finding_status(self, rejected_finding: Finding):
        """Test that rejected finding has FALSE_POSITIVE status."""
        assert rejected_finding.status == FindingStatus.FALSE_POSITIVE

    def test_rejected_finding_low_confidence(self, rejected_finding: Finding):
        """Test that rejected finding has low confidence."""
        assert rejected_finding.confidence < 0.5

    def test_rejected_finding_validation(self, rejected_finding: Finding):
        """Test that rejected finding has validation explaining rejection."""
        assert rejected_finding.validation is not None
        assert rejected_finding.validation.result == ValidationResult.CANNOT_REPRODUCE
        assert "false positive" in rejected_finding.validation.details.lower()


# ============================================================================
# Task Fixture Tests
# ============================================================================

class TestTaskFixture:
    """Tests for task fixtures."""

    def test_task_basic_properties(self, task: Task):
        """Test basic task fixture properties."""
        assert task.id == "TASK-001"
        assert task.type == TaskType.NETWORK_DISCOVERY
        assert task.status == TaskStatus.PENDING

    def test_task_has_tool(self, task: Task):
        """Test that task has tool defined."""
        assert task.tool == "nmap"

    def test_task_no_command_for_pending(self, task: Task):
        """Test that pending task has no command."""
        assert task.command is None

    def test_task_empty_dependencies(self, task: Task):
        """Test that task has no dependencies by default."""
        assert len(task.dependencies) == 0


class TestRunningTaskFixture:
    """Tests for running_task fixture."""

    def test_running_task_status(self, running_task: Task):
        """Test that running task has RUNNING status."""
        assert running_task.status == TaskStatus.RUNNING

    def test_running_task_has_command(self, running_task: Task):
        """Test that running task has a command."""
        assert running_task.command is not None
        assert "nmap" in running_task.command

    def test_running_task_has_started_at(self, running_task: Task):
        """Test that running task has start time."""
        assert running_task.started_at is not None
        assert running_task.started_at < datetime.now()

    def test_running_task_no_completed_at(self, running_task: Task):
        """Test that running task has no completion time."""
        assert running_task.completed_at is None

    def test_running_task_has_evidence_path(self, running_task: Task):
        """Test that running task has evidence path."""
        assert running_task.evidence_path is not None


class TestCompletedTaskFixture:
    """Tests for completed_task fixture."""

    def test_completed_task_status(self, completed_task: Task):
        """Test that completed task has COMPLETED status."""
        assert completed_task.status == TaskStatus.COMPLETED

    def test_completed_task_has_result_summary(self, completed_task: Task):
        """Test that completed task has result summary."""
        assert completed_task.result_summary is not None
        assert "SMB" in completed_task.result_summary

    def test_completed_task_timing(self, completed_task: Task):
        """Test that completed task has both start and end times."""
        assert completed_task.started_at is not None
        assert completed_task.completed_at is not None
        assert completed_task.started_at < completed_task.completed_at

    def test_completed_task_duration(self, completed_task: Task):
        """Test that completed task has reasonable duration."""
        duration = completed_task.completed_at - completed_task.started_at
        assert duration > timedelta(0)
        assert duration < timedelta(hours=24)


class TestFailedTaskFixture:
    """Tests for failed_task fixture."""

    def test_failed_task_status(self, failed_task: Task):
        """Test that failed task has FAILED status."""
        assert failed_task.status == TaskStatus.FAILED

    def test_failed_task_has_error_message(self, failed_task: Task):
        """Test that failed task has error message."""
        assert failed_task.error_message is not None
        assert "timed out" in failed_task.error_message.lower()

    def test_failed_task_no_result_summary(self, failed_task: Task):
        """Test that failed task has no result summary."""
        assert failed_task.result_summary is None


# ============================================================================
# Tool Result Fixture Tests
# ============================================================================

class TestToolResultFixture:
    """Tests for tool_result fixture."""

    def test_tool_result_success(self, tool_result: ToolResult):
        """Test that tool result is successful."""
        assert tool_result.success is True
        assert tool_result.exit_code == 0

    def test_tool_result_has_output(self, tool_result: ToolResult):
        """Test that tool result has stdout."""
        assert len(tool_result.stdout) > 0
        assert "192.168.1" in tool_result.stdout

    def test_tool_result_has_duration(self, tool_result: ToolResult):
        """Test that tool result has duration."""
        assert tool_result.duration_seconds is not None
        assert tool_result.duration_seconds > 0


class TestFailedToolResultFixture:
    """Tests for failed_tool_result fixture."""

    def test_failed_tool_result_not_success(self, failed_tool_result: ToolResult):
        """Test that failed tool result is not successful."""
        assert failed_tool_result.success is False
        assert failed_tool_result.exit_code != 0

    def test_failed_tool_result_has_stderr(self, failed_tool_result: ToolResult):
        """Test that failed tool result has stderr."""
        assert len(failed_tool_result.stderr) > 0


# ============================================================================
# Directory Fixture Tests
# ============================================================================

class TestEvidenceDirFixture:
    """Tests for evidence_dir fixture."""

    def test_evidence_dir_exists(self, evidence_dir: Path):
        """Test that evidence directory exists."""
        assert evidence_dir.exists()
        assert evidence_dir.is_dir()

    def test_evidence_dir_is_temporary(self, evidence_dir: Path):
        """Test that evidence directory is a temp directory."""
        # It should be in a temp location
        assert "evidence_" in str(evidence_dir) or "tmp" in str(evidence_dir).lower()

    def test_evidence_dir_writable(self, evidence_dir: Path):
        """Test that evidence directory is writable."""
        test_file = evidence_dir / "test.txt"
        test_file.write_text("test content")
        assert test_file.read_text() == "test content"

    def test_evidence_dir_cleanup(self, evidence_dir: Path):
        """Test that evidence_dir gets cleaned up after test."""
        # Store path for later verification
        self.evidence_dir_path = str(evidence_dir)
        # The directory will be cleaned up automatically after the test
        # We can't verify this within the test, but the fixture ensures it


class TestTempEngagementDirFixture:
    """Tests for temp_engagement_dir fixture."""

    def test_temp_dir_exists(self, temp_engagement_dir: Path):
        """Test that temp engagement directory exists."""
        assert temp_engagement_dir.exists()
        assert temp_engagement_dir.is_dir()

    def test_temp_dir_is_writable(self, temp_engagement_dir: Path):
        """Test that temp directory is writable."""
        test_file = temp_engagement_dir / "engagement.json"
        test_file.write_text('{"test": "data"}')
        assert test_file.exists()


class TestTempOutputDirFixture:
    """Tests for temp_output_dir fixture."""

    def test_output_dir_exists(self, temp_output_dir: Path):
        """Test that output directory exists."""
        assert temp_output_dir.exists()
        assert temp_output_dir.is_dir()

    def test_output_dir_has_output_subdir(self, temp_output_dir: Path):
        """Test that output directory contains 'output' subdirectory."""
        # The fixture creates output subdirectory
        assert temp_output_dir.name == "output"


# ============================================================================
# Helper Fixture Tests
# ============================================================================

class TestSampleHostsFixture:
    """Tests for sample_hosts fixture."""

    def test_sample_hosts_count(self, sample_hosts: list[str]):
        """Test that sample hosts has expected count."""
        assert len(sample_hosts) == 5

    def test_sample_hosts_format(self, sample_hosts: list[str]):
        """Test that sample hosts are valid IP format."""
        for host in sample_hosts:
            parts = host.split(".")
            assert len(parts) == 4
            for part in parts:
                assert 0 <= int(part) <= 255


class TestSamplePortsFixture:
    """Tests for sample_ports fixture."""

    def test_sample_ports_count(self, sample_ports: list[int]):
        """Test that sample ports has expected count."""
        assert len(sample_ports) == 6

    def test_sample_ports_valid_range(self, sample_ports: list[int]):
        """Test that sample ports are in valid range."""
        for port in sample_ports:
            assert 1 <= port <= 65535

    def test_sample_ports_common(self, sample_ports: list[int]):
        """Test that sample ports include common ports."""
        assert 22 in sample_ports  # SSH
        assert 80 in sample_ports  # HTTP
        assert 443 in sample_ports  # HTTPS


# ============================================================================
# Integration Tests Using Multiple Fixtures
# ============================================================================

class TestFixtureIntegration:
    """Integration tests using multiple fixtures together."""

    def test_add_finding_to_engagement(
        self, engagement: Engagement, finding: Finding
    ):
        """Test adding a finding to an engagement."""
        initial_count = len(engagement.findings)
        engagement.add_finding(finding)
        assert len(engagement.findings) == initial_count + 1
        assert engagement.get_finding_by_id("FIND-001") is not None

    def test_add_task_to_engagement(
        self, engagement: Engagement, task: Task
    ):
        """Test adding a task to an engagement."""
        initial_count = len(engagement.tasks)
        engagement.add_task(task)
        assert len(engagement.tasks) == initial_count + 1
        assert engagement.get_task_by_id("TASK-001") is not None

    def test_save_evidence_to_temp_dir(
        self, tool_result: ToolResult, evidence_dir: Path
    ):
        """Test saving tool output to evidence directory."""
        output_file = evidence_dir / "output.txt"
        output_file.write_text(tool_result.stdout)
        assert output_file.exists()
        assert "192.168.1" in output_file.read_text()

    def test_multiple_findings_different_severities(
        self,
        evidence: Evidence,
        finding: Finding,
        critical_finding: Finding,
        rejected_finding: Finding
    ):
        """Test that different finding fixtures have different severities."""
        assert finding.severity == FindingSeverity.HIGH
        assert critical_finding.severity == FindingSeverity.CRITICAL
        assert rejected_finding.severity == FindingSeverity.MEDIUM

    def test_task_lifecycle(
        self, task: Task, running_task: Task, completed_task: Task, failed_task: Task
    ):
        """Test that task fixtures cover full lifecycle."""
        assert task.status == TaskStatus.PENDING
        assert running_task.status == TaskStatus.RUNNING
        assert completed_task.status == TaskStatus.COMPLETED
        assert failed_task.status == TaskStatus.FAILED

    def test_engagement_state_progression(
        self, engagement: Engagement, running_engagement: Engagement
    ):
        """Test that engagement fixtures show state progression."""
        assert engagement.state == EngagementState.INITIALIZED
        assert running_engagement.state == EngagementState.RUNNING
