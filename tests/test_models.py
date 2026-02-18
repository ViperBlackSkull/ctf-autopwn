"""
Comprehensive tests for Pydantic models in the Pentest Workflow application.

This module tests all model validations, constraints, and methods.
"""

import pytest
from datetime import datetime, timedelta
from pydantic import ValidationError

from pentest_workflow.models import (
    Engagement,
    EngagementState,
    EngagementStateData,
    Evidence,
    Finding,
    FindingSeverity,
    FindingStatus,
    LearnedRule,
    RuleAction,
    Scope,
    Task,
    TaskStatus,
    TaskType,
    ToolResult,
    Trigger,
    Validation,
    ValidationMethod,
    ValidationResult,
)


class TestScope:
    """Tests for the Scope model."""

    def test_scope_creation_with_defaults(self):
        """Test creating a Scope with default values."""
        scope = Scope()
        assert scope.networks == []
        assert scope.excluded == []

    def test_scope_creation_with_networks(self):
        """Test creating a Scope with networks."""
        scope = Scope(networks=["192.168.1.0/24", "10.0.0.0/16"])
        assert len(scope.networks) == 2
        assert "192.168.1.0/24" in scope.networks

    def test_scope_with_excluded(self):
        """Test creating a Scope with excluded hosts."""
        scope = Scope(
            networks=["192.168.1.0/24"],
            excluded=["192.168.1.1", "192.168.1.254"]
        )
        assert len(scope.excluded) == 2

    def test_scope_empty_network_validation(self):
        """Test that empty network string raises validation error."""
        with pytest.raises(ValidationError) as exc_info:
            Scope(networks=[""])
        assert "Network cannot be empty" in str(exc_info.value)


class TestEvidence:
    """Tests for the Evidence model."""

    def test_evidence_creation_minimal(self):
        """Test creating Evidence with minimal required fields."""
        evidence = Evidence(command="nmap -sn 192.168.1.0/24")
        assert evidence.command == "nmap -sn 192.168.1.0/24"
        assert evidence.terminal_output is None
        assert evidence.sha256 is None

    def test_evidence_with_all_fields(self):
        """Test creating Evidence with all fields."""
        evidence = Evidence(
            terminal_output="evidence/FIND-001/output.txt",
            command="crackmapexec smb 192.168.1.10",
            sha256="a" * 64,
            screenshot="evidence/FIND-001/screenshot.png",
            raw_output="SMB signing disabled"
        )
        assert evidence.sha256 == "a" * 64
        assert evidence.screenshot is not None

    def test_evidence_invalid_sha256_length(self):
        """Test that invalid SHA256 length raises validation error."""
        with pytest.raises(ValidationError) as exc_info:
            Evidence(command="test", sha256="invalid")
        assert "SHA256 hash must be 64 characters" in str(exc_info.value)


class TestValidation:
    """Tests for the Validation model."""

    def test_validation_creation(self):
        """Test creating a Validation instance."""
        validation = Validation(
            method=ValidationMethod.RE_RUN,
            result=ValidationResult.CONFIRMED
        )
        assert validation.method == ValidationMethod.RE_RUN
        assert validation.result == ValidationResult.CONFIRMED
        assert isinstance(validation.timestamp, datetime)

    def test_validation_with_confidence(self):
        """Test Validation with confidence score."""
        validation = Validation(
            method=ValidationMethod.AUTOMATED,
            result=ValidationResult.CONFIRMED,
            confidence=0.95
        )
        assert validation.confidence == 0.95

    def test_validation_confidence_out_of_range(self):
        """Test that confidence out of range raises error."""
        with pytest.raises(ValidationError):
            Validation(
                method=ValidationMethod.RE_RUN,
                result=ValidationResult.CONFIRMED,
                confidence=1.5
            )


class TestFinding:
    """Tests for the Finding model."""

    @pytest.fixture
    def valid_evidence(self):
        """Create valid evidence for testing."""
        return Evidence(command="crackmapexec smb 192.168.1.10")

    @pytest.fixture
    def valid_finding_data(self, valid_evidence):
        """Create valid finding data for testing."""
        return {
            "id": "FIND-001",
            "title": "SMB Signing Disabled",
            "severity": FindingSeverity.MEDIUM,
            "confidence": 0.95,
            "affected_hosts": ["192.168.1.10"],
            "evidence": valid_evidence
        }

    def test_finding_creation_minimal(self, valid_finding_data):
        """Test creating a Finding with minimal required fields."""
        finding = Finding(**valid_finding_data)
        assert finding.id == "FIND-001"
        assert finding.title == "SMB Signing Disabled"
        assert finding.severity == FindingSeverity.MEDIUM
        assert finding.confidence == 0.95
        assert finding.status == FindingStatus.PENDING_REVIEW

    def test_finding_with_all_fields(self, valid_finding_data):
        """Test creating a Finding with all fields."""
        validation = Validation(
            method=ValidationMethod.RE_RUN,
            result=ValidationResult.CONFIRMED
        )
        finding = Finding(
            **valid_finding_data,
            description="SMB signing is disabled on the target host",
            status=FindingStatus.CONFIRMED,
            validation=validation,
            tags=["smb", "network"],
            references=["CVE-2020-1234"]
        )
        assert finding.description is not None
        assert finding.status == FindingStatus.CONFIRMED
        assert finding.validation is not None
        assert len(finding.tags) == 2

    def test_finding_empty_id_validation(self, valid_evidence):
        """Test that empty ID raises validation error."""
        with pytest.raises(ValidationError):
            Finding(
                id="",
                title="Test",
                severity=FindingSeverity.LOW,
                confidence=0.5,
                evidence=valid_evidence
            )

    def test_finding_empty_title_validation(self, valid_evidence):
        """Test that empty title raises validation error."""
        with pytest.raises(ValidationError):
            Finding(
                id="FIND-001",
                title="",
                severity=FindingSeverity.LOW,
                confidence=0.5,
                evidence=valid_evidence
            )

    def test_finding_confidence_bounds(self, valid_evidence):
        """Test confidence score validation."""
        # Valid confidence
        finding = Finding(
            id="FIND-001",
            title="Test",
            severity=FindingSeverity.LOW,
            confidence=0.0,
            evidence=valid_evidence
        )
        assert finding.confidence == 0.0

        # Invalid confidence (too high)
        with pytest.raises(ValidationError):
            Finding(
                id="FIND-001",
                title="Test",
                severity=FindingSeverity.LOW,
                confidence=1.5,
                evidence=valid_evidence
            )

        # Invalid confidence (negative)
        with pytest.raises(ValidationError):
            Finding(
                id="FIND-001",
                title="Test",
                severity=FindingSeverity.LOW,
                confidence=-0.5,
                evidence=valid_evidence
            )

    def test_finding_update_timestamp(self, valid_finding_data):
        """Test update_timestamp method."""
        finding = Finding(**valid_finding_data)
        original_updated = finding.updated_at
        finding.update_timestamp()
        assert finding.updated_at > original_updated

    def test_finding_severity_enum(self, valid_evidence):
        """Test all severity levels work."""
        for severity in FindingSeverity:
            finding = Finding(
                id="FIND-001",
                title="Test",
                severity=severity,
                confidence=0.5,
                evidence=valid_evidence
            )
            assert finding.severity == severity

    def test_finding_status_enum(self, valid_finding_data):
        """Test all status values work."""
        for status in FindingStatus:
            finding = Finding(**valid_finding_data, status=status)
            assert finding.status == status


class TestTask:
    """Tests for the Task model."""

    def test_task_creation_minimal(self):
        """Test creating a Task with minimal fields."""
        task = Task(id="TASK-001", type=TaskType.NETWORK_DISCOVERY)
        assert task.id == "TASK-001"
        assert task.type == TaskType.NETWORK_DISCOVERY
        assert task.status == TaskStatus.PENDING
        assert task.tool is None
        assert task.command is None

    def test_task_with_all_fields(self):
        """Test creating a Task with all fields."""
        task = Task(
            id="TASK-001",
            type=TaskType.SMB_ENUM,
            status=TaskStatus.COMPLETED,
            tool="crackmapexec",
            command="crackmapexec smb 192.168.1.0/24",
            evidence_path="evidence/TASK-001",
            started_at=datetime.now() - timedelta(minutes=5),
            completed_at=datetime.now(),
            result_summary="Found 5 SMB hosts",
            dependencies=["TASK-000"]
        )
        assert task.status == TaskStatus.COMPLETED
        assert task.tool == "crackmapexec"
        assert task.result_summary == "Found 5 SMB hosts"

    def test_task_command_required_for_running(self):
        """Test that running task requires command."""
        with pytest.raises(ValidationError) as exc_info:
            Task(
                id="TASK-001",
                type=TaskType.NETWORK_DISCOVERY,
                status=TaskStatus.RUNNING
            )
        assert "Command is required" in str(exc_info.value)

    def test_task_command_required_for_completed(self):
        """Test that completed task requires command."""
        with pytest.raises(ValidationError) as exc_info:
            Task(
                id="TASK-001",
                type=TaskType.NETWORK_DISCOVERY,
                status=TaskStatus.COMPLETED
            )
        assert "Command is required" in str(exc_info.value)

    def test_task_status_enum(self):
        """Test all task status values work."""
        for status in TaskStatus:
            if status in (TaskStatus.RUNNING, TaskStatus.COMPLETED):
                # These require command
                task = Task(
                    id="TASK-001",
                    type=TaskType.NETWORK_DISCOVERY,
                    status=status,
                    command="test command"
                )
            else:
                task = Task(
                    id="TASK-001",
                    type=TaskType.NETWORK_DISCOVERY,
                    status=status
                )
            assert task.status == status

    def test_task_type_enum(self):
        """Test all task type values work."""
        for task_type in TaskType:
            task = Task(id="TASK-001", type=task_type)
            assert task.type == task_type


class TestToolResult:
    """Tests for the ToolResult model."""

    def test_tool_result_creation_minimal(self):
        """Test creating a ToolResult with minimal fields."""
        result = ToolResult(
            tool="nmap",
            command="nmap -sn 192.168.1.0/24",
            exit_code=0
        )
        assert result.tool == "nmap"
        assert result.exit_code == 0
        assert result.success is True
        assert result.stdout == ""
        assert result.stderr == ""

    def test_tool_result_with_all_fields(self):
        """Test creating a ToolResult with all fields."""
        result = ToolResult(
            tool="nmap",
            command="nmap -sn 192.168.1.0/24",
            exit_code=0,
            stdout="Host is up",
            stderr="",
            timestamp=datetime.now(),
            evidence_path="evidence/TASK-001/nmap.txt",
            duration_seconds=45.5
        )
        assert result.stdout == "Host is up"
        assert result.duration_seconds == 45.5
        assert result.evidence_path is not None

    def test_tool_result_exit_code_validation(self):
        """Test exit code validation."""
        # Valid exit codes
        result = ToolResult(tool="test", command="test", exit_code=0)
        assert result.exit_code == 0

        result = ToolResult(tool="test", command="test", exit_code=255)
        assert result.exit_code == 255

        # Invalid exit code (negative)
        with pytest.raises(ValidationError):
            ToolResult(tool="test", command="test", exit_code=-1)

        # Invalid exit code (too high)
        with pytest.raises(ValidationError):
            ToolResult(tool="test", command="test", exit_code=256)

    def test_tool_result_success_from_exit_code(self):
        """Test success is set from exit code."""
        # Exit code 0 = success
        result = ToolResult(tool="test", command="test", exit_code=0)
        assert result.success is True

        # Non-zero exit code = failure
        result = ToolResult(tool="test", command="test", exit_code=1)
        assert result.success is False

    def test_tool_result_duration_validation(self):
        """Test duration must be non-negative."""
        with pytest.raises(ValidationError):
            ToolResult(
                tool="test",
                command="test",
                exit_code=0,
                duration_seconds=-1.0
            )


class TestTrigger:
    """Tests for the Trigger model."""

    def test_trigger_creation_with_defaults(self):
        """Test creating a Trigger with default values."""
        trigger = Trigger()
        assert trigger.finding_type is None
        assert trigger.host_pattern is None
        assert trigger.custom_conditions == {}

    def test_trigger_with_all_fields(self):
        """Test creating a Trigger with all fields."""
        trigger = Trigger(
            finding_type="smb_signing_disabled",
            host_pattern="*router*,*switch*",
            tool_output_pattern="signing:disabled",
            severity=FindingSeverity.LOW,
            custom_conditions={"network_type": "internal"}
        )
        assert trigger.finding_type == "smb_signing_disabled"
        assert trigger.host_pattern == "*router*,*switch*"
        assert trigger.severity == FindingSeverity.LOW


class TestLearnedRule:
    """Tests for the LearnedRule model."""

    @pytest.fixture
    def valid_trigger(self):
        """Create valid trigger for testing."""
        return Trigger(
            finding_type="smb_signing_disabled",
            host_pattern="*router*"
        )

    @pytest.fixture
    def valid_rule_data(self, valid_trigger):
        """Create valid rule data for testing."""
        return {
            "id": "rule-001",
            "pattern": "network_device_smb",
            "trigger": valid_trigger,
            "action": RuleAction.SKIP,
            "reason": "Network devices don't have real SMB"
        }

    def test_learned_rule_creation(self, valid_rule_data):
        """Test creating a LearnedRule with minimal required fields."""
        rule = LearnedRule(**valid_rule_data)
        assert rule.id == "rule-001"
        assert rule.pattern == "network_device_smb"
        assert rule.action == RuleAction.SKIP
        assert rule.times_applied == 0
        assert rule.times_correct == 0
        assert rule.enabled is True

    def test_learned_rule_with_all_fields(self, valid_rule_data):
        """Test creating a LearnedRule with all fields."""
        rule = LearnedRule(
            **valid_rule_data,
            source_finding_id="FIND-001",
            enabled=False
        )
        assert rule.source_finding_id == "FIND-001"
        assert rule.enabled is False

    def test_learned_rule_times_correct_validation(self, valid_rule_data):
        """Test that times_correct cannot exceed times_applied."""
        with pytest.raises(ValidationError) as exc_info:
            LearnedRule(
                **valid_rule_data,
                times_applied=5,
                times_correct=10  # More than applied!
            )
        assert "times_correct cannot exceed times_applied" in str(exc_info.value)

    def test_learned_rule_empty_reason_validation(self, valid_trigger):
        """Test that empty reason raises validation error."""
        with pytest.raises(ValidationError):
            LearnedRule(
                id="rule-001",
                pattern="test",
                trigger=valid_trigger,
                action=RuleAction.SKIP,
                reason=""
            )

    def test_learned_rule_accuracy(self, valid_rule_data):
        """Test accuracy calculation."""
        rule = LearnedRule(**valid_rule_data)

        # Zero applications = 0.0 accuracy
        assert rule.accuracy == 0.0

        # Apply rule 10 times, 8 correct
        rule.times_applied = 10
        rule.times_correct = 8
        assert rule.accuracy == 0.8

    def test_learned_rule_record_application(self, valid_rule_data):
        """Test record_application method."""
        rule = LearnedRule(**valid_rule_data)

        # Record correct application
        rule.record_application(correct=True)
        assert rule.times_applied == 1
        assert rule.times_correct == 1

        # Record incorrect application
        rule.record_application(correct=False)
        assert rule.times_applied == 2
        assert rule.times_correct == 1

    def test_learned_rule_action_enum(self, valid_trigger):
        """Test all rule action values work."""
        for action in RuleAction:
            rule = LearnedRule(
                id="rule-001",
                pattern="test",
                trigger=valid_trigger,
                action=action,
                reason="Test reason"
            )
            assert rule.action == action


class TestEngagement:
    """Tests for the Engagement model."""

    @pytest.fixture
    def valid_scope(self):
        """Create valid scope for testing."""
        return Scope(networks=["192.168.1.0/24"])

    @pytest.fixture
    def valid_engagement_data(self, valid_scope):
        """Create valid engagement data for testing."""
        return {
            "id": "eng-2024-001",
            "name": "Internal Pentest",
            "scope": valid_scope
        }

    def test_engagement_creation_minimal(self, valid_engagement_data):
        """Test creating an Engagement with minimal fields."""
        engagement = Engagement(**valid_engagement_data)
        assert engagement.id == "eng-2024-001"
        assert engagement.name == "Internal Pentest"
        assert engagement.state == EngagementState.INITIALIZED
        assert engagement.hosts_discovered == []
        assert engagement.findings == []
        assert engagement.tasks == []

    def test_engagement_with_all_fields(self, valid_engagement_data):
        """Test creating an Engagement with all fields."""
        engagement = Engagement(
            **valid_engagement_data,
            state=EngagementState.RUNNING,
            started_at=datetime.now() - timedelta(hours=1),
            notes=["Initial setup complete"],
            metadata={"client": "ACME Corp"}
        )
        assert engagement.state == EngagementState.RUNNING
        assert engagement.started_at is not None
        assert len(engagement.notes) == 1
        assert engagement.metadata["client"] == "ACME Corp"

    def test_engagement_empty_id_validation(self, valid_scope):
        """Test that empty ID raises validation error."""
        with pytest.raises(ValidationError):
            Engagement(id="", name="Test", scope=valid_scope)

    def test_engagement_empty_name_validation(self, valid_scope):
        """Test that empty name raises validation error."""
        with pytest.raises(ValidationError):
            Engagement(id="eng-001", name="", scope=valid_scope)

    def test_engagement_add_finding(self, valid_engagement_data, valid_evidence):
        """Test add_finding method."""
        engagement = Engagement(**valid_engagement_data)
        finding = Finding(
            id="FIND-001",
            title="Test Finding",
            severity=FindingSeverity.MEDIUM,
            confidence=0.9,
            evidence=valid_evidence
        )
        engagement.add_finding(finding)

        assert len(engagement.findings) == 1
        assert engagement.findings[0].id == "FIND-001"

    def test_engagement_add_task(self, valid_engagement_data):
        """Test add_task method."""
        engagement = Engagement(**valid_engagement_data)
        task = Task(id="TASK-001", type=TaskType.NETWORK_DISCOVERY)
        engagement.add_task(task)

        assert len(engagement.tasks) == 1
        assert engagement.tasks[0].id == "TASK-001"

    def test_engagement_add_host(self, valid_engagement_data):
        """Test add_host method."""
        engagement = Engagement(**valid_engagement_data)
        engagement.add_host("192.168.1.10")
        engagement.add_host("192.168.1.11")

        assert len(engagement.hosts_discovered) == 2
        assert "192.168.1.10" in engagement.hosts_discovered

        # Adding same host again shouldn't duplicate
        engagement.add_host("192.168.1.10")
        assert len(engagement.hosts_discovered) == 2

    def test_engagement_get_finding_by_id(self, valid_engagement_data, valid_evidence):
        """Test get_finding_by_id method."""
        engagement = Engagement(**valid_engagement_data)
        finding = Finding(
            id="FIND-001",
            title="Test Finding",
            severity=FindingSeverity.MEDIUM,
            confidence=0.9,
            evidence=valid_evidence
        )
        engagement.add_finding(finding)

        result = engagement.get_finding_by_id("FIND-001")
        assert result is not None
        assert result.id == "FIND-001"

        result = engagement.get_finding_by_id("FIND-999")
        assert result is None

    def test_engagement_get_task_by_id(self, valid_engagement_data):
        """Test get_task_by_id method."""
        engagement = Engagement(**valid_engagement_data)
        task = Task(id="TASK-001", type=TaskType.NETWORK_DISCOVERY)
        engagement.add_task(task)

        result = engagement.get_task_by_id("TASK-001")
        assert result is not None
        assert result.id == "TASK-001"

        result = engagement.get_task_by_id("TASK-999")
        assert result is None

    def test_engagement_get_findings_by_status(self, valid_engagement_data, valid_evidence):
        """Test get_findings_by_status method."""
        engagement = Engagement(**valid_engagement_data)

        # Add findings with different statuses
        finding1 = Finding(
            id="FIND-001",
            title="Test Finding 1",
            severity=FindingSeverity.MEDIUM,
            confidence=0.9,
            evidence=valid_evidence,
            status=FindingStatus.CONFIRMED
        )
        finding2 = Finding(
            id="FIND-002",
            title="Test Finding 2",
            severity=FindingSeverity.LOW,
            confidence=0.8,
            evidence=valid_evidence,
            status=FindingStatus.PENDING_REVIEW
        )
        engagement.add_finding(finding1)
        engagement.add_finding(finding2)

        confirmed = engagement.get_findings_by_status(FindingStatus.CONFIRMED)
        assert len(confirmed) == 1
        assert confirmed[0].id == "FIND-001"

        pending = engagement.get_findings_by_status(FindingStatus.PENDING_REVIEW)
        assert len(pending) == 1
        assert pending[0].id == "FIND-002"

    def test_engagement_get_tasks_by_status(self, valid_engagement_data):
        """Test get_tasks_by_status method."""
        engagement = Engagement(**valid_engagement_data)

        # Add tasks with different statuses
        task1 = Task(
            id="TASK-001",
            type=TaskType.NETWORK_DISCOVERY,
            status=TaskStatus.COMPLETED,
            command="nmap -sn 192.168.1.0/24"
        )
        task2 = Task(
            id="TASK-002",
            type=TaskType.SMB_ENUM,
            status=TaskStatus.PENDING
        )
        engagement.add_task(task1)
        engagement.add_task(task2)

        completed = engagement.get_tasks_by_status(TaskStatus.COMPLETED)
        assert len(completed) == 1
        assert completed[0].id == "TASK-001"

        pending = engagement.get_tasks_by_status(TaskStatus.PENDING)
        assert len(pending) == 1
        assert pending[0].id == "TASK-002"

    def test_engagement_state_enum(self, valid_scope):
        """Test all engagement state values work."""
        for state in EngagementState:
            engagement = Engagement(
                id="eng-001",
                name="Test",
                scope=valid_scope,
                state=state
            )
            assert engagement.state == state


class TestModelSerialization:
    """Tests for model serialization and deserialization."""

    def test_finding_model_dump(self, valid_evidence):
        """Test Finding serialization."""
        finding = Finding(
            id="FIND-001",
            title="Test Finding",
            severity=FindingSeverity.HIGH,
            confidence=0.95,
            evidence=valid_evidence
        )

        data = finding.model_dump()
        assert data["id"] == "FIND-001"
        assert data["severity"] == FindingSeverity.HIGH

    def test_finding_model_json(self, valid_evidence):
        """Test Finding JSON serialization."""
        finding = Finding(
            id="FIND-001",
            title="Test Finding",
            severity=FindingSeverity.HIGH,
            confidence=0.95,
            evidence=valid_evidence
        )

        json_str = finding.model_dump_json()
        assert "FIND-001" in json_str
        assert "Test Finding" in json_str

    def test_engagement_model_dump(self):
        """Test Engagement serialization."""
        engagement = Engagement(
            id="eng-001",
            name="Test",
            scope=Scope(networks=["10.0.0.0/24"])
        )

        data = engagement.model_dump()
        assert data["id"] == "eng-001"
        assert data["name"] == "Test"

    def test_tool_result_model_dump(self):
        """Test ToolResult serialization."""
        result = ToolResult(
            tool="nmap",
            command="nmap -sn localhost",
            exit_code=0,
            stdout="Host is up"
        )

        data = result.model_dump()
        assert data["tool"] == "nmap"
        assert data["stdout"] == "Host is up"


# Fixtures for reuse across test classes
@pytest.fixture
def valid_evidence():
    """Create valid evidence for testing."""
    return Evidence(command="crackmapexec smb 192.168.1.10")


class TestImportFromModule:
    """Tests for importing models from the main module."""

    def test_import_from_main_module(self):
        """Test that models can be imported from pentest_workflow."""
        from pentest_workflow import (
            Engagement,
            Finding,
            Task,
            ToolResult,
            LearnedRule,
            FindingSeverity,
            FindingStatus,
            TaskStatus,
        )

        # Just verify they're the correct classes
        assert Engagement.__name__ == "Engagement"
        assert Finding.__name__ == "Finding"
        assert Task.__name__ == "Task"
        assert ToolResult.__name__ == "ToolResult"
        assert LearnedRule.__name__ == "LearnedRule"

    def test_create_engagement_from_import(self):
        """Test creating Engagement after import from main module."""
        from pentest_workflow import Engagement, Scope

        engagement = Engagement(
            id="eng-test",
            name="Test Engagement",
            scope=Scope(networks=["10.0.0.0/24"])
        )
        assert engagement.id == "eng-test"

    def test_create_finding_from_import(self):
        """Test creating Finding after import from main module."""
        from pentest_workflow import Finding, Evidence, FindingSeverity

        finding = Finding(
            id="FIND-TEST",
            title="Test",
            severity=FindingSeverity.MEDIUM,
            confidence=0.9,
            evidence=Evidence(command="test")
        )
        assert finding.id == "FIND-TEST"
