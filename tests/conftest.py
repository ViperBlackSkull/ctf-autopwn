"""
Pytest fixtures for common test data.

This module provides reusable fixtures for testing the Pentest Workflow application.
Fixtures create realistic test data for engagements, findings, tasks, and evidence.

Usage:
    def test_with_engagement(engagement):
        assert engagement.id == "eng-test-001"

    def test_with_finding(finding):
        assert finding.severity == FindingSeverity.HIGH
"""

import tempfile
from datetime import datetime, timedelta
from pathlib import Path
from typing import Generator

import pytest

from pentest_workflow.models import (
    Engagement,
    EngagementState,
    EngagementStateData,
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
# Engagement Fixtures
# ============================================================================

@pytest.fixture
def scope() -> Scope:
    """
    Create a test scope with network ranges.

    Returns:
        Scope with default test networks.
    """
    return Scope(
        networks=["192.168.1.0/24", "10.0.0.0/16"],
        excluded=["192.168.1.1", "192.168.1.254"]
    )


@pytest.fixture
def engagement(scope: Scope) -> Engagement:
    """
    Create a test engagement with realistic data.

    Returns:
        Engagement configured for testing.
    """
    return Engagement(
        id="eng-test-001",
        name="Test Internal Pentest",
        scope=scope,
        state=EngagementState.INITIALIZED,
        notes=["Initial engagement setup"],
        metadata={
            "client": "Test Client",
            "start_date": "2024-01-15",
        }
    )


@pytest.fixture
def running_engagement(scope: Scope) -> Engagement:
    """
    Create a test engagement in RUNNING state with some discovered hosts.

    Returns:
        Engagement in RUNNING state with hosts and tasks.
    """
    engagement = Engagement(
        id="eng-running-001",
        name="Running Test Engagement",
        scope=scope,
        state=EngagementState.RUNNING,
        state_data=EngagementStateData(
            phase="enumeration",
            current_task="TASK-002",
            progress="2/5"
        ),
        hosts_discovered=["192.168.1.10", "192.168.1.20", "192.168.1.30"],
        started_at=datetime.now() - timedelta(hours=2),
        notes=["Engagement started", "Network discovery completed"],
    )

    # Add a pending task
    engagement.add_task(Task(
        id="TASK-001",
        type=TaskType.NETWORK_DISCOVERY,
        status=TaskStatus.COMPLETED,
        command="nmap -sn 192.168.1.0/24",
        result_summary="Found 3 hosts"
    ))

    engagement.add_task(Task(
        id="TASK-002",
        type=TaskType.PORT_SCAN,
        status=TaskStatus.RUNNING,
        command="nmap -sV -p- 192.168.1.10"
    ))

    return engagement


@pytest.fixture
def engagement_with_findings(running_engagement: Engagement, finding: Finding) -> Engagement:
    """
    Create a test engagement with findings already added.

    Returns:
        Engagement with findings.
    """
    running_engagement.add_finding(finding)
    return running_engagement


# ============================================================================
# Finding Fixtures
# ============================================================================

@pytest.fixture
def evidence() -> Evidence:
    """
    Create test evidence for a finding.

    Returns:
        Evidence with command and raw output.
    """
    return Evidence(
        command="nmap --script vuln 192.168.1.10",
        raw_output="Vulnerability found: SMB signing disabled",
        terminal_output="evidence/FIND-001/output.txt",
        sha256="a" * 64,  # Mock SHA256 hash
    )


@pytest.fixture
def finding(evidence: Evidence) -> Finding:
    """
    Create a test finding with HIGH severity.

    Returns:
        Finding configured for testing.
    """
    return Finding(
        id="FIND-001",
        title="SMB Signing Disabled",
        description="SMB signing is not required on the target host, "
                    "which could allow man-in-the-middle attacks.",
        severity=FindingSeverity.HIGH,
        confidence=0.95,
        status=FindingStatus.PENDING_REVIEW,
        affected_hosts=["192.168.1.10"],
        evidence=evidence,
        tags=["smb", "network", "mitigation"],
        references=["CVE-2020-1234"]
    )


@pytest.fixture
def critical_finding(evidence: Evidence) -> Finding:
    """
    Create a test finding with CRITICAL severity.

    Returns:
        Critical severity finding.
    """
    return Finding(
        id="FIND-CRITICAL-001",
        title="Remote Code Execution Vulnerability",
        description="A critical RCE vulnerability was found in the web application.",
        severity=FindingSeverity.CRITICAL,
        confidence=0.98,
        status=FindingStatus.PENDING_REVIEW,
        affected_hosts=["192.168.1.20"],
        evidence=evidence,
        tags=["rce", "web", "critical"],
    )


@pytest.fixture
def confirmed_finding(finding: Finding) -> Finding:
    """
    Create a confirmed finding with validation data.

    Returns:
        Finding in CONFIRMED status with validation.
    """
    finding.status = FindingStatus.CONFIRMED
    finding.validation = Validation(
        method=ValidationMethod.RE_RUN,
        result=ValidationResult.CONFIRMED,
        confidence=0.99,
        details="Re-ran scan and confirmed vulnerability still exists"
    )
    return finding


@pytest.fixture
def rejected_finding(evidence: Evidence) -> Finding:
    """
    Create a rejected finding (false positive).

    Returns:
        Finding in FALSE_POSITIVE status.
    """
    return Finding(
        id="FIND-FP-001",
        title="Potential SQL Injection",
        description="Initial scan indicated SQL injection but manual testing disproved it.",
        severity=FindingSeverity.MEDIUM,
        confidence=0.4,  # Low confidence
        status=FindingStatus.FALSE_POSITIVE,
        affected_hosts=["192.168.1.30"],
        evidence=evidence,
        validation=Validation(
            method=ValidationMethod.MANUAL,
            result=ValidationResult.CANNOT_REPRODUCE,
            details="Manual testing showed this was a false positive"
        ),
        tags=["sqli", "web", "false-positive"]
    )


# ============================================================================
# Task Fixtures
# ============================================================================

@pytest.fixture
def task() -> Task:
    """
    Create a test task in PENDING status.

    Returns:
        Task configured for testing.
    """
    return Task(
        id="TASK-001",
        type=TaskType.NETWORK_DISCOVERY,
        status=TaskStatus.PENDING,
        tool="nmap",
        dependencies=[]
    )


@pytest.fixture
def running_task() -> Task:
    """
    Create a test task in RUNNING status.

    Returns:
        Task in RUNNING status with start time.
    """
    return Task(
        id="TASK-RUNNING-001",
        type=TaskType.PORT_SCAN,
        status=TaskStatus.RUNNING,
        tool="nmap",
        command="nmap -sV -p- 192.168.1.10",
        evidence_path="evidence/TASK-RUNNING-001",
        started_at=datetime.now() - timedelta(minutes=15),
    )


@pytest.fixture
def completed_task() -> Task:
    """
    Create a test task in COMPLETED status.

    Returns:
        Task in COMPLETED status with timing info.
    """
    return Task(
        id="TASK-COMPLETE-001",
        type=TaskType.SMB_ENUM,
        status=TaskStatus.COMPLETED,
        tool="crackmapexec",
        command="crackmapexec smb 192.168.1.0/24",
        evidence_path="evidence/TASK-COMPLETE-001",
        started_at=datetime.now() - timedelta(hours=1),
        completed_at=datetime.now() - timedelta(minutes=45),
        result_summary="Found 2 SMB hosts with signing disabled"
    )


@pytest.fixture
def failed_task() -> Task:
    """
    Create a test task that FAILED.

    Returns:
        Task in FAILED status with error message.
    """
    return Task(
        id="TASK-FAILED-001",
        type=TaskType.WEB_ENUM,
        status=TaskStatus.FAILED,
        tool="nikto",
        command="nikto -h http://192.168.1.10",
        evidence_path="evidence/TASK-FAILED-001",
        started_at=datetime.now() - timedelta(minutes=30),
        error_message="Tool timed out after 300 seconds"
    )


# ============================================================================
# Tool Result Fixtures
# ============================================================================

@pytest.fixture
def tool_result() -> ToolResult:
    """
    Create a successful tool result.

    Returns:
        ToolResult with exit code 0.
    """
    return ToolResult(
        tool="nmap",
        command="nmap -sn 192.168.1.0/24",
        exit_code=0,
        stdout="Starting Nmap scan...\nHost: 192.168.1.10 is up\nHost: 192.168.1.20 is up",
        stderr="",
        duration_seconds=5.5,
        success=True
    )


@pytest.fixture
def failed_tool_result() -> ToolResult:
    """
    Create a failed tool result.

    Returns:
        ToolResult with non-zero exit code.
    """
    return ToolResult(
        tool="nmap",
        command="nmap -sn invalid-host",
        exit_code=1,
        stdout="",
        stderr="Failed to resolve host: invalid-host",
        duration_seconds=1.2,
        success=False
    )


# ============================================================================
# Directory Fixtures
# ============================================================================

@pytest.fixture
def evidence_dir() -> Generator[Path, None, None]:
    """
    Create a temporary evidence directory with auto-cleanup.

    Yields:
        Path to the temporary evidence directory.
    """
    with tempfile.TemporaryDirectory(prefix="evidence_") as tmpdir:
        evidence_path = Path(tmpdir) / "evidence"
        evidence_path.mkdir(parents=True, exist_ok=True)
        yield evidence_path


@pytest.fixture
def temp_engagement_dir() -> Generator[Path, None, None]:
    """
    Create a temporary directory for engagement storage with auto-cleanup.

    Yields:
        Path to the temporary directory.
    """
    with tempfile.TemporaryDirectory(prefix="engagement_") as tmpdir:
        yield Path(tmpdir)


@pytest.fixture
def temp_output_dir() -> Generator[Path, None, None]:
    """
    Create a temporary output directory with auto-cleanup.

    Yields:
        Path to the temporary output directory.
    """
    with tempfile.TemporaryDirectory(prefix="output_") as tmpdir:
        output_path = Path(tmpdir) / "output"
        output_path.mkdir(parents=True, exist_ok=True)
        yield output_path


# ============================================================================
# Auto-used Fixtures
# ============================================================================

@pytest.fixture(autouse=True)
def reset_singletons():
    """
    Automatically reset any singleton instances between tests.

    This fixture runs automatically before each test to ensure
    test isolation.
    """
    # Currently no singletons to reset, but this is here
    # for future use if needed
    yield


# ============================================================================
# Helper Fixtures
# ============================================================================

@pytest.fixture
def sample_hosts() -> list[str]:
    """
    Create a list of sample host IPs for testing.

    Returns:
        List of IP addresses.
    """
    return [
        "192.168.1.10",
        "192.168.1.20",
        "192.168.1.30",
        "192.168.1.100",
        "192.168.1.254",
    ]


@pytest.fixture
def sample_ports() -> list[int]:
    """
    Create a list of sample ports for testing.

    Returns:
        List of port numbers.
    """
    return [22, 80, 443, 445, 3389, 8080]


# ============================================================================
# Export list for clarity
# ============================================================================

__all__ = [
    # Engagement fixtures
    "scope",
    "engagement",
    "running_engagement",
    "engagement_with_findings",
    # Finding fixtures
    "evidence",
    "finding",
    "critical_finding",
    "confirmed_finding",
    "rejected_finding",
    # Task fixtures
    "task",
    "running_task",
    "completed_task",
    "failed_task",
    # Tool result fixtures
    "tool_result",
    "failed_tool_result",
    # Directory fixtures
    "evidence_dir",
    "temp_engagement_dir",
    "temp_output_dir",
    # Helper fixtures
    "sample_hosts",
    "sample_ports",
]
