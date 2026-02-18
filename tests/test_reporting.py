"""
Tests for the ReportGenerator class.

This module tests:
1. ReportGenerator initialization
2. Report generation from engagement path
3. Report generation from context
4. Template rendering with various data
5. Error handling
"""

import pytest
import tempfile
from datetime import datetime
from pathlib import Path

from pentest_workflow.reporting import ReportGenerator, ReportGenerationError, RiskLevel
from pentest_workflow.engagement_context import EngagementContext, Configuration, Phase
from pentest_workflow.engagement_store import EngagementStore
from pentest_workflow.models import (
    Engagement,
    Finding,
    Task,
    Scope,
    Evidence,
    FindingSeverity,
    FindingStatus,
    TaskStatus,
    TaskType,
)


class TestReportGeneratorInit:
    """Tests for ReportGenerator initialization."""

    def test_init_with_engagement_path(self, tmp_path):
        """Test initialization with engagement path."""
        generator = ReportGenerator(engagement_path=tmp_path)
        assert generator._engagement_path == tmp_path
        assert generator._context is None

    def test_init_with_context(self, tmp_path):
        """Test initialization with pre-loaded context."""
        context = EngagementContext()
        generator = ReportGenerator(engagement_path=tmp_path, context=context)
        assert generator._context is context
        assert generator._engagement_path == tmp_path

    def test_init_with_only_context(self):
        """Test initialization with only context (no path)."""
        context = EngagementContext()
        generator = ReportGenerator(context=context)
        assert generator._context is context
        assert generator._engagement_path is None

    def test_init_raises_without_path_or_context(self):
        """Test that initialization raises without path or context."""
        with pytest.raises(ValueError, match="Either engagement_path or context"):
            ReportGenerator()

    def test_init_with_custom_template_path(self, tmp_path):
        """Test initialization with custom template path."""
        generator = ReportGenerator(
            engagement_path=tmp_path,
            template_path=tmp_path,
        )
        assert generator._template_dir == tmp_path

    def test_init_with_custom_report_filename(self, tmp_path):
        """Test initialization with custom report filename."""
        generator = ReportGenerator(
            engagement_path=tmp_path,
            report_filename="custom_report.md",
        )
        assert generator._report_filename == "custom_report.md"


class TestReportGeneratorGenerate:
    """Tests for report generation."""

    @pytest.fixture
    def engagement_with_data(self, tmp_path):
        """Create an engagement directory with context data."""
        context = EngagementContext(
            current_phase=Phase.REPORTING,
            progress="10/10 tasks completed",
            hosts=["192.168.1.10", "192.168.1.20"],
            configuration=Configuration(
                name="Test Engagement",
                output_dir=str(tmp_path / "output"),
                evidence_dir=str(tmp_path / "evidence"),
            ),
            findings=[
                {
                    "id": "FIND-001",
                    "title": "SSH Weak Cipher",
                    "description": "SSH server supports weak ciphers",
                    "severity": "Medium",
                    "confidence": 0.95,
                    "status": "confirmed",
                    "affected_hosts": ["192.168.1.10"],
                    "evidence": {
                        "command": "nmap --script ssh2-enum-algos 192.168.1.10",
                        "terminal_output": "evidence/TASK-001/output.txt",
                        "sha256": "a" * 64,
                    },
                    "tags": ["ssh", "encryption"],
                    "references": ["CVE-2023-1234"],
                },
                {
                    "id": "FIND-002",
                    "title": "Open SMB Port",
                    "description": "SMB service exposed",
                    "severity": "Low",
                    "confidence": 0.80,
                    "status": "pending_review",
                    "affected_hosts": ["192.168.1.20"],
                    "evidence": {
                        "command": "nmap -p 445 192.168.1.20",
                    },
                },
            ],
            tasks=[
                {
                    "id": "TASK-001",
                    "type": "port_scan",
                    "status": "completed",
                    "tool": "nmap",
                    "command": "nmap -sV -sC 192.168.1.0/24",
                },
            ],
            metadata={
                "engagement_id": "eng-2024-test",
                "scope": {
                    "networks": ["192.168.1.0/24"],
                    "excluded": ["192.168.1.1"],
                },
                "notes": ["Initial scan completed"],
                "started_at": datetime(2024, 1, 1, 9, 0, 0).isoformat(),
            },
        )

        store = EngagementStore()
        store.save(context, tmp_path)
        return tmp_path

    def test_generate_creates_report_file(self, engagement_with_data):
        """Test that generate() creates a report.md file."""
        generator = ReportGenerator(engagement_path=engagement_with_data)
        report_path = generator.generate()

        assert report_path.exists()
        assert report_path.name == "report.md"
        assert report_path.parent == engagement_with_data

    def test_generate_report_has_content(self, engagement_with_data):
        """Test that generated report has content."""
        generator = ReportGenerator(engagement_path=engagement_with_data)
        report_path = generator.generate()

        content = report_path.read_text()
        assert len(content) > 0

    def test_generate_report_includes_engagement_id(self, engagement_with_data):
        """Test that report includes engagement ID."""
        generator = ReportGenerator(engagement_path=engagement_with_data)
        report_path = generator.generate()

        content = report_path.read_text()
        assert "eng-2024-test" in content

    def test_generate_report_includes_engagement_name(self, engagement_with_data):
        """Test that report includes engagement name."""
        generator = ReportGenerator(engagement_path=engagement_with_data)
        report_path = generator.generate()

        content = report_path.read_text()
        assert "Test Engagement" in content

    def test_generate_report_includes_findings(self, engagement_with_data):
        """Test that report includes findings."""
        generator = ReportGenerator(engagement_path=engagement_with_data)
        report_path = generator.generate()

        content = report_path.read_text()
        assert "FIND-001" in content
        assert "SSH Weak Cipher" in content
        assert "FIND-002" in content
        assert "Open SMB Port" in content

    def test_generate_report_includes_severity_levels(self, engagement_with_data):
        """Test that report includes severity levels."""
        generator = ReportGenerator(engagement_path=engagement_with_data)
        report_path = generator.generate()

        content = report_path.read_text()
        assert "Medium" in content
        assert "Low" in content

    def test_generate_report_includes_hosts(self, engagement_with_data):
        """Test that report includes discovered hosts."""
        generator = ReportGenerator(engagement_path=engagement_with_data)
        report_path = generator.generate()

        content = report_path.read_text()
        assert "192.168.1.10" in content
        assert "192.168.1.20" in content

    def test_generate_report_includes_scope(self, engagement_with_data):
        """Test that report includes scope information."""
        generator = ReportGenerator(engagement_path=engagement_with_data)
        report_path = generator.generate()

        content = report_path.read_text()
        assert "192.168.1.0/24" in content
        assert "192.168.1.1" in content

    def test_generate_report_includes_tasks(self, engagement_with_data):
        """Test that report includes task information."""
        generator = ReportGenerator(engagement_path=engagement_with_data)
        report_path = generator.generate()

        content = report_path.read_text()
        assert "TASK-001" in content
        assert "nmap" in content

    def test_generate_with_custom_executive_summary(self, engagement_with_data):
        """Test generating report with custom executive summary."""
        generator = ReportGenerator(engagement_path=engagement_with_data)
        report_path = generator.generate(
            executive_summary="This is a custom executive summary."
        )

        content = report_path.read_text()
        assert "custom executive summary" in content

    def test_generate_with_custom_methodology(self, engagement_with_data):
        """Test generating report with custom methodology."""
        generator = ReportGenerator(engagement_path=engagement_with_data)
        report_path = generator.generate(
            methodology="Custom methodology description."
        )

        content = report_path.read_text()
        assert "Custom methodology" in content

    def test_generate_with_context_object(self, tmp_path):
        """Test generating report directly from context object."""
        context = EngagementContext(
            current_phase=Phase.REPORTING,
            configuration=Configuration(name="Direct Context Test"),
            metadata={
                "engagement_id": "eng-direct-test",
                "scope": {"networks": ["10.0.0.0/24"]},
            },
            findings=[
                {
                    "id": "FIND-DIR",
                    "title": "Direct Finding",
                    "severity": "High",
                    "confidence": 0.9,
                    "evidence": {"command": "test"},
                }
            ],
        )

        generator = ReportGenerator(
            engagement_path=tmp_path,
            context=context,
        )
        report_path = generator.generate()

        content = report_path.read_text()
        assert "eng-direct-test" in content
        assert "Direct Context Test" in content
        assert "FIND-DIR" in content

    def test_generate_with_only_context_no_path(self):
        """Test generating report with only context, no path."""
        context = EngagementContext(
            current_phase=Phase.REPORTING,
            configuration=Configuration(name="No Path Test"),
            metadata={
                "engagement_id": "eng-no-path",
            },
        )

        generator = ReportGenerator(context=context)
        report_path = generator.generate()

        # Should create report in current directory
        assert report_path.name == "report.md"

        # Clean up
        if report_path.exists():
            report_path.unlink()

    def test_generate_raises_without_context(self, tmp_path):
        """Test that generate raises when no context can be loaded."""
        generator = ReportGenerator(engagement_path=tmp_path)

        with pytest.raises(ReportGenerationError, match="No engagement context"):
            generator.generate()


class TestReportGeneratorGenerateToString:
    """Tests for generate_to_string method."""

    def test_generate_to_string_returns_content(self, tmp_path):
        """Test that generate_to_string returns report content."""
        context = EngagementContext(
            current_phase=Phase.REPORTING,
            configuration=Configuration(name="String Test"),
            metadata={
                "engagement_id": "eng-string-test",
                "scope": {"networks": ["10.0.0.0/24"]},
            },
        )

        store = EngagementStore()
        store.save(context, tmp_path)

        generator = ReportGenerator(engagement_path=tmp_path)
        content = generator.generate_to_string()

        assert isinstance(content, str)
        assert "eng-string-test" in content
        assert "String Test" in content

    def test_generate_to_string_does_not_create_file(self, tmp_path):
        """Test that generate_to_string does not create a file."""
        context = EngagementContext(
            current_phase=Phase.REPORTING,
            configuration=Configuration(name="No File Test"),
            metadata={
                "engagement_id": "eng-no-file",
            },
        )

        store = EngagementStore()
        store.save(context, tmp_path)

        generator = ReportGenerator(engagement_path=tmp_path)
        generator.generate_to_string()

        report_path = tmp_path / "report.md"
        assert not report_path.exists()


class TestReportGeneratorErrorHandling:
    """Tests for error handling."""

    def test_raises_on_missing_engagement(self, tmp_path):
        """Test that error is raised when engagement doesn't exist."""
        generator = ReportGenerator(engagement_path=tmp_path)

        with pytest.raises(ReportGenerationError):
            generator.generate()

    def test_handles_empty_findings(self, tmp_path):
        """Test handling of engagements with no findings."""
        context = EngagementContext(
            current_phase=Phase.REPORTING,
            configuration=Configuration(name="Empty Findings"),
            metadata={"engagement_id": "eng-empty"},
            findings=[],
        )

        store = EngagementStore()
        store.save(context, tmp_path)

        generator = ReportGenerator(engagement_path=tmp_path)
        report_path = generator.generate()

        content = report_path.read_text()
        assert "No findings" in content or "0" in content

    def test_handles_empty_hosts(self, tmp_path):
        """Test handling of engagements with no discovered hosts."""
        context = EngagementContext(
            current_phase=Phase.REPORTING,
            configuration=Configuration(name="Empty Hosts"),
            metadata={"engagement_id": "eng-empty-hosts"},
            hosts=[],
        )

        store = EngagementStore()
        store.save(context, tmp_path)

        generator = ReportGenerator(engagement_path=tmp_path)
        report_path = generator.generate()

        # Should generate without error
        assert report_path.exists()
        content = report_path.read_text()
        assert len(content) > 0

    def test_handles_finding_with_minimal_data(self, tmp_path):
        """Test handling of findings with minimal data."""
        context = EngagementContext(
            current_phase=Phase.REPORTING,
            configuration=Configuration(name="Minimal Finding"),
            metadata={"engagement_id": "eng-minimal"},
            findings=[
                # Minimal finding dict
                {"id": "FIND-MIN", "title": "Minimal"},
            ],
        )

        store = EngagementStore()
        store.save(context, tmp_path)

        generator = ReportGenerator(engagement_path=tmp_path)
        report_path = generator.generate()

        content = report_path.read_text()
        assert "FIND-MIN" in content
        assert "Minimal" in content


class TestReportGeneratorWithPydanticModels:
    """Tests using Pydantic model objects directly."""

    def test_with_pydantic_finding(self, tmp_path):
        """Test with Pydantic Finding model."""
        finding = Finding(
            id="FIND-PYDANTIC",
            title="Pydantic Finding",
            description="Created with Pydantic model",
            severity=FindingSeverity.HIGH,
            confidence=0.95,
            status=FindingStatus.CONFIRMED,
            affected_hosts=["10.0.0.1"],
            evidence=Evidence(
                command="test-command",
                terminal_output="evidence/test.txt",
                sha256="b" * 64,
            ),
            tags=["test"],
            references=["https://example.com"],
        )

        context = EngagementContext(
            current_phase=Phase.REPORTING,
            configuration=Configuration(name="Pydantic Test"),
            metadata={"engagement_id": "eng-pydantic"},
            findings=[finding],  # Pass Pydantic model directly
        )

        # Use context directly instead of saving/loading
        generator = ReportGenerator(engagement_path=tmp_path, context=context)
        report_path = generator.generate()

        content = report_path.read_text()
        assert "FIND-PYDANTIC" in content
        assert "Pydantic Finding" in content
        assert "High" in content
        assert "10.0.0.1" in content

    def test_with_pydantic_task(self, tmp_path):
        """Test with Pydantic Task model."""
        task = Task(
            id="TASK-PYDANTIC",
            type=TaskType.PORT_SCAN,
            status=TaskStatus.COMPLETED,
            tool="nmap",
            command="nmap -sV target",
        )

        context = EngagementContext(
            current_phase=Phase.REPORTING,
            configuration=Configuration(name="Task Test"),
            metadata={"engagement_id": "eng-task"},
            tasks=[task],  # Pass Pydantic model directly
        )

        # Use context directly instead of saving/loading
        generator = ReportGenerator(engagement_path=tmp_path, context=context)
        report_path = generator.generate()

        content = report_path.read_text()
        assert "TASK-PYDANTIC" in content


class TestReportGeneratorReportSections:
    """Tests for required report sections."""

    @pytest.fixture
    def setup_engagement(self, tmp_path):
        """Create a basic engagement for section tests."""
        context = EngagementContext(
            current_phase=Phase.REPORTING,
            configuration=Configuration(name="Section Test"),
            metadata={
                "engagement_id": "eng-sections",
                "scope": {"networks": ["192.168.1.0/24"]},
                "notes": ["Test note"],
            },
            hosts=["192.168.1.1"],
            findings=[
                {
                    "id": "FIND-001",
                    "title": "Test Finding",
                    "severity": "Medium",
                    "confidence": 0.9,
                    "evidence": {"command": "test"},
                }
            ],
        )

        store = EngagementStore()
        store.save(context, tmp_path)
        return tmp_path

    def test_report_has_executive_summary_section(self, setup_engagement):
        """Test that report includes executive summary section."""
        generator = ReportGenerator(engagement_path=setup_engagement)
        content = generator.generate_to_string()
        assert "Executive Summary" in content

    def test_report_has_methodology_section(self, setup_engagement):
        """Test that report includes methodology section."""
        generator = ReportGenerator(engagement_path=setup_engagement)
        content = generator.generate_to_string()
        assert "Methodology" in content

    def test_report_has_findings_section(self, setup_engagement):
        """Test that report includes findings section."""
        generator = ReportGenerator(engagement_path=setup_engagement)
        content = generator.generate_to_string()
        assert "Findings" in content

    def test_report_has_evidence_section(self, setup_engagement):
        """Test that report includes evidence section."""
        generator = ReportGenerator(engagement_path=setup_engagement)
        content = generator.generate_to_string()
        assert "Evidence" in content

    def test_report_has_appendix_section(self, setup_engagement):
        """Test that report includes appendix section."""
        generator = ReportGenerator(engagement_path=setup_engagement)
        content = generator.generate_to_string()
        assert "Appendix" in content

    def test_report_has_table_of_contents(self, setup_engagement):
        """Test that report includes table of contents."""
        generator = ReportGenerator(engagement_path=setup_engagement)
        content = generator.generate_to_string()
        assert "Table of Contents" in content


class TestReportGeneratorSeverityFiltering:
    """Tests for severity filtering functionality."""

    @pytest.fixture
    def engagement_with_various_severities(self, tmp_path):
        """Create an engagement with findings of various severity levels."""
        context = EngagementContext(
            current_phase=Phase.REPORTING,
            configuration=Configuration(name="Severity Filter Test"),
            metadata={
                "engagement_id": "eng-severity-test",
                "scope": {"networks": ["192.168.1.0/24"]},
            },
            hosts=["192.168.1.1", "192.168.1.2", "192.168.1.3", "192.168.1.4", "192.168.1.5"],
            findings=[
                {
                    "id": "FIND-CRITICAL",
                    "title": "Critical Finding",
                    "description": "A critical severity finding",
                    "severity": "Critical",
                    "confidence": 0.99,
                    "status": "confirmed",
                    "affected_hosts": ["192.168.1.1"],
                    "evidence": {"command": "test-critical"},
                },
                {
                    "id": "FIND-HIGH",
                    "title": "High Finding",
                    "description": "A high severity finding",
                    "severity": "High",
                    "confidence": 0.90,
                    "status": "confirmed",
                    "affected_hosts": ["192.168.1.2"],
                    "evidence": {"command": "test-high"},
                },
                {
                    "id": "FIND-MEDIUM",
                    "title": "Medium Finding",
                    "description": "A medium severity finding",
                    "severity": "Medium",
                    "confidence": 0.80,
                    "status": "pending_review",
                    "affected_hosts": ["192.168.1.3"],
                    "evidence": {"command": "test-medium"},
                },
                {
                    "id": "FIND-LOW",
                    "title": "Low Finding",
                    "description": "A low severity finding",
                    "severity": "Low",
                    "confidence": 0.70,
                    "status": "pending_review",
                    "affected_hosts": ["192.168.1.4"],
                    "evidence": {"command": "test-low"},
                },
                {
                    "id": "FIND-INFO",
                    "title": "Info Finding",
                    "description": "An informational finding",
                    "severity": "Info",
                    "confidence": 0.60,
                    "status": "pending_review",
                    "affected_hosts": ["192.168.1.5"],
                    "evidence": {"command": "test-info"},
                },
            ],
        )

        store = EngagementStore()
        store.save(context, tmp_path)
        return tmp_path

    def test_filter_by_critical_only(self, engagement_with_various_severities):
        """Test filtering to only Critical findings."""
        generator = ReportGenerator(engagement_path=engagement_with_various_severities)
        content = generator.generate_to_string(
            severity_filter=[FindingSeverity.CRITICAL]
        )

        assert "FIND-CRITICAL" in content
        assert "Critical Finding" in content
        assert "FIND-HIGH" not in content
        assert "FIND-MEDIUM" not in content
        assert "FIND-LOW" not in content
        assert "FIND-INFO" not in content

    def test_filter_by_critical_and_high(self, engagement_with_various_severities):
        """Test filtering to Critical and High findings (OR logic)."""
        generator = ReportGenerator(engagement_path=engagement_with_various_severities)
        content = generator.generate_to_string(
            severity_filter=[FindingSeverity.CRITICAL, FindingSeverity.HIGH]
        )

        assert "FIND-CRITICAL" in content
        assert "FIND-HIGH" in content
        assert "FIND-MEDIUM" not in content
        assert "FIND-LOW" not in content
        assert "FIND-INFO" not in content

    def test_filter_by_multiple_severities(self, engagement_with_various_severities):
        """Test filtering by multiple severity levels."""
        generator = ReportGenerator(engagement_path=engagement_with_various_severities)
        content = generator.generate_to_string(
            severity_filter=[FindingSeverity.HIGH, FindingSeverity.MEDIUM, FindingSeverity.LOW]
        )

        assert "FIND-CRITICAL" not in content
        assert "FIND-HIGH" in content
        assert "FIND-MEDIUM" in content
        assert "FIND-LOW" in content
        assert "FIND-INFO" not in content

    def test_no_filter_includes_all_findings(self, engagement_with_various_severities):
        """Test that no filter includes all findings."""
        generator = ReportGenerator(engagement_path=engagement_with_various_severities)
        content = generator.generate_to_string()

        assert "FIND-CRITICAL" in content
        assert "FIND-HIGH" in content
        assert "FIND-MEDIUM" in content
        assert "FIND-LOW" in content
        assert "FIND-INFO" in content

    def test_filter_shows_included_count_in_report(self, engagement_with_various_severities):
        """Test that filtered report shows 'X of Y included' count."""
        generator = ReportGenerator(engagement_path=engagement_with_various_severities)
        content = generator.generate_to_string(
            severity_filter=[FindingSeverity.CRITICAL]
        )

        # Should show "1 of 5 included" for critical filter
        assert "1 of 5 included" in content
        assert "filtered by: Critical" in content

    def test_filter_shows_multiple_severities_in_header(self, engagement_with_various_severities):
        """Test that header shows multiple severity filters."""
        generator = ReportGenerator(engagement_path=engagement_with_various_severities)
        content = generator.generate_to_string(
            severity_filter=[FindingSeverity.CRITICAL, FindingSeverity.HIGH]
        )

        # Should show "2 of 5 included"
        assert "2 of 5 included" in content
        # Should show both severities in filter
        assert "Critical" in content
        assert "High" in content

    def test_no_filter_does_not_show_included_count(self, engagement_with_various_severities):
        """Test that unfiltered report does not show 'X of Y included' message."""
        generator = ReportGenerator(engagement_path=engagement_with_various_severities)
        content = generator.generate_to_string()

        # Should NOT show "X of Y included" when not filtered
        assert "of 5 included" not in content

    def test_filter_info_only(self, engagement_with_various_severities):
        """Test filtering to only Info findings."""
        generator = ReportGenerator(engagement_path=engagement_with_various_severities)
        content = generator.generate_to_string(
            severity_filter=[FindingSeverity.INFO]
        )

        assert "FIND-INFO" in content
        assert "FIND-CRITICAL" not in content
        assert "FIND-HIGH" not in content
        assert "FIND-MEDIUM" not in content
        assert "FIND-LOW" not in content

    def test_filter_with_empty_result(self, tmp_path):
        """Test filtering that results in no matching findings."""
        context = EngagementContext(
            current_phase=Phase.REPORTING,
            configuration=Configuration(name="Empty Filter Test"),
            metadata={"engagement_id": "eng-empty-filter"},
            findings=[
                {
                    "id": "FIND-LOW-1",
                    "title": "Low Finding 1",
                    "severity": "Low",
                    "evidence": {"command": "test"},
                },
                {
                    "id": "FIND-LOW-2",
                    "title": "Low Finding 2",
                    "severity": "Low",
                    "evidence": {"command": "test"},
                },
            ],
        )

        store = EngagementStore()
        store.save(context, tmp_path)

        generator = ReportGenerator(engagement_path=tmp_path)
        content = generator.generate_to_string(
            severity_filter=[FindingSeverity.CRITICAL]
        )

        # Should not contain the low findings
        assert "FIND-LOW-1" not in content
        assert "FIND-LOW-2" not in content
        # Should show "0 of 2 included"
        assert "0 of 2 included" in content


class TestRiskLevel:
    """Tests for RiskLevel enum."""

    def test_risk_level_values(self):
        """Test RiskLevel enum has correct values."""
        assert RiskLevel.CRITICAL.value == "Critical"
        assert RiskLevel.HIGH.value == "High"
        assert RiskLevel.MEDIUM.value == "Medium"
        assert RiskLevel.LOW.value == "Low"
        assert RiskLevel.MINIMAL.value == "Minimal"


class TestCalculateRiskLevel:
    """Tests for _calculate_risk_level method."""

    @pytest.fixture
    def generator(self, tmp_path):
        """Create a ReportGenerator instance."""
        context = EngagementContext(
            current_phase=Phase.REPORTING,
            configuration=Configuration(name="Risk Test"),
            metadata={"engagement_id": "eng-risk-test"},
        )
        return ReportGenerator(engagement_path=tmp_path, context=context)

    def test_critical_risk_with_critical_finding(self, generator):
        """Test that critical findings result in Critical risk."""
        findings = [
            Finding(
                id="FIND-001",
                title="Critical Issue",
                severity=FindingSeverity.CRITICAL,
                confidence=0.95,
                evidence=Evidence(command="test"),
            )
        ]
        risk = generator._calculate_risk_level(findings)
        assert risk == RiskLevel.CRITICAL

    def test_high_risk_with_high_finding(self, generator):
        """Test that high findings result in High risk."""
        findings = [
            Finding(
                id="FIND-001",
                title="High Issue",
                severity=FindingSeverity.HIGH,
                confidence=0.95,
                evidence=Evidence(command="test"),
            )
        ]
        risk = generator._calculate_risk_level(findings)
        assert risk == RiskLevel.HIGH

    def test_medium_risk_with_medium_finding(self, generator):
        """Test that medium findings result in Medium risk."""
        findings = [
            Finding(
                id="FIND-001",
                title="Medium Issue",
                severity=FindingSeverity.MEDIUM,
                confidence=0.95,
                evidence=Evidence(command="test"),
            )
        ]
        risk = generator._calculate_risk_level(findings)
        assert risk == RiskLevel.MEDIUM

    def test_low_risk_with_low_finding(self, generator):
        """Test that low findings result in Low risk."""
        findings = [
            Finding(
                id="FIND-001",
                title="Low Issue",
                severity=FindingSeverity.LOW,
                confidence=0.95,
                evidence=Evidence(command="test"),
            )
        ]
        risk = generator._calculate_risk_level(findings)
        assert risk == RiskLevel.LOW

    def test_minimal_risk_with_info_finding(self, generator):
        """Test that info findings result in Minimal risk."""
        findings = [
            Finding(
                id="FIND-001",
                title="Info Issue",
                severity=FindingSeverity.INFO,
                confidence=0.95,
                evidence=Evidence(command="test"),
            )
        ]
        risk = generator._calculate_risk_level(findings)
        assert risk == RiskLevel.MINIMAL

    def test_minimal_risk_with_no_findings(self, generator):
        """Test that no findings result in Minimal risk."""
        risk = generator._calculate_risk_level([])
        assert risk == RiskLevel.MINIMAL

    def test_critical_takes_precedence(self, generator):
        """Test that critical findings override other severities."""
        findings = [
            Finding(
                id="FIND-001",
                title="Low Issue",
                severity=FindingSeverity.LOW,
                confidence=0.95,
                evidence=Evidence(command="test"),
            ),
            Finding(
                id="FIND-002",
                title="Critical Issue",
                severity=FindingSeverity.CRITICAL,
                confidence=0.95,
                evidence=Evidence(command="test"),
            ),
            Finding(
                id="FIND-003",
                title="High Issue",
                severity=FindingSeverity.HIGH,
                confidence=0.95,
                evidence=Evidence(command="test"),
            ),
        ]
        risk = generator._calculate_risk_level(findings)
        assert risk == RiskLevel.CRITICAL

    def test_high_takes_precedence_over_medium(self, generator):
        """Test that high findings override medium and low."""
        findings = [
            Finding(
                id="FIND-001",
                title="Low Issue",
                severity=FindingSeverity.LOW,
                confidence=0.95,
                evidence=Evidence(command="test"),
            ),
            Finding(
                id="FIND-002",
                title="Medium Issue",
                severity=FindingSeverity.MEDIUM,
                confidence=0.95,
                evidence=Evidence(command="test"),
            ),
            Finding(
                id="FIND-003",
                title="High Issue",
                severity=FindingSeverity.HIGH,
                confidence=0.95,
                evidence=Evidence(command="test"),
            ),
        ]
        risk = generator._calculate_risk_level(findings)
        assert risk == RiskLevel.HIGH


class TestGenerateExecutiveSummary:
    """Tests for _generate_executive_summary method."""

    @pytest.fixture
    def generator(self, tmp_path):
        """Create a ReportGenerator instance."""
        context = EngagementContext(
            current_phase=Phase.REPORTING,
            configuration=Configuration(name="Summary Test Engagement"),
            metadata={"engagement_id": "eng-summary-test"},
        )
        return ReportGenerator(engagement_path=tmp_path, context=context)

    def test_summary_includes_critical_count(self, generator):
        """Test that summary includes critical finding count."""
        engagement = Engagement(
            id="eng-001",
            name="Test Engagement",
            scope=Scope(networks=["192.168.1.0/24"]),
            findings=[
                Finding(
                    id="FIND-001",
                    title="Critical Issue",
                    severity=FindingSeverity.CRITICAL,
                    confidence=0.95,
                    evidence=Evidence(command="test"),
                ),
                Finding(
                    id="FIND-002",
                    title="Another Critical",
                    severity=FindingSeverity.CRITICAL,
                    confidence=0.95,
                    evidence=Evidence(command="test"),
                ),
            ],
        )
        summary = generator._generate_executive_summary(engagement)
        assert "**2** Critical" in summary

    def test_summary_includes_high_count(self, generator):
        """Test that summary includes high finding count."""
        engagement = Engagement(
            id="eng-001",
            name="Test Engagement",
            scope=Scope(networks=["192.168.1.0/24"]),
            findings=[
                Finding(
                    id="FIND-001",
                    title="High Issue",
                    severity=FindingSeverity.HIGH,
                    confidence=0.95,
                    evidence=Evidence(command="test"),
                ),
                Finding(
                    id="FIND-002",
                    title="Another High",
                    severity=FindingSeverity.HIGH,
                    confidence=0.95,
                    evidence=Evidence(command="test"),
                ),
                Finding(
                    id="FIND-003",
                    title="Third High",
                    severity=FindingSeverity.HIGH,
                    confidence=0.95,
                    evidence=Evidence(command="test"),
                ),
            ],
        )
        summary = generator._generate_executive_summary(engagement)
        assert "**3** High" in summary

    def test_summary_includes_risk_assessment(self, generator):
        """Test that summary includes overall risk assessment."""
        engagement = Engagement(
            id="eng-001",
            name="Test Engagement",
            scope=Scope(networks=["192.168.1.0/24"]),
            findings=[
                Finding(
                    id="FIND-001",
                    title="Critical Issue",
                    severity=FindingSeverity.CRITICAL,
                    confidence=0.95,
                    evidence=Evidence(command="test"),
                ),
            ],
        )
        summary = generator._generate_executive_summary(engagement)
        assert "overall risk level" in summary.lower()
        assert "**Critical**" in summary

    def test_summary_is_concise(self, generator):
        """Test that summary is concise (1-2 paragraphs)."""
        engagement = Engagement(
            id="eng-001",
            name="Test Engagement",
            scope=Scope(networks=["192.168.1.0/24"]),
            findings=[
                Finding(
                    id="FIND-001",
                    title="Critical Issue",
                    severity=FindingSeverity.CRITICAL,
                    confidence=0.95,
                    evidence=Evidence(command="test"),
                ),
            ],
        )
        summary = generator._generate_executive_summary(engagement)
        # Should have at most 2 paragraphs (1 newline break)
        paragraphs = [p.strip() for p in summary.split('\n\n') if p.strip()]
        assert len(paragraphs) <= 2

    def test_summary_no_findings(self, generator):
        """Test summary generation with no findings."""
        engagement = Engagement(
            id="eng-001",
            name="Test Engagement",
            scope=Scope(networks=["192.168.1.0/24"]),
            findings=[],
        )
        summary = generator._generate_executive_summary(engagement)
        assert "No security findings" in summary
        assert "**Minimal**" in summary

    def test_summary_includes_engagement_name(self, generator):
        """Test that summary includes engagement name."""
        engagement = Engagement(
            id="eng-001",
            name="My Test Project",
            scope=Scope(networks=["192.168.1.0/24"]),
            findings=[
                Finding(
                    id="FIND-001",
                    title="High Issue",
                    severity=FindingSeverity.HIGH,
                    confidence=0.95,
                    evidence=Evidence(command="test"),
                ),
            ],
        )
        summary = generator._generate_executive_summary(engagement)
        assert "My Test Project" in summary

    def test_summary_critical_risk_message(self, generator):
        """Test that critical risk has urgent message."""
        engagement = Engagement(
            id="eng-001",
            name="Test",
            scope=Scope(networks=["192.168.1.0/24"]),
            findings=[
                Finding(
                    id="FIND-001",
                    title="Critical",
                    severity=FindingSeverity.CRITICAL,
                    confidence=0.95,
                    evidence=Evidence(command="test"),
                ),
            ],
        )
        summary = generator._generate_executive_summary(engagement)
        assert "urgent" in summary.lower() or "immediate" in summary.lower()

    def test_summary_high_risk_message(self, generator):
        """Test that high risk has prompt remediation message."""
        engagement = Engagement(
            id="eng-001",
            name="Test",
            scope=Scope(networks=["192.168.1.0/24"]),
            findings=[
                Finding(
                    id="FIND-001",
                    title="High",
                    severity=FindingSeverity.HIGH,
                    confidence=0.95,
                    evidence=Evidence(command="test"),
                ),
            ],
        )
        summary = generator._generate_executive_summary(engagement)
        assert "remediation" in summary.lower() or "address" in summary.lower()

    def test_summary_includes_total_findings(self, generator):
        """Test that summary includes total findings count."""
        engagement = Engagement(
            id="eng-001",
            name="Test",
            scope=Scope(networks=["192.168.1.0/24"]),
            findings=[
                Finding(
                    id="FIND-001",
                    title="Critical",
                    severity=FindingSeverity.CRITICAL,
                    confidence=0.95,
                    evidence=Evidence(command="test"),
                ),
                Finding(
                    id="FIND-002",
                    title="High",
                    severity=FindingSeverity.HIGH,
                    confidence=0.95,
                    evidence=Evidence(command="test"),
                ),
                Finding(
                    id="FIND-003",
                    title="Medium",
                    severity=FindingSeverity.MEDIUM,
                    confidence=0.95,
                    evidence=Evidence(command="test"),
                ),
            ],
        )
        summary = generator._generate_executive_summary(engagement)
        assert "**3**" in summary  # Total findings

    def test_summary_multiple_severity_counts(self, generator):
        """Test that summary correctly shows multiple severity counts."""
        engagement = Engagement(
            id="eng-001",
            name="Test",
            scope=Scope(networks=["192.168.1.0/24"]),
            findings=[
                Finding(
                    id="FIND-001",
                    title="Critical",
                    severity=FindingSeverity.CRITICAL,
                    confidence=0.95,
                    evidence=Evidence(command="test"),
                ),
                Finding(
                    id="FIND-002",
                    title="High 1",
                    severity=FindingSeverity.HIGH,
                    confidence=0.95,
                    evidence=Evidence(command="test"),
                ),
                Finding(
                    id="FIND-003",
                    title="High 2",
                    severity=FindingSeverity.HIGH,
                    confidence=0.95,
                    evidence=Evidence(command="test"),
                ),
            ],
        )
        summary = generator._generate_executive_summary(engagement)
        assert "**1** Critical" in summary
        assert "**2** High" in summary


class TestAutoGeneratedExecutiveSummary:
    """Tests for automatic executive summary generation in reports."""

    @pytest.fixture
    def engagement_with_critical(self, tmp_path):
        """Create engagement with critical findings."""
        context = EngagementContext(
            current_phase=Phase.REPORTING,
            configuration=Configuration(name="Critical Engagement"),
            metadata={"engagement_id": "eng-critical"},
            findings=[
                {
                    "id": "FIND-001",
                    "title": "SQL Injection",
                    "severity": "Critical",
                    "confidence": 0.99,
                    "evidence": {"command": "sqlmap"},
                }
            ],
        )
        store = EngagementStore()
        store.save(context, tmp_path)
        return tmp_path

    def test_auto_summary_generated_when_not_provided(self, engagement_with_critical):
        """Test that executive summary is auto-generated when not provided."""
        generator = ReportGenerator(engagement_path=engagement_with_critical)
        content = generator.generate_to_string()

        # Should contain auto-generated summary elements
        assert "penetration test was conducted" in content.lower()
        assert "overall risk level" in content.lower()
        assert "**Critical**" in content

    def test_custom_summary_used_when_provided(self, engagement_with_critical):
        """Test that custom executive summary is used when provided."""
        generator = ReportGenerator(engagement_path=engagement_with_critical)
        custom_summary = "This is my custom executive summary text."
        content = generator.generate_to_string(executive_summary=custom_summary)

        assert custom_summary in content

    def test_auto_summary_at_top_of_report(self, engagement_with_critical):
        """Test that auto-generated summary is at the top of report."""
        generator = ReportGenerator(engagement_path=engagement_with_critical)
        content = generator.generate_to_string()

        # Find position of executive summary section
        exec_summary_pos = content.find("## Executive Summary")
        findings_pos = content.find("## Findings Summary")

        # Executive summary should come before findings
        assert exec_summary_pos > 0
        assert exec_summary_pos < findings_pos

    def test_auto_summary_includes_correct_critical_count(self, tmp_path):
        """Test that auto-summary shows correct critical count."""
        context = EngagementContext(
            current_phase=Phase.REPORTING,
            configuration=Configuration(name="Test"),
            metadata={"engagement_id": "eng-test"},
            findings=[
                {
                    "id": "FIND-001",
                    "title": "Critical 1",
                    "severity": "Critical",
                    "confidence": 0.99,
                    "evidence": {"command": "test"},
                },
                {
                    "id": "FIND-002",
                    "title": "Critical 2",
                    "severity": "Critical",
                    "confidence": 0.99,
                    "evidence": {"command": "test"},
                },
                {
                    "id": "FIND-003",
                    "title": "High 1",
                    "severity": "High",
                    "confidence": 0.90,
                    "evidence": {"command": "test"},
                },
            ],
        )
        store = EngagementStore()
        store.save(context, tmp_path)

        generator = ReportGenerator(engagement_path=tmp_path)
        content = generator.generate_to_string()

        # Should show 2 critical and 1 high
        assert "**2** Critical" in content
        assert "**1** High" in content

    def test_auto_summary_includes_correct_high_count(self, tmp_path):
        """Test that auto-summary shows correct high count."""
        context = EngagementContext(
            current_phase=Phase.REPORTING,
            configuration=Configuration(name="Test"),
            metadata={"engagement_id": "eng-test"},
            findings=[
                {
                    "id": "FIND-001",
                    "title": "High 1",
                    "severity": "High",
                    "confidence": 0.90,
                    "evidence": {"command": "test"},
                },
                {
                    "id": "FIND-002",
                    "title": "High 2",
                    "severity": "High",
                    "confidence": 0.90,
                    "evidence": {"command": "test"},
                },
                {
                    "id": "FIND-003",
                    "title": "High 3",
                    "severity": "High",
                    "confidence": 0.90,
                    "evidence": {"command": "test"},
                },
            ],
        )
        store = EngagementStore()
        store.save(context, tmp_path)

        generator = ReportGenerator(engagement_path=tmp_path)
        content = generator.generate_to_string()

        # Should show 3 high
        assert "**3** High" in content
        assert "**High**" in content  # Risk level

    def test_auto_summary_professional_tone(self, engagement_with_critical):
        """Test that auto-generated summary has professional tone."""
        generator = ReportGenerator(engagement_path=engagement_with_critical)
        content = generator.generate_to_string()

        # Should contain professional language
        assert "penetration test" in content.lower()
        assert "risk level" in content.lower()
        assert "remediat" in content.lower() or "security" in content.lower()
