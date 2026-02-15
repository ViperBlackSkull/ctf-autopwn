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

from pentest_workflow.reporting import ReportGenerator, ReportGenerationError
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
