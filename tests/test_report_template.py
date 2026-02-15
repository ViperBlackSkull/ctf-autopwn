"""
Tests for the report template (report.md.j2).

This module tests that:
1. The template file exists
2. The template has all required sections
3. The template syntax is valid
4. The template renders correctly with sample data
"""

import pytest
from datetime import datetime
from pathlib import Path
from jinja2 import Environment, FileSystemLoader, TemplateSyntaxError

from pentest_workflow.models import (
    Engagement,
    Finding,
    Task,
    Scope,
    Evidence,
    Validation,
    EngagementState,
    EngagementStateData,
    FindingSeverity,
    FindingStatus,
    TaskStatus,
    TaskType,
    ValidationMethod,
    ValidationResult,
)
from pentest_workflow.templates import TEMPLATES_DIR, REPORT_TEMPLATE


class TestReportTemplateExists:
    """Tests for template file existence."""

    def test_templates_directory_exists(self):
        """Test that the templates directory exists."""
        assert TEMPLATES_DIR.exists(), f"Templates directory {TEMPLATES_DIR} does not exist"
        assert TEMPLATES_DIR.is_dir(), f"{TEMPLATES_DIR} is not a directory"

    def test_report_template_exists(self):
        """Test that the report template file exists."""
        template_path = TEMPLATES_DIR / REPORT_TEMPLATE
        assert template_path.exists(), f"Template file {template_path} does not exist"
        assert template_path.is_file(), f"{template_path} is not a file"

    def test_report_template_has_content(self):
        """Test that the report template has content."""
        template_path = TEMPLATES_DIR / REPORT_TEMPLATE
        content = template_path.read_text()
        assert len(content) > 0, "Template file is empty"


class TestReportTemplateSections:
    """Tests for required template sections."""

    @pytest.fixture
    def template_content(self):
        """Load the template content."""
        template_path = TEMPLATES_DIR / REPORT_TEMPLATE
        return template_path.read_text()

    def test_has_executive_summary_section(self, template_content):
        """Test that template includes executive summary section."""
        assert "Executive Summary" in template_content, \
            "Template missing Executive Summary section"

    def test_has_engagement_metadata_section(self, template_content):
        """Test that template includes engagement metadata section."""
        assert "Engagement Metadata" in template_content, \
            "Template missing Engagement Metadata section"

    def test_has_scope_section(self, template_content):
        """Test that template includes scope section."""
        assert "## Scope" in template_content or "Scope" in template_content, \
            "Template missing Scope section"

    def test_has_methodology_section(self, template_content):
        """Test that template includes methodology section."""
        assert "Methodology" in template_content, \
            "Template missing Methodology section"

    def test_has_findings_table_section(self, template_content):
        """Test that template includes findings summary/table section."""
        assert "Findings Summary" in template_content or "Detailed Findings" in template_content, \
            "Template missing Findings section"

    def test_has_evidence_references_section(self, template_content):
        """Test that template includes evidence references section."""
        assert "Evidence References" in template_content or "Evidence" in template_content, \
            "Template missing Evidence References section"

    def test_has_table_of_contents(self, template_content):
        """Test that template includes table of contents."""
        assert "Table of Contents" in template_content, \
            "Template missing Table of Contents"

    def test_has_appendix_section(self, template_content):
        """Test that template includes appendix section."""
        assert "Appendix" in template_content, \
            "Template missing Appendix section"


class TestReportTemplateSyntax:
    """Tests for Jinja2 template syntax validity."""

    @pytest.fixture
    def jinja_env(self):
        """Create a Jinja2 environment for the templates directory."""
        return Environment(
            loader=FileSystemLoader(str(TEMPLATES_DIR)),
            autoescape=False,
        )

    def test_template_syntax_valid(self, jinja_env):
        """Test that the template has valid Jinja2 syntax."""
        try:
            template = jinja_env.get_template(REPORT_TEMPLATE)
            assert template is not None
        except TemplateSyntaxError as e:
            pytest.fail(f"Template syntax error: {e}")

    def test_template_can_be_loaded(self, jinja_env):
        """Test that the template can be loaded by Jinja2."""
        template = jinja_env.get_template(REPORT_TEMPLATE)
        assert template.name == REPORT_TEMPLATE


class TestReportTemplateRendering:
    """Tests for template rendering with sample data."""

    @pytest.fixture
    def jinja_env(self):
        """Create a Jinja2 environment for the templates directory."""
        return Environment(
            loader=FileSystemLoader(str(TEMPLATES_DIR)),
            autoescape=False,
        )

    @pytest.fixture
    def sample_engagement(self):
        """Create a sample engagement for testing."""
        return Engagement(
            id="eng-2024-001",
            name="Sample Penetration Test",
            scope=Scope(
                networks=["192.168.1.0/24"],
                excluded=["192.168.1.1"],
            ),
            state=EngagementState.COMPLETED,
            state_data=EngagementStateData(
                phase="completed",
                current_task=None,
                progress="10/10",
            ),
            hosts_discovered=["192.168.1.10", "192.168.1.20"],
            findings=[
                Finding(
                    id="FIND-001",
                    title="Open SSH Port",
                    description="SSH service is exposed on port 22",
                    severity=FindingSeverity.MEDIUM,
                    confidence=0.95,
                    status=FindingStatus.CONFIRMED,
                    affected_hosts=["192.168.1.10"],
                    evidence=Evidence(
                        command="nmap -p 22 192.168.1.10",
                        terminal_output="evidence/ssh_scan.txt",
                        sha256="a" * 64,
                    ),
                    validation=Validation(
                        method=ValidationMethod.RE_RUN,
                        result=ValidationResult.CONFIRMED,
                        confidence=0.95,
                    ),
                    tags=["ssh", "network"],
                    references=["CVE-2023-1234"],
                ),
            ],
            tasks=[
                Task(
                    id="TASK-001",
                    type=TaskType.NETWORK_DISCOVERY,
                    status=TaskStatus.COMPLETED,
                    tool="nmap",
                    command="nmap -sn 192.168.1.0/24",
                ),
            ],
            started_at=datetime(2024, 1, 1, 9, 0, 0),
            completed_at=datetime(2024, 1, 1, 17, 0, 0),
            notes=["Initial reconnaissance completed", "Full scan finished"],
            metadata={"client": "ACME Corp", "test_type": "External"},
        )

    def test_renders_with_minimal_data(self, jinja_env):
        """Test rendering template with minimal engagement data."""
        minimal_engagement = Engagement(
            id="eng-2024-minimal",
            name="Minimal Test",
            scope=Scope(networks=[], excluded=[]),
        )
        template = jinja_env.get_template(REPORT_TEMPLATE)
        output = template.render(
            engagement=minimal_engagement,
            generated_at=datetime.now().isoformat(),
        )
        assert "eng-2024-minimal" in output
        assert "Minimal Test" in output

    def test_renders_with_full_data(self, jinja_env, sample_engagement):
        """Test rendering template with full engagement data."""
        template = jinja_env.get_template(REPORT_TEMPLATE)
        output = template.render(
            engagement=sample_engagement,
            executive_summary="This is a custom executive summary.",
            methodology="Custom methodology description.",
            generated_at=datetime.now().isoformat(),
            report_version="1.0",
        )

        # Check engagement metadata
        assert "eng-2024-001" in output
        assert "Sample Penetration Test" in output

        # Check executive summary
        assert "Executive Summary" in output
        assert "custom executive summary" in output

        # Check scope
        assert "192.168.1.0/24" in output
        assert "192.168.1.1" in output

        # Check methodology
        assert "Methodology" in output
        assert "Custom methodology" in output

        # Check findings
        assert "FIND-001" in output
        assert "Open SSH Port" in output

        # Check evidence
        assert "nmap -p 22 192.168.1.10" in output

    def test_renders_findings_table(self, jinja_env, sample_engagement):
        """Test that findings are rendered in a table format."""
        template = jinja_env.get_template(REPORT_TEMPLATE)
        output = template.render(
            engagement=sample_engagement,
            generated_at=datetime.now().isoformat(),
        )

        # Check for table headers
        assert "ID" in output
        assert "Title" in output
        assert "Severity" in output
        assert "Status" in output

    def test_renders_severity_levels(self, jinja_env):
        """Test rendering findings with different severity levels."""
        engagement = Engagement(
            id="eng-severity-test",
            name="Severity Test",
            scope=Scope(networks=["10.0.0.0/24"]),
            findings=[
                Finding(
                    id="FIND-CRIT",
                    title="Critical Finding",
                    severity=FindingSeverity.CRITICAL,
                    confidence=0.99,
                    evidence=Evidence(command="test"),
                ),
                Finding(
                    id="FIND-HIGH",
                    title="High Finding",
                    severity=FindingSeverity.HIGH,
                    confidence=0.90,
                    evidence=Evidence(command="test"),
                ),
                Finding(
                    id="FIND-MED",
                    title="Medium Finding",
                    severity=FindingSeverity.MEDIUM,
                    confidence=0.80,
                    evidence=Evidence(command="test"),
                ),
                Finding(
                    id="FIND-LOW",
                    title="Low Finding",
                    severity=FindingSeverity.LOW,
                    confidence=0.70,
                    evidence=Evidence(command="test"),
                ),
                Finding(
                    id="FIND-INFO",
                    title="Info Finding",
                    severity=FindingSeverity.INFO,
                    confidence=0.60,
                    evidence=Evidence(command="test"),
                ),
            ],
        )

        template = jinja_env.get_template(REPORT_TEMPLATE)
        output = template.render(
            engagement=engagement,
            generated_at=datetime.now().isoformat(),
        )

        assert "Critical" in output
        assert "High" in output
        assert "Medium" in output
        assert "Low" in output
        assert "Info" in output

    def test_renders_evidence_references(self, jinja_env, sample_engagement):
        """Test that evidence references are rendered correctly."""
        template = jinja_env.get_template(REPORT_TEMPLATE)
        output = template.render(
            engagement=sample_engagement,
            generated_at=datetime.now().isoformat(),
        )

        assert "Evidence References" in output
        assert "evidence/ssh_scan.txt" in output or "Terminal Output" in output

    def test_renders_discovered_hosts(self, jinja_env, sample_engagement):
        """Test that discovered hosts are rendered."""
        template = jinja_env.get_template(REPORT_TEMPLATE)
        output = template.render(
            engagement=sample_engagement,
            generated_at=datetime.now().isoformat(),
        )

        assert "192.168.1.10" in output
        assert "192.168.1.20" in output
        assert "Discovered Hosts" in output or "hosts discovered" in output

    def test_renders_tasks_in_appendix(self, jinja_env, sample_engagement):
        """Test that tasks are rendered in appendix."""
        template = jinja_env.get_template(REPORT_TEMPLATE)
        output = template.render(
            engagement=sample_engagement,
            generated_at=datetime.now().isoformat(),
        )

        assert "TASK-001" in output
        assert "nmap" in output
        assert "Task Summary" in output or "Task" in output

    def test_renders_engagement_notes(self, jinja_env, sample_engagement):
        """Test that engagement notes are rendered."""
        template = jinja_env.get_template(REPORT_TEMPLATE)
        output = template.render(
            engagement=sample_engagement,
            generated_at=datetime.now().isoformat(),
        )

        assert "Initial reconnaissance completed" in output
        assert "Engagement Notes" in output

    def test_renders_custom_metadata(self, jinja_env, sample_engagement):
        """Test that custom metadata is rendered."""
        template = jinja_env.get_template(REPORT_TEMPLATE)
        output = template.render(
            engagement=sample_engagement,
            generated_at=datetime.now().isoformat(),
        )

        assert "ACME Corp" in output or "client" in output.lower()

    def test_handles_empty_findings(self, jinja_env):
        """Test rendering when there are no findings."""
        engagement = Engagement(
            id="eng-empty-findings",
            name="Empty Findings Test",
            scope=Scope(networks=["10.0.0.0/24"]),
            findings=[],
        )

        template = jinja_env.get_template(REPORT_TEMPLATE)
        output = template.render(
            engagement=engagement,
            generated_at=datetime.now().isoformat(),
        )

        assert "No findings" in output or "0" in output

    def test_handles_empty_hosts(self, jinja_env):
        """Test rendering when no hosts were discovered."""
        engagement = Engagement(
            id="eng-empty-hosts",
            name="Empty Hosts Test",
            scope=Scope(networks=["10.0.0.0/24"]),
            hosts_discovered=[],
        )

        template = jinja_env.get_template(REPORT_TEMPLATE)
        output = template.render(
            engagement=engagement,
            generated_at=datetime.now().isoformat(),
        )

        # Should handle gracefully
        assert output is not None
        assert len(output) > 0


class TestReportTemplateFilters:
    """Tests for Jinja2 filters used in the template."""

    @pytest.fixture
    def jinja_env(self):
        """Create a Jinja2 environment for the templates directory."""
        return Environment(
            loader=FileSystemLoader(str(TEMPLATES_DIR)),
            autoescape=False,
        )

    def test_format_filter_works(self, jinja_env):
        """Test that format filter works in template."""
        engagement = Engagement(
            id="eng-format-test",
            name="Format Test",
            scope=Scope(networks=[]),
            findings=[
                Finding(
                    id="FIND-001",
                    title="Test Finding",
                    severity=FindingSeverity.HIGH,
                    confidence=0.85,
                    evidence=Evidence(command="test"),
                ),
            ],
        )

        template = jinja_env.get_template(REPORT_TEMPLATE)
        output = template.render(
            engagement=engagement,
            generated_at=datetime.now().isoformat(),
        )

        # Confidence should be formatted as percentage
        assert "85%" in output
