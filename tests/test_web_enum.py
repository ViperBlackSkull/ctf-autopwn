"""
Tests for WebEnumTask - Web enumeration using whatweb.

This module tests the WebEnumTask class including:
- Task initialization and configuration
- Whatweb command generation
- Output parsing for detected technologies
- Finding creation for outdated/interesting technologies
- Integration with engagement context
- Evidence storage
"""

import tempfile
from datetime import datetime
from pathlib import Path
from unittest.mock import patch

import pytest

from pentest_workflow.tasks.web_enum import (
    WebEnumTask,
    WebEnumResult,
    TechnologyInfo,
)
from pentest_workflow.engagement_context import EngagementContext
from pentest_workflow.evidence import EvidenceManager
from pentest_workflow.models import (
    FindingSeverity,
    FindingStatus,
    TaskStatus,
    TaskType,
    ToolResult,
)
from pentest_workflow.tool_runner import ToolNotFoundError, ToolTimeoutError


class TestTechnologyInfo:
    """Tests for TechnologyInfo dataclass."""

    def test_technology_info_defaults(self):
        """Test TechnologyInfo default values."""
        tech = TechnologyInfo()

        assert tech.name == ""
        assert tech.version == ""
        assert tech.category == ""
        assert tech.confidence == ""
        assert tech.source == ""

    def test_technology_info_with_values(self):
        """Test TechnologyInfo with all values set."""
        tech = TechnologyInfo(
            name="Apache",
            version="2.4.52",
            category="Web Server",
            confidence="Certain",
            source="Server header",
        )

        assert tech.name == "Apache"
        assert tech.version == "2.4.52"
        assert tech.category == "Web Server"
        assert tech.confidence == "Certain"
        assert tech.source == "Server header"

    def test_technology_info_to_dict(self):
        """Test TechnologyInfo to_dict method."""
        tech = TechnologyInfo(
            name="PHP",
            version="8.1.12",
            category="Programming Language",
            confidence="Certain",
            source="X-Powered-By header",
        )

        data = tech.to_dict()

        assert data["name"] == "PHP"
        assert data["version"] == "8.1.12"
        assert data["category"] == "Programming Language"
        assert data["confidence"] == "Certain"
        assert data["source"] == "X-Powered-By header"

    def test_technology_info_str_with_version(self):
        """Test TechnologyInfo string representation with version."""
        tech = TechnologyInfo(name="nginx", version="1.22.0")

        assert str(tech) == "nginx 1.22.0"

    def test_technology_info_str_without_version(self):
        """Test TechnologyInfo string representation without version."""
        tech = TechnologyInfo(name="jQuery")

        assert str(tech) == "jQuery"


class TestWebEnumResult:
    """Tests for WebEnumResult dataclass."""

    def test_result_defaults(self):
        """Test result default values."""
        result = WebEnumResult()

        assert result.success is False
        assert result.host == ""
        assert result.technologies == []
        assert result.total_technologies == 0
        assert result.findings == []
        assert result.whatweb_output == ""
        assert result.evidence_path is None
        assert result.error is None
        assert result.duration_seconds is None
        assert result.is_web_host is True

    def test_result_with_values(self):
        """Test result with all values set."""
        technologies = [
            TechnologyInfo(name="Apache", version="2.4.52"),
            TechnologyInfo(name="PHP", version="8.1.12"),
        ]

        result = WebEnumResult(
            success=True,
            host="http://example.com",
            technologies=technologies,
            total_technologies=2,
            whatweb_output="WhatWeb output here",
            evidence_path="/evidence/WEBENUM-001",
            duration_seconds=5.5,
            is_web_host=True,
        )

        assert result.success is True
        assert result.host == "http://example.com"
        assert len(result.technologies) == 2
        assert result.total_technologies == 2
        assert result.duration_seconds == 5.5


class TestWebEnumTaskInit:
    """Tests for WebEnumTask initialization."""

    def test_init_basic(self):
        """Test basic task initialization."""
        task = WebEnumTask(host="example.com")

        assert task.host == "http://example.com"  # Normalized with http://
        assert task.status == TaskStatus.PENDING
        assert task.type == TaskType.WEB_ENUM
        assert task.context is None
        assert task.evidence_manager is None
        assert task.result is None
        assert task.id.startswith("WEBENUM-")

    def test_init_with_custom_id(self):
        """Test initialization with custom task ID."""
        task = WebEnumTask(host="example.com", task_id="CUSTOM-001")

        assert task.id == "CUSTOM-001"

    def test_init_with_context(self):
        """Test initialization with engagement context."""
        context = EngagementContext()
        task = WebEnumTask(host="example.com", context=context)

        assert task.context is context

    def test_init_with_evidence_manager(self):
        """Test initialization with evidence manager."""
        with tempfile.TemporaryDirectory() as tmpdir:
            manager = EvidenceManager(base_path=tmpdir)
            task = WebEnumTask(host="example.com", evidence_manager=manager)

            assert task.evidence_manager is manager

    def test_init_with_timeout(self):
        """Test initialization with custom timeout."""
        task = WebEnumTask(host="example.com", timeout=60.0)

        assert task.timeout == 60.0

    def test_init_normalizes_host_without_protocol(self):
        """Test that host without protocol gets http:// prefix."""
        task = WebEnumTask(host="example.com")

        assert task.host == "http://example.com"

    def test_init_preserves_https_protocol(self):
        """Test that https:// protocol is preserved."""
        task = WebEnumTask(host="https://example.com")

        assert task.host == "https://example.com"

    def test_init_preserves_http_protocol(self):
        """Test that http:// protocol is preserved."""
        task = WebEnumTask(host="http://example.com")

        assert task.host == "http://example.com"

    def test_init_strips_trailing_slash(self):
        """Test that trailing slash is removed."""
        task = WebEnumTask(host="example.com/")

        assert task.host == "http://example.com"

    def test_init_strips_whitespace(self):
        """Test that host whitespace is stripped."""
        task = WebEnumTask(host="  example.com  ")

        assert task.host == "http://example.com"


class TestWebEnumTaskGetCommand:
    """Tests for whatweb command generation."""

    def test_get_command_basic(self):
        """Test basic whatweb command generation."""
        task = WebEnumTask(host="example.com")
        args = task.get_command()

        assert "--color=never" in args
        assert "-a" in args
        assert "3" in args
        assert "http://example.com" in args

    def test_get_command_with_https(self):
        """Test whatweb command with https target."""
        task = WebEnumTask(host="https://secure.example.com")
        args = task.get_command()

        assert "https://secure.example.com" in args


class TestWebEnumTaskParseOutput:
    """Tests for whatweb output parsing."""

    def test_parse_output_basic(self):
        """Test parsing basic whatweb output."""
        task = WebEnumTask(host="example.com")

        output = """http://example.com [200 OK] Apache[2.4.52], PHP[8.1.12], Country[RESERVED][ZZ], HTTPServer[Ubuntu Linux][Apache/2.4.52 (Ubuntu)], IP[93.184.216.34], Title[Example Domain]
"""
        technologies = task.parse_output(output)

        assert len(technologies) > 0
        # Check that Apache was detected
        apache_tech = [t for t in technologies if t.name.lower() == "apache"]
        assert len(apache_tech) > 0
        assert apache_tech[0].version == "2.4.52"

    def test_parse_output_with_multiple_technologies(self):
        """Test parsing output with multiple technologies."""
        task = WebEnumTask(host="example.com")

        output = """http://example.com [200 OK] Apache[2.4.52], PHP[8.1.12], WordPress[6.0], jQuery[3.6.0], Bootstrap[5.2.0]
"""
        technologies = task.parse_output(output)

        assert len(technologies) >= 5

        # Check for specific technologies
        tech_names = [t.name.lower() for t in technologies]
        assert "apache" in tech_names
        assert "php" in tech_names
        assert "wordpress" in tech_names

    def test_parse_output_with_version(self):
        """Test parsing technology with version."""
        task = WebEnumTask(host="example.com")

        output = """http://example.com [200 OK] nginx[1.22.0]
"""
        technologies = task.parse_output(output)

        nginx_tech = [t for t in technologies if t.name.lower() == "nginx"]
        assert len(nginx_tech) > 0
        assert nginx_tech[0].version == "1.22.0"

    def test_parse_output_without_version(self):
        """Test parsing technology without version."""
        task = WebEnumTask(host="example.com")

        output = """http://example.com [200 OK] jQuery, Bootstrap
"""
        technologies = task.parse_output(output)

        assert len(technologies) >= 2

    def test_parse_output_empty(self):
        """Test parsing empty output."""
        task = WebEnumTask(host="example.com")

        technologies = task.parse_output("")

        assert technologies == []

    def test_parse_output_no_technologies(self):
        """Test parsing output with no detected technologies."""
        task = WebEnumTask(host="example.com")

        output = """http://example.com [200 OK]
"""
        technologies = task.parse_output(output)

        # Should return empty list or minimal technologies
        assert isinstance(technologies, list)


class TestWebEnumTaskCreateFindings:
    """Tests for finding creation."""

    def test_create_findings_outdated_php(self):
        """Test finding creation for outdated PHP version."""
        task = WebEnumTask(host="http://example.com")

        technologies = [
            TechnologyInfo(name="PHP", version="5.6.40", category="Programming Language")
        ]

        findings = task.create_findings(technologies, "test output")

        assert len(findings) >= 1
        php_findings = [f for f in findings if "php" in f.title.lower()]
        assert len(php_findings) > 0
        assert php_findings[0].severity == FindingSeverity.HIGH

    def test_create_findings_interesting_technology(self):
        """Test finding creation for interesting technology."""
        task = WebEnumTask(host="http://example.com")

        technologies = [
            TechnologyInfo(name="WordPress", version="6.0", category="CMS")
        ]

        findings = task.create_findings(technologies, "test output")

        # WordPress should trigger an "interesting technology" finding
        wp_findings = [f for f in findings if "wordpress" in f.title.lower()]
        assert len(wp_findings) >= 1
        assert wp_findings[0].severity == FindingSeverity.INFO

    def test_create_findings_jenkins_detected(self):
        """Test finding creation when Jenkins is detected."""
        task = WebEnumTask(host="http://example.com")

        technologies = [
            TechnologyInfo(name="Jenkins", version="2.300", category="CI/CD")
        ]

        findings = task.create_findings(technologies, "test output")

        jenkins_findings = [f for f in findings if "jenkins" in f.title.lower()]
        assert len(jenkins_findings) >= 1
        assert jenkins_findings[0].severity == FindingSeverity.INFO

    def test_create_findings_no_vulnerabilities(self):
        """Test that no findings are created for modern technologies."""
        task = WebEnumTask(host="http://example.com")

        technologies = [
            TechnologyInfo(name="nginx", version="1.24.0", category="Web Server")
        ]

        findings = task.create_findings(technologies, "test output")

        # Modern nginx shouldn't create findings
        nginx_findings = [f for f in findings if "nginx" in f.title.lower()]
        # Should be empty or only INFO level interesting tech findings
        # (nginx isn't in INTERESTING_TECHNOLOGIES)
        assert len(nginx_findings) == 0

    def test_create_findings_includes_evidence(self):
        """Test that findings include evidence."""
        task = WebEnumTask(host="http://example.com")

        technologies = [
            TechnologyInfo(name="PHP", version="5.6.40", category="Programming Language")
        ]

        findings = task.create_findings(technologies, "raw output from whatweb")

        assert len(findings) >= 1
        assert findings[0].evidence is not None
        assert findings[0].evidence.raw_output == "raw output from whatweb"

    def test_create_findings_phpmyadmin_detected(self):
        """Test finding creation when phpMyAdmin is detected."""
        task = WebEnumTask(host="http://example.com")

        technologies = [
            TechnologyInfo(name="phpMyAdmin", version="5.0.0", category="Database Tool")
        ]

        findings = task.create_findings(technologies, "test output")

        # phpMyAdmin should trigger a finding (either as interesting tech or via php pattern)
        pma_findings = [f for f in findings if "phpmyadmin" in f.title.lower() or "php" in f.title.lower()]
        assert len(pma_findings) >= 1  # At least one finding should be created


class TestWebEnumTaskExecute:
    """Tests for task execution."""

    @pytest.mark.asyncio
    async def test_execute_success(self):
        """Test successful task execution."""
        task = WebEnumTask(host="example.com")

        mock_result = ToolResult(
            tool="whatweb",
            command="whatweb --color=never -a 3 http://example.com",
            exit_code=0,
            stdout="""http://example.com [200 OK] Apache[2.4.52], PHP[8.1.12], Country[RESERVED][ZZ], HTTPServer[Ubuntu Linux][Apache/2.4.52 (Ubuntu)], IP[93.184.216.34], Title[Example Domain]
""",
            stderr="",
            duration_seconds=5.5,
        )

        with patch("pentest_workflow.tasks.web_enum.run_tool") as mock_run:
            mock_run.return_value = mock_result

            result = await task.execute()

        assert result.success is True
        assert result.host == "http://example.com"
        assert result.total_technologies >= 1
        assert result.duration_seconds == 5.5
        assert task.status == TaskStatus.COMPLETED

    @pytest.mark.asyncio
    async def test_execute_updates_context(self):
        """Test that execution updates engagement context."""
        context = EngagementContext()
        task = WebEnumTask(host="example.com", context=context)

        mock_result = ToolResult(
            tool="whatweb",
            command="whatweb --color=never -a 3 http://example.com",
            exit_code=0,
            stdout="""http://example.com [200 OK] Apache[2.4.52], PHP[8.1.12]
""",
            stderr="",
            duration_seconds=5.0,
        )

        with patch("pentest_workflow.tasks.web_enum.run_tool") as mock_run:
            mock_run.return_value = mock_result

            await task.execute()

        # Check technologies were stored in context metadata
        assert "web_technologies" in context.metadata
        assert "http://example.com" in context.metadata["web_technologies"]

    @pytest.mark.asyncio
    async def test_execute_adds_findings_to_context(self):
        """Test that findings are added to context."""
        context = EngagementContext()
        task = WebEnumTask(host="example.com", context=context)

        mock_result = ToolResult(
            tool="whatweb",
            command="whatweb --color=never -a 3 http://example.com",
            exit_code=0,
            stdout="""http://example.com [200 OK] PHP[5.6.40], WordPress[6.0]
""",
            stderr="",
            duration_seconds=5.0,
        )

        with patch("pentest_workflow.tasks.web_enum.run_tool") as mock_run:
            mock_run.return_value = mock_result

            result = await task.execute()

        # Check findings were added
        assert len(result.findings) >= 1
        assert len(context.findings) >= 1

    @pytest.mark.asyncio
    async def test_execute_saves_evidence(self):
        """Test that execution saves evidence."""
        with tempfile.TemporaryDirectory() as tmpdir:
            manager = EvidenceManager(base_path=tmpdir)
            task = WebEnumTask(host="example.com", evidence_manager=manager)

            mock_result = ToolResult(
                tool="whatweb",
                command="whatweb --color=never -a 3 http://example.com",
                exit_code=0,
                stdout="http://example.com [200 OK] Apache[2.4.52]\n",
                stderr="",
                duration_seconds=5.0,
            )

            with patch("pentest_workflow.tasks.web_enum.run_tool") as mock_run:
                mock_run.return_value = mock_result

                result = await task.execute()

            assert result.evidence_path is not None
            evidence_dir = Path(result.evidence_path)
            assert evidence_dir.exists()
            assert (evidence_dir / "output.txt").exists()
            assert (evidence_dir / "metadata.json").exists()

    @pytest.mark.asyncio
    async def test_execute_tool_not_found(self):
        """Test handling when whatweb is not installed."""
        task = WebEnumTask(host="example.com")

        with patch("pentest_workflow.tasks.web_enum.run_tool") as mock_run:
            mock_run.side_effect = ToolNotFoundError("whatweb")

            with pytest.raises(ToolNotFoundError):
                await task.execute()

        assert task.status == TaskStatus.FAILED
        assert task.result.error is not None
        assert "not found" in task.result.error.lower()

    @pytest.mark.asyncio
    async def test_execute_timeout(self):
        """Test handling of scan timeout."""
        task = WebEnumTask(host="example.com", timeout=30.0)

        with patch("pentest_workflow.tasks.web_enum.run_tool") as mock_run:
            mock_run.side_effect = ToolTimeoutError("whatweb", 30.0)

            with pytest.raises(ToolTimeoutError):
                await task.execute()

        assert task.status == TaskStatus.FAILED
        assert task.result.error is not None
        assert "timed out" in task.result.error.lower()

    @pytest.mark.asyncio
    async def test_execute_non_web_host(self):
        """Test execution when target is not a web host."""
        task = WebEnumTask(host="192.168.1.1")

        mock_result = ToolResult(
            tool="whatweb",
            command="whatweb --color=never -a 3 http://192.168.1.1",
            exit_code=1,
            stdout="",
            stderr="Connection refused",
            duration_seconds=2.0,
        )

        with patch("pentest_workflow.tasks.web_enum.run_tool") as mock_run:
            mock_run.return_value = mock_result

            result = await task.execute()

        assert result.is_web_host is False


class TestWebEnumTaskSerialization:
    """Tests for task serialization."""

    def test_to_dict(self):
        """Test converting task to dictionary."""
        task = WebEnumTask(
            host="example.com",
            task_id="TEST-001",
        )
        task.status = TaskStatus.COMPLETED
        task.result = WebEnumResult(
            success=True,
            host="http://example.com",
            technologies=[TechnologyInfo(name="Apache", version="2.4.52")],
            total_technologies=1,
        )

        data = task.to_dict()

        assert data["id"] == "TEST-001"
        assert data["host"] == "http://example.com"
        assert data["status"] == "completed"
        assert data["type"] == "web_enum"
        assert data["result"]["success"] is True
        assert len(data["result"]["technologies"]) == 1

    def test_from_dict(self):
        """Test creating task from dictionary."""
        data = {
            "id": "TEST-002",
            "host": "http://example.com",
            "status": "completed",
            "created_at": "2024-01-15T10:00:00",
        }

        task = WebEnumTask.from_dict(data)

        assert task.id == "TEST-002"
        assert task.host == "http://example.com"
        assert task.status == TaskStatus.COMPLETED

    def test_roundtrip_serialization(self):
        """Test that serialization and deserialization work together."""
        original = WebEnumTask(
            host="http://test.example.com",
            task_id="ROUNDTRIP-001",
        )
        original.status = TaskStatus.COMPLETED

        data = original.to_dict()
        restored = WebEnumTask.from_dict(data)

        assert restored.id == original.id
        assert restored.host == original.host
        assert restored.status == original.status


class TestWebEnumTaskIntegration:
    """Integration tests for WebEnumTask."""

    @pytest.mark.asyncio
    async def test_full_workflow(self):
        """Test complete workflow with context and evidence."""
        with tempfile.TemporaryDirectory() as tmpdir:
            context = EngagementContext()
            manager = EvidenceManager(base_path=tmpdir)

            task = WebEnumTask(
                host="example.com",
                context=context,
                evidence_manager=manager,
                task_id="INTEGRATION-001",
            )

            mock_result = ToolResult(
                tool="whatweb",
                command="whatweb --color=never -a 3 http://example.com",
                exit_code=0,
                stdout="""http://example.com [200 OK] Apache[2.4.52], PHP[5.6.40], WordPress[6.0], jQuery[3.6.0]
""",
                stderr="",
                duration_seconds=10.0,
            )

            with patch("pentest_workflow.tasks.web_enum.run_tool") as mock_run:
                mock_run.return_value = mock_result

                result = await task.execute()

            # Verify result
            assert result.success is True
            assert result.total_technologies >= 3
            assert result.evidence_path is not None

            # Verify context updated
            assert "web_technologies" in context.metadata
            assert "http://example.com" in context.metadata["web_technologies"]

            # Verify findings created (outdated PHP + interesting WordPress)
            assert len(result.findings) >= 2

            # Verify evidence saved
            evidence_dir = Path(result.evidence_path)
            assert (evidence_dir / "output.txt").exists()
            assert (evidence_dir / "metadata.json").exists()

            # Verify integrity
            assert manager.verify_integrity(task.id) is True

    @pytest.mark.asyncio
    async def test_https_target(self):
        """Test scanning an HTTPS target."""
        task = WebEnumTask(host="https://secure.example.com")

        mock_result = ToolResult(
            tool="whatweb",
            command="whatweb --color=never -a 3 https://secure.example.com",
            exit_code=0,
            stdout="""https://secure.example.com [200 OK] nginx[1.22.0], Strict-Transport-Security
""",
            stderr="",
            duration_seconds=5.0,
        )

        with patch("pentest_workflow.tasks.web_enum.run_tool") as mock_run:
            mock_run.return_value = mock_result

            result = await task.execute()

        assert result.success is True
        assert result.host == "https://secure.example.com"

    @pytest.mark.asyncio
    async def test_detects_outdated_apache(self):
        """Test detection of outdated Apache version."""
        task = WebEnumTask(host="http://legacy.example.com")

        mock_result = ToolResult(
            tool="whatweb",
            command="whatweb --color=never -a 3 http://legacy.example.com",
            exit_code=0,
            stdout="""http://legacy.example.com [200 OK] Apache[2.2.34], PHP[5.6.40]
""",
            stderr="",
            duration_seconds=5.0,
        )

        with patch("pentest_workflow.tasks.web_enum.run_tool") as mock_run:
            mock_run.return_value = mock_result

            result = await task.execute()

        # Should have findings for outdated Apache 2.2 and PHP 5.x
        assert len(result.findings) >= 2

        outdated_findings = [f for f in result.findings if "outdated" in f.title.lower()]
        assert len(outdated_findings) >= 2

    @pytest.mark.asyncio
    async def test_detects_interesting_cms(self):
        """Test detection of interesting CMS technologies."""
        context = EngagementContext()
        task = WebEnumTask(host="http://cms.example.com", context=context)

        mock_result = ToolResult(
            tool="whatweb",
            command="whatweb --color=never -a 3 http://cms.example.com",
            exit_code=0,
            stdout="""http://cms.example.com [200 OK] Drupal[7.95], Apache[2.4.52], PHP[7.4.30]
""",
            stderr="",
            duration_seconds=5.0,
        )

        with patch("pentest_workflow.tasks.web_enum.run_tool") as mock_run:
            mock_run.return_value = mock_result

            result = await task.execute()

        # Should have findings for Drupal 7 (outdated + interesting)
        drupal_findings = [f for f in result.findings if "drupal" in f.title.lower()]
        assert len(drupal_findings) >= 1

        # Verify finding was added to context
        assert len(context.findings) >= 1


class TestWebEnumTaskCategoryDetection:
    """Tests for technology category detection."""

    def test_detects_web_server_category(self):
        """Test detection of web server category."""
        task = WebEnumTask(host="example.com")

        output = """http://example.com [200 OK] Apache[2.4.52]
"""
        technologies = task.parse_output(output)

        apache_tech = [t for t in technologies if t.name.lower() == "apache"]
        if apache_tech:
            assert apache_tech[0].category == "Web Server"

    def test_detects_cms_category(self):
        """Test detection of CMS category."""
        task = WebEnumTask(host="example.com")

        output = """http://example.com [200 OK] WordPress[6.0], Drupal[9.0]
"""
        technologies = task.parse_output(output)

        cms_technologies = [t for t in technologies if t.category == "CMS"]
        assert len(cms_technologies) >= 1

    def test_detects_programming_language_category(self):
        """Test detection of programming language category."""
        task = WebEnumTask(host="example.com")

        output = """http://example.com [200 OK] PHP[8.1.12], Python, Ruby[3.0]
"""
        technologies = task.parse_output(output)

        lang_technologies = [t for t in technologies if t.category == "Programming Language"]
        assert len(lang_technologies) >= 1
