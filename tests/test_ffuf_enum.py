"""
Tests for FfufEnumTask - Directory fuzzing using ffuf.

This module tests the FfufEnumTask class including:
- Task initialization and configuration
- Ffuf command generation
- Output parsing for discovered directories
- Finding creation for sensitive paths
- Integration with engagement context
- Evidence storage
"""

import json
import tempfile
from datetime import datetime
from pathlib import Path
from unittest.mock import patch, MagicMock

import pytest

from pentest_workflow.tasks.ffuf_enum import (
    FfufEnumTask,
    FfufEnumResult,
    DirectoryFinding,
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


class TestDirectoryFinding:
    """Tests for DirectoryFinding dataclass."""

    def test_directory_finding_defaults(self):
        """Test DirectoryFinding default values."""
        finding = DirectoryFinding()

        assert finding.path == ""
        assert finding.status_code == 0
        assert finding.content_length == 0
        assert finding.redirect_location == ""
        assert finding.words == 0
        assert finding.lines == 0
        assert finding.content_type == ""
        assert finding.duration == 0.0

    def test_directory_finding_with_values(self):
        """Test DirectoryFinding with all values set."""
        finding = DirectoryFinding(
            path="/admin",
            status_code=403,
            content_length=512,
            redirect_location="",
            words=50,
            lines=10,
            content_type="text/html",
            duration=0.05,
        )

        assert finding.path == "/admin"
        assert finding.status_code == 403
        assert finding.content_length == 512
        assert finding.words == 50
        assert finding.lines == 10
        assert finding.content_type == "text/html"
        assert finding.duration == 0.05

    def test_directory_finding_to_dict(self):
        """Test DirectoryFinding to_dict method."""
        finding = DirectoryFinding(
            path="/backup",
            status_code=200,
            content_length=1024,
        )

        data = finding.to_dict()

        assert data["path"] == "/backup"
        assert data["status_code"] == 200
        assert data["content_length"] == 1024

    def test_directory_finding_str(self):
        """Test DirectoryFinding string representation."""
        finding = DirectoryFinding(
            path="/admin",
            status_code=403,
            content_length=512,
        )

        assert str(finding) == "[403] /admin (512 bytes)"


class TestFfufEnumResult:
    """Tests for FfufEnumResult dataclass."""

    def test_result_defaults(self):
        """Test result default values."""
        result = FfufEnumResult()

        assert result.success is False
        assert result.target_url == ""
        assert result.directories == []
        assert result.total_directories == 0
        assert result.findings == []
        assert result.wordlist_used == ""
        assert result.ffuf_output == ""
        assert result.evidence_path is None
        assert result.error is None
        assert result.duration_seconds is None

    def test_result_with_values(self):
        """Test result with all values set."""
        directories = [
            DirectoryFinding(path="/admin", status_code=403),
            DirectoryFinding(path="/backup", status_code=200),
        ]

        result = FfufEnumResult(
            success=True,
            target_url="http://example.com",
            directories=directories,
            total_directories=2,
            wordlist_used="/usr/share/wordlists/common.txt",
            ffuf_output="ffuf json output",
            evidence_path="/evidence/FFUF-001",
            duration_seconds=15.5,
        )

        assert result.success is True
        assert result.target_url == "http://example.com"
        assert len(result.directories) == 2
        assert result.total_directories == 2
        assert result.wordlist_used == "/usr/share/wordlists/common.txt"
        assert result.duration_seconds == 15.5


class TestFfufEnumTaskInit:
    """Tests for FfufEnumTask initialization."""

    def test_init_basic(self):
        """Test basic task initialization."""
        task = FfufEnumTask(target_url="http://example.com")

        assert task.target_url == "http://example.com"
        assert task.status == TaskStatus.PENDING
        assert task.type == TaskType.WEB_ENUM
        assert task.context is None
        assert task.evidence_manager is None
        assert task.result is None
        assert task.id.startswith("FFUF-")

    def test_init_with_custom_id(self):
        """Test initialization with custom task ID."""
        task = FfufEnumTask(target_url="http://example.com", task_id="CUSTOM-001")

        assert task.id == "CUSTOM-001"

    def test_init_with_context(self):
        """Test initialization with engagement context."""
        context = EngagementContext()
        task = FfufEnumTask(target_url="http://example.com", context=context)

        assert task.context is context

    def test_init_with_evidence_manager(self):
        """Test initialization with evidence manager."""
        with tempfile.TemporaryDirectory() as tmpdir:
            manager = EvidenceManager(base_path=tmpdir)
            task = FfufEnumTask(target_url="http://example.com", evidence_manager=manager)

            assert task.evidence_manager is manager

    def test_init_with_timeout(self):
        """Test initialization with custom timeout."""
        task = FfufEnumTask(target_url="http://example.com", timeout=120.0)

        assert task.timeout == 120.0

    def test_init_with_wordlist(self):
        """Test initialization with custom wordlist."""
        task = FfufEnumTask(
            target_url="http://example.com",
            wordlist="/custom/wordlist.txt"
        )

        assert task.wordlist == "/custom/wordlist.txt"

    def test_init_with_extensions(self):
        """Test initialization with file extensions."""
        task = FfufEnumTask(
            target_url="http://example.com",
            extensions=[".php", ".html", ".txt"]
        )

        assert task.extensions == [".php", ".html", ".txt"]

    def test_init_with_threads(self):
        """Test initialization with custom thread count."""
        task = FfufEnumTask(target_url="http://example.com", threads=20)

        assert task.threads == 20

    def test_init_with_rate_limit(self):
        """Test initialization with rate limiting."""
        task = FfufEnumTask(target_url="http://example.com", rate_limit=100)

        assert task.rate_limit == 100

    def test_init_normalizes_url_without_protocol(self):
        """Test that URL without protocol gets http:// prefix."""
        task = FfufEnumTask(target_url="example.com")

        assert task.target_url == "http://example.com"

    def test_init_preserves_https_protocol(self):
        """Test that https:// protocol is preserved."""
        task = FfufEnumTask(target_url="https://example.com")

        assert task.target_url == "https://example.com"

    def test_init_strips_trailing_slash(self):
        """Test that trailing slash is removed."""
        task = FfufEnumTask(target_url="http://example.com/")

        assert task.target_url == "http://example.com"

    def test_init_strips_whitespace(self):
        """Test that URL whitespace is stripped."""
        task = FfufEnumTask(target_url="  http://example.com  ")

        assert task.target_url == "http://example.com"


class TestFfufEnumTaskGetCommand:
    """Tests for ffuf command generation."""

    def test_get_command_basic(self):
        """Test basic ffuf command generation."""
        task = FfufEnumTask(target_url="http://example.com", wordlist="/wordlist.txt")
        args = task.get_command("/output.json")

        assert "-u" in args
        assert "http://example.com/FUZZ" in args
        assert "-w" in args
        assert "/wordlist.txt" in args
        assert "-json" in args
        assert "-o" in args
        assert "/output.json" in args
        assert "-t" in args
        assert "40" in args  # default threads

    def test_get_command_with_extensions(self):
        """Test ffuf command with file extensions."""
        task = FfufEnumTask(
            target_url="http://example.com",
            wordlist="/wordlist.txt",
            extensions=[".php", ".html"]
        )
        args = task.get_command("/output.json")

        assert "-e" in args
        assert ".php,.html" in args

    def test_get_command_with_rate_limit(self):
        """Test ffuf command with rate limiting."""
        task = FfufEnumTask(
            target_url="http://example.com",
            wordlist="/wordlist.txt",
            rate_limit=50
        )
        args = task.get_command("/output.json")

        assert "-rate" in args
        assert "50" in args

    def test_get_command_with_custom_threads(self):
        """Test ffuf command with custom thread count."""
        task = FfufEnumTask(
            target_url="http://example.com",
            wordlist="/wordlist.txt",
            threads=20
        )
        args = task.get_command("/output.json")

        assert "-t" in args
        assert "20" in args

    def test_get_command_includes_match_codes(self):
        """Test that command includes status code matching."""
        task = FfufEnumTask(target_url="http://example.com", wordlist="/wordlist.txt")
        args = task.get_command("/output.json")

        assert "-mc" in args
        # Should include interesting status codes
        mc_index = args.index("-mc")
        codes = args[mc_index + 1]
        assert "200" in codes
        assert "403" in codes
        assert "401" in codes

    def test_get_command_includes_noninteractive(self):
        """Test that command includes noninteractive flag."""
        task = FfufEnumTask(target_url="http://example.com", wordlist="/wordlist.txt")
        args = task.get_command("/output.json")

        assert "-noninteractive" in args


class TestFfufEnumTaskParseOutput:
    """Tests for ffuf output parsing."""

    def test_parse_output_basic_json(self):
        """Test parsing basic ffuf JSON output."""
        task = FfufEnumTask(target_url="http://example.com")

        ffuf_output = json.dumps([
            {
                "input": {"FUZZ": "admin"},
                "status": 403,
                "length": 512,
                "words": 50,
                "lines": 10,
                "content-type": "text/html",
                "duration": 50000000,
                "redirectlocation": ""
            },
            {
                "input": {"FUZZ": "backup"},
                "status": 200,
                "length": 1024,
                "words": 100,
                "lines": 20,
                "content-type": "text/html",
                "duration": 75000000,
                "redirectlocation": ""
            }
        ])

        directories = task.parse_ffuf_output(ffuf_output)

        assert len(directories) == 2
        assert directories[0].path == "/admin"
        assert directories[0].status_code == 403
        assert directories[1].path == "/backup"
        assert directories[1].status_code == 200

    def test_parse_output_with_redirect(self):
        """Test parsing output with redirect."""
        task = FfufEnumTask(target_url="http://example.com")

        ffuf_output = json.dumps([
            {
                "input": {"FUZZ": "old-path"},
                "status": 301,
                "length": 0,
                "words": 0,
                "lines": 0,
                "content-type": "",
                "duration": 10000000,
                "redirectlocation": "http://example.com/new-path"
            }
        ])

        directories = task.parse_ffuf_output(ffuf_output)

        assert len(directories) == 1
        assert directories[0].status_code == 301
        assert directories[0].redirect_location == "http://example.com/new-path"

    def test_parse_output_empty(self):
        """Test parsing empty output."""
        task = FfufEnumTask(target_url="http://example.com")

        directories = task.parse_ffuf_output("")

        assert directories == []

    def test_parse_output_invalid_json(self):
        """Test parsing invalid JSON output."""
        task = FfufEnumTask(target_url="http://example.com")

        directories = task.parse_ffuf_output("not valid json")

        assert directories == []

    def test_parse_output_ndjson_format(self):
        """Test parsing newline-delimited JSON output."""
        task = FfufEnumTask(target_url="http://example.com")

        # ffuf sometimes outputs NDJSON
        ffuf_output = '''{"input": {"FUZZ": "admin"}, "status": 403, "length": 512, "words": 50, "lines": 10, "content-type": "text/html", "duration": 50000000, "redirectlocation": ""}
{"input": {"FUZZ": "config"}, "status": 200, "length": 256, "words": 25, "lines": 5, "content-type": "text/plain", "duration": 30000000, "redirectlocation": ""}'''

        directories = task.parse_ffuf_output(ffuf_output)

        assert len(directories) == 2

    def test_parse_output_with_results_key(self):
        """Test parsing output with 'results' key."""
        task = FfufEnumTask(target_url="http://example.com")

        ffuf_output = json.dumps({
            "results": [
                {
                    "input": {"FUZZ": "test"},
                    "status": 200,
                    "length": 100,
                    "words": 10,
                    "lines": 2,
                    "content-type": "text/html",
                    "duration": 20000000,
                    "redirectlocation": ""
                }
            ]
        })

        directories = task.parse_ffuf_output(ffuf_output)

        assert len(directories) == 1
        assert directories[0].path == "/test"


class TestFfufEnumTaskCreateFindings:
    """Tests for finding creation."""

    def test_create_findings_sensitive_admin(self):
        """Test finding creation for /admin path."""
        task = FfufEnumTask(target_url="http://example.com")

        directories = [
            DirectoryFinding(path="/admin", status_code=403, content_length=512)
        ]

        findings = task.create_findings(directories, "test output")

        assert len(findings) >= 1
        admin_findings = [f for f in findings if "admin" in f.title.lower()]
        assert len(admin_findings) >= 1

    def test_create_findings_sensitive_backup(self):
        """Test finding creation for /backup path."""
        task = FfufEnumTask(target_url="http://example.com")

        directories = [
            DirectoryFinding(path="/backup", status_code=200, content_length=1024)
        ]

        findings = task.create_findings(directories, "test output")

        assert len(findings) >= 1
        backup_findings = [f for f in findings if "backup" in f.title.lower()]
        assert len(backup_findings) >= 1

    def test_create_findings_forbidden_path(self):
        """Test finding creation for 403 Forbidden."""
        task = FfufEnumTask(target_url="http://example.com")

        directories = [
            DirectoryFinding(path="/secret", status_code=403, content_length=256)
        ]

        findings = task.create_findings(directories, "test output")

        # 403 should trigger a finding
        assert len(findings) >= 1

    def test_create_findings_phpmyadmin(self):
        """Test finding creation for phpMyAdmin path."""
        task = FfufEnumTask(target_url="http://example.com")

        directories = [
            DirectoryFinding(path="/phpmyadmin", status_code=200, content_length=2048)
        ]

        findings = task.create_findings(directories, "test output")

        assert len(findings) >= 1
        pma_findings = [f for f in findings if "phpmyadmin" in f.title.lower() or "sensitive" in f.title.lower()]
        assert len(pma_findings) >= 1

    def test_create_findings_includes_evidence(self):
        """Test that findings include evidence."""
        task = FfufEnumTask(target_url="http://example.com")

        directories = [
            DirectoryFinding(path="/admin", status_code=403, content_length=512)
        ]

        findings = task.create_findings(directories, "raw ffuf output")

        assert len(findings) >= 1
        assert findings[0].evidence is not None
        assert findings[0].evidence.raw_output == "raw ffuf output"

    def test_create_findings_summary_for_many_directories(self):
        """Test summary finding creation for many directories."""
        task = FfufEnumTask(target_url="http://example.com")

        # Create 10 directories
        directories = [
            DirectoryFinding(path=f"/path{i}", status_code=200, content_length=100)
            for i in range(10)
        ]

        findings = task.create_findings(directories, "test output")

        # Should have a summary finding
        summary_findings = [f for f in findings if "summary" in f.tags]
        assert len(summary_findings) >= 1

    def test_create_findings_no_interesting_paths(self):
        """Test findings for paths with 200 status (marked as interesting)."""
        task = FfufEnumTask(target_url="http://example.com")

        directories = [
            DirectoryFinding(path="/images", status_code=200, content_length=100),
            DirectoryFinding(path="/css", status_code=200, content_length=50),
        ]

        findings = task.create_findings(directories, "test output")

        # 200 status is in SENSITIVE_STATUS_CODES so findings will be created
        # Only 2 directories, so no summary finding (needs > 5)
        assert len(findings) == 2  # Both paths get findings due to 200 status


class TestFfufEnumTaskExecute:
    """Tests for task execution."""

    @pytest.mark.asyncio
    async def test_execute_tool_not_found(self):
        """Test handling when ffuf is not installed."""
        with tempfile.TemporaryDirectory() as tmpdir:
            wordlist_path = Path(tmpdir) / "wordlist.txt"
            wordlist_path.write_text("admin\n")

            task = FfufEnumTask(
                target_url="http://example.com",
                wordlist=str(wordlist_path)
            )

            with patch("pentest_workflow.tasks.ffuf_enum.run_tool") as mock_run:
                mock_run.side_effect = ToolNotFoundError("ffuf")

                with pytest.raises(ToolNotFoundError):
                    await task.execute()

            assert task.status == TaskStatus.FAILED
            assert task.result.error is not None
            assert "not found" in task.result.error.lower()

    @pytest.mark.asyncio
    async def test_execute_timeout(self):
        """Test handling of scan timeout."""
        with tempfile.TemporaryDirectory() as tmpdir:
            wordlist_path = Path(tmpdir) / "wordlist.txt"
            wordlist_path.write_text("admin\n")

            task = FfufEnumTask(
                target_url="http://example.com",
                timeout=30.0,
                wordlist=str(wordlist_path)
            )

            with patch("pentest_workflow.tasks.ffuf_enum.run_tool") as mock_run:
                mock_run.side_effect = ToolTimeoutError("ffuf", 30.0)

                with pytest.raises(ToolTimeoutError):
                    await task.execute()

            assert task.status == TaskStatus.FAILED
            assert task.result.error is not None
            assert "timed out" in task.result.error.lower()

    @pytest.mark.asyncio
    async def test_execute_wordlist_not_found(self):
        """Test handling when wordlist doesn't exist."""
        task = FfufEnumTask(
            target_url="http://example.com",
            wordlist="/nonexistent/wordlist.txt"
        )

        with pytest.raises(FileNotFoundError) as exc_info:
            await task.execute()

        assert "Wordlist not found" in str(exc_info.value)
        assert task.status == TaskStatus.FAILED

    @pytest.mark.asyncio
    async def test_execute_with_mocked_wordlist(self):
        """Test successful execution with mocked wordlist and tool."""
        with tempfile.TemporaryDirectory() as tmpdir:
            # Create a fake wordlist
            wordlist_path = Path(tmpdir) / "wordlist.txt"
            wordlist_path.write_text("admin\nbackup\nconfig\n")

            task = FfufEnumTask(
                target_url="http://example.com",
                wordlist=str(wordlist_path)
            )

            # Mock ffuf output
            ffuf_json = json.dumps([
                {
                    "input": {"FUZZ": "admin"},
                    "status": 403,
                    "length": 512,
                    "words": 50,
                    "lines": 10,
                    "content-type": "text/html",
                    "duration": 50000000,
                    "redirectlocation": ""
                }
            ])

            mock_result = ToolResult(
                tool="ffuf",
                command="ffuf -u http://example.com/FUZZ -w /wordlist.txt",
                exit_code=0,
                stdout="",
                stderr="",
                duration_seconds=10.0,
            )

            with patch("pentest_workflow.tasks.ffuf_enum.run_tool") as mock_run:
                mock_run.return_value = mock_result

                with patch.object(task, 'parse_ffuf_output') as mock_parse:
                    mock_parse.return_value = [
                        DirectoryFinding(path="/admin", status_code=403)
                    ]

                    result = await task.execute()

            assert result.success is True
            assert result.target_url == "http://example.com"
            assert task.status == TaskStatus.COMPLETED

    @pytest.mark.asyncio
    async def test_execute_updates_context(self):
        """Test that execution updates engagement context."""
        with tempfile.TemporaryDirectory() as tmpdir:
            wordlist_path = Path(tmpdir) / "wordlist.txt"
            wordlist_path.write_text("admin\n")

            context = EngagementContext()
            task = FfufEnumTask(
                target_url="http://example.com",
                wordlist=str(wordlist_path),
                context=context
            )

            mock_result = ToolResult(
                tool="ffuf",
                command="ffuf -u http://example.com/FUZZ",
                exit_code=0,
                stdout="",
                stderr="",
                duration_seconds=5.0,
            )

            with patch("pentest_workflow.tasks.ffuf_enum.run_tool") as mock_run:
                mock_run.return_value = mock_result

                with patch.object(task, 'parse_ffuf_output') as mock_parse:
                    mock_parse.return_value = [
                        DirectoryFinding(path="/admin", status_code=403)
                    ]

                    await task.execute()

            # Check directories were stored in context metadata
            assert "ffuf_directories" in context.metadata
            assert "http://example.com" in context.metadata["ffuf_directories"]

    @pytest.mark.asyncio
    async def test_execute_saves_evidence(self):
        """Test that execution saves evidence."""
        with tempfile.TemporaryDirectory() as tmpdir:
            wordlist_path = Path(tmpdir) / "wordlist.txt"
            wordlist_path.write_text("admin\n")

            evidence_dir = Path(tmpdir) / "evidence"
            manager = EvidenceManager(base_path=str(evidence_dir))

            task = FfufEnumTask(
                target_url="http://example.com",
                wordlist=str(wordlist_path),
                evidence_manager=manager
            )

            mock_result = ToolResult(
                tool="ffuf",
                command="ffuf -u http://example.com/FUZZ",
                exit_code=0,
                stdout='[{"input": {"FUZZ": "admin"}, "status": 403}]',
                stderr="",
                duration_seconds=5.0,
            )

            with patch("pentest_workflow.tasks.ffuf_enum.run_tool") as mock_run:
                mock_run.return_value = mock_result

                with patch.object(task, 'parse_ffuf_output') as mock_parse:
                    mock_parse.return_value = [
                        DirectoryFinding(path="/admin", status_code=403)
                    ]

                    result = await task.execute()

            assert result.evidence_path is not None
            evidence_path = Path(result.evidence_path)
            assert evidence_path.exists()
            assert (evidence_path / "output.txt").exists()
            assert (evidence_path / "metadata.json").exists()


class TestFfufEnumTaskSerialization:
    """Tests for task serialization."""

    def test_to_dict(self):
        """Test converting task to dictionary."""
        task = FfufEnumTask(
            target_url="http://example.com",
            task_id="TEST-001",
            wordlist="/wordlist.txt",
        )
        task.status = TaskStatus.COMPLETED
        task.result = FfufEnumResult(
            success=True,
            target_url="http://example.com",
            directories=[DirectoryFinding(path="/admin", status_code=403)],
            total_directories=1,
        )

        data = task.to_dict()

        assert data["id"] == "TEST-001"
        assert data["target_url"] == "http://example.com"
        assert data["status"] == "completed"
        assert data["type"] == "web_enum"
        assert data["wordlist"] == "/wordlist.txt"
        assert data["result"]["success"] is True
        assert len(data["result"]["directories"]) == 1

    def test_from_dict(self):
        """Test creating task from dictionary."""
        data = {
            "id": "TEST-002",
            "target_url": "http://example.com",
            "wordlist": "/wordlist.txt",
            "status": "completed",
            "created_at": "2024-01-15T10:00:00",
        }

        task = FfufEnumTask.from_dict(data)

        assert task.id == "TEST-002"
        assert task.target_url == "http://example.com"
        assert task.wordlist == "/wordlist.txt"
        assert task.status == TaskStatus.COMPLETED

    def test_roundtrip_serialization(self):
        """Test that serialization and deserialization work together."""
        original = FfufEnumTask(
            target_url="http://test.example.com",
            task_id="ROUNDTRIP-001",
            wordlist="/wordlist.txt",
        )
        original.status = TaskStatus.COMPLETED

        data = original.to_dict()
        restored = FfufEnumTask.from_dict(data)

        assert restored.id == original.id
        assert restored.target_url == original.target_url
        assert restored.wordlist == original.wordlist
        assert restored.status == original.status


class TestFfufEnumTaskIntegration:
    """Integration tests for FfufEnumTask."""

    @pytest.mark.asyncio
    async def test_full_workflow(self):
        """Test complete workflow with context and evidence."""
        with tempfile.TemporaryDirectory() as tmpdir:
            # Create wordlist
            wordlist_path = Path(tmpdir) / "wordlist.txt"
            wordlist_path.write_text("admin\nbackup\nconfig\ntest\n")

            context = EngagementContext()
            evidence_manager = EvidenceManager(base_path=Path(tmpdir) / "evidence")

            task = FfufEnumTask(
                target_url="http://example.com",
                context=context,
                evidence_manager=evidence_manager,
                task_id="INTEGRATION-001",
                wordlist=str(wordlist_path),
                threads=10,
            )

            mock_result = ToolResult(
                tool="ffuf",
                command="ffuf -u http://example.com/FUZZ -w /wordlist.txt",
                exit_code=0,
                stdout="",
                stderr="",
                duration_seconds=10.0,
            )

            with patch("pentest_workflow.tasks.ffuf_enum.run_tool") as mock_run:
                mock_run.return_value = mock_result

                with patch.object(task, 'parse_ffuf_output') as mock_parse:
                    mock_parse.return_value = [
                        DirectoryFinding(path="/admin", status_code=403, content_length=512),
                        DirectoryFinding(path="/backup", status_code=200, content_length=1024),
                        DirectoryFinding(path="/config", status_code=200, content_length=256),
                    ]

                    result = await task.execute()

            # Verify result
            assert result.success is True
            assert result.total_directories == 3
            assert result.evidence_path is not None

            # Verify context updated
            assert "ffuf_directories" in context.metadata
            assert "http://example.com" in context.metadata["ffuf_directories"]

            # Verify findings created
            assert len(result.findings) >= 1  # At least for admin/backup/config

            # Verify evidence saved
            evidence_dir = Path(result.evidence_path)
            assert (evidence_dir / "output.txt").exists()
            assert (evidence_dir / "metadata.json").exists()

    @pytest.mark.asyncio
    async def test_https_target(self):
        """Test scanning an HTTPS target."""
        with tempfile.TemporaryDirectory() as tmpdir:
            wordlist_path = Path(tmpdir) / "wordlist.txt"
            wordlist_path.write_text("admin\n")

            task = FfufEnumTask(
                target_url="https://secure.example.com",
                wordlist=str(wordlist_path)
            )

            mock_result = ToolResult(
                tool="ffuf",
                command="ffuf -u https://secure.example.com/FUZZ",
                exit_code=0,
                stdout="",
                stderr="",
                duration_seconds=5.0,
            )

            with patch("pentest_workflow.tasks.ffuf_enum.run_tool") as mock_run:
                mock_run.return_value = mock_result

                with patch.object(task, 'parse_ffuf_output') as mock_parse:
                    mock_parse.return_value = []

                    result = await task.execute()

            assert result.success is True
            assert result.target_url == "https://secure.example.com"

    @pytest.mark.asyncio
    async def test_detects_git_directory(self):
        """Test detection of .git directory."""
        with tempfile.TemporaryDirectory() as tmpdir:
            wordlist_path = Path(tmpdir) / "wordlist.txt"
            wordlist_path.write_text("git\n")

            context = EngagementContext()
            task = FfufEnumTask(
                target_url="http://example.com",
                wordlist=str(wordlist_path),
                context=context
            )

            mock_result = ToolResult(
                tool="ffuf",
                command="ffuf -u http://example.com/FUZZ",
                exit_code=0,
                stdout="",
                stderr="",
                duration_seconds=5.0,
            )

            with patch("pentest_workflow.tasks.ffuf_enum.run_tool") as mock_run:
                mock_run.return_value = mock_result

                with patch.object(task, 'parse_ffuf_output') as mock_parse:
                    mock_parse.return_value = [
                        DirectoryFinding(path="/.git", status_code=200, content_length=4096)
                    ]

                    result = await task.execute()

            # Should have findings for exposed .git
            git_findings = [f for f in result.findings if "git" in f.title.lower()]
            assert len(git_findings) >= 1


class TestImportFromModule:
    """Tests for importing from the tasks module."""

    def test_import_from_tasks_module(self):
        """Test that FfufEnumTask can be imported from tasks module."""
        from pentest_workflow.tasks import FfufEnumTask, FfufEnumResult, DirectoryFinding

        assert FfufEnumTask.__name__ == "FfufEnumTask"
        assert FfufEnumResult.__name__ == "FfufEnumResult"
        assert DirectoryFinding.__name__ == "DirectoryFinding"

    def test_import_from_main_module(self):
        """Test that task can be imported from pentest_workflow."""
        from pentest_workflow.tasks import FfufEnumTask

        task = FfufEnumTask(target_url="http://example.com")
        assert task.target_url == "http://example.com"
