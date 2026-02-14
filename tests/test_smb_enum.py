"""
Tests for SMBEnumTask - SMB enumeration using crackmapexec.

This module tests the SMBEnumTask class including:
- Task initialization and configuration
- Crackmapexec command generation
- Output parsing for SMB hosts and signing status
- Null session detection
- Finding creation for vulnerabilities
- Integration with engagement context
- Evidence storage
"""

import tempfile
from datetime import datetime
from pathlib import Path
from unittest.mock import patch

import pytest

from pentest_workflow.tasks.smb_enum import (
    SMBEnumTask,
    SMBEnumResult,
    SMBHostInfo,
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


class TestSMBHostInfo:
    """Tests for SMBHostInfo dataclass."""

    def test_host_info_defaults(self):
        """Test SMBHostInfo default values."""
        host = SMBHostInfo()

        assert host.ip == ""
        assert host.hostname == ""
        assert host.signing_enabled is False
        assert host.signing_required is False
        assert host.null_session is False
        assert host.os == ""
        assert host.smb_version == ""
        assert host.domain == ""

    def test_host_info_with_values(self):
        """Test SMBHostInfo with all values set."""
        host = SMBHostInfo(
            ip="192.168.1.1",
            hostname="DC01",
            signing_enabled=True,
            signing_required=True,
            null_session=False,
            os="Windows Server 2019",
            smb_version="3.1.1",
            domain="EXAMPLE",
        )

        assert host.ip == "192.168.1.1"
        assert host.hostname == "DC01"
        assert host.signing_enabled is True
        assert host.signing_required is True
        assert host.null_session is False
        assert host.os == "Windows Server 2019"
        assert host.smb_version == "3.1.1"
        assert host.domain == "EXAMPLE"

    def test_host_info_to_dict(self):
        """Test SMBHostInfo to_dict method."""
        host = SMBHostInfo(
            ip="192.168.1.1",
            hostname="SERVER01",
            signing_enabled=True,
            signing_required=False,
            os="Windows 10",
            domain="WORKGROUP",
        )

        data = host.to_dict()

        assert data["ip"] == "192.168.1.1"
        assert data["hostname"] == "SERVER01"
        assert data["signing_enabled"] is True
        assert data["signing_required"] is False
        assert data["os"] == "Windows 10"
        assert data["domain"] == "WORKGROUP"


class TestSMBEnumResult:
    """Tests for SMBEnumResult dataclass."""

    def test_result_defaults(self):
        """Test result default values."""
        result = SMBEnumResult()

        assert result.success is False
        assert result.network == ""
        assert result.hosts_discovered == []
        assert result.total_hosts == 0
        assert result.findings == []
        assert result.cme_output == ""
        assert result.evidence_path is None
        assert result.error is None
        assert result.duration_seconds is None

    def test_result_with_values(self):
        """Test result with all values set."""
        hosts = [
            SMBHostInfo(ip="192.168.1.1", hostname="DC01"),
            SMBHostInfo(ip="192.168.1.2", hostname="SERVER01"),
        ]

        result = SMBEnumResult(
            success=True,
            network="192.168.1.0/24",
            hosts_discovered=hosts,
            total_hosts=2,
            cme_output="Crackmapexec output here",
            evidence_path="/evidence/SMBENUM-001",
            duration_seconds=15.5,
        )

        assert result.success is True
        assert result.network == "192.168.1.0/24"
        assert len(result.hosts_discovered) == 2
        assert result.total_hosts == 2
        assert result.duration_seconds == 15.5


class TestSMBEnumTaskInit:
    """Tests for SMBEnumTask initialization."""

    def test_init_basic(self):
        """Test basic task initialization."""
        task = SMBEnumTask(network="192.168.1.0/24")

        assert task.network == "192.168.1.0/24"
        assert task.status == TaskStatus.PENDING
        assert task.type == TaskType.SMB_ENUM
        assert task.context is None
        assert task.evidence_manager is None
        assert task.result is None
        assert task.id.startswith("SMBENUM-")

    def test_init_with_custom_id(self):
        """Test initialization with custom task ID."""
        task = SMBEnumTask(network="192.168.1.0/24", task_id="CUSTOM-001")

        assert task.id == "CUSTOM-001"

    def test_init_with_context(self):
        """Test initialization with engagement context."""
        context = EngagementContext()
        task = SMBEnumTask(network="192.168.1.0/24", context=context)

        assert task.context is context

    def test_init_with_evidence_manager(self):
        """Test initialization with evidence manager."""
        with tempfile.TemporaryDirectory() as tmpdir:
            manager = EvidenceManager(base_path=tmpdir)
            task = SMBEnumTask(network="192.168.1.0/24", evidence_manager=manager)

            assert task.evidence_manager is manager

    def test_init_with_timeout(self):
        """Test initialization with custom timeout."""
        task = SMBEnumTask(network="192.168.1.0/24", timeout=120.0)

        assert task.timeout == 120.0

    def test_init_normalizes_network_without_cidr(self):
        """Test that network without CIDR gets /32 suffix."""
        task = SMBEnumTask(network="192.168.1.1")

        assert task.network == "192.168.1.1/32"

    def test_init_strips_whitespace(self):
        """Test that network whitespace is stripped."""
        task = SMBEnumTask(network="  192.168.1.0/24  ")

        assert task.network == "192.168.1.0/24"


class TestSMBEnumTaskGetCommand:
    """Tests for crackmapexec command generation."""

    def test_get_command_basic(self):
        """Test basic crackmapexec command generation."""
        task = SMBEnumTask(network="192.168.1.0/24")
        args = task.get_command()

        assert "smb" in args
        assert "192.168.1.0/24" in args

    def test_get_command_with_single_host(self):
        """Test crackmapexec command with single host."""
        task = SMBEnumTask(network="192.168.1.1/32")
        args = task.get_command()

        assert "smb" in args
        assert "192.168.1.1/32" in args


class TestSMBEnumTaskParseOutput:
    """Tests for crackmapexec output parsing."""

    def test_parse_output_basic(self):
        """Test parsing basic crackmapexec output."""
        task = SMBEnumTask(network="192.168.1.0/24")

        output = """SMB    192.168.1.1    445    DC01    [+] DC01.example.com
SMB    192.168.1.2    445    SERVER01    [+] SERVER01.example.com
"""
        hosts = task.parse_output(output)

        assert len(hosts) == 2
        assert hosts[0].ip == "192.168.1.1"
        assert hosts[0].hostname == "DC01"
        assert hosts[1].ip == "192.168.1.2"
        assert hosts[1].hostname == "SERVER01"

    def test_parse_output_with_signing_enabled(self):
        """Test parsing output with signing enabled."""
        task = SMBEnumTask(network="192.168.1.0/24")

        output = """SMB    192.168.1.1    445    DC01    [+] DC01.example.com signing:enabled OS:Windows Server 2019
"""
        hosts = task.parse_output(output)

        assert len(hosts) == 1
        assert hosts[0].ip == "192.168.1.1"
        assert hosts[0].signing_enabled is True
        assert hosts[0].signing_required is False

    def test_parse_output_with_signing_required(self):
        """Test parsing output with signing required."""
        task = SMBEnumTask(network="192.168.1.0/24")

        output = """SMB    192.168.1.1    445    DC01    [+] DC01.example.com signing:required OS:Windows Server 2016
"""
        hosts = task.parse_output(output)

        assert len(hosts) == 1
        assert hosts[0].signing_enabled is True
        assert hosts[0].signing_required is True

    def test_parse_output_with_signing_disabled(self):
        """Test parsing output with signing disabled."""
        task = SMBEnumTask(network="192.168.1.0/24")

        output = """SMB    192.168.1.2    445    SERVER01    [+] SERVER01 signing:disabled OS:Windows 10
"""
        hosts = task.parse_output(output)

        assert len(hosts) == 1
        assert hosts[0].signing_enabled is False
        assert hosts[0].signing_required is False

    def test_parse_output_with_signing_not_required(self):
        """Test parsing output with signing 'not required' (same as disabled)."""
        task = SMBEnumTask(network="192.168.1.0/24")

        output = """SMB    192.168.1.2    445    SERVER01    [+] SERVER01 signing:not required OS:Windows 10
"""
        hosts = task.parse_output(output)

        assert len(hosts) == 1
        assert hosts[0].signing_enabled is False
        assert hosts[0].signing_required is False

    def test_parse_output_with_signing_not_required_no_space(self):
        """Test parsing output with 'signing:notrequired' (no space variant)."""
        task = SMBEnumTask(network="192.168.1.0/24")

        output = """SMB    192.168.1.3    445    SERVER02    [+] SERVER02 signing:notrequired OS:Windows Server 2016
"""
        hosts = task.parse_output(output)

        assert len(hosts) == 1
        assert hosts[0].signing_enabled is False
        assert hosts[0].signing_required is False

    def test_parse_output_with_null_session(self):
        """Test parsing output indicating null session access."""
        task = SMBEnumTask(network="192.168.1.0/24")

        output = """SMB    192.168.1.2    445    SERVER01    [+] SERVER01 null session allowed OS:Windows 10
"""
        hosts = task.parse_output(output)

        assert len(hosts) == 1
        assert hosts[0].null_session is True

    def test_parse_output_with_os_detection(self):
        """Test parsing output with OS detection."""
        task = SMBEnumTask(network="192.168.1.0/24")

        output = """SMB    192.168.1.1    445    DC01    [+] DC01.example.com OS:Windows Server 2019 Datacenter
"""
        hosts = task.parse_output(output)

        assert len(hosts) == 1
        # OS pattern captures until whitespace, so we get at least "Windows"
        assert "Windows" in hosts[0].os

    def test_parse_output_with_domain(self):
        """Test parsing output with domain/workgroup."""
        task = SMBEnumTask(network="192.168.1.0/24")

        output = """SMB    192.168.1.1    445    DC01    [+] DC01.example.com domain:EXAMPLE OS:Windows Server 2019
"""
        hosts = task.parse_output(output)

        assert len(hosts) == 1
        assert hosts[0].domain == "EXAMPLE"

    def test_parse_output_empty(self):
        """Test parsing empty output."""
        task = SMBEnumTask(network="192.168.1.0/24")

        hosts = task.parse_output("")

        assert hosts == []

    def test_parse_output_no_hosts(self):
        """Test parsing output with no SMB hosts found."""
        task = SMBEnumTask(network="192.168.1.0/24")

        output = """Scanning 192.168.1.0/24...
No hosts found with SMB enabled.
"""
        hosts = task.parse_output(output)

        assert hosts == []

    def test_parse_output_multiple_hosts_with_varying_status(self):
        """Test parsing output with multiple hosts with different configurations."""
        task = SMBEnumTask(network="192.168.1.0/24")

        output = """SMB    192.168.1.1    445    DC01    [+] DC01.example.com signing:required OS:Windows Server 2019 domain:EXAMPLE
SMB    192.168.1.2    445    SERVER01    [+] SERVER01 signing:disabled OS:Windows 10
SMB    192.168.1.3    445    FILESERVER    [+] FILESERVER null session allowed signing:enabled OS:Windows Server 2016
"""
        hosts = task.parse_output(output)

        assert len(hosts) == 3

        # DC01 - signing required
        assert hosts[0].ip == "192.168.1.1"
        assert hosts[0].signing_enabled is True
        assert hosts[0].signing_required is True
        assert hosts[0].null_session is False

        # SERVER01 - signing disabled
        assert hosts[1].ip == "192.168.1.2"
        assert hosts[1].signing_enabled is False
        assert hosts[1].signing_required is False

        # FILESERVER - null session
        assert hosts[2].ip == "192.168.1.3"
        assert hosts[2].null_session is True
        assert hosts[2].signing_enabled is True


class TestSMBEnumTaskCreateFindings:
    """Tests for finding creation."""

    def test_create_findings_signing_disabled(self):
        """Test finding creation for disabled SMB signing."""
        task = SMBEnumTask(network="192.168.1.0/24")

        hosts = [
            SMBHostInfo(
                ip="192.168.1.2",
                hostname="SERVER01",
                signing_enabled=False,
                signing_required=False,
            )
        ]

        findings = task.create_findings(hosts, "test output")

        assert len(findings) == 1
        assert "SMB Signing Disabled" in findings[0].title
        assert findings[0].severity == FindingSeverity.MEDIUM
        assert "192.168.1.2" in findings[0].affected_hosts

    def test_create_findings_signing_not_required(self):
        """Test finding creation when signing is 'not required' (same as disabled)."""
        task = SMBEnumTask(network="192.168.1.0/24")

        hosts = [
            SMBHostInfo(
                ip="192.168.1.5",
                hostname="WORKSTATION01",
                signing_enabled=False,
                signing_required=False,
            )
        ]

        findings = task.create_findings(hosts, "signing:not required")

        assert len(findings) == 1
        assert "SMB Signing Disabled" in findings[0].title
        assert findings[0].severity == FindingSeverity.MEDIUM
        assert "192.168.1.5" in findings[0].affected_hosts
        # Verify confidence is set based on output clarity
        assert findings[0].confidence >= 0.8

    def test_create_findings_has_correct_confidence(self):
        """Test that finding confidence is based on output clarity."""
        task = SMBEnumTask(network="192.168.1.0/24")

        hosts = [
            SMBHostInfo(
                ip="192.168.1.6",
                hostname="SERVER05",
                signing_enabled=False,
                signing_required=False,
            )
        ]

        findings = task.create_findings(hosts, "clear signing:disabled output")

        assert len(findings) == 1
        # Confidence should be high (0.9) for clear output
        assert findings[0].confidence == 0.9

    def test_create_findings_null_session(self):
        """Test finding creation for null session access."""
        task = SMBEnumTask(network="192.168.1.0/24")

        hosts = [
            SMBHostInfo(
                ip="192.168.1.3",
                hostname="SERVER02",
                null_session=True,
                signing_enabled=True,
            )
        ]

        findings = task.create_findings(hosts, "test output")

        assert len(findings) == 1
        assert "Null Session Available" in findings[0].title
        assert findings[0].severity == FindingSeverity.MEDIUM
        assert "192.168.1.3" in findings[0].affected_hosts
        assert findings[0].confidence >= 0.8

    def test_create_findings_multiple_vulnerabilities(self):
        """Test finding creation for host with multiple vulnerabilities."""
        task = SMBEnumTask(network="192.168.1.0/24")

        hosts = [
            SMBHostInfo(
                ip="192.168.1.4",
                hostname="SERVER03",
                signing_enabled=False,
                null_session=True,
            )
        ]

        findings = task.create_findings(hosts, "test output")

        assert len(findings) == 2
        severities = [f.severity for f in findings]
        # Both null session and signing disabled are MEDIUM
        assert FindingSeverity.MEDIUM in severities
        assert severities.count(FindingSeverity.MEDIUM) == 2

    def test_create_findings_no_vulnerabilities(self):
        """Test that no findings are created for secure hosts."""
        task = SMBEnumTask(network="192.168.1.0/24")

        hosts = [
            SMBHostInfo(
                ip="192.168.1.1",
                hostname="DC01",
                signing_enabled=True,
                signing_required=True,
                null_session=False,
            )
        ]

        findings = task.create_findings(hosts, "test output")

        assert len(findings) == 0

    def test_create_findings_multiple_hosts(self):
        """Test finding creation for multiple hosts."""
        task = SMBEnumTask(network="192.168.1.0/24")

        hosts = [
            SMBHostInfo(ip="192.168.1.1", hostname="DC01", signing_enabled=True, signing_required=True),
            SMBHostInfo(ip="192.168.1.2", hostname="SERVER01", signing_enabled=True, signing_required=False),
            SMBHostInfo(ip="192.168.1.3", hostname="SERVER02", signing_enabled=True, null_session=True),
        ]

        findings = task.create_findings(hosts, "test output")

        assert len(findings) == 1  # Only SERVER02 has issue (null session)
        assert "Null Session Available" in findings[0].title

    def test_create_findings_includes_evidence(self):
        """Test that findings include evidence."""
        task = SMBEnumTask(network="192.168.1.0/24")

        hosts = [
            SMBHostInfo(ip="192.168.1.2", hostname="SERVER01", signing_enabled=False)
        ]

        findings = task.create_findings(hosts, "raw output from tool")

        assert len(findings) == 1
        assert findings[0].evidence is not None
        assert findings[0].evidence.raw_output == "raw output from tool"


class TestSMBEnumTaskExecute:
    """Tests for task execution."""

    @pytest.mark.asyncio
    async def test_execute_success(self):
        """Test successful task execution."""
        task = SMBEnumTask(network="192.168.1.0/24")

        mock_result = ToolResult(
            tool="crackmapexec",
            command="crackmapexec smb 192.168.1.0/24",
            exit_code=0,
            stdout="""SMB    192.168.1.1    445    DC01    [+] DC01.example.com signing:required
SMB    192.168.1.2    445    SERVER01    [+] SERVER01 signing:disabled
""",
            stderr="",
            duration_seconds=10.5,
        )

        with patch("pentest_workflow.tasks.smb_enum.run_tool") as mock_run:
            mock_run.return_value = mock_result

            result = await task.execute()

        assert result.success is True
        assert result.network == "192.168.1.0/24"
        assert result.total_hosts == 2
        assert result.duration_seconds == 10.5
        assert task.status == TaskStatus.COMPLETED

    @pytest.mark.asyncio
    async def test_execute_updates_context(self):
        """Test that execution updates engagement context."""
        context = EngagementContext()
        task = SMBEnumTask(network="192.168.1.0/24", context=context)

        mock_result = ToolResult(
            tool="crackmapexec",
            command="crackmapexec smb 192.168.1.0/24",
            exit_code=0,
            stdout="""SMB    192.168.1.1    445    DC01    [+] DC01 signing:required
""",
            stderr="",
            duration_seconds=5.0,
        )

        with patch("pentest_workflow.tasks.smb_enum.run_tool") as mock_run:
            mock_run.return_value = mock_result

            await task.execute()

        # Check SMB hosts were stored in context metadata
        assert "smb_hosts" in context.metadata
        assert "192.168.1.1" in context.metadata["smb_hosts"]

    @pytest.mark.asyncio
    async def test_execute_adds_findings_to_context(self):
        """Test that findings are added to context."""
        context = EngagementContext()
        task = SMBEnumTask(network="192.168.1.0/24", context=context)

        mock_result = ToolResult(
            tool="crackmapexec",
            command="crackmapexec smb 192.168.1.0/24",
            exit_code=0,
            stdout="""SMB    192.168.1.2    445    SERVER01    [+] SERVER01 signing:disabled
""",
            stderr="",
            duration_seconds=5.0,
        )

        with patch("pentest_workflow.tasks.smb_enum.run_tool") as mock_run:
            mock_run.return_value = mock_result

            result = await task.execute()

        # Check findings were added
        assert len(result.findings) == 1
        assert len(context.findings) == 1

    @pytest.mark.asyncio
    async def test_execute_saves_evidence(self):
        """Test that execution saves evidence."""
        with tempfile.TemporaryDirectory() as tmpdir:
            manager = EvidenceManager(base_path=tmpdir)
            task = SMBEnumTask(network="192.168.1.0/24", evidence_manager=manager)

            mock_result = ToolResult(
                tool="crackmapexec",
                command="crackmapexec smb 192.168.1.0/24",
                exit_code=0,
                stdout="SMB    192.168.1.1    445    DC01    [+] DC01\n",
                stderr="",
                duration_seconds=5.0,
            )

            with patch("pentest_workflow.tasks.smb_enum.run_tool") as mock_run:
                mock_run.return_value = mock_result

                result = await task.execute()

            assert result.evidence_path is not None
            evidence_dir = Path(result.evidence_path)
            assert evidence_dir.exists()
            assert (evidence_dir / "output.txt").exists()
            assert (evidence_dir / "metadata.json").exists()

    @pytest.mark.asyncio
    async def test_execute_tool_not_found(self):
        """Test handling when crackmapexec is not installed."""
        task = SMBEnumTask(network="192.168.1.0/24")

        with patch("pentest_workflow.tasks.smb_enum.run_tool") as mock_run:
            mock_run.side_effect = ToolNotFoundError("crackmapexec")

            with pytest.raises(ToolNotFoundError):
                await task.execute()

        assert task.status == TaskStatus.FAILED
        assert task.result.error is not None
        assert "not found" in task.result.error.lower()

    @pytest.mark.asyncio
    async def test_execute_timeout(self):
        """Test handling of scan timeout."""
        task = SMBEnumTask(network="192.168.1.0/24", timeout=30.0)

        with patch("pentest_workflow.tasks.smb_enum.run_tool") as mock_run:
            mock_run.side_effect = ToolTimeoutError("crackmapexec", 30.0)

            with pytest.raises(ToolTimeoutError):
                await task.execute()

        assert task.status == TaskStatus.FAILED
        assert task.result.error is not None
        assert "timed out" in task.result.error.lower()

    @pytest.mark.asyncio
    async def test_execute_no_hosts_found(self):
        """Test execution when no SMB hosts are found."""
        task = SMBEnumTask(network="192.168.1.0/24")

        mock_result = ToolResult(
            tool="crackmapexec",
            command="crackmapexec smb 192.168.1.0/24",
            exit_code=0,
            stdout="No hosts found with SMB enabled.\n",
            stderr="",
            duration_seconds=2.0,
        )

        with patch("pentest_workflow.tasks.smb_enum.run_tool") as mock_run:
            mock_run.return_value = mock_result

            result = await task.execute()

        assert result.success is True
        assert result.hosts_discovered == []
        assert result.total_hosts == 0
        assert result.findings == []


class TestSMBEnumTaskSerialization:
    """Tests for task serialization."""

    def test_to_dict(self):
        """Test converting task to dictionary."""
        task = SMBEnumTask(
            network="192.168.1.0/24",
            task_id="TEST-001",
        )
        task.status = TaskStatus.COMPLETED
        task.result = SMBEnumResult(
            success=True,
            network="192.168.1.0/24",
            hosts_discovered=[SMBHostInfo(ip="192.168.1.1", hostname="DC01")],
            total_hosts=1,
        )

        data = task.to_dict()

        assert data["id"] == "TEST-001"
        assert data["network"] == "192.168.1.0/24"
        assert data["status"] == "completed"
        assert data["type"] == "smb_enum"
        assert data["result"]["success"] is True
        assert len(data["result"]["hosts_discovered"]) == 1

    def test_from_dict(self):
        """Test creating task from dictionary."""
        data = {
            "id": "TEST-002",
            "network": "10.0.0.0/24",
            "status": "completed",
            "created_at": "2024-01-15T10:00:00",
        }

        task = SMBEnumTask.from_dict(data)

        assert task.id == "TEST-002"
        assert task.network == "10.0.0.0/24"
        assert task.status == TaskStatus.COMPLETED

    def test_roundtrip_serialization(self):
        """Test that serialization and deserialization work together."""
        original = SMBEnumTask(
            network="172.16.0.0/24",
            task_id="ROUNDTRIP-001",
        )
        original.status = TaskStatus.COMPLETED

        data = original.to_dict()
        restored = SMBEnumTask.from_dict(data)

        assert restored.id == original.id
        assert restored.network == original.network
        assert restored.status == original.status


class TestSMBEnumTaskIntegration:
    """Integration tests for SMBEnumTask."""

    @pytest.mark.asyncio
    async def test_full_workflow(self):
        """Test complete workflow with context and evidence."""
        with tempfile.TemporaryDirectory() as tmpdir:
            context = EngagementContext()
            manager = EvidenceManager(base_path=tmpdir)

            task = SMBEnumTask(
                network="192.168.1.0/24",
                context=context,
                evidence_manager=manager,
                task_id="INTEGRATION-001",
            )

            mock_result = ToolResult(
                tool="crackmapexec",
                command="crackmapexec smb 192.168.1.0/24",
                exit_code=0,
                stdout="""SMB    192.168.1.1    445    DC01    [+] DC01.example.com signing:required OS:Windows Server 2019 domain:EXAMPLE
SMB    192.168.1.2    445    SERVER01    [+] SERVER01 signing:disabled OS:Windows 10
SMB    192.168.1.3    445    FILESERVER    [+] FILESERVER null session allowed signing:enabled OS:Windows Server 2016
""",
                stderr="",
                duration_seconds=15.0,
            )

            with patch("pentest_workflow.tasks.smb_enum.run_tool") as mock_run:
                mock_run.return_value = mock_result

                result = await task.execute()

            # Verify result
            assert result.success is True
            assert len(result.hosts_discovered) == 3
            assert result.evidence_path is not None

            # Verify context updated
            assert "smb_hosts" in context.metadata
            assert len(context.metadata["smb_hosts"]) == 3

            # Verify findings created
            assert len(result.findings) == 2  # SERVER01 and FILESERVER have issues

            # Verify evidence saved
            evidence_dir = Path(result.evidence_path)
            assert (evidence_dir / "output.txt").exists()
            assert (evidence_dir / "metadata.json").exists()

            # Verify integrity
            assert manager.verify_integrity(task.id) is True

    @pytest.mark.asyncio
    async def test_network_with_no_smb(self):
        """Test scanning a network with no SMB hosts."""
        task = SMBEnumTask(network="192.168.99.0/24")

        mock_result = ToolResult(
            tool="crackmapexec",
            command="crackmapexec smb 192.168.99.0/24",
            exit_code=0,
            stdout="",
            stderr="",
            duration_seconds=5.0,
        )

        with patch("pentest_workflow.tasks.smb_enum.run_tool") as mock_run:
            mock_run.return_value = mock_result

            result = await task.execute()

        assert result.success is True
        assert result.total_hosts == 0
        assert result.findings == []

    @pytest.mark.asyncio
    async def test_single_host_scan(self):
        """Test scanning a single host."""
        task = SMBEnumTask(network="192.168.1.1")

        mock_result = ToolResult(
            tool="crackmapexec",
            command="crackmapexec smb 192.168.1.1/32",
            exit_code=0,
            stdout="""SMB    192.168.1.1    445    DC01    [+] DC01 signing:required
""",
            stderr="",
            duration_seconds=3.0,
        )

        with patch("pentest_workflow.tasks.smb_enum.run_tool") as mock_run:
            mock_run.return_value = mock_result

            result = await task.execute()

        assert result.success is True
        assert result.total_hosts == 1
        assert result.hosts_discovered[0].ip == "192.168.1.1"

    @pytest.mark.asyncio
    async def test_detects_null_session_from_status_messages(self):
        """Test that null sessions are detected from status messages."""
        task = SMBEnumTask(network="192.168.1.0/24")

        mock_result = ToolResult(
            tool="crackmapexec",
            command="crackmapexec smb 192.168.1.0/24",
            exit_code=0,
            stdout="""SMB    192.168.1.1    445    SERVER01    [+] SERVER01 signing:enabled
[*] Null session allowed on 192.168.1.1
""",
            stderr="",
            duration_seconds=5.0,
        )

        with patch("pentest_workflow.tasks.smb_enum.run_tool") as mock_run:
            mock_run.return_value = mock_result

            result = await task.execute()

        # Should have detected null session and created finding
        assert len(result.findings) == 1
        assert "Null Session Available" in result.findings[0].title
        assert result.findings[0].severity == FindingSeverity.MEDIUM

    @pytest.mark.asyncio
    async def test_signing_not_required_creates_finding(self):
        """Test that 'signing:not required' creates SMB Signing Disabled finding."""
        context = EngagementContext()
        task = SMBEnumTask(network="192.168.1.0/24", context=context)

        mock_result = ToolResult(
            tool="crackmapexec",
            command="crackmapexec smb 192.168.1.0/24",
            exit_code=0,
            stdout="""SMB    192.168.1.10    445    WORKSTATION01    [+] WORKSTATION01 signing:not required OS:Windows 10
""",
            stderr="",
            duration_seconds=5.0,
        )

        with patch("pentest_workflow.tasks.smb_enum.run_tool") as mock_run:
            mock_run.return_value = mock_result

            result = await task.execute()

        # Verify finding is created for signing not required
        assert len(result.findings) == 1
        assert "SMB Signing Disabled" in result.findings[0].title
        assert result.findings[0].severity == FindingSeverity.MEDIUM
        assert "192.168.1.10" in result.findings[0].affected_hosts

        # Verify finding was added to context
        assert len(context.findings) == 1
        assert context.findings[0].title == result.findings[0].title

    @pytest.mark.asyncio
    async def test_signing_enabled_no_finding_created(self):
        """Test that no finding is created when signing is enabled/required."""
        context = EngagementContext()
        task = SMBEnumTask(network="192.168.1.0/24", context=context)

        mock_result = ToolResult(
            tool="crackmapexec",
            command="crackmapexec smb 192.168.1.0/24",
            exit_code=0,
            stdout="""SMB    192.168.1.1    445    DC01    [+] DC01.example.com signing:required OS:Windows Server 2019
SMB    192.168.1.2    445    SERVER01    [+] SERVER01 signing:enabled OS:Windows Server 2016
""",
            stderr="",
            duration_seconds=5.0,
        )

        with patch("pentest_workflow.tasks.smb_enum.run_tool") as mock_run:
            mock_run.return_value = mock_result

            result = await task.execute()

        # No findings should be created for signing enabled/required hosts
        assert len(result.findings) == 0
        assert len(context.findings) == 0

    @pytest.mark.asyncio
    async def test_mixed_signing_status_hosts(self):
        """Test hosts with mixed signing status (some disabled, some enabled)."""
        context = EngagementContext()
        task = SMBEnumTask(network="192.168.1.0/24", context=context)

        mock_result = ToolResult(
            tool="crackmapexec",
            command="crackmapexec smb 192.168.1.0/24",
            exit_code=0,
            stdout="""SMB    192.168.1.1    445    DC01    [+] DC01 signing:required OS:Windows Server 2019
SMB    192.168.1.2    445    SERVER01    [+] SERVER01 signing:disabled OS:Windows Server 2016
SMB    192.168.1.3    445    SERVER02    [+] SERVER02 signing:not required OS:Windows 10
SMB    192.168.1.4    445    SERVER03    [+] SERVER03 signing:enabled OS:Windows Server 2019
""",
            stderr="",
            duration_seconds=10.0,
        )

        with patch("pentest_workflow.tasks.smb_enum.run_tool") as mock_run:
            mock_run.return_value = mock_result

            result = await task.execute()

        # Should have 2 findings: SERVER01 (disabled) and SERVER02 (not required)
        assert len(result.findings) == 2

        # Both should be SMB Signing Disabled with MEDIUM severity
        for finding in result.findings:
            assert "SMB Signing Disabled" in finding.title
            assert finding.severity == FindingSeverity.MEDIUM

        # Verify affected hosts
        affected_hosts = []
        for finding in result.findings:
            affected_hosts.extend(finding.affected_hosts)
        assert "192.168.1.2" in affected_hosts
        assert "192.168.1.3" in affected_hosts


class TestNullSessionDetection:
    """Tests for null session detection feature (task-029)."""

    def test_parse_null_session_from_output(self):
        """Test parsing null session availability from crackmapexec output."""
        task = SMBEnumTask(network="192.168.1.0/24")

        output = """SMB    192.168.1.10    445    FILESERVER    [+] FILESERVER null session allowed OS:Windows Server 2016
"""
        hosts = task.parse_output(output)

        assert len(hosts) == 1
        assert hosts[0].null_session is True
        assert hosts[0].ip == "192.168.1.10"

    def test_parse_guest_session_as_null_session(self):
        """Test that guest session is detected as null session."""
        task = SMBEnumTask(network="192.168.1.0/24")

        output = """SMB    192.168.1.11    445    SERVER01    [+] SERVER01 guest session enabled
"""
        hosts = task.parse_output(output)

        assert len(hosts) == 1
        assert hosts[0].null_session is True

    def test_parse_anonymous_login_as_null_session(self):
        """Test that anonymous login is detected as null session."""
        task = SMBEnumTask(network="192.168.1.0/24")

        output = """SMB    192.168.1.12    445    SERVER02    [+] SERVER02 anonymous login permitted
"""
        hosts = task.parse_output(output)

        assert len(hosts) == 1
        assert hosts[0].null_session is True

    def test_parse_no_null_session_when_not_allowed(self):
        """Test that null_session is False when not allowed."""
        task = SMBEnumTask(network="192.168.1.0/24")

        output = """SMB    192.168.1.13    445    SECURESERVER    [+] SECURESERVER signing:required OS:Windows Server 2019
"""
        hosts = task.parse_output(output)

        assert len(hosts) == 1
        assert hosts[0].null_session is False

    def test_create_finding_null_session_available_title(self):
        """Test that null session finding has correct title."""
        task = SMBEnumTask(network="192.168.1.0/24", task_id="NULL-TEST-001")

        hosts = [
            SMBHostInfo(
                ip="192.168.1.50",
                hostname="VULNSERVER",
                null_session=True,
                signing_enabled=True,
            )
        ]

        findings = task.create_findings(hosts, "crackmapexec output evidence")

        assert len(findings) == 1
        assert findings[0].title == "Null Session Available on 192.168.1.50"

    def test_create_finding_null_session_medium_severity(self):
        """Test that null session finding has MEDIUM severity."""
        task = SMBEnumTask(network="192.168.1.0/24")

        hosts = [
            SMBHostInfo(
                ip="192.168.1.51",
                hostname="TESTSERVER",
                null_session=True,
                signing_enabled=True,
            )
        ]

        findings = task.create_findings(hosts, "test output")

        assert len(findings) == 1
        assert findings[0].severity == FindingSeverity.MEDIUM

    def test_create_finding_null_session_confidence(self):
        """Test that null session finding has appropriate confidence."""
        task = SMBEnumTask(network="192.168.1.0/24")

        hosts = [
            SMBHostInfo(
                ip="192.168.1.52",
                hostname="TESTSERVER2",
                null_session=True,
                signing_enabled=True,
            )
        ]

        findings = task.create_findings(hosts, "null session output")

        assert len(findings) == 1
        # Confidence should be 0.85
        assert findings[0].confidence == 0.85

    def test_create_finding_null_session_includes_evidence(self):
        """Test that null session finding includes evidence output."""
        task = SMBEnumTask(network="192.168.1.0/24")

        hosts = [
            SMBHostInfo(
                ip="192.168.1.53",
                hostname="TESTSERVER3",
                null_session=True,
                signing_enabled=True,
            )
        ]

        raw_output = "SMB    192.168.1.53    445    TESTSERVER3    [+] null session allowed"
        findings = task.create_findings(hosts, raw_output)

        assert len(findings) == 1
        assert findings[0].evidence is not None
        assert findings[0].evidence.raw_output == raw_output
        assert findings[0].evidence.command == "crackmapexec smb 192.168.1.0/24"

    @pytest.mark.asyncio
    async def test_null_session_integrated_into_engagement_context(self):
        """Test that null session findings are added to engagement context."""
        context = EngagementContext()
        task = SMBEnumTask(network="192.168.1.0/24", context=context)

        mock_result = ToolResult(
            tool="crackmapexec",
            command="crackmapexec smb 192.168.1.0/24",
            exit_code=0,
            stdout="""SMB    192.168.1.100    445    TARGET    [+] TARGET null session allowed signing:enabled
""",
            stderr="",
            duration_seconds=5.0,
        )

        with patch("pentest_workflow.tasks.smb_enum.run_tool") as mock_run:
            mock_run.return_value = mock_result

            result = await task.execute()

        # Verify finding is in result
        assert len(result.findings) == 1
        assert "Null Session Available" in result.findings[0].title

        # Verify finding is in context
        assert len(context.findings) == 1
        assert context.findings[0].severity == FindingSeverity.MEDIUM

    @pytest.mark.asyncio
    async def test_no_null_session_no_finding(self):
        """Test that no finding is created when null sessions are not allowed."""
        context = EngagementContext()
        task = SMBEnumTask(network="192.168.1.0/24", context=context)

        mock_result = ToolResult(
            tool="crackmapexec",
            command="crackmapexec smb 192.168.1.0/24",
            exit_code=0,
            stdout="""SMB    192.168.1.101    445    SECURESERVER    [+] SECURESERVER signing:required OS:Windows Server 2019
""",
            stderr="",
            duration_seconds=5.0,
        )

        with patch("pentest_workflow.tasks.smb_enum.run_tool") as mock_run:
            mock_run.return_value = mock_result

            result = await task.execute()

        # No null session finding should be created
        assert len(result.findings) == 0
        assert len(context.findings) == 0

    @pytest.mark.asyncio
    async def test_multiple_null_session_hosts(self):
        """Test detection of null sessions on multiple hosts."""
        task = SMBEnumTask(network="192.168.1.0/24")

        mock_result = ToolResult(
            tool="crackmapexec",
            command="crackmapexec smb 192.168.1.0/24",
            exit_code=0,
            stdout="""SMB    192.168.1.10    445    SERVER1    [+] SERVER1 null session allowed signing:enabled
SMB    192.168.1.11    445    SERVER2    [+] SERVER2 null session allowed signing:disabled
SMB    192.168.1.12    445    SERVER3    [+] SERVER3 signing:required
""",
            stderr="",
            duration_seconds=10.0,
        )

        with patch("pentest_workflow.tasks.smb_enum.run_tool") as mock_run:
            mock_run.return_value = mock_result

            result = await task.execute()

        # Should have 3 findings: 2 null sessions + 1 signing disabled
        assert len(result.findings) == 3

        null_session_findings = [f for f in result.findings if "Null Session Available" in f.title]
        signing_findings = [f for f in result.findings if "SMB Signing Disabled" in f.title]

        assert len(null_session_findings) == 2
        assert len(signing_findings) == 1

        # All null session findings should be MEDIUM severity
        for finding in null_session_findings:
            assert finding.severity == FindingSeverity.MEDIUM
