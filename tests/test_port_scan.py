"""
Tests for PortScanTask - port scanning using nmap.

This module tests the PortScanTask class including:
- Task initialization and configuration
- Nmap command generation
- Output parsing for open ports and services
- Integration with engagement context
- Evidence storage
"""

import tempfile
from datetime import datetime
from pathlib import Path
from unittest.mock import patch

import pytest

from pentest_workflow.tasks.port_scan import (
    PortScanTask,
    PortScanResult,
    ServiceInfo,
)
from pentest_workflow.engagement_context import EngagementContext, Phase
from pentest_workflow.evidence import EvidenceManager
from pentest_workflow.models import TaskStatus, TaskType, ToolResult
from pentest_workflow.tool_runner import ToolNotFoundError, ToolTimeoutError


class TestServiceInfo:
    """Tests for ServiceInfo dataclass."""

    def test_service_info_defaults(self):
        """Test ServiceInfo default values."""
        service = ServiceInfo(port=22)

        assert service.port == 22
        assert service.protocol == "tcp"
        assert service.state == "open"
        assert service.service_name == ""
        assert service.service_product == ""
        assert service.service_version == ""
        assert service.service_extrainfo == ""

    def test_service_info_with_values(self):
        """Test ServiceInfo with all values set."""
        service = ServiceInfo(
            port=22,
            protocol="tcp",
            state="open",
            service_name="ssh",
            service_product="OpenSSH",
            service_version="8.9p1",
            service_extrainfo="Ubuntu Linux",
        )

        assert service.port == 22
        assert service.protocol == "tcp"
        assert service.state == "open"
        assert service.service_name == "ssh"
        assert service.service_product == "OpenSSH"
        assert service.service_version == "8.9p1"
        assert service.service_extrainfo == "Ubuntu Linux"

    def test_service_info_to_dict(self):
        """Test ServiceInfo to_dict method."""
        service = ServiceInfo(
            port=80,
            protocol="tcp",
            state="open",
            service_name="http",
            service_product="Apache",
            service_version="2.4.52",
        )

        data = service.to_dict()

        assert data["port"] == 80
        assert data["protocol"] == "tcp"
        assert data["state"] == "open"
        assert data["service_name"] == "http"
        assert data["service_product"] == "Apache"
        assert data["service_version"] == "2.4.52"


class TestPortScanResult:
    """Tests for PortScanResult dataclass."""

    def test_result_defaults(self):
        """Test result default values."""
        result = PortScanResult()

        assert result.success is False
        assert result.host == ""
        assert result.ports_discovered == []
        assert result.total_ports == 0
        assert result.nmap_output == ""
        assert result.evidence_path is None
        assert result.error is None
        assert result.duration_seconds is None

    def test_result_with_values(self):
        """Test result with all values set."""
        ports = [
            ServiceInfo(port=22, service_name="ssh"),
            ServiceInfo(port=80, service_name="http"),
        ]

        result = PortScanResult(
            success=True,
            host="192.168.1.1",
            ports_discovered=ports,
            total_ports=2,
            nmap_output="Nmap output here",
            evidence_path="/evidence/PORTSCAN-001",
            duration_seconds=5.5,
        )

        assert result.success is True
        assert result.host == "192.168.1.1"
        assert len(result.ports_discovered) == 2
        assert result.total_ports == 2
        assert result.duration_seconds == 5.5


class TestPortScanTaskInit:
    """Tests for PortScanTask initialization."""

    def test_init_basic(self):
        """Test basic task initialization."""
        task = PortScanTask(host="192.168.1.1")

        assert task.host == "192.168.1.1"
        assert task.status == TaskStatus.PENDING
        assert task.type == TaskType.PORT_SCAN
        assert task.context is None
        assert task.evidence_manager is None
        assert task.result is None
        assert task.id.startswith("PORTSCAN-")
        assert task.top_ports == 100

    def test_init_with_custom_id(self):
        """Test initialization with custom task ID."""
        task = PortScanTask(host="192.168.1.1", task_id="CUSTOM-001")

        assert task.id == "CUSTOM-001"

    def test_init_with_context(self):
        """Test initialization with engagement context."""
        context = EngagementContext()
        task = PortScanTask(host="192.168.1.1", context=context)

        assert task.context is context

    def test_init_with_evidence_manager(self):
        """Test initialization with evidence manager."""
        with tempfile.TemporaryDirectory() as tmpdir:
            manager = EvidenceManager(base_path=tmpdir)
            task = PortScanTask(host="192.168.1.1", evidence_manager=manager)

            assert task.evidence_manager is manager

    def test_init_with_timeout(self):
        """Test initialization with custom timeout."""
        task = PortScanTask(host="192.168.1.1", timeout=60.0)

        assert task.timeout == 60.0

    def test_init_with_custom_top_ports(self):
        """Test initialization with custom top_ports value."""
        task = PortScanTask(host="192.168.1.1", top_ports=1000)

        assert task.top_ports == 1000

    def test_init_strips_whitespace(self):
        """Test that host whitespace is stripped."""
        task = PortScanTask(host="  192.168.1.1  ")

        assert task.host == "192.168.1.1"


class TestPortScanTaskGetNmapCommand:
    """Tests for nmap command generation."""

    def test_get_nmap_command_basic(self):
        """Test basic nmap command generation."""
        task = PortScanTask(host="192.168.1.1")
        args = task.get_nmap_command()

        assert "-sV" in args
        assert "--top-ports=100" in args
        assert "192.168.1.1" in args

    def test_get_nmap_command_with_custom_top_ports(self):
        """Test nmap command with custom top_ports."""
        task = PortScanTask(host="192.168.1.1", top_ports=1000)
        args = task.get_nmap_command()

        assert "--top-ports=1000" in args

    def test_get_nmap_command_with_hostname(self):
        """Test nmap command with hostname."""
        task = PortScanTask(host="example.com")
        args = task.get_nmap_command()

        assert "example.com" in args


class TestPortScanTaskParseOutput:
    """Tests for nmap output parsing."""

    def test_parse_output_basic(self):
        """Test parsing basic nmap output."""
        task = PortScanTask(host="192.168.1.1")

        output = """Starting Nmap 7.94 ( https://nmap.org ) at 2024-01-15 10:00 UTC
Nmap scan report for 192.168.1.1
Host is up (0.00050s latency).

PORT     STATE SERVICE
22/tcp   open  ssh
80/tcp   open  http
443/tcp  open  https

Nmap done: 1 IP address (1 host up) scanned in 5.50 seconds
"""
        ports = task.parse_nmap_output(output)

        assert len(ports) == 3
        assert ports[0].port == 22
        assert ports[0].service_name == "ssh"
        assert ports[1].port == 80
        assert ports[1].service_name == "http"
        assert ports[2].port == 443
        assert ports[2].service_name == "https"

    def test_parse_output_with_service_versions(self):
        """Test parsing output with service versions."""
        task = PortScanTask(host="192.168.1.1")

        output = """Starting Nmap 7.94 ( https://nmap.org ) at 2024-01-15 10:00 UTC
Nmap scan report for 192.168.1.1
Host is up (0.00050s latency).

PORT     STATE SERVICE     VERSION
22/tcp   open  ssh         OpenSSH 8.9p1 Ubuntu 3ubuntu0.1
80/tcp   open  http        Apache httpd 2.4.52 ((Ubuntu))
443/tcp  open  ssl/http    nginx 1.18.0 (Ubuntu)

Nmap done: 1 IP address (1 host up) scanned in 10.50 seconds
"""
        ports = task.parse_nmap_output(output)

        assert len(ports) == 3

        # Check SSH
        assert ports[0].port == 22
        assert ports[0].service_name == "ssh"
        assert "OpenSSH" in ports[0].service_product

        # Check HTTP
        assert ports[1].port == 80
        assert ports[1].service_name == "http"
        assert "Apache" in ports[1].service_product

        # Check HTTPS
        assert ports[2].port == 443
        assert "ssl" in ports[2].service_name or "http" in ports[2].service_name

    def test_parse_output_no_open_ports(self):
        """Test parsing output with no open ports."""
        task = PortScanTask(host="192.168.1.1")

        output = """Starting Nmap 7.94 ( https://nmap.org ) at 2024-01-15 10:00 UTC
Nmap scan report for 192.168.1.1
Host is up (0.00050s latency).
All 100 scanned ports are closed

Nmap done: 1 IP address (1 host up) scanned in 2.50 seconds
"""
        ports = task.parse_nmap_output(output)

        assert ports == []

    def test_parse_output_filters_closed_ports(self):
        """Test that closed ports are filtered out."""
        task = PortScanTask(host="192.168.1.1")

        output = """PORT     STATE    SERVICE
22/tcp   open     ssh
23/tcp   closed   telnet
80/tcp   open     http
443/tcp  filtered https
"""
        ports = task.parse_nmap_output(output)

        assert len(ports) == 2
        assert ports[0].port == 22
        assert ports[1].port == 80

    def test_parse_output_includes_open_filtered(self):
        """Test that open|filtered ports are included."""
        task = PortScanTask(host="192.168.1.1")

        output = """PORT     STATE         SERVICE
22/tcp   open          ssh
68/udp   open|filtered dhcpc
"""
        ports = task.parse_nmap_output(output)

        assert len(ports) == 2
        assert ports[0].port == 22
        assert ports[1].port == 68
        assert ports[1].state == "open|filtered"

    def test_parse_output_udp_ports(self):
        """Test parsing UDP ports."""
        task = PortScanTask(host="192.168.1.1")

        output = """PORT     STATE SERVICE
53/udp   open  domain
123/udp  open  ntp
161/udp  open  snmp
"""
        ports = task.parse_nmap_output(output)

        assert len(ports) == 3
        assert all(p.protocol == "udp" for p in ports)
        assert ports[0].service_name == "domain"
        assert ports[1].service_name == "ntp"
        assert ports[2].service_name == "snmp"


class TestPortScanTaskExecute:
    """Tests for task execution."""

    @pytest.mark.asyncio
    async def test_execute_success(self):
        """Test successful task execution."""
        task = PortScanTask(host="192.168.1.1")

        mock_result = ToolResult(
            tool="nmap",
            command="nmap -sV --top-ports=100 192.168.1.1",
            exit_code=0,
            stdout="""PORT     STATE SERVICE VERSION
22/tcp   open  ssh     OpenSSH 8.9p1
80/tcp   open  http    Apache 2.4.52
""",
            stderr="",
            duration_seconds=5.5,
        )

        with patch("pentest_workflow.tasks.port_scan.run_tool") as mock_run:
            mock_run.return_value = mock_result

            result = await task.execute()

        assert result.success is True
        assert result.host == "192.168.1.1"
        assert result.total_ports == 2
        assert result.duration_seconds == 5.5
        assert task.status == TaskStatus.COMPLETED

    @pytest.mark.asyncio
    async def test_execute_updates_context(self):
        """Test that execution updates engagement context."""
        context = EngagementContext()
        task = PortScanTask(host="192.168.1.1", context=context)

        mock_result = ToolResult(
            tool="nmap",
            command="nmap -sV --top-ports=100 192.168.1.1",
            exit_code=0,
            stdout="""PORT     STATE SERVICE
22/tcp   open  ssh
80/tcp   open  http
""",
            stderr="",
            duration_seconds=5.0,
        )

        with patch("pentest_workflow.tasks.port_scan.run_tool") as mock_run:
            mock_run.return_value = mock_result

            await task.execute()

        # Check services were stored in context metadata
        assert "services" in context.metadata
        assert "192.168.1.1" in context.metadata["services"]
        services = context.metadata["services"]["192.168.1.1"]
        assert len(services) == 2

    @pytest.mark.asyncio
    async def test_execute_saves_evidence(self):
        """Test that execution saves evidence."""
        with tempfile.TemporaryDirectory() as tmpdir:
            manager = EvidenceManager(base_path=tmpdir)
            task = PortScanTask(host="192.168.1.1", evidence_manager=manager)

            mock_result = ToolResult(
                tool="nmap",
                command="nmap -sV --top-ports=100 192.168.1.1",
                exit_code=0,
                stdout="PORT     STATE SERVICE\n22/tcp   open  ssh\n",
                stderr="",
                duration_seconds=5.0,
            )

            with patch("pentest_workflow.tasks.port_scan.run_tool") as mock_run:
                mock_run.return_value = mock_result

                result = await task.execute()

            assert result.evidence_path is not None
            evidence_dir = Path(result.evidence_path)
            assert evidence_dir.exists()
            assert (evidence_dir / "output.txt").exists()
            assert (evidence_dir / "metadata.json").exists()

    @pytest.mark.asyncio
    async def test_execute_tool_not_found(self):
        """Test handling when nmap is not installed."""
        task = PortScanTask(host="192.168.1.1")

        with patch("pentest_workflow.tasks.port_scan.run_tool") as mock_run:
            mock_run.side_effect = ToolNotFoundError("nmap")

            with pytest.raises(ToolNotFoundError):
                await task.execute()

        assert task.status == TaskStatus.FAILED
        assert task.result.error is not None
        assert "not found" in task.result.error.lower()

    @pytest.mark.asyncio
    async def test_execute_timeout(self):
        """Test handling of scan timeout."""
        task = PortScanTask(host="192.168.1.1", timeout=10.0)

        with patch("pentest_workflow.tasks.port_scan.run_tool") as mock_run:
            mock_run.side_effect = ToolTimeoutError("nmap", 10.0)

            with pytest.raises(ToolTimeoutError):
                await task.execute()

        assert task.status == TaskStatus.FAILED
        assert task.result.error is not None
        assert "timed out" in task.result.error.lower()

    @pytest.mark.asyncio
    async def test_execute_no_open_ports(self):
        """Test execution when no open ports are found."""
        task = PortScanTask(host="192.168.1.1")

        mock_result = ToolResult(
            tool="nmap",
            command="nmap -sV --top-ports=100 192.168.1.1",
            exit_code=0,
            stdout="All 100 scanned ports are closed\n",
            stderr="",
            duration_seconds=2.0,
        )

        with patch("pentest_workflow.tasks.port_scan.run_tool") as mock_run:
            mock_run.return_value = mock_result

            result = await task.execute()

        assert result.success is True
        assert result.ports_discovered == []
        assert result.total_ports == 0


class TestPortScanTaskSerialization:
    """Tests for task serialization."""

    def test_to_dict(self):
        """Test converting task to dictionary."""
        task = PortScanTask(
            host="192.168.1.1",
            task_id="TEST-001",
            top_ports=500,
        )
        task.status = TaskStatus.COMPLETED
        task.result = PortScanResult(
            success=True,
            host="192.168.1.1",
            ports_discovered=[ServiceInfo(port=22, service_name="ssh")],
            total_ports=1,
        )

        data = task.to_dict()

        assert data["id"] == "TEST-001"
        assert data["host"] == "192.168.1.1"
        assert data["top_ports"] == 500
        assert data["status"] == "completed"
        assert data["type"] == "port_scan"
        assert data["result"]["success"] is True
        assert len(data["result"]["ports_discovered"]) == 1

    def test_from_dict(self):
        """Test creating task from dictionary."""
        data = {
            "id": "TEST-002",
            "host": "10.0.0.1",
            "top_ports": 1000,
            "status": "completed",
            "created_at": "2024-01-15T10:00:00",
        }

        task = PortScanTask.from_dict(data)

        assert task.id == "TEST-002"
        assert task.host == "10.0.0.1"
        assert task.top_ports == 1000
        assert task.status == TaskStatus.COMPLETED

    def test_roundtrip_serialization(self):
        """Test that serialization and deserialization work together."""
        original = PortScanTask(
            host="172.16.0.1",
            task_id="ROUNDTRIP-001",
            top_ports=250,
        )
        original.status = TaskStatus.COMPLETED

        data = original.to_dict()
        restored = PortScanTask.from_dict(data)

        assert restored.id == original.id
        assert restored.host == original.host
        assert restored.top_ports == original.top_ports
        assert restored.status == original.status


class TestPortScanTaskIntegration:
    """Integration tests for PortScanTask."""

    @pytest.mark.asyncio
    async def test_full_workflow(self):
        """Test complete workflow with context and evidence."""
        with tempfile.TemporaryDirectory() as tmpdir:
            context = EngagementContext()
            manager = EvidenceManager(base_path=tmpdir)

            task = PortScanTask(
                host="192.168.1.1",
                context=context,
                evidence_manager=manager,
                task_id="INTEGRATION-001",
            )

            mock_result = ToolResult(
                tool="nmap",
                command="nmap -sV --top-ports=100 192.168.1.1",
                exit_code=0,
                stdout="""PORT     STATE SERVICE     VERSION
22/tcp   open  ssh         OpenSSH 8.9p1
80/tcp   open  http        Apache 2.4.52
443/tcp  open  ssl/http    nginx 1.18.0
""",
                stderr="",
                duration_seconds=10.0,
            )

            with patch("pentest_workflow.tasks.port_scan.run_tool") as mock_run:
                mock_run.return_value = mock_result

                result = await task.execute()

            # Verify result
            assert result.success is True
            assert len(result.ports_discovered) == 3
            assert result.evidence_path is not None

            # Verify context updated
            assert "services" in context.metadata
            assert "192.168.1.1" in context.metadata["services"]
            services = context.metadata["services"]["192.168.1.1"]
            assert len(services) == 3

            # Verify evidence saved
            evidence_dir = Path(result.evidence_path)
            assert (evidence_dir / "output.txt").exists()
            assert (evidence_dir / "metadata.json").exists()

            # Verify integrity
            assert manager.verify_integrity(task.id) is True

    @pytest.mark.asyncio
    async def test_context_accumulates_services_for_different_hosts(self):
        """Test that context accumulates services for different hosts."""
        context = EngagementContext()

        # First host
        task1 = PortScanTask(host="192.168.1.1", context=context)
        mock_result1 = ToolResult(
            tool="nmap",
            command="nmap -sV --top-ports=100 192.168.1.1",
            exit_code=0,
            stdout="PORT     STATE SERVICE\n22/tcp   open  ssh\n",
            stderr="",
            duration_seconds=5.0,
        )

        with patch("pentest_workflow.tasks.port_scan.run_tool") as mock_run:
            mock_run.return_value = mock_result1
            await task1.execute()

        # Second host
        task2 = PortScanTask(host="192.168.1.2", context=context)
        mock_result2 = ToolResult(
            tool="nmap",
            command="nmap -sV --top-ports=100 192.168.1.2",
            exit_code=0,
            stdout="PORT     STATE SERVICE\n80/tcp   open  http\n",
            stderr="",
            duration_seconds=5.0,
        )

        with patch("pentest_workflow.tasks.port_scan.run_tool") as mock_run:
            mock_run.return_value = mock_result2
            await task2.execute()

        # Verify both hosts have services
        assert "192.168.1.1" in context.metadata["services"]
        assert "192.168.1.2" in context.metadata["services"]
        assert len(context.metadata["services"]["192.168.1.1"]) == 1
        assert len(context.metadata["services"]["192.168.1.2"]) == 1

    @pytest.mark.asyncio
    async def test_service_detection_extracts_versions(self):
        """Test that service detection properly extracts version info."""
        task = PortScanTask(host="192.168.1.1")

        mock_result = ToolResult(
            tool="nmap",
            command="nmap -sV --top-ports=100 192.168.1.1",
            exit_code=0,
            stdout="""PORT     STATE SERVICE     VERSION
22/tcp   open  ssh         OpenSSH 8.9p1 Ubuntu 3ubuntu0.1
80/tcp   open  http        Apache httpd 2.4.52 ((Ubuntu))
3306/tcp open  mysql       MySQL 8.0.32
""",
            stderr="",
            duration_seconds=10.0,
        )

        with patch("pentest_workflow.tasks.port_scan.run_tool") as mock_run:
            mock_run.return_value = mock_result

            result = await task.execute()

        assert result.success is True
        assert len(result.ports_discovered) == 3

        # Check SSH version extraction
        ssh_port = result.ports_discovered[0]
        assert ssh_port.port == 22
        assert "OpenSSH" in ssh_port.service_product
        assert "8.9p1" in ssh_port.service_version

        # Check MySQL version extraction
        mysql_port = result.ports_discovered[2]
        assert mysql_port.port == 3306
        assert mysql_port.service_name == "mysql"
