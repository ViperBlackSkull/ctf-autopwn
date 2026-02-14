"""
Tests for NetworkDiscoveryTask - network discovery using nmap -sn.

This module tests the NetworkDiscoveryTask class including:
- Task initialization and configuration
- Nmap command generation
- Output parsing for alive hosts
- Integration with engagement context
- Evidence storage
"""

import tempfile
from datetime import datetime
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from pentest_workflow.tasks.network_discovery import (
    NetworkDiscoveryTask,
    NetworkDiscoveryResult,
)
from pentest_workflow.engagement_context import EngagementContext, Phase
from pentest_workflow.evidence import EvidenceManager
from pentest_workflow.models import TaskStatus, TaskType, ToolResult
from pentest_workflow.tool_runner import ToolNotFoundError, ToolTimeoutError


class TestNetworkDiscoveryTaskInit:
    """Tests for NetworkDiscoveryTask initialization."""

    def test_init_basic(self):
        """Test basic task initialization."""
        task = NetworkDiscoveryTask(network="192.168.1.0/24")

        assert task.network == "192.168.1.0/24"
        assert task.status == TaskStatus.PENDING
        assert task.type == TaskType.NETWORK_DISCOVERY
        assert task.context is None
        assert task.evidence_manager is None
        assert task.result is None
        assert task.id.startswith("NETDISC-")

    def test_init_with_custom_id(self):
        """Test initialization with custom task ID."""
        task = NetworkDiscoveryTask(network="192.168.1.0/24", task_id="CUSTOM-001")

        assert task.id == "CUSTOM-001"

    def test_init_with_context(self):
        """Test initialization with engagement context."""
        context = EngagementContext()
        task = NetworkDiscoveryTask(network="192.168.1.0/24", context=context)

        assert task.context is context

    def test_init_with_evidence_manager(self):
        """Test initialization with evidence manager."""
        with tempfile.TemporaryDirectory() as tmpdir:
            manager = EvidenceManager(base_path=tmpdir)
            task = NetworkDiscoveryTask(
                network="192.168.1.0/24", evidence_manager=manager
            )

            assert task.evidence_manager is manager

    def test_init_normalizes_network_without_cidr(self):
        """Test that network without CIDR gets /32 suffix."""
        task = NetworkDiscoveryTask(network="192.168.1.1")

        assert task.network == "192.168.1.1/32"

    def test_init_with_timeout(self):
        """Test initialization with custom timeout."""
        task = NetworkDiscoveryTask(network="192.168.1.0/24", timeout=60.0)

        assert task.timeout == 60.0


class TestNetworkDiscoveryTaskNormalizeNetwork:
    """Tests for network normalization."""

    def test_normalize_network_with_cidr(self):
        """Test that network with CIDR is preserved."""
        task = NetworkDiscoveryTask(network="10.0.0.0/24")

        assert task.network == "10.0.0.0/24"

    def test_normalize_network_without_cidr(self):
        """Test that single host gets /32 suffix."""
        task = NetworkDiscoveryTask(network="192.168.1.50")

        assert task.network == "192.168.1.50/32"

    def test_normalize_network_with_whitespace(self):
        """Test that whitespace is stripped."""
        task = NetworkDiscoveryTask(network="  192.168.1.1/24  ")

        assert task.network == "192.168.1.1/24"


class TestNetworkDiscoveryTaskGetNmapCommand:
    """Tests for nmap command generation."""

    def test_get_nmap_command_basic(self):
        """Test basic nmap command generation."""
        task = NetworkDiscoveryTask(network="192.168.1.0/24")
        args = task.get_nmap_command()

        assert args == ["-sn", "192.168.1.0/24"]

    def test_get_nmap_command_single_host(self):
        """Test nmap command for single host."""
        task = NetworkDiscoveryTask(network="192.168.1.100/32")
        args = task.get_nmap_command()

        assert args == ["-sn", "192.168.1.100/32"]

    def test_get_nmap_command_different_network(self):
        """Test nmap command for different network."""
        task = NetworkDiscoveryTask(network="10.10.0.0/16")
        args = task.get_nmap_command()

        assert args == ["-sn", "10.10.0.0/16"]


class TestNetworkDiscoveryTaskParseOutput:
    """Tests for nmap output parsing."""

    def test_parse_output_basic(self):
        """Test parsing basic nmap output."""
        task = NetworkDiscoveryTask(network="192.168.1.0/24")

        output = """Starting Nmap 7.94 ( https://nmap.org ) at 2024-01-15 10:00 UTC
Nmap scan report for 192.168.1.1
Host is up (0.00050s latency).
Nmap scan report for 192.168.1.100
Host is up (0.00100s latency).
Nmap done: 256 IP addresses (2 hosts up) scanned in 2.50 seconds
"""
        hosts = task.parse_nmap_output(output)

        assert hosts == ["192.168.1.1", "192.168.1.100"]

    def test_parse_output_with_hostnames(self):
        """Test parsing output with hostnames."""
        task = NetworkDiscoveryTask(network="192.168.1.0/24")

        output = """Starting Nmap 7.94 ( https://nmap.org ) at 2024-01-15 10:00 UTC
Nmap scan report for router.local (192.168.1.1)
Host is up (0.00050s latency).
Nmap scan report for server.local (192.168.1.10)
Host is up (0.00100s latency).
Nmap done: 256 IP addresses (2 hosts up) scanned in 2.50 seconds
"""
        hosts = task.parse_nmap_output(output)

        assert hosts == ["192.168.1.1", "192.168.1.10"]

    def test_parse_output_no_hosts(self):
        """Test parsing output with no hosts found."""
        task = NetworkDiscoveryTask(network="192.168.1.0/24")

        output = """Starting Nmap 7.94 ( https://nmap.org ) at 2024-01-15 10:00 UTC
Nmap done: 256 IP addresses (0 hosts up) scanned in 2.50 seconds
"""
        hosts = task.parse_nmap_output(output)

        assert hosts == []

    def test_parse_output_single_host(self):
        """Test parsing output for single host."""
        task = NetworkDiscoveryTask(network="192.168.1.1/32")

        output = """Starting Nmap 7.94 ( https://nmap.org ) at 2024-01-15 10:00 UTC
Nmap scan report for 192.168.1.1
Host is up (0.00050s latency).
Nmap done: 1 IP address (1 host up) scanned in 0.50 seconds
"""
        hosts = task.parse_nmap_output(output)

        assert hosts == ["192.168.1.1"]

    def test_parse_output_many_hosts(self):
        """Test parsing output with many hosts."""
        task = NetworkDiscoveryTask(network="192.168.1.0/24")

        output = """Starting Nmap 7.94 ( https://nmap.org ) at 2024-01-15 10:00 UTC
Nmap scan report for 192.168.1.1
Host is up (0.00050s latency).
Nmap scan report for 192.168.1.2
Host is up (0.00060s latency).
Nmap scan report for 192.168.1.3
Host is up (0.00070s latency).
Nmap scan report for 192.168.1.4
Host is up (0.00080s latency).
Nmap scan report for 192.168.1.5
Host is up (0.00090s latency).
Nmap done: 256 IP addresses (5 hosts up) scanned in 3.00 seconds
"""
        hosts = task.parse_nmap_output(output)

        assert len(hosts) == 5
        assert "192.168.1.1" in hosts
        assert "192.168.1.5" in hosts

    def test_parse_output_removes_duplicates(self):
        """Test that duplicate IPs are removed."""
        task = NetworkDiscoveryTask(network="192.168.1.0/24")

        # Simulate output with duplicates (shouldn't normally happen but test robustness)
        output = """Nmap scan report for 192.168.1.1
Host is up.
Nmap scan report for 192.168.1.1
Host is up.
Nmap scan report for 192.168.1.2
Host is up.
"""
        hosts = task.parse_nmap_output(output)

        assert hosts == ["192.168.1.1", "192.168.1.2"]

    def test_parse_output_case_insensitive(self):
        """Test that parsing is case insensitive."""
        task = NetworkDiscoveryTask(network="192.168.1.0/24")

        # Mixed case in output
        output = """NMAP SCAN REPORT for 192.168.1.1
Host is up.
nmap scan report for 192.168.1.2
Host is up.
"""
        hosts = task.parse_nmap_output(output)

        assert hosts == ["192.168.1.1", "192.168.1.2"]


class TestNetworkDiscoveryTaskExecute:
    """Tests for task execution."""

    @pytest.mark.asyncio
    async def test_execute_success(self):
        """Test successful task execution."""
        task = NetworkDiscoveryTask(network="192.168.1.0/24")

        mock_result = ToolResult(
            tool="nmap",
            command="nmap -sn 192.168.1.0/24",
            exit_code=0,
            stdout="""Nmap scan report for 192.168.1.1
Host is up (0.00050s latency).
Nmap scan report for 192.168.1.100
Host is up (0.00100s latency).
""",
            stderr="",
            duration_seconds=2.5,
        )

        with patch("pentest_workflow.tasks.network_discovery.run_tool") as mock_run:
            mock_run.return_value = mock_result

            result = await task.execute()

        assert result.success is True
        assert result.network == "192.168.1.0/24"
        assert result.hosts_discovered == ["192.168.1.1", "192.168.1.100"]
        assert result.total_hosts == 2
        assert result.duration_seconds == 2.5
        assert task.status == TaskStatus.COMPLETED

    @pytest.mark.asyncio
    async def test_execute_updates_context(self):
        """Test that execution updates engagement context."""
        context = EngagementContext()
        task = NetworkDiscoveryTask(network="192.168.1.0/24", context=context)

        mock_result = ToolResult(
            tool="nmap",
            command="nmap -sn 192.168.1.0/24",
            exit_code=0,
            stdout="""Nmap scan report for 192.168.1.1
Host is up.
Nmap scan report for 192.168.1.2
Host is up.
""",
            stderr="",
            duration_seconds=2.0,
        )

        with patch("pentest_workflow.tasks.network_discovery.run_tool") as mock_run:
            mock_run.return_value = mock_result

            await task.execute()

        assert "192.168.1.1" in context.hosts
        assert "192.168.1.2" in context.hosts
        assert len(context.hosts) == 2

    @pytest.mark.asyncio
    async def test_execute_saves_evidence(self):
        """Test that execution saves evidence."""
        with tempfile.TemporaryDirectory() as tmpdir:
            manager = EvidenceManager(base_path=tmpdir)
            task = NetworkDiscoveryTask(
                network="192.168.1.0/24", evidence_manager=manager
            )

            mock_result = ToolResult(
                tool="nmap",
                command="nmap -sn 192.168.1.0/24",
                exit_code=0,
                stdout="Nmap scan report for 192.168.1.1\nHost is up.\n",
                stderr="",
                duration_seconds=1.0,
            )

            with patch("pentest_workflow.tasks.network_discovery.run_tool") as mock_run:
                mock_run.return_value = mock_result

                result = await task.execute()

            assert result.evidence_path is not None
            evidence_dir = Path(result.evidence_path)
            assert evidence_dir.exists()
            assert (evidence_dir / "output.txt").exists()
            assert (evidence_dir / "metadata.json").exists()

    @pytest.mark.asyncio
    async def test_execute_single_host(self):
        """Test execution for single host (/32)."""
        task = NetworkDiscoveryTask(network="192.168.1.50")

        mock_result = ToolResult(
            tool="nmap",
            command="nmap -sn 192.168.1.50/32",
            exit_code=0,
            stdout="Nmap scan report for 192.168.1.50\nHost is up.\n",
            stderr="",
            duration_seconds=0.5,
        )

        with patch("pentest_workflow.tasks.network_discovery.run_tool") as mock_run:
            mock_run.return_value = mock_result

            result = await task.execute()

        assert result.success is True
        assert result.hosts_discovered == ["192.168.1.50"]
        assert task.network == "192.168.1.50/32"

    @pytest.mark.asyncio
    async def test_execute_tool_not_found(self):
        """Test handling when nmap is not installed."""
        task = NetworkDiscoveryTask(network="192.168.1.0/24")

        with patch("pentest_workflow.tasks.network_discovery.run_tool") as mock_run:
            mock_run.side_effect = ToolNotFoundError("nmap")

            with pytest.raises(ToolNotFoundError):
                await task.execute()

        assert task.status == TaskStatus.FAILED
        assert task.result.error is not None
        assert "not found" in task.result.error.lower()

    @pytest.mark.asyncio
    async def test_execute_timeout(self):
        """Test handling of scan timeout."""
        task = NetworkDiscoveryTask(network="192.168.1.0/24", timeout=5.0)

        with patch("pentest_workflow.tasks.network_discovery.run_tool") as mock_run:
            mock_run.side_effect = ToolTimeoutError("nmap", 5.0)

            with pytest.raises(ToolTimeoutError):
                await task.execute()

        assert task.status == TaskStatus.FAILED
        assert task.result.error is not None
        assert "timed out" in task.result.error.lower()

    @pytest.mark.asyncio
    async def test_execute_no_hosts_found(self):
        """Test execution when no hosts are found."""
        task = NetworkDiscoveryTask(network="192.168.1.0/24")

        mock_result = ToolResult(
            tool="nmap",
            command="nmap -sn 192.168.1.0/24",
            exit_code=0,
            stdout="Nmap done: 256 IP addresses (0 hosts up) scanned in 2.00 seconds\n",
            stderr="",
            duration_seconds=2.0,
        )

        with patch("pentest_workflow.tasks.network_discovery.run_tool") as mock_run:
            mock_run.return_value = mock_result

            result = await task.execute()

        assert result.success is True
        assert result.hosts_discovered == []
        assert result.total_hosts == 0


class TestNetworkDiscoveryTaskSerialization:
    """Tests for task serialization."""

    def test_to_dict(self):
        """Test converting task to dictionary."""
        task = NetworkDiscoveryTask(
            network="192.168.1.0/24",
            task_id="TEST-001",
        )
        task.status = TaskStatus.COMPLETED
        task.result = NetworkDiscoveryResult(
            success=True,
            network="192.168.1.0/24",
            hosts_discovered=["192.168.1.1"],
            total_hosts=1,
        )

        data = task.to_dict()

        assert data["id"] == "TEST-001"
        assert data["network"] == "192.168.1.0/24"
        assert data["status"] == "completed"
        assert data["type"] == "network_discovery"
        assert data["result"]["success"] is True
        assert data["result"]["hosts_discovered"] == ["192.168.1.1"]

    def test_from_dict(self):
        """Test creating task from dictionary."""
        data = {
            "id": "TEST-002",
            "network": "10.0.0.0/24",
            "status": "completed",
            "created_at": "2024-01-15T10:00:00",
        }

        task = NetworkDiscoveryTask.from_dict(data)

        assert task.id == "TEST-002"
        assert task.network == "10.0.0.0/24"
        assert task.status == TaskStatus.COMPLETED

    def test_roundtrip_serialization(self):
        """Test that serialization and deserialization work together."""
        original = NetworkDiscoveryTask(
            network="172.16.0.0/16",
            task_id="ROUNDTRIP-001",
        )
        original.status = TaskStatus.COMPLETED

        data = original.to_dict()
        restored = NetworkDiscoveryTask.from_dict(data)

        assert restored.id == original.id
        assert restored.network == original.network
        assert restored.status == original.status


class TestNetworkDiscoveryResult:
    """Tests for NetworkDiscoveryResult dataclass."""

    def test_result_defaults(self):
        """Test result default values."""
        result = NetworkDiscoveryResult()

        assert result.success is False
        assert result.network == ""
        assert result.hosts_discovered == []
        assert result.total_hosts == 0
        assert result.nmap_output == ""
        assert result.evidence_path is None
        assert result.error is None
        assert result.duration_seconds is None

    def test_result_with_values(self):
        """Test result with all values set."""
        result = NetworkDiscoveryResult(
            success=True,
            network="192.168.1.0/24",
            hosts_discovered=["192.168.1.1", "192.168.1.2"],
            total_hosts=2,
            nmap_output="Nmap output here",
            evidence_path="/evidence/NETDISC-001",
            duration_seconds=2.5,
        )

        assert result.success is True
        assert result.network == "192.168.1.0/24"
        assert len(result.hosts_discovered) == 2
        assert result.total_hosts == 2
        assert result.duration_seconds == 2.5


class TestNetworkDiscoveryTaskIntegration:
    """Integration tests for NetworkDiscoveryTask."""

    @pytest.mark.asyncio
    async def test_full_workflow(self):
        """Test complete workflow with context and evidence."""
        with tempfile.TemporaryDirectory() as tmpdir:
            context = EngagementContext()
            manager = EvidenceManager(base_path=tmpdir)

            task = NetworkDiscoveryTask(
                network="192.168.1.0/24",
                context=context,
                evidence_manager=manager,
                task_id="INTEGRATION-001",
            )

            mock_result = ToolResult(
                tool="nmap",
                command="nmap -sn 192.168.1.0/24",
                exit_code=0,
                stdout="""Nmap scan report for 192.168.1.1
Host is up.
Nmap scan report for 192.168.1.50
Host is up.
""",
                stderr="",
                duration_seconds=2.0,
            )

            with patch("pentest_workflow.tasks.network_discovery.run_tool") as mock_run:
                mock_run.return_value = mock_result

                result = await task.execute()

            # Verify result
            assert result.success is True
            assert len(result.hosts_discovered) == 2
            assert result.evidence_path is not None

            # Verify context updated
            assert "192.168.1.1" in context.hosts
            assert "192.168.1.50" in context.hosts

            # Verify evidence saved
            evidence_dir = Path(result.evidence_path)
            assert (evidence_dir / "output.txt").exists()
            assert (evidence_dir / "metadata.json").exists()

            # Verify integrity
            assert manager.verify_integrity(task.id) is True

    @pytest.mark.asyncio
    async def test_context_does_not_duplicate_hosts(self):
        """Test that context doesn't get duplicate hosts."""
        context = EngagementContext()
        context.add_host("192.168.1.1")  # Add host beforehand

        task = NetworkDiscoveryTask(
            network="192.168.1.0/24",
            context=context,
        )

        mock_result = ToolResult(
            tool="nmap",
            command="nmap -sn 192.168.1.0/24",
            exit_code=0,
            stdout="""Nmap scan report for 192.168.1.1
Host is up.
Nmap scan report for 192.168.1.2
Host is up.
""",
            stderr="",
            duration_seconds=1.0,
        )

        with patch("pentest_workflow.tasks.network_discovery.run_tool") as mock_run:
            mock_run.return_value = mock_result

            await task.execute()

        # Should still have 2 hosts, not 3
        assert len(context.hosts) == 2
        assert "192.168.1.1" in context.hosts
        assert "192.168.1.2" in context.hosts
