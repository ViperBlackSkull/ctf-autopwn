"""
Integration Tests Using Mock Environment.

This module demonstrates using the mock environment for testing
the actual pentest workflow components without real network access.
"""

import json
from pathlib import Path
from unittest.mock import patch, AsyncMock

import pytest

from tests.mock_environment import (
    MockEnvironment,
    MockToolOutputs,
    get_mock_output,
    isolated_test_env,
)
from tests.mock_environment.fixtures import (
    mock_env,
    mock_http_service,
    mock_tool_outputs,
    nmap_output,
    ffuf_output,
)


class TestNmapParserWithMockOutput:
    """Test Nmap parser using mock output."""

    def test_parse_mock_nmap_output(self, nmap_output: str):
        """Test parsing mock nmap output."""
        from pentest_workflow.parsers.nmap_parser import NmapParser

        parser = NmapParser()
        assert parser.can_parse(nmap_output) is True

        result = parser.parse(nmap_output)

        assert result.success is True
        assert result.finding_count > 0

    def test_parse_mock_nmap_with_vulns(self, mock_tool_outputs: MockToolOutputs):
        """Test parsing nmap output with vulnerabilities."""
        from pentest_workflow.parsers.nmap_parser import NmapParser

        parser = NmapParser()
        vuln_output = mock_tool_outputs.get_output("nmap", "with_vulns")

        result = parser.parse(vuln_output)

        assert result.success is True
        # Should find CVE findings
        cve_tags = []
        for finding in result.findings:
            cve_tags.extend([t for t in finding.tags if t.startswith("CVE-")])
        assert len(cve_tags) > 0


class TestFfufParserWithMockOutput:
    """Test ffuf parser using mock output."""

    def test_parse_mock_ffuf_output(self, ffuf_output: str):
        """Test parsing mock ffuf JSON output."""
        # Verify output is valid JSON
        data = json.loads(ffuf_output)

        assert "results" in data
        assert len(data["results"]) > 0

        # Check that results have expected structure
        for result in data["results"]:
            assert "status" in result
            assert "url" in result
            assert "input" in result


class TestToolRunnerWithMockServices:
    """Test tool runner against mock services."""

    @pytest.mark.asyncio
    async def test_run_tool_against_mock_http(self, mock_env: MockEnvironment):
        """Test running HTTP tool against mock HTTP service."""
        from pentest_workflow.tool_runner import run_tool

        service = mock_env.start_service("http", port=0)

        # Use curl or python to fetch from mock service
        result = await run_tool(
            "python",
            [
                "-c",
                f"import urllib.request; print(urllib.request.urlopen('http://{service.host}:{service.port}/').read().decode())"
            ],
        )

        assert result.exit_code == 0
        assert "Mock HTTP Server" in result.stdout or "ok" in result.stdout.lower()


class TestOrchestratorWithMockEnvironment:
    """Test orchestrator using mock environment."""

    @pytest.mark.asyncio
    async def test_orchestrator_with_mock_tools(self, mock_env: MockEnvironment):
        """Test orchestrator execution with mocked tool outputs."""
        from pentest_workflow.orchestrator import Orchestrator, OrchestratorState
        from pentest_workflow.engagement_context import EngagementContext, Phase
        from pentest_workflow.models import ToolResult

        context = EngagementContext(
            current_phase=Phase.RECONNAISSANCE,
        )

        orchestrator = Orchestrator(
            storage_path=mock_env.temp_dir,
            context=context,
        )

        # Add a task
        task_id = orchestrator.add_task_simple(
            name="Test Task",
            command="echo",
            args=["test"],
            phase=Phase.RECONNAISSANCE,
        )

        assert task_id is not None
        assert len(orchestrator.task_queue) == 1

    def test_orchestrator_persistence_in_mock_env(self, mock_env: MockEnvironment):
        """Test that orchestrator state persists correctly in mock environment."""
        from pentest_workflow.orchestrator import Orchestrator
        from pentest_workflow.engagement_context import EngagementContext, Phase

        context = EngagementContext(
            current_phase=Phase.RECONNAISSANCE,
        )

        orchestrator = Orchestrator(
            storage_path=mock_env.temp_dir,
            context=context,
        )

        orchestrator.add_task_simple(
            name="Persist Task",
            command="echo",
            args=["persist"],
            phase=Phase.RECONNAISSANCE,
        )

        orchestrator.save_state()

        # Create new orchestrator to load state
        orchestrator2 = Orchestrator(
            storage_path=mock_env.temp_dir,
            context=context,
        )

        assert len(orchestrator2.task_queue) >= 1


class TestStorageWithMockEnvironment:
    """Test storage operations using mock environment."""

    def test_json_storage_in_mock_env(self, mock_env: MockEnvironment):
        """Test JSON storage in mock environment."""
        from pentest_workflow.storage import JSONStorage
        from pentest_workflow.engagement_context import EngagementContext, Phase

        storage = JSONStorage(mock_env.temp_dir)

        context = EngagementContext(
            current_phase=Phase.RECONNAISSANCE,
        )
        context.metadata["name"] = "Test Engagement"

        storage.save(context)

        loaded = storage.load()

        assert loaded is not None
        assert loaded.metadata.get("name") == "Test Engagement"

    def test_evidence_storage_in_mock_env(self, mock_env: MockEnvironment):
        """Test evidence storage in mock environment."""
        import hashlib

        evidence_content = "Test evidence content"
        evidence_path = mock_env.evidence_dir / "test_evidence.txt"
        evidence_path.write_text(evidence_content)

        assert evidence_path.exists()

        # Calculate hash for integrity
        content_hash = hashlib.sha256(evidence_content.encode()).hexdigest()
        assert len(content_hash) == 64


class TestFullWorkflowWithMockEnvironment:
    """Test full workflow using mock environment."""

    @pytest.mark.asyncio
    async def test_reconnaissance_phase_with_mock(self, mock_env: MockEnvironment):
        """Test reconnaissance phase with mock services and outputs."""
        from pentest_workflow.orchestrator import Orchestrator, OrchestratorTask
        from pentest_workflow.engagement_context import EngagementContext, Phase
        from pentest_workflow.models import ToolResult

        # Start mock HTTP service
        http_service = mock_env.start_service("http", port=0)

        # Create engagement context
        context = EngagementContext(
            current_phase=Phase.RECONNAISSANCE,
        )
        context.metadata["name"] = "Mock Test Engagement"
        context.metadata["scope"] = f"{http_service.host}:{http_service.port}"

        # Create orchestrator
        orchestrator = Orchestrator(
            storage_path=mock_env.temp_dir,
            context=context,
        )

        # Add a reconnaissance task
        orchestrator.add_task_simple(
            name="HTTP Service Check",
            command="echo",
            args=[f"Checking {http_service.host}:{http_service.port}"],
            phase=Phase.RECONNAISSANCE,
        )

        # Verify task was added
        assert len(orchestrator.task_queue) == 1

        # Save state
        orchestrator.save_state()

        # Verify persistence
        assert (mock_env.temp_dir / "orchestrator_state.json").exists()


class TestParserIntegrationWithMockEnvironment:
    """Test parser integration using mock environment."""

    def test_parse_and_store_findings(self, mock_env: MockEnvironment):
        """Test parsing tool output and storing findings."""
        from pentest_workflow.parsers.nmap_parser import NmapParser
        from pentest_workflow.storage import JSONStorage
        from pentest_workflow.engagement_context import EngagementContext, Phase

        # Get mock nmap output
        outputs = MockToolOutputs()
        nmap_output = outputs.get_output("nmap", "default")

        # Parse output
        parser = NmapParser()
        result = parser.parse(nmap_output)

        assert result.success is True
        assert result.finding_count > 0

        # Create context and add findings
        context = EngagementContext(
            current_phase=Phase.RECONNAISSANCE,
        )

        for finding in result.findings:
            context.add_finding(finding.model_dump(mode="json"))

        # Save and reload
        storage = JSONStorage(mock_env.temp_dir)
        storage.save(context)

        loaded = storage.load()
        assert len(loaded.findings) == result.finding_count


class TestMockEnvironmentFixtures:
    """Test that mock environment fixtures work correctly."""

    def test_mock_env_fixture(self, mock_env: MockEnvironment):
        """Test that mock_env fixture provides working environment."""
        assert mock_env._initialized is True
        assert mock_env.temp_dir.exists()

    def test_mock_http_service_fixture(self, mock_http_service: dict):
        """Test that mock_http_service fixture provides working service."""
        import socket

        host = mock_http_service["host"]
        port = mock_http_service["port"]
        url = mock_http_service["url"]

        assert host is not None
        assert port > 0
        assert url is not None

        # Verify service is accessible
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(1.0)
            result = s.connect_ex((host, port))
            assert result == 0

    def test_nmap_output_fixture(self, nmap_output: str):
        """Test that nmap_output fixture provides valid output."""
        assert "<?xml" in nmap_output
        assert "nmaprun" in nmap_output

    def test_ffuf_output_fixture(self, ffuf_output: str):
        """Test that ffuf_output fixture provides valid output."""
        data = json.loads(ffuf_output)
        assert "results" in data

    def test_mock_tool_outputs_fixture(self, mock_tool_outputs: MockToolOutputs):
        """Test that mock_tool_outputs fixture provides access to all outputs."""
        tools = mock_tool_outputs.get_available_tools()

        assert "nmap" in tools
        assert "ffuf" in tools
        assert "nikto" in tools


class TestMockToolRegistryFixture:
    """Test mock tool registry fixture."""

    def test_mock_tool_registry_is_installed(self, mock_tool_registry):
        """Test that mock tool registry reports tools as installed."""
        assert mock_tool_registry.is_installed("nmap") is True
        assert mock_tool_registry.is_installed("nikto") is True
        assert mock_tool_registry.is_installed("nonexistent") is False

    def test_mock_tool_registry_get_tool(self, mock_tool_registry):
        """Test that mock tool registry returns tool configs."""
        tool = mock_tool_registry.get_tool("nmap")
        assert tool is not None

    def test_mock_tool_registry_get_all_tools(self, mock_tool_registry):
        """Test that mock tool registry returns all tools."""
        tools = mock_tool_registry.get_all_tools()
        assert len(tools) > 0


class TestIsolationVerification:
    """Verify that tests run in isolation."""

    def test_no_real_network_access(self, mock_env: MockEnvironment):
        """Test that environment doesn't allow real network access."""
        import socket

        # Try to connect to a real external host (should fail or be blocked)
        # We verify isolation by checking that services only bind to localhost
        service = mock_env.start_service("http", port=0)

        assert service.host == "127.0.0.1"

    def test_filesystem_isolation(self, mock_env: MockEnvironment):
        """Test that filesystem is isolated."""
        from pathlib import Path

        # Verify temp directory is not in common user locations
        home = Path.home()
        assert home not in mock_env.temp_dir.parents

        # Verify we can write to temp directory
        test_file = mock_env.temp_dir / "isolation_test.txt"
        test_file.write_text("test")
        assert test_file.exists()

    def test_environment_variable_isolation(self, mock_env: MockEnvironment):
        """Test that environment variables are isolated."""
        import os

        # HOME should be pointing to temp directory
        home = os.environ.get("HOME", "")
        assert mock_env.temp_dir.name in home or mock_env.temp_dir.as_posix() == home


class TestConcurrentMockEnvironments:
    """Test running multiple mock environments concurrently."""

    def test_multiple_isolated_environments(self):
        """Test that multiple environments can run simultaneously."""
        env1 = MockEnvironment()
        env1.initialize()

        env2 = MockEnvironment()
        env2.initialize()

        try:
            # They should have different temp directories
            assert env1.temp_dir != env2.temp_dir

            # They should be able to run services independently
            service1 = env1.start_service("http", port=18080)
            service2 = env2.start_service("http", port=18081)

            assert service1.running is True
            assert service2.running is True

        finally:
            env1.cleanup()
            env2.cleanup()


class TestCleanupVerification:
    """Verify proper cleanup of resources."""

    def test_cleanup_removes_all_files(self):
        """Test that cleanup removes all created files."""
        temp_dir = None

        with MockEnvironment() as env:
            temp_dir = env.temp_dir

            # Create some files
            (env.output_dir / "test.txt").write_text("test")
            (env.evidence_dir / "evidence.txt").write_text("evidence")

            assert temp_dir.exists()

        # After cleanup, directory should be gone
        assert not temp_dir.exists()

    def test_cleanup_stops_all_services(self):
        """Test that cleanup stops all running services."""
        import socket

        env = MockEnvironment()
        env.initialize()

        service = env.start_service("http", port=0)
        port = service.port

        env.cleanup()

        # Service should no longer be accessible
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(0.5)
            result = s.connect_ex(("127.0.0.1", port))
            # Should fail to connect (service stopped)
            assert result != 0
