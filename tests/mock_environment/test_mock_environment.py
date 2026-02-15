"""
Tests for the Mock Environment.

This module tests the mock test environment infrastructure to ensure
it works correctly for integration testing.
"""

import json
import socket
import tempfile
from pathlib import Path
from unittest.mock import patch

import pytest

from tests.mock_environment import (
    MockEnvironment,
    MockToolOutputs,
    get_mock_environment,
    get_mock_output,
    isolated_test_env,
)
from tests.mock_environment.environment import MockService
from tests.mock_environment.services import (
    MockHTTPService,
    MockSMBService,
    MockSSHService,
    MockLDAPService,
)


class TestMockEnvironment:
    """Tests for the MockEnvironment class."""

    def test_environment_initialization(self):
        """Test that environment initializes correctly."""
        env = MockEnvironment()
        env.initialize()

        assert env._initialized is True
        assert env.temp_dir.exists()
        assert env.output_dir.exists()
        assert env.evidence_dir.exists()
        assert env.tool_outputs_dir.exists()
        assert env.engagements_dir.exists()

        env.cleanup()

    def test_environment_context_manager(self):
        """Test that environment works as context manager."""
        temp_dir = None

        with MockEnvironment() as env:
            temp_dir = env.temp_dir
            assert temp_dir.exists()
            assert env.is_isolated()

        # After context exit, directory should be cleaned up
        assert not temp_dir.exists()

    def test_environment_auto_cleanup(self):
        """Test that auto_cleanup removes temporary directory."""
        env = MockEnvironment(auto_cleanup=True)
        env.initialize()

        temp_dir = env.temp_dir
        assert temp_dir.exists()

        env.cleanup()
        assert not temp_dir.exists()

    def test_environment_no_auto_cleanup(self):
        """Test that environment without auto_cleanup preserves files."""
        env = MockEnvironment(auto_cleanup=False)
        env.initialize()

        temp_dir = env.temp_dir
        assert temp_dir.exists()

        env.cleanup()
        # Directory should still exist
        assert temp_dir.exists()

        # Manual cleanup
        import shutil
        shutil.rmtree(temp_dir)

    def test_environment_custom_base_dir(self):
        """Test environment with custom base directory."""
        with tempfile.TemporaryDirectory() as base:
            base_path = Path(base)

            env = MockEnvironment(base_dir=base_path)
            env.initialize()

            assert base_path in env.temp_dir.parents

            env.cleanup()

    def test_environment_isolation_check(self):
        """Test that isolation check works correctly."""
        env = MockEnvironment()
        env.initialize()

        # Should be isolated when initialized
        assert env.is_isolated() is True

        env.cleanup()

        # Should not be isolated after cleanup
        assert env.is_isolated() is False

    def test_create_mock_engagement(self):
        """Test creating a mock engagement."""
        with MockEnvironment() as env:
            engagement_dir = env.create_mock_engagement(
                name="Test Engagement",
                scope="10.0.0.0/24",
            )

            assert engagement_dir.exists()
            context_file = engagement_dir / "engagement_context.json"
            assert context_file.exists()

            with open(context_file) as f:
                context = json.load(f)

            assert context["name"] == "Test Engagement"
            assert context["scope"] == "10.0.0.0/24"

    def test_save_tool_output(self):
        """Test saving tool output to file."""
        with MockEnvironment() as env:
            output = "Sample tool output"
            path = env.save_tool_output("nmap", output)

            assert path.exists()
            assert path.read_text() == output

    def test_save_tool_output_custom_filename(self):
        """Test saving tool output with custom filename."""
        with MockEnvironment() as env:
            output = "Sample tool output"
            path = env.save_tool_output("nmap", output, "custom.txt")

            assert path.exists()
            assert path.name == "custom.txt"


class TestMockServices:
    """Tests for mock network services."""

    def test_get_free_port(self):
        """Test getting a free port."""
        with MockEnvironment() as env:
            port = env.get_free_port()

            assert isinstance(port, int)
            assert 1024 <= port <= 65535

    def test_start_http_service(self):
        """Test starting mock HTTP service."""
        with MockEnvironment() as env:
            service = env.start_service("http", port=0)

            assert service.running is True
            assert service.port > 0

            # Test that we can connect
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(1.0)
                result = s.connect_ex((service.host, service.port))
                assert result == 0

    def test_http_service_responds(self):
        """Test that HTTP service responds to requests."""
        with MockEnvironment() as env:
            service = env.start_service("http", port=0)

            # Make HTTP request
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(2.0)
                s.connect((service.host, service.port))
                s.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
                response = s.recv(4096).decode("utf-8")

            assert "HTTP/1.1" in response
            assert "200" in response or "OK" in response

    def test_http_service_custom_response(self):
        """Test HTTP service with custom response."""
        with MockEnvironment() as env:
            custom_response = json.dumps({"custom": "response"})
            service = env.start_service(
                "http",
                port=0,
                response_content=custom_response,
            )

            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(2.0)
                s.connect((service.host, service.port))
                s.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
                response = s.recv(4096).decode("utf-8")

            assert "custom" in response
            assert "response" in response

    def test_http_service_custom_routes(self):
        """Test HTTP service with custom routes."""
        with MockEnvironment() as env:
            routes = {
                "/api/test": json.dumps({"api": "test"}),
                "/health": json.dumps({"status": "ok"}),
            }
            service = env.start_service("http", port=0, routes=routes)

            # Test custom route
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(2.0)
                s.connect((service.host, service.port))
                s.sendall(b"GET /api/test HTTP/1.1\r\nHost: localhost\r\n\r\n")
                response = s.recv(4096).decode("utf-8")

            assert "api" in response
            assert "test" in response

    def test_start_ssh_service(self):
        """Test starting mock SSH service."""
        with MockEnvironment() as env:
            service = env.start_service("ssh", port=0)

            assert service.running is True

            # Test SSH banner
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(2.0)
                s.connect((service.host, service.port))
                banner = s.recv(256).decode("utf-8")

            assert "SSH-2.0" in banner

    def test_start_smb_service(self):
        """Test starting mock SMB service."""
        with MockEnvironment() as env:
            service = env.start_service("smb", port=4445)

            assert service.running is True

    def test_start_ldap_service(self):
        """Test starting mock LDAP service."""
        with MockEnvironment() as env:
            service = env.start_service("ldap", port=0)

            assert service.running is True

    def test_stop_service(self):
        """Test stopping a service."""
        with MockEnvironment() as env:
            service = env.start_service("http", port=0)
            assert service.running is True

            env.stop_service(f"http_{service.port}")

            assert service.running is False

    def test_stop_all_services(self):
        """Test stopping all services."""
        with MockEnvironment() as env:
            env.start_service("http", port=0)
            env.start_service("ssh", port=0)

            env.stop_all_services()

            assert len(env._services) == 0

    def test_unknown_service_type_raises_error(self):
        """Test that unknown service type raises ValueError."""
        with MockEnvironment() as env:
            with pytest.raises(ValueError, match="Unknown service type"):
                env.start_service("unknown_service_type_xyz")

    def test_service_wait_timeout(self):
        """Test that service startup timeout works."""
        env = MockEnvironment(service_timeout=0.1)
        env.initialize()

        # This should fail quickly if the timeout is working
        # (though in practice HTTP starts fast enough)
        try:
            service = env.start_service("http", port=0)
            assert service.running is True
        finally:
            env.cleanup()


class TestMockToolOutputs:
    """Tests for mock tool outputs."""

    def test_get_nmap_output(self):
        """Test getting nmap mock output."""
        outputs = MockToolOutputs()
        output = outputs.get_output("nmap", "default")

        assert "<?xml" in output
        assert "nmaprun" in output

    def test_get_ffuf_output(self):
        """Test getting ffuf mock output."""
        outputs = MockToolOutputs()
        output = outputs.get_output("ffuf", "default")

        data = json.loads(output)
        assert "results" in data

    def test_get_crackmapexec_output(self):
        """Test getting CrackMapExec mock output."""
        outputs = MockToolOutputs()
        output = outputs.get_output("crackmapexec", "default")

        assert "CME" in output
        assert "192.168" in output

    def test_get_output_with_vulns(self):
        """Test getting output with vulnerabilities."""
        outputs = MockToolOutputs()
        output = outputs.get_output("nmap", "with_vulns")

        assert "CVE-" in output
        assert "VULNERABLE" in output

    def test_get_error_output(self):
        """Test getting error output."""
        outputs = MockToolOutputs()
        output = outputs.get_output("nmap", "error")

        assert "error" in output.lower()

    def test_unknown_tool_raises_error(self):
        """Test that unknown tool raises ValueError."""
        outputs = MockToolOutputs()

        with pytest.raises(ValueError, match="Unknown tool"):
            outputs.get_output("unknown_tool_xyz")

    def test_unknown_output_type_raises_error(self):
        """Test that unknown output type raises ValueError."""
        outputs = MockToolOutputs()

        with pytest.raises(ValueError, match="Unknown output type"):
            outputs.get_output("nmap", "unknown_type_xyz")

    def test_get_available_tools(self):
        """Test getting available tools list."""
        outputs = MockToolOutputs()
        tools = outputs.get_available_tools()

        assert "nmap" in tools
        assert "ffuf" in tools
        assert "nikto" in tools

    def test_get_available_output_types(self):
        """Test getting available output types for a tool."""
        outputs = MockToolOutputs()
        types = outputs.get_available_output_types("nmap")

        assert "default" in types
        assert "with_vulns" in types
        assert "error" in types

    def test_register_custom_output(self):
        """Test registering custom mock output."""
        outputs = MockToolOutputs()
        outputs.register_output("custom_tool", "test", "Custom output")

        output = outputs.get_output("custom_tool", "test")
        assert output == "Custom output"


class TestGetMockOutput:
    """Tests for the get_mock_output convenience function."""

    def test_get_mock_output_default(self):
        """Test get_mock_output with default type."""
        output = get_mock_output("nmap")
        assert "<?xml" in output

    def test_get_mock_output_specific_type(self):
        """Test get_mock_output with specific type."""
        output = get_mock_output("nmap", "with_vulns")
        assert "CVE-" in output


class TestGetMockEnvironment:
    """Tests for the get_mock_environment function."""

    def test_get_mock_environment_singleton(self):
        """Test that get_mock_environment returns same instance."""
        env1 = get_mock_environment()
        env2 = get_mock_environment()

        assert env1 is env2

        # Cleanup
        env1.cleanup()

    def test_get_mock_environment_reinitializes(self):
        """Test that get_mock_environment creates new instance after cleanup."""
        env1 = get_mock_environment()
        env1.cleanup()

        env2 = get_mock_environment()

        assert env1 is not env2
        assert env2._initialized is True

        env2.cleanup()


class TestIsolatedTestEnv:
    """Tests for the isolated_test_env context manager."""

    def test_isolated_test_env_basic(self):
        """Test basic usage of isolated_test_env."""
        with isolated_test_env("test") as env:
            assert env._initialized is True
            assert env.temp_dir.exists()

    def test_isolated_test_env_with_services(self):
        """Test isolated_test_env with auto-started services."""
        services = [
            {"type": "http", "port": 18080},
        ]

        with isolated_test_env("test", services=services) as env:
            assert len(env._services) == 1

    def test_isolated_test_env_cleanup_on_error(self):
        """Test that cleanup happens even on error."""
        temp_dir = None

        try:
            with isolated_test_env("test") as env:
                temp_dir = env.temp_dir
                raise ValueError("Test error")
        except ValueError:
            pass

        # Should still cleanup
        if temp_dir:
            assert not temp_dir.exists()


class TestEnvironmentIsolation:
    """Tests for verifying environment isolation."""

    def test_temp_dir_not_in_home(self):
        """Test that temp directory is not in user's home."""
        with MockEnvironment() as env:
            home = Path.home()
            assert home not in env.temp_dir.parents

    def test_environment_variables_isolated(self):
        """Test that environment variables are isolated."""
        import os

        original_home = os.environ.get("HOME")

        with MockEnvironment() as env:
            assert os.environ.get("HOME") == str(env.temp_dir)

        # Should be restored after cleanup
        if original_home:
            assert os.environ.get("HOME") == original_home

    def test_no_real_network_connections(self):
        """Test that environment doesn't make real network connections."""
        with MockEnvironment() as env:
            # Starting mock services should only bind to localhost
            service = env.start_service("http", port=0)
            assert service.host == "127.0.0.1"


class TestMockHTTPService:
    """Direct tests for MockHTTPService class."""

    def test_http_service_health_endpoint(self):
        """Test HTTP service health endpoint."""
        with MockEnvironment() as env:
            service = env.start_service("http", port=0)

            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(2.0)
                s.connect((service.host, service.port))
                s.sendall(b"GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n")
                response = s.recv(4096).decode("utf-8")

            assert "healthy" in response

    def test_http_service_robots_endpoint(self):
        """Test HTTP service robots.txt endpoint."""
        with MockEnvironment() as env:
            service = env.start_service("http", port=0)

            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(2.0)
                s.connect((service.host, service.port))
                s.sendall(b"GET /robots.txt HTTP/1.1\r\nHost: localhost\r\n\r\n")
                response = s.recv(4096).decode("utf-8")

            assert "User-agent" in response


class TestMultipleServices:
    """Tests for running multiple mock services."""

    def test_multiple_http_services(self):
        """Test running multiple HTTP services on different ports."""
        with MockEnvironment() as env:
            service1 = env.start_service("http", port=0)
            service2 = env.start_service("http", port=0)

            assert service1.port != service2.port
            assert service1.running is True
            assert service2.running is True

    def test_multiple_service_types(self):
        """Test running multiple different service types."""
        with MockEnvironment() as env:
            http = env.start_service("http", port=0)
            ssh = env.start_service("ssh", port=0)

            assert http.running is True
            assert ssh.running is True

            # Both should be accessible
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(1.0)
                assert s.connect_ex((http.host, http.port)) == 0

            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(1.0)
                assert s.connect_ex((ssh.host, ssh.port)) == 0


class TestServiceRestart:
    """Tests for service restart behavior."""

    def test_restart_service_on_same_port(self):
        """Test that services can be restarted."""
        with MockEnvironment() as env:
            service1 = env.start_service("http", port=0)
            port = service1.port

            env.stop_service(f"http_{port}")

            # Should be able to start a new service
            service2 = env.start_service("http", port=port)
            assert service2.port == port
