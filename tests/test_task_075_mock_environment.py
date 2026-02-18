"""
Task 075: Mock Test Environment for Integration Tests

This test module verifies all acceptance criteria for task-075:
- TestEnvironment class exists
- Can start mock SMB service
- Can start mock HTTP service
- Can configure service responses
- Clean shutdown of services

Test Steps (from issue):
1. Create TestEnvironment
2. Start mock SMB service
3. Verify service is accessible
4. Test service responds to requests
5. Stop service and verify cleanup
"""

import socket
import json
import pytest
from pathlib import Path

from tests.mock_environment import (
    MockEnvironment,
    MockSMBService,
    MockHTTPService,
    isolated_test_env,
)
from tests.mock_environment.environment import MockService


class TestTask075AcceptanceCriteria:
    """Test all acceptance criteria for task-075."""

    def test_environment_class_exists(self):
        """AC: TestEnvironment class exists."""
        # Verify the class exists and can be instantiated
        env = MockEnvironment()
        assert env is not None
        assert isinstance(env, MockEnvironment)
        env.cleanup()

    def test_can_start_mock_smb_service(self):
        """AC: Can start mock SMB service."""
        with MockEnvironment() as env:
            # Start SMB service on a non-privileged port
            service = env.start_service("smb", port=4445)

            assert service.running is True
            assert service.name == "smb"
            assert service.port == 4445
            assert service.host == "127.0.0.1"

    def test_can_start_mock_http_service(self):
        """AC: Can start mock HTTP service."""
        with MockEnvironment() as env:
            # Start HTTP service with auto-port selection
            service = env.start_service("http", port=0)

            assert service.running is True
            assert service.name == "http"
            assert service.port > 0
            assert service.host == "127.0.0.1"

    def test_can_configure_service_responses(self):
        """AC: Can configure service responses."""
        with MockEnvironment() as env:
            # Configure custom response for HTTP service
            custom_data = {"status": "custom", "message": "Configured response"}
            custom_response = json.dumps(custom_data)

            service = env.start_service(
                "http",
                port=0,
                response_content=custom_response,
                status_code=200,
                headers={"X-Custom-Header": "TestValue"},
            )

            # Verify service responds with custom data
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(2.0)
                s.connect((service.host, service.port))
                s.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
                response = s.recv(4096).decode("utf-8")

            assert "custom" in response
            assert "Configured response" in response
            assert "X-Custom-Header" in response or "200" in response

    def test_clean_shutdown_of_services(self):
        """AC: Clean shutdown of services."""
        env = MockEnvironment()
        env.initialize()

        # Start multiple services
        http_service = env.start_service("http", port=0)
        smb_service = env.start_service("smb", port=4446)
        ssh_service = env.start_service("ssh", port=0)

        http_port = http_service.port
        ssh_port = ssh_service.port

        # Verify services are running
        assert http_service.running is True
        assert smb_service.running is True
        assert ssh_service.running is True

        # Verify services are accessible
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(1.0)
            assert s.connect_ex(("127.0.0.1", http_port)) == 0

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(1.0)
            assert s.connect_ex(("127.0.0.1", 4446)) == 0

        # Clean shutdown
        env.cleanup()

        # Verify services are no longer accessible
        import time
        time.sleep(0.5)  # Give time for ports to be released

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(0.5)
            result = s.connect_ex(("127.0.0.1", http_port))
            # Service should be stopped (connection refused or timeout)
            assert result != 0


class TestTask075TestSteps:
    """Execute the test steps from the issue."""

    def test_step_1_create_test_environment(self):
        """Step 1: Create TestEnvironment."""
        env = MockEnvironment(auto_cleanup=True, service_timeout=5.0)
        env.initialize()

        assert env._initialized is True
        assert env.temp_dir.exists()
        assert env.output_dir.exists()
        assert env.evidence_dir.exists()

        env.cleanup()

    def test_step_2_start_mock_smb_service(self):
        """Step 2: Start mock SMB service."""
        with MockEnvironment() as env:
            service = env.start_service("smb", port=4447)

            assert service.running is True
            assert service.name == "smb"

    def test_step_3_verify_service_is_accessible(self):
        """Step 3: Verify service is accessible."""
        with MockEnvironment() as env:
            service = env.start_service("http", port=0)

            # Test TCP connection
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(2.0)
                result = s.connect_ex((service.host, service.port))
                assert result == 0, "Service should be accessible"

    def test_step_4_test_service_responds_to_requests(self):
        """Step 4: Test service responds to requests."""
        with MockEnvironment() as env:
            service = env.start_service("http", port=0)

            # Send HTTP request and get response
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(2.0)
                s.connect((service.host, service.port))
                s.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
                response = s.recv(4096).decode("utf-8")

            assert "HTTP/1.1" in response
            assert "200" in response or "OK" in response
            assert "Mock HTTP Server" in response

    def test_step_5_stop_service_and_verify_cleanup(self):
        """Step 5: Stop service and verify cleanup."""
        env = MockEnvironment()
        env.initialize()

        service = env.start_service("http", port=0)
        port = service.port

        # Verify service is running
        assert service.running is True

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(1.0)
            assert s.connect_ex(("127.0.0.1", port)) == 0

        # Stop service
        env.stop_service(f"http_{port}")

        # Verify service is stopped
        assert service.running is False

        import time
        time.sleep(0.5)

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(0.5)
            result = s.connect_ex(("127.0.0.1", port))
            assert result != 0, "Service should not be accessible after stop"

        env.cleanup()


class TestAdditionalMockServices:
    """Test additional mock services beyond the core requirements."""

    def test_ssh_service(self):
        """Test that SSH service can be started and returns a banner."""
        with MockEnvironment() as env:
            service = env.start_service("ssh", port=0)

            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(2.0)
                s.connect((service.host, service.port))
                banner = s.recv(256).decode("utf-8")

            assert "SSH-2.0" in banner

    def test_ldap_service(self):
        """Test that LDAP service can be started."""
        with MockEnvironment() as env:
            service = env.start_service("ldap", port=0)

            assert service.running is True
            assert service.port > 0

    def test_custom_http_routes(self):
        """Test HTTP service with custom routes."""
        with MockEnvironment() as env:
            routes = {
                "/api/status": json.dumps({"status": "ok"}),
                "/api/version": json.dumps({"version": "1.0.0"}),
            }

            service = env.start_service("http", port=0, routes=routes)

            # Test custom route
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(2.0)
                s.connect((service.host, service.port))
                s.sendall(b"GET /api/status HTTP/1.1\r\nHost: localhost\r\n\r\n")
                response = s.recv(4096).decode("utf-8")

            assert "ok" in response


class TestMockEnvironmentIsolation:
    """Test that the mock environment is properly isolated."""

    def test_filesystem_isolation(self):
        """Test that filesystem is isolated from user directories."""
        with MockEnvironment() as env:
            # Temp dir should be in /tmp or similar
            temp_path_str = str(env.temp_dir)
            assert "/tmp" in temp_path_str or "mock_env" in temp_path_str

    def test_environment_variable_isolation(self):
        """Test that environment variables are isolated."""
        import os

        original_home = os.environ.get("HOME")

        with MockEnvironment() as env:
            # HOME should be overridden
            current_home = os.environ.get("HOME")
            assert current_home == str(env.temp_dir)

        # HOME should be restored after cleanup
        restored_home = os.environ.get("HOME")
        assert restored_home == original_home


class TestConvenienceFunctions:
    """Test convenience functions and context managers."""

    def test_isolated_test_env_context_manager(self):
        """Test the isolated_test_env context manager."""
        with isolated_test_env("test") as env:
            assert env._initialized is True
            assert env.temp_dir.exists()

    def test_isolated_test_env_with_services(self):
        """Test isolated_test_env with auto-started services."""
        services = [
            {"type": "http", "port": 0},
        ]

        with isolated_test_env("test", services=services) as env:
            assert len(env._services) == 1

            # Verify service is accessible
            service_key = list(env._services.keys())[0]
            service = env._services[service_key]

            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(1.0)
                result = s.connect_ex((service.host, service.port))
                assert result == 0


class TestMockToolOutputs:
    """Test mock tool output functionality."""

    def test_get_mock_output(self):
        """Test getting mock tool outputs."""
        from tests.mock_environment import get_mock_output

        nmap_output = get_mock_output("nmap")
        assert "<?xml" in nmap_output
        assert "nmaprun" in nmap_output

        ffuf_output = get_mock_output("ffuf")
        data = json.loads(ffuf_output)
        assert "results" in data

    def test_register_custom_output(self):
        """Test registering custom mock outputs."""
        from tests.mock_environment import MockToolOutputs

        outputs = MockToolOutputs()
        outputs.register_output("custom_tool", "test", "Custom output")

        output = outputs.get_output("custom_tool", "test")
        assert output == "Custom output"


if __name__ == "__main__":
    pytest.main([__file__, "-v", "--tb=short"])
