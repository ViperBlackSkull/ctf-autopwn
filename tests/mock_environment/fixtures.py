"""
Pytest Fixtures for Mock Environment.

This module provides pytest fixtures that can be used in integration tests
to easily access the mock environment, services, and tool outputs.
"""

import pytest
from pathlib import Path
from typing import Any, Generator, Optional

from tests.mock_environment.environment import (
    MockEnvironment,
    isolated_test_env,
    get_mock_environment,
)
from tests.mock_environment.tool_outputs import (
    MockToolOutputs,
    get_mock_output,
)


@pytest.fixture
def mock_env() -> Generator[MockEnvironment, None, None]:
    """
    Fixture that provides a clean mock environment for each test.

    The environment is automatically cleaned up after the test.

    Yields:
        MockEnvironment instance
    """
    env = MockEnvironment(auto_cleanup=True)
    env.initialize()
    try:
        yield env
    finally:
        env.cleanup()


@pytest.fixture
def mock_env_no_cleanup() -> Generator[MockEnvironment, None, None]:
    """
    Fixture that provides a mock environment without automatic cleanup.

    Useful for debugging or when you need to inspect files after the test.

    Yields:
        MockEnvironment instance
    """
    env = MockEnvironment(auto_cleanup=False)
    env.initialize()
    yield env


@pytest.fixture
def mock_http_service(mock_env: MockEnvironment) -> Generator[dict[str, Any], None, None]:
    """
    Fixture that provides a mock HTTP service.

    Yields:
        Dict with service info: {"host", "port", "url"}
    """
    service = mock_env.start_service("http", port=0)
    yield {
        "host": service.host,
        "port": service.port,
        "url": f"http://{service.host}:{service.port}",
    }


@pytest.fixture
def mock_https_service(mock_env: MockEnvironment) -> Generator[dict[str, Any], None, None]:
    """
    Fixture that provides a mock HTTPS service.

    Yields:
        Dict with service info: {"host", "port", "url"}
    """
    service = mock_env.start_service("https", port=0)
    yield {
        "host": service.host,
        "port": service.port,
        "url": f"https://{service.host}:{service.port}",
    }


@pytest.fixture
def mock_smb_service(mock_env: MockEnvironment) -> Generator[dict[str, Any], None, None]:
    """
    Fixture that provides a mock SMB service.

    Yields:
        Dict with service info: {"host", "port"}
    """
    service = mock_env.start_service("smb", port=4445)  # Non-privileged port
    yield {
        "host": service.host,
        "port": service.port,
    }


@pytest.fixture
def mock_ssh_service(mock_env: MockEnvironment) -> Generator[dict[str, Any], None, None]:
    """
    Fixture that provides a mock SSH service.

    Yields:
        Dict with service info: {"host", "port"}
    """
    service = mock_env.start_service("ssh", port=0)
    yield {
        "host": service.host,
        "port": service.port,
    }


@pytest.fixture
def mock_ldap_service(mock_env: MockEnvironment) -> Generator[dict[str, Any], None, None]:
    """
    Fixture that provides a mock LDAP service.

    Yields:
        Dict with service info: {"host", "port"}
    """
    service = mock_env.start_service("ldap", port=0)
    yield {
        "host": service.host,
        "port": service.port,
    }


@pytest.fixture
def mock_tool_outputs() -> MockToolOutputs:
    """
    Fixture that provides access to mock tool outputs.

    Returns:
        MockToolOutputs instance
    """
    return MockToolOutputs()


@pytest.fixture
def nmap_output() -> str:
    """Fixture that provides default nmap mock output."""
    return get_mock_output("nmap", "default")


@pytest.fixture
def nmap_vulns_output() -> str:
    """Fixture that provides nmap mock output with vulnerabilities."""
    return get_mock_output("nmap", "with_vulns")


@pytest.fixture
def cme_output() -> str:
    """Fixture that provides default CrackMapExec mock output."""
    return get_mock_output("crackmapexec", "default")


@pytest.fixture
def ffuf_output() -> str:
    """Fixture that provides default ffuf mock output."""
    return get_mock_output("ffuf", "default")


@pytest.fixture
def nikto_output() -> str:
    """Fixture that provides default nikto mock output."""
    return get_mock_output("nikto", "default")


@pytest.fixture
def isolated_temp_dir(mock_env: MockEnvironment) -> Path:
    """
    Fixture that provides an isolated temporary directory.

    Returns:
        Path to the temporary directory
    """
    return mock_env.temp_dir


@pytest.fixture
def mock_engagement_dir(mock_env: MockEnvironment) -> Path:
    """
    Fixture that provides a pre-created mock engagement directory.

    Returns:
        Path to the engagement directory
    """
    return mock_env.create_mock_engagement(
        name="Test Engagement",
        scope="192.168.1.0/24",
    )


@pytest.fixture
def all_mock_services(mock_env: MockEnvironment) -> Generator[dict[str, dict[str, Any]], None, None]:
    """
    Fixture that starts all available mock services.

    Yields:
        Dict of service name to service info
    """
    services = {}

    # Start HTTP service
    http = mock_env.start_service("http", port=0)
    services["http"] = {"host": http.host, "port": http.port, "url": f"http://{http.host}:{http.port}"}

    # Start SSH service
    ssh = mock_env.start_service("ssh", port=0)
    services["ssh"] = {"host": ssh.host, "port": ssh.port}

    # Start LDAP service
    ldap = mock_env.start_service("ldap", port=0)
    services["ldap"] = {"host": ldap.host, "port": ldap.port}

    yield services


@pytest.fixture
def mock_tool_registry():
    """
    Fixture that provides a mock tool registry.

    All tools appear installed and can be run without actual tools.
    """
    from unittest.mock import MagicMock

    class MockToolRegistry:
        def __init__(self):
            self._tools = {
                "nmap": {"installed": True, "description": "Network scanner"},
                "nikto": {"installed": True, "description": "Web scanner"},
                "crackmapexec": {"installed": True, "description": "SMB scanner"},
                "ffuf": {"installed": True, "description": "Web fuzzer"},
                "kerbrute": {"installed": True, "description": "Kerberos enumerator"},
                "whatweb": {"installed": True, "description": "Web technology scanner"},
                "gobuster": {"installed": True, "description": "Directory scanner"},
                "nuclei": {"installed": True, "description": "Vulnerability scanner"},
            }

        def is_installed(self, tool_name: str) -> bool:
            return self._tools.get(tool_name, {}).get("installed", False)

        def get_tool(self, tool_name: str):
            if tool_name in self._tools:
                return MagicMock(
                    name=tool_name,
                    description=self._tools[tool_name]["description"],
                    get_install_command=lambda: f"mock-install {tool_name}",
                )
            return None

        def get_all_tools(self):
            return [
                MagicMock(name=name, description=data["description"])
                for name, data in self._tools.items()
            ]

    return MockToolRegistry()


@pytest.fixture
async def mock_run_tool():
    """
    Fixture that provides a mock run_tool function.

    Returns mock outputs based on tool name instead of actually running tools.
    """
    from pentest_workflow.models import ToolResult
    from unittest.mock import AsyncMock

    async def mock_run(
        tool_name: str,
        args=None,
        timeout=None,
        cwd=None,
        env=None,
    ) -> ToolResult:
        outputs = MockToolOutputs()
        try:
            output = outputs.get_output(tool_name, "default")
        except ValueError:
            output = f"Mock output from {tool_name}"

        return ToolResult(
            tool=tool_name,
            command=f"{tool_name} {' '.join(args or [])}",
            exit_code=0,
            stdout=output,
            stderr="",
            duration_seconds=0.1,
            success=True,
        )

    return mock_run


def pytest_configure(config):
    """Configure custom pytest markers."""
    config.addinivalue_line(
        "markers", "integration: mark test as integration test requiring mock environment"
    )
    config.addinivalue_line(
        "markers", "mock_service: mark test as requiring mock network services"
    )


__all__ = [
    "mock_env",
    "mock_env_no_cleanup",
    "mock_http_service",
    "mock_https_service",
    "mock_smb_service",
    "mock_ssh_service",
    "mock_ldap_service",
    "mock_tool_outputs",
    "nmap_output",
    "nmap_vulns_output",
    "cme_output",
    "ffuf_output",
    "nikto_output",
    "isolated_temp_dir",
    "mock_engagement_dir",
    "all_mock_services",
    "mock_tool_registry",
    "mock_run_tool",
    "isolated_test_env",
    "get_mock_environment",
    "get_mock_output",
]
