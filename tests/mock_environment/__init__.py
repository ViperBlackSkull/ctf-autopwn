"""
Mock Test Environment for Integration Tests.

This module provides a complete mock environment for testing the pentest workflow
without requiring actual network access or security tools.

Features:
- Mock network services (HTTP, SMB, SSH, etc.)
- Mock tool outputs for all supported tools
- Isolated temporary filesystem
- Context manager for automatic cleanup

Usage:
    from tests.mock_environment import MockEnvironment

    with MockEnvironment() as mock_env:
        # Start mock services
        mock_env.start_service("http", port=8080)

        # Get mock tool output
        nmap_output = mock_env.get_tool_output("nmap")

        # Run integration tests against mock services
        ...
"""

from tests.mock_environment.environment import (
    MockEnvironment,
    MockService,
    get_mock_environment,
)
from tests.mock_environment.services import (
    MockHTTPService,
    MockSMBService,
    MockSSHService,
    MockLDAPService,
)
from tests.mock_environment.tool_outputs import (
    MockToolOutputs,
    get_mock_output,
)
from tests.mock_environment.fixtures import (
    isolated_test_env,
)

__all__ = [
    "MockEnvironment",
    "MockService",
    "MockHTTPService",
    "MockSMBService",
    "MockSSHService",
    "MockLDAPService",
    "MockToolOutputs",
    "get_mock_environment",
    "get_mock_output",
    "isolated_test_env",
]
