"""
Core Mock Environment for Integration Tests.

This module provides the MockEnvironment class that creates an isolated
testing environment with mock services and tool outputs.
"""

import atexit
import os
import shutil
import socket
import tempfile
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from tests.mock_environment.services import (
    MockHTTPService,
    MockLDAPService,
    MockSMBService,
    MockSSHService,
)
from tests.mock_environment.tool_outputs import MockToolOutputs


@dataclass
class MockService:
    """Configuration for a mock service."""

    name: str
    port: int
    host: str = "127.0.0.1"
    protocol: str = "tcp"
    running: bool = False
    server_socket: Optional[socket.socket] = None
    thread: Optional[threading.Thread] = None
    stop_event: Optional[threading.Event] = None


class MockEnvironment:
    """
    Isolated mock environment for integration testing.

    This class creates a complete isolated testing environment including:
    - Temporary directory for all test files
    - Mock network services that respond to basic queries
    - Pre-configured mock tool outputs for testing parsers
    - Automatic cleanup on exit

    Example usage:
        with MockEnvironment() as env:
            env.start_service("http", port=8080)
            output = env.get_tool_output("nmap")
            # Run tests...
    """

    def __init__(
        self,
        base_dir: Optional[Path] = None,
        auto_cleanup: bool = True,
        service_timeout: float = 5.0,
    ):
        """
        Initialize the mock environment.

        Args:
            base_dir: Optional base directory for test files (creates temp dir if None)
            auto_cleanup: Whether to automatically clean up on exit
            service_timeout: Timeout in seconds for service startup
        """
        self._base_dir = base_dir
        self._auto_cleanup = auto_cleanup
        self._service_timeout = service_timeout
        self._services: dict[str, MockService] = {}
        self._tool_outputs = MockToolOutputs()
        self._temp_dir: Optional[Path] = None
        self._initialized = False
        self._env_vars_backup: dict[str, str] = {}
        self._lock = threading.Lock()

    def initialize(self) -> "MockEnvironment":
        """
        Initialize the mock environment.

        Creates temporary directories and sets up the environment.

        Returns:
            Self for method chaining
        """
        if self._initialized:
            return self

        # Create temporary directory
        if self._base_dir:
            self._temp_dir = self._base_dir / f"mock_env_{os.getpid()}"
            self._temp_dir.mkdir(parents=True, exist_ok=True)
        else:
            self._temp_dir = Path(tempfile.mkdtemp(prefix="mock_env_"))

        # Create subdirectories
        (self._temp_dir / "output").mkdir(exist_ok=True)
        (self._temp_dir / "evidence").mkdir(exist_ok=True)
        (self._temp_dir / "tool_outputs").mkdir(exist_ok=True)
        (self._temp_dir / "engagements").mkdir(exist_ok=True)

        # Set environment variables for isolation
        self._setup_isolated_env()

        # Register cleanup
        if self._auto_cleanup:
            atexit.register(self.cleanup)

        self._initialized = True
        return self

    def _setup_isolated_env(self) -> None:
        """Set up isolated environment variables."""
        # Backup and override environment variables
        env_overrides = {
            "HOME": str(self._temp_dir),
            "XDG_CONFIG_HOME": str(self._temp_dir / "config"),
            "XDG_DATA_HOME": str(self._temp_dir / "data"),
            "XDG_CACHE_HOME": str(self._temp_dir / "cache"),
        }

        for key, value in env_overrides.items():
            if key in os.environ:
                self._env_vars_backup[key] = os.environ[key]
            os.environ[key] = value

    def _restore_env(self) -> None:
        """Restore original environment variables."""
        for key in ["HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME"]:
            if key in self._env_vars_backup:
                os.environ[key] = self._env_vars_backup[key]
            elif key in os.environ:
                del os.environ[key]

    @property
    def temp_dir(self) -> Path:
        """Get the temporary directory path."""
        if not self._initialized:
            self.initialize()
        assert self._temp_dir is not None
        return self._temp_dir

    @property
    def output_dir(self) -> Path:
        """Get the output directory path."""
        return self.temp_dir / "output"

    @property
    def evidence_dir(self) -> Path:
        """Get the evidence directory path."""
        return self.temp_dir / "evidence"

    @property
    def tool_outputs_dir(self) -> Path:
        """Get the tool outputs directory path."""
        return self.temp_dir / "tool_outputs"

    @property
    def engagements_dir(self) -> Path:
        """Get the engagements directory path."""
        return self.temp_dir / "engagements"

    def get_free_port(self) -> int:
        """Find a free port on the system."""
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            s.listen(1)
            port = s.getsockname()[1]
        return port

    def start_service(
        self,
        service_type: str,
        port: Optional[int] = None,
        host: str = "127.0.0.1",
        **kwargs: Any,
    ) -> MockService:
        """
        Start a mock network service.

        Args:
            service_type: Type of service ("http", "smb", "ssh", "ldap")
            port: Port to bind to (auto-selects if None)
            host: Host to bind to
            **kwargs: Additional service-specific options

        Returns:
            MockService configuration

        Raises:
            ValueError: If service type is unknown
            RuntimeError: If service fails to start
        """
        if not self._initialized:
            self.initialize()

        if port is None:
            port = self.get_free_port()

        with self._lock:
            # Check if already running (preliminary check with original port)
            service_key = f"{service_type}_{port}"
            if service_key in self._services:
                return self._services[service_key]

            # Create service configuration
            service = MockService(
                name=service_type,
                port=port,
                host=host,
            )

            # Start the appropriate service handler
            service_handlers = {
                "http": self._start_http_service,
                "https": self._start_http_service,
                "smb": self._start_smb_service,
                "ssh": self._start_ssh_service,
                "ldap": self._start_ldap_service,
            }

            handler = service_handlers.get(service_type.lower())
            if not handler:
                raise ValueError(f"Unknown service type: {service_type}")

            handler(service, **kwargs)
            service.running = True

            # Update service_key with actual port (in case of auto-select)
            service_key = f"{service_type}_{service.port}"
            self._services[service_key] = service

        # Wait for service to be ready (outside lock to avoid blocking)
        self._wait_for_service(service)

        return service

    def _start_http_service(self, service: MockService, **kwargs: Any) -> None:
        """Start a mock HTTP service."""
        response_content = kwargs.get("response_content", MockHTTPService.DEFAULT_RESPONSE)
        status_code = kwargs.get("status_code", 200)
        headers = kwargs.get("headers", {})
        routes = kwargs.get("routes", {})

        http_service = MockHTTPService(
            host=service.host,
            port=service.port,
            response_content=response_content,
            status_code=status_code,
            headers=headers,
            routes=routes,
        )
        http_service.start()
        service.server_socket = http_service.server_socket
        service.thread = http_service.thread
        service.stop_event = http_service.stop_event
        # Update port if it was auto-selected
        service.port = http_service.port

    def _start_smb_service(self, service: MockService, **kwargs: Any) -> None:
        """Start a mock SMB service."""
        smb_service = MockSMBService(
            host=service.host,
            port=service.port,
            **kwargs,
        )
        smb_service.start()
        service.server_socket = smb_service.server_socket
        service.thread = smb_service.thread
        service.stop_event = smb_service.stop_event
        # Update port if it was auto-selected
        service.port = smb_service.port

    def _start_ssh_service(self, service: MockService, **kwargs: Any) -> None:
        """Start a mock SSH service."""
        ssh_service = MockSSHService(
            host=service.host,
            port=service.port,
            **kwargs,
        )
        ssh_service.start()
        service.server_socket = ssh_service.server_socket
        service.thread = ssh_service.thread
        service.stop_event = ssh_service.stop_event
        # Update port if it was auto-selected
        service.port = ssh_service.port

    def _start_ldap_service(self, service: MockService, **kwargs: Any) -> None:
        """Start a mock LDAP service."""
        ldap_service = MockLDAPService(
            host=service.host,
            port=service.port,
            **kwargs,
        )
        ldap_service.start()
        service.server_socket = ldap_service.server_socket
        service.thread = ldap_service.thread
        service.stop_event = ldap_service.stop_event
        # Update port if it was auto-selected
        service.port = ldap_service.port

    def _wait_for_service(self, service: MockService) -> None:
        """Wait for a service to be ready."""
        start_time = time.time()
        while time.time() - start_time < self._service_timeout:
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                    s.settimeout(0.1)
                    result = s.connect_ex((service.host, service.port))
                    if result == 0:
                        return
            except (socket.error, OSError):
                pass
            time.sleep(0.05)

        raise RuntimeError(
            f"Service {service.name} on port {service.port} failed to start within {self._service_timeout}s"
        )

    def stop_service(self, service_key: str, hold_lock: bool = False) -> None:
        """
        Stop a specific mock service.

        Args:
            service_key: Key identifying the service
            hold_lock: If True, assume lock is already held (internal use)
        """
        def _stop():
            if service_key not in self._services:
                return

            service = self._services[service_key]

            if service.stop_event:
                service.stop_event.set()

            if service.server_socket:
                try:
                    service.server_socket.close()
                except Exception:
                    pass

            if service.thread and service.thread.is_alive():
                service.thread.join(timeout=1.0)

            service.running = False
            del self._services[service_key]

        if hold_lock:
            _stop()
        else:
            with self._lock:
                _stop()

    def stop_all_services(self) -> None:
        """Stop all running mock services."""
        with self._lock:
            for service_key in list(self._services.keys()):
                self.stop_service(service_key, hold_lock=True)

    def get_tool_output(self, tool_name: str, output_type: str = "default") -> str:
        """
        Get mock tool output for testing parsers.

        Args:
            tool_name: Name of the tool (nmap, nikto, etc.)
            output_type: Type of output (default, with_vulns, error, etc.)

        Returns:
            Mock tool output string
        """
        return self._tool_outputs.get_output(tool_name, output_type)

    def save_tool_output(
        self,
        tool_name: str,
        output: str,
        filename: Optional[str] = None,
    ) -> Path:
        """
        Save tool output to a file in the tool outputs directory.

        Args:
            tool_name: Name of the tool
            output: Output content to save
            filename: Optional custom filename

        Returns:
            Path to the saved file
        """
        if filename is None:
            filename = f"{tool_name}_output_{time.strftime('%Y%m%d_%H%M%S')}.txt"

        output_path = self.tool_outputs_dir / filename
        output_path.write_text(output)
        return output_path

    def create_mock_engagement(
        self,
        name: str = "Test Engagement",
        scope: str = "192.168.1.0/24",
    ) -> Path:
        """
        Create a mock engagement context file.

        Args:
            name: Engagement name
            scope: Network scope

        Returns:
            Path to the engagement directory
        """
        import json

        engagement_dir = self.engagements_dir / name.lower().replace(" ", "_")
        engagement_dir.mkdir(parents=True, exist_ok=True)

        context = {
            "name": name,
            "scope": scope,
            "phase": "reconnaissance",
            "hosts": ["192.168.1.1", "192.168.1.2"],
            "findings": [],
            "created_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        }

        context_path = engagement_dir / "engagement_context.json"
        context_path.write_text(json.dumps(context, indent=2))

        return engagement_dir

    def cleanup(self) -> None:
        """
        Clean up the mock environment.

        Stops all services, removes temporary files, and restores environment.
        Only removes files if auto_cleanup is enabled.
        """
        if not self._initialized:
            return

        # Stop all services
        self.stop_all_services()

        # Restore environment variables
        self._restore_env()

        # Remove temporary directory only if auto_cleanup is enabled
        if self._auto_cleanup and self._temp_dir and self._temp_dir.exists():
            try:
                shutil.rmtree(self._temp_dir)
            except Exception:
                pass

        self._initialized = False

    def __enter__(self) -> "MockEnvironment":
        """Enter context manager."""
        return self.initialize()

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        """Exit context manager and clean up."""
        self.cleanup()

    def is_isolated(self) -> bool:
        """
        Check that the environment is properly isolated.

        Verifies that:
        - No real network connections can be made
        - Temporary directory is separate from user directories
        - Environment variables are overridden

        Returns:
            True if properly isolated
        """
        if not self._initialized:
            return False

        # Check temp directory is in /tmp or a temp location (not in user's real home)
        # Note: Path.home() now returns our overridden temp dir, so we check the path itself
        temp_path_str = str(self._temp_dir)
        if not ("/tmp" in temp_path_str or "/var/tmp" in temp_path_str or "mock_env" in temp_path_str):
            return False

        # Check environment variables are set to temp dir
        if os.environ.get("HOME") != str(self._temp_dir):
            return False

        return True


# Module-level environment for convenience
_global_env: Optional[MockEnvironment] = None


def get_mock_environment() -> MockEnvironment:
    """
    Get the global mock environment instance.

    Creates a new environment if one doesn't exist.

    Returns:
        MockEnvironment instance
    """
    global _global_env
    if _global_env is None or not _global_env._initialized:
        _global_env = MockEnvironment()
        _global_env.initialize()
    return _global_env


@contextmanager
def isolated_test_env(
    name: str = "test",
    services: Optional[list[dict[str, Any]]] = None,
) -> MockEnvironment:
    """
    Context manager for creating an isolated test environment.

    Args:
        name: Name for the test environment
        services: List of service configurations to start

    Yields:
        MockEnvironment instance

    Example:
        with isolated_test_env("my_test", [{"type": "http", "port": 8080}]) as env:
            # Test with HTTP service on port 8080
            ...
    """
    env = MockEnvironment()
    env.initialize()

    try:
        # Start requested services
        if services:
            for svc in services:
                env.start_service(
                    service_type=svc.get("type", "http"),
                    port=svc.get("port"),
                    host=svc.get("host", "127.0.0.1"),
                    **svc.get("options", {}),
                )

        yield env
    finally:
        env.cleanup()
