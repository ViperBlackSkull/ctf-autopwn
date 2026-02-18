"""
Mock Network Services for Integration Testing.

This module provides mock implementations of common network services
that can be used for integration testing without real network access.
"""

import json
import socket
import threading
import time
from typing import Any, Optional


class MockServiceBase:
    """Base class for mock network services."""

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 0,
        buffer_size: int = 4096,
    ):
        """
        Initialize the mock service.

        Args:
            host: Host to bind to
            port: Port to bind to (0 for auto-select)
            buffer_size: Buffer size for socket operations
        """
        self.host = host
        self.port = port
        self.buffer_size = buffer_size
        self.server_socket: Optional[socket.socket] = None
        self.thread: Optional[threading.Thread] = None
        self.stop_event = threading.Event()

    def start(self) -> None:
        """Start the mock service in a background thread."""
        self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.server_socket.bind((self.host, self.port))
        self.server_socket.listen(5)

        # Update port if auto-selected
        if self.port == 0:
            self.port = self.server_socket.getsockname()[1]

        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self) -> None:
        """Main server loop (to be implemented by subclasses)."""
        raise NotImplementedError

    def stop(self) -> None:
        """Stop the mock service."""
        self.stop_event.set()
        if self.server_socket:
            try:
                self.server_socket.close()
            except Exception:
                pass
        if self.thread and self.thread.is_alive():
            self.thread.join(timeout=2.0)


class MockHTTPService(MockServiceBase):
    """Mock HTTP service that responds to basic HTTP requests."""

    DEFAULT_RESPONSE = json.dumps({
        "status": "ok",
        "message": "Mock HTTP Server",
        "version": "1.0.0",
    })

    DEFAULT_HEADERS = {
        "Content-Type": "application/json",
        "Server": "MockHTTP/1.0",
        "X-Powered-By": "MockEnvironment",
    }

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 0,
        response_content: Optional[str] = None,
        status_code: int = 200,
        headers: Optional[dict[str, str]] = None,
        routes: Optional[dict[str, str]] = None,
    ):
        """
        Initialize the mock HTTP service.

        Args:
            host: Host to bind to
            port: Port to bind to
            response_content: Default response content
            status_code: Default HTTP status code
            headers: Additional response headers
            routes: Optional route-specific responses {path: response}
        """
        super().__init__(host, port)
        self.response_content = response_content or self.DEFAULT_RESPONSE
        self.status_code = status_code
        self.headers = {**self.DEFAULT_HEADERS, **(headers or {})}
        self.routes = routes or {}

    def _serve(self) -> None:
        """Serve HTTP requests."""
        assert self.server_socket is not None
        self.server_socket.settimeout(0.5)

        while not self.stop_event.is_set():
            try:
                client_socket, client_address = self.server_socket.accept()
                client_socket.settimeout(1.0)

                try:
                    # Read request
                    request = client_socket.recv(self.buffer_size).decode("utf-8", errors="replace")

                    # Parse request line
                    request_line = request.split("\r\n")[0] if request else ""
                    parts = request_line.split(" ")
                    method = parts[0] if len(parts) > 0 else "GET"
                    path = parts[1] if len(parts) > 1 else "/"

                    # Generate response
                    response_body = self._get_response(path, method, request)
                    response = self._build_response(response_body)

                    client_socket.sendall(response.encode("utf-8"))
                except socket.timeout:
                    pass
                except Exception:
                    pass
                finally:
                    client_socket.close()

            except socket.timeout:
                continue
            except Exception:
                if not self.stop_event.is_set():
                    continue
                break

    def _get_response(self, path: str, method: str, request: str) -> str:
        """Get the response content for a request."""
        # Check for route-specific response
        if path in self.routes:
            return self.routes[path]

        # Special paths for testing
        if path == "/health":
            return json.dumps({"status": "healthy", "timestamp": time.time()})

        if path == "/robots.txt":
            return "User-agent: *\nDisallow: /admin/"

        if path.startswith("/api/"):
            return json.dumps({
                "endpoint": path,
                "method": method,
                "data": {"mock": True},
            })

        if path == "/admin/":
            return json.dumps({
                "error": "Unauthorized",
                "message": "Admin access required",
            })

        # Default response
        return self.response_content

    def _build_response(self, body: str) -> str:
        """Build an HTTP response."""
        status_text = {
            200: "OK",
            201: "Created",
            400: "Bad Request",
            401: "Unauthorized",
            403: "Forbidden",
            404: "Not Found",
            500: "Internal Server Error",
        }.get(self.status_code, "OK")

        headers_str = "\r\n".join(f"{k}: {v}" for k, v in self.headers.items())

        return (
            f"HTTP/1.1 {self.status_code} {status_text}\r\n"
            f"{headers_str}\r\n"
            f"Content-Length: {len(body)}\r\n"
            f"\r\n"
            f"{body}"
        )


class MockSMBService(MockServiceBase):
    """Mock SMB service that responds to basic SMB requests."""

    SMB_HEADER = bytes([
        0x00, 0x00, 0x00, 0x00,  # NetBIOS header
        0xFF, 0x53, 0x4D, 0x42,  # SMB magic
    ])

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 445,
        domain: str = "WORKGROUP",
        server_name: str = "MOCKSERVER",
        share_name: str = "SHARE",
        require_auth: bool = False,
    ):
        """
        Initialize the mock SMB service.

        Args:
            host: Host to bind to
            port: Port to bind to (default SMB port 445)
            domain: Domain/workgroup name
            server_name: Server name
            share_name: Default share name
            require_auth: Whether authentication is required
        """
        super().__init__(host, port)
        self.domain = domain
        self.server_name = server_name
        self.share_name = share_name
        self.require_auth = require_auth

    def _serve(self) -> None:
        """Serve SMB requests."""
        assert self.server_socket is not None
        self.server_socket.settimeout(0.5)

        while not self.stop_event.is_set():
            try:
                client_socket, client_address = self.server_socket.accept()
                client_socket.settimeout(1.0)

                try:
                    # Read SMB request
                    data = client_socket.recv(self.buffer_size)

                    if len(data) >= 4:
                        # Send a basic SMB response
                        response = self._build_smb_response(data)
                        client_socket.sendall(response)

                except socket.timeout:
                    pass
                except Exception:
                    pass
                finally:
                    client_socket.close()

            except socket.timeout:
                continue
            except Exception:
                if not self.stop_event.is_set():
                    continue
                break

    def _build_smb_response(self, request: bytes) -> bytes:
        """Build a mock SMB response."""
        # Simple SMB response header
        response = bytearray()

        # NetBIOS header (session message)
        response.extend([0x00, 0x00, 0x00, 0x85])

        # SMB header
        response.extend([0xFF, 0x53, 0x4D, 0x42])  # SMB magic
        response.extend([0x72])  # Negotiate response command
        response.extend([0x00, 0x00, 0x00, 0x00])  # Status: success
        response.extend([0x18])  # Flags
        response.extend([0x53, 0xC8])  # Flags2
        response.extend([0x00] * 12)  # Padding
        response.extend([0x00, 0x00])  # TID
        response.extend([0x00, 0x00])  # PID
        response.extend([0x00, 0x00])  # UID
        response.extend([0x00, 0x00])  # MID

        # Word count
        response.extend([0x11])

        # Dialect index (NT LM 0.12)
        response.extend([0x00, 0x00])

        # Security mode
        response.extend([0x03])

        # Max mux
        response.extend([0x32, 0x00])

        # Max vcs
        response.extend([0x01, 0x00])

        # Max buffer
        response.extend([0x04, 0x41, 0x00, 0x00])

        # Max raw buffer
        response.extend([0x00, 0x10, 0x00, 0x00])

        # Session key
        response.extend([0x00, 0x00, 0x00, 0x00])

        # Capabilities
        response.extend([0xFC, 0xE3, 0x01, 0x00])

        # System time
        response.extend([0x00] * 8)

        # Server timezone
        response.extend([0x2C, 0x01])

        # Challenge length
        response.extend([0x00])

        # Byte count
        response.extend([0x39, 0x00])

        # Server name (UTF-16-LE)
        server_name_bytes = self.server_name.encode("utf-16-le")[:30]
        response.extend(server_name_bytes)
        response.extend([0x00] * (30 - len(server_name_bytes)))

        # Domain name
        domain_bytes = self.domain.encode("utf-16-le")[:20]
        response.extend(domain_bytes)
        response.extend([0x00] * (20 - len(domain_bytes)))

        return bytes(response)


class MockSSHService(MockServiceBase):
    """Mock SSH service that sends a basic SSH banner."""

    SSH_BANNER = b"SSH-2.0-MockSSH_1.0\r\n"

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 22,
        version: str = "MockSSH_1.0",
        allow_auth: bool = True,
    ):
        """
        Initialize the mock SSH service.

        Args:
            host: Host to bind to
            port: Port to bind to (default SSH port 22)
            version: SSH version string
            allow_auth: Whether to allow authentication
        """
        super().__init__(host, port)
        self.version = version
        self.allow_auth = allow_auth
        self.ssh_banner = f"SSH-2.0-{version}\r\n".encode("utf-8")

    def _serve(self) -> None:
        """Serve SSH connections."""
        assert self.server_socket is not None
        self.server_socket.settimeout(0.5)

        while not self.stop_event.is_set():
            try:
                client_socket, client_address = self.server_socket.accept()
                client_socket.settimeout(1.0)

                try:
                    # Send SSH banner
                    client_socket.sendall(self.ssh_banner)

                    # Wait for client banner
                    client_banner = client_socket.recv(256)

                    # Could implement more protocol handling here
                    # For now, just close after banner exchange

                except socket.timeout:
                    pass
                except Exception:
                    pass
                finally:
                    client_socket.close()

            except socket.timeout:
                continue
            except Exception:
                if not self.stop_event.is_set():
                    continue
                break


class MockLDAPService(MockServiceBase):
    """Mock LDAP service that responds to basic LDAP requests."""

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 389,
        base_dn: str = "dc=example,dc=com",
        domain: str = "example.com",
    ):
        """
        Initialize the mock LDAP service.

        Args:
            host: Host to bind to
            port: Port to bind to (default LDAP port 389)
            base_dn: Base DN for the directory
            domain: Domain name
        """
        super().__init__(host, port)
        self.base_dn = base_dn
        self.domain = domain

    def _serve(self) -> None:
        """Serve LDAP requests."""
        assert self.server_socket is not None
        self.server_socket.settimeout(0.5)

        while not self.stop_event.is_set():
            try:
                client_socket, client_address = self.server_socket.accept()
                client_socket.settimeout(1.0)

                try:
                    # Read LDAP request (BER encoded)
                    data = client_socket.recv(self.buffer_size)

                    if len(data) >= 2:
                        # Send a basic LDAP response
                        response = self._build_ldap_response(data)
                        client_socket.sendall(response)

                except socket.timeout:
                    pass
                except Exception:
                    pass
                finally:
                    client_socket.close()

            except socket.timeout:
                continue
            except Exception:
                if not self.stop_event.is_set():
                    continue
                break

    def _build_ldap_response(self, request: bytes) -> bytes:
        """Build a mock LDAP response."""
        # Simplified LDAP search response
        # This is a minimal valid LDAP search result entry

        response = bytearray()

        # LDAP response structure (simplified)
        # Sequence tag
        response.append(0x30)

        # Length placeholder (will update)
        length_pos = len(response)
        response.append(0x00)

        # Message ID (copy from request or use 1)
        response.extend([0x02, 0x01, 0x01])

        # SearchResultEntry
        response.append(0x64)  # Application 4 (SearchResultEntry)

        # Entry sequence
        entry = bytearray()

        # Object name
        obj_name = self.base_dn.encode("utf-8")
        entry.extend([0x04, len(obj_name)])
        entry.extend(obj_name)

        # Attributes (empty for simplicity)
        entry.extend([0x30, 0x00])

        response.append(len(entry))
        response.extend(entry)

        # Update total length
        total_length = len(response) - 2
        response[length_pos] = total_length

        return bytes(response)


class MockDNSService(MockServiceBase):
    """Mock DNS service that responds to basic DNS queries."""

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 53,
        records: Optional[dict[str, list[str]]] = None,
    ):
        """
        Initialize the mock DNS service.

        Args:
            host: Host to bind to
            port: Port to bind to (default DNS port 53)
            records: DNS records {hostname: [ip_addresses]}
        """
        super().__init__(host, port, buffer_size=512)
        self.records = records or {
            "example.com": ["93.184.216.34"],
            "test.local": ["192.168.1.100", "192.168.1.101"],
            "mock.test": ["127.0.0.1"],
        }

    def _serve(self) -> None:
        """Serve DNS requests (UDP)."""
        # DNS uses UDP by default
        if self.server_socket:
            self.server_socket.close()

        self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.server_socket.bind((self.host, self.port))
        self.server_socket.settimeout(0.5)

        while not self.stop_event.is_set():
            try:
                data, client_address = self.server_socket.recvfrom(self.buffer_size)

                if len(data) >= 12:
                    response = self._build_dns_response(data)
                    self.server_socket.sendto(response, client_address)

            except socket.timeout:
                continue
            except Exception:
                if not self.stop_event.is_set():
                    continue
                break

    def _build_dns_response(self, request: bytes) -> bytes:
        """Build a DNS response."""
        # Copy the transaction ID and header from the request
        response = bytearray(request[:2])  # Transaction ID

        # Flags: response, authoritative, recursion available
        response.extend([0x81, 0x80])

        # Questions count (copy from request)
        response.extend(request[4:6])

        # Answers count
        response.extend([0x00, 0x01])

        # Authority and additional counts (0)
        response.extend([0x00, 0x00, 0x00, 0x00])

        # Copy the question section
        question_start = 12
        pos = question_start
        while pos < len(request) and request[pos] != 0:
            pos += request[pos] + 1
        pos += 5  # null terminator + QTYPE + QCLASS

        response.extend(request[question_start:pos])

        # Parse the queried domain
        domain_parts = []
        i = question_start
        while i < pos - 5 and request[i] != 0:
            length = request[i]
            domain_parts.append(request[i + 1:i + 1 + length].decode("utf-8", errors="replace"))
            i += length + 1
        domain = ".".join(domain_parts)

        # Get IP for domain
        ips = self.records.get(domain, ["127.0.0.1"])
        ip = ips[0]

        # Answer section
        # Name pointer
        response.extend([0xC0, 0x0C])

        # Type A
        response.extend([0x00, 0x01])

        # Class IN
        response.extend([0x00, 0x01])

        # TTL
        response.extend([0x00, 0x00, 0x00, 0x3C])

        # RDLENGTH
        response.extend([0x00, 0x04])

        # IP address
        for octet in ip.split("."):
            response.append(int(octet))

        return bytes(response)


class MockFTPService(MockServiceBase):
    """Mock FTP service that sends a basic FTP banner."""

    FTP_BANNER = "220 MockFTP Server Ready\r\n"

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 21,
        banner: Optional[str] = None,
    ):
        """
        Initialize the mock FTP service.

        Args:
            host: Host to bind to
            port: Port to bind to (default FTP port 21)
            banner: Custom FTP banner
        """
        super().__init__(host, port)
        self.banner = banner or self.FTP_BANNER

    def _serve(self) -> None:
        """Serve FTP connections."""
        assert self.server_socket is not None
        self.server_socket.settimeout(0.5)

        while not self.stop_event.is_set():
            try:
                client_socket, client_address = self.server_socket.accept()
                client_socket.settimeout(1.0)

                try:
                    # Send FTP banner
                    client_socket.sendall(self.banner.encode("utf-8"))

                    # Handle basic FTP commands
                    while not self.stop_event.is_set():
                        try:
                            data = client_socket.recv(self.buffer_size)
                            if not data:
                                break

                            command = data.decode("utf-8", errors="replace").strip()
                            response = self._handle_command(command)
                            client_socket.sendall(response.encode("utf-8"))

                            if command.upper().startswith("QUIT"):
                                break

                        except socket.timeout:
                            break
                        except Exception:
                            break

                except socket.timeout:
                    pass
                except Exception:
                    pass
                finally:
                    client_socket.close()

            except socket.timeout:
                continue
            except Exception:
                if not self.stop_event.is_set():
                    continue
                break

    def _handle_command(self, command: str) -> str:
        """Handle FTP commands."""
        cmd_upper = command.upper().split()[0] if command else ""

        responses = {
            "USER": "331 User name okay, need password\r\n",
            "PASS": "230 User logged in\r\n",
            "QUIT": "221 Goodbye\r\n",
            "SYST": "215 UNIX Type: L8\r\n",
            "PWD": "257 \"/\" is current directory\r\n",
            "TYPE": "200 Type set to A\r\n",
            "PASV": "227 Entering Passive Mode (127,0,0,1,195,0)\r\n",
            "LIST": "150 Opening data connection\r\n",
        }

        return responses.get(cmd_upper, "500 Command not understood\r\n")


__all__ = [
    "MockServiceBase",
    "MockHTTPService",
    "MockSMBService",
    "MockSSHService",
    "MockLDAPService",
    "MockDNSService",
    "MockFTPService",
]
