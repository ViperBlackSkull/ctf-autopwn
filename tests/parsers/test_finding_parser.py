"""
Comprehensive unit tests for the finding parser module.

This module tests:
- Base FindingParser class functionality
- ParseResult dataclass
- ParserError and MalformedOutputError exceptions
- All parser implementations (nmap, crackmapexec, ffuf)
- Edge cases and error handling
- Mock test data for each tool's output format
"""

import json
import tempfile
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from pentest_workflow.parsers.base import (
    FindingParser,
    MalformedOutputError,
    OutputFormat,
    ParseResult,
    ParserError,
)
from pentest_workflow.parsers.nmap_parser import NmapParser
from pentest_workflow.parsers.crackmapexec_parser import CrackmapexecParser, SMBHostInfo
from pentest_workflow.parsers.ffuf_parser import FfufParser, FfufResult
from pentest_workflow.models import (
    Evidence,
    Finding,
    FindingSeverity,
    FindingStatus,
    ToolResult,
)


# ==============================================================================
# Sample Test Data
# ==============================================================================

# Sample nmap XML output
SAMPLE_NMAP_XML = """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<nmaprun scanner="nmap" args="nmap -sV -p 22,80,443 192.168.1.1" version="7.94">
<host>
    <status state="up"/>
    <address addr="192.168.1.1" addrtype="ipv4"/>
    <hostnames>
        <hostname name="target.example.com" type="PTR"/>
    </hostnames>
    <ports>
        <port protocol="tcp" portid="22">
            <state state="open"/>
            <service name="ssh" product="OpenSSH" version="8.9p1"/>
        </port>
        <port protocol="tcp" portid="80">
            <state state="open"/>
            <service name="http" product="Apache" version="2.4.52"/>
        </port>
        <port protocol="tcp" portid="443">
            <state state="closed"/>
        </port>
    </ports>
</host>
<runstats>
    <hosts up="1" down="0" total="1"/>
</runstats>
</nmaprun>
"""

# Sample crackmapexec output
SAMPLE_CME_OUTPUT = """
SMB         192.168.1.10    445    DC01            [*] Windows 10.0 Build 19041
SMB         192.168.1.10    445    DC01            [+] Domain: test.local
SMB         192.168.1.10    445    DC01            [-] Signing not required
SMB         192.168.1.20    445    FILESRV         [+] Null session capable
"""

# Sample ffuf JSON output
SAMPLE_FFUF_JSON = json.dumps({
    "results": [
        {
            "url": "http://example.com/admin",
            "status": 403,
            "length": 512,
            "words": 50,
            "lines": 10,
            "content-type": "text/html",
            "redirectlocation": "",
            "duration": 50000000
        },
        {
            "url": "http://example.com/backup",
            "status": 200,
            "length": 1024,
            "words": 100,
            "lines": 20,
            "content-type": "text/html",
            "redirectlocation": "",
            "duration": 75000000
        }
    ]
})

# Malformed/edge case test data
EMPTY_OUTPUT = ""
INVALID_JSON = "{invalid json"
INVALID_XML = "<?xml version='1.0'?><nmaprun><host></nmaprun>"
WHITESPACE_ONLY = "   \n\t  \n  "


# ==============================================================================
# Test ParseResult
# ==============================================================================

class TestParseResult:
    """Tests for ParseResult dataclass."""

    def test_parse_result_defaults(self):
        """Test ParseResult default values."""
        result = ParseResult(success=True)

        assert result.success is True
        assert result.findings == []
        assert result.errors == []
        assert result.warnings == []
        assert result.metadata == {}
        assert result.raw_output is None
        assert result.parser_name is None

    def test_parse_result_finding_count(self):
        """Test finding_count property."""
        result = ParseResult(success=True)
        assert result.finding_count == 0

        result.findings.append(Finding(
            id="TEST-001",
            title="Test Finding",
            severity=FindingSeverity.HIGH,
            confidence=0.9,
            evidence=Evidence(command="test")
        ))
        assert result.finding_count == 1

    def test_parse_result_has_errors(self):
        """Test has_errors property."""
        result = ParseResult(success=True)
        assert result.has_errors is False

        result.add_error("Test error")
        assert result.has_errors is True

    def test_parse_result_has_warnings(self):
        """Test has_warnings property."""
        result = ParseResult(success=True)
        assert result.has_warnings is False

        result.add_warning("Test warning")
        assert result.has_warnings is True

    def test_parse_result_add_finding(self):
        """Test add_finding method."""
        result = ParseResult(success=True)
        finding = Finding(
            id="TEST-001",
            title="Test",
            severity=FindingSeverity.MEDIUM,
            confidence=0.8,
            evidence=Evidence(command="test")
        )

        result.add_finding(finding)

        assert len(result.findings) == 1
        assert result.findings[0] == finding

    def test_parse_result_add_error(self):
        """Test add_error method."""
        result = ParseResult(success=True)
        result.add_error("Error message")

        assert len(result.errors) == 1
        assert result.errors[0] == "Error message"

    def test_parse_result_add_warning(self):
        """Test add_warning method."""
        result = ParseResult(success=True)
        result.add_warning("Warning message")

        assert len(result.warnings) == 1
        assert result.warnings[0] == "Warning message"

    def test_parse_result_merge(self):
        """Test merge method."""
        result1 = ParseResult(success=True, parser_name="Parser1")
        result1.findings.append(Finding(
            id="TEST-001",
            title="Finding 1",
            severity=FindingSeverity.HIGH,
            confidence=0.9,
            evidence=Evidence(command="test")
        ))
        result1.metadata["key1"] = "value1"

        result2 = ParseResult(success=True, parser_name="Parser2")
        result2.findings.append(Finding(
            id="TEST-002",
            title="Finding 2",
            severity=FindingSeverity.MEDIUM,
            confidence=0.8,
            evidence=Evidence(command="test")
        ))
        result2.add_error("Error from result2")
        result2.add_warning("Warning from result2")
        result2.metadata["key2"] = "value2"

        result1.merge(result2)

        assert len(result1.findings) == 2
        assert len(result1.errors) == 1
        assert len(result1.warnings) == 1
        assert result1.metadata["key1"] == "value1"
        assert result1.metadata["key2"] == "value2"


# ==============================================================================
# Test ParserError and MalformedOutputError
# ==============================================================================

class TestParserError:
    """Tests for ParserError exception."""

    def test_parser_error_basic(self):
        """Test basic ParserError."""
        error = ParserError("Something went wrong")

        assert str(error) == "Something went wrong"
        assert error.message == "Something went wrong"
        assert error.parser_name is None

    def test_parser_error_with_parser_name(self):
        """Test ParserError with parser name."""
        error = ParserError("Parse failed", parser_name="NmapParser")

        assert "[NmapParser]" in str(error)
        assert "Parse failed" in str(error)
        assert error.parser_name == "NmapParser"


class TestMalformedOutputError:
    """Tests for MalformedOutputError exception."""

    def test_malformed_output_error_basic(self):
        """Test basic MalformedOutputError."""
        error = MalformedOutputError("Invalid output")

        assert str(error) == "Invalid output"
        assert error.raw_output is None
        assert error.position is None

    def test_malformed_output_error_with_position(self):
        """Test MalformedOutputError with position."""
        error = MalformedOutputError(
            "Invalid output at position 10",
            parser_name="TestParser",
            raw_output="some output",
            position=10
        )

        assert "[TestParser]" in str(error)
        assert "position 10" in str(error)
        assert error.raw_output == "some output"
        assert error.position == 10


# ==============================================================================
# Test FindingParser Base Class
# ==============================================================================

class ConcreteParser(FindingParser):
    """Concrete implementation of FindingParser for testing."""

    def parse(self, output):
        result = ParseResult(success=True, parser_name=self.name)
        result.raw_output = self._get_raw_content(output)
        return result

    def can_parse(self, output):
        content = self._get_raw_content(output)
        return content is not None and len(content) > 0


class TestFindingParserBase:
    """Tests for FindingParser base class."""

    def test_parser_name_default(self):
        """Test default parser name."""
        parser = ConcreteParser()
        assert parser.name == "ConcreteParser"

    def test_parser_name_custom(self):
        """Test custom parser name."""
        parser = ConcreteParser(name="CustomParser")
        assert parser.name == "CustomParser"

    def test_detect_format_json(self):
        """Test JSON format detection."""
        parser = ConcreteParser()

        assert parser.detect_format('{"key": "value"}') == OutputFormat.JSON
        assert parser.detect_format('[1, 2, 3]') == OutputFormat.JSON

    def test_detect_format_xml(self):
        """Test XML format detection."""
        parser = ConcreteParser()

        assert parser.detect_format('<?xml version="1.0"?><root/>') == OutputFormat.XML
        assert parser.detect_format('<root><child/></root>') == OutputFormat.XML

    def test_detect_format_stdout(self):
        """Test STDOUT format detection for plain text."""
        parser = ConcreteParser()

        assert parser.detect_format("plain text output") == OutputFormat.STDOUT
        assert parser.detect_format("line1\nline2") == OutputFormat.STDOUT

    def test_detect_format_file(self):
        """Test FILE format detection for Path input."""
        parser = ConcreteParser()

        with tempfile.NamedTemporaryFile(mode="w", delete=False) as f:
            f.write("test content")
            path = Path(f.name)

        try:
            assert parser.detect_format(path) == OutputFormat.FILE
        finally:
            path.unlink()

    def test_detect_format_unknown(self):
        """Test UNKNOWN format for None content."""
        parser = ConcreteParser()

        # Create a mock that returns None for _get_raw_content
        assert parser.detect_format(None) == OutputFormat.UNKNOWN

    def test_get_raw_content_from_string(self):
        """Test _get_raw_content from string."""
        parser = ConcreteParser()

        assert parser._get_raw_content("test string") == "test string"

    def test_get_raw_content_from_tool_result(self):
        """Test _get_raw_content from ToolResult."""
        parser = ConcreteParser()
        tool_result = ToolResult(
            tool="test",
            command="test cmd",
            exit_code=0,
            stdout="tool output"
        )

        assert parser._get_raw_content(tool_result) == "tool output"

    def test_get_raw_content_from_path(self):
        """Test _get_raw_content from Path."""
        parser = ConcreteParser()

        with tempfile.NamedTemporaryFile(mode="w", delete=False) as f:
            f.write("file content")
            path = Path(f.name)

        try:
            assert parser._get_raw_content(path) == "file content"
        finally:
            path.unlink()

    def test_get_raw_content_from_invalid_path(self):
        """Test _get_raw_content from non-existent path."""
        parser = ConcreteParser()

        result = parser._get_raw_content(Path("/nonexistent/path/file.txt"))
        assert result is None

    def test_regex_search_with_match(self):
        """Test regex_search with matching pattern."""
        result = FindingParser.regex_search(r"test (\w+)", "test string")
        assert result == ("string",)

    def test_regex_search_with_named_groups(self):
        """Test regex_search with named groups."""
        result = FindingParser.regex_search(
            r"(?P<name>\w+) is (?P<value>\d+)",
            "count is 42"
        )
        assert result == {"name": "count", "value": "42"}

    def test_regex_search_no_match(self):
        """Test regex_search with no match."""
        result = FindingParser.regex_search(r"pattern", "no match here")
        assert result is None

    def test_regex_search_with_group_parameter(self):
        """Test regex_search with specific group."""
        result = FindingParser.regex_search(
            r"test (\w+) and (\w+)",
            "test foo and bar",
            group=1
        )
        assert result == "foo"  # group 1 is the first capture group (\w+)

    def test_regex_findall(self):
        """Test regex_findall method."""
        result = FindingParser.regex_findall(r"\d+", "a1b2c3")
        assert result == ["1", "2", "3"]

    def test_regex_split(self):
        """Test regex_split method."""
        result = FindingParser.regex_split(r"[,;]", "a,b;c")
        assert result == ["a", "b", "c"]

    def test_parse_json_valid(self):
        """Test parse_json with valid JSON."""
        parser = ConcreteParser()
        data, error = parser.parse_json('{"key": "value"}')

        assert data == {"key": "value"}
        assert error is None

    def test_parse_json_invalid(self):
        """Test parse_json with invalid JSON."""
        parser = ConcreteParser()
        data, error = parser.parse_json("{invalid json")

        assert data is None
        assert error is not None
        assert "Failed to parse JSON" in error

    def test_parse_json_strict_mode(self):
        """Test parse_json in strict mode raises error."""
        parser = ConcreteParser()

        with pytest.raises(MalformedOutputError):
            parser.parse_json("{invalid json", strict=True)

    def test_parse_xml_valid(self):
        """Test parse_xml with valid XML."""
        parser = ConcreteParser()
        root, error = parser.parse_xml('<root><child/></root>')

        assert root is not None
        assert root.tag == "root"
        assert error is None

    def test_parse_xml_invalid(self):
        """Test parse_xml with invalid XML."""
        parser = ConcreteParser()
        root, error = parser.parse_xml('<root><unclosed>')

        assert root is None
        assert error is not None
        assert "Failed to parse XML" in error

    def test_parse_xml_strict_mode(self):
        """Test parse_xml in strict mode raises error."""
        parser = ConcreteParser()

        with pytest.raises(MalformedOutputError):
            parser.parse_xml('<root><unclosed>', strict=True)

    def test_create_finding(self):
        """Test create_finding method."""
        parser = ConcreteParser()
        finding = parser.create_finding(
            id="TEST-001",
            title="Test Finding",
            severity=FindingSeverity.HIGH,
            confidence=0.95,
            description="Test description",
            affected_hosts=["192.168.1.1"],
            tags=["test", "unit-test"]
        )

        assert finding.id == "TEST-001"
        assert finding.title == "Test Finding"
        assert finding.severity == FindingSeverity.HIGH
        assert finding.confidence == 0.95
        assert finding.status == FindingStatus.PENDING_REVIEW
        assert "192.168.1.1" in finding.affected_hosts
        assert "test" in finding.tags

    def test_create_finding_string_severity(self):
        """Test create_finding with string severity."""
        parser = ConcreteParser()
        finding = parser.create_finding(
            id="TEST-001",
            title="Test",
            severity="High",
            confidence=0.8,
            evidence=Evidence(command="test")
        )

        assert finding.severity == FindingSeverity.HIGH

    def test_create_finding_confidence_clamping(self):
        """Test create_finding clamps confidence to valid range."""
        parser = ConcreteParser()

        finding_high = parser.create_finding(
            id="TEST-001",
            title="Test",
            severity=FindingSeverity.HIGH,
            confidence=1.5,  # Over 1.0
            evidence=Evidence(command="test")
        )
        assert finding_high.confidence == 1.0

        finding_low = parser.create_finding(
            id="TEST-002",
            title="Test",
            severity=FindingSeverity.HIGH,
            confidence=-0.5,  # Under 0.0
            evidence=Evidence(command="test")
        )
        assert finding_low.confidence == 0.0

    def test_create_evidence(self):
        """Test create_evidence method."""
        parser = ConcreteParser()
        evidence = parser.create_evidence(
            command="test command",
            raw_output="test output"
        )

        assert evidence.command == "test command"
        assert evidence.raw_output == "test output"

    def test_get_lines(self):
        """Test get_lines static method."""
        text = "line1\nline2\n\nline3\n"

        lines_with_empty = FindingParser.get_lines(text, skip_empty=False)
        assert len(lines_with_empty) == 4  # line1, line2, empty line, line3 (trailing empty stripped)

        lines_no_empty = FindingParser.get_lines(text, skip_empty=True)
        assert len(lines_no_empty) == 3  # line1, line2, line3

    def test_strip_ansi(self):
        """Test strip_ansi static method."""
        text_with_ansi = "\x1b[31mRed Text\x1b[0m Normal Text"
        result = FindingParser.strip_ansi(text_with_ansi)

        assert "\x1b[" not in result
        assert "Red Text" in result
        assert "Normal Text" in result

    def test_normalize_whitespace(self):
        """Test normalize_whitespace static method."""
        text = "  multiple   spaces   and\nnewlines\ttabs  "
        result = FindingParser.normalize_whitespace(text)

        assert result == "multiple spaces and newlines tabs"

    def test_extract_ips(self):
        """Test extract_ips static method."""
        text = "Found hosts: 192.168.1.1, 10.0.0.1, and 172.16.0.1"
        ips = FindingParser.extract_ips(text)

        assert len(ips) == 3
        assert "192.168.1.1" in ips
        assert "10.0.0.1" in ips
        assert "172.16.0.1" in ips

    def test_extract_ports(self):
        """Test extract_ports static method."""
        text = "Open ports: 22, 80, 443, and port 8080"
        ports = FindingParser.extract_ports(text)

        assert 22 in ports
        assert 80 in ports
        assert 443 in ports
        assert 8080 in ports

    def test_parse_severity(self):
        """Test parse_severity static method."""
        assert FindingParser.parse_severity("critical issue") == FindingSeverity.CRITICAL
        assert FindingParser.parse_severity("high risk") == FindingSeverity.HIGH
        assert FindingParser.parse_severity("medium severity") == FindingSeverity.MEDIUM
        assert FindingParser.parse_severity("low priority") == FindingSeverity.LOW
        assert FindingParser.parse_severity("informational note") == FindingSeverity.INFO
        assert FindingParser.parse_severity("no severity keyword") is None

    def test_handle_parse_error(self):
        """Test handle_parse_error method."""
        parser = ConcreteParser()
        error = ValueError("Test error")

        result = parser.handle_parse_error(error, "test output")

        assert result.success is False
        assert len(result.errors) == 1
        assert "ValueError" in result.errors[0]
        assert result.raw_output == "test output"

    def test_handle_parse_error_with_existing_result(self):
        """Test handle_parse_error with existing result."""
        parser = ConcreteParser()
        error = ValueError("Test error")
        existing_result = ParseResult(success=True)
        existing_result.add_warning("Existing warning")

        result = parser.handle_parse_error(error, "output", existing_result)

        assert result.success is False
        assert len(result.warnings) == 1
        assert len(result.errors) == 1


# ==============================================================================
# Test NmapParser
# ==============================================================================

class TestNmapParser:
    """Tests for NmapParser."""

    def test_nmap_parser_creation(self):
        """Test creating NmapParser."""
        parser = NmapParser()
        assert parser.name == "NmapParser"

    def test_nmap_parser_custom_name(self):
        """Test NmapParser with custom name."""
        parser = NmapParser(name="CustomNmap")
        assert parser.name == "CustomNmap"

    def test_can_parse_valid_xml(self):
        """Test can_parse with valid nmap XML."""
        parser = NmapParser()
        assert parser.can_parse(SAMPLE_NMAP_XML) is True

    def test_can_parse_invalid_output(self):
        """Test can_parse with invalid output."""
        parser = NmapParser()
        assert parser.can_parse("not nmap output") is False
        assert parser.can_parse(EMPTY_OUTPUT) is False

    def test_parse_returns_parse_result(self):
        """Test parse returns ParseResult."""
        parser = NmapParser()
        result = parser.parse(SAMPLE_NMAP_XML)

        assert isinstance(result, ParseResult)
        assert result.parser_name == "NmapParser"

    def test_parse_extracts_open_ports(self):
        """Test parse extracts open ports."""
        parser = NmapParser()
        result = parser.parse(SAMPLE_NMAP_XML)

        assert result.success is True
        assert result.finding_count == 2  # 22 and 80 are open, 443 is closed

    def test_parse_from_tool_result(self):
        """Test parsing from ToolResult object."""
        parser = NmapParser()
        tool_result = ToolResult(
            tool="nmap",
            command="nmap -sV 192.168.1.1",
            exit_code=0,
            stdout=SAMPLE_NMAP_XML
        )

        result = parser.parse(tool_result)
        assert result.success is True

    def test_parse_from_path(self):
        """Test parsing from file path."""
        parser = NmapParser()

        with tempfile.NamedTemporaryFile(mode="w", suffix=".xml", delete=False) as f:
            f.write(SAMPLE_NMAP_XML)
            path = Path(f.name)

        try:
            result = parser.parse(path)
            assert result.success is True
        finally:
            path.unlink()

    def test_parse_empty_output(self):
        """Test parsing empty output."""
        parser = NmapParser()
        result = parser.parse(EMPTY_OUTPUT)

        assert result.success is False
        assert result.has_errors is True

    def test_parse_invalid_xml(self):
        """Test parsing invalid XML."""
        parser = NmapParser()
        result = parser.parse(INVALID_XML)

        assert result.success is False
        assert result.has_errors is True

    def test_extract_cves(self):
        """Test CVE extraction."""
        parser = NmapParser()

        text = "Found CVE-2024-1234 and CVE-2023-5678 in output"
        cves = parser._extract_cves(text)

        assert len(cves) == 2
        assert "CVE-2024-1234" in cves
        assert "CVE-2023-5678" in cves

    def test_assess_port_severity(self):
        """Test port severity assessment."""
        parser = NmapParser()

        # High risk ports
        assert parser._assess_port_severity(21, "ftp", "") == FindingSeverity.HIGH
        assert parser._assess_port_severity(23, "telnet", "") == FindingSeverity.HIGH
        assert parser._assess_port_severity(445, "microsoft-ds", "") == FindingSeverity.HIGH

        # Medium risk ports
        assert parser._assess_port_severity(22, "ssh", "") == FindingSeverity.MEDIUM
        assert parser._assess_port_severity(3306, "mysql", "") == FindingSeverity.MEDIUM

        # Low risk ports
        assert parser._assess_port_severity(80, "http", "") == FindingSeverity.LOW
        assert parser._assess_port_severity(443, "https", "") == FindingSeverity.LOW


# ==============================================================================
# Test CrackmapexecParser
# ==============================================================================

class TestCrackmapexecParser:
    """Tests for CrackmapexecParser."""

    def test_parser_creation(self):
        """Test creating CrackmapexecParser."""
        parser = CrackmapexecParser()
        assert parser.name == "CrackmapexecParser"

    def test_can_parse_valid_output(self):
        """Test can_parse with valid CME output."""
        parser = CrackmapexecParser()
        assert parser.can_parse(SAMPLE_CME_OUTPUT) is True

    def test_can_parse_invalid_output(self):
        """Test can_parse with invalid output."""
        parser = CrackmapexecParser()
        assert parser.can_parse("not cme output") is False
        assert parser.can_parse(EMPTY_OUTPUT) is False

    def test_parse_returns_parse_result(self):
        """Test parse returns ParseResult."""
        parser = CrackmapexecParser()
        result = parser.parse(SAMPLE_CME_OUTPUT)

        assert isinstance(result, ParseResult)
        assert result.parser_name == "CrackmapexecParser"

    def test_parse_extracts_hosts(self):
        """Test parse extracts host information."""
        parser = CrackmapexecParser()
        result = parser.parse(SAMPLE_CME_OUTPUT)

        hosts = result.metadata.get("hosts", [])
        assert len(hosts) == 2  # DC01 and FILESRV

    def test_parse_signing_status(self):
        """Test SMB signing status detection."""
        parser = CrackmapexecParser()
        result = parser.parse(SAMPLE_CME_OUTPUT)

        hosts = result.metadata.get("hosts", [])

        dc01 = next((h for h in hosts if h.ip == "192.168.1.10"), None)
        assert dc01 is not None
        assert dc01.signing_enabled is False
        assert dc01.signing_required is False

    def test_parse_null_session(self):
        """Test null session detection."""
        parser = CrackmapexecParser()
        result = parser.parse(SAMPLE_CME_OUTPUT)

        hosts = result.metadata.get("hosts", [])

        filesrv = next((h for h in hosts if h.ip == "192.168.1.20"), None)
        assert filesrv is not None
        assert filesrv.null_session is True

    def test_parse_creates_findings(self):
        """Test that findings are created."""
        parser = CrackmapexecParser()
        result = parser.parse(SAMPLE_CME_OUTPUT)

        assert result.finding_count > 0

        # Should have signing finding
        signing_findings = [f for f in result.findings if "signing" in f.title.lower()]
        assert len(signing_findings) >= 1

    def test_parse_empty_output(self):
        """Test parsing empty output."""
        parser = CrackmapexecParser()
        result = parser.parse(EMPTY_OUTPUT)

        assert result.success is True
        assert result.has_warnings is True
        assert "No SMB hosts" in result.warnings[0]


class TestSMBHostInfo:
    """Tests for SMBHostInfo dataclass."""

    def test_smb_host_info_defaults(self):
        """Test SMBHostInfo default values."""
        host = SMBHostInfo()

        assert host.ip == ""
        assert host.port == 445
        assert host.hostname == ""
        assert host.os == ""
        assert host.domain == ""
        assert host.signing_enabled is False
        assert host.signing_required is False
        assert host.null_session is False
        assert host.guest_session is False
        assert host.authenticated is False
        assert host.credentials == ""

    def test_smb_host_info_to_dict(self):
        """Test SMBHostInfo.to_dict()."""
        host = SMBHostInfo(
            ip="192.168.1.10",
            hostname="TESTHOST",
            signing_enabled=True
        )
        d = host.to_dict()

        assert d["ip"] == "192.168.1.10"
        assert d["hostname"] == "TESTHOST"
        assert d["signing_enabled"] is True


# ==============================================================================
# Test FfufParser
# ==============================================================================

class TestFfufParser:
    """Tests for FfufParser."""

    def test_parser_creation(self):
        """Test creating FfufParser."""
        parser = FfufParser()
        assert parser.name == "FfufParser"

    def test_can_parse_valid_json(self):
        """Test can_parse with valid ffuf JSON."""
        parser = FfufParser()
        assert parser.can_parse(SAMPLE_FFUF_JSON) is True

    def test_can_parse_invalid_output(self):
        """Test can_parse with invalid output."""
        parser = FfufParser()
        assert parser.can_parse("not ffuf output") is False
        assert parser.can_parse(EMPTY_OUTPUT) is False
        assert parser.can_parse(INVALID_JSON) is False

    def test_parse_returns_parse_result(self):
        """Test parse returns ParseResult."""
        parser = FfufParser()
        result = parser.parse(SAMPLE_FFUF_JSON)

        assert isinstance(result, ParseResult)
        assert result.parser_name == "FfufParser"

    def test_parse_extracts_paths(self):
        """Test parse extracts discovered paths."""
        parser = FfufParser()
        result = parser.parse(SAMPLE_FFUF_JSON)

        paths = result.metadata.get("discovered_paths", [])
        assert len(paths) == 2

    def test_parse_creates_findings(self):
        """Test that findings are created for interesting paths."""
        parser = FfufParser()
        result = parser.parse(SAMPLE_FFUF_JSON)

        # admin and backup are interesting paths
        assert result.finding_count >= 1

    def test_parse_empty_results(self):
        """Test parsing with no results."""
        parser = FfufParser()
        result = parser.parse(json.dumps({"results": []}))

        assert result.success is True
        assert result.has_warnings is True

    def test_parse_from_tool_result(self):
        """Test parsing from ToolResult."""
        parser = FfufParser()
        tool_result = ToolResult(
            tool="ffuf",
            command="ffuf -u http://example.com/FUZZ",
            exit_code=0,
            stdout=SAMPLE_FFUF_JSON
        )

        result = parser.parse(tool_result)
        assert result.success is True

    def test_parse_invalid_json(self):
        """Test parsing invalid JSON."""
        parser = FfufParser()
        result = parser.parse(INVALID_JSON)

        assert result.success is False
        assert result.has_errors is True

    def test_assess_status_severity(self):
        """Test status code severity assessment."""
        parser = FfufParser()

        assert parser._assess_status_severity(200) == FindingSeverity.LOW
        assert parser._assess_status_severity(401) == FindingSeverity.INFO
        assert parser._assess_status_severity(403) == FindingSeverity.INFO
        assert parser._assess_status_severity(500) == FindingSeverity.MEDIUM

    def test_get_interesting_path_info(self):
        """Test interesting path detection."""
        parser = FfufParser()

        # Admin panel
        info = parser._get_interesting_path_info("/admin")
        assert info is not None
        assert info[0] == "admin-panel"

        # Backup
        info = parser._get_interesting_path_info("/backup")
        assert info is not None
        assert info[0] == "backup"

        # .git
        info = parser._get_interesting_path_info("/.git")
        assert info is not None
        assert info[0] == "sensitive-file"

        # Non-interesting path
        info = parser._get_interesting_path_info("/images")
        assert info is None


class TestFfufResult:
    """Tests for FfufResult dataclass."""

    def test_ffuf_result_defaults(self):
        """Test FfufResult default values."""
        result = FfufResult()

        assert result.url == ""
        assert result.status == 0
        assert result.length == 0
        assert result.words == 0
        assert result.lines == 0
        assert result.content_type == ""
        assert result.redirect_location == ""
        assert result.duration == 0.0

    def test_ffuf_result_path_property(self):
        """Test FfufResult path property."""
        result = FfufResult(url="http://example.com/admin/login")

        assert result.path == "/admin/login"

    def test_ffuf_result_host_property(self):
        """Test FfufResult host property."""
        result = FfufResult(url="http://example.com:8080/path")

        assert result.host == "example.com:8080"

    def test_ffuf_result_to_dict(self):
        """Test FfufResult.to_dict()."""
        result = FfufResult(
            url="http://example.com/admin",
            status=403,
            length=512
        )
        d = result.to_dict()

        assert d["url"] == "http://example.com/admin"
        assert d["status"] == 403
        assert d["length"] == 512


# ==============================================================================
# Edge Cases and Error Handling Tests
# ==============================================================================

class TestEdgeCases:
    """Tests for edge cases and error handling."""

    def test_nmap_parser_host_without_address(self):
        """Test nmap parser handles host without address."""
        parser = NmapParser()
        xml = """<?xml version="1.0"?>
        <nmaprun scanner="nmap" version="7.94">
        <host>
            <ports>
                <port protocol="tcp" portid="22">
                    <state state="open"/>
                </port>
            </ports>
        </host>
        </nmaprun>
        """
        result = parser.parse(xml)

        assert result.success is True
        assert result.has_warnings is True

    def test_nmap_parser_no_open_ports(self):
        """Test nmap parser with no open ports."""
        parser = NmapParser()
        xml = """<?xml version="1.0"?>
        <nmaprun scanner="nmap" version="7.94">
        <host>
            <address addr="192.168.1.1" addrtype="ipv4"/>
            <ports>
                <port protocol="tcp" portid="22">
                    <state state="closed"/>
                </port>
            </ports>
        </host>
        </nmaprun>
        """
        result = parser.parse(xml)

        assert result.success is True
        assert result.finding_count == 0
        assert result.has_warnings is True

    def test_crackmapexec_parser_with_ansi_codes(self):
        """Test crackmapexec parser strips ANSI codes."""
        parser = CrackmapexecParser()
        # Simulated output with ANSI color codes
        output = "\x1b[31mSMB    192.168.1.10    445    HOST    [+] Test\x1b[0m"

        result = parser.parse(output)

        assert result.success is True

    def test_ffuf_parser_direct_list_format(self):
        """Test ffuf parser with direct list format."""
        parser = FfufParser()
        # ffuf can output a direct list instead of {"results": [...]}
        direct_list = json.dumps([
            {
                "url": "http://example.com/test",
                "status": 200,
                "length": 100,
                "words": 10,
                "lines": 5
            }
        ])

        result = parser.parse(direct_list)

        assert result.success is True
        assert result.metadata.get("total_paths") == 1

    def test_parser_with_whitespace_only_input(self):
        """Test parsers with whitespace-only input."""
        nmap_parser = NmapParser()
        cme_parser = CrackmapexecParser()
        ffuf_parser = FfufParser()

        assert nmap_parser.can_parse(WHITESPACE_ONLY) is False
        assert cme_parser.can_parse(WHITESPACE_ONLY) is False
        assert ffuf_parser.can_parse(WHITESPACE_ONLY) is False

    def test_parser_with_none_content(self):
        """Test parsers handle None content gracefully."""
        nmap_parser = NmapParser()
        cme_parser = CrackmapexecParser()
        ffuf_parser = FfufParser()

        # Create a broken Path object that will return None
        class BrokenPath:
            pass

        # None should be handled gracefully
        assert nmap_parser.can_parse(None) is False
        assert cme_parser.can_parse(None) is False
        assert ffuf_parser.can_parse(None) is False

    def test_finding_id_uniqueness_nmap(self):
        """Test that nmap finding IDs are unique."""
        parser = NmapParser()
        multi_host_xml = """<?xml version="1.0"?>
        <nmaprun scanner="nmap" version="7.94">
        <host>
            <address addr="192.168.1.1" addrtype="ipv4"/>
            <ports>
                <port protocol="tcp" portid="22"><state state="open"/><service name="ssh"/></port>
                <port protocol="tcp" portid="80"><state state="open"/><service name="http"/></port>
                <port protocol="tcp" portid="443"><state state="open"/><service name="https"/></port>
            </ports>
        </host>
        </nmaprun>
        """
        result = parser.parse(multi_host_xml)

        ids = [f.id for f in result.findings]
        assert len(ids) == len(set(ids))

    def test_finding_id_uniqueness_crackmapexec(self):
        """Test that crackmapexec finding IDs are unique."""
        parser = CrackmapexecParser()
        output = """
SMB    192.168.1.10    445    HOST1    [-] Signing not required
SMB    192.168.1.20    445    HOST2    [-] Signing not required
SMB    192.168.1.30    445    HOST3    [+] Null session capable
"""
        result = parser.parse(output)

        ids = [f.id for f in result.findings]
        assert len(ids) == len(set(ids))

    def test_finding_id_uniqueness_ffuf(self):
        """Test that ffuf finding IDs are unique."""
        parser = FfufParser()
        output = json.dumps({
            "results": [
                {"url": "http://example.com/admin", "status": 403, "length": 100},
                {"url": "http://example.com/backup", "status": 200, "length": 200},
                {"url": "http://example.com/config", "status": 200, "length": 300},
            ]
        })
        result = parser.parse(output)

        ids = [f.id for f in result.findings]
        assert len(ids) == len(set(ids))

    def test_parse_result_with_large_output(self):
        """Test parser handles large output."""
        parser = NmapParser()

        # Create a large XML output
        hosts = []
        for i in range(100):
            hosts.append(f"""<host>
                <address addr="192.168.1.{i}" addrtype="ipv4"/>
                <ports>
                    <port protocol="tcp" portid="22"><state state="open"/><service name="ssh"/></port>
                </ports>
            </host>""")

        large_xml = f"""<?xml version="1.0"?>
        <nmaprun scanner="nmap" version="7.94">
        {''.join(hosts)}
        </nmaprun>
        """

        result = parser.parse(large_xml)

        assert result.success is True
        assert result.finding_count == 100


# ==============================================================================
# Integration Tests
# ==============================================================================

class TestParserIntegration:
    """Integration tests for the parser module."""

    def test_nmap_full_workflow(self):
        """Test complete nmap parsing workflow."""
        parser = NmapParser()

        # Can parse
        assert parser.can_parse(SAMPLE_NMAP_XML) is True

        # Parse
        result = parser.parse(SAMPLE_NMAP_XML)

        # Verify result
        assert result.success is True
        assert result.parser_name == "NmapParser"
        assert result.finding_count > 0

        # Verify findings have required fields
        for finding in result.findings:
            assert finding.id.startswith("NMAP-")
            assert finding.title
            assert finding.severity
            assert finding.confidence >= 0.0
            assert finding.confidence <= 1.0
            assert finding.evidence is not None

    def test_crackmapexec_full_workflow(self):
        """Test complete crackmapexec parsing workflow."""
        parser = CrackmapexecParser()

        # Can parse
        assert parser.can_parse(SAMPLE_CME_OUTPUT) is True

        # Parse
        result = parser.parse(SAMPLE_CME_OUTPUT)

        # Verify result
        assert result.success is True
        assert result.parser_name == "CrackmapexecParser"
        assert result.finding_count > 0

        # Verify hosts extracted
        hosts = result.metadata.get("hosts", [])
        assert len(hosts) > 0

        # Verify findings have required fields
        for finding in result.findings:
            assert finding.id.startswith("CME-")
            assert finding.title
            assert finding.severity

    def test_ffuf_full_workflow(self):
        """Test complete ffuf parsing workflow."""
        parser = FfufParser()

        # Can parse
        assert parser.can_parse(SAMPLE_FFUF_JSON) is True

        # Parse
        result = parser.parse(SAMPLE_FFUF_JSON)

        # Verify result
        assert result.success is True
        assert result.parser_name == "FfufParser"

        # Verify paths extracted
        paths = result.metadata.get("discovered_paths", [])
        assert len(paths) > 0

        # Verify findings have required fields
        for finding in result.findings:
            assert finding.id.startswith("FFUF-")
            assert finding.title
            assert finding.severity

    def test_parser_selection_by_format(self):
        """Test selecting appropriate parser based on output format."""
        parsers = [NmapParser(), CrackmapexecParser(), FfufParser()]

        # Test nmap format
        nmap_parser = next((p for p in parsers if p.can_parse(SAMPLE_NMAP_XML)), None)
        assert nmap_parser is not None
        assert isinstance(nmap_parser, NmapParser)

        # Test crackmapexec format
        cme_parser = next((p for p in parsers if p.can_parse(SAMPLE_CME_OUTPUT)), None)
        assert cme_parser is not None
        assert isinstance(cme_parser, CrackmapexecParser)

        # Test ffuf format
        ffuf_parser = next((p for p in parsers if p.can_parse(SAMPLE_FFUF_JSON)), None)
        assert ffuf_parser is not None
        assert isinstance(ffuf_parser, FfufParser)
