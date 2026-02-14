"""
Tests for the FindingParser base class.

This module tests the abstract base class for tool output parsers,
including common parsing utilities, error handling, and output format detection.
"""

import json
import tempfile
from datetime import datetime
from pathlib import Path
from unittest.mock import patch

import pytest

from pentest_workflow.models import (
    Evidence,
    Finding,
    FindingSeverity,
    FindingStatus,
    ToolResult,
)
from pentest_workflow.parsers.base import (
    FindingParser,
    MalformedOutputError,
    OutputFormat,
    ParseResult,
    ParserError,
)


class ConcreteParser(FindingParser):
    """Concrete implementation of FindingParser for testing."""

    def parse(self, output):
        """Simple parse implementation for testing."""
        content = self._get_raw_content(output)
        if content is None:
            return ParseResult(success=False, parser_name=self.name)

        result = ParseResult(success=True, parser_name=self.name, raw_output=content)

        # Extract IPs as mock findings
        ips = self.extract_ips(content)
        for i, ip in enumerate(ips):
            finding = self.create_finding(
                id=f"FIND-{i+1:03d}",
                title=f"Host discovered: {ip}",
                severity=FindingSeverity.INFO,
                confidence=0.9,
                affected_hosts=[ip],
                evidence=self.create_evidence(command="test", raw_output=content),
            )
            result.add_finding(finding)

        return result

    def can_parse(self, output):
        """Check if output contains IP addresses."""
        content = self._get_raw_content(output)
        if content is None:
            return False
        return len(self.extract_ips(content)) > 0


class TestParseResult:
    """Tests for the ParseResult dataclass."""

    def test_parse_result_creation(self):
        """Test creating a ParseResult."""
        result = ParseResult(success=True)
        assert result.success is True
        assert result.findings == []
        assert result.errors == []
        assert result.warnings == []
        assert result.metadata == {}

    def test_parse_result_add_finding(self):
        """Test adding findings to ParseResult."""
        result = ParseResult(success=True)
        finding = Finding(
            id="FIND-001",
            title="Test Finding",
            severity=FindingSeverity.HIGH,
            confidence=0.9,
            evidence=Evidence(command="test"),
        )
        result.add_finding(finding)
        assert len(result.findings) == 1
        assert result.finding_count == 1

    def test_parse_result_add_error(self):
        """Test adding errors to ParseResult."""
        result = ParseResult(success=True)
        result.add_error("Test error")
        assert len(result.errors) == 1
        assert result.has_errors is True

    def test_parse_result_add_warning(self):
        """Test adding warnings to ParseResult."""
        result = ParseResult(success=True)
        result.add_warning("Test warning")
        assert len(result.warnings) == 1
        assert result.has_warnings is True

    def test_parse_result_merge(self):
        """Test merging two ParseResults."""
        result1 = ParseResult(success=True)
        result1.add_finding(
            Finding(
                id="FIND-001",
                title="Finding 1",
                severity=FindingSeverity.HIGH,
                confidence=0.9,
                evidence=Evidence(command="test"),
            )
        )
        result1.add_warning("Warning 1")
        result1.metadata["key1"] = "value1"

        result2 = ParseResult(success=True)
        result2.add_finding(
            Finding(
                id="FIND-002",
                title="Finding 2",
                severity=FindingSeverity.MEDIUM,
                confidence=0.8,
                evidence=Evidence(command="test"),
            )
        )
        result2.add_error("Error 1")
        result2.metadata["key2"] = "value2"

        result1.merge(result2)

        assert len(result1.findings) == 2
        assert len(result1.warnings) == 1
        assert len(result1.errors) == 1
        assert result1.metadata["key1"] == "value1"
        assert result1.metadata["key2"] == "value2"

    def test_parse_result_has_errors_false(self):
        """Test has_errors returns False when no errors."""
        result = ParseResult(success=True)
        assert result.has_errors is False

    def test_parse_result_has_warnings_false(self):
        """Test has_warnings returns False when no warnings."""
        result = ParseResult(success=True)
        assert result.has_warnings is False


class TestParserError:
    """Tests for ParserError exception."""

    def test_parser_error_basic(self):
        """Test basic ParserError creation."""
        error = ParserError("Test error")
        assert str(error) == "Test error"
        assert error.message == "Test error"
        assert error.parser_name is None

    def test_parser_error_with_parser_name(self):
        """Test ParserError with parser name."""
        error = ParserError("Test error", parser_name="TestParser")
        assert "[TestParser]" in str(error)
        assert "Test error" in str(error)
        assert error.parser_name == "TestParser"


class TestMalformedOutputError:
    """Tests for MalformedOutputError exception."""

    def test_malformed_output_error_basic(self):
        """Test basic MalformedOutputError creation."""
        error = MalformedOutputError("Malformed output")
        assert "Malformed output" in str(error)
        assert error.raw_output is None
        assert error.position is None

    def test_malformed_output_error_with_position(self):
        """Test MalformedOutputError with position info."""
        error = MalformedOutputError(
            "Malformed output",
            parser_name="TestParser",
            position=42,
        )
        assert "[TestParser]" in str(error)
        assert "position 42" in str(error)

    def test_malformed_output_error_with_raw_output(self):
        """Test MalformedOutputError with raw output."""
        error = MalformedOutputError(
            "Malformed output",
            raw_output="bad data",
        )
        assert error.raw_output == "bad data"


class TestOutputFormat:
    """Tests for the OutputFormat enum."""

    def test_output_format_values(self):
        """Test OutputFormat enum values."""
        assert OutputFormat.STDOUT.value == "stdout"
        assert OutputFormat.JSON.value == "json"
        assert OutputFormat.XML.value == "xml"
        assert OutputFormat.FILE.value == "file"
        assert OutputFormat.UNKNOWN.value == "unknown"


class TestFindingParser:
    """Tests for the FindingParser base class."""

    @pytest.fixture
    def parser(self):
        """Create a concrete parser for testing."""
        return ConcreteParser(name="TestParser")

    def test_parser_creation(self, parser):
        """Test parser creation."""
        assert parser.name == "TestParser"

    def test_parser_default_name(self):
        """Test parser default name from class."""
        parser = ConcreteParser()
        assert parser.name == "ConcreteParser"

    # ==================== Format Detection Tests ====================

    def test_detect_format_stdout(self, parser):
        """Test detecting stdout format."""
        text = "This is plain text output"
        assert parser.detect_format(text) == OutputFormat.STDOUT

    def test_detect_format_json_object(self, parser):
        """Test detecting JSON object format."""
        text = '{"key": "value"}'
        assert parser.detect_format(text) == OutputFormat.JSON

    def test_detect_format_json_array(self, parser):
        """Test detecting JSON array format."""
        text = '[{"key": "value"}]'
        assert parser.detect_format(text) == OutputFormat.JSON

    def test_detect_format_xml(self, parser):
        """Test detecting XML format."""
        text = "<root><element>value</element></root>"
        assert parser.detect_format(text) == OutputFormat.XML

    def test_detect_format_file(self, parser):
        """Test detecting file format."""
        with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False) as f:
            f.write("test content")
            f.flush()
            path = Path(f.name)

        try:
            assert parser.detect_format(path) == OutputFormat.FILE
        finally:
            path.unlink()

    def test_detect_format_invalid_json(self, parser):
        """Test that invalid JSON returns stdout."""
        text = '{"key": invalid}'
        assert parser.detect_format(text) == OutputFormat.STDOUT

    def test_detect_format_invalid_xml(self, parser):
        """Test that invalid XML returns stdout."""
        text = "<root><unclosed>"
        assert parser.detect_format(text) == OutputFormat.STDOUT

    # ==================== Raw Content Extraction Tests ====================

    def test_get_raw_content_from_string(self, parser):
        """Test extracting content from string."""
        text = "raw text"
        assert parser._get_raw_content(text) == "raw text"

    def test_get_raw_content_from_tool_result(self, parser):
        """Test extracting content from ToolResult."""
        result = ToolResult(
            tool="test",
            command="test --cmd",
            exit_code=0,
            stdout="tool output",
            stderr="",
        )
        assert parser._get_raw_content(result) == "tool output"

    def test_get_raw_content_from_file(self, parser):
        """Test extracting content from file."""
        with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False) as f:
            f.write("file content")
            f.flush()
            path = Path(f.name)

        try:
            assert parser._get_raw_content(path) == "file content"
        finally:
            path.unlink()

    # ==================== JSON Parsing Tests ====================

    def test_parse_json_valid(self, parser):
        """Test parsing valid JSON."""
        content = '{"key": "value", "number": 42}'
        data, error = parser.parse_json(content)
        assert error is None
        assert data == {"key": "value", "number": 42}

    def test_parse_json_valid_array(self, parser):
        """Test parsing valid JSON array."""
        content = '[1, 2, 3]'
        data, error = parser.parse_json(content)
        assert error is None
        assert data == [1, 2, 3]

    def test_parse_json_invalid(self, parser):
        """Test parsing invalid JSON."""
        content = '{"key": invalid}'
        data, error = parser.parse_json(content)
        assert data is None
        assert error is not None
        assert "Failed to parse JSON" in error

    def test_parse_json_invalid_strict(self, parser):
        """Test parsing invalid JSON in strict mode raises error."""
        content = '{"key": invalid}'
        with pytest.raises(MalformedOutputError) as exc_info:
            parser.parse_json(content, strict=True)
        assert "Failed to parse JSON" in str(exc_info.value)

    # ==================== XML Parsing Tests ====================

    def test_parse_xml_valid(self, parser):
        """Test parsing valid XML."""
        content = '<root><item>value</item></root>'
        root, error = parser.parse_xml(content)
        assert error is None
        assert root.tag == "root"
        assert root.find("item").text == "value"

    def test_parse_xml_invalid(self, parser):
        """Test parsing invalid XML."""
        content = "<root><unclosed>"
        root, error = parser.parse_xml(content)
        assert root is None
        assert error is not None
        assert "Failed to parse XML" in error

    def test_parse_xml_invalid_strict(self, parser):
        """Test parsing invalid XML in strict mode raises error."""
        content = "<root><unclosed>"
        with pytest.raises(MalformedOutputError) as exc_info:
            parser.parse_xml(content, strict=True)
        assert "Failed to parse XML" in str(exc_info.value)

    # ==================== Regex Utilities Tests ====================

    def test_regex_search_match(self, parser):
        """Test regex search with match."""
        text = "Host: 192.168.1.1"
        result = parser.regex_search(r"Host:\s*(\S+)", text)
        assert result == ("192.168.1.1",)

    def test_regex_search_no_match(self, parser):
        """Test regex search with no match."""
        text = "No host here"
        result = parser.regex_search(r"Host:\s*(\S+)", text)
        assert result is None

    def test_regex_search_named_groups(self, parser):
        """Test regex search with named groups."""
        text = "Host: 192.168.1.1 Port: 80"
        result = parser.regex_search(r"Host:\s*(?P<host>\S+)\s+Port:\s*(?P<port>\d+)", text)
        assert result == {"host": "192.168.1.1", "port": "80"}

    def test_regex_search_specific_group(self, parser):
        """Test regex search returning specific group."""
        text = "Host: 192.168.1.1"
        result = parser.regex_search(r"Host:\s*(\S+)", text, group=1)
        assert result == "192.168.1.1"

    def test_regex_findall(self, parser):
        """Test regex findall."""
        text = "IPs: 192.168.1.1, 10.0.0.1, 172.16.0.1"
        pattern = r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b"
        result = parser.regex_findall(pattern, text)
        assert len(result) == 3
        assert "192.168.1.1" in result

    def test_regex_split(self, parser):
        """Test regex split."""
        text = "line1\nline2\nline3"
        result = parser.regex_split(r"\n", text)
        assert result == ["line1", "line2", "line3"]

    def test_regex_search_full_match(self, parser):
        """Test regex search returning full match when no groups."""
        text = "simple text"
        result = parser.regex_search(r"simple", text)
        assert result == "simple"

    # ==================== Finding Creation Tests ====================

    def test_create_finding_basic(self, parser):
        """Test creating a basic finding."""
        finding = parser.create_finding(
            id="FIND-001",
            title="Test Finding",
            severity=FindingSeverity.HIGH,
            confidence=0.9,
        )
        assert finding.id == "FIND-001"
        assert finding.title == "Test Finding"
        assert finding.severity == FindingSeverity.HIGH
        assert finding.confidence == 0.9
        assert finding.status == FindingStatus.PENDING_REVIEW

    def test_create_finding_with_string_severity(self, parser):
        """Test creating finding with string severity."""
        finding = parser.create_finding(
            id="FIND-001",
            title="Test",
            severity="Critical",
            confidence=0.9,
        )
        assert finding.severity == FindingSeverity.CRITICAL

    def test_create_finding_with_all_fields(self, parser):
        """Test creating finding with all fields."""
        finding = parser.create_finding(
            id="FIND-001",
            title="Test Finding",
            severity=FindingSeverity.HIGH,
            confidence=0.9,
            description="Detailed description",
            affected_hosts=["192.168.1.1"],
            tags=["network", "scan"],
            references=["CVE-2024-1234"],
        )
        assert finding.description == "Detailed description"
        assert finding.affected_hosts == ["192.168.1.1"]
        assert finding.tags == ["network", "scan"]
        assert finding.references == ["CVE-2024-1234"]

    def test_create_finding_confidence_clamped(self, parser):
        """Test that confidence is clamped to valid range."""
        finding = parser.create_finding(
            id="FIND-001",
            title="Test",
            severity=FindingSeverity.INFO,
            confidence=1.5,  # Too high
        )
        assert finding.confidence == 1.0

        finding = parser.create_finding(
            id="FIND-002",
            title="Test",
            severity=FindingSeverity.INFO,
            confidence=-0.5,  # Too low
        )
        assert finding.confidence == 0.0

    def test_create_evidence(self, parser):
        """Test creating evidence."""
        evidence = parser.create_evidence(
            command="nmap -sV target",
            raw_output="output",
            terminal_output="/path/to/output.txt",
            sha256="a" * 64,  # Valid 64-character SHA256 hash
        )
        assert evidence.command == "nmap -sV target"
        assert evidence.raw_output == "output"
        assert evidence.terminal_output == "/path/to/output.txt"
        assert evidence.sha256 == "a" * 64

    # ==================== Line Processing Tests ====================

    def test_get_lines(self, parser):
        """Test getting lines from text."""
        text = "line1\nline2\n\nline3"
        lines = parser.get_lines(text)
        assert lines == ["line1", "line2", "line3"]

    def test_get_lines_include_empty(self, parser):
        """Test getting lines including empty."""
        text = "line1\nline2\n\nline3"
        lines = parser.get_lines(text, skip_empty=False)
        assert lines == ["line1", "line2", "", "line3"]

    def test_strip_ansi(self, parser):
        """Test stripping ANSI codes."""
        text = "\x1b[32mGreen text\x1b[0m"
        result = parser.strip_ansi(text)
        assert result == "Green text"

    def test_normalize_whitespace(self, parser):
        """Test normalizing whitespace."""
        text = "  multiple   spaces  \n  and  newlines  "
        result = parser.normalize_whitespace(text)
        assert result == "multiple spaces and newlines"

    # ==================== IP and Port Extraction Tests ====================

    def test_extract_ips(self, parser):
        """Test extracting IP addresses."""
        text = "Found hosts: 192.168.1.1, 10.0.0.1, and 172.16.0.1"
        ips = parser.extract_ips(text)
        assert len(ips) == 3
        assert "192.168.1.1" in ips
        assert "10.0.0.1" in ips
        assert "172.16.0.1" in ips

    def test_extract_ips_no_match(self, parser):
        """Test extracting IPs when none present."""
        text = "No IP addresses here"
        ips = parser.extract_ips(text)
        assert ips == []

    def test_extract_ports(self, parser):
        """Test extracting port numbers."""
        text = "Open ports: 22, 80, 443"
        ports = parser.extract_ports(text)
        assert ports == [22, 80, 443]

    def test_extract_ports_with_port_keyword(self, parser):
        """Test extracting ports with 'port' keyword."""
        text = "port 8080 and port 3000"
        ports = parser.extract_ports(text)
        assert 8080 in ports
        assert 3000 in ports

    # ==================== Severity Parsing Tests ====================

    def test_parse_severity_critical(self, parser):
        """Test parsing critical severity."""
        assert parser.parse_severity("CRITICAL") == FindingSeverity.CRITICAL
        assert parser.parse_severity("critical vulnerability") == FindingSeverity.CRITICAL

    def test_parse_severity_high(self, parser):
        """Test parsing high severity."""
        assert parser.parse_severity("HIGH") == FindingSeverity.HIGH
        assert parser.parse_severity("high risk") == FindingSeverity.HIGH

    def test_parse_severity_medium(self, parser):
        """Test parsing medium severity."""
        assert parser.parse_severity("MEDIUM") == FindingSeverity.MEDIUM
        assert parser.parse_severity("moderate") == FindingSeverity.MEDIUM

    def test_parse_severity_low(self, parser):
        """Test parsing low severity."""
        assert parser.parse_severity("LOW") == FindingSeverity.LOW
        assert parser.parse_severity("low risk") == FindingSeverity.LOW

    def test_parse_severity_info(self, parser):
        """Test parsing info severity."""
        assert parser.parse_severity("INFO") == FindingSeverity.INFO
        assert parser.parse_severity("informational") == FindingSeverity.INFO
        assert parser.parse_severity("note") == FindingSeverity.INFO

    def test_parse_severity_no_match(self, parser):
        """Test parsing severity when no match."""
        assert parser.parse_severity("unknown") is None

    # ==================== Tool Result Fields Tests ====================

    def test_get_tool_result_fields_from_string(self, parser):
        """Test getting fields from string input."""
        fields = parser._get_tool_result_fields("raw output")
        assert fields["tool"] == "unknown"
        assert fields["command"] == "raw_input"
        assert fields["exit_code"] == 0

    def test_get_tool_result_fields_from_tool_result(self, parser):
        """Test getting fields from ToolResult."""
        result = ToolResult(
            tool="nmap",
            command="nmap -sV target",
            exit_code=0,
            stdout="output",
            stderr="",
        )
        fields = parser._get_tool_result_fields(result)
        assert fields["tool"] == "nmap"
        assert fields["command"] == "nmap -sV target"
        assert fields["exit_code"] == 0

    def test_get_tool_result_fields_from_path(self, parser):
        """Test getting fields from Path."""
        with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False) as f:
            f.write("content")
            f.flush()
            path = Path(f.name)

        try:
            fields = parser._get_tool_result_fields(path)
            assert fields["tool"] == "unknown"
            assert f"file:{path}" in fields["command"]
            assert fields["evidence_path"] == str(path)
        finally:
            path.unlink()

    # ==================== Error Handling Tests ====================

    def test_handle_parse_error(self, parser):
        """Test handling parse errors."""
        error = ValueError("Test error")
        result = parser.handle_parse_error(error, output="raw output")
        assert result.success is False
        assert len(result.errors) == 1
        assert "ValueError" in result.errors[0]
        assert "Test error" in result.errors[0]
        assert result.raw_output == "raw output"

    def test_handle_parse_error_with_existing_result(self, parser):
        """Test handling parse error with existing result."""
        existing = ParseResult(success=True)
        existing.add_finding(
            Finding(
                id="FIND-001",
                title="Existing",
                severity=FindingSeverity.INFO,
                confidence=0.9,
                evidence=Evidence(command="test"),
            )
        )

        error = ValueError("Test error")
        result = parser.handle_parse_error(error, result=existing)

        assert result.success is False
        assert len(result.findings) == 1  # Preserved
        assert len(result.errors) == 1


class TestConcreteParserImplementation:
    """Tests for the concrete parser implementation."""

    @pytest.fixture
    def parser(self):
        """Create a concrete parser for testing."""
        return ConcreteParser()

    def test_parse_valid_output(self, parser):
        """Test parsing valid output with IPs."""
        output = "Host discovery:\n192.168.1.1\n10.0.0.1\n"
        result = parser.parse(output)

        assert result.success is True
        assert result.finding_count == 2
        assert result.findings[0].title == "Host discovered: 192.168.1.1"
        assert result.findings[1].title == "Host discovered: 10.0.0.1"

    def test_parse_empty_output(self, parser):
        """Test parsing empty output."""
        result = parser.parse("")
        assert result.success is True
        assert result.finding_count == 0

    def test_parse_from_tool_result(self, parser):
        """Test parsing from ToolResult."""
        tool_result = ToolResult(
            tool="test",
            command="test",
            exit_code=0,
            stdout="Found: 192.168.1.1",
            stderr="",
        )
        result = parser.parse(tool_result)

        assert result.success is True
        assert result.finding_count == 1

    def test_parse_from_file(self, parser):
        """Test parsing from file."""
        with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False) as f:
            f.write("Host: 192.168.1.1")
            f.flush()
            path = Path(f.name)

        try:
            result = parser.parse(path)
            assert result.success is True
            assert result.finding_count == 1
        finally:
            path.unlink()

    def test_can_parse_with_ips(self, parser):
        """Test can_parse returns True for output with IPs."""
        assert parser.can_parse("192.168.1.1") is True

    def test_can_parse_without_ips(self, parser):
        """Test can_parse returns False for output without IPs."""
        assert parser.can_parse("no hosts here") is False


class TestParseResultWithFindings:
    """Tests for ParseResult finding management."""

    def test_multiple_findings(self):
        """Test adding multiple findings."""
        result = ParseResult(success=True)

        for i in range(5):
            finding = Finding(
                id=f"FIND-{i:03d}",
                title=f"Finding {i}",
                severity=FindingSeverity.MEDIUM,
                confidence=0.8,
                evidence=Evidence(command="test"),
            )
            result.add_finding(finding)

        assert result.finding_count == 5

    def test_findings_with_different_severities(self):
        """Test findings with different severity levels."""
        result = ParseResult(success=True)

        severities = [
            FindingSeverity.CRITICAL,
            FindingSeverity.HIGH,
            FindingSeverity.MEDIUM,
            FindingSeverity.LOW,
            FindingSeverity.INFO,
        ]

        for i, severity in enumerate(severities):
            finding = Finding(
                id=f"FIND-{i:03d}",
                title=f"Finding {i}",
                severity=severity,
                confidence=0.8,
                evidence=Evidence(command="test"),
            )
            result.add_finding(finding)

        assert all(
            result.findings[i].severity == severities[i]
            for i in range(len(severities))
        )


class TestParserIntegration:
    """Integration tests for FindingParser."""

    @pytest.fixture
    def parser(self):
        """Create a concrete parser for testing."""
        return ConcreteParser()

    def test_full_parsing_workflow(self, parser):
        """Test a complete parsing workflow."""
        # Simulate nmap-like output with 2 unique IPs (appears 3 times total)
        output = """
Starting Nmap scan...
Discovered open port 22/tcp on 192.168.1.1
Discovered open port 80/tcp on 192.168.1.1
Discovered open port 443/tcp on 192.168.1.2
Nmap done: 2 IP addresses scanned
"""

        # Detect format
        assert parser.detect_format(output) == OutputFormat.STDOUT

        # Check can parse
        assert parser.can_parse(output) is True

        # Parse
        result = parser.parse(output)

        assert result.success is True
        # extract_ips finds all occurrences: 192.168.1.1 appears twice, 192.168.1.2 once = 3 total
        assert result.finding_count == 3
        # Verify the IPs were extracted correctly
        all_hosts = []
        for f in result.findings:
            all_hosts.extend(f.affected_hosts)
        assert "192.168.1.1" in all_hosts
        assert "192.168.1.2" in all_hosts

    def test_parse_json_output(self, parser):
        """Test parsing JSON formatted output."""
        output = json.dumps({
            "hosts": [
                {"ip": "192.168.1.1", "ports": [22, 80]},
                {"ip": "10.0.0.1", "ports": [443]},
            ]
        })

        # Detect JSON format
        assert parser.detect_format(output) == OutputFormat.JSON

        # Parse JSON
        data, error = parser.parse_json(output)
        assert error is None
        assert len(data["hosts"]) == 2

        # Parse with parser (extracts IPs from JSON string)
        result = parser.parse(output)
        assert result.finding_count == 2

    def test_error_recovery(self, parser):
        """Test error recovery during parsing."""
        # Parser should handle partial/invalid input gracefully
        result = parser.parse("")

        assert result.success is True  # Empty is valid, just no findings
        assert result.finding_count == 0


class TestFindingParserAbstractMethods:
    """Tests to verify abstract method requirements."""

    def test_cannot_instantiate_base_class(self):
        """Test that FindingParser cannot be instantiated directly."""
        with pytest.raises(TypeError):
            FindingParser()

    def test_subclass_must_implement_parse(self):
        """Test that subclass must implement parse method."""
        class IncompleteParser(FindingParser):
            def can_parse(self, output):
                return True
            # Missing parse() implementation

        with pytest.raises(TypeError):
            IncompleteParser()

    def test_subclass_must_implement_can_parse(self):
        """Test that subclass must implement can_parse method."""
        class IncompleteParser(FindingParser):
            def parse(self, output):
                return ParseResult(success=True)
            # Missing can_parse() implementation

        with pytest.raises(TypeError):
            IncompleteParser()


class TestFfufParser:
    """Tests for the FfufParser class."""

    import json

    @pytest.fixture
    def parser(self):
        """Create an FfufParser instance for testing."""
        from pentest_workflow.parsers.ffuf_parser import FfufParser
        return FfufParser()

    @pytest.fixture
    def sample_ffuf_output(self):
        """Sample ffuf JSON output."""
        return json.dumps({
            "results": [
                {
                    "url": "http://example.com/admin",
                    "status": 403,
                    "length": 512,
                    "words": 50,
                    "lines": 10,
                    "content-type": "text/html",
                    "redirectlocation": ""
                },
                {
                    "url": "http://example.com/backup",
                    "status": 200,
                    "length": 1024,
                    "words": 100,
                    "lines": 20,
                    "content-type": "text/html",
                    "redirectlocation": ""
                },
                {
                    "url": "http://example.com/.git",
                    "status": 200,
                    "length": 4096,
                    "words": 200,
                    "lines": 50,
                    "content-type": "text/html",
                    "redirectlocation": ""
                }
            ]
        })

    # ==================== Parser Creation Tests ====================

    def test_parser_creation(self, parser):
        """Test FfufParser creation."""
        assert parser.name == "FfufParser"

    def test_parser_custom_name(self):
        """Test FfufParser with custom name."""
        from pentest_workflow.parsers.ffuf_parser import FfufParser
        parser = FfufParser(name="CustomParser")
        assert parser.name == "CustomParser"

    # ==================== can_parse Tests ====================

    def test_can_parse_valid_ffuf_json(self, parser, sample_ffuf_output):
        """Test can_parse with valid ffuf JSON."""
        assert parser.can_parse(sample_ffuf_output) is True

    def test_can_parse_valid_ffuf_list(self, parser):
        """Test can_parse with list format ffuf output."""
        output = json.dumps([
            {"url": "http://example.com/admin", "status": 200, "length": 512}
        ])
        assert parser.can_parse(output) is True

    def test_can_parse_invalid_json(self, parser):
        """Test can_parse with invalid JSON."""
        assert parser.can_parse("not json") is False

    def test_can_parse_non_ffuf_json(self, parser):
        """Test can_parse with JSON that is not ffuf output."""
        output = json.dumps({"key": "value"})
        assert parser.can_parse(output) is False

    # ==================== Parse Tests ====================

    def test_parse_basic_output(self, parser, sample_ffuf_output):
        """Test parsing basic ffuf output."""
        result = parser.parse(sample_ffuf_output)

        assert result.success is True
        assert result.parser_name == "FfufParser"
        assert result.raw_output == sample_ffuf_output

    def test_parse_extracts_paths(self, parser, sample_ffuf_output):
        """Test that parsing extracts discovered paths."""
        result = parser.parse(sample_ffuf_output)

        assert "discovered_paths" in result.metadata
        assert result.metadata["total_paths"] == 3

        paths = [p.path for p in result.metadata["discovered_paths"]]
        assert "/admin" in paths
        assert "/backup" in paths
        assert "/.git" in paths

    def test_parse_tracks_status_codes(self, parser, sample_ffuf_output):
        """Test that parsing tracks status codes."""
        result = parser.parse(sample_ffuf_output)

        # Check status codes are in the discovered paths
        paths = result.metadata["discovered_paths"]
        status_codes = {p.status for p in paths}
        assert 200 in status_codes
        assert 403 in status_codes

    def test_parse_creates_findings_for_interesting_paths(self, parser, sample_ffuf_output):
        """Test that findings are created for interesting paths."""
        result = parser.parse(sample_ffuf_output)

        # Should create findings for admin, backup, and .git
        assert result.finding_count >= 1

        # Check that findings have appropriate severities
        titles = [f.title.lower() for f in result.findings]
        assert any("admin" in t or "backup" in t or "git" in t for t in titles)

    def test_parse_empty_output(self, parser):
        """Test parsing empty ffuf output."""
        result = parser.parse("")

        # Empty output cannot be parsed as JSON, so it fails
        assert result.success is False
        assert result.has_errors is True

    def test_parse_empty_results(self, parser):
        """Test parsing ffuf output with empty results."""
        output = json.dumps({"results": []})
        result = parser.parse(output)

        assert result.success is True
        assert result.finding_count == 0
        assert result.metadata["total_paths"] == 0

    def test_parse_list_format(self, parser):
        """Test parsing ffuf output in list format."""
        output = json.dumps([
            {"url": "http://example.com/admin", "status": 403, "length": 512,
             "words": 50, "lines": 10}
        ])
        result = parser.parse(output)

        assert result.success is True
        assert result.metadata["total_paths"] == 1

    def test_parse_groups_by_host(self, parser, sample_ffuf_output):
        """Test that results are grouped by host."""
        result = parser.parse(sample_ffuf_output)

        assert "hosts" in result.metadata
        assert "example.com" in result.metadata["hosts"]
        assert "paths_by_host" in result.metadata

    # ==================== FfufResult Tests ====================

    def test_ffuf_result_properties(self, parser):
        """Test FfufResult properties."""
        from pentest_workflow.parsers.ffuf_parser import FfufResult

        result = FfufResult(
            url="http://example.com/admin/login",
            status=200,
            length=1024
        )

        assert result.path == "/admin/login"
        assert result.host == "example.com"

    def test_ffuf_result_to_dict(self, parser):
        """Test FfufResult to_dict method."""
        from pentest_workflow.parsers.ffuf_parser import FfufResult

        result = FfufResult(
            url="http://example.com/test",
            status=200,
            length=512,
            words=50,
            lines=10,
            content_type="text/html"
        )

        d = result.to_dict()

        assert d["url"] == "http://example.com/test"
        assert d["status"] == 200
        assert d["length"] == 512
        assert d["words"] == 50
        assert d["lines"] == 10
        assert d["content_type"] == "text/html"

    # ==================== Severity Assessment Tests ====================

    def test_finding_severity_for_admin(self, parser):
        """Test finding severity for admin paths."""
        output = json.dumps({
            "results": [
                {"url": "http://example.com/admin", "status": 200, "length": 512}
            ]
        })
        result = parser.parse(output)

        admin_findings = [f for f in result.findings if "admin" in f.title.lower()]
        assert len(admin_findings) >= 1
        assert admin_findings[0].severity in [
            FindingSeverity.MEDIUM, FindingSeverity.HIGH
        ]

    def test_finding_severity_for_backup(self, parser):
        """Test finding severity for backup paths."""
        output = json.dumps({
            "results": [
                {"url": "http://example.com/backup", "status": 200, "length": 1024}
            ]
        })
        result = parser.parse(output)

        backup_findings = [f for f in result.findings if "backup" in f.title.lower()]
        assert len(backup_findings) >= 1
        assert backup_findings[0].severity == FindingSeverity.HIGH

    def test_finding_severity_for_git(self, parser):
        """Test finding severity for .git paths."""
        output = json.dumps({
            "results": [
                {"url": "http://example.com/.git", "status": 200, "length": 4096}
            ]
        })
        result = parser.parse(output)

        git_findings = [f for f in result.findings if "git" in f.title.lower()]
        assert len(git_findings) >= 1
        assert git_findings[0].severity == FindingSeverity.HIGH

    def test_finding_severity_for_forbidden(self, parser):
        """Test finding severity for 403 status."""
        output = json.dumps({
            "results": [
                {"url": "http://example.com/admin", "status": 403, "length": 512}
            ]
        })
        result = parser.parse(output)

        # 403 responses should still create findings for interesting paths
        admin_findings = [f for f in result.findings if "admin" in f.title.lower()]
        assert len(admin_findings) >= 1

    # ==================== Finding Content Tests ====================

    def test_finding_includes_evidence(self, parser, sample_ffuf_output):
        """Test that findings include evidence."""
        result = parser.parse(sample_ffuf_output)

        for finding in result.findings:
            assert finding.evidence is not None
            assert finding.evidence.raw_output is not None

    def test_finding_includes_tags(self, parser, sample_ffuf_output):
        """Test that findings include tags."""
        result = parser.parse(sample_ffuf_output)

        for finding in result.findings:
            assert len(finding.tags) > 0
            assert "web" in finding.tags or "directory-enum" in finding.tags

    def test_finding_includes_affected_hosts(self, parser, sample_ffuf_output):
        """Test that findings include affected hosts."""
        result = parser.parse(sample_ffuf_output)

        for finding in result.findings:
            if finding.affected_hosts:
                assert "example.com" in finding.affected_hosts

    # ==================== Edge Cases ====================

    def test_parse_with_redirect(self, parser):
        """Test parsing results with redirect."""
        output = json.dumps({
            "results": [
                {"url": "http://example.com/old", "status": 301,
                 "redirectlocation": "http://example.com/new", "length": 0}
            ]
        })
        result = parser.parse(output)

        assert result.success is True
        paths = result.metadata["discovered_paths"]
        redirect_paths = [p for p in paths if p.status == 301]
        assert len(redirect_paths) == 1

    def test_parse_with_content_type(self, parser):
        """Test parsing results with content type."""
        output = json.dumps({
            "results": [
                {"url": "http://example.com/api", "status": 200,
                 "content-type": "application/json", "length": 256}
            ]
        })
        result = parser.parse(output)

        paths = result.metadata["discovered_paths"]
        assert any(p.content_type == "application/json" for p in paths)

    def test_parse_from_tool_result(self, parser, sample_ffuf_output):
        """Test parsing from ToolResult object."""
        tool_result = ToolResult(
            tool="ffuf",
            command="ffuf -u http://example.com/FUZZ",
            exit_code=0,
            stdout=sample_ffuf_output,
            stderr="",
        )
        result = parser.parse(tool_result)

        assert result.success is True
        assert result.metadata["tool"] == "ffuf"

    def test_parse_from_file(self, parser, sample_ffuf_output):
        """Test parsing from file."""
        import tempfile
        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
            f.write(sample_ffuf_output)
            f.flush()
            path = Path(f.name)

        try:
            result = parser.parse(path)
            assert result.success is True
            assert result.metadata["total_paths"] == 3
        finally:
            path.unlink()

    def test_parse_malformed_json(self, parser):
        """Test handling of malformed JSON."""
        result = parser.parse("{not valid json}")

        assert result.success is False
        assert result.has_errors is True

    # ==================== Import Tests ====================

    def test_import_from_parsers_module(self):
        """Test importing FfufParser from parsers module."""
        from pentest_workflow.parsers import FfufParser, FfufResult

        parser = FfufParser()
        assert parser.name == "FfufParser"

    def test_import_from_ffuf_parser_module(self):
        """Test importing from ffuf_parser module."""
        from pentest_workflow.parsers.ffuf_parser import FfufParser, FfufResult

        parser = FfufParser()
        assert isinstance(parser, FindingParser)
