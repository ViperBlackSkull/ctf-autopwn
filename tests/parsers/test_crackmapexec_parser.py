"""
Tests for the Crackmapexec parser.

This module tests the CrackmapexecParser class for parsing
crackmapexec SMB output and extracting security findings.
"""

import pytest
from pathlib import Path

from pentest_workflow.parsers.crackmapexec_parser import (
    CrackmapexecParser,
    SMBHostInfo,
)
from pentest_workflow.parsers.base import ParseResult
from pentest_workflow.models import (
    Finding,
    FindingSeverity,
    ToolResult,
)


# Sample crackmapexec outputs for testing
SAMPLE_CME_OUTPUT = """
SMB         192.168.1.10    445    DC01            [*] Windows 10.0 Build 19041
SMB         192.168.1.10    445    DC01            [+] Domain: test.local
SMB         192.168.1.10    445    DC01            [-] Signing not required
SMB         192.168.1.20    445    FILESRV         [+] Null session capable
SMB         192.168.1.20    445    FILESRV         [*] Windows Server 2019 Build 17763
SMB         192.168.1.30    445    WEBSRV          [+] domain.local/admin:password123
SMB         192.168.1.40    445    SECURE          [+] signing:required
SMB         192.168.1.40    445    SECURE          [*] Windows Server 2022
"""

SAMPLE_SECURE_OUTPUT = """
SMB         192.168.1.50    445    SAFEHOST        [+] signing:required
SMB         192.168.1.50    445    SAFEHOST        [*] Windows Server 2022
"""

SAMPLE_AUTH_OUTPUT = """
SMB         192.168.1.60    445    TARGET01        [+] corp.local/admin:Password123
"""

SAMPLE_EMPTY_OUTPUT = ""

SAMPLE_INVALID_OUTPUT = """
Starting Nmap 7.94 scan...
PORT   STATE SERVICE
22/tcp open  ssh
"""


class TestCrackmapexecParserBasic:
    """Basic tests for CrackmapexecParser."""

    def test_parser_creation(self):
        """Test creating a parser instance."""
        parser = CrackmapexecParser()
        assert parser.name == "CrackmapexecParser"

    def test_parser_custom_name(self):
        """Test creating a parser with a custom name."""
        parser = CrackmapexecParser(name="CustomCMEParser")
        assert parser.name == "CustomCMEParser"


class TestCrackmapexecParserCanParse:
    """Tests for can_parse method."""

    def test_can_parse_valid_cme_output(self):
        """Test can_parse returns True for valid CME output."""
        parser = CrackmapexecParser()
        assert parser.can_parse(SAMPLE_CME_OUTPUT) is True

    def test_can_parse_single_line(self):
        """Test can_parse with a single valid line."""
        parser = CrackmapexecParser()
        output = "SMB    192.168.1.10    445    HOST    [+] Domain: test.local"
        assert parser.can_parse(output) is True

    def test_can_parse_invalid_output(self):
        """Test can_parse returns False for non-CME output."""
        parser = CrackmapexecParser()
        assert parser.can_parse(SAMPLE_INVALID_OUTPUT) is False

    def test_can_parse_empty_output(self):
        """Test can_parse returns False for empty output."""
        parser = CrackmapexecParser()
        assert parser.can_parse(SAMPLE_EMPTY_OUTPUT) is False


class TestCrackmapexecParserParsing:
    """Tests for parse method."""

    def test_parse_returns_parse_result(self):
        """Test parse returns a ParseResult object."""
        parser = CrackmapexecParser()
        result = parser.parse(SAMPLE_CME_OUTPUT)
        assert isinstance(result, ParseResult)

    def test_parse_success_true(self):
        """Test parse returns success=True for valid output."""
        parser = CrackmapexecParser()
        result = parser.parse(SAMPLE_CME_OUTPUT)
        assert result.success is True

    def test_parse_empty_output(self):
        """Test parse handles empty output gracefully."""
        parser = CrackmapexecParser()
        result = parser.parse(SAMPLE_EMPTY_OUTPUT)
        assert result.success is True
        assert len(result.warnings) > 0
        assert "No SMB hosts found" in result.warnings[0]

    def test_parse_extracts_hosts(self):
        """Test parse extracts host information."""
        parser = CrackmapexecParser()
        result = parser.parse(SAMPLE_CME_OUTPUT)
        hosts = result.metadata.get("hosts", [])
        assert len(hosts) == 4

    def test_parse_total_hosts_metadata(self):
        """Test parse sets total_hosts in metadata."""
        parser = CrackmapexecParser()
        result = parser.parse(SAMPLE_CME_OUTPUT)
        assert result.metadata.get("total_hosts") == 4


class TestCrackmapexecParserHostInfo:
    """Tests for host information extraction."""

    def test_extract_ip_address(self):
        """Test extraction of IP addresses."""
        parser = CrackmapexecParser()
        result = parser.parse(SAMPLE_CME_OUTPUT)
        hosts = result.metadata.get("hosts", [])
        ips = [h.ip for h in hosts]
        assert "192.168.1.10" in ips
        assert "192.168.1.20" in ips
        assert "192.168.1.30" in ips
        assert "192.168.1.40" in ips

    def test_extract_hostname(self):
        """Test extraction of hostnames."""
        parser = CrackmapexecParser()
        result = parser.parse(SAMPLE_CME_OUTPUT)
        hosts = result.metadata.get("hosts", [])

        dc01 = next((h for h in hosts if h.ip == "192.168.1.10"), None)
        assert dc01 is not None
        assert dc01.hostname == "DC01"

    def test_extract_domain(self):
        """Test extraction of domain information."""
        parser = CrackmapexecParser()
        result = parser.parse(SAMPLE_CME_OUTPUT)
        hosts = result.metadata.get("hosts", [])

        dc01 = next((h for h in hosts if h.ip == "192.168.1.10"), None)
        assert dc01 is not None
        assert dc01.domain == "test.local"

    def test_extract_os_info(self):
        """Test extraction of OS information."""
        parser = CrackmapexecParser()
        result = parser.parse(SAMPLE_CME_OUTPUT)
        hosts = result.metadata.get("hosts", [])

        dc01 = next((h for h in hosts if h.ip == "192.168.1.10"), None)
        assert dc01 is not None
        assert "19041" in dc01.os


class TestCrackmapexecParserSigningStatus:
    """Tests for SMB signing status detection."""

    def test_signing_not_required_detection(self):
        """Test detection of 'Signing not required'."""
        parser = CrackmapexecParser()
        result = parser.parse(SAMPLE_CME_OUTPUT)
        hosts = result.metadata.get("hosts", [])

        dc01 = next((h for h in hosts if h.ip == "192.168.1.10"), None)
        assert dc01 is not None
        assert dc01.signing_enabled is False
        assert dc01.signing_required is False

    def test_signing_required_detection(self):
        """Test detection of 'signing:required'."""
        parser = CrackmapexecParser()
        result = parser.parse(SAMPLE_CME_OUTPUT)
        hosts = result.metadata.get("hosts", [])

        secure = next((h for h in hosts if h.ip == "192.168.1.40"), None)
        assert secure is not None
        assert secure.signing_enabled is True
        assert secure.signing_required is True

    def test_signing_status_preserved_across_lines(self):
        """Test that signing status is preserved when multiple lines exist for same host."""
        parser = CrackmapexecParser()
        result = parser.parse(SAMPLE_CME_OUTPUT)
        hosts = result.metadata.get("hosts", [])

        # SECURE host has two lines - signing info should be preserved
        secure = next((h for h in hosts if h.ip == "192.168.1.40"), None)
        assert secure is not None
        assert secure.signing_required is True


class TestCrackmapexecParserNullSession:
    """Tests for null session detection."""

    def test_null_session_detection(self):
        """Test detection of null session capability."""
        parser = CrackmapexecParser()
        result = parser.parse(SAMPLE_CME_OUTPUT)
        hosts = result.metadata.get("hosts", [])

        filesrv = next((h for h in hosts if h.ip == "192.168.1.20"), None)
        assert filesrv is not None
        assert filesrv.null_session is True

    def test_no_null_session_when_not_present(self):
        """Test hosts without null session have it set to False."""
        parser = CrackmapexecParser()
        result = parser.parse(SAMPLE_CME_OUTPUT)
        hosts = result.metadata.get("hosts", [])

        dc01 = next((h for h in hosts if h.ip == "192.168.1.10"), None)
        assert dc01 is not None
        assert dc01.null_session is False


class TestCrackmapexecParserFindings:
    """Tests for finding creation."""

    def test_findings_created(self):
        """Test that findings are created from parsed output."""
        parser = CrackmapexecParser()
        result = parser.parse(SAMPLE_CME_OUTPUT)
        assert result.finding_count > 0

    def test_signing_finding_created(self):
        """Test that signing findings are created."""
        parser = CrackmapexecParser()
        result = parser.parse(SAMPLE_CME_OUTPUT)

        signing_findings = [f for f in result.findings if "signing" in f.title.lower()]
        assert len(signing_findings) >= 1

    def test_null_session_finding_created(self):
        """Test that null session findings are created."""
        parser = CrackmapexecParser()
        result = parser.parse(SAMPLE_CME_OUTPUT)

        null_findings = [f for f in result.findings if "null session" in f.title.lower()]
        assert len(null_findings) >= 1

    def test_no_finding_for_required_signing(self):
        """Test no signing finding is created when signing is required."""
        parser = CrackmapexecParser()
        result = parser.parse(SAMPLE_SECURE_OUTPUT)

        # Should have 0 findings since signing is required (secure)
        assert result.finding_count == 0

    def test_finding_severity_high_for_disabled_signing(self):
        """Test HIGH severity for signing disabled."""
        parser = CrackmapexecParser()
        result = parser.parse(SAMPLE_CME_OUTPUT)

        # DC01 has signing disabled - should be HIGH severity
        dc01_findings = [f for f in result.findings if "192.168.1.10" in f.affected_hosts]
        signing_finding = next((f for f in dc01_findings if "signing" in f.title.lower()), None)
        assert signing_finding is not None
        assert signing_finding.severity == FindingSeverity.HIGH

    def test_finding_severity_medium_for_null_session(self):
        """Test MEDIUM severity for null session."""
        parser = CrackmapexecParser()
        result = parser.parse(SAMPLE_CME_OUTPUT)

        null_findings = [f for f in result.findings if "null session" in f.title.lower()]
        assert len(null_findings) > 0
        assert null_findings[0].severity == FindingSeverity.MEDIUM

    def test_finding_has_affected_hosts(self):
        """Test findings have affected hosts set."""
        parser = CrackmapexecParser()
        result = parser.parse(SAMPLE_CME_OUTPUT)

        for finding in result.findings:
            assert len(finding.affected_hosts) > 0

    def test_finding_has_evidence(self):
        """Test findings have evidence."""
        parser = CrackmapexecParser()
        result = parser.parse(SAMPLE_CME_OUTPUT)

        for finding in result.findings:
            assert finding.evidence is not None

    def test_finding_has_tags(self):
        """Test findings have tags."""
        parser = CrackmapexecParser()
        result = parser.parse(SAMPLE_CME_OUTPUT)

        for finding in result.findings:
            assert len(finding.tags) > 0


class TestCrackmapexecParserFindingIds:
    """Tests for finding ID generation."""

    def test_finding_ids_format(self):
        """Test finding IDs have correct format."""
        parser = CrackmapexecParser()
        result = parser.parse(SAMPLE_CME_OUTPUT)

        for finding in result.findings:
            assert finding.id.startswith("CME-")

    def test_finding_ids_are_unique(self):
        """Test finding IDs are unique within a parse."""
        parser = CrackmapexecParser()
        result = parser.parse(SAMPLE_CME_OUTPUT)

        ids = [f.id for f in result.findings]
        assert len(ids) == len(set(ids))

    def test_finding_counter_resets(self):
        """Test finding counter resets for each parse."""
        parser = CrackmapexecParser()
        result1 = parser.parse(SAMPLE_CME_OUTPUT)
        result2 = parser.parse(SAMPLE_CME_OUTPUT)

        # Both should start with CME-001
        assert result1.findings[0].id == result2.findings[0].id


class TestCrackmapexecParserInputTypes:
    """Tests for different input types."""

    def test_parse_from_string(self):
        """Test parsing from string."""
        parser = CrackmapexecParser()
        result = parser.parse(SAMPLE_CME_OUTPUT)
        assert result.success is True

    def test_parse_from_tool_result(self):
        """Test parsing from ToolResult object."""
        parser = CrackmapexecParser()
        tool_result = ToolResult(
            tool="crackmapexec",
            command="crackmapexec smb 192.168.1.0/24",
            exit_code=0,
            stdout=SAMPLE_CME_OUTPUT,
            stderr="",
        )
        result = parser.parse(tool_result)
        assert result.success is True
        assert result.metadata.get("tool") == "crackmapexec"

    def test_parse_from_path(self, tmp_path):
        """Test parsing from file path."""
        parser = CrackmapexecParser()
        test_file = tmp_path / "cme_output.txt"
        test_file.write_text(SAMPLE_CME_OUTPUT)

        result = parser.parse(Path(test_file))
        assert result.success is True


class TestCrackmapexecParserSMBHostInfo:
    """Tests for SMBHostInfo dataclass."""

    def test_smb_host_info_creation(self):
        """Test creating SMBHostInfo."""
        host = SMBHostInfo(
            ip="192.168.1.10",
            port=445,
            hostname="TESTHOST",
        )
        assert host.ip == "192.168.1.10"
        assert host.port == 445
        assert host.hostname == "TESTHOST"

    def test_smb_host_info_defaults(self):
        """Test SMBHostInfo default values."""
        host = SMBHostInfo()
        assert host.ip == ""
        assert host.port == 445
        assert host.signing_enabled is False
        assert host.null_session is False

    def test_smb_host_info_to_dict(self):
        """Test SMBHostInfo.to_dict()."""
        host = SMBHostInfo(
            ip="192.168.1.10",
            hostname="TESTHOST",
            signing_enabled=True,
        )
        d = host.to_dict()
        assert d["ip"] == "192.168.1.10"
        assert d["hostname"] == "TESTHOST"
        assert d["signing_enabled"] is True


class TestCrackmapexecParserIntegration:
    """Integration tests for CrackmapexecParser."""

    def test_full_parse_workflow(self):
        """Test full parsing workflow with sample output."""
        parser = CrackmapexecParser()

        # Can parse
        assert parser.can_parse(SAMPLE_CME_OUTPUT) is True

        # Parse
        result = parser.parse(SAMPLE_CME_OUTPUT)

        # Verify result structure
        assert result.success is True
        assert result.parser_name == "CrackmapexecParser"
        assert result.finding_count > 0
        assert result.metadata.get("total_hosts", 0) > 0

        # Verify hosts extracted
        hosts = result.metadata.get("hosts", [])
        assert len(hosts) > 0

        # Verify findings have required fields
        for finding in result.findings:
            assert finding.id
            assert finding.title
            assert finding.severity
            assert finding.confidence >= 0.0
            assert finding.confidence <= 1.0
            assert finding.affected_hosts
            assert finding.evidence
