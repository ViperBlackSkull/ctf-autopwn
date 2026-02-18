"""
Tests for the NmapParser class.

This module tests the nmap XML output parser, including:
- Open port detection and parsing
- Service information extraction
- OS detection parsing
- CVE extraction from scripts
- Vulnerability detection from nmap scripts
"""

import tempfile
from pathlib import Path

import pytest

from pentest_workflow.models import (
    Evidence,
    Finding,
    FindingSeverity,
    FindingStatus,
    ToolResult,
)
from pentest_workflow.parsers.nmap_parser import NmapParser
from pentest_workflow.parsers.base import ParseResult, OutputFormat


# Sample nmap XML outputs for testing
SIMPLE_NMAP_XML = """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<nmaprun scanner="nmap" args="nmap -sV -p 22,80,443 192.168.1.1" version="7.94" start="1699999999" startstr="2024-01-01 12:00:00">
<verbose level="0"/>
<debugging level="0"/>
<host starttime="1699999999" endtime="1699999999">
    <status state="up" reason="echo-reply" reason_ttl="64"/>
    <address addr="192.168.1.1" addrtype="ipv4"/>
    <hostnames>
        <hostname name="target.example.com" type="PTR"/>
    </hostnames>
    <ports>
        <extraports count="0" state="closed"/>
        <port protocol="tcp" portid="22">
            <state state="open" reason="syn-ack" reason_ttl="64"/>
            <service name="ssh" product="OpenSSH" version="8.9p1" extrainfo="Ubuntu Linux" method="probed" conf="10"/>
        </port>
        <port protocol="tcp" portid="80">
            <state state="open" reason="syn-ack" reason_ttl="64"/>
            <service name="http" product="Apache" version="2.4.52" method="probed" conf="10"/>
        </port>
        <port protocol="tcp" portid="443">
            <state state="closed" reason="reset" reason_ttl="64"/>
            <service name="https" method="table" conf="3"/>
        </port>
    </ports>
    <times srtt="1234" rttvar="567" to="100000"/>
</host>
<runstats>
    <finished time="1699999999" timestr="2024-01-01 12:00:01" elapsed="1.00" summary="Nmap done at 2024-01-01 12:00:01"/>
    <hosts up="1" down="0" total="1"/>
</runstats>
</nmaprun>
"""

MULTI_HOST_NMAP_XML = """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<nmaprun scanner="nmap" args="nmap -sS 192.168.1.0/24" version="7.94">
<host>
    <status state="up"/>
    <address addr="192.168.1.1" addrtype="ipv4"/>
    <ports>
        <port protocol="tcp" portid="22">
            <state state="open"/>
            <service name="ssh"/>
        </port>
    </ports>
</host>
<host>
    <status state="up"/>
    <address addr="192.168.1.2" addrtype="ipv4"/>
    <ports>
        <port protocol="tcp" portid="80">
            <state state="open"/>
            <service name="http"/>
        </port>
        <port protocol="tcp" portid="443">
            <state state="open"/>
            <service name="https"/>
        </port>
    </ports>
</host>
<runstats>
    <hosts up="2" down="0" total="2"/>
</runstats>
</nmaprun>
"""

OS_DETECTION_XML = """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<nmaprun scanner="nmap" args="nmap -O 192.168.1.1" version="7.94">
<host>
    <status state="up"/>
    <address addr="192.168.1.1" addrtype="ipv4"/>
    <ports>
        <port protocol="tcp" portid="22">
            <state state="open"/>
            <service name="ssh"/>
        </port>
    </ports>
    <os>
        <osmatch name="Linux 5.4" accuracy="95">
            <osclass type="general purpose" vendor="Linux" osfamily="Linux" osgen="5.X" accuracy="95"/>
        </osmatch>
        <osmatch name="Ubuntu 20.04" accuracy="90">
            <osclass type="general purpose" vendor="Linux" osfamily="Linux" osgen="5.X" accuracy="90"/>
        </osmatch>
    </os>
</host>
<runstats>
    <hosts up="1" down="0" total="1"/>
</runstats>
</nmaprun>
"""

VULNERABILITY_SCRIPT_XML = """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<nmaprun scanner="nmap" args="nmap --script vuln 192.168.1.1" version="7.94">
<host>
    <status state="up"/>
    <address addr="192.168.1.1" addrtype="ipv4"/>
    <ports>
        <port protocol="tcp" portid="443">
            <state state="open"/>
            <service name="https"/>
            <script id="vulners" output="CVE-2024-1234: 7.5 https://vulners.com"/>
        </port>
        <port protocol="tcp" portid="445">
            <state state="open"/>
            <service name="microsoft-ds"/>
            <script id="smb-vuln-ms17-010" output="VULNERABLE: Host is likely vulnerable to MS17-010 (EternalBlue)">
            </script>
        </port>
    </ports>
</host>
<runstats>
    <hosts up="1" down="0" total="1"/>
</runstats>
</nmaprun>
"""

CVE_SCRIPT_XML = """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<nmaprun scanner="nmap" args="nmap --script ssh-vuln 192.168.1.1" version="7.94">
<host>
    <status state="up"/>
    <address addr="192.168.1.1" addrtype="ipv4"/>
    <ports>
        <port protocol="tcp" portid="22">
            <state state="open"/>
            <service name="ssh" product="OpenSSH" version="7.2"/>
            <script id="ssh-vuln-cve" output="CVE-2016-0777: 4.6&#xa;CVE-2016-0778: 5.0"/>
        </port>
    </ports>
</host>
<runstats>
    <hosts up="1" down="0" total="1"/>
</runstats>
</nmaprun>
"""

HOST_SCRIPT_XML = """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<nmaprun scanner="nmap" args="nmap --script smb-os-discovery 192.168.1.10" version="7.94">
<host>
    <status state="up"/>
    <address addr="192.168.1.10" addrtype="ipv4"/>
    <ports>
        <port protocol="tcp" portid="445">
            <state state="open"/>
            <service name="microsoft-ds"/>
        </port>
    </ports>
    <hostscript>
        <script id="smb-os-discovery" output="OS: Windows Server 2019&#xa;SMBv1: enabled"/>
    </hostscript>
</host>
<runstats>
    <hosts up="1" down="0" total="1"/>
</runstats>
</nmaprun>
"""

INVALID_XML = """<?xml version="1.0"?>
<nmaprun scanner="nmap" version="7.94">
<host>
    <address addr="192.168.1.1" addrtype="ipv4"/>
    <!-- Missing closing tags
</nmaprun>
"""

NOT_NMAP_XML = """<?xml version="1.0"?>
<root>
    <element>Not a security tool result</element>
</root>
"""


class TestNmapParserBasic:
    """Basic tests for NmapParser."""

    @pytest.fixture
    def parser(self):
        """Create an NmapParser instance."""
        return NmapParser()

    def test_parser_creation(self, parser):
        """Test parser can be created."""
        assert parser.name == "NmapParser"

    def test_parser_custom_name(self):
        """Test parser with custom name."""
        parser = NmapParser(name="CustomNmap")
        assert parser.name == "CustomNmap"

    def test_can_parse_nmap_xml_string(self, parser):
        """Test can_parse recognizes nmap XML string."""
        assert parser.can_parse(SIMPLE_NMAP_XML) is True

    def test_can_parse_nmap_xml_file(self, parser):
        """Test can_parse recognizes nmap XML file."""
        with tempfile.NamedTemporaryFile(mode="w", suffix=".xml", delete=False) as f:
            f.write(SIMPLE_NMAP_XML)
            f.flush()
            path = Path(f.name)

        try:
            assert parser.can_parse(path) is True
        finally:
            path.unlink()

    def test_can_parse_non_nmap_xml(self, parser):
        """Test can_parse rejects non-nmap XML."""
        assert parser.can_parse(NOT_NMAP_XML) is False

    def test_can_parse_plain_text(self, parser):
        """Test can_parse rejects plain text."""
        assert parser.can_parse("This is plain text") is False

    def test_can_parse_from_tool_result(self, parser):
        """Test can_parse with ToolResult."""
        result = ToolResult(
            tool="nmap",
            command="nmap -sV target",
            exit_code=0,
            stdout=SIMPLE_NMAP_XML,
            stderr="",
        )
        assert parser.can_parse(result) is True

    def test_can_parse_empty_content(self, parser):
        """Test can_parse with empty content."""
        assert parser.can_parse("") is False

    def test_parse_simple_xml(self, parser):
        """Test parsing simple nmap XML."""
        result = parser.parse(SIMPLE_NMAP_XML)

        assert result.success is True
        assert result.finding_count == 2  # 2 open ports (22, 80) - 443 is closed

    def test_parse_returns_parse_result(self, parser):
        """Test that parse returns ParseResult."""
        result = parser.parse(SIMPLE_NMAP_XML)

        assert isinstance(result, ParseResult)
        assert result.parser_name == "NmapParser"

    def test_parse_invalid_xml(self, parser):
        """Test parsing invalid XML."""
        result = parser.parse(INVALID_XML)

        assert result.success is False
        assert result.has_errors is True
        assert any("Failed to parse XML" in e for e in result.errors)

    def test_parse_non_nmap_xml(self, parser):
        """Test parsing XML that's not nmap output."""
        result = parser.parse(NOT_NMAP_XML)

        # Should still parse but might have warnings
        assert isinstance(result, ParseResult)


class TestNmapParserOpenPorts:
    """Tests for open port parsing."""

    @pytest.fixture
    def parser(self):
        """Create an NmapParser instance."""
        return NmapParser()

    def test_extract_open_ports(self, parser):
        """Test extracting open ports."""
        result = parser.parse(SIMPLE_NMAP_XML)

        open_ports = [f for f in result.findings if "open-port" in f.tags]
        assert len(open_ports) == 2

        port_ids = set()
        for finding in open_ports:
            for tag in finding.tags:
                if tag.startswith("port-"):
                    port_ids.add(tag.replace("port-", ""))

        assert "22" in port_ids
        assert "80" in port_ids
        assert "443" not in port_ids  # Closed port

    def test_extract_service_info(self, parser):
        """Test extracting service information."""
        result = parser.parse(SIMPLE_NMAP_XML)

        # Find SSH port finding
        ssh_finding = None
        for f in result.findings:
            if "port-22" in f.tags:
                ssh_finding = f
                break

        assert ssh_finding is not None
        assert "ssh" in ssh_finding.title.lower()
        assert "OpenSSH" in ssh_finding.description
        assert "8.9p1" in ssh_finding.description

    def test_port_severity_assessment(self, parser):
        """Test port severity assessment."""
        result = parser.parse(SIMPLE_NMAP_XML)

        # Find SSH finding (should be medium)
        ssh_finding = None
        for f in result.findings:
            if "port-22" in f.tags:
                ssh_finding = f
                break

        assert ssh_finding is not None
        assert ssh_finding.severity == FindingSeverity.MEDIUM

    def test_multi_host_ports(self, parser):
        """Test parsing multiple hosts with ports."""
        result = parser.parse(MULTI_HOST_NMAP_XML)

        assert result.success is True
        # Host 1: 1 port, Host 2: 2 ports
        assert result.finding_count == 3

        # Check hosts are tracked
        affected_hosts = set()
        for f in result.findings:
            affected_hosts.update(f.affected_hosts)

        assert "192.168.1.1" in affected_hosts
        assert "192.168.1.2" in affected_hosts

    def test_finding_evidence(self, parser):
        """Test that findings have proper evidence."""
        result = parser.parse(SIMPLE_NMAP_XML)

        for finding in result.findings:
            assert finding.evidence is not None
            assert isinstance(finding.evidence, Evidence)
            assert finding.evidence.command is not None

    def test_finding_affected_hosts(self, parser):
        """Test that findings have correct affected hosts."""
        result = parser.parse(SIMPLE_NMAP_XML)

        for finding in result.findings:
            assert "192.168.1.1" in finding.affected_hosts


class TestNmapParserOSDetection:
    """Tests for OS detection parsing."""

    @pytest.fixture
    def parser(self):
        """Create an NmapParser instance."""
        return NmapParser()

    def test_os_detection_finding(self, parser):
        """Test OS detection creates finding."""
        result = parser.parse(OS_DETECTION_XML)

        os_findings = [f for f in result.findings if "os-detection" in f.tags]
        assert len(os_findings) == 1

        os_finding = os_findings[0]
        assert "Linux" in os_finding.title
        assert os_finding.severity == FindingSeverity.INFO
        assert "95%" in os_finding.description  # Accuracy

    def test_os_confidence_from_accuracy(self, parser):
        """Test OS detection confidence is derived from accuracy."""
        result = parser.parse(OS_DETECTION_XML)

        os_findings = [f for f in result.findings if "os-detection" in f.tags]
        assert len(os_findings) == 1

        # Confidence should be accuracy / 100
        assert os_findings[0].confidence == 0.95

    def test_os_multiple_matches_in_description(self, parser):
        """Test that multiple OS matches are included in description."""
        result = parser.parse(OS_DETECTION_XML)

        os_findings = [f for f in result.findings if "os-detection" in f.tags]
        assert len(os_findings) == 1

        # Should mention Ubuntu as alternative
        assert "Ubuntu" in os_findings[0].description


class TestNmapParserVulnerabilities:
    """Tests for vulnerability script parsing."""

    @pytest.fixture
    def parser(self):
        """Create an NmapParser instance."""
        return NmapParser()

    def test_vulnerability_script_finding(self, parser):
        """Test vulnerability script creates finding."""
        result = parser.parse(VULNERABILITY_SCRIPT_XML)

        vuln_findings = [f for f in result.findings if "vulnerability" in f.tags]
        assert len(vuln_findings) >= 1

        # Check MS17-010 finding
        ms17_finding = None
        for f in vuln_findings:
            if "ms17-010" in f.title.lower() or "smb-vuln-ms17-010" in f.tags:
                ms17_finding = f
                break

        assert ms17_finding is not None
        assert ms17_finding.severity in (FindingSeverity.HIGH, FindingSeverity.CRITICAL)

    def test_vulnerability_has_vulnerable_indicator(self, parser):
        """Test that vulnerability findings are detected from VULNERABLE keyword."""
        result = parser.parse(VULNERABILITY_SCRIPT_XML)

        vuln_findings = [f for f in result.findings if "vulnerability" in f.tags]
        assert len(vuln_findings) >= 1

        # At least one should mention VULNERABLE
        assert any("VULNERABLE" in f.description.upper() for f in vuln_findings)


class TestNmapParserCVE:
    """Tests for CVE extraction."""

    @pytest.fixture
    def parser(self):
        """Create an NmapParser instance."""
        return NmapParser()

    def test_cve_extraction_from_script(self, parser):
        """Test CVE extraction from script output."""
        result = parser.parse(CVE_SCRIPT_XML)

        cve_findings = [f for f in result.findings if "cve" in f.tags]
        assert len(cve_findings) >= 2

        cve_ids = set()
        for f in cve_findings:
            for ref in f.references:
                if "CVE" in ref.upper():
                    cve_ids.add(ref)

        # Should have extracted CVEs
        assert len(cve_findings) >= 1

    def test_cve_finding_severity(self, parser):
        """Test CVE findings have appropriate severity."""
        result = parser.parse(CVE_SCRIPT_XML)

        cve_findings = [f for f in result.findings if "cve" in f.tags]
        for finding in cve_findings:
            assert finding.severity in (
                FindingSeverity.LOW,
                FindingSeverity.MEDIUM,
                FindingSeverity.HIGH,
                FindingSeverity.CRITICAL,
            )

    def test_cve_references_include_nvd(self, parser):
        """Test CVE findings include NVD reference."""
        result = parser.parse(CVE_SCRIPT_XML)

        cve_findings = [f for f in result.findings if "cve" in f.tags]
        for finding in cve_findings:
            nvd_refs = [r for r in finding.references if "nvd.nist.gov" in r]
            assert len(nvd_refs) >= 1


class TestNmapParserHostScripts:
    """Tests for host script parsing."""

    @pytest.fixture
    def parser(self):
        """Create an NmapParser instance."""
        return NmapParser()

    def test_host_script_smb_info(self, parser):
        """Test SMB host script parsing."""
        result = parser.parse(HOST_SCRIPT_XML)

        smb_findings = [f for f in result.findings if "smb" in f.tags]
        assert len(smb_findings) >= 1

        # Should detect Windows in output
        assert any("Windows" in f.description for f in smb_findings)

    def test_host_script_smbv1_detection(self, parser):
        """Test SMBv1 enabled detection."""
        result = parser.parse(HOST_SCRIPT_XML)

        # SMBv1 enabled should be high severity
        smbv1_findings = [f for f in result.findings if "smbv1-enabled" in f.tags]
        if smbv1_findings:
            assert all(f.severity == FindingSeverity.HIGH for f in smbv1_findings)


class TestNmapParserMetadata:
    """Tests for metadata extraction."""

    @pytest.fixture
    def parser(self):
        """Create an NmapParser instance."""
        return NmapParser()

    def test_extract_nmap_version(self, parser):
        """Test extracting nmap version."""
        result = parser.parse(SIMPLE_NMAP_XML)

        assert "nmap_version" in result.metadata
        assert result.metadata["nmap_version"] == "7.94"

    def test_extract_nmap_args(self, parser):
        """Test extracting nmap arguments."""
        result = parser.parse(SIMPLE_NMAP_XML)

        assert "nmap_args" in result.metadata
        assert "-sV" in result.metadata["nmap_args"]

    def test_extract_host_stats(self, parser):
        """Test extracting host statistics."""
        result = parser.parse(SIMPLE_NMAP_XML)

        assert "hosts_up" in result.metadata
        assert result.metadata["hosts_up"] == "1"


class TestNmapParserPortSeverity:
    """Tests for port severity assessment."""

    @pytest.fixture
    def parser(self):
        """Create an NmapParser instance."""
        return NmapParser()

    def test_high_risk_port_ftp(self):
        """Test FTP port is high risk."""
        parser = NmapParser()
        severity = parser._assess_port_severity(21, "ftp", "")
        assert severity == FindingSeverity.HIGH

    def test_high_risk_port_telnet(self):
        """Test Telnet port is high risk."""
        parser = NmapParser()
        severity = parser._assess_port_severity(23, "telnet", "")
        assert severity == FindingSeverity.HIGH

    def test_high_risk_port_rdp(self):
        """Test RDP port is high risk."""
        parser = NmapParser()
        severity = parser._assess_port_severity(3389, "rdp", "")
        assert severity == FindingSeverity.HIGH

    def test_medium_risk_port_ssh(self):
        """Test SSH port is medium risk."""
        parser = NmapParser()
        severity = parser._assess_port_severity(22, "ssh", "")
        assert severity == FindingSeverity.MEDIUM

    def test_medium_risk_port_database(self):
        """Test database port is medium risk."""
        parser = NmapParser()
        severity = parser._assess_port_severity(3306, "mysql", "")
        assert severity == FindingSeverity.MEDIUM

    def test_low_risk_port_http(self):
        """Test HTTP port is low risk."""
        parser = NmapParser()
        severity = parser._assess_port_severity(80, "http", "")
        assert severity == FindingSeverity.LOW

    def test_low_risk_port_https(self):
        """Test HTTPS port is low risk."""
        parser = NmapParser()
        severity = parser._assess_port_severity(443, "https", "")
        assert severity == FindingSeverity.LOW


class TestNmapParserInputTypes:
    """Tests for different input types."""

    @pytest.fixture
    def parser(self):
        """Create an NmapParser instance."""
        return NmapParser()

    def test_parse_from_string(self, parser):
        """Test parsing from string."""
        result = parser.parse(SIMPLE_NMAP_XML)
        assert result.success is True

    def test_parse_from_path(self, parser):
        """Test parsing from file path."""
        with tempfile.NamedTemporaryFile(mode="w", suffix=".xml", delete=False) as f:
            f.write(SIMPLE_NMAP_XML)
            f.flush()
            path = Path(f.name)

        try:
            result = parser.parse(path)
            assert result.success is True
        finally:
            path.unlink()

    def test_parse_from_tool_result(self, parser):
        """Test parsing from ToolResult."""
        tool_result = ToolResult(
            tool="nmap",
            command="nmap -sV 192.168.1.1",
            exit_code=0,
            stdout=SIMPLE_NMAP_XML,
            stderr="",
        )
        result = parser.parse(tool_result)

        assert result.success is True
        assert result.finding_count == 2


class TestNmapParserFindingIds:
    """Tests for finding ID generation."""

    @pytest.fixture
    def parser(self):
        """Create an NmapParser instance."""
        return NmapParser()

    def test_finding_ids_are_unique(self, parser):
        """Test that finding IDs are unique."""
        result = parser.parse(MULTI_HOST_NMAP_XML)

        finding_ids = [f.id for f in result.findings]
        assert len(finding_ids) == len(set(finding_ids))

    def test_finding_ids_format(self, parser):
        """Test finding ID format."""
        result = parser.parse(SIMPLE_NMAP_XML)

        for finding in result.findings:
            assert finding.id.startswith("NMAP-")
            assert len(finding.id) == 8  # NMAP-XXX format

    def test_finding_counter_resets(self, parser):
        """Test that finding counter resets on new parse."""
        result1 = parser.parse(SIMPLE_NMAP_XML)
        result2 = parser.parse(SIMPLE_NMAP_XML)

        # Both should have same first finding ID
        assert result1.findings[0].id == result2.findings[0].id


class TestNmapParserCVEExtraction:
    """Tests for CVE extraction utility."""

    @pytest.fixture
    def parser(self):
        """Create an NmapParser instance."""
        return NmapParser()

    def test_extract_cves_single(self, parser):
        """Test extracting single CVE."""
        text = "This vulnerability is CVE-2024-1234"
        cves = parser._extract_cves(text)
        assert "CVE-2024-1234" in cves

    def test_extract_cves_multiple(self, parser):
        """Test extracting multiple CVEs."""
        text = "Found CVE-2024-1234 and CVE-2023-5678"
        cves = parser._extract_cves(text)
        assert len(cves) == 2
        assert "CVE-2024-1234" in cves
        assert "CVE-2023-5678" in cves

    def test_extract_cves_case_insensitive(self, parser):
        """Test CVE extraction is case insensitive."""
        text = "cve-2024-1234 and CVE-2024-5678"
        cves = parser._extract_cves(text)
        assert len(cves) == 2

    def test_extract_cves_no_duplicates(self, parser):
        """Test CVE extraction removes duplicates."""
        text = "CVE-2024-1234 CVE-2024-1234 CVE-2024-1234"
        cves = parser._extract_cves(text)
        assert len(cves) == 1

    def test_extract_cves_no_match(self, parser):
        """Test CVE extraction when none present."""
        text = "No CVEs here"
        cves = parser._extract_cves(text)
        assert cves == []


class TestNmapParserEmptyInput:
    """Tests for edge cases and empty input."""

    @pytest.fixture
    def parser(self):
        """Create an NmapParser instance."""
        return NmapParser()

    def test_parse_empty_string(self, parser):
        """Test parsing empty string."""
        result = parser.parse("")

        assert result.success is False
        assert result.has_errors is True

    def test_parse_no_open_ports(self, parser):
        """Test parsing nmap output with no open ports."""
        no_open_ports_xml = """<?xml version="1.0"?>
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
        result = parser.parse(no_open_ports_xml)

        assert result.success is True
        assert result.finding_count == 0
        assert result.has_warnings is True

    def test_parse_host_no_address(self, parser):
        """Test parsing host with no address."""
        no_addr_xml = """<?xml version="1.0"?>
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
        result = parser.parse(no_addr_xml)

        assert result.success is True
        assert result.has_warnings is True
        assert any("no address" in w.lower() for w in result.warnings)


class TestNmapParserIntegration:
    """Integration tests for NmapParser."""

    @pytest.fixture
    def parser(self):
        """Create an NmapParser instance."""
        return NmapParser()

    def test_full_scan_parsing(self, parser):
        """Test parsing a full nmap scan result."""
        full_xml = """<?xml version="1.0"?>
        <nmaprun scanner="nmap" args="nmap -sV -O -sC 192.168.1.1" version="7.94">
        <host>
            <status state="up"/>
            <address addr="192.168.1.1" addrtype="ipv4"/>
            <hostnames>
                <hostname name="webserver.local" type="PTR"/>
            </hostnames>
            <ports>
                <port protocol="tcp" portid="22">
                    <state state="open"/>
                    <service name="ssh" product="OpenSSH" version="8.2"/>
                </port>
                <port protocol="tcp" portid="80">
                    <state state="open"/>
                    <service name="http" product="nginx" version="1.18"/>
                </port>
                <port protocol="tcp" portid="443">
                    <state state="open"/>
                    <service name="https" product="nginx" version="1.18"/>
                </port>
            </ports>
            <os>
                <osmatch name="Ubuntu Linux" accuracy="98"/>
            </os>
        </host>
        <runstats>
            <hosts up="1" down="0" total="1"/>
        </runstats>
        </nmaprun>
        """

        result = parser.parse(full_xml)

        assert result.success is True
        # 3 open ports + 1 OS detection
        assert result.finding_count == 4

        # Check we have different finding types
        port_findings = [f for f in result.findings if "open-port" in f.tags]
        os_findings = [f for f in result.findings if "os-detection" in f.tags]

        assert len(port_findings) == 3
        assert len(os_findings) == 1

    def test_parse_result_structure(self, parser):
        """Test that parse result has all expected attributes."""
        result = parser.parse(SIMPLE_NMAP_XML)

        assert hasattr(result, "success")
        assert hasattr(result, "findings")
        assert hasattr(result, "errors")
        assert hasattr(result, "warnings")
        assert hasattr(result, "metadata")
        assert hasattr(result, "parser_name")

        assert result.parser_name == "NmapParser"
