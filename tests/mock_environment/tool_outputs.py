"""
Mock Tool Outputs for Integration Testing.

This module provides pre-configured mock tool outputs for testing
the various output parsers in the pentest workflow application.
"""

from typing import Optional


class MockToolOutputs:
    """
    Collection of mock tool outputs for testing parsers.

    Each tool has multiple output types:
    - default: Standard successful output
    - with_vulns: Output containing vulnerabilities
    - error: Error output
    - empty: Empty or minimal output
    - malformed: Malformed/broken output for error handling tests
    """

    # Nmap outputs
    NMAP_DEFAULT = """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<?xml-stylesheet href="file:///usr/bin/../share/nmap/nmap.xsl" type="text/xsl"?>
<nmaprun scanner="nmap" args="nmap -sC -sV -oX output.xml 192.168.1.0/24" start="1704067200" startstr="2024-01-01 00:00:00" version="7.94" xmloutputversion="1.05">
<scaninfo type="connect" protocol="tcp" numservices="1000" services="1-1000"/>
<verbose level="0"/>
<debugging level="0"/>
<host starttime="1704067200" endtime="1704067210">
<status state="up" reason="syn-ack" reason_ttl="0"/>
<address addr="192.168.1.1" addrtype="ipv4"/>
<hostnames>
<hostname name="router.local" type="PTR"/>
</hostnames>
<ports>
<extraports closed="997" state="closed" count="997">
<extrareasons reason="conn-refused" count="997"/>
</extraports>
<port protocol="tcp" portid="22">
<state state="open" reason="syn-ack" reason_ttl="0"/>
<service name="ssh" product="OpenSSH" version="8.9p1 Ubuntu 3ubuntu0.1" ostype="Linux" method="probed" conf="10">
<cpe>cpe:/a:openbsd:openssh:8.9p1</cpe>
</service>
<script id="ssh-hostkey" output="&#xa;  256 SHA256:abc123 (ECDSA)&#xa;  256 SHA256:def456 (ED25519)"/>
</port>
<port protocol="tcp" portid="80">
<state state="open" reason="syn-ack" reason_ttl="0"/>
<service name="http" product="Apache httpd" version="2.4.52" method="probed" conf="10">
<cpe>cpe:/a:apache:http_server:2.4.52</cpe>
</service>
<script id="http-server-header" output="Apache/2.4.52 (Ubuntu)"/>
<script id="http-title" output="Welcome to the Test Server"/>
</port>
<port protocol="tcp" portid="443">
<state state="open" reason="syn-ack" reason_ttl="0"/>
<service name="https" product="Apache httpd" version="2.4.52" tunnel="ssl" method="probed" conf="10"/>
</port>
</ports>
<os>
<port used="22" state="open" proto="tcp"/>
<osmatch name="Linux 4.15 - 5.6" accuracy="95" line="77000">
<osclass type="general purpose" vendor="Linux" osfamily="Linux" osgen="4.X" accuracy="95">
<cpe>cpe:/o:linux:linux_kernel:4</cpe>
</osclass>
</osmatch>
</os>
<uptime seconds="123456" lastboot="2023-12-28 00:00:00"/>
<distance value="1"/>
</host>
<host starttime="1704067210" endtime="1704067220">
<status state="up" reason="syn-ack" reason_ttl="0"/>
<address addr="192.168.1.2" addrtype="ipv4"/>
<hostnames>
<hostname name="server.local" type="PTR"/>
</hostnames>
<ports>
<extraports closed="998" state="closed" count="998">
<extrareasons reason="conn-refused" count="998"/>
</extraports>
<port protocol="tcp" portid="445">
<state state="open" reason="syn-ack" reason_ttl="0"/>
<service name="microsoft-ds" product="Windows Server 2019" method="probed" conf="10"/>
</port>
<port protocol="tcp" portid="3389">
<state state="open" reason="syn-ack" reason_ttl="0"/>
<service name="rdp" product="Microsoft Terminal Services" method="probed" conf="10"/>
</port>
</ports>
</host>
<runstats>
<finished time="1704067230" timestr="2024-01-01 00:00:30" elapsed="30.00" summary="Nmap done at 2024-01-01 00:00:30" exit="success"/>
<hosts up="2" down="254" total="256"/>
</runstats>
</nmaprun>
"""

    NMAP_WITH_VULNS = """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<nmaprun scanner="nmap" args="nmap -sC -sV --script vuln -oX output.xml 192.168.1.10" start="1704067200" version="7.94">
<host>
<status state="up"/>
<address addr="192.168.1.10" addrtype="ipv4"/>
<ports>
<port protocol="tcp" portid="80">
<state state="open"/>
<service name="http" product="Apache" version="2.4.41"/>
<script id="vuln" output="&#xa;  CVE-2021-41773: Path traversal vulnerability&#xa;  CVE-2021-42013: Remote code execution">
<table key="CVE-2021-41773">
<elem key="title">Path Traversal Vulnerability</elem>
<elem key="state">VULNERABLE</elem>
<elem key="ids">CVE-2021-41773</elem>
<elem key="description">A path traversal vulnerability in Apache 2.4.49 and 2.4.50</elem>
</table>
<table key="CVE-2021-42013">
<elem key="title">Remote Code Execution</elem>
<elem key="state">VULNERABLE</elem>
<elem key="ids">CVE-2021-42013</elem>
<elem key="description">Remote code execution vulnerability in Apache 2.4.50</elem>
</table>
</script>
</port>
<port protocol="tcp" portid="445">
<state state="open"/>
<service name="smb" product="Windows Server 2016"/>
<script id="smb-vuln-ms17-010" output="VULNERABLE">
<elem key="state">VULNERABLE</elem>
<elem key="title">MS17-010 EternalBlue</elem>
<elem key="ids">CVE-2017-0143,CVE-2017-0144,CVE-2017-0145,CVE-2017-0146,CVE-2017-0147,CVE-2017-0148</elem>
</script>
</port>
</ports>
</host>
</nmaprun>
"""

    NMAP_ERROR = """<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" args="nmap -sC -sV invalid-host-xyz" start="1704067200" version="7.94">
<taskbegin task="Ping Scan" time="1704067200"/>
<taskend task="Ping Scan" time="1704067201" extrainfo="0 hosts"/>
<taskbegin task="Parallel DNS resolution" time="1704067201"/>
<taskend task="Parallel DNS resolution" time="1704067202"/>
<taskbegin task="Connect Scan" time="1704067202"/>
<taskend task="Connect Scan" time="1704067212" extrainfo="0 total ports"/>
<runstats>
<finished time="1704067212" elapsed="12.00" exit="error"/>
<hosts up="0" down="0" total="0"/>
</runstats>
</nmaprun>
"""

    NMAP_EMPTY = """<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" args="nmap -sn 10.255.255.0/24" start="1704067200" version="7.94">
<runstats>
<finished time="1704067201" elapsed="1.00" exit="success"/>
<hosts up="0" down="256" total="256"/>
</runstats>
</nmaprun>
"""

    # CrackMapExec outputs
    CME_DEFAULT = """
CME 192.168.1.0/24 -u '' -p '' -d WORKGROUP

SMB    192.168.1.1    445    ROUTER         [*] Windows 10.0 Build 19041 x64 (name:ROUTER) (domain:WORKGROUP) (signing:False) (SMBv1:False)
SMB    192.168.1.2    445    DC01           [*] Windows Server 2019 Build 17763 x64 (name:DC01) (domain:CORP) (signing:True) (SMBv1:False)
SMB    192.168.1.3    445    FILESERVER     [*] Windows Server 2016 Build 14393 x64 (name:FILESERVER) (domain:CORP) (signing:True) (SMBv1:False)
"""

    CME_WITH_CREDENTIALS = """
CME 192.168.1.0/24 -u 'admin' -p 'Password123!' -d CORP

SMB    192.168.1.2    445    DC01           [+] CORP\\admin:Password123! (Admin!)
SMB    192.168.1.3    445    FILESERVER     [+] CORP\\admin:Password123!
SMB    192.168.1.10   445    WORKSTATION1   [+] CORP\\admin:Password123! (Pwn3d!)
"""

    CME_NULL_SESSION = """
CME 192.168.1.0/24 -u '' -p ''

SMB    192.168.1.2    445    DC01           [+] WORKGROUP\\:
SMB    192.168.1.3    445    FILESERVER     [+] WORKGROUP\\:
"""

    CME_ERROR = """
CME 192.168.1.100 -u 'invalid' -p 'wrongpass'

SMB    192.168.1.100  445    UNKNOWN        [-] Error: Connection timeout
"""

    # FFUF outputs
    FFUF_DEFAULT = """{
    "results": [
        {
            "input": {"FUZZ": "admin"},
            "position": 1,
            "status": 200,
            "length": 1234,
            "words": 56,
            "lines": 23,
            "content-type": "text/html",
            "redirectlocation": "",
            "url": "http://192.168.1.1/admin"
        },
        {
            "input": {"FUZZ": "api"},
            "position": 2,
            "status": 301,
            "length": 0,
            "words": 0,
            "lines": 0,
            "content-type": "",
            "redirectlocation": "/api/",
            "url": "http://192.168.1.1/api"
        },
        {
            "input": {"FUZZ": "backup"},
            "position": 3,
            "status": 403,
            "length": 199,
            "words": 10,
            "lines": 5,
            "content-type": "text/html",
            "redirectlocation": "",
            "url": "http://192.168.1.1/backup"
        },
        {
            "input": {"FUZZ": "config"},
            "position": 4,
            "status": 200,
            "length": 5678,
            "words": 234,
            "lines": 89,
            "content-type": "application/json",
            "redirectlocation": "",
            "url": "http://192.168.1.1/config"
        },
        {
            "input": {"FUZZ": ".git"},
            "position": 5,
            "status": 403,
            "length": 199,
            "words": 10,
            "lines": 5,
            "content-type": "text/html",
            "redirectlocation": "",
            "url": "http://192.168.1.1/.git"
        }
    ],
    "config": {
        "url": "http://192.168.1.1/FUZZ",
        "wordlist": "/usr/share/wordlists/dirb/common.txt",
        "method": "GET",
        "threads": 40,
        "timeout": 10
    }
}"""

    FFUF_EMPTY = """{
    "results": [],
    "config": {
        "url": "http://192.168.1.100/FUZZ",
        "wordlist": "/usr/share/wordlists/dirb/common.txt"
    }
}"""

    FFUF_ERROR = """{"error": "Connection refused"}"""

    # Nikto outputs
    NIKTO_DEFAULT = """
- Nikto v2.5.0
---------------------------------------------------------------------------
+ Target IP:          192.168.1.1
+ Target Hostname:    server.local
+ Target Port:        80
+ Start Time:         2024-01-01 00:00:00 (GMT)
---------------------------------------------------------------------------
+ Server: Apache/2.4.52 (Ubuntu)
+ Server leaks version information via Server header
+ Retrieved X-Frame-Options header: SAMEORIGIN
+ The anti-clickjacking X-Frame-Options header is present.
+ No CGI Directories found
+ OSVDB-1234: /admin/: Admin directory may be accessible
+ OSVDB-5678: /backup/: Backup directory found
+ /config.php: PHP configuration file may be accessible
+ X-Content-Type-Options header not set
+ 7915 requests: 0 error(s) and 5 item(s) reported on remote host
+ End Time:           2024-01-01 00:01:30 (GMT) (90 seconds)
---------------------------------------------------------------------------
+ 1 host(s) tested
"""

    NIKTO_WITH_VULNS = """
- Nikto v2.5.0
---------------------------------------------------------------------------
+ Target IP:          192.168.1.10
+ Target Hostname:    vulnerable.local
+ Target Port:        80
+ Start Time:         2024-01-01 00:00:00 (GMT)
---------------------------------------------------------------------------
+ Server: Apache/2.4.41 (Ubuntu)
+ OSVDB-3092: /admin/: This might be interesting
+ OSVDB-3233: /phpinfo.php: Contains PHP configuration information
+ OSVDB-6694: /.htaccess: Contains authorization information
+ OSVDB-3092: /backup/: This might be interesting
+ OSVDB-3093: /.git/config: Git configuration file may be accessible
+ OSVDB-3233: /server-status: Apache server-status interface found
+ CVE-2021-41773: Path traversal vulnerability detected
+ CVE-2021-42013: Remote code execution vulnerability detected
+ unmaskpartheid.gif: Potentially interesting file found
+ 7915 requests: 0 error(s) and 10 item(s) reported on remote host
+ End Time:           2024-01-01 00:02:00 (GMT) (120 seconds)
---------------------------------------------------------------------------
+ 1 host(s) tested
"""

    NIKTO_ERROR = """
- Nikto v2.5.0
---------------------------------------------------------------------------
+ Target IP:          192.168.1.100
+ Target Hostname:    unreachable.local
+ Target Port:        80
+ Start Time:         2024-01-01 00:00:00 (GMT)
---------------------------------------------------------------------------
+ ERROR: Unable to connect to remote host: Connection refused
---------------------------------------------------------------------------
"""

    # WhatWeb outputs
    WHATWEB_DEFAULT = """
http://192.168.1.1 [200 OK] Apache[2.4.52], Country[RESERVED][ZZ], HTTPServer[Ubuntu Linux][Apache/2.4.52 (Ubuntu)], IP[192.168.1.1], Script, Title[Welcome], X-Frame-Options[SAMEORIGIN]
"""

    WHATWEB_DETAILED = """
{
  "target": "http://192.168.1.1",
  "http_status": 200,
  "plugins": {
    "Apache": {
      "version": "2.4.52",
      "string": ["2.4.52"]
    },
    "Country": {
      "string": ["RESERVED"],
      "module": ["ZZ"]
    },
    "HTTPServer": {
      "string": ["Ubuntu Linux", "Apache/2.4.52 (Ubuntu)"],
      "os": ["Ubuntu Linux"]
    },
    "IP": {
      "string": ["192.168.1.1"]
    },
    "Title": {
      "string": ["Welcome"]
    },
    "X-Frame-Options": {
      "string": ["SAMEORIGIN"]
    }
  }
}
"""

    WHATWEB_ERROR = """
http://192.168.1.100 [ERROR] Connection refused
"""

    # Kerbrute outputs
    KERBRUTE_USERENUM = """

    __             __               __
   / /_____  _____/ /__  _______  / /   ____  _
  / //_/ _ \\/ ___/ //_/ / / ___/ / /   / __ \\/ /
 / ,< /  __/ /__/ ,< / /_/ / /___/ /___/ /_/ / /
/_/|_|\\___/\\___/_/|_|\\__,_/\\____/_____/\\__,_/_/ v1.0.3

Current date: 2024-01-01 00:00:00

2024/01/01 00:00:01 >  Using KDC(s):
2024/01/01 00:00:01 >   dc01.corp.local:88

2024/01/01 00:00:02 >  [+] VALID USERNAME:       admin@corp.local
2024/01/01 00:00:03 >  [+] VALID USERNAME:       administrator@corp.local
2024/01/01 00:00:04 >  [+] VALID USERNAME:       jsmith@corp.local
2024/01/01 00:00:05 >  [+] VALID USERNAME:       kwilson@corp.local
2024/01/01 00:00:06 >  [+] VALID USERNAME:       svc_backup@corp.local
2024/01/01 00:00:07 >  [-] FAILED: testuser@corp.local
2024/01/01 00:00:08 >  [-] FAILED: invalid@corp.local

2024/01/01 00:00:10 >  Done! Tested 8 usernames (5 valid) in 10.0 seconds
"""

    KERBRUTE_ERROR = """

2024/01/01 00:00:01 >  [-] ERROR: failed to connect to KDC dc01.corp.local:88
2024/01/01 00:00:01 >  [-] ERROR: Kerberos error: KDC_ERR_S_PRINCIPAL_UNKNOWN
"""

    # Gobuster outputs
    GOBUSTER_DEFAULT = """
===============================================================
Gobuster v3.6
by OJ Reeves (@TheColonial) & Christian Mehlmauer (@firefart)
===============================================================
[+] Url:                     http://192.168.1.1
[+] Method:                  GET
[+] Threads:                 10
[+] Wordlist:                /usr/share/wordlists/dirb/common.txt
[+] Status codes:            200,204,301,302,307,401,403
[+] User Agent:              gobuster/3.6
[+] Timeout:                 10s
===============================================================
Starting gobuster in 2024/01/01 00:00:00
===============================================================
/admin                (Status: 200) [Size: 1234]
/api                  (Status: 301) [Size: 0] [--> /api/]
/backup               (Status: 403) [Size: 199]
/config               (Status: 200) [Size: 5678]
/.git                 (Status: 403) [Size: 199]
/images               (Status: 301) [Size: 0] [--> /images/]
Progress: 4614 / 4615 (99.98%)
===============================================================
Finished
===============================================================
"""

    GOBUSTER_EMPTY = """
===============================================================
Gobuster v3.6
===============================================================
[+] Url:                     http://192.168.1.100
[+] Method:                  GET
[+] Threads:                 10
[+] Wordlist:                /usr/share/wordlists/dirb/common.txt
===============================================================
Starting gobuster in 2024/01/01 00:00:00
===============================================================
Progress: 4614 / 4615 (99.98%)
===============================================================
Finished
===============================================================
"""

    GOBUSTER_ERROR = """
===============================================================
[!] ERROR: Get "http://192.168.1.100": dial tcp 192.168.1.100:80: connect: connection refused
===============================================================
"""

    # Nuclei outputs
    NUCLEI_DEFAULT = """
                     __     _
   ____  __  ______  / /__  (_)
  / __ \\/ / / / __ \\/  _  / /
 / / / / /_/ / /_/ / / / / /
/_/ /_/\\__,_/ .___/_/ /_/_/
           /_/

                3.1.0-dev

[INF] Using Nuclei Engine 3.1.0-dev
[INF] Using Templates 9.8.7
[INF] Templates added in last update: 50
[INF] Templates loaded for scan: 100
[INF] Using Interactsh Server: oast.live
[INF] Targets loaded for scan: 1

[2024-01-01 00:00:01] [CVE-2021-41773] [http] [critical] http://192.168.1.10/cgi-bin/.%2e/%2e%2e/%2e%2e/%2e%2e/etc/passwd
[2024-01-01 00:00:02] [CVE-2021-42013] [http] [critical] http://192.168.1.10/cgi-bin/.%2e/.%2e/.%2e/.%2e/.%2e/.%2e/.%2e/etc/passwd
[2024-01-01 00:00:03] [exposed-admin-panel] [http] [high] http://192.168.1.10/admin/
[2024-01-01 00:00:04] [smb-signing-disabled] [smb] [medium] 192.168.1.10:445

[INF] Scan completed in 5.0 seconds
[INF] Templates executed: 100
[INF] Findings: 4
"""

    NUCLEI_EMPTY = """
[INF] Using Nuclei Engine 3.1.0-dev
[INF] Templates loaded for scan: 100
[INF] Targets loaded for scan: 1

[INF] Scan completed in 3.0 seconds
[INF] Templates executed: 100
[INF] Findings: 0
"""

    NUCLEI_ERROR = """
[ERR] Failed to load templates: template directory not found
"""

    def __init__(self):
        """Initialize the mock tool outputs."""
        self._outputs = {
            "nmap": {
                "default": self.NMAP_DEFAULT,
                "with_vulns": self.NMAP_WITH_VULNS,
                "error": self.NMAP_ERROR,
                "empty": self.NMAP_EMPTY,
            },
            "crackmapexec": {
                "default": self.CME_DEFAULT,
                "with_credentials": self.CME_WITH_CREDENTIALS,
                "null_session": self.CME_NULL_SESSION,
                "error": self.CME_ERROR,
            },
            "cme": {  # Alias
                "default": self.CME_DEFAULT,
                "with_credentials": self.CME_WITH_CREDENTIALS,
                "error": self.CME_ERROR,
            },
            "ffuf": {
                "default": self.FFUF_DEFAULT,
                "empty": self.FFUF_EMPTY,
                "error": self.FFUF_ERROR,
            },
            "nikto": {
                "default": self.NIKTO_DEFAULT,
                "with_vulns": self.NIKTO_WITH_VULNS,
                "error": self.NIKTO_ERROR,
            },
            "whatweb": {
                "default": self.WHATWEB_DEFAULT,
                "detailed": self.WHATWEB_DETAILED,
                "error": self.WHATWEB_ERROR,
            },
            "kerbrute": {
                "default": self.KERBRUTE_USERENUM,
                "userenum": self.KERBRUTE_USERENUM,
                "error": self.KERBRUTE_ERROR,
            },
            "gobuster": {
                "default": self.GOBUSTER_DEFAULT,
                "empty": self.GOBUSTER_EMPTY,
                "error": self.GOBUSTER_ERROR,
            },
            "nuclei": {
                "default": self.NUCLEI_DEFAULT,
                "empty": self.NUCLEI_EMPTY,
                "error": self.NUCLEI_ERROR,
            },
        }

    def get_output(self, tool_name: str, output_type: str = "default") -> str:
        """
        Get a mock tool output.

        Args:
            tool_name: Name of the tool (case-insensitive)
            output_type: Type of output to retrieve

        Returns:
            Mock output string

        Raises:
            ValueError: If tool or output type not found
        """
        tool_lower = tool_name.lower()

        if tool_lower not in self._outputs:
            raise ValueError(f"Unknown tool: {tool_name}. Available: {list(self._outputs.keys())}")

        tool_outputs = self._outputs[tool_lower]

        if output_type not in tool_outputs:
            available = list(tool_outputs.keys())
            raise ValueError(f"Unknown output type: {output_type}. Available: {available}")

        return tool_outputs[output_type]

    def get_available_tools(self) -> list[str]:
        """Get list of available tools."""
        return list(self._outputs.keys())

    def get_available_output_types(self, tool_name: str) -> list[str]:
        """Get available output types for a tool."""
        tool_lower = tool_name.lower()
        if tool_lower not in self._outputs:
            return []
        return list(self._outputs[tool_lower].keys())

    def register_output(self, tool_name: str, output_type: str, output: str) -> None:
        """
        Register a custom mock output.

        Args:
            tool_name: Tool name
            output_type: Output type
            output: Output content
        """
        tool_lower = tool_name.lower()
        if tool_lower not in self._outputs:
            self._outputs[tool_lower] = {}
        self._outputs[tool_lower][output_type] = output


# Module-level instance for convenience
_outputs_instance: Optional[MockToolOutputs] = None


def get_mock_output(tool_name: str, output_type: str = "default") -> str:
    """
    Get a mock tool output from the global instance.

    Args:
        tool_name: Name of the tool
        output_type: Type of output

    Returns:
        Mock output string
    """
    global _outputs_instance
    if _outputs_instance is None:
        _outputs_instance = MockToolOutputs()
    return _outputs_instance.get_output(tool_name, output_type)


__all__ = [
    "MockToolOutputs",
    "get_mock_output",
]
