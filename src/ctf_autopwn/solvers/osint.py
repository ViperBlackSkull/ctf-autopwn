"""
OSINT Solver - Open Source Intelligence challenges.
"""

from .base import BaseSolver, Challenge, ChallengeResult, ToolResult
from ctf_autopwn.models import ChallengeType
import subprocess
import re
from typing import Optional


class OSINTSolver(BaseSolver):
    """Solver for OSINT challenges."""

    @property
    def category(self) -> ChallengeType:
        return ChallengeType.OSINT

    async def solve(self, challenge: Challenge) -> ChallengeResult:
        """Solve an OSINT challenge."""
        steps = []
        flags = []

        if challenge.host:
            # Step 1: Subdomain enumeration
            subdomain_result = await self._enumerate_subdomains(challenge.host)
            if subdomain_result:
                steps.append(subdomain_result)

            # Step 2: DNS reconnaissance
            dns_result = await self._dns_recon(challenge.host)
            if dns_result:
                steps.append(dns_result)
                if dns_result.flags:
                    flags.extend(dns_result.flags)

            # Step 3: Email harvesting
            email_result = await self._harvest_emails(challenge.host)
            if email_result:
                steps.append(email_result)

            # Step 4: Web scanning
            web_result = await self._scan_website(challenge.host)
            if web_result:
                steps.append(web_result)
                if web_result.flags:
                    flags.extend(web_result.flags)

        # Check for flags in all results
        for step in steps:
            if step.flags:
                flags.extend(step.flags)

        return ChallengeResult(
            success=len(flags) > 0,
            flags=list(set(flags)),
            steps=steps,
            solver=self.__class__.__name__
        )

    async def _enumerate_subdomains(self, domain: str) -> Optional[ToolResult]:
        """Enumerate subdomains using theHarvester."""
        try:
            result = subprocess.run(
                ["theHarvester", "-d", domain, "-b", "google", "-l", "50"],
                capture_output=True,
                text=True,
                timeout=120
            )

            output = result.stdout + result.stderr

            # Extract subdomains
            subdomains = []
            for line in output.split('\n'):
                if domain in line and line.strip():
                    subdomains.append(line.strip())

            return ToolResult(
                tool="theHarvester",
                success=True,
                output=f"Found {len(subdomains)} subdomains:\n" + "\n".join(subdomains[:50]),
                data={"subdomains": subdomains}
            )
        except (FileNotFoundError, subprocess.TimeoutExpired):
            # Fallback to dnsrecon
            try:
                result = subprocess.run(
                    ["dnsrecon", "-d", domain, "-t", "srv"],
                    capture_output=True,
                    text=True,
                    timeout=120
                )

                return ToolResult(
                    tool="dnsrecon",
                    success=True,
                    output=result.stdout[:5000]
                )
            except (FileNotFoundError, subprocess.TimeoutExpired):
                pass

        return ToolResult(
            tool="subdomain_enum",
            success=False,
            output="OSINT tools not available"
        )

    async def _dns_recon(self, domain: str) -> Optional[ToolResult]:
        """Perform DNS reconnaissance."""
        try:
            results = []

            # Check for TXT records
            result = subprocess.run(
                ["dig", "+short", "TXT", domain],
                capture_output=True,
                text=True,
                timeout=30
            )
            if result.stdout:
                results.append(f"TXT Records:\n{result.stdout}")

            # Check for CNAME records
            result = subprocess.run(
                ["dig", "+short", "CNAME", domain],
                capture_output=True,
                text=True,
                timeout=30
            )
            if result.stdout:
                results.append(f"CNAME Records:\n{result.stdout}")

            # Check for MX records
            result = subprocess.run(
                ["dig", "+short", "MX", domain],
                capture_output=True,
                text=True,
                timeout=30
            )
            if result.stdout:
                results.append(f"MX Records:\n{result.stdout}")

            # Zone transfer attempt
            result = subprocess.run(
                ["dig", "AXFR", domain, "@ns1." + domain],
                capture_output=True,
                text=True,
                timeout=30
            )
            if result.stdout and "Transfer failed" not in result.stdout:
                results.append(f"Zone Transfer:\n{result.stdout}")

            output = "\n".join(results)
            flags = self._extract_flags(output)

            return ToolResult(
                tool="dig",
                success=True,
                output=output,
                flags=flags
            )
        except (FileNotFoundError, subprocess.TimeoutExpired):
            pass

        return None

    async def _harvest_emails(self, domain: str) -> Optional[ToolResult]:
        """Harvest emails using theHarvester."""
        try:
            result = subprocess.run(
                ["theHarvester", "-d", domain, "-b", "google", "-l", "100"],
                capture_output=True,
                text=True,
                timeout=120
            )

            output = result.stdout + result.stderr

            # Extract emails
            emails = re.findall(r'[\w.+-]+@[\w-]+\.[\w.-]+', output)

            return ToolResult(
                tool="theHarvester",
                success=True,
                output=f"Found {len(emails)} emails:\n" + "\n".join(emails[:50]),
                data={"emails": emails}
            )
        except (FileNotFoundError, subprocess.TimeoutExpired):
            pass

        return None

    async def _scan_website(self, domain: str) -> Optional[ToolResult]:
        """Scan website using common tools."""
        results = []
        flags = []

        # Try whatweb
        try:
            result = subprocess.run(
                ["whatweb", domain],
                capture_output=True,
                text=True,
                timeout=60
            )
            if result.stdout:
                results.append(f"whatweb:\n{result.stdout}")
                flags.extend(self._extract_flags(result.stdout))
        except (FileNotFoundError, subprocess.TimeoutExpired):
            pass

        # Try nikto
        try:
            result = subprocess.run(
                ["nikto", "-h", domain, "-Display", "V"],
                capture_output=True,
                text=True,
                timeout=120
            )
            if result.stdout:
                results.append(f"nikto:\n{result.stdout[:2000]}")
                flags.extend(self._extract_flags(result.stdout))
        except (FileNotFoundError, subprocess.TimeoutExpired):
            pass

        if results:
            return ToolResult(
                tool="web_scan",
                success=True,
                output="\n\n".join(results),
                flags=list(set(flags))
            )

        return None

    def _extract_flags(self, output: str) -> list[str]:
        """Extract flags from output."""
        flag_patterns = [
            r'flag\{[^}]+\}',
            r'FLAG\{[^}]+\}',
            r'ctf\{[^}]+\}',
            r'CTF\{[^}]+\}',
            r'picoCTF\{[^}]+\}',
            r'CS\{[^}]+\}',
        ]
        flags = []
        for pattern in flag_patterns:
            flags.extend(re.findall(pattern, output, re.IGNORECASE))
        return list(set(flags))
