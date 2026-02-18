"""
Pwn Solver - Binary exploitation and pwn challenges.
"""

from .base import BaseSolver, Challenge, ChallengeResult, ToolResult
from ctf_autopwn.models import ChallengeType
import subprocess
import tempfile
import os
import re
from pathlib import Path
from typing import Optional


class PwnSolver(BaseSolver):
    """Solver for pwn/binary exploitation challenges."""

    @property
    def category(self) -> ChallengeType:
        return ChallengeType.PWN

    async def solve(self, challenge: Challenge) -> ChallengeResult:
        """Solve a pwn challenge."""
        steps = []
        flags = []

        # Step 1: Analyze binary security
        binary_info = await self._analyze_binary_security(challenge)
        if binary_info:
            steps.append(binary_info)

        # Step 2: Detect vulnerabilities
        vuln_type = await self._detect_vulnerability(challenge)
        if vuln_type:
            steps.append(vuln_type)

        # Step 3: Build exploit
        exploit_result = await self._build_exploit(challenge, vuln_type)
        if exploit_result:
            steps.append(exploit_result)
            if exploit_result.flags:
                flags.extend(exploit_result.flags)

        # Step 4: Execute exploit
        if exploit_result and exploit_result.data.get("exploit_path"):
            execute_result = await self._execute_exploit(
                challenge, exploit_result.data["exploit_path"]
            )
            if execute_result:
                steps.append(execute_result)
                if execute_result.flags:
                    flags.extend(execute_result.flags)

        return ChallengeResult(
            success=len(flags) > 0,
            flags=flags,
            steps=steps,
            solver=self.__class__.__name__
        )

    async def _analyze_binary_security(self, challenge: Challenge) -> Optional[ToolResult]:
        """Analyze binary security features using checksec."""
        if challenge.file_path:
            try:
                result = subprocess.run(
                    ["checksec", "--file", challenge.file_path],
                    capture_output=True,
                    text=True,
                    timeout=30
                )
                if result.stdout:
                    return ToolResult(
                        tool="checksec",
                        success=True,
                        output=result.stdout,
                        data=self._parse_checksec(result.stdout)
                    )
            except (FileNotFoundError, subprocess.TimeoutExpired):
                pass
        return ToolResult(tool="checksec", success=False, output="checksec not available")

    def _parse_checksec(self, output: str) -> dict:
        """Parse checksec output."""
        data = {}
        if "RELRO" in output:
            data["relro"] = "Full" if "Full" in output else "Partial" if "Partial" in output else "No"
        if "Stack" in output:
            data["canary"] = "Yes" if "canary found" in output else "No"
        if "NX" in output:
            data["nx"] = "Enabled" if "NX enabled" in output else "Disabled"
        if "PIE" in output:
            data["pie"] = "Enabled" if "PIE enabled" in output else "Disabled"
        if "RW" in output:
            data["rwx"] = "Has RWX" if "RW" in output and "RWE" in output else "No RWX"
        return data

    async def _detect_vulnerability(self, challenge: Challenge) -> Optional[ToolResult]:
        """Detect vulnerability type."""
        if not challenge.file_path:
            return None

        # Check for buffer overflow using strings
        try:
            result = subprocess.run(
                ["strings", challenge.file_path],
                capture_output=True,
                text=True,
                timeout=30
            )

            vulns = []
            if "scanf" in result.stdout and "%s" in result.stdout:
                vulns.append("Potential format string (scanf with %s)")
            if "gets" in result.stdout:
                vulns.append("Potential buffer overflow (gets function)")
            if "strcpy" in result.stdout:
                vulns.append("Potential buffer overflow (strcpy function)")

            if vulns:
                return ToolResult(
                    tool="vuln_detection",
                    success=True,
                    output="\n".join(vulns),
                    data={"vulnerabilities": vulns}
                )
        except (FileNotFoundError, subprocess.TimeoutExpired):
            pass

        return None

    async def _build_exploit(self, challenge: Challenge, vuln_result: Optional[ToolResult]) -> Optional[ToolResult]:
        """Build exploit using pwntools."""
        if not challenge.file_path:
            return None

        # Create exploit script
        exploit_script = f'''#!/usr/bin/env python3
from pwn import *

context.log_level = 'info'

binary_path = "{challenge.file_path}"

try:
    elf = ELF(binary_path)
    io = process(binary_path)

    # Basic overflow attempt
    if len(sys.argv) > 1 and sys.argv[1] == "remote":
        io = remote("{challenge.host or 'localhost'}", {challenge.port or 8888})

    # Generate cyclic pattern
    pattern = cyclic(100)
    io.sendline(pattern)

    # Try to get output
    try:
        response = io.recvall(timeout=2)
        print(response.decode())
    except:
        pass

    io.close()
except Exception as e:
    print(f"Exploit error: {{e}}")
'''

        # Write exploit to temp file
        with tempfile.NamedTemporaryFile(mode='w', suffix='.py', delete=False) as f:
            f.write(exploit_script)
            exploit_path = f.name

        return ToolResult(
            tool="pwntools",
            success=True,
            output="Exploit script created",
            data={"exploit_path": exploit_path}
        )

    async def _execute_exploit(self, challenge: Challenge, exploit_path: str) -> Optional[ToolResult]:
        """Execute exploit and capture output."""
        try:
            result = subprocess.run(
                ["python3", exploit_path],
                capture_output=True,
                text=True,
                timeout=60,
                cwd=os.path.dirname(exploit_path) or None
            )

            output = result.stdout + result.stderr

            # Extract flags
            flags = self._extract_flags(output)

            return ToolResult(
                tool="exploit_execution",
                success=True,
                output=output,
                flags=flags
            )
        except (subprocess.TimeoutExpired, Exception) as e:
            return ToolResult(
                tool="exploit_execution",
                success=False,
                output=str(e)
            )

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
