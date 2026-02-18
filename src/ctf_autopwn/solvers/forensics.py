"""
Forensics Solver - Forensics and file analysis challenges.
"""

from .base import BaseSolver, Challenge, ChallengeResult, ToolResult
from ctf_autopwn.models import ChallengeType
import subprocess
import tempfile
import os
import re
from typing import Optional
from pathlib import Path


class ForensicsSolver(BaseSolver):
    """Solver for forensics challenges."""

    @property
    def category(self) -> ChallengeType:
        return ChallengeType.FORENSICS

    async def solve(self, challenge: Challenge) -> ChallengeResult:
        """Solve a forensics challenge."""
        steps = []
        flags = []

        if not challenge.file_path:
            return ChallengeResult(
                success=False,
                flags=[],
                steps=[ToolResult(tool="forensics", success=False, output="No file provided")],
                solver=self.__class__.__name__
            )

        # Step 1: Basic file analysis
        file_result = await self._analyze_file(challenge)
        if file_result:
            steps.append(file_result)
            if file_result.flags:
                flags.extend(file_result.flags)

        # Step 2: Extract strings
        strings_result = await self._extract_strings(challenge)
        if strings_result:
            steps.append(strings_result)
            if strings_result.flags:
                flags.extend(strings_result.flags)

        # Step 3: Metadata extraction
        metadata_result = await self._extract_metadata(challenge)
        if metadata_result:
            steps.append(metadata_result)
            if metadata_result.flags:
                flags.extend(metadata_result.flags)

        # Step 4: File carving if needed
        if not flags:
            carve_result = await self._carve_files(challenge)
            if carve_result:
                steps.append(carve_result)
                if carve_result.flags:
                    flags.extend(carve_result.flags)

        # Step 5: PCAP analysis if applicable
        if challenge.file_path.endswith('.pcap') or challenge.file_path.endswith('.pcapng'):
            pcap_result = await self._analyze_pcap(challenge)
            if pcap_result:
                steps.append(pcap_result)
                if pcap_result.flags:
                    flags.extend(pcap_result.flags)

        # Step 6: Memory dump analysis if applicable
        if challenge.file_path.endswith('.raw') or challenge.file_path.endswith('.mem') or 'vmem' in challenge.file_path:
            mem_result = await self._analyze_memory(challenge)
            if mem_result:
                steps.append(mem_result)
                if mem_result.flags:
                    flags.extend(mem_result.flags)

        return ChallengeResult(
            success=len(flags) > 0,
            flags=flags,
            steps=steps,
            solver=self.__class__.__name__
        )

    async def _analyze_file(self, challenge: Challenge) -> Optional[ToolResult]:
        """Basic file analysis."""
        try:
            result = subprocess.run(
                ["file", challenge.file_path],
                capture_output=True,
                text=True,
                timeout=10
            )

            output = result.stdout.strip()
            flags = self._extract_flags(output)

            return ToolResult(
                tool="file",
                success=True,
                output=output,
                flags=flags,
                data={"file_type": output}
            )
        except (FileNotFoundError, subprocess.TimeoutExpired):
            return None

    async def _extract_strings(self, challenge: Challenge) -> Optional[ToolResult]:
        """Extract strings from file."""
        try:
            result = subprocess.run(
                ["strings", challenge.file_path],
                capture_output=True,
                text=True,
                timeout=60
            )

            if result.stdout:
                flags = self._extract_flags(result.stdout)

                # Look for interesting strings
                interesting = []
                keywords = ['flag', 'password', 'key', 'secret', 'token', 'ctf']
                for line in result.stdout.split('\n'):
                    if any(kw in line.lower() for kw in keywords):
                        interesting.append(line)

                return ToolResult(
                    tool="strings",
                    success=True,
                    output="\n".join(interesting[:100]),
                    flags=flags,
                    data={"strings": result.stdout.split('\n')}
                )
        except (FileNotFoundError, subprocess.TimeoutExpired):
            pass

        return None

    async def _extract_metadata(self, challenge: Challenge) -> Optional[ToolResult]:
        """Extract metadata using exiftool."""
        try:
            result = subprocess.run(
                ["exiftool", challenge.file_path],
                capture_output=True,
                text=True,
                timeout=30
            )

            if result.stdout:
                flags = self._extract_flags(result.stdout)

                return ToolResult(
                    tool="exiftool",
                    success=True,
                    output=result.stdout,
                    flags=flags
                )
        except (FileNotFoundError, subprocess.TimeoutExpired):
            pass

        return None

    async def _carve_files(self, challenge: Challenge) -> Optional[ToolResult]:
        """Carve files from binary data using binwalk."""
        try:
            # Create output directory
            with tempfile.TemporaryDirectory() as tmpdir:
                result = subprocess.run(
                    ["binwalk", "-e", "-M", challenge.file_path, "-C", tmpdir],
                    capture_output=True,
                    text=True,
                    timeout=120
                )

                output = result.stdout + result.stderr

                # Search for flags in carved files
                flags = []
                if os.path.exists(tmpdir):
                    for root, dirs, files in os.walk(tmpdir):
                        for file in files:
                            try:
                                file_path = os.path.join(root, file)
                                with open(file_path, 'r', errors='ignore') as f:
                                    content = f.read()
                                    flags.extend(self._extract_flags(content))
                            except:
                                pass

                return ToolResult(
                    tool="binwalk",
                    success=True,
                    output=output,
                    flags=list(set(flags))
                )
        except (FileNotFoundError, subprocess.TimeoutExpired):
            pass

        return None

    async def _analyze_pcap(self, challenge: Challenge) -> Optional[ToolResult]:
        """Analyze PCAP file using tshark."""
        try:
            # Extract HTTP data
            result = subprocess.run(
                ["tshark", "-r", challenge.file_path, "-Y", "http", "-T", "fields", "-e", "http.file_data"],
                capture_output=True,
                text=True,
                timeout=60
            )

            output = ""
            flags = []

            if result.stdout:
                output += "HTTP Data:\n" + result.stdout + "\n"
                flags.extend(self._extract_flags(result.stdout))

            # Extract all text
            result2 = subprocess.run(
                ["tshark", "-r", challenge.file_path, "-T", "fields", "-e", "data.text"],
                capture_output=True,
                text=True,
                timeout=60
            )

            if result2.stdout:
                output += "\nText Data:\n" + result2.stdout
                flags.extend(self._extract_flags(result2.stdout))

            # Export HTTP objects
            with tempfile.TemporaryDirectory() as tmpdir:
                result3 = subprocess.run(
                    ["tshark", "-r", challenge.file_path, "--export-objects", "http", tmpdir],
                    capture_output=True,
                    text=True,
                    timeout=60
                )

                # Search exported files for flags
                if os.path.exists(tmpdir):
                    for root, dirs, files in os.walk(tmpdir):
                        for file in files:
                            try:
                                file_path = os.path.join(root, file)
                                with open(file_path, 'r', errors='ignore') as f:
                                    content = f.read()
                                    flags.extend(self._extract_flags(content))
                            except:
                                pass

            return ToolResult(
                tool="tshark",
                success=True,
                output=output[:5000],
                flags=list(set(flags))
            )
        except (FileNotFoundError, subprocess.TimeoutExpired):
            pass

        return None

    async def _analyze_memory(self, challenge: Challenge) -> Optional[ToolResult]:
        """Analyze memory dump using volatility."""
        try:
            # Try to determine image info
            result = subprocess.run(
                ["vol", "-f", challenge.file_path, "windows.imageinfo"],
                capture_output=True,
                text=True,
                timeout=60
            )

            output = result.stdout

            # Search for flags in memory
            result2 = subprocess.run(
                ["strings", "-a", challenge.file_path, "|", "grep", "-i", "flag"],
                capture_output=True,
                text=True,
                timeout=120,
                shell=True
            )

            if result2.stdout:
                output += "\nFlag matches:\n" + result2.stdout

            flags = self._extract_flags(output)

            return ToolResult(
                tool="volatility",
                success=True,
                output=output[:5000],
                flags=flags
            )
        except (FileNotFoundError, subprocess.TimeoutExpired):
            pass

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
