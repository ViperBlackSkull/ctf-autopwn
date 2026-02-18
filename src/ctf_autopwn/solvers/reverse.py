"""
Reverse Solver - Binary analysis and reverse engineering challenges.
"""

from .base import BaseSolver, Challenge, ChallengeResult, ToolResult
from ctf_autopwn.models import ChallengeType
import subprocess
import tempfile
import os
import re
from typing import Optional


class ReverseSolver(BaseSolver):
    """Solver for reverse engineering challenges."""

    @property
    def category(self) -> ChallengeType:
        return ChallengeType.REVERSE

    async def solve(self, challenge: Challenge) -> ChallengeResult:
        """Solve a reverse engineering challenge."""
        steps = []
        flags = []

        # Step 1: Disassemble binary
        disasm_result = await self._disassemble(challenge)
        if disasm_result:
            steps.append(disasm_result)

        # Step 2: Extract strings
        strings_result = await self._extract_strings(challenge)
        if strings_result:
            steps.append(strings_result)
            if strings_result.flags:
                flags.extend(strings_result.flags)

        # Step 3: Analyze functions
        func_result = await self._analyze_functions(challenge)
        if func_result:
            steps.append(func_result)
            if func_result.flags:
                flags.extend(func_result.flags)

        # Step 4: Symbolic execution if needed
        if not flags:
            symbolic_result = await self._symbolic_execute(challenge)
            if symbolic_result:
                steps.append(symbolic_result)
                if symbolic_result.flags:
                    flags.extend(symbolic_result.flags)

        return ChallengeResult(
            success=len(flags) > 0,
            flags=flags,
            steps=steps,
            solver=self.__class__.__name__
        )

    async def _disassemble(self, challenge: Challenge) -> Optional[ToolResult]:
        """Disassemble binary using radare2."""
        if not challenge.file_path:
            return None

        try:
            # Use radare2 to disassemble
            result = subprocess.run(
                ["r2", "-q", "-c", "aaa; pdf @main", challenge.file_path],
                capture_output=True,
                text=True,
                timeout=60
            )

            if result.returncode == 0 and result.stdout:
                return ToolResult(
                    tool="radare2",
                    success=True,
                    output=result.stdout,
                    data={"disassembly": result.stdout}
                )
        except (FileNotFoundError, subprocess.TimeoutExpired):
            pass

        # Fallback to objdump
        try:
            result = subprocess.run(
                ["objdump", "-d", "-M", "intel", challenge.file_path],
                capture_output=True,
                text=True,
                timeout=60
            )

            if result.returncode == 0:
                return ToolResult(
                    tool="objdump",
                    success=True,
                    output=result.stdout[:10000],  # Limit output
                    data={"disassembly": result.stdout}
                )
        except (FileNotFoundError, subprocess.TimeoutExpired):
            pass

        return ToolResult(
            tool="disassembly",
            success=False,
            output="Disassembly tools not available"
        )

    async def _extract_strings(self, challenge: Challenge) -> Optional[ToolResult]:
        """Extract strings from binary."""
        if not challenge.file_path:
            return None

        try:
            result = subprocess.run(
                ["strings", challenge.file_path],
                capture_output=True,
                text=True,
                timeout=30
            )

            if result.stdout:
                # Extract flags from strings
                flags = self._extract_flags(result.stdout)

                # Filter interesting strings
                interesting = []
                for line in result.stdout.split('\n'):
                    if len(line) >= 4 and any(c.isalnum() for c in line):
                        if 'flag' in line.lower() or 'pass' in line.lower() or 'key' in line.lower():
                            interesting.append(line)

                return ToolResult(
                    tool="strings",
                    success=True,
                    output="\n".join(interesting[:50]),
                    flags=flags,
                    data={"all_strings": result.stdout.split('\n')}
                )
        except (FileNotFoundError, subprocess.TimeoutExpired):
            pass

        return None

    async def _analyze_functions(self, challenge: Challenge) -> Optional[ToolResult]:
        """Analyze binary functions using nm or objdump."""
        if not challenge.file_path:
            return None

        try:
            result = subprocess.run(
                ["nm", challenge.file_path],
                capture_output=True,
                text=True,
                timeout=30
            )

            if result.stdout:
                # Look for interesting function names
                interesting_funcs = []
                for line in result.stdout.split('\n'):
                    if 'main' in line or 'flag' in line.lower() or 'check' in line.lower() or 'verify' in line.lower():
                        interesting_funcs.append(line)

                return ToolResult(
                    tool="nm",
                    success=True,
                    output="\n".join(interesting_funcs),
                    data={"functions": result.stdout.split('\n')}
                )
        except (FileNotFoundError, subprocess.TimeoutExpired):
            pass

        return None

    async def _symbolic_execute(self, challenge: Challenge) -> Optional[ToolResult]:
        """Use angr for symbolic execution (simplified)."""
        # This is a placeholder - full angr integration would be complex
        # For now, just note the capability
        return ToolResult(
            tool="angr",
            success=False,
            output="Symbolic execution not yet implemented"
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
