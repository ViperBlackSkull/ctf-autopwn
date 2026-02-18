"""
CTF AutoPwn Orchestrator - Coordinates solvers and agents.
"""

import asyncio
from typing import Optional, List
from ctf_autopwn.solvers import Challenge, ChallengeResult, ChallengeType, get_solver, get_solvers
from ctf_autopwn.challenges.classifier import ChallengeClassifier


class CTFSolverOrchestrator:
    """Main orchestrator for CTF challenge solving."""

    def __init__(self):
        self.classifier = ChallengeClassifier()
        self.solvers = get_solvers()

    async def solve(self, challenge: Challenge) -> ChallengeResult:
        """Solve a CTF challenge."""
        # Step 1: Classify the challenge
        if challenge.category == ChallengeType.UNKNOWN:
            challenge.category = await self.classifier.classify(challenge)

        # Step 2: Get appropriate solver
        try:
            solver = get_solver(challenge.category)
        except ValueError:
            # Try any solver that can handle it
            solver = None
            for s in self.solvers:
                if await s.can_solve(challenge):
                    solver = s
                    break

            if not solver:
                return ChallengeResult(
                    success=False,
                    flags=[],
                    steps=[],
                    solver="None",
                    metadata={"error": f"No solver for category: {challenge.category}"}
                )

        # Step 3: Solve the challenge
        result = await solver.solve(challenge)

        # Step 4: Validate and format flags
        result.flags = self._validate_flags(result.flags, challenge.flag_format)

        return result

    async def solve_batch(self, challenges: List[Challenge]) -> List[ChallengeResult]:
        """Solve multiple challenges in parallel."""
        tasks = [self.solve(challenge) for challenge in challenges]
        return await asyncio.gather(*tasks)

    def _validate_flags(self, flags: List[str], format_hint: Optional[str] = None) -> List[str]:
        """Validate and format flags."""
        valid_flags = []

        # Common flag patterns
        patterns = [
            r'^flag\{[^}]+\}$',
            r'^FLAG\{[^}]+\}$',
            r'^ctf\{[^}]+\}$',
            r'^CTF\{[^}]+\}$',
            r'^picoCTF\{[^}]+\}$',
            r'^CS\{[^}]+\}$',
        ]

        for flag in flags:
            flag = flag.strip()

            # Check against patterns
            if any(regex_match(pattern, flag) for pattern in patterns):
                valid_flags.append(flag)
            # Check format hint
            elif format_hint and flag.startswith(format_hint.split('{')[0]):
                valid_flags.append(flag)
            # Accept if it looks like a flag (contains { and })
            elif '{' in flag and '}' in flag and len(flag) < 100:
                valid_flags.append(flag)

        return list(set(valid_flags))


def regex_match(pattern: str, text: str) -> bool:
    """Simple regex matching (re module placeholder)."""
    import re
    return bool(re.match(pattern, text, re.IGNORECASE))
