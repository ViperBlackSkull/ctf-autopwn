"""
CTF AutoPwn AI Agents
"""

import anthropic
from typing import Optional, List
from ctf_autopwn.solvers import Challenge, ChallengeResult


class ChallengeAnalyzer:
    """Analyzes challenges to determine attack strategy."""

    def __init__(self, api_key: Optional[str] = None):
        self.client = anthropic.Anthropic(api_key=api_key)

    async def analyze(self, challenge: Challenge) -> dict:
        """Analyze challenge and suggest approach."""
        prompt = f"""Analyze this CTF challenge and suggest an approach:

Name: {challenge.name}
Category: {challenge.category}
Description: {challenge.description}
URL: {challenge.url}
Host: {challenge.host}:{challenge.port}

Suggest:
1. What tools to use
2. What vulnerabilities to look for
3. Step-by-step approach
"""

        try:
            response = self.client.messages.create(
                model="claude-sonnet-4-20250514",
                max_tokens=1000,
                messages=[{"role": "user", "content": prompt}]
            )
            return {"analysis": response.content[0].text}
        except Exception:
            return {"analysis": "AI analysis not available"}


class AttackPlanner:
    """Plans multi-step attacks for complex challenges."""

    def __init__(self, api_key: Optional[str] = None):
        self.client = anthropic.Anthropic(api_key=api_key)

    async def plan(self, challenge: Challenge, analysis: dict) -> list[str]:
        """Create attack plan based on analysis."""
        # Simplified planning
        return [
            "Reconnaissance",
            "Vulnerability scanning",
            "Exploit development",
            "Flag extraction"
        ]


class ResultInterpreter:
    """Interprets tool outputs to extract meaning."""

    async def interpret(self, tool_output: str, tool_name: str) -> dict:
        """Interpret tool output."""
        return {
            "tool": tool_name,
            "summary": tool_output[:200],
            "findings": []
        }


class FlagValidator:
    """Validates potential flags."""

    async def validate(self, flag: str, format_hint: Optional[str] = None) -> bool:
        """Validate flag format."""
        if not flag:
            return False

        # Basic validation
        if "{" in flag and "}" in flag and 4 < len(flag) < 100:
            return True

        if format_hint:
            prefix = format_hint.split("{")[0]
            if flag.startswith(prefix):
                return True

        return False


__all__ = [
    "ChallengeAnalyzer",
    "AttackPlanner",
    "ResultInterpreter",
    "FlagValidator",
]
