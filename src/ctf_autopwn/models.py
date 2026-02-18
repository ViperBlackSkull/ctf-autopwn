"""
CTF AutoPwn Models - Re-export from solvers for backward compatibility.
"""

from ctf_autopwn.solvers.base import (
    Challenge,
    ChallengeType,
    ChallengeResult,
    ToolResult,
)

__all__ = [
    "Challenge",
    "ChallengeType",
    "ChallengeResult",
    "ToolResult",
]
