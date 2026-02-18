"""
Base solver class and challenge models.
"""

from dataclasses import dataclass, field
from typing import Optional, Any
from enum import Enum


class ChallengeType(Enum):
    """Types of CTF challenges."""
    WEB = "web"
    CRYPTO = "crypto"
    PWN = "pwn"
    REVERSE = "reverse"
    FORENSICS = "forensics"
    OSINT = "osint"
    MISC = "misc"
    UNKNOWN = "unknown"


@dataclass
class Challenge:
    """Represents a CTF challenge."""
    name: str
    description: str = ""
    category: ChallengeType = ChallengeType.UNKNOWN
    file_path: Optional[str] = None
    url: Optional[str] = None
    host: Optional[str] = None
    port: Optional[int] = None
    flag_format: Optional[str] = None
    platform: Optional[str] = None
    metadata: dict = field(default_factory=dict)


@dataclass
class ToolResult:
    """Result from running a tool."""
    tool: str
    success: bool
    output: str = ""
    data: dict = field(default_factory=dict)
    flags: list = field(default_factory=list)


@dataclass
class ChallengeResult:
    """Result from solving a challenge."""
    success: bool
    flags: list[str] = field(default_factory=list)
    steps: list[ToolResult] = field(default_factory=list)
    solver: str = ""
    metadata: dict = field(default_factory=dict)


class BaseSolver:
    """Base class for all CTF solvers."""

    @property
    def category(self) -> ChallengeType:
        """Return the challenge type this solver handles."""
        return ChallengeType.MISC

    async def can_solve(self, challenge: Challenge) -> bool:
        """Check if this solver can handle the challenge."""
        if challenge.category != ChallengeType.UNKNOWN:
            return challenge.category == self.category
        return True

    async def solve(self, challenge: Challenge) -> ChallengeResult:
        """Solve the challenge. Must be implemented by subclasses."""
        raise NotImplementedError("Subclasses must implement solve()")
