"""
CTF AutoPwn Solvers
"""

from .base import BaseSolver, Challenge, ChallengeResult, ToolResult, ChallengeType
from .pwn import PwnSolver
from .reverse import ReverseSolver
from .forensics import ForensicsSolver
from .osint import OSINTSolver

__all__ = [
    "BaseSolver",
    "Challenge",
    "ChallengeResult",
    "ToolResult",
    "ChallengeType",
    "PwnSolver",
    "ReverseSolver",
    "ForensicsSolver",
    "OSINTSolver",
]

# Solver registry
SOLVERS = [
    PwnSolver(),
    ReverseSolver(),
    ForensicsSolver(),
    OSINTSolver(),
]


def get_solver(category: ChallengeType) -> BaseSolver:
    """Get solver for a specific category."""
    for solver in SOLVERS:
        if solver.category == category:
            return solver
    raise ValueError(f"No solver for category: {category}")


def get_solvers() -> list[BaseSolver]:
    """Get all available solvers."""
    return SOLVERS
