"""
CTF AutoPwn - Autonomous CTF Challenge Solver

This package provides automated CTF challenge solving capabilities
using Kali Linux tools and AI-powered analysis.
"""

__version__ = "0.1.0"
__author__ = "Claude Engineer"

from ctf_autopwn.models import (
    Challenge,
    ChallengeType,
    ChallengeResult,
    ToolResult,
)
from ctf_autopwn.orchestrator import CTFSolverOrchestrator
from ctf_autopwn.cli import main as cli_main

__all__ = [
    "Challenge",
    "ChallengeType",
    "ChallengeResult",
    "ToolResult",
    "CTFSolverOrchestrator",
    "cli_main",
]
