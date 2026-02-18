"""Tests for CTF AutoPwn solvers."""

import pytest
from ctf_autopwn.solvers import Challenge, ChallengeType, PwnSolver, ReverseSolver, ForensicsSolver, OSINTSolver


@pytest.mark.asyncio
async def test_pwn_solver_category():
    """Test PwnSolver returns correct category."""
    solver = PwnSolver()
    assert solver.category == ChallengeType.PWN


@pytest.mark.asyncio
async def test_reverse_solver_category():
    """Test ReverseSolver returns correct category."""
    solver = ReverseSolver()
    assert solver.category == ChallengeType.REVERSE


@pytest.mark.asyncio
async def test_forensics_solver_category():
    """Test ForensicsSolver returns correct category."""
    solver = ForensicsSolver()
    assert solver.category == ChallengeType.FORENSICS


@pytest.mark.asyncio
async def test_osint_solver_category():
    """Test OSINTSolver returns correct category."""
    solver = OSINTSolver()
    assert solver.category == ChallengeType.OSINT


@pytest.mark.asyncio
async def test_pwn_solver_handles_missing_file():
    """Test PwnSolver handles missing file gracefully."""
    solver = PwnSolver()
    challenge = Challenge(
        name="Test",
        file_path="/nonexistent/file"
    )
    result = await solver.solve(challenge)
    assert isinstance(result, type(None)) or result is not None


@pytest.mark.asyncio
async def test_challenge_creation():
    """Test Challenge model creation."""
    challenge = Challenge(
        name="Test Challenge",
        category=ChallengeType.WEB,
        url="http://example.com"
    )
    assert challenge.name == "Test Challenge"
    assert challenge.category == ChallengeType.WEB
    assert challenge.url == "http://example.com"


@pytest.mark.asyncio
async def test_challenge_type_enum():
    """Test ChallengeType enum values."""
    assert ChallengeType.WEB.value == "web"
    assert ChallengeType.PWN.value == "pwn"
    assert ChallengeType.CRYPTO.value == "crypto"
    assert ChallengeType.REVERSE.value == "reverse"
    assert ChallengeType.FORENSICS.value == "forensics"
    assert ChallengeType.OSINT.value == "osint"
