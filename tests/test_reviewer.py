"""
Tests for the Human Reviewer module.

This module tests the human review functionality for low confidence findings,
including:
- Review decision logic
- Finding status updates
- Learning rule creation
- Interactive and non-interactive modes
- Session persistence
"""

import json
import tempfile
from datetime import datetime
from pathlib import Path
from unittest.mock import patch, MagicMock

import pytest

from pentest_workflow.models import (
    Evidence,
    Finding,
    FindingSeverity,
    FindingStatus,
    LearnedRule,
    RuleAction,
    Trigger,
    Validation,
    ValidationMethod,
    ValidationResult,
)
from pentest_workflow.validators.reviewer import (
    HumanReviewer,
    ReviewDecision,
    ReviewResult,
    ReviewSession,
    ReviewStatus,
    DEFAULT_REVIEW_THRESHOLD,
    create_reviewer,
)


# Test fixtures
@pytest.fixture
def temp_storage_dir():
    """Create a temporary directory for test storage."""
    with tempfile.TemporaryDirectory() as tmpdir:
        yield Path(tmpdir)


@pytest.fixture
def sample_evidence():
    """Create sample evidence for testing."""
    return Evidence(
        command="nmap -sV 192.168.1.1",
        raw_output="PORT   STATE SERVICE VERSION\n22/tcp open  ssh     OpenSSH 7.9",
    )


@pytest.fixture
def low_confidence_finding(sample_evidence):
    """Create a finding with low confidence (< 70%)."""
    return Finding(
        id="FIND-001",
        title="Open SSH Port Detected",
        description="SSH service detected on port 22 with version OpenSSH 7.9",
        severity=FindingSeverity.MEDIUM,
        confidence=0.5,  # 50% - below threshold
        status=FindingStatus.PENDING_REVIEW,
        affected_hosts=["192.168.1.1"],
        evidence=sample_evidence,
    )


@pytest.fixture
def medium_confidence_finding(sample_evidence):
    """Create a finding with medium confidence (70-90%)."""
    return Finding(
        id="FIND-002",
        title="Outdated SSL Certificate",
        description="SSL certificate expires soon",
        severity=FindingSeverity.LOW,
        confidence=0.75,  # 75% - at/above threshold
        status=FindingStatus.PENDING_REVIEW,
        affected_hosts=["192.168.1.1"],
        evidence=sample_evidence,
    )


@pytest.fixture
def high_confidence_finding(sample_evidence):
    """Create a finding with high confidence (> 90%)."""
    return Finding(
        id="FIND-003",
        title="Critical Vulnerability",
        description="Critical remote code execution vulnerability",
        severity=FindingSeverity.CRITICAL,
        confidence=0.95,  # 95% - well above threshold
        status=FindingStatus.PENDING_REVIEW,
        affected_hosts=["192.168.1.1"],
        evidence=sample_evidence,
    )


@pytest.fixture
def very_low_confidence_finding(sample_evidence):
    """Create a finding with very low confidence (< 50%)."""
    return Finding(
        id="FIND-004",
        title="Potential Anomaly",
        description="Unusual network traffic pattern detected",
        severity=FindingSeverity.INFO,
        confidence=0.25,  # 25% - well below threshold
        status=FindingStatus.PENDING_REVIEW,
        affected_hosts=["192.168.1.1"],
        evidence=sample_evidence,
    )


class TestHumanReviewerInit:
    """Tests for HumanReviewer initialization."""

    def test_default_initialization(self, temp_storage_dir):
        """Test default initialization of HumanReviewer."""
        reviewer = HumanReviewer(storage_dir=temp_storage_dir)

        assert reviewer.review_threshold == DEFAULT_REVIEW_THRESHOLD
        assert reviewer.interactive is True
        assert reviewer.storage_dir == temp_storage_dir

    def test_custom_threshold(self, temp_storage_dir):
        """Test initialization with custom threshold."""
        reviewer = HumanReviewer(
            review_threshold=0.8,
            storage_dir=temp_storage_dir,
        )

        assert reviewer.review_threshold == 0.8

    def test_invalid_threshold_raises(self, temp_storage_dir):
        """Test that invalid threshold raises ValueError."""
        with pytest.raises(ValueError, match="must be between 0.0 and 1.0"):
            HumanReviewer(review_threshold=1.5, storage_dir=temp_storage_dir)

        with pytest.raises(ValueError, match="must be between 0.0 and 1.0"):
            HumanReviewer(review_threshold=-0.1, storage_dir=temp_storage_dir)

    def test_non_interactive_mode(self, temp_storage_dir):
        """Test initialization with non-interactive mode."""
        reviewer = HumanReviewer(
            interactive=False,
            storage_dir=temp_storage_dir,
        )

        assert reviewer.interactive is False

    def test_storage_directory_created(self):
        """Test that storage directory is created if it doesn't exist."""
        with tempfile.TemporaryDirectory() as tmpdir:
            storage_path = Path(tmpdir) / "new_dir" / "reviews"
            reviewer = HumanReviewer(storage_dir=storage_path)

            assert storage_path.exists()
            assert storage_path.is_dir()


class TestNeedsReview:
    """Tests for the needs_review method."""

    def test_low_confidence_needs_review(self, temp_storage_dir, low_confidence_finding):
        """Test that low confidence findings need review."""
        reviewer = HumanReviewer(storage_dir=temp_storage_dir)

        assert reviewer.needs_review(low_confidence_finding) is True

    def test_medium_confidence_no_review(self, temp_storage_dir, medium_confidence_finding):
        """Test that medium confidence findings (>= threshold) don't need review."""
        reviewer = HumanReviewer(storage_dir=temp_storage_dir)

        assert reviewer.needs_review(medium_confidence_finding) is False

    def test_high_confidence_no_review(self, temp_storage_dir, high_confidence_finding):
        """Test that high confidence findings don't need review."""
        reviewer = HumanReviewer(storage_dir=temp_storage_dir)

        assert reviewer.needs_review(high_confidence_finding) is False

    def test_custom_threshold_affects_review(self, temp_storage_dir, medium_confidence_finding):
        """Test that custom threshold affects which findings need review."""
        # With default threshold (0.7), medium confidence (0.75) doesn't need review
        reviewer_default = HumanReviewer(storage_dir=temp_storage_dir)
        assert reviewer_default.needs_review(medium_confidence_finding) is False

        # With higher threshold (0.8), medium confidence (0.75) needs review
        reviewer_high = HumanReviewer(review_threshold=0.8, storage_dir=temp_storage_dir)
        assert reviewer_high.needs_review(medium_confidence_finding) is True

    def test_already_reviewed_via_tags(self, temp_storage_dir, sample_evidence):
        """Test that already reviewed findings (via tags) don't need review again."""
        reviewer = HumanReviewer(storage_dir=temp_storage_dir)

        # Create a finding with the 'reviewed' tag
        reviewed_finding = Finding(
            id="FIND-REVIEWED",
            title="Already Reviewed Finding",
            severity=FindingSeverity.MEDIUM,
            confidence=0.5,  # Low confidence but already reviewed
            tags=["reviewed"],
            evidence=sample_evidence,
        )

        assert reviewer.needs_review(reviewed_finding) is False

    def test_auto_accepted_via_tags(self, temp_storage_dir, sample_evidence):
        """Test that auto-accepted findings (via tags) don't need review."""
        reviewer = HumanReviewer(storage_dir=temp_storage_dir)

        # Create a finding with the 'auto-accepted' tag
        auto_accepted_finding = Finding(
            id="FIND-AUTO",
            title="Auto Accepted Finding",
            severity=FindingSeverity.MEDIUM,
            confidence=0.5,  # Low confidence but auto-accepted
            tags=["auto-accepted"],
            evidence=sample_evidence,
        )

        assert reviewer.needs_review(auto_accepted_finding) is False

    def test_confirmed_status_no_review(self, temp_storage_dir, sample_evidence):
        """Test that confirmed findings don't need review."""
        reviewer = HumanReviewer(storage_dir=temp_storage_dir)

        # Create a confirmed finding
        confirmed_finding = Finding(
            id="FIND-CONFIRMED",
            title="Confirmed Finding",
            severity=FindingSeverity.MEDIUM,
            confidence=0.5,  # Low confidence but already confirmed
            status=FindingStatus.CONFIRMED,
            evidence=sample_evidence,
        )

        assert reviewer.needs_review(confirmed_finding) is False

    def test_rejected_status_no_review(self, temp_storage_dir, sample_evidence):
        """Test that rejected/false-positive findings don't need review."""
        reviewer = HumanReviewer(storage_dir=temp_storage_dir)

        # Create a rejected finding
        rejected_finding = Finding(
            id="FIND-REJECTED",
            title="Rejected Finding",
            severity=FindingSeverity.MEDIUM,
            confidence=0.5,  # Low confidence but already rejected
            status=FindingStatus.FALSE_POSITIVE,
            evidence=sample_evidence,
        )

        assert reviewer.needs_review(rejected_finding) is False


class TestGetReviewCandidates:
    """Tests for the get_review_candidates method."""

    def test_filter_findings(
        self,
        temp_storage_dir,
        low_confidence_finding,
        medium_confidence_finding,
        high_confidence_finding,
    ):
        """Test filtering findings that need review."""
        reviewer = HumanReviewer(storage_dir=temp_storage_dir)

        findings = [low_confidence_finding, medium_confidence_finding, high_confidence_finding]
        candidates = reviewer.get_review_candidates(findings)

        assert len(candidates) == 1
        assert candidates[0].id == "FIND-001"

    def test_empty_findings_list(self, temp_storage_dir):
        """Test with empty findings list."""
        reviewer = HumanReviewer(storage_dir=temp_storage_dir)

        candidates = reviewer.get_review_candidates([])
        assert candidates == []

    def test_all_need_review(self, temp_storage_dir, low_confidence_finding, very_low_confidence_finding):
        """Test when all findings need review."""
        reviewer = HumanReviewer(storage_dir=temp_storage_dir)

        findings = [low_confidence_finding, very_low_confidence_finding]
        candidates = reviewer.get_review_candidates(findings)

        assert len(candidates) == 2


class TestReviewDecision:
    """Tests for review decision processing."""

    def test_accept_decision(self, temp_storage_dir, low_confidence_finding):
        """Test that accept decision updates finding correctly."""
        reviewer = HumanReviewer(storage_dir=temp_storage_dir)

        result = reviewer.update_finding_from_decision(
            low_confidence_finding,
            ReviewDecision.ACCEPT,
            0.5,
            "Verified manually"
        )

        assert result.decision == ReviewDecision.ACCEPT
        assert result.status == ReviewStatus.REVIEWED
        assert result.finding_id == "FIND-001"
        assert result.reviewer_note == "Verified manually"
        assert low_confidence_finding.status == FindingStatus.CONFIRMED
        assert low_confidence_finding.validation is not None
        assert low_confidence_finding.validation.method == ValidationMethod.MANUAL
        assert low_confidence_finding.validation.result == ValidationResult.CONFIRMED
        assert low_confidence_finding.validation.confidence == 1.0

    def test_reject_decision(self, temp_storage_dir, low_confidence_finding):
        """Test that reject decision updates finding correctly."""
        reviewer = HumanReviewer(storage_dir=temp_storage_dir)

        result = reviewer.update_finding_from_decision(
            low_confidence_finding,
            ReviewDecision.REJECT,
            0.5,
            "False positive"
        )

        assert result.decision == ReviewDecision.REJECT
        assert result.status == ReviewStatus.REVIEWED
        assert result.finding_id == "FIND-001"
        assert result.created_rule_id is not None  # Rule should be created
        assert low_confidence_finding.status == FindingStatus.FALSE_POSITIVE
        assert low_confidence_finding.validation.result == ValidationResult.CANNOT_REPRODUCE
        assert low_confidence_finding.validation.confidence == 0.0

    def test_skip_decision(self, temp_storage_dir, low_confidence_finding):
        """Test that skip decision keeps finding pending."""
        reviewer = HumanReviewer(storage_dir=temp_storage_dir)

        result = reviewer.update_finding_from_decision(
            low_confidence_finding,
            ReviewDecision.SKIP,
            0.5,
            None
        )

        assert result.decision == ReviewDecision.SKIP
        assert result.status == ReviewStatus.SKIPPED
        assert low_confidence_finding.status == FindingStatus.PENDING_REVIEW


class TestLearningRuleCreation:
    """Tests for learning rule creation from rejected findings."""

    def test_create_rule_from_rejection(self, temp_storage_dir, low_confidence_finding):
        """Test that rejecting a finding creates a learning rule."""
        reviewer = HumanReviewer(storage_dir=temp_storage_dir)

        rule = reviewer.create_learning_rule(
            low_confidence_finding,
            "False positive - service is expected"
        )

        assert rule is not None
        assert isinstance(rule, LearnedRule)
        assert rule.action == RuleAction.SKIP
        assert rule.source_finding_id == "FIND-001"
        assert "False positive" in rule.reason

    def test_custom_rule_creator(self, temp_storage_dir, low_confidence_finding):
        """Test using custom rule creator callback."""
        reviewer = HumanReviewer(storage_dir=temp_storage_dir)

        custom_rule = LearnedRule(
            id="custom-rule-001",
            pattern="custom-pattern",
            trigger=Trigger(),
            action=RuleAction.FLAG,
            reason="Custom rule",
        )

        def custom_creator(finding, reason):
            return custom_rule

        reviewer.set_rule_creator(custom_creator)
        rule = reviewer.create_learning_rule(low_confidence_finding, "test")

        assert rule == custom_rule


class TestNonInteractiveMode:
    """Tests for non-interactive (auto-accept) mode."""

    def test_auto_accept_in_non_interactive(self, temp_storage_dir, low_confidence_finding):
        """Test that non-interactive mode auto-accepts findings."""
        reviewer = HumanReviewer(interactive=False, storage_dir=temp_storage_dir)

        result = reviewer.review_finding(low_confidence_finding)

        assert result.decision == ReviewDecision.ACCEPT
        assert result.status == ReviewStatus.AUTO_ACCEPTED
        assert low_confidence_finding.status == FindingStatus.CONFIRMED

    def test_auto_accept_with_custom_note(self, temp_storage_dir, low_confidence_finding):
        """Test auto-accept adds appropriate note."""
        reviewer = HumanReviewer(interactive=False, storage_dir=temp_storage_dir)

        result = reviewer.review_finding(low_confidence_finding)

        assert "Auto-accepted" in result.reviewer_note
        assert "--no-interactive" in result.reviewer_note


class TestInteractiveMode:
    """Tests for interactive mode with mocked prompts."""

    def test_interactive_accept(self, temp_storage_dir, low_confidence_finding):
        """Test interactive mode with accept choice."""
        reviewer = HumanReviewer(interactive=True, storage_dir=temp_storage_dir)

        # Mock the prompt callback
        decisions = [ReviewDecision.ACCEPT]
        reviewer.set_prompt_callback(lambda f, c: decisions.pop(0))
        reviewer.set_display_callback(lambda f, c, r: None)  # Suppress display

        result = reviewer.review_finding(low_confidence_finding)

        assert result.decision == ReviewDecision.ACCEPT
        assert result.status == ReviewStatus.REVIEWED

    def test_interactive_reject(self, temp_storage_dir, low_confidence_finding):
        """Test interactive mode with reject choice."""
        reviewer = HumanReviewer(interactive=True, storage_dir=temp_storage_dir)

        reviewer.set_prompt_callback(lambda f, c: ReviewDecision.REJECT)
        reviewer.set_display_callback(lambda f, c, r: None)

        result = reviewer.review_finding(low_confidence_finding)

        assert result.decision == ReviewDecision.REJECT
        assert result.created_rule_id is not None

    def test_interactive_skip(self, temp_storage_dir, low_confidence_finding):
        """Test interactive mode with skip choice."""
        reviewer = HumanReviewer(interactive=True, storage_dir=temp_storage_dir)

        reviewer.set_prompt_callback(lambda f, c: ReviewDecision.SKIP)
        reviewer.set_display_callback(lambda f, c, r: None)

        result = reviewer.review_finding(low_confidence_finding)

        assert result.decision == ReviewDecision.SKIP
        assert result.status == ReviewStatus.SKIPPED


class TestReviewSession:
    """Tests for review session management."""

    def test_review_multiple_findings(
        self,
        temp_storage_dir,
        low_confidence_finding,
        very_low_confidence_finding,
        medium_confidence_finding,
    ):
        """Test reviewing multiple findings in a session."""
        reviewer = HumanReviewer(interactive=False, storage_dir=temp_storage_dir)

        findings = [low_confidence_finding, very_low_confidence_finding, medium_confidence_finding]
        session = reviewer.review_findings(findings, session_id="test-session")

        assert session.session_id == "test-session"
        assert session.total_findings == 3
        assert session.reviewed_findings == 2  # Only low confidence ones
        assert session.auto_accepted == 2  # Non-interactive mode
        assert len(session.results) == 2

    def test_session_persistence(self, temp_storage_dir, low_confidence_finding):
        """Test that session is saved to disk."""
        reviewer = HumanReviewer(interactive=False, storage_dir=temp_storage_dir)

        session = reviewer.review_findings(
            [low_confidence_finding],
            session_id="persist-test"
        )

        # Check session file exists
        session_file = temp_storage_dir / "persist-test.json"
        assert session_file.exists()

        # Verify content
        with open(session_file) as f:
            data = json.load(f)

        assert data["session_id"] == "persist-test"
        assert len(data["results"]) == 1

    def test_load_session(self, temp_storage_dir, low_confidence_finding):
        """Test loading a previous session."""
        reviewer = HumanReviewer(interactive=False, storage_dir=temp_storage_dir)

        # Create and save a session
        original_session = reviewer.review_findings(
            [low_confidence_finding],
            session_id="load-test"
        )

        # Load the session
        loaded_session = reviewer.load_session("load-test")

        assert loaded_session is not None
        assert loaded_session.session_id == original_session.session_id
        assert loaded_session.total_findings == original_session.total_findings
        assert len(loaded_session.results) == len(original_session.results)

    def test_load_nonexistent_session(self, temp_storage_dir):
        """Test loading a session that doesn't exist."""
        reviewer = HumanReviewer(storage_dir=temp_storage_dir)

        session = reviewer.load_session("nonexistent")
        assert session is None


class TestDisplayFinding:
    """Tests for finding display functionality."""

    def test_display_finding_output(self, temp_storage_dir, low_confidence_finding, capsys):
        """Test that display_finding produces output."""
        reviewer = HumanReviewer(storage_dir=temp_storage_dir)

        reviewer.display_finding(low_confidence_finding, 0.5, "Low confidence")

        captured = capsys.readouterr()
        assert "FIND-001" in captured.out
        assert "Open SSH Port Detected" in captured.out
        assert "50.0%" in captured.out
        assert "Low confidence" in captured.out

    def test_custom_display_callback(self, temp_storage_dir, low_confidence_finding):
        """Test using custom display callback."""
        reviewer = HumanReviewer(storage_dir=temp_storage_dir)

        display_calls = []

        def custom_display(finding, confidence, reason):
            display_calls.append({
                "id": finding.id,
                "confidence": confidence,
                "reason": reason,
            })

        reviewer.set_display_callback(custom_display)
        reviewer.display_finding(low_confidence_finding, 0.5, "Test")

        assert len(display_calls) == 1
        assert display_calls[0]["id"] == "FIND-001"
        assert display_calls[0]["confidence"] == 0.5


class TestFactoryFunction:
    """Tests for the create_reviewer factory function."""

    def test_create_reviewer_defaults(self, temp_storage_dir):
        """Test factory function with default values."""
        reviewer = create_reviewer(storage_dir=temp_storage_dir)

        assert isinstance(reviewer, HumanReviewer)
        assert reviewer.review_threshold == DEFAULT_REVIEW_THRESHOLD
        assert reviewer.interactive is True

    def test_create_reviewer_custom(self, temp_storage_dir):
        """Test factory function with custom values."""
        reviewer = create_reviewer(
            confidence_threshold=0.8,
            interactive=False,
            storage_dir=temp_storage_dir,
        )

        assert reviewer.review_threshold == 0.8
        assert reviewer.interactive is False


class TestConfidenceThresholds:
    """Tests for different confidence thresholds."""

    @pytest.mark.parametrize("confidence,threshold,needs_review", [
        (0.65, 0.70, True),   # Below threshold - needs review
        (0.70, 0.70, False),  # At threshold - no review
        (0.71, 0.70, False),  # Above threshold - no review
        (0.50, 0.70, True),   # Well below - needs review
        (0.95, 0.70, False),  # High confidence - no review
        (0.69, 0.70, True),   # Just below - needs review
    ])
    def test_various_thresholds(
        self,
        temp_storage_dir,
        sample_evidence,
        confidence,
        threshold,
        needs_review
    ):
        """Test review decisions at various confidence and threshold combinations."""
        reviewer = HumanReviewer(review_threshold=threshold, storage_dir=temp_storage_dir)

        finding = Finding(
            id="TEST-001",
            title="Test Finding",
            severity=FindingSeverity.MEDIUM,
            confidence=confidence,
            evidence=sample_evidence,
        )

        assert reviewer.needs_review(finding) == needs_review


class TestBatchReview:
    """Tests for batch review functionality."""

    def test_batch_review_mixed_findings(self, temp_storage_dir, sample_evidence):
        """Test batch review with findings at various confidence levels."""
        reviewer = HumanReviewer(storage_dir=temp_storage_dir)

        # Create findings at different confidence levels
        findings = [
            Finding(
                id=f"FIND-{i:03d}",
                title=f"Finding {i}",
                severity=FindingSeverity.MEDIUM,
                confidence=0.3 + (i * 0.1),  # 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9
                evidence=sample_evidence,
            )
            for i in range(7)
        ]

        # With threshold of 0.7, first 4 findings (0.3-0.6) should need review
        candidates = reviewer.get_review_candidates(findings)
        assert len(candidates) == 4

    def test_session_counters(self, temp_storage_dir, sample_evidence):
        """Test that session counters are updated correctly."""
        reviewer = HumanReviewer(storage_dir=temp_storage_dir)

        # Set up callback to make different decisions
        decisions = [
            ReviewDecision.ACCEPT,
            ReviewDecision.REJECT,
            ReviewDecision.SKIP,
        ]
        reviewer.set_prompt_callback(lambda f, c: decisions.pop(0) if decisions else ReviewDecision.ACCEPT)
        reviewer.set_display_callback(lambda f, c, r: None)

        findings = [
            Finding(
                id=f"FIND-{i}",
                title=f"Finding {i}",
                severity=FindingSeverity.MEDIUM,
                confidence=0.5,  # All below threshold
                evidence=sample_evidence,
            )
            for i in range(3)
        ]

        session = reviewer.review_findings(findings)

        assert session.accepted == 1
        assert session.rejected == 1
        assert session.skipped == 1


class TestEdgeCases:
    """Tests for edge cases and error handling."""

    def test_finding_with_no_description(self, temp_storage_dir, sample_evidence):
        """Test reviewing a finding without description."""
        reviewer = HumanReviewer(storage_dir=temp_storage_dir)

        finding = Finding(
            id="FIND-NO-DESC",
            title="No Description Finding",
            description=None,
            severity=FindingSeverity.LOW,
            confidence=0.5,
            evidence=sample_evidence,
        )

        result = reviewer.update_finding_from_decision(
            finding,
            ReviewDecision.ACCEPT,
            0.5,
            None
        )

        assert result.decision == ReviewDecision.ACCEPT

    def test_finding_with_many_hosts(self, temp_storage_dir, sample_evidence):
        """Test displaying finding with many affected hosts."""
        reviewer = HumanReviewer(storage_dir=temp_storage_dir)

        finding = Finding(
            id="FIND-MANY-HOSTS",
            title="Many Hosts Finding",
            severity=FindingSeverity.HIGH,
            confidence=0.4,
            affected_hosts=[f"192.168.1.{i}" for i in range(20)],
            evidence=sample_evidence,
        )

        # Should not raise an error
        reviewer.display_finding(finding, 0.4, "Test")

    def test_finding_with_existing_validation(self, temp_storage_dir, sample_evidence):
        """Test reviewing a finding that already has validation data."""
        reviewer = HumanReviewer(storage_dir=temp_storage_dir)

        finding = Finding(
            id="FIND-VALIDATED",
            title="Previously Validated",
            severity=FindingSeverity.MEDIUM,
            confidence=0.4,
            evidence=sample_evidence,
            validation=Validation(
                method=ValidationMethod.RE_RUN,
                result=ValidationResult.UNCERTAIN,
                details="Previous validation was uncertain",
            ),
        )

        result = reviewer.update_finding_from_decision(
            finding,
            ReviewDecision.ACCEPT,
            0.4,
            "Manual verification"
        )

        # Should update the validation
        assert finding.validation.method == ValidationMethod.MANUAL
        assert finding.validation.result == ValidationResult.CONFIRMED

    def test_zero_confidence(self, temp_storage_dir, sample_evidence):
        """Test reviewing a finding with zero confidence."""
        reviewer = HumanReviewer(storage_dir=temp_storage_dir)

        finding = Finding(
            id="FIND-ZERO",
            title="Zero Confidence",
            severity=FindingSeverity.INFO,
            confidence=0.0,
            evidence=sample_evidence,
        )

        assert reviewer.needs_review(finding) is True

    def test_perfect_confidence(self, temp_storage_dir, sample_evidence):
        """Test that perfect confidence doesn't need review."""
        reviewer = HumanReviewer(storage_dir=temp_storage_dir)

        finding = Finding(
            id="FIND-PERFECT",
            title="Perfect Confidence",
            severity=FindingSeverity.CRITICAL,
            confidence=1.0,
            evidence=sample_evidence,
        )

        assert reviewer.needs_review(finding) is False
