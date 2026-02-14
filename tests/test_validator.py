"""
Unit tests for finding validation - Task 050.

This module tests the FindingValidator class for validating findings
by re-running detection commands, calculating confidence scores,
and handling low-confidence findings with human review prompts.

Acceptance Criteria:
- test_validate_reproducible() tests confirmed findings
- test_validate_non_reproducible() tests uncertain findings
- test_confidence_scoring() tests confidence calculation
- test_human_review_prompt() tests low confidence handling
"""

import pytest
from unittest.mock import patch, MagicMock
from datetime import datetime

from pentest_workflow.models import (
    Evidence,
    Finding,
    FindingSeverity,
    FindingStatus,
    Validation,
    ValidationMethod,
    ValidationResult,
)
from pentest_workflow.validators.finding_validator import (
    FindingValidator,
    ValidationResultData,
)
from pentest_workflow.validators.reviewer import (
    HumanReviewer,
    ReviewDecision,
    ReviewStatus,
)


class TestValidateReproducible:
    """
    Tests for validating reproducible findings.

    Acceptance Criteria: test_validate_reproducible() tests confirmed findings
    """

    @pytest.fixture
    def validator(self):
        """Create a validator instance."""
        return FindingValidator()

    @pytest.fixture
    def reproducible_finding(self):
        """Create a finding that should be reproducible."""
        return Finding(
            id="FIND-REPRODUCIBLE-001",
            title="Reproducible Finding",
            description="A finding that can be reproduced",
            severity=FindingSeverity.HIGH,
            confidence=0.85,
            status=FindingStatus.PENDING_REVIEW,
            affected_hosts=["192.168.1.1"],
            evidence=Evidence(
                command="echo 'consistent output'",
                raw_output="consistent output\n",
            ),
        )

    @pytest.mark.asyncio
    async def test_validate_reproducible_returns_confirmed(self, validator, reproducible_finding):
        """Test that a reproducible finding returns CONFIRMED result."""
        result = await validator.validate(reproducible_finding)

        assert result.result == ValidationResult.CONFIRMED
        assert result.confidence >= 0.7

    @pytest.mark.asyncio
    async def test_validate_reproducible_has_high_similarity(self, validator, reproducible_finding):
        """Test that reproducible findings have high similarity scores."""
        result = await validator.validate(reproducible_finding)

        assert result.similarity_score is not None
        assert result.similarity_score >= validator.similarity_threshold

    @pytest.mark.asyncio
    async def test_validate_reproducible_command_executed(self, validator, reproducible_finding):
        """Test that the command is recorded as executed."""
        result = await validator.validate(reproducible_finding)

        assert result.command_executed == "echo 'consistent output'"
        assert result.execution_error is None

    @pytest.mark.asyncio
    async def test_validate_reproducible_details_message(self, validator, reproducible_finding):
        """Test that reproducible findings have appropriate details message."""
        result = await validator.validate(reproducible_finding)

        assert result.details is not None
        assert "reproducible" in result.details.lower()

    @pytest.mark.asyncio
    async def test_validate_reproducible_updates_finding(self, validator, reproducible_finding):
        """Test that validation can be set on reproducible finding."""
        result = await validator.validate(reproducible_finding)

        # Manually update the finding with validation (as validate_and_update does)
        reproducible_finding.validation = Validation(
            method=ValidationMethod.RE_RUN,
            result=result.result,
            details=result.details,
            confidence=result.confidence,
        )

        assert reproducible_finding.validation is not None
        assert reproducible_finding.validation.result == ValidationResult.CONFIRMED
        assert reproducible_finding.validation.method == ValidationMethod.RE_RUN


class TestValidateNonReproducible:
    """
    Tests for validating non-reproducible/uncertain findings.

    Acceptance Criteria: test_validate_non_reproducible() tests uncertain findings
    """

    @pytest.fixture
    def validator(self):
        """Create a validator instance."""
        return FindingValidator()

    @pytest.fixture
    def non_reproducible_finding(self):
        """Create a finding that cannot be reproduced (different output)."""
        return Finding(
            id="FIND-NON-REPRODUCIBLE-001",
            title="Non-Reproducible Finding",
            description="A finding that produces different output",
            severity=FindingSeverity.MEDIUM,
            confidence=0.6,
            status=FindingStatus.PENDING_REVIEW,
            affected_hosts=["192.168.1.1"],
            evidence=Evidence(
                command="date +%s",  # Timestamp produces different output each run
                raw_output="0000000000",  # Fake old timestamp
            ),
        )

    @pytest.fixture
    def uncertain_finding_no_command(self):
        """Create a finding without a command (uncertain)."""
        return Finding(
            id="FIND-UNCERTAIN-001",
            title="Uncertain Finding - No Command",
            description="A finding with no command to re-run",
            severity=FindingSeverity.LOW,
            confidence=0.5,
            status=FindingStatus.PENDING_REVIEW,
            evidence=Evidence(
                command="",
                raw_output="some output",
            ),
        )

    @pytest.fixture
    def uncertain_finding_nonexistent_tool(self):
        """Create a finding with a non-existent tool (uncertain)."""
        return Finding(
            id="FIND-UNCERTAIN-002",
            title="Uncertain Finding - Missing Tool",
            description="A finding using a tool that doesn't exist",
            severity=FindingSeverity.LOW,
            confidence=0.4,
            status=FindingStatus.PENDING_REVIEW,
            evidence=Evidence(
                command="nonexistent_tool_xyz_12345 --scan",
                raw_output="fake output",
            ),
        )

    @pytest.mark.asyncio
    async def test_validate_different_output_cannot_reproduce(self, validator, non_reproducible_finding):
        """Test that findings with different output are marked CANNOT_REPRODUCE."""
        result = await validator.validate(non_reproducible_finding)

        assert result.result == ValidationResult.CANNOT_REPRODUCE
        assert result.similarity_score is not None
        assert result.similarity_score < validator.similarity_threshold

    @pytest.mark.asyncio
    async def test_validate_different_output_has_details(self, validator, non_reproducible_finding):
        """Test that non-reproducible findings have appropriate details."""
        result = await validator.validate(non_reproducible_finding)

        assert result.details is not None
        assert "differs" in result.details.lower() or "reproduce" in result.details.lower()

    @pytest.mark.asyncio
    async def test_validate_no_command_returns_uncertain(self, validator, uncertain_finding_no_command):
        """Test that findings without a command return UNCERTAIN."""
        result = await validator.validate(uncertain_finding_no_command)

        assert result.result == ValidationResult.UNCERTAIN
        assert result.confidence == 0.0

    @pytest.mark.asyncio
    async def test_validate_no_command_has_error(self, validator, uncertain_finding_no_command):
        """Test that missing command has execution error."""
        result = await validator.validate(uncertain_finding_no_command)

        assert result.execution_error is not None
        assert "command" in result.execution_error.lower()

    @pytest.mark.asyncio
    async def test_validate_nonexistent_tool_returns_uncertain(self, validator, uncertain_finding_nonexistent_tool):
        """Test that findings with missing tool return UNCERTAIN."""
        result = await validator.validate(uncertain_finding_nonexistent_tool)

        assert result.result == ValidationResult.UNCERTAIN
        assert "not found" in result.execution_error.lower()

    @pytest.mark.asyncio
    async def test_validate_non_reproducible_updates_finding(self, validator, non_reproducible_finding):
        """Test that validation can be set with CANNOT_REPRODUCE on finding."""
        result = await validator.validate(non_reproducible_finding)

        # Manually update the finding with validation (as validate_and_update does)
        non_reproducible_finding.validation = Validation(
            method=ValidationMethod.RE_RUN,
            result=result.result,
            details=result.details,
            confidence=result.confidence,
        )

        assert non_reproducible_finding.validation is not None
        assert non_reproducible_finding.validation.result == ValidationResult.CANNOT_REPRODUCE


class TestConfidenceScoring:
    """
    Tests for confidence score calculation.

    Acceptance Criteria: test_confidence_scoring() tests confidence calculation
    """

    @pytest.fixture
    def validator(self):
        """Create a validator instance."""
        return FindingValidator()

    @pytest.mark.asyncio
    async def test_exact_match_confidence_is_maximum(self, validator):
        """Test that exact output match results in confidence of 1.0."""
        finding = Finding(
            id="CONF-001",
            title="Exact Match",
            severity=FindingSeverity.HIGH,
            confidence=0.9,
            evidence=Evidence(
                command="echo 'exact match'",
                raw_output="exact match\n",
            ),
        )
        result = await validator.validate(finding)

        assert result.similarity_score == 1.0
        assert result.confidence == 1.0

    @pytest.mark.asyncio
    async def test_partial_match_reduced_confidence(self, validator):
        """Test that partial matches have reduced confidence."""
        finding = Finding(
            id="CONF-002",
            title="Partial Match",
            severity=FindingSeverity.MEDIUM,
            confidence=0.7,
            evidence=Evidence(
                command="echo 'hello world'",
                raw_output="different output entirely\n",
            ),
        )
        result = await validator.validate(finding)

        assert result.confidence < 1.0
        # Should be CANNOT_REPRODUCE for very different output
        assert result.result == ValidationResult.CANNOT_REPRODUCE

    @pytest.mark.asyncio
    async def test_confidence_within_valid_range(self, validator):
        """Test that confidence is always between 0.0 and 1.0."""
        finding = Finding(
            id="CONF-003",
            title="Range Test",
            severity=FindingSeverity.LOW,
            confidence=0.5,
            evidence=Evidence(
                command="echo 'test'",
                raw_output="test\n",
            ),
        )
        result = await validator.validate(finding)

        assert 0.0 <= result.confidence <= 1.0

    def test_calculate_confidence_exact_match(self, validator):
        """Test _calculate_confidence returns 1.0 for exact match with success."""
        confidence = validator._calculate_confidence(1.0, True)
        assert confidence == 1.0

    def test_calculate_confidence_zero_similarity(self, validator):
        """Test _calculate_confidence returns 0.0 for zero similarity."""
        confidence = validator._calculate_confidence(0.0, True)
        assert confidence == 0.0

    def test_calculate_confidence_failure_reduces_score(self, validator):
        """Test that command failure reduces confidence score."""
        confidence_success = validator._calculate_confidence(0.8, True)
        confidence_failure = validator._calculate_confidence(0.8, False)

        assert confidence_failure < confidence_success

    def test_calculate_confidence_bounds(self, validator):
        """Test that confidence stays within bounds even with adjustments."""
        # Test various inputs
        for similarity in [0.0, 0.25, 0.5, 0.75, 1.0]:
            for success in [True, False]:
                confidence = validator._calculate_confidence(similarity, success)
                assert 0.0 <= confidence <= 1.0, \
                    f"Confidence {confidence} out of bounds for similarity={similarity}, success={success}"

    @pytest.mark.asyncio
    async def test_confidence_stored_in_validation(self, validator):
        """Test that confidence is stored in finding's validation."""
        finding = Finding(
            id="CONF-004",
            title="Storage Test",
            severity=FindingSeverity.MEDIUM,
            confidence=0.6,
            evidence=Evidence(
                command="echo 'store test'",
                raw_output="store test\n",
            ),
        )

        result = await validator.validate(finding)

        # Manually update the finding with validation (as validate_and_update does)
        finding.validation = Validation(
            method=ValidationMethod.RE_RUN,
            result=result.result,
            details=result.details,
            confidence=result.confidence,
        )

        assert finding.validation is not None
        assert finding.validation.confidence is not None
        assert 0.0 <= finding.validation.confidence <= 1.0

    def test_similarity_identical_outputs(self, validator):
        """Test _calculate_similarity returns 1.0 for identical outputs."""
        output = "test output line 1\ntest output line 2"
        similarity = validator._calculate_similarity(output, output)
        assert similarity == 1.0

    def test_similarity_completely_different(self, validator):
        """Test _calculate_similarity returns low value for different outputs."""
        similarity = validator._calculate_similarity("aaaaa", "bbbbb")
        assert similarity < 0.5

    def test_similarity_empty_outputs(self, validator):
        """Test _calculate_similarity handles empty outputs."""
        assert validator._calculate_similarity("", "") == 1.0
        assert validator._calculate_similarity("test", "") == 0.0
        assert validator._calculate_similarity("", "test") == 0.0


class TestHumanReviewPrompt:
    """
    Tests for human review prompt on low-confidence findings.

    Acceptance Criteria: test_human_review_prompt() tests low confidence handling
    """

    @pytest.fixture
    def reviewer(self, tmp_path):
        """Create a reviewer instance with temp storage."""
        return HumanReviewer(storage_dir=tmp_path)

    @pytest.fixture
    def low_confidence_finding(self):
        """Create a finding with low confidence."""
        return Finding(
            id="LOW-CONF-001",
            title="Low Confidence Finding",
            description="A finding with low confidence score",
            severity=FindingSeverity.LOW,
            confidence=0.3,
            status=FindingStatus.PENDING_REVIEW,
            evidence=Evidence(
                command="echo 'test'",
                raw_output="test\n",
            ),
        )

    @pytest.fixture
    def high_confidence_finding(self):
        """Create a finding with high confidence."""
        return Finding(
            id="HIGH-CONF-001",
            title="High Confidence Finding",
            description="A finding with high confidence score",
            severity=FindingSeverity.HIGH,
            confidence=0.95,
            status=FindingStatus.PENDING_REVIEW,
            evidence=Evidence(
                command="echo 'test'",
                raw_output="test\n",
            ),
        )

    def test_needs_review_for_low_confidence(self, reviewer, low_confidence_finding):
        """Test that low confidence findings need human review."""
        assert reviewer.needs_review(low_confidence_finding) is True

    def test_no_review_for_high_confidence(self, reviewer, high_confidence_finding):
        """Test that high confidence findings don't need review."""
        assert reviewer.needs_review(high_confidence_finding) is False

    def test_review_threshold_boundary(self, reviewer, tmp_path):
        """Test the confidence threshold boundary for review."""
        # Default threshold is 0.7
        finding_below = Finding(
            id="THRESH-001",
            title="Just Below Threshold",
            severity=FindingSeverity.LOW,
            confidence=0.69,
            evidence=Evidence(command="echo test"),
        )
        finding_at = Finding(
            id="THRESH-002",
            title="At Threshold",
            severity=FindingSeverity.LOW,
            confidence=0.70,
            evidence=Evidence(command="echo test"),
        )
        finding_above = Finding(
            id="THRESH-003",
            title="Just Above Threshold",
            severity=FindingSeverity.LOW,
            confidence=0.71,
            evidence=Evidence(command="echo test"),
        )

        assert reviewer.needs_review(finding_below) is True
        assert reviewer.needs_review(finding_at) is False
        assert reviewer.needs_review(finding_above) is False

    def test_prompt_for_decision_accept(self, reviewer, low_confidence_finding):
        """Test prompting for accept decision."""
        reviewer.set_prompt_callback(lambda f, c: ReviewDecision.ACCEPT)
        reviewer.set_display_callback(lambda f, c, r: None)

        result = reviewer.review_finding(low_confidence_finding)

        assert result.decision == ReviewDecision.ACCEPT
        assert result.status == ReviewStatus.REVIEWED
        assert low_confidence_finding.status == FindingStatus.CONFIRMED

    def test_prompt_for_decision_reject(self, reviewer, low_confidence_finding):
        """Test prompting for reject decision."""
        reviewer.set_prompt_callback(lambda f, c: ReviewDecision.REJECT)
        reviewer.set_display_callback(lambda f, c, r: None)

        result = reviewer.review_finding(low_confidence_finding)

        assert result.decision == ReviewDecision.REJECT
        assert low_confidence_finding.status == FindingStatus.FALSE_POSITIVE

    def test_prompt_for_decision_skip(self, reviewer, low_confidence_finding):
        """Test prompting for skip decision."""
        reviewer.set_prompt_callback(lambda f, c: ReviewDecision.SKIP)
        reviewer.set_display_callback(lambda f, c, r: None)

        result = reviewer.review_finding(low_confidence_finding)

        assert result.decision == ReviewDecision.SKIP
        assert result.status == ReviewStatus.SKIPPED

    def test_display_finding_shows_details(self, reviewer, low_confidence_finding, capsys):
        """Test that display_finding shows finding details."""
        reviewer.display_finding(low_confidence_finding, 0.3, "Low confidence")

        captured = capsys.readouterr()
        assert "LOW-CONF-001" in captured.out
        assert "Low Confidence Finding" in captured.out
        assert "30.0%" in captured.out or "30%" in captured.out

    def test_non_interactive_auto_accepts(self, tmp_path, low_confidence_finding):
        """Test that non-interactive mode auto-accepts findings."""
        reviewer = HumanReviewer(interactive=False, storage_dir=tmp_path)

        result = reviewer.review_finding(low_confidence_finding)

        assert result.decision == ReviewDecision.ACCEPT
        assert result.status == ReviewStatus.AUTO_ACCEPTED

    def test_custom_threshold_affects_review(self, tmp_path):
        """Test that custom review threshold affects which findings need review."""
        finding = Finding(
            id="CUSTOM-001",
            title="Custom Threshold Test",
            severity=FindingSeverity.LOW,
            confidence=0.75,
            evidence=Evidence(command="echo test"),
        )

        # With default threshold (0.7), 0.75 doesn't need review
        reviewer_default = HumanReviewer(storage_dir=tmp_path)
        assert reviewer_default.needs_review(finding) is False

        # With higher threshold (0.8), 0.75 needs review
        reviewer_high = HumanReviewer(review_threshold=0.8, storage_dir=tmp_path)
        assert reviewer_high.needs_review(finding) is True

    def test_review_updates_finding_status(self, reviewer, low_confidence_finding):
        """Test that review updates finding status correctly."""
        reviewer.set_prompt_callback(lambda f, c: ReviewDecision.ACCEPT)
        reviewer.set_display_callback(lambda f, c, r: None)

        original_status = low_confidence_finding.status
        reviewer.review_finding(low_confidence_finding)

        assert low_confidence_finding.status != original_status
        assert low_confidence_finding.status == FindingStatus.CONFIRMED

    def test_review_adds_validation_record(self, reviewer, low_confidence_finding):
        """Test that review adds validation record to finding."""
        reviewer.set_prompt_callback(lambda f, c: ReviewDecision.ACCEPT)
        reviewer.set_display_callback(lambda f, c, r: None)

        assert low_confidence_finding.validation is None

        reviewer.review_finding(low_confidence_finding)

        assert low_confidence_finding.validation is not None
        assert low_confidence_finding.validation.method == ValidationMethod.MANUAL

    def test_get_review_candidates_filters_correctly(self, reviewer, low_confidence_finding, high_confidence_finding):
        """Test that get_review_candidates returns only findings needing review."""
        findings = [low_confidence_finding, high_confidence_finding]
        candidates = reviewer.get_review_candidates(findings)

        assert len(candidates) == 1
        assert candidates[0].id == "LOW-CONF-001"


class TestValidatorIntegration:
    """
    Integration tests combining validator and reviewer.
    """

    @pytest.fixture
    def validator(self):
        """Create a validator instance."""
        return FindingValidator()

    @pytest.fixture
    def reviewer(self, tmp_path):
        """Create a reviewer instance with temp storage."""
        return HumanReviewer(storage_dir=tmp_path)

    @pytest.mark.asyncio
    async def test_validation_flow_confirmed_no_review(self, validator, reviewer, tmp_path):
        """Test that confirmed findings don't need human review."""
        finding = Finding(
            id="FLOW-001",
            title="Confirmed Finding",
            severity=FindingSeverity.HIGH,
            confidence=0.8,
            evidence=Evidence(
                command="echo 'confirmed'",
                raw_output="confirmed\n",
            ),
        )

        # Validate
        result = await validator.validate(finding)

        # Should be confirmed
        assert result.result == ValidationResult.CONFIRMED

        # After validation, confidence should be high enough to not need review
        if result.confidence:
            finding.confidence = result.confidence

        # Should not need review (high confidence from confirmed validation)
        if finding.confidence >= reviewer.review_threshold:
            assert reviewer.needs_review(finding) is False

    @pytest.mark.asyncio
    async def test_validation_flow_uncertain_triggers_review(self, validator, reviewer, tmp_path):
        """Test that uncertain findings trigger human review need."""
        finding = Finding(
            id="FLOW-002",
            title="Uncertain Finding",
            severity=FindingSeverity.LOW,
            confidence=0.4,
            evidence=Evidence(
                command="",
                raw_output="test",
            ),
        )

        # Validate
        result = await validator.validate(finding)

        # Should be uncertain
        assert result.result == ValidationResult.UNCERTAIN

        # Finding still has low confidence, should need review
        assert reviewer.needs_review(finding) is True

    @pytest.mark.asyncio
    async def test_full_validation_and_review_workflow(self, validator, reviewer, tmp_path):
        """Test complete workflow: validate, check review need, and review."""
        finding = Finding(
            id="WORKFLOW-001",
            title="Workflow Test",
            severity=FindingSeverity.MEDIUM,
            confidence=0.5,  # Low confidence
            evidence=Evidence(
                command="echo 'test output'",
                raw_output="test output\n",
            ),
        )

        # Step 1: Validate
        validation_result = await validator.validate(finding)
        assert validation_result is not None

        # Step 2: Check if needs review
        # If validation confirmed with high confidence, no review needed
        # If validation uncertain or cannot reproduce, review may be needed
        needs_review = reviewer.needs_review(finding)

        # Step 3: If needs review, perform review
        if needs_review:
            reviewer.set_prompt_callback(lambda f, c: ReviewDecision.ACCEPT)
            reviewer.set_display_callback(lambda f, c, r: None)
            review_result = reviewer.review_finding(finding)

            assert review_result.decision == ReviewDecision.ACCEPT
            assert finding.status == FindingStatus.CONFIRMED
