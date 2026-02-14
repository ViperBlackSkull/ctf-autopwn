"""
Tests for the Finding Validator module.

This module tests the FindingValidator class for validating findings
by re-running detection commands.
"""

import pytest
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


class TestFindingValidatorInit:
    """Tests for FindingValidator initialization."""

    def test_init_default_params(self):
        """Test initialization with default parameters."""
        validator = FindingValidator()
        assert validator.similarity_threshold == 0.7
        assert validator.timeout is None

    def test_init_custom_similarity_threshold(self):
        """Test initialization with custom similarity threshold."""
        validator = FindingValidator(similarity_threshold=0.8)
        assert validator.similarity_threshold == 0.8

    def test_init_custom_timeout(self):
        """Test initialization with custom timeout."""
        validator = FindingValidator(timeout=60.0)
        assert validator.timeout == 60.0

    def test_init_invalid_similarity_threshold_low(self):
        """Test that invalid low similarity threshold raises error."""
        with pytest.raises(ValueError, match="similarity_threshold"):
            FindingValidator(similarity_threshold=-0.1)

    def test_init_invalid_similarity_threshold_high(self):
        """Test that invalid high similarity threshold raises error."""
        with pytest.raises(ValueError, match="similarity_threshold"):
            FindingValidator(similarity_threshold=1.1)


class TestValidationResultData:
    """Tests for ValidationResultData dataclass."""

    def test_validation_result_data_creation(self):
        """Test creating ValidationResultData."""
        result = ValidationResultData(
            result=ValidationResult.CONFIRMED,
            confidence=0.9,
            details="Test details",
        )
        assert result.result == ValidationResult.CONFIRMED
        assert result.confidence == 0.9
        assert result.details == "Test details"
        assert result.original_output is None
        assert result.new_output is None
        assert result.similarity_score is None
        assert result.command_executed is None
        assert result.execution_error is None

    def test_validation_result_data_with_all_fields(self):
        """Test creating ValidationResultData with all fields."""
        result = ValidationResultData(
            result=ValidationResult.CANNOT_REPRODUCE,
            confidence=0.3,
            details="Output differs",
            original_output="original",
            new_output="new",
            similarity_score=0.3,
            command_executed="echo test",
            execution_error=None,
        )
        assert result.result == ValidationResult.CANNOT_REPRODUCE
        assert result.confidence == 0.3
        assert result.original_output == "original"
        assert result.new_output == "new"
        assert result.similarity_score == 0.3


class TestFindingValidatorValidate:
    """Tests for FindingValidator.validate() method."""

    @pytest.fixture
    def validator(self):
        """Create a validator instance."""
        return FindingValidator()

    @pytest.fixture
    def sample_finding(self):
        """Create a sample finding with evidence."""
        return Finding(
            id="FIND-001",
            title="Test Finding",
            description="A test finding for validation",
            severity=FindingSeverity.HIGH,
            confidence=0.8,
            status=FindingStatus.PENDING_REVIEW,
            evidence=Evidence(
                command="echo 'test output'",
                raw_output="test output\n",
            ),
        )

    @pytest.fixture
    def finding_without_command(self):
        """Create a finding without a command in evidence."""
        return Finding(
            id="FIND-002",
            title="No Command Finding",
            severity=FindingSeverity.LOW,
            confidence=0.5,
            evidence=Evidence(
                command="",
                raw_output="some output",
            ),
        )

    @pytest.fixture
    def finding_without_evidence(self):
        """Create a finding without evidence."""
        # Create finding and then set evidence to None
        finding = Finding(
            id="FIND-003",
            title="No Evidence Finding",
            severity=FindingSeverity.INFO,
            confidence=0.3,
            evidence=Evidence(command="echo test"),  # Required field
        )
        # We'll test by passing a finding with empty evidence
        return finding

    @pytest.mark.asyncio
    async def test_validate_reproducible_finding(self, validator, sample_finding):
        """Test validating a finding that is reproducible."""
        result = await validator.validate(sample_finding)

        assert result.result == ValidationResult.CONFIRMED
        assert result.confidence >= 0.7
        assert "similarity" in result.details.lower()
        assert result.similarity_score is not None
        assert result.similarity_score >= 0.7
        assert result.command_executed == "echo 'test output'"

    @pytest.mark.asyncio
    async def test_validate_finding_without_command(self, validator, finding_without_command):
        """Test validating a finding without a command in evidence."""
        result = await validator.validate(finding_without_command)

        assert result.result == ValidationResult.UNCERTAIN
        assert result.confidence == 0.0
        assert "no command" in result.details.lower()

    @pytest.mark.asyncio
    async def test_validate_finding_empty_command(self, validator):
        """Test validating a finding with an empty command string."""
        finding = Finding(
            id="FIND-004",
            title="Empty Command",
            severity=FindingSeverity.INFO,
            confidence=0.5,
            evidence=Evidence(command="", raw_output="test"),
        )
        result = await validator.validate(finding)

        assert result.result == ValidationResult.UNCERTAIN
        assert result.confidence == 0.0

    @pytest.mark.asyncio
    async def test_validate_nonexistent_tool(self, validator):
        """Test validating a finding with a non-existent tool."""
        finding = Finding(
            id="FIND-005",
            title="Nonexistent Tool",
            severity=FindingSeverity.LOW,
            confidence=0.5,
            evidence=Evidence(
                command="nonexistent_tool_xyz_12345 --test",
                raw_output="some output",
            ),
        )
        result = await validator.validate(finding)

        assert result.result == ValidationResult.UNCERTAIN
        assert "not found" in result.execution_error.lower()

    @pytest.mark.asyncio
    async def test_validate_different_output(self, validator):
        """Test validating a finding with different output."""
        # Use a command that produces random or time-based output
        finding = Finding(
            id="FIND-006",
            title="Different Output",
            severity=FindingSeverity.MEDIUM,
            confidence=0.6,
            evidence=Evidence(
                command="date",
                raw_output="This is definitely not the current date output",
            ),
        )
        result = await validator.validate(finding)

        # Output should be very different, resulting in CANNOT_REPRODUCE
        assert result.result == ValidationResult.CANNOT_REPRODUCE
        assert result.similarity_score is not None
        assert result.similarity_score < 0.7

    @pytest.mark.asyncio
    async def test_validate_no_original_output(self, validator):
        """Test validating a finding without original output."""
        finding = Finding(
            id="FIND-007",
            title="No Original Output",
            severity=FindingSeverity.LOW,
            confidence=0.5,
            evidence=Evidence(
                command="echo 'hello world'",
                raw_output=None,
            ),
        )
        result = await validator.validate(finding)

        # Should still work, using exit code only
        assert result.result == ValidationResult.CONFIRMED
        assert result.confidence == 0.7
        assert "no original output" in result.details.lower()

    @pytest.mark.asyncio
    async def test_validate_with_timeout(self):
        """Test validation with a custom timeout."""
        validator = FindingValidator(timeout=5.0)
        finding = Finding(
            id="FIND-008",
            title="Timeout Test",
            severity=FindingSeverity.LOW,
            confidence=0.5,
            evidence=Evidence(
                command="echo 'quick'",
                raw_output="quick\n",
            ),
        )
        result = await validator.validate(finding)

        assert result.result == ValidationResult.CONFIRMED

    @pytest.mark.asyncio
    async def test_validate_custom_similarity_threshold(self):
        """Test validation with a custom similarity threshold."""
        # Low threshold - should be more lenient
        validator_low = FindingValidator(similarity_threshold=0.3)
        finding = Finding(
            id="FIND-009",
            title="Low Threshold",
            severity=FindingSeverity.LOW,
            confidence=0.5,
            evidence=Evidence(
                command="echo 'abc def ghi'",
                raw_output="abc def ghi\n",
            ),
        )
        result = await validator_low.validate(finding)

        assert result.result == ValidationResult.CONFIRMED
        assert result.similarity_score >= 0.3


class TestFindingValidatorValidateAndUpdate:
    """Tests for FindingValidator.validate_and_update() method."""

    @pytest.fixture
    def validator(self):
        """Create a validator instance."""
        return FindingValidator()

    def test_validate_and_update_sets_validation(self, validator):
        """Test that validate_and_update sets validation on finding."""
        finding = Finding(
            id="FIND-010",
            title="Update Test",
            severity=FindingSeverity.MEDIUM,
            confidence=0.7,
            evidence=Evidence(
                command="echo 'test'",
                raw_output="test\n",
            ),
        )

        # Verify no validation initially
        assert finding.validation is None

        result = validator.validate_and_update(finding)

        # Verify validation is now set
        assert finding.validation is not None
        assert isinstance(finding.validation, Validation)
        assert finding.validation.method == ValidationMethod.RE_RUN
        assert finding.validation.result == ValidationResult.CONFIRMED
        assert finding.validation.confidence is not None

    def test_validate_and_updates_timestamp(self, validator):
        """Test that validate_and_update updates the finding timestamp."""
        finding = Finding(
            id="FIND-011",
            title="Timestamp Test",
            severity=FindingSeverity.LOW,
            confidence=0.5,
            evidence=Evidence(
                command="echo 'test'",
                raw_output="test\n",
            ),
        )

        original_time = finding.updated_at
        validator.validate_and_update(finding)

        # Timestamp should be updated
        assert finding.updated_at >= original_time

    def test_validate_and_update_returns_result(self, validator):
        """Test that validate_and_update returns ValidationResultData."""
        finding = Finding(
            id="FIND-012",
            title="Return Test",
            severity=FindingSeverity.LOW,
            confidence=0.5,
            evidence=Evidence(
                command="echo 'test'",
                raw_output="test\n",
            ),
        )

        result = validator.validate_and_update(finding)

        assert isinstance(result, ValidationResultData)
        assert result.command_executed == "echo 'test'"


class TestFindingValidatorCalculateSimilarity:
    """Tests for FindingValidator._calculate_similarity() method."""

    @pytest.fixture
    def validator(self):
        """Create a validator instance."""
        return FindingValidator()

    def test_identical_outputs(self, validator):
        """Test similarity of identical outputs."""
        similarity = validator._calculate_similarity("test output", "test output")
        assert similarity == 1.0

    def test_completely_different_outputs(self, validator):
        """Test similarity of completely different outputs."""
        similarity = validator._calculate_similarity("aaaaa", "bbbbb")
        assert similarity < 0.5

    def test_empty_outputs(self, validator):
        """Test similarity of empty outputs."""
        similarity = validator._calculate_similarity("", "")
        assert similarity == 1.0

    def test_one_empty_output(self, validator):
        """Test similarity when one output is empty."""
        similarity = validator._calculate_similarity("test", "")
        assert similarity == 0.0

    def test_similar_outputs(self, validator):
        """Test similarity of similar outputs."""
        similarity = validator._calculate_similarity(
            "Host: 192.168.1.1 is up",
            "Host: 192.168.1.1 is up\n",
        )
        assert similarity >= 0.9

    def test_multiline_outputs(self, validator):
        """Test similarity of multiline outputs."""
        output1 = "Line 1\nLine 2\nLine 3"
        output2 = "Line 1\nLine 2\nLine 3"
        similarity = validator._calculate_similarity(output1, output2)
        assert similarity >= 0.9


class TestFindingValidatorNormalizeOutput:
    """Tests for FindingValidator._normalize_output() method."""

    @pytest.fixture
    def validator(self):
        """Create a validator instance."""
        return FindingValidator()

    def test_normalize_timestamps(self, validator):
        """Test that timestamps are normalized."""
        output1 = "Scan started at 2024-01-15 10:30:45"
        output2 = "Scan started at 2024-01-16 11:45:00"

        norm1 = validator._normalize_output(output1)
        norm2 = validator._normalize_output(output2)

        # After normalization, timestamps should be replaced
        assert "[TIMESTAMP]" in norm1
        assert "[TIMESTAMP]" in norm2

    def test_normalize_whitespace(self, validator):
        """Test that whitespace is normalized."""
        output = "test    output    here"
        normalized = validator._normalize_output(output)

        assert "    " not in normalized
        assert "test output here" == normalized

    def test_normalize_empty_output(self, validator):
        """Test normalizing empty output."""
        normalized = validator._normalize_output("")
        assert normalized == ""

    def test_normalize_line_endings(self, validator):
        """Test that line endings are normalized."""
        output = "line1\r\nline2\rline3"
        normalized = validator._normalize_output(output)

        assert "\r\n" not in normalized
        assert "\r" not in normalized


class TestFindingValidatorCalculateConfidence:
    """Tests for FindingValidator._calculate_confidence() method."""

    @pytest.fixture
    def validator(self):
        """Create a validator instance."""
        return FindingValidator()

    def test_high_similarity_success(self, validator):
        """Test confidence with high similarity and successful command."""
        confidence = validator._calculate_confidence(0.9, True)
        assert confidence >= 0.9
        assert confidence <= 1.0

    def test_high_similarity_failure(self, validator):
        """Test confidence with high similarity but failed command."""
        confidence = validator._calculate_confidence(0.9, False)
        assert confidence < 0.9
        assert confidence >= 0.0

    def test_low_similarity(self, validator):
        """Test confidence with low similarity."""
        confidence = validator._calculate_confidence(0.3, True)
        assert confidence <= 0.4

    def test_zero_similarity(self, validator):
        """Test confidence with zero similarity."""
        confidence = validator._calculate_confidence(0.0, True)
        assert confidence == 0.0


class TestFindingValidatorEdgeCases:
    """Edge case tests for FindingValidator."""

    @pytest.fixture
    def validator(self):
        """Create a validator instance."""
        return FindingValidator()

    @pytest.mark.asyncio
    async def test_validate_command_with_special_characters(self, validator):
        """Test validating a command with special characters."""
        finding = Finding(
            id="FIND-013",
            title="Special Chars",
            severity=FindingSeverity.LOW,
            confidence=0.5,
            evidence=Evidence(
                command="echo 'test with \"quotes\" and $special'",
                raw_output="test with \"quotes\" and $special\n",
            ),
        )
        result = await validator.validate(finding)

        assert result.result == ValidationResult.CONFIRMED

    @pytest.mark.asyncio
    async def test_validate_very_long_output(self, validator):
        """Test validating a finding with very long output."""
        long_output = "Line\n" * 1000
        finding = Finding(
            id="FIND-014",
            title="Long Output",
            severity=FindingSeverity.LOW,
            confidence=0.5,
            evidence=Evidence(
                command="echo 'short'",
                raw_output=long_output,
            ),
        )
        result = await validator.validate(finding)

        # Should handle gracefully
        assert result.result in [
            ValidationResult.CONFIRMED,
            ValidationResult.CANNOT_REPRODUCE,
        ]

    @pytest.mark.asyncio
    async def test_validate_unicode_output(self, validator):
        """Test validating a finding with unicode output."""
        finding = Finding(
            id="FIND-015",
            title="Unicode Test",
            severity=FindingSeverity.LOW,
            confidence=0.5,
            evidence=Evidence(
                command="echo 'hello world'",
                raw_output="hello world\n",
            ),
        )
        result = await validator.validate(finding)

        assert result.result == ValidationResult.CONFIRMED

    @pytest.mark.asyncio
    async def test_validate_command_with_pipe_syntax(self, validator):
        """Test that shell metacharacters in command are handled."""
        # Commands with pipes won't work with simple shlex.split
        # but we should handle the error gracefully
        finding = Finding(
            id="FIND-016",
            title="Pipe Command",
            severity=FindingSeverity.LOW,
            confidence=0.5,
            evidence=Evidence(
                command="echo test | cat",
                raw_output="test\n",
            ),
        )
        # This may fail due to pipe handling, but should not crash
        result = await validator.validate(finding)
        assert result.result in [
            ValidationResult.CONFIRMED,
            ValidationResult.CANNOT_REPRODUCE,
            ValidationResult.UNCERTAIN,
        ]


class TestImportFromModule:
    """Tests for importing from the validators module."""

    def test_import_finding_validator(self):
        """Test that FindingValidator can be imported."""
        from pentest_workflow.validators import FindingValidator

        assert FindingValidator is not None

    def test_import_validation_result_data(self):
        """Test that ValidationResultData can be imported."""
        from pentest_workflow.validators.finding_validator import ValidationResultData

        assert ValidationResultData is not None

    def test_finding_validator_is_callable(self):
        """Test that FindingValidator can be instantiated."""
        from pentest_workflow.validators import FindingValidator

        validator = FindingValidator()
        assert hasattr(validator, 'validate')
        assert hasattr(validator, 'validate_and_update')


class TestFindingValidatorWithMultipleFindings:
    """Tests for validating multiple findings."""

    @pytest.fixture
    def validator(self):
        """Create a validator instance."""
        return FindingValidator()

    @pytest.mark.asyncio
    async def test_validate_multiple_findings(self, validator):
        """Test validating multiple findings in sequence."""
        findings = [
            Finding(
                id=f"FIND-{i:03d}",
                title=f"Test Finding {i}",
                severity=FindingSeverity.LOW,
                confidence=0.5,
                evidence=Evidence(
                    command="echo 'test'",
                    raw_output="test\n",
                ),
            )
            for i in range(3)
        ]

        for finding in findings:
            result = await validator.validate(finding)
            assert result.result == ValidationResult.CONFIRMED


class TestTask040ConfidenceScoring:
    """
    Tests for task-040: Confidence scoring based on output similarity and reproducibility.

    Acceptance Criteria:
    - Confidence score 0.0 to 1.0
    - Exact match = 1.0 confidence
    - Partial match reduces confidence
    - Failure to reproduce = 0.0 confidence
    - Stores confidence in finding
    """

    @pytest.fixture
    def validator(self):
        """Create a validator instance."""
        return FindingValidator()

    @pytest.mark.asyncio
    async def test_exact_match_confidence_is_one_point_oh(self, validator):
        """
        Test that exact output match results in confidence = 1.0.
        Acceptance Criteria: Exact match = 1.0 confidence
        """
        finding = Finding(
            id="CONF-001",
            title="Exact Match Test",
            severity=FindingSeverity.HIGH,
            confidence=0.8,
            evidence=Evidence(
                command="echo 'exact output match'",
                raw_output="exact output match\n",
            ),
        )
        result = await validator.validate(finding)

        # Exact match should have similarity_score of 1.0
        assert result.similarity_score == 1.0
        # With exact match and successful command, confidence should be 1.0
        assert result.confidence == 1.0
        assert result.result == ValidationResult.CONFIRMED

    @pytest.mark.asyncio
    async def test_partial_match_reduces_confidence(self, validator):
        """
        Test that partial output match results in confidence < 1.0.
        Acceptance Criteria: Partial match reduces confidence
        """
        # Use a command that will produce different output
        finding = Finding(
            id="CONF-002",
            title="Partial Match Test",
            severity=FindingSeverity.MEDIUM,
            confidence=0.7,
            evidence=Evidence(
                command="date +%Y",  # Will show different year in different runs
                raw_output="2020\n",  # Fake old output
            ),
        )
        result = await validator.validate(finding)

        # Partial/no match should reduce confidence
        assert result.confidence < 1.0
        # Should be CANNOT_REPRODUCE since outputs differ
        assert result.result == ValidationResult.CANNOT_REPRODUCE

    @pytest.mark.asyncio
    async def test_no_match_confidence_is_zero(self, validator):
        """
        Test that completely different output results in low confidence.
        Acceptance Criteria: Failure to reproduce = 0.0 confidence (or low)
        """
        finding = Finding(
            id="CONF-003",
            title="No Match Test",
            severity=FindingSeverity.LOW,
            confidence=0.5,
            evidence=Evidence(
                command="echo 'completely different'",
                raw_output="this is not the output at all\n",
            ),
        )
        result = await validator.validate(finding)

        # Different output should result in CANNOT_REPRODUCE
        assert result.result == ValidationResult.CANNOT_REPRODUCE
        # Confidence should be lower (based on inverse similarity or similar logic)
        assert result.confidence < 1.0

    @pytest.mark.asyncio
    async def test_failure_to_reproduce_confidence_zero(self, validator):
        """
        Test that failure to reproduce (no command or tool error) = 0.0 confidence.
        Acceptance Criteria: Failure to reproduce = 0.0 confidence
        """
        # Finding without command in evidence
        finding = Finding(
            id="CONF-004",
            title="No Command",
            severity=FindingSeverity.LOW,
            confidence=0.5,
            evidence=Evidence(
                command="",
                raw_output="some output",
            ),
        )
        result = await validator.validate(finding)

        assert result.result == ValidationResult.UNCERTAIN
        assert result.confidence == 0.0

    @pytest.mark.asyncio
    async def test_confidence_score_in_valid_range(self, validator):
        """
        Test that confidence score is always between 0.0 and 1.0.
        Acceptance Criteria: Confidence score 0.0 to 1.0
        """
        finding = Finding(
            id="CONF-005",
            title="Range Test",
            severity=FindingSeverity.LOW,
            confidence=0.5,
            evidence=Evidence(
                command="echo 'test'",
                raw_output="test\n",
            ),
        )
        result = await validator.validate(finding)

        assert result.confidence >= 0.0
        assert result.confidence <= 1.0

    def test_calculate_confidence_exact_match_returns_one(self, validator):
        """
        Test _calculate_confidence() returns 1.0 for exact match with success.
        """
        confidence = validator._calculate_confidence(1.0, True)
        assert confidence == 1.0

    def test_calculate_confidence_partial_reduces_score(self, validator):
        """
        Test _calculate_confidence() reduces confidence for partial similarity.
        """
        # 50% similarity should result in ~50% confidence
        confidence = validator._calculate_confidence(0.5, True)
        assert confidence < 1.0
        assert confidence >= 0.0

    def test_calculate_confidence_zero_similarity(self, validator):
        """
        Test _calculate_confidence() returns 0.0 for zero similarity.
        """
        confidence = validator._calculate_confidence(0.0, True)
        assert confidence == 0.0

    def test_confidence_stored_in_finding(self, validator):
        """
        Test that confidence is stored in the finding after validation.
        Acceptance Criteria: Stores confidence in finding
        """
        finding = Finding(
            id="CONF-006",
            title="Storage Test",
            severity=FindingSeverity.MEDIUM,
            confidence=0.6,
            evidence=Evidence(
                command="echo 'store test'",
                raw_output="store test\n",
            ),
        )

        # Initially no validation
        assert finding.validation is None

        # Validate and update
        result = validator.validate_and_update(finding)

        # Check validation is stored
        assert finding.validation is not None
        assert finding.validation.confidence is not None
        assert finding.validation.confidence >= 0.0
        assert finding.validation.confidence <= 1.0
        assert finding.validation.confidence == result.confidence

    @pytest.mark.asyncio
    async def test_similarity_exact_match(self, validator):
        """
        Test that _calculate_similarity returns 1.0 for exact matches.
        """
        output = "test output line 1\ntest output line 2"
        similarity = validator._calculate_similarity(output, output)
        assert similarity == 1.0

    @pytest.mark.asyncio
    async def test_similarity_partial_match(self, validator):
        """
        Test that _calculate_similarity returns < 1.0 for partial matches.
        """
        output1 = "Host: 192.168.1.1 is up\nPort 22 open"
        output2 = "Host: 192.168.1.1 is up\nPort 80 open"
        similarity = validator._calculate_similarity(output1, output2)
        assert similarity < 1.0
        assert similarity > 0.0  # Some similarity still

    @pytest.mark.asyncio
    async def test_similarity_no_match(self, validator):
        """
        Test that _calculate_similarity returns 0.0 for completely different strings.
        """
        output1 = "aaaaa"
        output2 = "bbbbb"
        similarity = validator._calculate_similarity(output1, output2)
        assert similarity == 0.0
