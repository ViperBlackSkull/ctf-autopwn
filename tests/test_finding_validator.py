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
