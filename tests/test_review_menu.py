"""
Tests for the Interactive Review Menu module.

This module tests the interactive menu system for reviewing findings
during validation, including:
- Menu display functionality
- User action handling
- Batch operations
- Finding summary display
"""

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
    Validation,
    ValidationMethod,
    ValidationResult,
)
from pentest_workflow.review_menu import (
    InteractiveReviewMenu,
    MenuAction,
    MenuResult,
    ReviewMenuState,
    DEFAULT_LOW_CONFIDENCE_THRESHOLD,
    run_interactive_review,
)


# Test fixtures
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
def very_low_confidence_finding(sample_evidence):
    """Create a finding with very low confidence (< 50%)."""
    return Finding(
        id="FIND-002",
        title="Potential Anomaly",
        description="Unusual network traffic pattern detected",
        severity=FindingSeverity.INFO,
        confidence=0.25,  # 25% - well below threshold
        status=FindingStatus.PENDING_REVIEW,
        affected_hosts=["192.168.1.1"],
        evidence=sample_evidence,
    )


@pytest.fixture
def finding_with_validation(sample_evidence):
    """Create a finding with existing validation data."""
    return Finding(
        id="FIND-003",
        title="Previously Validated",
        description="This finding has been validated before",
        severity=FindingSeverity.MEDIUM,
        confidence=0.4,
        status=FindingStatus.PENDING_REVIEW,
        affected_hosts=["192.168.1.1"],
        evidence=sample_evidence,
        validation=Validation(
            method=ValidationMethod.RE_RUN,
            result=ValidationResult.UNCERTAIN,
            details="Previous validation was uncertain",
        ),
    )


@pytest.fixture
def finding_with_tags(sample_evidence):
    """Create a finding with tags."""
    return Finding(
        id="FIND-004",
        title="Vulnerability: SQL Injection",
        description="Potential SQL injection vulnerability",
        severity=FindingSeverity.HIGH,
        confidence=0.6,
        status=FindingStatus.PENDING_REVIEW,
        affected_hosts=["192.168.1.1"],
        evidence=sample_evidence,
        tags=["vulnerability", "web"],
        references=["CVE-2024-1234"],
    )


class TestInteractiveReviewMenuInit:
    """Tests for InteractiveReviewMenu initialization."""

    def test_default_initialization(self):
        """Test default initialization of InteractiveReviewMenu."""
        menu = InteractiveReviewMenu()

        assert menu.low_confidence_threshold == DEFAULT_LOW_CONFIDENCE_THRESHOLD
        assert menu.enable_batch_operations is True

    def test_custom_threshold(self):
        """Test initialization with custom threshold."""
        menu = InteractiveReviewMenu(low_confidence_threshold=0.8)

        assert menu.low_confidence_threshold == 0.8

    def test_invalid_threshold_raises(self):
        """Test that invalid threshold raises ValueError."""
        with pytest.raises(ValueError, match="must be between 0.0 and 1.0"):
            InteractiveReviewMenu(low_confidence_threshold=1.5)

        with pytest.raises(ValueError, match="must be between 0.0 and 1.0"):
            InteractiveReviewMenu(low_confidence_threshold=-0.1)

    def test_disable_batch_operations(self):
        """Test initialization with batch operations disabled."""
        menu = InteractiveReviewMenu(enable_batch_operations=False)

        assert menu.enable_batch_operations is False


class TestMenuDisplay:
    """Tests for menu display functionality."""

    def test_display_header(self, capsys):
        """Test header display."""
        menu = InteractiveReviewMenu()
        state = ReviewMenuState(
            current_index=0,
            total_findings=5,
            reviewed_count=2,
            accepted_count=1,
            rejected_count=1,
            skipped_count=0,
        )

        menu.display_header(state)

        captured = capsys.readouterr()
        assert "INTERACTIVE FINDING REVIEW MENU" in captured.out
        assert "2/5" in captured.out
        assert "40%" in captured.out  # 2/5 = 40%
        assert "Accepted: 1" in captured.out

    def test_display_finding_summary(self, low_confidence_finding, capsys):
        """Test finding summary display."""
        menu = InteractiveReviewMenu()

        menu.display_finding_summary(low_confidence_finding, 1, 3)

        captured = capsys.readouterr()
        assert "FIND-001" in captured.out
        assert "Open SSH Port Detected" in captured.out
        assert "50%" in captured.out
        assert "LOW" in captured.out

    def test_display_finding_summary_very_low_confidence(self, very_low_confidence_finding, capsys):
        """Test finding summary display for very low confidence."""
        menu = InteractiveReviewMenu()

        menu.display_finding_summary(very_low_confidence_finding, 2, 3)

        captured = capsys.readouterr()
        assert "VERY LOW" in captured.out

    def test_display_finding_details(self, low_confidence_finding, capsys):
        """Test full finding details display."""
        menu = InteractiveReviewMenu()

        menu.display_finding_details(low_confidence_finding)

        captured = capsys.readouterr()
        assert "FINDING DETAILS" in captured.out
        assert "FIND-001" in captured.out
        assert "Open SSH Port Detected" in captured.out
        assert "SSH service detected" in captured.out
        assert "192.168.1.1" in captured.out
        assert "nmap -sV" in captured.out

    def test_display_finding_details_with_validation(self, finding_with_validation, capsys):
        """Test finding details display with validation info."""
        menu = InteractiveReviewMenu()

        menu.display_finding_details(finding_with_validation)

        captured = capsys.readouterr()
        assert "Validation:" in captured.out
        assert "re-run" in captured.out
        assert "uncertain" in captured.out

    def test_display_finding_details_with_tags(self, finding_with_tags, capsys):
        """Test finding details display with tags and references."""
        menu = InteractiveReviewMenu()

        menu.display_finding_details(finding_with_tags)

        captured = capsys.readouterr()
        assert "Tags:" in captured.out
        assert "vulnerability" in captured.out
        assert "References:" in captured.out
        assert "CVE-2024-1234" in captured.out

    def test_display_menu_options(self, capsys):
        """Test menu options display."""
        menu = InteractiveReviewMenu()

        menu.display_menu_options(remaining_count=5)

        captured = capsys.readouterr()
        assert "[v] View Details" in captured.out
        assert "[a] Accept" in captured.out
        assert "[r] Reject" in captured.out
        assert "[s] Skip" in captured.out
        assert "[A] Accept All Remaining" in captured.out
        assert "[R] Reject All Remaining" in captured.out

    def test_display_menu_options_no_batch(self, capsys):
        """Test menu options display with batch operations disabled."""
        menu = InteractiveReviewMenu(enable_batch_operations=False)

        menu.display_menu_options(remaining_count=5)

        captured = capsys.readouterr()
        assert "[A] Accept All Remaining" not in captured.out

    def test_display_help(self, capsys):
        """Test help display."""
        menu = InteractiveReviewMenu()

        menu.display_help(remaining_count=3)

        captured = capsys.readouterr()
        assert "HELP - INTERACTIVE REVIEW MENU" in captured.out
        assert "NAVIGATION:" in captured.out
        assert "ACTIONS:" in captured.out
        assert "BATCH OPERATIONS:" in captured.out

    def test_display_session_summary(self, capsys):
        """Test session summary display."""
        menu = InteractiveReviewMenu()
        state = ReviewMenuState(
            current_index=5,
            total_findings=5,
            reviewed_count=5,
            accepted_count=3,
            rejected_count=1,
            skipped_count=1,
        )

        menu.display_session_summary(state)

        captured = capsys.readouterr()
        assert "REVIEW SESSION SUMMARY" in captured.out
        assert "Total findings reviewed: 5" in captured.out
        assert "Accepted: 3" in captured.out
        assert "Rejected: 1" in captured.out
        assert "Skipped:  1" in captured.out


class TestMenuActions:
    """Tests for menu action handling."""

    def test_get_finding_type_from_tags(self, finding_with_tags):
        """Test extracting finding type from tags."""
        menu = InteractiveReviewMenu()

        finding_type = menu._get_finding_type(finding_with_tags)

        assert finding_type == "Vulnerability"

    def test_get_finding_type_from_title(self, low_confidence_finding):
        """Test extracting finding type from title."""
        menu = InteractiveReviewMenu()

        finding_type = menu._get_finding_type(low_confidence_finding)

        # Should return default since no colon in title
        assert finding_type == "Security Finding"

    def test_get_finding_type_with_colon(self, sample_evidence):
        """Test extracting finding type from title with colon."""
        menu = InteractiveReviewMenu()

        finding = Finding(
            id="FIND-TYPE",
            title="Misconfiguration: Weak SSH Config",
            severity=FindingSeverity.MEDIUM,
            confidence=0.5,
            evidence=sample_evidence,
        )

        finding_type = menu._get_finding_type(finding)

        assert finding_type == "Misconfiguration"


class TestMenuCallbacks:
    """Tests for menu callback functionality."""

    def test_custom_display_callback(self, low_confidence_finding):
        """Test custom display callback."""
        menu = InteractiveReviewMenu()

        messages = []
        menu.set_display_callback(lambda msg: messages.append(msg))

        menu.display_header(ReviewMenuState())

        assert len(messages) == 1
        assert "INTERACTIVE FINDING REVIEW MENU" in messages[0]

    def test_custom_prompt_callback(self):
        """Test custom prompt callback."""
        menu = InteractiveReviewMenu()

        calls = []
        menu.set_prompt_callback(lambda prompt, choices: calls.append((prompt, choices)) or "v")

        result = menu.prompt_for_action(5)

        assert len(calls) == 1
        assert result.action == MenuAction.VIEW_DETAILS


class TestRunInteractiveReview:
    """Tests for the run_interactive_review function."""

    def test_empty_findings_list(self, capsys):
        """Test with empty findings list."""
        decisions, state = run_interactive_review([])

        assert decisions == []
        assert state.total_findings == 0
        assert state.reviewed_count == 0

    def test_single_finding_accept(self, low_confidence_finding):
        """Test accepting a single finding."""
        menu = InteractiveReviewMenu()

        # Use a list that can return values multiple times
        prompt_responses = ["a"]  # Accept
        text_responses = [""]  # Empty note

        def mock_prompt(prompt_text, valid_choices):
            if prompt_responses:
                return prompt_responses.pop(0)
            return "q"  # Quit if we run out

        def mock_prompt_text(prompt_text):
            if text_responses:
                return text_responses.pop(0)
            return ""

        menu.set_prompt_callback(mock_prompt)
        menu._prompt_text = mock_prompt_text
        menu.set_display_callback(lambda msg: None)  # Suppress output

        decisions, state = run_interactive_review(
            findings=[low_confidence_finding],
            menu=menu,
        )

        assert len(decisions) == 1
        assert decisions[0][0].id == "FIND-001"
        assert decisions[0][1] == MenuAction.MARK_VALID
        assert state.accepted_count == 1
        assert state.reviewed_count == 1

    def test_single_finding_reject(self, low_confidence_finding):
        """Test rejecting a single finding."""
        menu = InteractiveReviewMenu()

        prompt_responses = ["r"]  # Reject
        text_responses = [""]  # Empty note

        def mock_prompt(prompt_text, valid_choices):
            if prompt_responses:
                return prompt_responses.pop(0)
            return "q"

        def mock_prompt_text(prompt_text):
            if text_responses:
                return text_responses.pop(0)
            return ""

        menu.set_prompt_callback(mock_prompt)
        menu._prompt_text = mock_prompt_text
        menu.set_display_callback(lambda msg: None)

        decisions, state = run_interactive_review(
            findings=[low_confidence_finding],
            menu=menu,
        )

        assert len(decisions) == 1
        assert decisions[0][1] == MenuAction.MARK_FALSE_POSITIVE
        assert state.rejected_count == 1

    def test_single_finding_skip(self, low_confidence_finding):
        """Test skipping a finding."""
        menu = InteractiveReviewMenu()
        actions = iter(["s"])  # Skip

        def mock_prompt(prompt_text, valid_choices):
            return next(actions)

        menu.set_prompt_callback(mock_prompt)
        menu.set_display_callback(lambda msg: None)

        decisions, state = run_interactive_review(
            findings=[low_confidence_finding],
            menu=menu,
        )

        assert len(decisions) == 1
        assert decisions[0][1] == MenuAction.SKIP
        assert state.skipped_count == 1

    def test_quit_early(self, low_confidence_finding, very_low_confidence_finding):
        """Test quitting before reviewing all findings."""
        menu = InteractiveReviewMenu()

        prompt_responses = ["a", "q"]  # Accept first, then quit
        text_responses = [""]  # Empty note

        def mock_prompt(prompt_text, valid_choices):
            if prompt_responses:
                return prompt_responses.pop(0)
            return "q"

        def mock_prompt_text(prompt_text):
            if text_responses:
                return text_responses.pop(0)
            return ""

        menu.set_prompt_callback(mock_prompt)
        menu._prompt_text = mock_prompt_text
        menu.set_display_callback(lambda msg: None)

        decisions, state = run_interactive_review(
            findings=[low_confidence_finding, very_low_confidence_finding],
            menu=menu,
        )

        # Should have only reviewed one finding before quitting
        assert state.reviewed_count == 1
        assert state.current_index == 1  # Moved to second but didn't review

    def test_view_details_then_accept(self, low_confidence_finding):
        """Test viewing details before accepting."""
        menu = InteractiveReviewMenu()

        prompt_responses = ["v", "a"]  # View, accept
        text_responses = [""]  # Empty note

        def mock_prompt(prompt_text, valid_choices):
            if prompt_responses:
                return prompt_responses.pop(0)
            return "q"

        def mock_prompt_text(prompt_text):
            if text_responses:
                return text_responses.pop(0)
            return ""

        displayed = []
        menu.set_prompt_callback(mock_prompt)
        menu._prompt_text = mock_prompt_text
        menu.set_display_callback(lambda msg: displayed.append(msg))

        decisions, state = run_interactive_review(
            findings=[low_confidence_finding],
            menu=menu,
        )

        # Should have displayed details
        details_shown = any("FINDING DETAILS" in msg for msg in displayed)
        assert details_shown
        assert len(decisions) == 1
        assert decisions[0][1] == MenuAction.MARK_VALID

    def test_navigation_previous(self, low_confidence_finding, very_low_confidence_finding):
        """Test navigating to previous finding."""
        menu = InteractiveReviewMenu()

        # Accept first, go back to view it again, then accept second
        # Note: once a finding is decided, it won't be re-decided
        prompt_responses = ["a", "p", "a"]
        text_responses = ["", "", ""]

        def mock_prompt(prompt_text, valid_choices):
            if prompt_responses:
                return prompt_responses.pop(0)
            return "q"

        def mock_prompt_text(prompt_text):
            if text_responses:
                return text_responses.pop(0)
            return ""

        menu.set_prompt_callback(mock_prompt)
        menu._prompt_text = mock_prompt_text
        menu.set_display_callback(lambda msg: None)

        decisions, state = run_interactive_review(
            findings=[low_confidence_finding, very_low_confidence_finding],
            menu=menu,
        )

        # Should have 2 decisions (first and second findings accepted)
        # Note: Previous navigation after deciding a finding will skip decided findings
        assert len(decisions) == 2
        assert state.accepted_count == 2


class TestBatchOperations:
    """Tests for batch operations."""

    def test_batch_accept_all(self, sample_evidence):
        """Test accepting all remaining findings."""
        menu = InteractiveReviewMenu(enable_batch_operations=True)

        findings = [
            Finding(
                id=f"FIND-{i:03d}",
                title=f"Finding {i}",
                severity=FindingSeverity.MEDIUM,
                confidence=0.5,
                evidence=sample_evidence,
            )
            for i in range(3)
        ]

        # Accept all
        actions = iter(["A", "y", ""])  # Accept all, confirm, note

        def mock_prompt(prompt_text, valid_choices):
            return next(actions)

        def mock_prompt_text(prompt_text):
            return next(actions)

        menu.set_prompt_callback(mock_prompt)
        menu._prompt_text = mock_prompt_text
        menu.set_display_callback(lambda msg: None)

        decisions, state = run_interactive_review(
            findings=findings,
            menu=menu,
        )

        assert state.accepted_count == 3
        assert state.reviewed_count == 3

    def test_batch_reject_all(self, sample_evidence):
        """Test rejecting all remaining findings."""
        menu = InteractiveReviewMenu(enable_batch_operations=True)

        findings = [
            Finding(
                id=f"FIND-{i:03d}",
                title=f"Finding {i}",
                severity=FindingSeverity.MEDIUM,
                confidence=0.5,
                evidence=sample_evidence,
            )
            for i in range(3)
        ]

        # Reject all
        actions = iter(["R", "y", ""])  # Reject all, confirm, note

        def mock_prompt(prompt_text, valid_choices):
            return next(actions)

        def mock_prompt_text(prompt_text):
            return next(actions)

        menu.set_prompt_callback(mock_prompt)
        menu._prompt_text = mock_prompt_text
        menu.set_display_callback(lambda msg: None)

        decisions, state = run_interactive_review(
            findings=findings,
            menu=menu,
        )

        assert state.rejected_count == 3

    def test_batch_cancelled(self, sample_evidence):
        """Test cancelling batch operation."""
        menu = InteractiveReviewMenu(enable_batch_operations=True)

        findings = [
            Finding(
                id=f"FIND-{i:03d}",
                title=f"Finding {i}",
                severity=FindingSeverity.MEDIUM,
                confidence=0.5,
                evidence=sample_evidence,
            )
            for i in range(3)
        ]

        # Try batch, cancel, then accept individually
        prompt_responses = ["A", "n", "a", "a", "a"]
        text_responses = ["", "", "", "", ""]

        def mock_prompt(prompt_text, valid_choices):
            if prompt_responses:
                return prompt_responses.pop(0)
            return "q"

        def mock_prompt_text(prompt_text):
            if text_responses:
                return text_responses.pop(0)
            return ""

        menu.set_prompt_callback(mock_prompt)
        menu._prompt_text = mock_prompt_text
        menu.set_display_callback(lambda msg: None)

        decisions, state = run_interactive_review(
            findings=findings,
            menu=menu,
        )

        # Should have accepted individually after cancelling batch
        assert state.accepted_count == 3

    def test_batch_disabled(self, sample_evidence):
        """Test that batch operations are not available when disabled."""
        menu = InteractiveReviewMenu(enable_batch_operations=False)

        # display_menu_options should not show batch options
        import io
        import sys

        old_stdout = sys.stdout
        sys.stdout = io.StringIO()

        menu.display_menu_options(remaining_count=5)

        output = sys.stdout.getvalue()
        sys.stdout = old_stdout

        assert "[A] Accept All" not in output


class TestMenuResult:
    """Tests for MenuResult dataclass."""

    def test_default_values(self):
        """Test default values for MenuResult."""
        result = MenuResult(action=MenuAction.NEXT)

        assert result.action == MenuAction.NEXT
        assert result.finding_id is None
        assert result.note is None
        assert result.apply_to_all is False

    def test_with_all_values(self):
        """Test MenuResult with all values."""
        result = MenuResult(
            action=MenuAction.MARK_VALID,
            finding_id="FIND-001",
            note="Verified manually",
            apply_to_all=True,
        )

        assert result.action == MenuAction.MARK_VALID
        assert result.finding_id == "FIND-001"
        assert result.note == "Verified manually"
        assert result.apply_to_all is True


class TestReviewMenuState:
    """Tests for ReviewMenuState dataclass."""

    def test_default_values(self):
        """Test default values for ReviewMenuState."""
        state = ReviewMenuState()

        assert state.current_index == 0
        assert state.total_findings == 0
        assert state.reviewed_count == 0
        assert state.accepted_count == 0
        assert state.rejected_count == 0
        assert state.skipped_count == 0

    def test_with_values(self):
        """Test ReviewMenuState with values."""
        state = ReviewMenuState(
            current_index=3,
            total_findings=5,
            reviewed_count=2,
            accepted_count=1,
            rejected_count=1,
            skipped_count=0,
        )

        assert state.current_index == 3
        assert state.total_findings == 5
        assert state.reviewed_count == 2


class TestFindingWithLongDescription:
    """Tests for findings with long descriptions."""

    def test_truncated_description(self, sample_evidence):
        """Test that long descriptions are truncated in summary."""
        menu = InteractiveReviewMenu()

        long_desc = "A" * 200
        finding = Finding(
            id="FIND-LONG",
            title="Long Description Finding",
            description=long_desc,
            severity=FindingSeverity.MEDIUM,
            confidence=0.5,
            evidence=sample_evidence,
        )

        import io
        import sys

        old_stdout = sys.stdout
        sys.stdout = io.StringIO()

        menu.display_finding_summary(finding, 1, 1)

        output = sys.stdout.getvalue()
        sys.stdout = old_stdout

        # Should contain truncated description (100 chars + ...)
        assert "..." in output
        assert len([line for line in output.split("\n") if "Description:" in line][0]) < 150


class TestFindingWithManyHosts:
    """Tests for findings with many affected hosts."""

    def test_many_hosts_display(self, sample_evidence):
        """Test display of finding with many affected hosts."""
        menu = InteractiveReviewMenu()

        finding = Finding(
            id="FIND-MANY",
            title="Many Hosts Finding",
            severity=FindingSeverity.HIGH,
            confidence=0.4,
            affected_hosts=[f"192.168.1.{i}" for i in range(20)],
            evidence=sample_evidence,
        )

        import io
        import sys

        old_stdout = sys.stdout
        sys.stdout = io.StringIO()

        menu.display_finding_details(finding)

        output = sys.stdout.getvalue()
        sys.stdout = old_stdout

        # Should show first 10 hosts and mention remaining
        assert "192.168.1.0" in output
        assert "10 more" in output


class TestEdgeCases:
    """Tests for edge cases."""

    def test_finding_with_no_description(self, sample_evidence):
        """Test displaying finding without description."""
        menu = InteractiveReviewMenu()

        finding = Finding(
            id="FIND-NO-DESC",
            title="No Description",
            description=None,
            severity=FindingSeverity.LOW,
            confidence=0.5,
            evidence=sample_evidence,
        )

        import io
        import sys

        old_stdout = sys.stdout
        sys.stdout = io.StringIO()

        menu.display_finding_details(finding)

        output = sys.stdout.getvalue()
        sys.stdout = old_stdout

        assert "(No description provided)" in output

    def test_finding_with_no_evidence_raw_output(self):
        """Test displaying finding without raw output in evidence."""
        menu = InteractiveReviewMenu()

        evidence = Evidence(command="test command")
        finding = Finding(
            id="FIND-NO-OUTPUT",
            title="No Raw Output",
            severity=FindingSeverity.LOW,
            confidence=0.5,
            evidence=evidence,
        )

        import io
        import sys

        old_stdout = sys.stdout
        sys.stdout = io.StringIO()

        menu.display_finding_details(finding)

        output = sys.stdout.getvalue()
        sys.stdout = old_stdout

        # Should not crash and should show command
        assert "test command" in output
