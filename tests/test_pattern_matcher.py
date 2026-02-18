"""
Comprehensive tests for PatternMatcher.

This module tests the PatternMatcher class including:
- Pattern matching by finding_type
- Pattern matching by host_pattern (wildcards)
- Pattern matching by severity
- Confirmation prompts
- times_applied increment
- Non-matching findings
- Rule deletion option
"""

import tempfile
from datetime import datetime
from pathlib import Path
from unittest.mock import patch, MagicMock

import pytest

from pentest_workflow.learning import (
    LearningStore,
    PatternMatcher,
    PatternMatchResult,
)
from pentest_workflow.learning.pattern_matcher import PatternMatchResult as PMResult
from pentest_workflow.learning.pattern_matcher import ConfirmResponse
from pentest_workflow.models import (
    Evidence,
    Finding,
    FindingSeverity,
    FindingStatus,
    LearnedRule,
    RuleAction,
    Trigger,
)


class TestPatternMatchResult:
    """Tests for the PatternMatchResult class."""

    def test_result_creation_with_defaults(self):
        """Test creating a result with default values."""
        result = PatternMatchResult(should_skip=True)
        assert result.should_skip is True
        assert result.matched_rule is None
        assert result.reason == ""
        assert result.user_confirmed is False

    def test_result_creation_with_all_fields(self):
        """Test creating a result with all fields."""
        rule = LearnedRule(
            id="rule-001",
            pattern="test-pattern",
            trigger=Trigger(host_pattern="*"),
            action=RuleAction.SKIP,
            reason="Test reason",
        )
        result = PatternMatchResult(
            should_skip=True,
            matched_rule=rule,
            reason="Rule matched",
            user_confirmed=True,
        )
        assert result.should_skip is True
        assert result.matched_rule == rule
        assert result.reason == "Rule matched"
        assert result.user_confirmed is True


class TestPatternMatcherInstantiation:
    """Tests for PatternMatcher instantiation."""

    @pytest.fixture
    def temp_dir(self):
        """Create a temporary directory for testing."""
        with tempfile.TemporaryDirectory() as tmpdir:
            yield Path(tmpdir)

    @pytest.fixture
    def store(self, temp_dir):
        """Create a LearningStore instance."""
        return LearningStore(storage_dir=temp_dir)

    def test_instantiation_with_store(self, store):
        """Test instantiation with a LearningStore."""
        matcher = PatternMatcher(store)
        assert matcher.store == store
        assert matcher.auto_confirm is False
        assert matcher.confirm_callback is None

    def test_instantiation_with_auto_confirm(self, store):
        """Test instantiation with auto_confirm enabled."""
        matcher = PatternMatcher(store, auto_confirm=True)
        assert matcher.auto_confirm is True

    def test_instantiation_with_confirm_callback(self, store):
        """Test instantiation with a custom confirm callback."""
        callback = lambda prompt: True
        matcher = PatternMatcher(store, confirm_callback=callback)
        assert matcher.confirm_callback == callback


class TestPatternMatcherFindingType:
    """Tests for finding_type pattern matching."""

    @pytest.fixture
    def temp_dir(self):
        """Create a temporary directory for testing."""
        with tempfile.TemporaryDirectory() as tmpdir:
            yield Path(tmpdir)

    @pytest.fixture
    def store(self, temp_dir):
        """Create a LearningStore instance."""
        return LearningStore(storage_dir=temp_dir)

    @pytest.fixture
    def matcher(self, store):
        """Create a PatternMatcher with auto_confirm."""
        return PatternMatcher(store, auto_confirm=True)

    def test_exact_finding_type_match(self, matcher, store):
        """Test exact finding_type matching."""
        rule = LearnedRule(
            id="rule-001",
            pattern="smb-fp",
            trigger=Trigger(finding_type="smb-signing"),
            action=RuleAction.SKIP,
            reason="SMB signing is not a vulnerability",
        )
        store.add_rule(rule)

        finding = {
            "title": "SMB Signing Enabled",
            "finding_type": "smb-signing",
            "affected_hosts": ["192.168.1.1"],
        }

        result = matcher.should_skip(finding)
        assert result.should_skip is True
        assert result.matched_rule.id == "rule-001"

    def test_finding_type_case_insensitive(self, matcher, store):
        """Test that finding_type matching is case insensitive."""
        rule = LearnedRule(
            id="rule-001",
            pattern="smb-fp",
            trigger=Trigger(finding_type="SMB-SIGNING"),
            action=RuleAction.SKIP,
            reason="SMB signing is not a vulnerability",
        )
        store.add_rule(rule)

        finding = {
            "title": "SMB Signing Enabled",
            "finding_type": "smb-signing",
            "affected_hosts": ["192.168.1.1"],
        }

        result = matcher.should_skip(finding)
        assert result.should_skip is True

    def test_finding_type_wildcard_match(self, matcher, store):
        """Test wildcard pattern matching on finding_type."""
        rule = LearnedRule(
            id="rule-001",
            pattern="smb-fp",
            trigger=Trigger(finding_type="smb-*"),
            action=RuleAction.SKIP,
            reason="SMB findings are out of scope",
        )
        store.add_rule(rule)

        finding = {
            "title": "SMB Signing Enabled",
            "finding_type": "smb-signing",
            "affected_hosts": ["192.168.1.1"],
        }

        result = matcher.should_skip(finding)
        assert result.should_skip is True

    def test_finding_type_no_match(self, matcher, store):
        """Test that non-matching finding_type returns False."""
        rule = LearnedRule(
            id="rule-001",
            pattern="smb-fp",
            trigger=Trigger(finding_type="smb-signing"),
            action=RuleAction.SKIP,
            reason="SMB signing is not a vulnerability",
        )
        store.add_rule(rule)

        finding = {
            "title": "SQL Injection",
            "finding_type": "sqli",
            "affected_hosts": ["192.168.1.1"],
        }

        result = matcher.should_skip(finding)
        assert result.should_skip is False


class TestPatternMatcherHostPattern:
    """Tests for host_pattern matching with wildcards."""

    @pytest.fixture
    def temp_dir(self):
        """Create a temporary directory for testing."""
        with tempfile.TemporaryDirectory() as tmpdir:
            yield Path(tmpdir)

    @pytest.fixture
    def store(self, temp_dir):
        """Create a LearningStore instance."""
        return LearningStore(storage_dir=temp_dir)

    @pytest.fixture
    def matcher(self, store):
        """Create a PatternMatcher with auto_confirm."""
        return PatternMatcher(store, auto_confirm=True)

    def test_exact_host_match(self, matcher, store):
        """Test exact host matching."""
        rule = LearnedRule(
            id="rule-001",
            pattern="host-fp",
            trigger=Trigger(host_pattern="192.168.1.100"),
            action=RuleAction.SKIP,
            reason="Host is out of scope",
        )
        store.add_rule(rule)

        finding = {
            "title": "Some Finding",
            "affected_hosts": ["192.168.1.100"],
        }

        result = matcher.should_skip(finding)
        assert result.should_skip is True

    def test_host_wildcard_match(self, matcher, store):
        """Test wildcard host pattern matching (* for any chars)."""
        rule = LearnedRule(
            id="rule-001",
            pattern="subnet-fp",
            trigger=Trigger(host_pattern="192.168.1.*"),
            action=RuleAction.SKIP,
            reason="Subnet is out of scope",
        )
        store.add_rule(rule)

        finding = {
            "title": "Some Finding",
            "affected_hosts": ["192.168.1.50"],
        }

        result = matcher.should_skip(finding)
        assert result.should_skip is True

    def test_host_wildcard_multiple_hosts(self, matcher, store):
        """Test matching when finding has multiple affected hosts."""
        rule = LearnedRule(
            id="rule-001",
            pattern="subnet-fp",
            trigger=Trigger(host_pattern="10.0.0.*"),
            action=RuleAction.SKIP,
            reason="Subnet is trusted",
        )
        store.add_rule(rule)

        finding = {
            "title": "Some Finding",
            "affected_hosts": ["192.168.1.1", "10.0.0.5", "172.16.0.1"],
        }

        result = matcher.should_skip(finding)
        assert result.should_skip is True

    def test_host_pattern_no_match(self, matcher, store):
        """Test that non-matching host pattern returns False."""
        rule = LearnedRule(
            id="rule-001",
            pattern="subnet-fp",
            trigger=Trigger(host_pattern="10.*"),
            action=RuleAction.SKIP,
            reason="Subnet is out of scope",
        )
        store.add_rule(rule)

        finding = {
            "title": "Some Finding",
            "affected_hosts": ["192.168.1.1"],
        }

        result = matcher.should_skip(finding)
        assert result.should_skip is False

    def test_host_pattern_case_insensitive(self, matcher, store):
        """Test that host pattern matching is case insensitive."""
        rule = LearnedRule(
            id="rule-001",
            pattern="domain-fp",
            trigger=Trigger(host_pattern="*.EXAMPLE.COM"),
            action=RuleAction.SKIP,
            reason="Domain is whitelisted",
        )
        store.add_rule(rule)

        finding = {
            "title": "Some Finding",
            "affected_hosts": ["server.example.com"],
        }

        result = matcher.should_skip(finding)
        assert result.should_skip is True


class TestPatternMatcherSeverity:
    """Tests for severity matching."""

    @pytest.fixture
    def temp_dir(self):
        """Create a temporary directory for testing."""
        with tempfile.TemporaryDirectory() as tmpdir:
            yield Path(tmpdir)

    @pytest.fixture
    def store(self, temp_dir):
        """Create a LearningStore instance."""
        return LearningStore(storage_dir=temp_dir)

    @pytest.fixture
    def matcher(self, store):
        """Create a PatternMatcher with auto_confirm."""
        return PatternMatcher(store, auto_confirm=True)

    def test_severity_match(self, matcher, store):
        """Test severity matching."""
        rule = LearnedRule(
            id="rule-001",
            pattern="low-fp",
            trigger=Trigger(severity=FindingSeverity.LOW),
            action=RuleAction.SKIP,
            reason="Low findings are not actionable",
        )
        store.add_rule(rule)

        finding = {
            "title": "Some Finding",
            "severity": FindingSeverity.LOW,
            "affected_hosts": ["192.168.1.1"],
        }

        result = matcher.should_skip(finding)
        assert result.should_skip is True

    def test_severity_no_match(self, matcher, store):
        """Test that non-matching severity returns False."""
        rule = LearnedRule(
            id="rule-001",
            pattern="low-fp",
            trigger=Trigger(severity=FindingSeverity.LOW),
            action=RuleAction.SKIP,
            reason="Low findings are not actionable",
        )
        store.add_rule(rule)

        finding = {
            "title": "Some Finding",
            "severity": FindingSeverity.HIGH,
            "affected_hosts": ["192.168.1.1"],
        }

        result = matcher.should_skip(finding)
        assert result.should_skip is False

    def test_severity_string_match(self, matcher, store):
        """Test severity matching with string value."""
        rule = LearnedRule(
            id="rule-001",
            pattern="low-fp",
            trigger=Trigger(severity=FindingSeverity.LOW),
            action=RuleAction.SKIP,
            reason="Low findings are not actionable",
        )
        store.add_rule(rule)

        finding = {
            "title": "Some Finding",
            "severity": "Low",
            "affected_hosts": ["192.168.1.1"],
        }

        result = matcher.should_skip(finding)
        assert result.should_skip is True


class TestPatternMatcherConfirmation:
    """Tests for confirmation prompts."""

    @pytest.fixture
    def temp_dir(self):
        """Create a temporary directory for testing."""
        with tempfile.TemporaryDirectory() as tmpdir:
            yield Path(tmpdir)

    @pytest.fixture
    def store(self, temp_dir):
        """Create a LearningStore instance."""
        store = LearningStore(storage_dir=temp_dir)
        rule = LearnedRule(
            id="rule-001",
            pattern="test-pattern",
            trigger=Trigger(host_pattern="*"),
            action=RuleAction.SKIP,
            reason="Test reason",
        )
        store.add_rule(rule)
        return store

    def test_confirmation_prompt_with_callback(self, store):
        """Test confirmation prompt using callback."""
        callback = MagicMock(return_value=True)
        matcher = PatternMatcher(store, confirm_callback=callback)

        finding = {
            "title": "Test Finding",
            "affected_hosts": ["192.168.1.1"],
        }

        result = matcher.should_skip(finding, confirm=True)
        assert result.should_skip is True
        assert callback.called

    def test_confirmation_declined(self, store):
        """Test that declining confirmation returns should_skip=False."""
        callback = MagicMock(return_value=False)
        matcher = PatternMatcher(store, confirm_callback=callback)

        finding = {
            "title": "Test Finding",
            "affected_hosts": ["192.168.1.1"],
        }

        result = matcher.should_skip(finding, confirm=True)
        assert result.should_skip is False
        assert result.user_confirmed is False

    def test_auto_confirm_skips_prompt(self, store):
        """Test that auto_confirm=True skips the prompt."""
        callback = MagicMock(return_value=True)
        matcher = PatternMatcher(store, auto_confirm=True, confirm_callback=callback)

        finding = {
            "title": "Test Finding",
            "affected_hosts": ["192.168.1.1"],
        }

        result = matcher.should_skip(finding, confirm=True)
        assert result.should_skip is True
        assert not callback.called  # Callback should not be called

    def test_confirm_false_skips_prompt(self, store):
        """Test that confirm=False skips the prompt."""
        callback = MagicMock(return_value=True)
        matcher = PatternMatcher(store, confirm_callback=callback)

        finding = {
            "title": "Test Finding",
            "affected_hosts": ["192.168.1.1"],
        }

        result = matcher.should_skip(finding, confirm=False)
        assert result.should_skip is True
        assert not callback.called  # Callback should not be called


class TestPatternMatcherDeleteRule:
    """Tests for the delete rule option during confirmation."""

    @pytest.fixture
    def temp_dir(self):
        """Create a temporary directory for testing."""
        with tempfile.TemporaryDirectory() as tmpdir:
            yield Path(tmpdir)

    @pytest.fixture
    def store(self, temp_dir):
        """Create a LearningStore instance with a rule."""
        store = LearningStore(storage_dir=temp_dir)
        rule = LearnedRule(
            id="rule-001",
            pattern="test-pattern",
            trigger=Trigger(host_pattern="*"),
            action=RuleAction.SKIP,
            reason="Test reason",
        )
        store.add_rule(rule)
        return store

    def test_delete_option_with_string_callback(self, store):
        """Test delete option using string 'delete' in callback."""
        callback = MagicMock(return_value="delete")
        matcher = PatternMatcher(store, confirm_callback=callback)

        finding = {
            "title": "Test Finding",
            "affected_hosts": ["192.168.1.1"],
        }

        result = matcher.should_skip(finding, confirm=True)
        assert result.should_skip is False
        assert result.rule_deleted is True
        assert "deleted" in result.reason.lower()
        assert callback.called

        # Verify rule was deleted from store
        assert store.get_rule_by_id("rule-001") is None

    def test_delete_option_with_d_callback(self, store):
        """Test delete option using string 'd' in callback."""
        callback = MagicMock(return_value="d")
        matcher = PatternMatcher(store, confirm_callback=callback)

        finding = {
            "title": "Test Finding",
            "affected_hosts": ["192.168.1.1"],
        }

        result = matcher.should_skip(finding, confirm=True)
        assert result.should_skip is False
        assert result.rule_deleted is True
        assert store.get_rule_by_id("rule-001") is None

    def test_delete_option_with_enum_callback(self, store):
        """Test delete option using ConfirmResponse enum in callback."""
        callback = MagicMock(return_value=ConfirmResponse.DELETE)
        matcher = PatternMatcher(store, confirm_callback=callback)

        finding = {
            "title": "Test Finding",
            "affected_hosts": ["192.168.1.1"],
        }

        result = matcher.should_skip(finding, confirm=True)
        assert result.should_skip is False
        assert result.rule_deleted is True
        assert store.get_rule_by_id("rule-001") is None

    def test_yes_response_applies_rule(self, store):
        """Test that yes response applies the rule and skips finding."""
        callback = MagicMock(return_value=ConfirmResponse.YES)
        matcher = PatternMatcher(store, confirm_callback=callback)

        finding = {
            "title": "Test Finding",
            "affected_hosts": ["192.168.1.1"],
        }

        result = matcher.should_skip(finding, confirm=True)
        assert result.should_skip is True
        assert result.user_confirmed is True
        assert result.rule_deleted is False
        assert result.matched_rule.id == "rule-001"

        # Verify times_applied was incremented
        updated_rule = store.get_rule_by_id("rule-001")
        assert updated_rule.times_applied == 1

    def test_no_response_continues_validation(self, store):
        """Test that no response continues with normal validation."""
        callback = MagicMock(return_value=ConfirmResponse.NO)
        matcher = PatternMatcher(store, confirm_callback=callback)

        finding = {
            "title": "Test Finding",
            "affected_hosts": ["192.168.1.1"],
        }

        result = matcher.should_skip(finding, confirm=True)
        assert result.should_skip is False
        assert result.user_confirmed is False
        assert result.rule_deleted is False
        assert "declined" in result.reason.lower()

        # Verify times_applied was NOT incremented
        updated_rule = store.get_rule_by_id("rule-001")
        assert updated_rule.times_applied == 0

    def test_prompt_shows_rule_details(self, store):
        """Test that the prompt shows rule details (pattern, reason, etc.)."""
        captured_prompt = []
        def capture_prompt(prompt):
            captured_prompt.append(prompt)
            return ConfirmResponse.NO

        matcher = PatternMatcher(store, confirm_callback=capture_prompt)

        finding = {
            "title": "Test Finding",
            "affected_hosts": ["192.168.1.1"],
        }

        result = matcher.should_skip(finding, confirm=True)

        # Verify prompt contains required details
        prompt = captured_prompt[0]
        assert "test-pattern" in prompt  # pattern
        assert "rule-001" in prompt  # rule ID
        assert "Test reason" in prompt  # reason
        assert "Times applied" in prompt
        assert "Accuracy" in prompt
        assert "[y]es" in prompt  # yes option
        assert "[n]o" in prompt  # no option
        assert "[d]elete" in prompt  # delete option

    def test_delete_rule_removes_from_store(self, store):
        """Test that deleting a rule removes it completely from store."""
        # Add another rule to ensure we're not deleting all rules
        rule2 = LearnedRule(
            id="rule-002",
            pattern="other-pattern",
            trigger=Trigger(host_pattern="10.*"),
            action=RuleAction.SKIP,
            reason="Another test reason",
        )
        store.add_rule(rule2)

        callback = MagicMock(return_value=ConfirmResponse.DELETE)
        matcher = PatternMatcher(store, confirm_callback=callback)

        finding = {
            "title": "Test Finding",
            "affected_hosts": ["192.168.1.1"],
        }

        result = matcher.should_skip(finding, confirm=True)
        assert result.rule_deleted is True

        # First rule should be deleted
        assert store.get_rule_by_id("rule-001") is None
        # Second rule should still exist
        assert store.get_rule_by_id("rule-002") is not None


class TestConfirmResponse:
    """Tests for the ConfirmResponse enum."""

    def test_confirm_response_values(self):
        """Test ConfirmResponse enum has correct values."""
        assert ConfirmResponse.YES.value == "yes"
        assert ConfirmResponse.NO.value == "no"
        assert ConfirmResponse.DELETE.value == "delete"

    def test_confirm_response_members(self):
        """Test ConfirmResponse enum members."""
        assert ConfirmResponse.YES == ConfirmResponse.YES
        assert ConfirmResponse.NO == ConfirmResponse.NO
        assert ConfirmResponse.DELETE == ConfirmResponse.DELETE
        assert ConfirmResponse.YES != ConfirmResponse.NO
        assert ConfirmResponse.YES != ConfirmResponse.DELETE
        assert ConfirmResponse.NO != ConfirmResponse.DELETE


class TestPatternMatchResultDelete:
    """Tests for PatternMatchResult with delete functionality."""

    def test_result_with_rule_deleted(self):
        """Test creating a result with rule_deleted=True."""
        rule = LearnedRule(
            id="rule-001",
            pattern="test-pattern",
            trigger=Trigger(host_pattern="*"),
            action=RuleAction.SKIP,
            reason="Test reason",
        )
        result = PatternMatchResult(
            should_skip=False,
            matched_rule=rule,
            reason="Rule deleted by user",
            user_confirmed=False,
            rule_deleted=True,
        )
        assert result.should_skip is False
        assert result.matched_rule == rule
        assert result.reason == "Rule deleted by user"
        assert result.user_confirmed is False
        assert result.rule_deleted is True

    def test_result_default_rule_deleted(self):
        """Test that rule_deleted defaults to False."""
        result = PatternMatchResult(should_skip=True)
        assert result.rule_deleted is False


class TestPatternMatcherTimesApplied:
    """Tests for times_applied increment."""

    @pytest.fixture
    def temp_dir(self):
        """Create a temporary directory for testing."""
        with tempfile.TemporaryDirectory() as tmpdir:
            yield Path(tmpdir)

    @pytest.fixture
    def store(self, temp_dir):
        """Create a LearningStore instance."""
        return LearningStore(storage_dir=temp_dir)

    @pytest.fixture
    def matcher(self, store):
        """Create a PatternMatcher with auto_confirm."""
        return PatternMatcher(store, auto_confirm=True)

    def test_times_applied_increments(self, matcher, store):
        """Test that times_applied increments when rule is applied."""
        rule = LearnedRule(
            id="rule-001",
            pattern="test-pattern",
            trigger=Trigger(host_pattern="*"),
            action=RuleAction.SKIP,
            reason="Test reason",
        )
        store.add_rule(rule)

        # Verify initial count
        assert store.get_rule_by_id("rule-001").times_applied == 0

        finding = {
            "title": "Test Finding",
            "affected_hosts": ["192.168.1.1"],
        }

        result = matcher.should_skip(finding)
        assert result.should_skip is True

        # Verify count incremented
        updated_rule = store.get_rule_by_id("rule-001")
        assert updated_rule.times_applied == 1
        assert updated_rule.times_correct == 1

    def test_times_applied_multiple_uses(self, matcher, store):
        """Test that times_applied increments correctly multiple times."""
        rule = LearnedRule(
            id="rule-001",
            pattern="test-pattern",
            trigger=Trigger(host_pattern="*"),
            action=RuleAction.SKIP,
            reason="Test reason",
        )
        store.add_rule(rule)

        finding1 = {
            "title": "Test Finding 1",
            "affected_hosts": ["192.168.1.1"],
        }
        finding2 = {
            "title": "Test Finding 2",
            "affected_hosts": ["192.168.1.2"],
        }
        finding3 = {
            "title": "Test Finding 3",
            "affected_hosts": ["192.168.1.3"],
        }

        matcher.should_skip(finding1)
        matcher.should_skip(finding2)
        matcher.should_skip(finding3)

        updated_rule = store.get_rule_by_id("rule-001")
        assert updated_rule.times_applied == 3
        assert updated_rule.times_correct == 3

    def test_times_applied_not_incremented_when_declined(self, store):
        """Test that times_applied is NOT incremented when user declines."""
        rule = LearnedRule(
            id="rule-001",
            pattern="test-pattern",
            trigger=Trigger(host_pattern="*"),
            action=RuleAction.SKIP,
            reason="Test reason",
        )
        store.add_rule(rule)

        callback = MagicMock(return_value=False)
        matcher = PatternMatcher(store, confirm_callback=callback)

        finding = {
            "title": "Test Finding",
            "affected_hosts": ["192.168.1.1"],
        }

        result = matcher.should_skip(finding, confirm=True)
        assert result.should_skip is False

        # Verify count NOT incremented
        updated_rule = store.get_rule_by_id("rule-001")
        assert updated_rule.times_applied == 0


class TestPatternMatcherWithFindingObject:
    """Tests using actual Finding objects instead of dicts."""

    @pytest.fixture
    def temp_dir(self):
        """Create a temporary directory for testing."""
        with tempfile.TemporaryDirectory() as tmpdir:
            yield Path(tmpdir)

    @pytest.fixture
    def store(self, temp_dir):
        """Create a LearningStore instance."""
        return LearningStore(storage_dir=temp_dir)

    @pytest.fixture
    def matcher(self, store):
        """Create a PatternMatcher with auto_confirm."""
        return PatternMatcher(store, auto_confirm=True)

    def test_with_finding_object(self, matcher, store):
        """Test should_skip with actual Finding object."""
        rule = LearnedRule(
            id="rule-001",
            pattern="smb-fp",
            trigger=Trigger(finding_type="smb-signing"),
            action=RuleAction.SKIP,
            reason="SMB signing is not a vulnerability",
        )
        store.add_rule(rule)

        finding = Finding(
            id="FIND-001",
            title="SMB Signing Enabled",
            description="SMB signing is enabled on the target",
            severity=FindingSeverity.LOW,
            confidence=0.9,
            affected_hosts=["192.168.1.1"],
            evidence=Evidence(command="nmap --script smb-security-mode"),
            tags=["type:smb-signing", "smb"],
        )

        result = matcher.should_skip(finding)
        assert result.should_skip is True
        assert result.matched_rule.id == "rule-001"

    def test_with_finding_object_non_matching(self, matcher, store):
        """Test should_skip with non-matching Finding object."""
        rule = LearnedRule(
            id="rule-001",
            pattern="smb-fp",
            trigger=Trigger(finding_type="smb-signing"),
            action=RuleAction.SKIP,
            reason="SMB signing is not a vulnerability",
        )
        store.add_rule(rule)

        finding = Finding(
            id="FIND-001",
            title="SQL Injection",
            description="SQL injection vulnerability found",
            severity=FindingSeverity.HIGH,
            confidence=0.95,
            affected_hosts=["192.168.1.1"],
            evidence=Evidence(command="sqlmap"),
            tags=["type:sqli", "web"],
        )

        result = matcher.should_skip(finding)
        assert result.should_skip is False


class TestPatternMatcherDisabledRules:
    """Tests for handling disabled rules."""

    @pytest.fixture
    def temp_dir(self):
        """Create a temporary directory for testing."""
        with tempfile.TemporaryDirectory() as tmpdir:
            yield Path(tmpdir)

    @pytest.fixture
    def store(self, temp_dir):
        """Create a LearningStore instance."""
        return LearningStore(storage_dir=temp_dir)

    @pytest.fixture
    def matcher(self, store):
        """Create a PatternMatcher with auto_confirm."""
        return PatternMatcher(store, auto_confirm=True)

    def test_disabled_rule_not_matched(self, matcher, store):
        """Test that disabled rules are not matched."""
        rule = LearnedRule(
            id="rule-001",
            pattern="test-pattern",
            trigger=Trigger(host_pattern="*"),
            action=RuleAction.SKIP,
            reason="Test reason",
            enabled=False,
        )
        store.add_rule(rule)

        finding = {
            "title": "Test Finding",
            "affected_hosts": ["192.168.1.1"],
        }

        result = matcher.should_skip(finding)
        assert result.should_skip is False


class TestPatternMatcherNonSkipAction:
    """Tests for rules with non-SKIP actions."""

    @pytest.fixture
    def temp_dir(self):
        """Create a temporary directory for testing."""
        with tempfile.TemporaryDirectory() as tmpdir:
            yield Path(tmpdir)

    @pytest.fixture
    def store(self, temp_dir):
        """Create a LearningStore instance."""
        return LearningStore(storage_dir=temp_dir)

    @pytest.fixture
    def matcher(self, store):
        """Create a PatternMatcher with auto_confirm."""
        return PatternMatcher(store, auto_confirm=True)

    def test_flag_action_not_matched_for_skip(self, matcher, store):
        """Test that FLAG action rules are not matched for should_skip."""
        rule = LearnedRule(
            id="rule-001",
            pattern="flag-pattern",
            trigger=Trigger(host_pattern="*"),
            action=RuleAction.FLAG,
            reason="Flag this finding",
        )
        store.add_rule(rule)

        finding = {
            "title": "Test Finding",
            "affected_hosts": ["192.168.1.1"],
        }

        result = matcher.should_skip(finding)
        assert result.should_skip is False

    def test_ask_human_action_not_matched_for_skip(self, matcher, store):
        """Test that ASK_HUMAN action rules are not matched for should_skip."""
        rule = LearnedRule(
            id="rule-001",
            pattern="ask-pattern",
            trigger=Trigger(host_pattern="*"),
            action=RuleAction.ASK_HUMAN,
            reason="Ask human about this",
        )
        store.add_rule(rule)

        finding = {
            "title": "Test Finding",
            "affected_hosts": ["192.168.1.1"],
        }

        result = matcher.should_skip(finding)
        assert result.should_skip is False


class TestPatternMatcherCombinedConditions:
    """Tests for combined trigger conditions."""

    @pytest.fixture
    def temp_dir(self):
        """Create a temporary directory for testing."""
        with tempfile.TemporaryDirectory() as tmpdir:
            yield Path(tmpdir)

    @pytest.fixture
    def store(self, temp_dir):
        """Create a LearningStore instance."""
        return LearningStore(storage_dir=temp_dir)

    @pytest.fixture
    def matcher(self, store):
        """Create a PatternMatcher with auto_confirm."""
        return PatternMatcher(store, auto_confirm=True)

    def test_all_conditions_match(self, matcher, store):
        """Test matching when all conditions match."""
        rule = LearnedRule(
            id="rule-001",
            pattern="combined-pattern",
            trigger=Trigger(
                finding_type="smb-*",
                host_pattern="10.*",
                severity=FindingSeverity.LOW,
            ),
            action=RuleAction.SKIP,
            reason="SMB low findings in 10.x subnet are FP",
        )
        store.add_rule(rule)

        finding = {
            "title": "SMB Signing",
            "finding_type": "smb-signing",
            "affected_hosts": ["10.0.0.5"],
            "severity": FindingSeverity.LOW,
        }

        result = matcher.should_skip(finding)
        assert result.should_skip is True

    def test_partial_conditions_no_match(self, matcher, store):
        """Test that partial condition match returns False."""
        rule = LearnedRule(
            id="rule-001",
            pattern="combined-pattern",
            trigger=Trigger(
                finding_type="smb-*",
                host_pattern="10.*",
                severity=FindingSeverity.LOW,
            ),
            action=RuleAction.SKIP,
            reason="SMB low findings in 10.x subnet are FP",
        )
        store.add_rule(rule)

        # Finding matches type and host but not severity
        finding = {
            "title": "SMB Signing",
            "finding_type": "smb-signing",
            "affected_hosts": ["10.0.0.5"],
            "severity": FindingSeverity.HIGH,
        }

        result = matcher.should_skip(finding)
        assert result.should_skip is False


class TestPatternMatcherCustomConditions:
    """Tests for custom trigger conditions."""

    @pytest.fixture
    def temp_dir(self):
        """Create a temporary directory for testing."""
        with tempfile.TemporaryDirectory() as tmpdir:
            yield Path(tmpdir)

    @pytest.fixture
    def store(self, temp_dir):
        """Create a LearningStore instance."""
        return LearningStore(storage_dir=temp_dir)

    @pytest.fixture
    def matcher(self, store):
        """Create a PatternMatcher with auto_confirm."""
        return PatternMatcher(store, auto_confirm=True)

    def test_custom_condition_match(self, matcher, store):
        """Test matching with custom conditions."""
        rule = LearnedRule(
            id="rule-001",
            pattern="custom-pattern",
            trigger=Trigger(
                custom_conditions={"port": "445"}
            ),
            action=RuleAction.SKIP,
            reason="Port 445 findings are FP",
        )
        store.add_rule(rule)

        finding = {
            "title": "SMB Finding",
            "affected_hosts": ["192.168.1.1"],
            "port": "445",
        }

        result = matcher.should_skip(finding)
        assert result.should_skip is True

    def test_custom_condition_no_match(self, matcher, store):
        """Test that non-matching custom condition returns False."""
        rule = LearnedRule(
            id="rule-001",
            pattern="custom-pattern",
            trigger=Trigger(
                custom_conditions={"port": "445"}
            ),
            action=RuleAction.SKIP,
            reason="Port 445 findings are FP",
        )
        store.add_rule(rule)

        finding = {
            "title": "HTTP Finding",
            "affected_hosts": ["192.168.1.1"],
            "port": "80",
        }

        result = matcher.should_skip(finding)
        assert result.should_skip is False


class TestPatternMatcherFindMatchingRules:
    """Tests for find_matching_rules method."""

    @pytest.fixture
    def temp_dir(self):
        """Create a temporary directory for testing."""
        with tempfile.TemporaryDirectory() as tmpdir:
            yield Path(tmpdir)

    @pytest.fixture
    def store(self, temp_dir):
        """Create a LearningStore instance."""
        store = LearningStore(storage_dir=temp_dir)
        # Add multiple rules
        store.add_rule(LearnedRule(
            id="rule-001",
            pattern="smb-fp",
            trigger=Trigger(finding_type="smb-*"),
            action=RuleAction.SKIP,
            reason="SMB FP",
        ))
        store.add_rule(LearnedRule(
            id="rule-002",
            pattern="ssl-fp",
            trigger=Trigger(finding_type="ssl-*"),
            action=RuleAction.SKIP,
            reason="SSL FP",
        ))
        store.add_rule(LearnedRule(
            id="rule-003",
            pattern="all-hosts-fp",
            trigger=Trigger(host_pattern="*"),
            action=RuleAction.SKIP,
            reason="All hosts FP",
        ))
        return store

    @pytest.fixture
    def matcher(self, store):
        """Create a PatternMatcher."""
        return PatternMatcher(store, auto_confirm=True)

    def test_find_all_matching_rules(self, matcher):
        """Test finding all matching rules."""
        finding = {
            "title": "SMB Finding",
            "finding_type": "smb-signing",
            "affected_hosts": ["192.168.1.1"],
        }

        matching = matcher.find_matching_rules(finding)
        # Should match smb-* and * patterns
        assert len(matching) >= 1
        rule_ids = [r.id for r in matching]
        assert "rule-001" in rule_ids


class TestPatternMatcherCheckPattern:
    """Tests for check_pattern convenience method."""

    @pytest.fixture
    def temp_dir(self):
        """Create a temporary directory for testing."""
        with tempfile.TemporaryDirectory() as tmpdir:
            yield Path(tmpdir)

    @pytest.fixture
    def store(self, temp_dir):
        """Create a LearningStore instance."""
        store = LearningStore(storage_dir=temp_dir)
        store.add_rule(LearnedRule(
            id="rule-001",
            pattern="smb-fp",
            trigger=Trigger(finding_type="smb-*", host_pattern="10.*"),
            action=RuleAction.SKIP,
            reason="SMB FP in 10.x subnet",
        ))
        return store

    @pytest.fixture
    def matcher(self, store):
        """Create a PatternMatcher."""
        return PatternMatcher(store, auto_confirm=True)

    def test_check_pattern_finds_match(self, matcher):
        """Test check_pattern finds matching rules."""
        matching = matcher.check_pattern(
            finding_type="smb-signing",
            host_pattern="10.0.0.1",
        )
        assert len(matching) == 1
        assert matching[0].id == "rule-001"

    def test_check_pattern_no_match(self, matcher):
        """Test check_pattern returns empty when no match."""
        matching = matcher.check_pattern(
            finding_type="sqli",
            host_pattern="192.168.1.1",
        )
        assert len(matching) == 0


class TestPatternMatcherIntegration:
    """Integration tests for PatternMatcher."""

    @pytest.fixture
    def temp_dir(self):
        """Create a temporary directory for testing."""
        with tempfile.TemporaryDirectory() as tmpdir:
            yield Path(tmpdir)

    def test_full_workflow(self, temp_dir):
        """Test complete workflow: create rule, match finding, confirm, apply."""
        store = LearningStore(storage_dir=temp_dir)

        # Create a rule
        rule = LearnedRule(
            id="rule-001",
            pattern="smb-signing-fp",
            trigger=Trigger(
                finding_type="smb-signing",
                host_pattern="10.10.*",
                severity=FindingSeverity.LOW,
            ),
            action=RuleAction.SKIP,
            reason="SMB signing is not a vulnerability in internal network",
        )
        store.add_rule(rule)

        # Create matcher with auto-confirm for testing
        matcher = PatternMatcher(store, auto_confirm=True)

        # Create matching finding
        finding = {
            "title": "SMB Signing Enabled",
            "finding_type": "smb-signing",
            "affected_hosts": ["10.10.1.50"],
            "severity": FindingSeverity.LOW,
        }

        # Check should_skip
        result = matcher.should_skip(finding)
        assert result.should_skip is True
        assert result.matched_rule.id == "rule-001"
        assert result.user_confirmed is True
        assert "SMB signing" in result.reason

        # Verify times_applied incremented
        updated_rule = store.get_rule_by_id("rule-001")
        assert updated_rule.times_applied == 1
        assert updated_rule.times_correct == 1
        assert updated_rule.accuracy == 1.0

        # Test non-matching finding
        non_matching_finding = {
            "title": "SQL Injection",
            "finding_type": "sqli",
            "affected_hosts": ["10.10.1.50"],
            "severity": FindingSeverity.HIGH,
        }

        result2 = matcher.should_skip(non_matching_finding)
        assert result2.should_skip is False

        # Verify times_applied not changed for non-match
        updated_rule = store.get_rule_by_id("rule-001")
        assert updated_rule.times_applied == 1
