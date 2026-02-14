"""
Comprehensive tests for the learning system.

This module tests:
- PatternMatcher for rule matching and skip logic
- Rule confirmation prompts
- Pattern matching with wildcards
- Integration with LearningStore
"""

import tempfile
from datetime import datetime
from pathlib import Path
from unittest.mock import patch, MagicMock

import pytest

from pentest_workflow.models import (
    Finding,
    FindingSeverity,
    FindingStatus,
    Evidence,
    LearnedRule,
    RuleAction,
    Trigger,
)
from pentest_workflow.learning import (
    LearningStore,
    PatternMatcher,
    PatternMatchResult,
    ConfirmResponse,
)


class TestStoreRule:
    """Tests for rule creation and storage."""

    @pytest.fixture
    def temp_dir(self):
        """Create a temporary directory for testing."""
        with tempfile.TemporaryDirectory() as tmpdir:
            yield Path(tmpdir)

    @pytest.fixture
    def store(self, temp_dir):
        """Create a LearningStore instance."""
        return LearningStore(storage_dir=temp_dir)

    def test_store_rule_creates_rule(self, store):
        """Test that store_rule creates a rule in the store."""
        rule = LearnedRule(
            id="rule-001",
            pattern="smb-signing-false-positive",
            trigger=Trigger(host_pattern="*"),
            action=RuleAction.SKIP,
            reason="SMB signing is not a security issue",
        )
        store.add_rule(rule)

        assert store.count_rules() == 1
        retrieved = store.get_rule_by_id("rule-001")
        assert retrieved is not None
        assert retrieved.pattern == "smb-signing-false-positive"

    def test_store_rule_with_all_fields(self, store):
        """Test storing a rule with all fields populated."""
        rule = LearnedRule(
            id="rule-002",
            pattern="ssl-cert-warning",
            created_at=datetime(2024, 1, 15, 10, 30, 0),
            trigger=Trigger(
                finding_type="ssl_certificate",
                host_pattern="*.example.com",
                severity=FindingSeverity.LOW,
            ),
            action=RuleAction.FLAG,
            reason="Self-signed certificates are acceptable in test environment",
            times_applied=5,
            times_correct=4,
            source_finding_id="FIND-001",
            enabled=True,
        )
        store.add_rule(rule)

        retrieved = store.get_rule_by_id("rule-002")
        assert retrieved.pattern == "ssl-cert-warning"
        assert retrieved.trigger.finding_type == "ssl_certificate"
        assert retrieved.trigger.host_pattern == "*.example.com"
        assert retrieved.trigger.severity == FindingSeverity.LOW
        assert retrieved.action == RuleAction.FLAG
        assert retrieved.times_applied == 5
        assert retrieved.times_correct == 4
        assert retrieved.source_finding_id == "FIND-001"

    def test_store_rule_persists_to_file(self, store, temp_dir):
        """Test that stored rules persist to the JSON file."""
        rule = LearnedRule(
            id="rule-003",
            pattern="test-pattern",
            trigger=Trigger(host_pattern="*"),
            action=RuleAction.SKIP,
            reason="Test reason",
        )
        store.add_rule(rule)

        # Create a new store to verify persistence
        new_store = LearningStore(storage_dir=temp_dir)
        assert new_store.count_rules() == 1
        assert new_store.get_rule_by_id("rule-003") is not None

    def test_store_multiple_rules(self, store):
        """Test storing multiple rules."""
        for i in range(5):
            rule = LearnedRule(
                id=f"rule-{i:03d}",
                pattern=f"pattern-{i}",
                trigger=Trigger(host_pattern="*"),
                action=RuleAction.SKIP,
                reason=f"Reason {i}",
            )
            store.add_rule(rule)

        assert store.count_rules() == 5
        rules = store.get_rules()
        assert len(rules) == 5

    def test_store_rule_replaces_existing(self, store):
        """Test that storing a rule with existing ID replaces it."""
        rule1 = LearnedRule(
            id="rule-001",
            pattern="original-pattern",
            trigger=Trigger(host_pattern="*"),
            action=RuleAction.SKIP,
            reason="Original reason",
        )
        store.add_rule(rule1)

        rule2 = LearnedRule(
            id="rule-001",
            pattern="updated-pattern",
            trigger=Trigger(host_pattern="192.168.*"),
            action=RuleAction.FLAG,
            reason="Updated reason",
        )
        store.add_rule(rule2)

        assert store.count_rules() == 1
        retrieved = store.get_rule_by_id("rule-001")
        assert retrieved.pattern == "updated-pattern"
        assert retrieved.action == RuleAction.FLAG


class TestPatternMatching:
    """Tests for pattern matching with wildcards."""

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
        """Create a PatternMatcher instance."""
        return PatternMatcher(store, auto_confirm=True)

    def test_pattern_matching_finding_type_exact(self, store, matcher):
        """Test exact finding type matching."""
        rule = LearnedRule(
            id="rule-001",
            pattern="smb-fp",
            trigger=Trigger(finding_type="smb_signing"),
            action=RuleAction.SKIP,
            reason="SMB signing is informational",
        )
        store.add_rule(rule)

        finding = {
            "title": "SMB Signing Disabled",
            "finding_type": "smb_signing",
            "affected_hosts": ["192.168.1.1"],
            "severity": FindingSeverity.LOW,
        }

        matching = matcher.find_matching_rules(finding)
        assert len(matching) == 1
        assert matching[0].id == "rule-001"

    def test_pattern_matching_finding_type_wildcard(self, store, matcher):
        """Test wildcard finding type matching."""
        rule = LearnedRule(
            id="rule-001",
            pattern="smb-all",
            trigger=Trigger(finding_type="smb_*"),
            action=RuleAction.SKIP,
            reason="All SMB findings are informational",
        )
        store.add_rule(rule)

        finding = {
            "title": "SMB Enumeration",
            "finding_type": "smb_enumeration",
            "affected_hosts": ["192.168.1.1"],
        }

        matching = matcher.find_matching_rules(finding)
        assert len(matching) == 1

    def test_pattern_matching_host_pattern_wildcard(self, store, matcher):
        """Test wildcard host pattern matching."""
        rule = LearnedRule(
            id="rule-001",
            pattern="internal-fp",
            trigger=Trigger(host_pattern="192.168.*"),
            action=RuleAction.SKIP,
            reason="Internal hosts are in scope",
        )
        store.add_rule(rule)

        finding = {
            "title": "Test Finding",
            "affected_hosts": ["192.168.1.100"],
        }

        matching = matcher.find_matching_rules(finding)
        assert len(matching) == 1

        # Non-matching host
        finding2 = {
            "title": "Test Finding",
            "affected_hosts": ["10.0.0.1"],
        }
        matching2 = matcher.find_matching_rules(finding2)
        assert len(matching2) == 0

    def test_pattern_matching_severity(self, store, matcher):
        """Test severity matching."""
        rule = LearnedRule(
            id="rule-001",
            pattern="low-severity-fp",
            trigger=Trigger(severity=FindingSeverity.LOW),
            action=RuleAction.SKIP,
            reason="Low severity is informational",
        )
        store.add_rule(rule)

        # Matching severity
        finding1 = {
            "title": "Low Finding",
            "severity": FindingSeverity.LOW,
        }
        matching1 = matcher.find_matching_rules(finding1)
        assert len(matching1) == 1

        # Non-matching severity
        finding2 = {
            "title": "High Finding",
            "severity": FindingSeverity.HIGH,
        }
        matching2 = matcher.find_matching_rules(finding2)
        assert len(matching2) == 0

    def test_pattern_matching_multiple_conditions(self, store, matcher):
        """Test matching with multiple trigger conditions."""
        rule = LearnedRule(
            id="rule-001",
            pattern="combined-fp",
            trigger=Trigger(
                finding_type="ssl_*",
                host_pattern="*.internal.*",
                severity=FindingSeverity.LOW,
            ),
            action=RuleAction.SKIP,
            reason="Internal SSL findings are FP",
        )
        store.add_rule(rule)

        # All conditions match
        finding1 = {
            "title": "SSL Issue",
            "finding_type": "ssl_certificate",
            "affected_hosts": ["host.internal.corp"],
            "severity": FindingSeverity.LOW,
        }
        matching1 = matcher.find_matching_rules(finding1)
        assert len(matching1) == 1

        # One condition doesn't match (severity)
        finding2 = {
            "title": "SSL Issue",
            "finding_type": "ssl_certificate",
            "affected_hosts": ["host.internal.corp"],
            "severity": FindingSeverity.HIGH,
        }
        matching2 = matcher.find_matching_rules(finding2)
        assert len(matching2) == 0

    def test_pattern_matching_case_insensitive(self, store, matcher):
        """Test that pattern matching is case insensitive."""
        rule = LearnedRule(
            id="rule-001",
            pattern="case-test",
            trigger=Trigger(
                finding_type="SMB_*",
                host_pattern="192.168.*",
            ),
            action=RuleAction.SKIP,
            reason="Case insensitive test",
        )
        store.add_rule(rule)

        finding = {
            "title": "Test",
            "finding_type": "smb_signing",  # lowercase
            "affected_hosts": ["192.168.1.1"],
        }

        matching = matcher.find_matching_rules(finding)
        assert len(matching) == 1

    def test_pattern_matching_disabled_rule(self, store, matcher):
        """Test that disabled rules don't match."""
        rule = LearnedRule(
            id="rule-001",
            pattern="disabled-rule",
            trigger=Trigger(host_pattern="*"),
            action=RuleAction.SKIP,
            reason="This rule is disabled",
            enabled=False,
        )
        store.add_rule(rule)

        finding = {
            "title": "Test Finding",
            "affected_hosts": ["192.168.1.1"],
        }

        matching = matcher.find_matching_rules(finding)
        assert len(matching) == 0

    def test_pattern_matching_non_skip_action(self, store, matcher):
        """Test that rules with non-SKIP actions don't match in should_skip."""
        rule = LearnedRule(
            id="rule-001",
            pattern="flag-rule",
            trigger=Trigger(host_pattern="*"),
            action=RuleAction.FLAG,  # Not SKIP
            reason="This finding should be flagged",
        )
        store.add_rule(rule)

        finding = {
            "title": "Test Finding",
            "affected_hosts": ["192.168.1.1"],
        }

        # find_matching_rules filters by SKIP action in _matches_rule
        matching = matcher.find_matching_rules(finding)
        # Rules with non-SKIP actions are filtered out by _matches_rule
        assert len(matching) == 0

        # should_skip also only returns SKIP actions
        result = matcher.should_skip(finding)
        assert result.should_skip is False


class TestShouldSkip:
    """Tests for skip logic."""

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
        """Create a PatternMatcher instance with auto_confirm."""
        return PatternMatcher(store, auto_confirm=True)

    def test_should_skip_returns_true_for_match(self, store, matcher):
        """Test should_skip returns True when rule matches."""
        rule = LearnedRule(
            id="rule-001",
            pattern="smb-fp",
            trigger=Trigger(host_pattern="*"),
            action=RuleAction.SKIP,
            reason="SMB signing is not a vulnerability",
        )
        store.add_rule(rule)

        finding = {
            "title": "SMB Signing Enabled",
            "affected_hosts": ["192.168.1.1"],
        }

        result = matcher.should_skip(finding)
        assert result.should_skip is True
        assert result.matched_rule is not None
        assert result.matched_rule.id == "rule-001"
        assert "SMB signing" in result.reason

    def test_should_skip_returns_false_for_no_match(self, store, matcher):
        """Test should_skip returns False when no rule matches."""
        finding = {
            "title": "Unknown Finding",
            "affected_hosts": ["192.168.1.1"],
        }

        result = matcher.should_skip(finding)
        assert result.should_skip is False
        assert result.matched_rule is None
        assert "No matching rules" in result.reason

    def test_should_skip_increments_times_applied(self, store, matcher):
        """Test that should_skip increments times_applied counter."""
        rule = LearnedRule(
            id="rule-001",
            pattern="test-rule",
            trigger=Trigger(host_pattern="*"),
            action=RuleAction.SKIP,
            reason="Test reason",
            times_applied=0,
            times_correct=0,
        )
        store.add_rule(rule)

        finding = {"title": "Test", "affected_hosts": ["192.168.1.1"]}
        matcher.should_skip(finding)

        updated_rule = store.get_rule_by_id("rule-001")
        assert updated_rule.times_applied == 1
        assert updated_rule.times_correct == 1

    def test_should_skip_with_finding_object(self, store, matcher):
        """Test should_skip with a Finding model object."""
        rule = LearnedRule(
            id="rule-001",
            pattern="test-rule",
            trigger=Trigger(severity=FindingSeverity.LOW),
            action=RuleAction.SKIP,
            reason="Low severity skip",
        )
        store.add_rule(rule)

        finding = Finding(
            id="FIND-001",
            title="Test Finding",
            severity=FindingSeverity.LOW,
            confidence=0.9,
            evidence=Evidence(command="test"),
        )

        result = matcher.should_skip(finding)
        assert result.should_skip is True

    def test_should_skip_no_confirmation_when_auto_confirm(self, store, matcher):
        """Test that no confirmation is needed when auto_confirm is True."""
        rule = LearnedRule(
            id="rule-001",
            pattern="test-rule",
            trigger=Trigger(host_pattern="*"),
            action=RuleAction.SKIP,
            reason="Test reason",
        )
        store.add_rule(rule)

        finding = {"title": "Test", "affected_hosts": ["192.168.1.1"]}

        # With auto_confirm=True, no prompt should be issued
        result = matcher.should_skip(finding, confirm=True)
        assert result.should_skip is True
        assert result.user_confirmed is True


class TestRuleConfirmation:
    """Tests for rule confirmation prompt handling."""

    @pytest.fixture
    def temp_dir(self):
        """Create a temporary directory for testing."""
        with tempfile.TemporaryDirectory() as tmpdir:
            yield Path(tmpdir)

    @pytest.fixture
    def store(self, temp_dir):
        """Create a LearningStore instance."""
        return LearningStore(storage_dir=temp_dir)

    def test_rule_confirmation_yes_response(self, store):
        """Test confirmation with 'yes' response."""
        rule = LearnedRule(
            id="rule-001",
            pattern="test-rule",
            trigger=Trigger(host_pattern="*"),
            action=RuleAction.SKIP,
            reason="Test reason",
        )
        store.add_rule(rule)

        def confirm_yes(prompt):
            return "yes"

        matcher = PatternMatcher(store, confirm_callback=confirm_yes)
        finding = {"title": "Test", "affected_hosts": ["192.168.1.1"]}

        result = matcher.should_skip(finding, confirm=True)
        assert result.should_skip is True
        assert result.user_confirmed is True

    def test_rule_confirmation_no_response(self, store):
        """Test confirmation with 'no' response."""
        rule = LearnedRule(
            id="rule-001",
            pattern="test-rule",
            trigger=Trigger(host_pattern="*"),
            action=RuleAction.SKIP,
            reason="Test reason",
        )
        store.add_rule(rule)

        def confirm_no(prompt):
            return "no"

        matcher = PatternMatcher(store, confirm_callback=confirm_no)
        finding = {"title": "Test", "affected_hosts": ["192.168.1.1"]}

        result = matcher.should_skip(finding, confirm=True)
        assert result.should_skip is False
        assert result.user_confirmed is False

    def test_rule_confirmation_delete_response(self, store):
        """Test confirmation with 'delete' response removes rule."""
        rule = LearnedRule(
            id="rule-001",
            pattern="test-rule",
            trigger=Trigger(host_pattern="*"),
            action=RuleAction.SKIP,
            reason="Bad rule",
        )
        store.add_rule(rule)

        def confirm_delete(prompt):
            return "delete"

        matcher = PatternMatcher(store, confirm_callback=confirm_delete)
        finding = {"title": "Test", "affected_hosts": ["192.168.1.1"]}

        result = matcher.should_skip(finding, confirm=True)
        assert result.should_skip is False
        assert result.rule_deleted is True
        assert store.get_rule_by_id("rule-001") is None

    def test_rule_confirmation_with_ConfirmResponse_enum(self, store):
        """Test confirmation using ConfirmResponse enum."""
        rule = LearnedRule(
            id="rule-001",
            pattern="test-rule",
            trigger=Trigger(host_pattern="*"),
            action=RuleAction.SKIP,
            reason="Test reason",
        )
        store.add_rule(rule)

        def confirm_enum(prompt):
            return ConfirmResponse.YES

        matcher = PatternMatcher(store, confirm_callback=confirm_enum)
        finding = {"title": "Test", "affected_hosts": ["192.168.1.1"]}

        result = matcher.should_skip(finding, confirm=True)
        assert result.should_skip is True
        assert result.user_confirmed is True

    def test_rule_confirmation_with_boolean_true(self, store):
        """Test confirmation with boolean True response."""
        rule = LearnedRule(
            id="rule-001",
            pattern="test-rule",
            trigger=Trigger(host_pattern="*"),
            action=RuleAction.SKIP,
            reason="Test reason",
        )
        store.add_rule(rule)

        def confirm_true(prompt):
            return True

        matcher = PatternMatcher(store, confirm_callback=confirm_true)
        finding = {"title": "Test", "affected_hosts": ["192.168.1.1"]}

        result = matcher.should_skip(finding, confirm=True)
        assert result.should_skip is True

    def test_rule_confirmation_with_boolean_false(self, store):
        """Test confirmation with boolean False response."""
        rule = LearnedRule(
            id="rule-001",
            pattern="test-rule",
            trigger=Trigger(host_pattern="*"),
            action=RuleAction.SKIP,
            reason="Test reason",
        )
        store.add_rule(rule)

        def confirm_false(prompt):
            return False

        matcher = PatternMatcher(store, confirm_callback=confirm_false)
        finding = {"title": "Test", "affected_hosts": ["192.168.1.1"]}

        result = matcher.should_skip(finding, confirm=True)
        assert result.should_skip is False

    def test_rule_confirmation_single_letter_y(self, store):
        """Test confirmation with single letter 'y' response."""
        rule = LearnedRule(
            id="rule-001",
            pattern="test-rule",
            trigger=Trigger(host_pattern="*"),
            action=RuleAction.SKIP,
            reason="Test reason",
        )
        store.add_rule(rule)

        def confirm_y(prompt):
            return "y"

        matcher = PatternMatcher(store, confirm_callback=confirm_y)
        finding = {"title": "Test", "affected_hosts": ["192.168.1.1"]}

        result = matcher.should_skip(finding, confirm=True)
        assert result.should_skip is True

    def test_rule_confirmation_single_letter_d(self, store):
        """Test confirmation with single letter 'd' response (delete)."""
        rule = LearnedRule(
            id="rule-001",
            pattern="test-rule",
            trigger=Trigger(host_pattern="*"),
            action=RuleAction.SKIP,
            reason="Bad rule",
        )
        store.add_rule(rule)

        def confirm_d(prompt):
            return "d"

        matcher = PatternMatcher(store, confirm_callback=confirm_d)
        finding = {"title": "Test", "affected_hosts": ["192.168.1.1"]}

        result = matcher.should_skip(finding, confirm=True)
        assert result.should_skip is False
        assert result.rule_deleted is True

    def test_rule_confirmation_no_confirm_flag(self, store):
        """Test that confirm=False skips confirmation prompt."""
        rule = LearnedRule(
            id="rule-001",
            pattern="test-rule",
            trigger=Trigger(host_pattern="*"),
            action=RuleAction.SKIP,
            reason="Test reason",
        )
        store.add_rule(rule)

        # Even with a callback that would fail, confirm=False should skip it
        def confirm_fail(prompt):
            raise Exception("Should not be called")

        matcher = PatternMatcher(store, confirm_callback=confirm_fail)
        finding = {"title": "Test", "affected_hosts": ["192.168.1.1"]}

        result = matcher.should_skip(finding, confirm=False)
        assert result.should_skip is True


class TestPatternMatchResult:
    """Tests for PatternMatchResult class."""

    def test_pattern_match_result_default_values(self):
        """Test PatternMatchResult with default values."""
        result = PatternMatchResult(should_skip=True)
        assert result.should_skip is True
        assert result.matched_rule is None
        assert result.reason == ""
        assert result.user_confirmed is False
        assert result.rule_deleted is False

    def test_pattern_match_result_all_values(self):
        """Test PatternMatchResult with all values set."""
        rule = LearnedRule(
            id="rule-001",
            pattern="test",
            trigger=Trigger(host_pattern="*"),
            action=RuleAction.SKIP,
            reason="Test",
        )
        result = PatternMatchResult(
            should_skip=True,
            matched_rule=rule,
            reason="Matched pattern",
            user_confirmed=True,
            rule_deleted=False,
        )
        assert result.should_skip is True
        assert result.matched_rule == rule
        assert result.reason == "Matched pattern"
        assert result.user_confirmed is True
        assert result.rule_deleted is False


class TestCheckPattern:
    """Tests for the check_pattern convenience method."""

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
        """Create a PatternMatcher instance."""
        return PatternMatcher(store, auto_confirm=True)

    def test_check_pattern_finds_matching_rule(self, store, matcher):
        """Test check_pattern finds rules matching specific patterns."""
        rule = LearnedRule(
            id="rule-001",
            pattern="smb-fp",
            trigger=Trigger(
                finding_type="smb_*",
                host_pattern="192.168.*",
            ),
            action=RuleAction.SKIP,
            reason="SMB false positive",
        )
        store.add_rule(rule)

        matching = matcher.check_pattern(
            finding_type="smb_signing",
            host_pattern="192.168.1.1",
        )
        assert len(matching) == 1
        assert matching[0].id == "rule-001"

    def test_check_pattern_no_match(self, store, matcher):
        """Test check_pattern returns empty list when no match."""
        rule = LearnedRule(
            id="rule-001",
            pattern="test",
            trigger=Trigger(finding_type="ssl_*"),
            action=RuleAction.SKIP,
            reason="SSL FP",
        )
        store.add_rule(rule)

        matching = matcher.check_pattern(
            finding_type="smb_signing",  # Different type
            host_pattern="192.168.1.1",
        )
        assert len(matching) == 0


class TestCustomConditions:
    """Tests for custom conditions in triggers."""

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
        """Create a PatternMatcher instance."""
        return PatternMatcher(store, auto_confirm=True)

    def test_custom_conditions_match(self, store, matcher):
        """Test that custom conditions are checked."""
        rule = LearnedRule(
            id="rule-001",
            pattern="port-specific-fp",
            trigger=Trigger(
                host_pattern="*",
                custom_conditions={"port": 445, "protocol": "smb"},
            ),
            action=RuleAction.SKIP,
            reason="SMB port 445 is expected",
        )
        store.add_rule(rule)

        finding = {
            "title": "SMB Service",
            "affected_hosts": ["192.168.1.1"],
            "port": 445,
            "protocol": "smb",
        }

        matching = matcher.find_matching_rules(finding)
        assert len(matching) == 1

    def test_custom_conditions_no_match(self, store, matcher):
        """Test that mismatched custom conditions don't match."""
        rule = LearnedRule(
            id="rule-001",
            pattern="port-specific-fp",
            trigger=Trigger(
                host_pattern="*",
                custom_conditions={"port": 445},
            ),
            action=RuleAction.SKIP,
            reason="Port 445 FP",
        )
        store.add_rule(rule)

        finding = {
            "title": "HTTP Service",
            "affected_hosts": ["192.168.1.1"],
            "port": 80,  # Different port
        }

        matching = matcher.find_matching_rules(finding)
        assert len(matching) == 0


class TestFindingTypeFromTags:
    """Tests for extracting finding_type from tags."""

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
        """Create a PatternMatcher instance."""
        return PatternMatcher(store, auto_confirm=True)

    def test_finding_type_extracted_from_tags_dict(self, store, matcher):
        """Test finding_type is extracted from tags in dict finding."""
        rule = LearnedRule(
            id="rule-001",
            pattern="tag-based-rule",
            trigger=Trigger(finding_type="smb_signing"),
            action=RuleAction.SKIP,
            reason="SMB signing FP",
        )
        store.add_rule(rule)

        finding = {
            "title": "SMB Signing",
            "affected_hosts": ["192.168.1.1"],
            "tags": ["type:smb_signing", "network"],
        }

        matching = matcher.find_matching_rules(finding)
        assert len(matching) == 1

    def test_finding_type_explicit_overrides_tags(self, store, matcher):
        """Test explicit finding_type overrides tags."""
        rule = LearnedRule(
            id="rule-001",
            pattern="explicit-type",
            trigger=Trigger(finding_type="ssl_cert"),
            action=RuleAction.SKIP,
            reason="SSL cert FP",
        )
        store.add_rule(rule)

        finding = {
            "title": "Test Finding",
            "affected_hosts": ["192.168.1.1"],
            "finding_type": "ssl_cert",  # Explicit
            "tags": ["type:smb_signing"],  # Different in tags
        }

        matching = matcher.find_matching_rules(finding)
        assert len(matching) == 1
