"""
Comprehensive tests for LearningStore.

This module tests the LearningStore class including:
- Adding, getting, and deleting rules
- Pattern-based querying
- Atomic write operations
- Schema validation
- Loading rules on initialization
"""

import json
import os
import tempfile
from datetime import datetime
from pathlib import Path
from unittest.mock import patch

import pytest

from pentest_workflow.models import LearnedRule, RuleAction, Trigger
from pentest_workflow.learning import (
    LearningStore,
    LearningStoreError,
    LearningStoreSchemaError,
)


class TestLearningStoreInstantiation:
    """Tests for LearningStore instantiation."""

    def test_instantiation_creates_default_directory(self):
        """Test that instantiation creates ~/.pentest-workflow/ if it doesn't exist."""
        with tempfile.TemporaryDirectory() as tmpdir:
            # Patch the DEFAULT_STORAGE_DIR to use temp directory
            with patch(
                "pentest_workflow.learning.LearningStore.DEFAULT_STORAGE_DIR",
                Path(tmpdir) / ".pentest-workflow"
            ):
                store = LearningStore()
                expected_dir = Path(tmpdir) / ".pentest-workflow"
                assert expected_dir.exists()
                assert store.storage_dir == expected_dir

    def test_instantiation_with_custom_directory(self):
        """Test that LearningStore uses custom directory when provided."""
        with tempfile.TemporaryDirectory() as tmpdir:
            custom_dir = Path(tmpdir) / "custom_storage"
            store = LearningStore(storage_dir=custom_dir)
            assert custom_dir.exists()
            assert store.storage_dir == custom_dir

    def test_instantiation_with_string_path(self):
        """Test that LearningStore accepts string path."""
        with tempfile.TemporaryDirectory() as tmpdir:
            store = LearningStore(storage_dir=tmpdir)
            assert store.storage_dir == Path(tmpdir)

    def test_instantiation_loads_existing_rules(self):
        """Test that instantiation loads rules from existing file."""
        with tempfile.TemporaryDirectory() as tmpdir:
            # Create a pre-existing rules file
            rules_file = Path(tmpdir) / "learned.json"
            rule_data = {
                "rules": [
                    {
                        "id": "rule-001",
                        "pattern": "test-pattern",
                        "created_at": datetime.now().isoformat(),
                        "trigger": {"host_pattern": "*"},
                        "action": "skip",
                        "reason": "Test reason",
                        "times_applied": 0,
                        "times_correct": 0,
                        "enabled": True,
                    }
                ],
                "version": 1,
            }
            rules_file.write_text(json.dumps(rule_data))

            store = LearningStore(storage_dir=tmpdir)
            rules = store.get_rules()
            assert len(rules) == 1
            assert rules[0].id == "rule-001"

    def test_instantiation_empty_store_when_no_file(self):
        """Test that instantiation creates empty store when no file exists."""
        with tempfile.TemporaryDirectory() as tmpdir:
            store = LearningStore(storage_dir=tmpdir)
            assert store.count_rules() == 0


class TestLearningStoreAddRule:
    """Tests for adding rules."""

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
    def sample_rule(self):
        """Create a sample LearnedRule for testing."""
        return LearnedRule(
            id="rule-001",
            pattern="false-positive-smb-signing",
            trigger=Trigger(host_pattern="*"),
            action=RuleAction.SKIP,
            reason="SMB signing is not a security issue",
        )

    def test_add_rule_creates_file(self, store, temp_dir, sample_rule):
        """Test that add_rule creates the rules file."""
        store.add_rule(sample_rule)

        rules_file = temp_dir / "learned.json"
        assert rules_file.exists()

    def test_add_rule_creates_valid_json(self, store, temp_dir, sample_rule):
        """Test that add_rule creates valid JSON file."""
        store.add_rule(sample_rule)

        rules_file = temp_dir / "learned.json"
        with open(rules_file, "r", encoding="utf-8") as f:
            data = json.load(f)

        assert isinstance(data, dict)
        assert "rules" in data
        assert isinstance(data["rules"], list)

    def test_add_rule_stores_rule(self, store, sample_rule):
        """Test that add_rule stores the rule in memory."""
        store.add_rule(sample_rule)

        rules = store.get_rules()
        assert len(rules) == 1
        assert rules[0].id == sample_rule.id

    def test_add_rule_preserves_all_fields(self, store, temp_dir, sample_rule):
        """Test that add_rule preserves all rule fields."""
        store.add_rule(sample_rule)

        rules_file = temp_dir / "learned.json"
        with open(rules_file, "r", encoding="utf-8") as f:
            data = json.load(f)

        saved_rule = data["rules"][0]
        assert saved_rule["id"] == sample_rule.id
        assert saved_rule["pattern"] == sample_rule.pattern
        assert saved_rule["action"] == "skip"
        assert saved_rule["reason"] == sample_rule.reason
        assert saved_rule["enabled"] is True

    def test_add_multiple_rules(self, store):
        """Test adding multiple rules."""
        for i in range(3):
            rule = LearnedRule(
                id=f"rule-{i:03d}",
                pattern=f"pattern-{i}",
                trigger=Trigger(host_pattern="*"),
                action=RuleAction.SKIP,
                reason=f"Reason {i}",
            )
            store.add_rule(rule)

        rules = store.get_rules()
        assert len(rules) == 3

    def test_add_rule_replaces_existing(self, store, sample_rule):
        """Test that adding a rule with existing ID replaces it."""
        store.add_rule(sample_rule)

        # Modify and add again with same ID
        modified_rule = LearnedRule(
            id="rule-001",
            pattern="modified-pattern",
            trigger=Trigger(host_pattern="192.168.*"),
            action=RuleAction.FLAG,
            reason="Modified reason",
        )
        store.add_rule(modified_rule)

        rules = store.get_rules()
        assert len(rules) == 1
        assert rules[0].pattern == "modified-pattern"
        assert rules[0].action == RuleAction.FLAG

    def test_atomic_write_no_partial_file_on_error(self, store, temp_dir):
        """Test that atomic write doesn't leave partial files on error."""
        rule = LearnedRule(
            id="rule-001",
            pattern="test",
            trigger=Trigger(host_pattern="*"),
            action=RuleAction.SKIP,
            reason="Test",
        )

        # Mock os.replace to fail
        with patch("pentest_workflow.learning.os.replace") as mock_replace:
            mock_replace.side_effect = OSError("Mock error")

            with pytest.raises(LearningStoreError):
                store.add_rule(rule)

        # Verify no rules file exists (atomic write should not have committed)
        rules_file = temp_dir / "learned.json"
        assert not rules_file.exists()


class TestLearningStoreGetRules:
    """Tests for getting rules."""

    @pytest.fixture
    def temp_dir(self):
        """Create a temporary directory for testing."""
        with tempfile.TemporaryDirectory() as tmpdir:
            yield Path(tmpdir)

    @pytest.fixture
    def store(self, temp_dir):
        """Create a LearningStore instance with sample rules."""
        store = LearningStore(storage_dir=temp_dir)

        # Add various rules with different patterns
        patterns = [
            "false-positive-smb-signing",
            "false-positive-ssl-cert",
            "skip-port-80",
            "flag-admin-panel",
            "custom-rule-001",
        ]
        for i, pattern in enumerate(patterns):
            rule = LearnedRule(
                id=f"rule-{i:03d}",
                pattern=pattern,
                trigger=Trigger(host_pattern="*"),
                action=RuleAction.SKIP if i < 3 else RuleAction.FLAG,
                reason=f"Reason for {pattern}",
            )
            store.add_rule(rule)

        return store

    def test_get_rules_returns_all_rules(self, store):
        """Test that get_rules returns all rules when no pattern is given."""
        rules = store.get_rules()
        assert len(rules) == 5

    def test_get_rules_returns_list(self, store):
        """Test that get_rules returns a list."""
        rules = store.get_rules()
        assert isinstance(rules, list)

    def test_get_rules_with_exact_pattern(self, store):
        """Test getting rules with exact pattern match."""
        rules = store.get_rules("skip-port-80")
        assert len(rules) == 1
        assert rules[0].pattern == "skip-port-80"

    def test_get_rules_with_wildcard_pattern(self, store):
        """Test getting rules with wildcard pattern."""
        rules = store.get_rules("false-positive-*")
        assert len(rules) == 2
        for rule in rules:
            assert rule.pattern.startswith("false-positive-")

    def test_get_rules_with_question_mark_wildcard(self, store):
        """Test getting rules with ? wildcard."""
        rules = store.get_rules("custom-rule-00?")
        assert len(rules) == 1
        assert rules[0].pattern == "custom-rule-001"

    def test_get_rules_no_match_returns_empty_list(self, store):
        """Test that no matches returns empty list."""
        rules = store.get_rules("nonexistent-*")
        assert rules == []

    def test_get_rule_by_id_returns_rule(self, store):
        """Test getting a specific rule by ID."""
        rule = store.get_rule_by_id("rule-001")
        assert rule is not None
        assert rule.id == "rule-001"
        assert rule.pattern == "false-positive-ssl-cert"

    def test_get_rule_by_id_returns_none_for_nonexistent(self, store):
        """Test that get_rule_by_id returns None for nonexistent rule."""
        rule = store.get_rule_by_id("nonexistent")
        assert rule is None


class TestLearningStoreDeleteRule:
    """Tests for deleting rules."""

    @pytest.fixture
    def temp_dir(self):
        """Create a temporary directory for testing."""
        with tempfile.TemporaryDirectory() as tmpdir:
            yield Path(tmpdir)

    @pytest.fixture
    def store(self, temp_dir):
        """Create a LearningStore instance with a sample rule."""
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

    def test_delete_rule_removes_rule(self, store):
        """Test that delete_rule removes the rule."""
        result = store.delete_rule("rule-001")

        assert result is True
        assert store.count_rules() == 0
        assert store.get_rule_by_id("rule-001") is None

    def test_delete_rule_updates_file(self, store, temp_dir):
        """Test that delete_rule updates the JSON file."""
        store.delete_rule("rule-001")

        rules_file = temp_dir / "learned.json"
        with open(rules_file, "r", encoding="utf-8") as f:
            data = json.load(f)

        assert data["rules"] == []

    def test_delete_rule_returns_false_for_nonexistent(self, store):
        """Test that delete_rule returns False for nonexistent rule."""
        result = store.delete_rule("nonexistent")
        assert result is False

    def test_delete_rule_preserves_other_rules(self, store):
        """Test that deleting a rule preserves other rules."""
        # Add another rule
        another_rule = LearnedRule(
            id="rule-002",
            pattern="another-pattern",
            trigger=Trigger(host_pattern="*"),
            action=RuleAction.FLAG,
            reason="Another reason",
        )
        store.add_rule(another_rule)

        # Delete the first rule
        store.delete_rule("rule-001")

        rules = store.get_rules()
        assert len(rules) == 1
        assert rules[0].id == "rule-002"


class TestLearningStoreUpdateRule:
    """Tests for updating rules."""

    @pytest.fixture
    def temp_dir(self):
        """Create a temporary directory for testing."""
        with tempfile.TemporaryDirectory() as tmpdir:
            yield Path(tmpdir)

    @pytest.fixture
    def store(self, temp_dir):
        """Create a LearningStore instance with a sample rule."""
        store = LearningStore(storage_dir=temp_dir)
        rule = LearnedRule(
            id="rule-001",
            pattern="test-pattern",
            trigger=Trigger(host_pattern="*"),
            action=RuleAction.SKIP,
            reason="Original reason",
        )
        store.add_rule(rule)
        return store

    def test_update_rule_modifies_existing(self, store):
        """Test that update_rule modifies an existing rule."""
        updated_rule = LearnedRule(
            id="rule-001",
            pattern="updated-pattern",
            trigger=Trigger(host_pattern="192.168.*"),
            action=RuleAction.FLAG,
            reason="Updated reason",
            times_applied=5,
            times_correct=3,
        )

        result = store.update_rule(updated_rule)

        assert result is True
        rule = store.get_rule_by_id("rule-001")
        assert rule.pattern == "updated-pattern"
        assert rule.action == RuleAction.FLAG
        assert rule.reason == "Updated reason"
        assert rule.times_applied == 5

    def test_update_rule_returns_false_for_nonexistent(self, store):
        """Test that update_rule returns False for nonexistent rule."""
        new_rule = LearnedRule(
            id="nonexistent",
            pattern="test",
            trigger=Trigger(host_pattern="*"),
            action=RuleAction.SKIP,
            reason="Test",
        )

        result = store.update_rule(new_rule)
        assert result is False


class TestLearningStoreClearAllRules:
    """Tests for clearing all rules."""

    @pytest.fixture
    def temp_dir(self):
        """Create a temporary directory for testing."""
        with tempfile.TemporaryDirectory() as tmpdir:
            yield Path(tmpdir)

    @pytest.fixture
    def store(self, temp_dir):
        """Create a LearningStore instance with multiple rules."""
        store = LearningStore(storage_dir=temp_dir)
        for i in range(3):
            rule = LearnedRule(
                id=f"rule-{i:03d}",
                pattern=f"pattern-{i}",
                trigger=Trigger(host_pattern="*"),
                action=RuleAction.SKIP,
                reason=f"Reason {i}",
            )
            store.add_rule(rule)
        return store

    def test_clear_all_rules_removes_all(self, store):
        """Test that clear_all_rules removes all rules."""
        count = store.clear_all_rules()

        assert count == 3
        assert store.count_rules() == 0
        assert store.get_rules() == []

    def test_clear_all_rules_updates_file(self, store, temp_dir):
        """Test that clear_all_rules updates the JSON file."""
        store.clear_all_rules()

        rules_file = temp_dir / "learned.json"
        with open(rules_file, "r", encoding="utf-8") as f:
            data = json.load(f)

        assert data["rules"] == []


class TestLearningStoreSchemaValidation:
    """Tests for schema validation."""

    @pytest.fixture
    def temp_dir(self):
        """Create a temporary directory for testing."""
        with tempfile.TemporaryDirectory() as tmpdir:
            yield Path(tmpdir)

    def _write_rules_file(self, temp_dir: Path, data: dict):
        """Helper to write a rules file directly."""
        rules_file = temp_dir / "learned.json"
        rules_file.write_text(json.dumps(data))

    def test_missing_required_field_raises_error(self, temp_dir):
        """Test that missing required field raises error on load."""
        data = {
            "rules": [
                {
                    "id": "rule-001",
                    "pattern": "test",
                    # Missing most required fields
                }
            ]
        }
        self._write_rules_file(temp_dir, data)

        with pytest.raises(LearningStoreSchemaError, match="Missing required fields"):
            LearningStore(storage_dir=temp_dir)

    def test_invalid_action_raises_error(self, temp_dir):
        """Test that invalid action value raises error."""
        data = {
            "rules": [
                {
                    "id": "rule-001",
                    "pattern": "test",
                    "created_at": datetime.now().isoformat(),
                    "trigger": {},
                    "action": "invalid_action",
                    "reason": "Test",
                    "times_applied": 0,
                    "times_correct": 0,
                    "enabled": True,
                }
            ]
        }
        self._write_rules_file(temp_dir, data)

        with pytest.raises(LearningStoreSchemaError, match="Invalid action"):
            LearningStore(storage_dir=temp_dir)

    def test_trigger_not_dict_raises_error(self, temp_dir):
        """Test that trigger not being a dict raises error."""
        data = {
            "rules": [
                {
                    "id": "rule-001",
                    "pattern": "test",
                    "created_at": datetime.now().isoformat(),
                    "trigger": "not a dict",
                    "action": "skip",
                    "reason": "Test",
                    "times_applied": 0,
                    "times_correct": 0,
                    "enabled": True,
                }
            ]
        }
        self._write_rules_file(temp_dir, data)

        with pytest.raises(LearningStoreSchemaError, match="must be a dict"):
            LearningStore(storage_dir=temp_dir)

    def test_negative_times_applied_raises_error(self, temp_dir):
        """Test that negative times_applied raises error."""
        data = {
            "rules": [
                {
                    "id": "rule-001",
                    "pattern": "test",
                    "created_at": datetime.now().isoformat(),
                    "trigger": {},
                    "action": "skip",
                    "reason": "Test",
                    "times_applied": -1,
                    "times_correct": 0,
                    "enabled": True,
                }
            ]
        }
        self._write_rules_file(temp_dir, data)

        with pytest.raises(LearningStoreSchemaError, match="non-negative integer"):
            LearningStore(storage_dir=temp_dir)

    def test_times_correct_exceeds_times_applied_raises_error(self, temp_dir):
        """Test that times_correct > times_applied raises error."""
        data = {
            "rules": [
                {
                    "id": "rule-001",
                    "pattern": "test",
                    "created_at": datetime.now().isoformat(),
                    "trigger": {},
                    "action": "skip",
                    "reason": "Test",
                    "times_applied": 5,
                    "times_correct": 10,
                    "enabled": True,
                }
            ]
        }
        self._write_rules_file(temp_dir, data)

        with pytest.raises(LearningStoreSchemaError, match="cannot exceed times_applied"):
            LearningStore(storage_dir=temp_dir)

    def test_invalid_datetime_raises_error(self, temp_dir):
        """Test that invalid datetime format raises error."""
        data = {
            "rules": [
                {
                    "id": "rule-001",
                    "pattern": "test",
                    "created_at": "not a datetime",
                    "trigger": {},
                    "action": "skip",
                    "reason": "Test",
                    "times_applied": 0,
                    "times_correct": 0,
                    "enabled": True,
                }
            ]
        }
        self._write_rules_file(temp_dir, data)

        with pytest.raises(LearningStoreSchemaError, match="valid ISO format datetime"):
            LearningStore(storage_dir=temp_dir)

    def test_root_not_dict_raises_error(self, temp_dir):
        """Test that root not being a dict raises error."""
        rules_file = temp_dir / "learned.json"
        rules_file.write_text(json.dumps([]))

        with pytest.raises(LearningStoreSchemaError, match="Root must be a dictionary"):
            LearningStore(storage_dir=temp_dir)

    def test_rules_not_list_raises_error(self, temp_dir):
        """Test that rules not being a list raises error."""
        data = {"rules": "not a list"}
        self._write_rules_file(temp_dir, data)

        with pytest.raises(LearningStoreSchemaError, match="'rules' must be a list"):
            LearningStore(storage_dir=temp_dir)

    def test_rule_not_dict_raises_error(self, temp_dir):
        """Test that individual rule not being a dict raises error."""
        data = {"rules": ["not a dict"]}
        self._write_rules_file(temp_dir, data)

        with pytest.raises(LearningStoreSchemaError, match="must be a dictionary"):
            LearningStore(storage_dir=temp_dir)


class TestLearningStoreCorruptedFile:
    """Tests for handling corrupted files."""

    @pytest.fixture
    def temp_dir(self):
        """Create a temporary directory for testing."""
        with tempfile.TemporaryDirectory() as tmpdir:
            yield Path(tmpdir)

    def test_invalid_json_raises_error(self, temp_dir):
        """Test that invalid JSON raises error."""
        rules_file = temp_dir / "learned.json"
        rules_file.write_text("not valid json {")

        with pytest.raises(LearningStoreError, match="Invalid JSON"):
            LearningStore(storage_dir=temp_dir)

    def test_empty_file_raises_error(self, temp_dir):
        """Test that empty file raises error."""
        rules_file = temp_dir / "learned.json"
        rules_file.write_text("")

        with pytest.raises(LearningStoreError, match="Invalid JSON"):
            LearningStore(storage_dir=temp_dir)


class TestLearningStoreRoundTrip:
    """Tests for save/load round trips."""

    @pytest.fixture
    def temp_dir(self):
        """Create a temporary directory for testing."""
        with tempfile.TemporaryDirectory() as tmpdir:
            yield Path(tmpdir)

    def test_round_trip_preserves_all_data(self, temp_dir):
        """Test that round trip preserves all rule data."""
        # Create store and add a complex rule
        store1 = LearningStore(storage_dir=temp_dir)
        original_rule = LearnedRule(
            id="rule-001",
            pattern="complex-pattern",
            created_at=datetime(2024, 1, 15, 10, 30, 0),
            trigger=Trigger(
                finding_type="smb_vulnerability",
                host_pattern="192.168.1.*",
                tool_output_pattern="*signing*disabled*",
                severity="Low",
                custom_conditions={"port": 445},
            ),
            action=RuleAction.FLAG,
            reason="Complex rule with all fields populated",
            times_applied=10,
            times_correct=8,
            source_finding_id="FIND-001",
            enabled=False,
        )
        store1.add_rule(original_rule)

        # Create new store (simulates restart)
        store2 = LearningStore(storage_dir=temp_dir)
        rules = store2.get_rules()

        assert len(rules) == 1
        loaded = rules[0]

        assert loaded.id == original_rule.id
        assert loaded.pattern == original_rule.pattern
        assert loaded.created_at == original_rule.created_at
        assert loaded.trigger.finding_type == original_rule.trigger.finding_type
        assert loaded.trigger.host_pattern == original_rule.trigger.host_pattern
        assert loaded.action == original_rule.action
        assert loaded.reason == original_rule.reason
        assert loaded.times_applied == original_rule.times_applied
        assert loaded.times_correct == original_rule.times_correct
        assert loaded.source_finding_id == original_rule.source_finding_id
        assert loaded.enabled == original_rule.enabled
        assert loaded.accuracy == 0.8  # 8/10

    def test_round_trip_multiple_rules(self, temp_dir):
        """Test round trip with multiple rules."""
        store1 = LearningStore(storage_dir=temp_dir)

        actions = [RuleAction.SKIP, RuleAction.FLAG, RuleAction.MODIFY, RuleAction.ASK_HUMAN]
        for i, action in enumerate(actions):
            rule = LearnedRule(
                id=f"rule-{i:03d}",
                pattern=f"pattern-{i}",
                trigger=Trigger(host_pattern="*"),
                action=action,
                reason=f"Reason {i}",
            )
            store1.add_rule(rule)

        # Create new store
        store2 = LearningStore(storage_dir=temp_dir)
        rules = store2.get_rules()

        assert len(rules) == 4

        # Verify all actions are preserved
        loaded_actions = {rule.action for rule in rules}
        assert loaded_actions == set(actions)


class TestLearningStoreUtilityMethods:
    """Tests for utility methods."""

    @pytest.fixture
    def temp_dir(self):
        """Create a temporary directory for testing."""
        with tempfile.TemporaryDirectory() as tmpdir:
            yield Path(tmpdir)

    def test_count_rules_returns_correct_count(self, temp_dir):
        """Test that count_rules returns correct count."""
        store = LearningStore(storage_dir=temp_dir)

        assert store.count_rules() == 0

        rule = LearnedRule(
            id="rule-001",
            pattern="test",
            trigger=Trigger(host_pattern="*"),
            action=RuleAction.SKIP,
            reason="Test",
        )
        store.add_rule(rule)

        assert store.count_rules() == 1

    def test_exists_returns_true_after_add(self, temp_dir):
        """Test that exists returns True after adding a rule."""
        store = LearningStore(storage_dir=temp_dir)
        assert store.exists() is False

        rule = LearnedRule(
            id="rule-001",
            pattern="test",
            trigger=Trigger(host_pattern="*"),
            action=RuleAction.SKIP,
            reason="Test",
        )
        store.add_rule(rule)

        assert store.exists() is True

    def test_get_storage_path_returns_correct_path(self, temp_dir):
        """Test that get_storage_path returns correct path."""
        store = LearningStore(storage_dir=temp_dir)
        expected = Path(temp_dir) / "learned.json"
        assert store.get_storage_path() == expected

    def test_reload_discards_memory_changes(self, temp_dir):
        """Test that reload discards in-memory changes and loads from file."""
        store1 = LearningStore(storage_dir=temp_dir)
        rule = LearnedRule(
            id="rule-001",
            pattern="test",
            trigger=Trigger(host_pattern="*"),
            action=RuleAction.SKIP,
            reason="Test",
        )
        store1.add_rule(rule)

        # Create another store instance and add different rule
        store2 = LearningStore(storage_dir=temp_dir)
        rule2 = LearnedRule(
            id="rule-002",
            pattern="test2",
            trigger=Trigger(host_pattern="*"),
            action=RuleAction.FLAG,
            reason="Test 2",
        )
        store2.add_rule(rule2)

        # Reload first store - should see both rules now
        store1.reload()
        assert store1.count_rules() == 2


class TestLearningStoreWithAllActions:
    """Tests for all rule actions."""

    @pytest.fixture
    def temp_dir(self):
        """Create a temporary directory for testing."""
        with tempfile.TemporaryDirectory() as tmpdir:
            yield Path(tmpdir)

    @pytest.fixture
    def store(self, temp_dir):
        """Create a LearningStore instance."""
        return LearningStore(storage_dir=temp_dir)

    def test_skip_action(self, store):
        """Test rule with SKIP action."""
        rule = LearnedRule(
            id="rule-skip",
            pattern="skip-pattern",
            trigger=Trigger(host_pattern="*"),
            action=RuleAction.SKIP,
            reason="Skip this finding",
        )
        store.add_rule(rule)

        loaded = store.get_rule_by_id("rule-skip")
        assert loaded.action == RuleAction.SKIP

    def test_flag_action(self, store):
        """Test rule with FLAG action."""
        rule = LearnedRule(
            id="rule-flag",
            pattern="flag-pattern",
            trigger=Trigger(host_pattern="*"),
            action=RuleAction.FLAG,
            reason="Flag this for review",
        )
        store.add_rule(rule)

        loaded = store.get_rule_by_id("rule-flag")
        assert loaded.action == RuleAction.FLAG

    def test_modify_action(self, store):
        """Test rule with MODIFY action."""
        rule = LearnedRule(
            id="rule-modify",
            pattern="modify-pattern",
            trigger=Trigger(host_pattern="*"),
            action=RuleAction.MODIFY,
            reason="Modify the severity",
        )
        store.add_rule(rule)

        loaded = store.get_rule_by_id("rule-modify")
        assert loaded.action == RuleAction.MODIFY

    def test_ask_human_action(self, store):
        """Test rule with ASK_HUMAN action."""
        rule = LearnedRule(
            id="rule-ask",
            pattern="ask-pattern",
            trigger=Trigger(host_pattern="*"),
            action=RuleAction.ASK_HUMAN,
            reason="Ask human for decision",
        )
        store.add_rule(rule)

        loaded = store.get_rule_by_id("rule-ask")
        assert loaded.action == RuleAction.ASK_HUMAN


class TestLearningStoreTriggerConditions:
    """Tests for various trigger conditions."""

    @pytest.fixture
    def temp_dir(self):
        """Create a temporary directory for testing."""
        with tempfile.TemporaryDirectory() as tmpdir:
            yield Path(tmpdir)

    @pytest.fixture
    def store(self, temp_dir):
        """Create a LearningStore instance."""
        return LearningStore(storage_dir=temp_dir)

    def test_trigger_with_all_fields(self, store):
        """Test rule with all trigger fields populated."""
        rule = LearnedRule(
            id="rule-complex",
            pattern="complex-trigger",
            trigger=Trigger(
                finding_type="smb_vulnerability",
                host_pattern="192.168.*",
                tool_output_pattern="*vulnerable*",
                severity="High",
                custom_conditions={"port": 445, "protocol": "smb"},
            ),
            action=RuleAction.FLAG,
            reason="Complex trigger",
        )
        store.add_rule(rule)

        loaded = store.get_rule_by_id("rule-complex")
        assert loaded.trigger.finding_type == "smb_vulnerability"
        assert loaded.trigger.host_pattern == "192.168.*"
        assert loaded.trigger.tool_output_pattern == "*vulnerable*"
        assert loaded.trigger.severity == "High"
        assert loaded.trigger.custom_conditions == {"port": 445, "protocol": "smb"}

    def test_trigger_with_minimal_fields(self, store):
        """Test rule with minimal trigger fields."""
        rule = LearnedRule(
            id="rule-minimal",
            pattern="minimal-trigger",
            trigger=Trigger(),  # All optional fields
            action=RuleAction.SKIP,
            reason="Minimal trigger",
        )
        store.add_rule(rule)

        loaded = store.get_rule_by_id("rule-minimal")
        assert loaded.trigger.finding_type is None
        assert loaded.trigger.host_pattern is None
        assert loaded.trigger.tool_output_pattern is None


class TestLearningStoreAccuracyProperty:
    """Tests for the accuracy property on rules."""

    @pytest.fixture
    def temp_dir(self):
        """Create a temporary directory for testing."""
        with tempfile.TemporaryDirectory() as tmpdir:
            yield Path(tmpdir)

    @pytest.fixture
    def store(self, temp_dir):
        """Create a LearningStore instance."""
        return LearningStore(storage_dir=temp_dir)

    def test_accuracy_zero_when_not_applied(self, store):
        """Test accuracy is 0.0 when times_applied is 0."""
        rule = LearnedRule(
            id="rule-001",
            pattern="test",
            trigger=Trigger(host_pattern="*"),
            action=RuleAction.SKIP,
            reason="Test",
            times_applied=0,
            times_correct=0,
        )
        store.add_rule(rule)

        loaded = store.get_rule_by_id("rule-001")
        assert loaded.accuracy == 0.0

    def test_accuracy_calculated_correctly(self, store):
        """Test accuracy is calculated correctly."""
        rule = LearnedRule(
            id="rule-001",
            pattern="test",
            trigger=Trigger(host_pattern="*"),
            action=RuleAction.SKIP,
            reason="Test",
            times_applied=10,
            times_correct=7,
        )
        store.add_rule(rule)

        loaded = store.get_rule_by_id("rule-001")
        assert loaded.accuracy == 0.7

    def test_accuracy_perfect(self, store):
        """Test accuracy is 1.0 when all applications were correct."""
        rule = LearnedRule(
            id="rule-001",
            pattern="test",
            trigger=Trigger(host_pattern="*"),
            action=RuleAction.SKIP,
            reason="Test",
            times_applied=5,
            times_correct=5,
        )
        store.add_rule(rule)

        loaded = store.get_rule_by_id("rule-001")
        assert loaded.accuracy == 1.0
