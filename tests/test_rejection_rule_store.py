"""
Comprehensive tests for RejectionRuleStore.

This module tests the RejectionRuleStore class including:
- Adding, getting, and deleting rules
- Pattern matching (substring, regex, glob)
- Finding matching
- Export/import functionality
- JSON persistence
"""

import json
import tempfile
from datetime import datetime
from pathlib import Path
from unittest.mock import patch

import pytest

from pentest_workflow.learning.store import (
    RejectionRule,
    RejectionRuleError,
    RejectionRuleSchemaError,
    RejectionRuleStore,
)


class TestRejectionRuleModel:
    """Tests for the RejectionRule model."""

    def test_rule_creation_with_defaults(self):
        """Test creating a rule with default values."""
        rule = RejectionRule(
            id="rule-001",
            pattern="test pattern",
            reason="Test reason",
        )
        assert rule.id == "rule-001"
        assert rule.pattern == "test pattern"
        assert rule.pattern_type == "substring"
        assert rule.severity is None
        assert rule.reason == "Test reason"
        assert rule.match_count == 0
        assert rule.enabled is True
        assert rule.tags == []

    def test_rule_creation_with_all_fields(self):
        """Test creating a rule with all fields."""
        rule = RejectionRule(
            id="rule-002",
            pattern=".*smb.*",
            pattern_type="regex",
            severity="Low",
            reason="SMB signing is not a security issue",
            match_count=5,
            enabled=False,
            source_finding_id="FIND-001",
            tags=["smb", "false-positive"],
        )
        assert rule.id == "rule-002"
        assert rule.pattern == ".*smb.*"
        assert rule.pattern_type == "regex"
        assert rule.severity == "Low"
        assert rule.reason == "SMB signing is not a security issue"
        assert rule.match_count == 5
        assert rule.enabled is False
        assert rule.source_finding_id == "FIND-001"
        assert rule.tags == ["smb", "false-positive"]

    def test_rule_matches_substring(self):
        """Test substring pattern matching."""
        rule = RejectionRule(
            id="rule-001",
            pattern="SMB signing",
            pattern_type="substring",
            reason="Test",
        )
        assert rule.matches("SMB signing is enabled")
        assert rule.matches("The server has smb signing configured")
        assert rule.matches("SMB SIGNING DISABLED")  # Case insensitive
        assert not rule.matches("No SMB here")

    def test_rule_matches_regex(self):
        """Test regex pattern matching."""
        rule = RejectionRule(
            id="rule-001",
            pattern=r"port \d+ open",
            pattern_type="regex",
            reason="Test",
        )
        assert rule.matches("Port 80 open")
        assert rule.matches("Found port 443 open on server")
        assert rule.matches("PORT 22 OPEN")  # Case insensitive
        assert not rule.matches("No open ports found")

    def test_rule_matches_glob(self):
        """Test glob pattern matching."""
        rule = RejectionRule(
            id="rule-001",
            pattern="*signing*",
            pattern_type="glob",
            reason="Test",
        )
        assert rule.matches("SMB signing enabled")
        assert rule.matches("signing is disabled")
        assert rule.matches("SIGNING")
        assert not rule.matches("No sign here")

    def test_rule_disabled_does_not_match(self):
        """Test that disabled rules don't match."""
        rule = RejectionRule(
            id="rule-001",
            pattern="test",
            pattern_type="substring",
            reason="Test",
            enabled=False,
        )
        assert not rule.matches("this is a test")

    def test_rule_record_match(self):
        """Test recording a match increments count."""
        rule = RejectionRule(
            id="rule-001",
            pattern="test",
            reason="Test",
        )
        assert rule.match_count == 0
        rule.record_match()
        assert rule.match_count == 1
        rule.record_match()
        assert rule.match_count == 2

    def test_rule_invalid_regex_falls_back_to_substring(self):
        """Test that invalid regex falls back to substring matching."""
        rule = RejectionRule(
            id="rule-001",
            pattern="[invalid(regex",  # Invalid regex
            pattern_type="regex",
            reason="Test",
        )
        # Should fall back to substring matching
        assert rule.matches("has [invalid(regex in it")


class TestRejectionRuleStoreInstantiation:
    """Tests for RejectionRuleStore instantiation."""

    def test_instantiation_creates_default_directory(self):
        """Test that instantiation creates ~/.pentest_workflow/ if it doesn't exist."""
        with tempfile.TemporaryDirectory() as tmpdir:
            with patch.object(
                RejectionRuleStore,
                "DEFAULT_STORAGE_DIR",
                Path(tmpdir) / ".pentest_workflow"
            ):
                store = RejectionRuleStore()
                expected_dir = Path(tmpdir) / ".pentest_workflow"
                assert expected_dir.exists()
                assert store.storage_dir == expected_dir

    def test_instantiation_with_custom_directory(self):
        """Test that RejectionRuleStore uses custom directory when provided."""
        with tempfile.TemporaryDirectory() as tmpdir:
            custom_dir = Path(tmpdir) / "custom_storage"
            store = RejectionRuleStore(storage_dir=custom_dir)
            assert custom_dir.exists()
            assert store.storage_dir == custom_dir

    def test_instantiation_with_string_path(self):
        """Test that RejectionRuleStore accepts string path."""
        with tempfile.TemporaryDirectory() as tmpdir:
            store = RejectionRuleStore(storage_dir=tmpdir)
            assert store.storage_dir == Path(tmpdir)

    def test_instantiation_loads_existing_rules(self):
        """Test that instantiation loads rules from existing file."""
        with tempfile.TemporaryDirectory() as tmpdir:
            # Create a pre-existing rules file
            rules_file = Path(tmpdir) / "learned_rules.json"
            rule_data = {
                "rules": [
                    {
                        "id": "rule-001",
                        "pattern": "test-pattern",
                        "pattern_type": "substring",
                        "reason": "Test reason",
                        "created_at": datetime.now().isoformat(),
                        "match_count": 0,
                        "enabled": True,
                    }
                ],
                "version": 1,
            }
            rules_file.write_text(json.dumps(rule_data))

            store = RejectionRuleStore(storage_dir=tmpdir)
            rules = store.get_rules()
            assert len(rules) == 1
            assert rules[0].id == "rule-001"

    def test_instantiation_empty_store_when_no_file(self):
        """Test that instantiation creates empty store when no file exists."""
        with tempfile.TemporaryDirectory() as tmpdir:
            store = RejectionRuleStore(storage_dir=tmpdir)
            assert store.count_rules() == 0


class TestRejectionRuleStoreAddRule:
    """Tests for adding rules."""

    @pytest.fixture
    def temp_dir(self):
        """Create a temporary directory for testing."""
        with tempfile.TemporaryDirectory() as tmpdir:
            yield Path(tmpdir)

    @pytest.fixture
    def store(self, temp_dir):
        """Create a RejectionRuleStore instance."""
        return RejectionRuleStore(storage_dir=temp_dir)

    def test_add_rule_creates_file(self, store, temp_dir):
        """Test that add_rule creates the rules file."""
        store.add_rule(pattern="test", reason="Test reason")

        rules_file = temp_dir / "learned_rules.json"
        assert rules_file.exists()

    def test_add_rule_returns_rule(self, store):
        """Test that add_rule returns the created rule."""
        rule = store.add_rule(
            pattern="SMB signing",
            reason="SMB signing is not a security issue",
            severity="Low",
            tags=["smb", "false-positive"],
        )

        assert rule.id is not None
        assert rule.pattern == "SMB signing"
        assert rule.reason == "SMB signing is not a security issue"
        assert rule.severity == "Low"
        assert rule.tags == ["smb", "false-positive"]

    def test_add_rule_stores_rule(self, store):
        """Test that add_rule stores the rule in memory."""
        rule = store.add_rule(pattern="test", reason="Test")

        rules = store.get_rules()
        assert len(rules) == 1
        assert rules[0].id == rule.id

    def test_add_rule_with_regex_pattern(self, store):
        """Test adding a rule with regex pattern type."""
        rule = store.add_rule(
            pattern=r"port \d+ open",
            reason="Open port finding",
            pattern_type="regex",
        )
        assert rule.pattern_type == "regex"

    def test_add_rule_with_glob_pattern(self, store):
        """Test adding a rule with glob pattern type."""
        rule = store.add_rule(
            pattern="*signing*",
            reason="Signing finding",
            pattern_type="glob",
        )
        assert rule.pattern_type == "glob"

    def test_add_rule_with_custom_id(self, store):
        """Test adding a rule with custom ID."""
        rule = store.add_rule(
            pattern="test",
            reason="Test",
            rule_id="custom-rule-id",
        )
        assert rule.id == "custom-rule-id"

    def test_add_rule_invalid_pattern_type_raises_error(self, store):
        """Test that invalid pattern_type raises error."""
        with pytest.raises(ValueError, match="Invalid pattern_type"):
            store.add_rule(pattern="test", reason="Test", pattern_type="invalid")

    def test_add_rule_invalid_regex_raises_error(self, store):
        """Test that invalid regex pattern raises error."""
        with pytest.raises(ValueError, match="Invalid regex pattern"):
            store.add_rule(
                pattern="[invalid(regex",
                reason="Test",
                pattern_type="regex",
            )

    def test_add_multiple_rules(self, store):
        """Test adding multiple rules."""
        for i in range(3):
            store.add_rule(pattern=f"pattern-{i}", reason=f"Reason {i}")

        rules = store.get_rules()
        assert len(rules) == 3

    def test_add_rule_persists_to_file(self, store, temp_dir):
        """Test that rules are persisted to file."""
        store.add_rule(pattern="test", reason="Test reason")

        rules_file = temp_dir / "learned_rules.json"
        with open(rules_file, "r", encoding="utf-8") as f:
            data = json.load(f)

        assert len(data["rules"]) == 1
        assert data["rules"][0]["pattern"] == "test"


class TestRejectionRuleStoreGetRules:
    """Tests for getting rules."""

    @pytest.fixture
    def temp_dir(self):
        """Create a temporary directory for testing."""
        with tempfile.TemporaryDirectory() as tmpdir:
            yield Path(tmpdir)

    @pytest.fixture
    def store(self, temp_dir):
        """Create a RejectionRuleStore instance with sample rules."""
        store = RejectionRuleStore(storage_dir=temp_dir)

        # Add various rules
        patterns = [
            ("smb-signing-fp", "SMB signing is not a security issue", "Low"),
            ("ssl-cert-fp", "SSL certificate warning", "Medium"),
            ("admin-panel-flag", "Admin panel found", "High"),
            ("disabled-rule", "This is disabled", "Low"),
        ]

        for pattern, reason, severity in patterns:
            store.add_rule(
                pattern=pattern,
                reason=reason,
                severity=severity,
            )

        # Disable one rule
        rules = store.get_rules()
        for rule in rules:
            if rule.pattern == "disabled-rule":
                rule.enabled = False
                store.update_rule(rule)

        return store

    def test_get_rules_returns_all_rules(self, store):
        """Test that get_rules returns all rules."""
        rules = store.get_rules()
        assert len(rules) == 4

    def test_get_rules_enabled_only(self, store):
        """Test that get_rules with enabled_only filters disabled rules."""
        rules = store.get_rules(enabled_only=True)
        assert len(rules) == 3

    def test_get_rules_with_pattern_filter(self, store):
        """Test getting rules with pattern filter."""
        rules = store.get_rules(pattern="*fp*")
        assert len(rules) == 2

    def test_get_rule_by_id_returns_rule(self, store):
        """Test getting a specific rule by ID."""
        all_rules = store.get_rules()
        rule_id = all_rules[0].id

        rule = store.get_rule_by_id(rule_id)
        assert rule is not None
        assert rule.id == rule_id

    def test_get_rule_by_id_returns_none_for_nonexistent(self, store):
        """Test that get_rule_by_id returns None for nonexistent rule."""
        rule = store.get_rule_by_id("nonexistent")
        assert rule is None


class TestRejectionRuleStoreDeleteRule:
    """Tests for deleting rules."""

    @pytest.fixture
    def temp_dir(self):
        """Create a temporary directory for testing."""
        with tempfile.TemporaryDirectory() as tmpdir:
            yield Path(tmpdir)

    @pytest.fixture
    def store(self, temp_dir):
        """Create a RejectionRuleStore instance with a sample rule."""
        store = RejectionRuleStore(storage_dir=temp_dir)
        store.add_rule(pattern="test-pattern", reason="Test reason")
        return store

    def test_delete_rule_removes_rule(self, store):
        """Test that delete_rule removes the rule."""
        rules = store.get_rules()
        rule_id = rules[0].id

        result = store.delete_rule(rule_id)

        assert result is True
        assert store.count_rules() == 0
        assert store.get_rule_by_id(rule_id) is None

    def test_delete_rule_updates_file(self, store, temp_dir):
        """Test that delete_rule updates the JSON file."""
        rules = store.get_rules()
        rule_id = rules[0].id
        store.delete_rule(rule_id)

        rules_file = temp_dir / "learned_rules.json"
        with open(rules_file, "r", encoding="utf-8") as f:
            data = json.load(f)

        assert data["rules"] == []

    def test_delete_rule_returns_false_for_nonexistent(self, store):
        """Test that delete_rule returns False for nonexistent rule."""
        result = store.delete_rule("nonexistent")
        assert result is False


class TestRejectionRuleStoreMatchFinding:
    """Tests for matching findings against rules."""

    @pytest.fixture
    def temp_dir(self):
        """Create a temporary directory for testing."""
        with tempfile.TemporaryDirectory() as tmpdir:
            yield Path(tmpdir)

    @pytest.fixture
    def store(self, temp_dir):
        """Create a RejectionRuleStore instance with sample rules."""
        store = RejectionRuleStore(storage_dir=temp_dir)

        # Add rules for testing
        store.add_rule(
            pattern="SMB signing",
            reason="SMB signing is not a vulnerability",
            severity="Low",
            tags=["smb", "false-positive"],
        )
        store.add_rule(
            pattern=r"port \d+ open",
            reason="Open port by itself is not a finding",
            pattern_type="regex",
        )
        store.add_rule(
            pattern="*certificate*",
            reason="SSL certificate issues are out of scope",
            pattern_type="glob",
            severity="Medium",
        )

        return store

    def test_match_finding_with_substring_match(self, store):
        """Test matching a finding with substring pattern."""
        finding = {
            "title": "SMB signing enabled on server",
            "description": "The server has SMB signing enabled",
            "severity": "Low",
        }

        matches = store.match_finding(finding)

        assert len(matches) == 1
        assert "SMB signing" in matches[0].pattern

    def test_match_finding_with_regex_match(self, store):
        """Test matching a finding with regex pattern."""
        finding = {
            "title": "Open port discovered",
            "description": "Port 80 open on the target",
            "severity": "Info",
        }

        matches = store.match_finding(finding)

        # Should match the regex rule
        regex_matches = [m for m in matches if m.pattern_type == "regex"]
        assert len(regex_matches) == 1

    def test_match_finding_with_glob_match(self, store):
        """Test matching a finding with glob pattern."""
        finding = {
            "title": "SSL certificate issue",
            "description": "Certificate is self-signed",
            "severity": "Medium",
        }

        matches = store.match_finding(finding)

        # Should match the glob rule (and severity)
        glob_matches = [m for m in matches if m.pattern_type == "glob"]
        assert len(glob_matches) == 1

    def test_match_finding_with_severity_filter(self, store):
        """Test that severity filter works."""
        finding = {
            "title": "SMB signing enabled",
            "description": "SMB signing is enabled",
            "severity": "High",  # Rule expects "Low"
        }

        matches = store.match_finding(finding, match_severity=True)

        # Should not match because severity doesn't match
        smb_matches = [m for m in matches if "SMB" in m.pattern]
        assert len(smb_matches) == 0

    def test_match_finding_without_severity_filter(self, store):
        """Test matching without severity filter."""
        finding = {
            "title": "SMB signing enabled",
            "description": "SMB signing is enabled",
            "severity": "High",  # Rule expects "Low"
        }

        matches = store.match_finding(finding, match_severity=False)

        # Should match because we're not filtering by severity
        smb_matches = [m for m in matches if "SMB" in m.pattern]
        assert len(smb_matches) == 1

    def test_match_finding_no_matches(self, store):
        """Test finding with no matching rules."""
        finding = {
            "title": "SQL Injection found",
            "description": "Critical SQL injection vulnerability",
            "severity": "Critical",
        }

        matches = store.match_finding(finding)

        assert len(matches) == 0

    def test_match_finding_updates_match_count(self, store):
        """Test that matching updates the match count."""
        finding = {
            "title": "SMB signing enabled",
            "description": "SMB signing is enabled",
            "severity": "Low",
        }

        # Get initial match count
        rules = store.get_rules()
        smb_rule = next(r for r in rules if "SMB" in r.pattern)
        initial_count = smb_rule.match_count

        store.match_finding(finding)

        # Reload and check count increased
        store.reload()
        rules = store.get_rules()
        smb_rule = next(r for r in rules if "SMB" in r.pattern)
        assert smb_rule.match_count == initial_count + 1

    def test_match_finding_with_object(self, store):
        """Test matching a finding that is an object instead of dict."""
        class MockFinding:
            def __init__(self):
                self.title = "SMB signing enabled"
                self.description = "Server has SMB signing"
                self.severity = "Low"

        finding = MockFinding()
        matches = store.match_finding(finding)

        assert len(matches) >= 1


class TestRejectionRuleStoreExportImport:
    """Tests for export/import functionality."""

    @pytest.fixture
    def temp_dir(self):
        """Create a temporary directory for testing."""
        with tempfile.TemporaryDirectory() as tmpdir:
            yield Path(tmpdir)

    @pytest.fixture
    def store_with_rules(self, temp_dir):
        """Create a store with sample rules."""
        store = RejectionRuleStore(storage_dir=temp_dir)
        store.add_rule(
            pattern="SMB signing",
            reason="Not a vulnerability",
            severity="Low",
            tags=["smb"],
        )
        store.add_rule(
            pattern=r"port \d+",
            reason="Just an open port",
            pattern_type="regex",
        )
        return store

    def test_export_rules_returns_dict(self, store_with_rules):
        """Test that export_rules returns a dictionary."""
        exported = store_with_rules.export_rules()

        assert isinstance(exported, dict)
        assert "rules" in exported
        assert "version" in exported
        assert "exported_at" in exported
        assert "rule_count" in exported

    def test_export_rules_includes_all_rules(self, store_with_rules):
        """Test that export_rules includes all rules."""
        exported = store_with_rules.export_rules()

        assert exported["rule_count"] == 2
        assert len(exported["rules"]) == 2

    def test_import_rules_merge_mode(self, temp_dir, store_with_rules):
        """Test importing rules in merge mode."""
        exported = store_with_rules.export_rules()

        # Create new store with one rule
        new_store = RejectionRuleStore(storage_dir=temp_dir)
        new_store.clear_all_rules()
        new_store.add_rule(pattern="existing", reason="Existing rule")

        # Import the exported rules
        added, skipped = new_store.import_rules(exported, merge=True)

        assert added == 2
        assert skipped == 0
        assert new_store.count_rules() == 3  # 1 existing + 2 imported

    def test_import_rules_replace_mode(self, temp_dir, store_with_rules):
        """Test importing rules in replace mode."""
        exported = store_with_rules.export_rules()

        # Create new store with different rules
        new_store = RejectionRuleStore(storage_dir=temp_dir)
        new_store.clear_all_rules()
        new_store.add_rule(pattern="to be replaced", reason="Will be replaced")

        # Import the exported rules (replace mode)
        added, skipped = new_store.import_rules(exported, merge=False)

        assert added == 2
        assert new_store.count_rules() == 2  # Only imported rules

    def test_import_rules_overwrite_mode(self, temp_dir):
        """Test importing rules with overwrite."""
        # Create two stores
        store1 = RejectionRuleStore(storage_dir=temp_dir / "store1")
        store1.add_rule(
            pattern="test",
            reason="Original reason",
            rule_id="rule-001",
        )

        store2 = RejectionRuleStore(storage_dir=temp_dir / "store2")
        store2.add_rule(
            pattern="test",
            reason="Updated reason",
            rule_id="rule-001",
        )

        exported = store2.export_rules()

        # Import with overwrite
        added, skipped = store1.import_rules(exported, merge=True, overwrite=True)

        assert added == 1  # Overwritten
        rule = store1.get_rule_by_id("rule-001")
        assert rule.reason == "Updated reason"

    def test_import_rules_skip_existing(self, temp_dir):
        """Test importing rules skips existing without overwrite."""
        # Create two stores
        store1 = RejectionRuleStore(storage_dir=temp_dir / "store1")
        store1.add_rule(
            pattern="test",
            reason="Original reason",
            rule_id="rule-001",
        )

        store2 = RejectionRuleStore(storage_dir=temp_dir / "store2")
        store2.add_rule(
            pattern="test",
            reason="Updated reason",
            rule_id="rule-001",
        )

        exported = store2.export_rules()

        # Import without overwrite
        added, skipped = store1.import_rules(exported, merge=True, overwrite=False)

        assert added == 0
        assert skipped == 1
        rule = store1.get_rule_by_id("rule-001")
        assert rule.reason == "Original reason"

    def test_round_trip_preserves_data(self, temp_dir):
        """Test that export/import round trip preserves data."""
        store = RejectionRuleStore(storage_dir=temp_dir)
        store.add_rule(
            pattern="complex pattern",
            reason="Complex reason with special chars: !@#$%",
            severity="Medium",
            pattern_type="regex",
            tags=["tag1", "tag2"],
        )

        exported = store.export_rules()

        # Clear and reimport
        store.clear_all_rules()
        store.import_rules(exported)

        rules = store.get_rules()
        assert len(rules) == 1
        assert rules[0].pattern == "complex pattern"
        assert rules[0].reason == "Complex reason with special chars: !@#$%"
        assert rules[0].severity == "Medium"
        assert rules[0].pattern_type == "regex"
        assert rules[0].tags == ["tag1", "tag2"]


class TestRejectionRuleStoreSchemaValidation:
    """Tests for schema validation."""

    @pytest.fixture
    def temp_dir(self):
        """Create a temporary directory for testing."""
        with tempfile.TemporaryDirectory() as tmpdir:
            yield Path(tmpdir)

    def _write_rules_file(self, temp_dir: Path, data: dict):
        """Helper to write a rules file directly."""
        rules_file = temp_dir / "learned_rules.json"
        rules_file.write_text(json.dumps(data))

    def test_missing_required_field_raises_error(self, temp_dir):
        """Test that missing required field raises error on load."""
        data = {
            "rules": [
                {
                    "id": "rule-001",
                    # Missing pattern, reason, etc.
                }
            ]
        }
        self._write_rules_file(temp_dir, data)

        with pytest.raises(RejectionRuleSchemaError, match="Missing required fields"):
            RejectionRuleStore(storage_dir=temp_dir)

    def test_invalid_pattern_type_raises_error(self, temp_dir):
        """Test that invalid pattern_type raises error."""
        data = {
            "rules": [
                {
                    "id": "rule-001",
                    "pattern": "test",
                    "pattern_type": "invalid",
                    "reason": "Test",
                    "created_at": datetime.now().isoformat(),
                    "match_count": 0,
                    "enabled": True,
                }
            ]
        }
        self._write_rules_file(temp_dir, data)

        with pytest.raises(RejectionRuleSchemaError, match="Invalid pattern_type"):
            RejectionRuleStore(storage_dir=temp_dir)

    def test_negative_match_count_raises_error(self, temp_dir):
        """Test that negative match_count raises error."""
        data = {
            "rules": [
                {
                    "id": "rule-001",
                    "pattern": "test",
                    "pattern_type": "substring",
                    "reason": "Test",
                    "created_at": datetime.now().isoformat(),
                    "match_count": -1,
                    "enabled": True,
                }
            ]
        }
        self._write_rules_file(temp_dir, data)

        with pytest.raises(RejectionRuleSchemaError, match="non-negative integer"):
            RejectionRuleStore(storage_dir=temp_dir)

    def test_invalid_datetime_raises_error(self, temp_dir):
        """Test that invalid datetime raises error."""
        data = {
            "rules": [
                {
                    "id": "rule-001",
                    "pattern": "test",
                    "pattern_type": "substring",
                    "reason": "Test",
                    "created_at": "not a datetime",
                    "match_count": 0,
                    "enabled": True,
                }
            ]
        }
        self._write_rules_file(temp_dir, data)

        with pytest.raises(RejectionRuleSchemaError, match="valid ISO format datetime"):
            RejectionRuleStore(storage_dir=temp_dir)

    def test_invalid_json_raises_error(self, temp_dir):
        """Test that invalid JSON raises error."""
        rules_file = temp_dir / "learned_rules.json"
        rules_file.write_text("not valid json {")

        with pytest.raises(RejectionRuleError, match="Invalid JSON"):
            RejectionRuleStore(storage_dir=temp_dir)


class TestRejectionRuleStoreUtilityMethods:
    """Tests for utility methods."""

    @pytest.fixture
    def temp_dir(self):
        """Create a temporary directory for testing."""
        with tempfile.TemporaryDirectory() as tmpdir:
            yield Path(tmpdir)

    @pytest.fixture
    def store(self, temp_dir):
        """Create a RejectionRuleStore instance."""
        return RejectionRuleStore(storage_dir=temp_dir)

    def test_count_rules(self, store):
        """Test count_rules returns correct count."""
        assert store.count_rules() == 0

        store.add_rule(pattern="test1", reason="Test 1")
        assert store.count_rules() == 1

        store.add_rule(pattern="test2", reason="Test 2")
        assert store.count_rules() == 2

    def test_exists(self, store):
        """Test exists returns correct value."""
        assert store.exists() is False

        store.add_rule(pattern="test", reason="Test")
        assert store.exists() is True

    def test_get_storage_path(self, store, temp_dir):
        """Test get_storage_path returns correct path."""
        expected = Path(temp_dir) / "learned_rules.json"
        assert store.get_storage_path() == expected

    def test_reload(self, store):
        """Test reload discards in-memory changes."""
        # Create a rule
        store.add_rule(pattern="test", reason="Test")

        # Create another store and add a rule
        store2 = RejectionRuleStore(storage_dir=store.storage_dir)
        store2.add_rule(pattern="test2", reason="Test 2")

        # Reload first store
        store.reload()

        # Should see both rules now
        assert store.count_rules() == 2

    def test_clear_all_rules(self, store):
        """Test clear_all_rules removes all rules."""
        store.add_rule(pattern="test1", reason="Test 1")
        store.add_rule(pattern="test2", reason="Test 2")

        count = store.clear_all_rules()

        assert count == 2
        assert store.count_rules() == 0

    def test_update_rule(self, store):
        """Test updating an existing rule."""
        rule = store.add_rule(pattern="test", reason="Original reason")

        # Modify and update
        rule.reason = "Updated reason"
        rule.enabled = False

        result = store.update_rule(rule)

        assert result is True
        updated = store.get_rule_by_id(rule.id)
        assert updated.reason == "Updated reason"
        assert updated.enabled is False

    def test_update_nonexistent_rule(self, store):
        """Test updating a nonexistent rule returns False."""
        rule = RejectionRule(
            id="nonexistent",
            pattern="test",
            reason="Test",
        )

        result = store.update_rule(rule)

        assert result is False


class TestRejectionRuleStoreIntegration:
    """Integration tests for RejectionRuleStore."""

    @pytest.fixture
    def temp_dir(self):
        """Create a temporary directory for testing."""
        with tempfile.TemporaryDirectory() as tmpdir:
            yield Path(tmpdir)

    def test_full_workflow(self, temp_dir):
        """Test a complete workflow: create, match, export, import."""
        store = RejectionRuleStore(storage_dir=temp_dir)

        # Create rules
        store.add_rule(
            pattern="SMB signing",
            reason="SMB signing is not a vulnerability",
            severity="Low",
            tags=["smb", "false-positive"],
        )
        store.add_rule(
            pattern=r"SSL certificate.*expired",
            reason="Certificate expiry is out of scope",
            pattern_type="regex",
            severity="Medium",
        )

        # Test matching
        finding1 = {
            "title": "SMB signing enabled",
            "description": "Server has SMB signing enabled",
            "severity": "Low",
        }
        matches = store.match_finding(finding1)
        assert len(matches) == 1

        finding2 = {
            "title": "SSL certificate issue",
            "description": "SSL certificate has expired",
            "severity": "Medium",
        }
        matches = store.match_finding(finding2)
        assert len(matches) == 1

        # Export
        exported = store.export_rules()
        assert exported["rule_count"] == 2

        # Create new store and import
        store2 = RejectionRuleStore(storage_dir=temp_dir / "store2")
        added, skipped = store2.import_rules(exported)
        assert added == 2

        # Verify import worked
        matches = store2.match_finding(finding1)
        assert len(matches) == 1
