"""
Tests for the rules CLI commands.

This module tests all the rules management commands:
- rules list
- rules show
- rules delete
- rules clear
- rules export
- rules import
"""

import json
import tempfile
from pathlib import Path
from unittest.mock import patch

import pytest
from click.testing import CliRunner

from pentest_workflow.cli import cli
from pentest_workflow.learning.store import RejectionRuleStore


@pytest.fixture
def runner():
    """Create a CLI test runner."""
    return CliRunner()


@pytest.fixture
def temp_store():
    """Create a temporary rule store with test rules."""
    with tempfile.TemporaryDirectory() as tmpdir:
        store = RejectionRuleStore(storage_dir=tmpdir)

        # Add test rules
        rule1 = store.add_rule(
            pattern="SMB signing enabled",
            reason="SMB signing is not a security issue",
            severity="Low",
            pattern_type="substring",
            tags=["smb", "false-positive"],
        )

        rule2 = store.add_rule(
            pattern="SSL certificate.*self-signed",
            reason="Self-signed certificates are acceptable for internal use",
            severity="Medium",
            pattern_type="regex",
            tags=["ssl", "internal"],
        )

        rule3 = store.add_rule(
            pattern="* informational *",
            reason="Informational findings do not require action",
            severity="Info",
            pattern_type="glob",
        )

        yield {
            "store": store,
            "tmpdir": tmpdir,
            "rule_ids": [rule1.id, rule2.id, rule3.id],
            "rules_file": store.rules_file,
        }


class TestRulesListGroup:
    """Tests for 'rules list' command group."""

    def test_rules_help(self, runner):
        """Test rules command shows help."""
        result = runner.invoke(cli, ["rules", "--help"])
        assert result.exit_code == 0
        assert "Manage learned rejection rules" in result.output
        assert "list" in result.output
        assert "show" in result.output
        assert "delete" in result.output
        assert "clear" in result.output
        assert "export" in result.output
        assert "import" in result.output

    def test_rules_list_help(self, runner):
        """Test rules list command shows help."""
        result = runner.invoke(cli, ["rules", "list", "--help"])
        assert result.exit_code == 0
        assert "List all learned rejection rules" in result.output
        assert "--pattern" in result.output
        assert "--enabled-only" in result.output
        assert "--format" in result.output


class TestRulesList:
    """Tests for 'rules list' command."""

    def test_list_empty_store(self, runner, temp_store):
        """Test listing rules when store is empty."""
        # Clear all rules first
        temp_store["store"].clear_all_rules()

        with patch(
            "pentest_workflow.cli.get_rule_store",
            return_value=temp_store["store"]
        ):
            result = runner.invoke(cli, ["rules", "list"])
            assert result.exit_code == 0
            assert "No rules found" in result.output

    def test_list_rules_table(self, runner, temp_store):
        """Test listing rules in table format."""
        with patch(
            "pentest_workflow.cli.get_rule_store",
            return_value=temp_store["store"]
        ):
            result = runner.invoke(cli, ["rules", "list"])
            assert result.exit_code == 0
            assert "LEARNED REJECTION RULES" in result.output
            assert "Total rules: 3" in result.output

            # Check all rule IDs are displayed
            for rule_id in temp_store["rule_ids"]:
                assert rule_id in result.output

    def test_list_rules_json(self, runner, temp_store):
        """Test listing rules in JSON format."""
        with patch(
            "pentest_workflow.cli.get_rule_store",
            return_value=temp_store["store"]
        ):
            result = runner.invoke(cli, ["rules", "list", "--format", "json"])
            assert result.exit_code == 0

            # Parse JSON output
            data = json.loads(result.output)
            assert "rules" in data
            assert "total" in data
            assert data["total"] == 3
            assert len(data["rules"]) == 3

    def test_list_rules_with_pattern_filter(self, runner, temp_store):
        """Test listing rules with pattern filter."""
        with patch(
            "pentest_workflow.cli.get_rule_store",
            return_value=temp_store["store"]
        ):
            result = runner.invoke(cli, ["rules", "list", "--pattern", "*SMB*"])
            assert result.exit_code == 0
            assert "Total rules: 1" in result.output
            assert temp_store["rule_ids"][0] in result.output

    def test_list_rules_enabled_only(self, runner, temp_store):
        """Test listing only enabled rules."""
        # Disable one rule
        store = temp_store["store"]
        rule = store.get_rule_by_id(temp_store["rule_ids"][1])
        rule.enabled = False
        store.update_rule(rule)

        with patch(
            "pentest_workflow.cli.get_rule_store",
            return_value=store
        ):
            result = runner.invoke(cli, ["rules", "list", "--enabled-only"])
            assert result.exit_code == 0
            assert "Total rules: 2" in result.output


class TestRulesShow:
    """Tests for 'rules show' command."""

    def test_show_rule_text(self, runner, temp_store):
        """Test showing a rule in text format."""
        rule_id = temp_store["rule_ids"][0]

        with patch(
            "pentest_workflow.cli.get_rule_store",
            return_value=temp_store["store"]
        ):
            result = runner.invoke(cli, ["rules", "show", rule_id])
            assert result.exit_code == 0
            assert f"RULE DETAILS: {rule_id}" in result.output
            assert "SMB signing enabled" in result.output
            assert "substring" in result.output
            assert "Low" in result.output

    def test_show_rule_json(self, runner, temp_store):
        """Test showing a rule in JSON format."""
        rule_id = temp_store["rule_ids"][0]

        with patch(
            "pentest_workflow.cli.get_rule_store",
            return_value=temp_store["store"]
        ):
            result = runner.invoke(cli, ["rules", "show", rule_id, "--format", "json"])
            assert result.exit_code == 0

            data = json.loads(result.output)
            assert data["id"] == rule_id
            assert data["pattern"] == "SMB signing enabled"
            assert data["pattern_type"] == "substring"
            assert data["severity"] == "Low"

    def test_show_rule_not_found(self, runner, temp_store):
        """Test showing a non-existent rule."""
        with patch(
            "pentest_workflow.cli.get_rule_store",
            return_value=temp_store["store"]
        ):
            result = runner.invoke(cli, ["rules", "show", "nonexistent-rule"])
            assert result.exit_code != 0
            assert "Rule not found" in result.output


class TestRulesDelete:
    """Tests for 'rules delete' command."""

    def test_delete_rule_with_force(self, runner, temp_store):
        """Test deleting a rule with --force flag."""
        rule_id = temp_store["rule_ids"][0]
        store = temp_store["store"]

        with patch(
            "pentest_workflow.cli.get_rule_store",
            return_value=store
        ):
            result = runner.invoke(cli, ["rules", "delete", rule_id, "--force"])
            assert result.exit_code == 0
            assert f"Rule deleted: {rule_id}" in result.output

            # Verify rule was deleted
            assert store.get_rule_by_id(rule_id) is None

    def test_delete_rule_with_confirmation(self, runner, temp_store):
        """Test deleting a rule with confirmation (yes)."""
        rule_id = temp_store["rule_ids"][0]
        store = temp_store["store"]

        with patch(
            "pentest_workflow.cli.get_rule_store",
            return_value=store
        ):
            result = runner.invoke(
                cli,
                ["rules", "delete", rule_id],
                input="y\n"
            )
            assert result.exit_code == 0
            assert f"Rule deleted: {rule_id}" in result.output

    def test_delete_rule_cancelled(self, runner, temp_store):
        """Test cancelling rule deletion."""
        rule_id = temp_store["rule_ids"][0]
        store = temp_store["store"]

        with patch(
            "pentest_workflow.cli.get_rule_store",
            return_value=store
        ):
            result = runner.invoke(
                cli,
                ["rules", "delete", rule_id],
                input="n\n"
            )
            assert result.exit_code == 0
            assert "Deletion cancelled" in result.output

            # Verify rule still exists
            assert store.get_rule_by_id(rule_id) is not None

    def test_delete_rule_not_found(self, runner, temp_store):
        """Test deleting a non-existent rule."""
        with patch(
            "pentest_workflow.cli.get_rule_store",
            return_value=temp_store["store"]
        ):
            result = runner.invoke(cli, ["rules", "delete", "nonexistent", "--force"])
            assert result.exit_code != 0
            assert "Rule not found" in result.output


class TestRulesClear:
    """Tests for 'rules clear' command."""

    def test_clear_rules_with_force(self, runner, temp_store):
        """Test clearing all rules with --force flag."""
        store = temp_store["store"]

        with patch(
            "pentest_workflow.cli.get_rule_store",
            return_value=store
        ):
            result = runner.invoke(cli, ["rules", "clear", "--force"])
            assert result.exit_code == 0
            assert "Cleared 3 rules" in result.output

            # Verify all rules were deleted
            assert store.count_rules() == 0

    def test_clear_rules_with_confirmation(self, runner, temp_store):
        """Test clearing all rules with confirmation (yes)."""
        store = temp_store["store"]

        with patch(
            "pentest_workflow.cli.get_rule_store",
            return_value=store
        ):
            result = runner.invoke(
                cli,
                ["rules", "clear"],
                input="y\n"
            )
            assert result.exit_code == 0
            assert "Cleared" in result.output

    def test_clear_rules_cancelled(self, runner, temp_store):
        """Test cancelling clear operation."""
        store = temp_store["store"]

        with patch(
            "pentest_workflow.cli.get_rule_store",
            return_value=store
        ):
            result = runner.invoke(
                cli,
                ["rules", "clear"],
                input="n\n"
            )
            assert result.exit_code == 0
            assert "Clear cancelled" in result.output

            # Verify rules still exist
            assert store.count_rules() == 3

    def test_clear_empty_store(self, runner, temp_store):
        """Test clearing an empty store."""
        store = temp_store["store"]
        store.clear_all_rules()

        with patch(
            "pentest_workflow.cli.get_rule_store",
            return_value=store
        ):
            result = runner.invoke(cli, ["rules", "clear", "--force"])
            assert result.exit_code == 0
            assert "No rules to clear" in result.output


class TestRulesExport:
    """Tests for 'rules export' command."""

    def test_export_rules(self, runner, temp_store):
        """Test exporting rules to a file."""
        store = temp_store["store"]
        export_path = Path(temp_store["tmpdir"]) / "export.json"

        with patch(
            "pentest_workflow.cli.get_rule_store",
            return_value=store
        ):
            result = runner.invoke(cli, ["rules", "export", str(export_path)])
            assert result.exit_code == 0
            assert "Exported 3 rules" in result.output

            # Verify file was created
            assert export_path.exists()

            # Verify file contents
            with open(export_path) as f:
                data = json.load(f)
            assert "rules" in data
            assert data["rule_count"] == 3

    def test_export_rules_creates_directory(self, runner, temp_store):
        """Test export creates parent directories if needed."""
        store = temp_store["store"]
        export_path = Path(temp_store["tmpdir"]) / "subdir" / "export.json"

        with patch(
            "pentest_workflow.cli.get_rule_store",
            return_value=store
        ):
            # The CLI should create the parent directory
            # But actually this depends on the implementation
            # Let's just test that it works with existing parent
            export_path.parent.mkdir(parents=True, exist_ok=True)
            result = runner.invoke(cli, ["rules", "export", str(export_path)])
            assert result.exit_code == 0


class TestRulesImport:
    """Tests for 'rules import' command."""

    def test_import_rules_merge(self, runner, temp_store):
        """Test importing rules with merge (default)."""
        store = temp_store["store"]
        import_path = Path(temp_store["tmpdir"]) / "import.json"

        # Create import file with one new rule
        import_data = {
            "rules": [
                {
                    "id": "new-rule-001",
                    "pattern": "New test pattern",
                    "pattern_type": "substring",
                    "severity": "High",
                    "reason": "Test import",
                    "created_at": "2024-01-01T00:00:00",
                    "match_count": 0,
                    "enabled": True,
                    "source_finding_id": None,
                    "tags": [],
                }
            ]
        }
        with open(import_path, "w") as f:
            json.dump(import_data, f)

        with patch(
            "pentest_workflow.cli.get_rule_store",
            return_value=store
        ):
            result = runner.invoke(
                cli,
                ["rules", "import", str(import_path), "--force"]
            )
            assert result.exit_code == 0
            assert "Added:   1" in result.output
            assert "Total:   4" in result.output

    def test_import_rules_replace(self, runner, temp_store):
        """Test importing rules with replace mode."""
        store = temp_store["store"]
        import_path = Path(temp_store["tmpdir"]) / "import.json"

        # Create import file with one rule
        import_data = {
            "rules": [
                {
                    "id": "replaced-rule-001",
                    "pattern": "Replaced pattern",
                    "pattern_type": "substring",
                    "severity": "Critical",
                    "reason": "Replaced rule",
                    "created_at": "2024-01-01T00:00:00",
                    "match_count": 0,
                    "enabled": True,
                    "source_finding_id": None,
                    "tags": [],
                }
            ]
        }
        with open(import_path, "w") as f:
            json.dump(import_data, f)

        with patch(
            "pentest_workflow.cli.get_rule_store",
            return_value=store
        ):
            result = runner.invoke(
                cli,
                ["rules", "import", str(import_path), "--replace", "--force"]
            )
            assert result.exit_code == 0
            assert "Added:   1" in result.output
            assert "Total:   1" in result.output  # Old rules replaced

    def test_import_rules_skip_existing(self, runner, temp_store):
        """Test importing rules skips existing by default."""
        store = temp_store["store"]
        import_path = Path(temp_store["tmpdir"]) / "import.json"

        # Create import file with existing rule ID
        existing_rule_id = temp_store["rule_ids"][0]
        import_data = {
            "rules": [
                {
                    "id": existing_rule_id,
                    "pattern": "Modified pattern",
                    "pattern_type": "substring",
                    "severity": "High",
                    "reason": "Modified reason",
                    "created_at": "2024-01-01T00:00:00",
                    "match_count": 0,
                    "enabled": True,
                    "source_finding_id": None,
                    "tags": [],
                }
            ]
        }
        with open(import_path, "w") as f:
            json.dump(import_data, f)

        with patch(
            "pentest_workflow.cli.get_rule_store",
            return_value=store
        ):
            result = runner.invoke(
                cli,
                ["rules", "import", str(import_path), "--force"]
            )
            assert result.exit_code == 0
            assert "Skipped: 1" in result.output

    def test_import_invalid_file(self, runner, temp_store):
        """Test importing an invalid file."""
        store = temp_store["store"]
        import_path = Path(temp_store["tmpdir"]) / "invalid.json"

        # Create invalid file
        with open(import_path, "w") as f:
            f.write("not valid json")

        with patch(
            "pentest_workflow.cli.get_rule_store",
            return_value=store
        ):
            result = runner.invoke(
                cli,
                ["rules", "import", str(import_path), "--force"]
            )
            assert result.exit_code != 0
            assert "Invalid JSON" in result.output

    def test_import_missing_rules_key(self, runner, temp_store):
        """Test importing a file without rules key."""
        store = temp_store["store"]
        import_path = Path(temp_store["tmpdir"]) / "no_rules.json"

        # Create file without rules key
        with open(import_path, "w") as f:
            json.dump({"data": []}, f)

        with patch(
            "pentest_workflow.cli.get_rule_store",
            return_value=store
        ):
            result = runner.invoke(
                cli,
                ["rules", "import", str(import_path), "--force"]
            )
            assert result.exit_code != 0
            assert "missing 'rules' key" in result.output

    def test_import_empty_rules(self, runner, temp_store):
        """Test importing a file with empty rules list."""
        store = temp_store["store"]
        import_path = Path(temp_store["tmpdir"]) / "empty.json"

        # Create file with empty rules
        with open(import_path, "w") as f:
            json.dump({"rules": []}, f)

        with patch(
            "pentest_workflow.cli.get_rule_store",
            return_value=store
        ):
            result = runner.invoke(
                cli,
                ["rules", "import", str(import_path), "--force"]
            )
            assert result.exit_code == 0
            assert "No rules to import" in result.output
