"""
Comprehensive tests for EngagementStore.

This module tests the EngagementStore class including:
- Loading and saving engagement context
- Atomic write operations
- Schema validation
- Error handling for missing files
"""

import json
import os
import tempfile
from datetime import datetime
from pathlib import Path
from unittest.mock import patch, MagicMock

import pytest

from pentest_workflow.engagement_context import (
    Configuration,
    EngagementContext,
    Phase,
)
from pentest_workflow.engagement_store import (
    EngagementStore,
    EngagementStoreError,
    EngagementStoreSchemaError,
)


class TestEngagementStoreInstantiation:
    """Tests for EngagementStore instantiation."""

    def test_default_instantiation(self):
        """Test that EngagementStore instantiates correctly."""
        store = EngagementStore()
        assert store.CONTEXT_FILENAME == ".engagement_context.json"

    def test_context_filename_constant(self):
        """Test that the context filename is correct."""
        assert EngagementStore.CONTEXT_FILENAME == ".engagement_context.json"


class TestEngagementStoreSave:
    """Tests for saving engagement context."""

    @pytest.fixture
    def temp_dir(self):
        """Create a temporary directory for testing."""
        with tempfile.TemporaryDirectory() as tmpdir:
            yield Path(tmpdir)

    @pytest.fixture
    def store(self):
        """Create an EngagementStore instance."""
        return EngagementStore()

    @pytest.fixture
    def sample_context(self):
        """Create a sample EngagementContext for testing."""
        context = EngagementContext(
            current_phase=Phase.ENUMERATION,
            current_task="TASK-001",
            progress="3/10 tasks completed",
            configuration=Configuration(name="Test Engagement"),
            metadata={"project": "test"},
        )
        context.add_finding({"id": "FIND-001", "title": "Test Finding"})
        context.add_task({"id": "TASK-001", "type": "port_scan"})
        context.add_host("192.168.1.1")
        return context

    def test_save_creates_file(self, store, temp_dir, sample_context):
        """Test that save creates the context file."""
        result_path = store.save(sample_context, temp_dir)

        expected_path = temp_dir / ".engagement_context.json"
        assert result_path == expected_path
        assert expected_path.exists()

    def test_save_creates_directory_if_not_exists(self, store, sample_context):
        """Test that save creates the engagement directory if it doesn't exist."""
        with tempfile.TemporaryDirectory() as tmpdir:
            engagement_path = Path(tmpdir) / "new_engagement"
            assert not engagement_path.exists()

            store.save(sample_context, engagement_path)

            assert engagement_path.exists()
            assert (engagement_path / ".engagement_context.json").exists()

    def test_save_creates_valid_json(self, store, temp_dir, sample_context):
        """Test that save creates valid JSON file."""
        store.save(sample_context, temp_dir)

        context_path = temp_dir / ".engagement_context.json"
        with open(context_path, "r", encoding="utf-8") as f:
            data = json.load(f)

        assert isinstance(data, dict)
        assert "current_phase" in data
        assert "configuration" in data

    def test_save_contains_all_fields(self, store, temp_dir, sample_context):
        """Test that saved JSON contains all required fields."""
        store.save(sample_context, temp_dir)

        context_path = temp_dir / ".engagement_context.json"
        with open(context_path, "r", encoding="utf-8") as f:
            data = json.load(f)

        required_fields = {
            "current_phase",
            "current_task",
            "progress",
            "findings",
            "tasks",
            "hosts",
            "configuration",
            "created_at",
            "updated_at",
            "metadata",
        }

        for field in required_fields:
            assert field in data, f"Missing field: {field}"

    def test_save_preserves_data(self, store, temp_dir, sample_context):
        """Test that save preserves all context data."""
        store.save(sample_context, temp_dir)

        context_path = temp_dir / ".engagement_context.json"
        with open(context_path, "r", encoding="utf-8") as f:
            data = json.load(f)

        assert data["current_phase"] == "enumeration"
        assert data["current_task"] == "TASK-001"
        assert data["progress"] == "3/10 tasks completed"
        assert len(data["findings"]) == 1
        assert data["findings"][0]["id"] == "FIND-001"
        assert len(data["tasks"]) == 1
        assert data["tasks"][0]["id"] == "TASK-001"
        assert "192.168.1.1" in data["hosts"]
        assert data["configuration"]["name"] == "Test Engagement"
        assert data["metadata"]["project"] == "test"

    def test_atomic_write_no_partial_file_on_error(self, store, temp_dir):
        """Test that atomic write doesn't leave partial files on error."""
        context = EngagementContext()

        # Mock os.replace to fail
        with patch("pentest_workflow.engagement_store.os.replace") as mock_replace:
            mock_replace.side_effect = OSError("Mock error")

            with pytest.raises(EngagementStoreError):
                store.save(context, temp_dir)

        # Verify no context file exists (atomic write should not have committed)
        context_path = temp_dir / ".engagement_context.json"
        assert not context_path.exists()

    def test_atomic_write_uses_temp_file(self, store, temp_dir, sample_context):
        """Test that save uses temp file during atomic write."""
        files_before = list(temp_dir.iterdir())

        store.save(sample_context, temp_dir)

        files_after = list(temp_dir.iterdir())

        # Only the context file should exist after save (temp file cleaned up)
        assert len(files_after) == len(files_before) + 1
        assert (temp_dir / ".engagement_context.json") in files_after

    def test_save_overwrites_existing_file(self, store, temp_dir):
        """Test that save overwrites an existing context file."""
        context1 = EngagementContext(
            current_phase=Phase.RECONNAISSANCE,
            progress="First save",
        )
        store.save(context1, temp_dir)

        context2 = EngagementContext(
            current_phase=Phase.ENUMERATION,
            progress="Second save",
        )
        store.save(context2, temp_dir)

        # Load and verify it has the second context's data
        loaded = store.load(temp_dir)
        assert loaded.current_phase == Phase.ENUMERATION
        assert loaded.progress == "Second save"


class TestEngagementStoreLoad:
    """Tests for loading engagement context."""

    @pytest.fixture
    def temp_dir(self):
        """Create a temporary directory for testing."""
        with tempfile.TemporaryDirectory() as tmpdir:
            yield Path(tmpdir)

    @pytest.fixture
    def store(self):
        """Create an EngagementStore instance."""
        return EngagementStore()

    @pytest.fixture
    def sample_context(self):
        """Create a sample EngagementContext for testing."""
        context = EngagementContext(
            current_phase=Phase.ENUMERATION,
            current_task="TASK-001",
            progress="3/10 tasks completed",
            configuration=Configuration(name="Test Engagement"),
            metadata={"project": "test"},
        )
        context.add_finding({"id": "FIND-001", "title": "Test Finding"})
        context.add_task({"id": "TASK-001", "type": "port_scan"})
        context.add_host("192.168.1.1")
        context.add_host("192.168.1.2")
        return context

    def test_load_returns_none_for_nonexistent_file(self, store, temp_dir):
        """Test that load returns None when file doesn't exist."""
        result = store.load(temp_dir)
        assert result is None

    def test_load_returns_none_for_nonexistent_directory(self, store):
        """Test that load returns None when directory doesn't exist."""
        with tempfile.TemporaryDirectory() as tmpdir:
            nonexistent = Path(tmpdir) / "nonexistent"
            result = store.load(nonexistent)
            assert result is None

    def test_load_returns_engagement_context(self, store, temp_dir, sample_context):
        """Test that load returns an EngagementContext instance."""
        store.save(sample_context, temp_dir)

        loaded = store.load(temp_dir)

        assert isinstance(loaded, EngagementContext)

    def test_load_preserves_all_data(self, store, temp_dir, sample_context):
        """Test that load preserves all context data."""
        store.save(sample_context, temp_dir)

        loaded = store.load(temp_dir)

        assert loaded.current_phase == sample_context.current_phase
        assert loaded.current_task == sample_context.current_task
        assert loaded.progress == sample_context.progress
        assert len(loaded.findings) == len(sample_context.findings)
        assert len(loaded.tasks) == len(sample_context.tasks)
        assert loaded.hosts == sample_context.hosts
        assert loaded.configuration.name == sample_context.configuration.name
        assert loaded.metadata == sample_context.metadata

    def test_load_preserves_datetime(self, store, temp_dir, sample_context):
        """Test that load preserves datetime fields."""
        store.save(sample_context, temp_dir)

        loaded = store.load(temp_dir)

        assert isinstance(loaded.created_at, datetime)
        assert isinstance(loaded.updated_at, datetime)

    def test_load_invalid_json_raises_error(self, store, temp_dir):
        """Test that loading invalid JSON raises EngagementStoreError."""
        context_path = temp_dir / ".engagement_context.json"
        context_path.write_text("not valid json {")

        with pytest.raises(EngagementStoreError, match="Invalid JSON"):
            store.load(temp_dir)

    def test_load_missing_required_field_raises_error(self, store, temp_dir):
        """Test that loading JSON with missing required field raises schema error."""
        context_path = temp_dir / ".engagement_context.json"
        incomplete_data = {
            "current_phase": "reconnaissance",
            # Missing most required fields
        }
        context_path.write_text(json.dumps(incomplete_data))

        with pytest.raises(EngagementStoreSchemaError, match="Missing required fields"):
            store.load(temp_dir)


class TestEngagementStoreSchemaValidation:
    """Tests for schema validation."""

    @pytest.fixture
    def temp_dir(self):
        """Create a temporary directory for testing."""
        with tempfile.TemporaryDirectory() as tmpdir:
            yield Path(tmpdir)

    @pytest.fixture
    def store(self):
        """Create an EngagementStore instance."""
        return EngagementStore()

    def _write_context_file(self, path: Path, data: dict):
        """Helper to write a context file."""
        context_path = path / ".engagement_context.json"
        context_path.write_text(json.dumps(data))

    def test_invalid_phase_raises_error(self, store, temp_dir):
        """Test that invalid phase value raises schema error."""
        data = {
            "current_phase": "invalid_phase",
            "current_task": None,
            "progress": "",
            "findings": [],
            "tasks": [],
            "hosts": [],
            "configuration": {},
            "created_at": datetime.now().isoformat(),
            "updated_at": datetime.now().isoformat(),
            "metadata": {},
        }
        self._write_context_file(temp_dir, data)

        with pytest.raises(EngagementStoreSchemaError, match="Invalid current_phase"):
            store.load(temp_dir)

    def test_findings_not_list_raises_error(self, store, temp_dir):
        """Test that findings not being a list raises schema error."""
        data = {
            "current_phase": "reconnaissance",
            "current_task": None,
            "progress": "",
            "findings": "not a list",
            "tasks": [],
            "hosts": [],
            "configuration": {},
            "created_at": datetime.now().isoformat(),
            "updated_at": datetime.now().isoformat(),
            "metadata": {},
        }
        self._write_context_file(temp_dir, data)

        with pytest.raises(EngagementStoreSchemaError, match="must be a list"):
            store.load(temp_dir)

    def test_tasks_not_list_raises_error(self, store, temp_dir):
        """Test that tasks not being a list raises schema error."""
        data = {
            "current_phase": "reconnaissance",
            "current_task": None,
            "progress": "",
            "findings": [],
            "tasks": "not a list",
            "hosts": [],
            "configuration": {},
            "created_at": datetime.now().isoformat(),
            "updated_at": datetime.now().isoformat(),
            "metadata": {},
        }
        self._write_context_file(temp_dir, data)

        with pytest.raises(EngagementStoreSchemaError, match="must be a list"):
            store.load(temp_dir)

    def test_hosts_not_list_raises_error(self, store, temp_dir):
        """Test that hosts not being a list raises schema error."""
        data = {
            "current_phase": "reconnaissance",
            "current_task": None,
            "progress": "",
            "findings": [],
            "tasks": [],
            "hosts": "not a list",
            "configuration": {},
            "created_at": datetime.now().isoformat(),
            "updated_at": datetime.now().isoformat(),
            "metadata": {},
        }
        self._write_context_file(temp_dir, data)

        with pytest.raises(EngagementStoreSchemaError, match="must be a list"):
            store.load(temp_dir)

    def test_configuration_not_dict_raises_error(self, store, temp_dir):
        """Test that configuration not being a dict raises schema error."""
        data = {
            "current_phase": "reconnaissance",
            "current_task": None,
            "progress": "",
            "findings": [],
            "tasks": [],
            "hosts": [],
            "configuration": "not a dict",
            "created_at": datetime.now().isoformat(),
            "updated_at": datetime.now().isoformat(),
            "metadata": {},
        }
        self._write_context_file(temp_dir, data)

        with pytest.raises(EngagementStoreSchemaError, match="must be a dict"):
            store.load(temp_dir)

    def test_metadata_not_dict_raises_error(self, store, temp_dir):
        """Test that metadata not being a dict raises schema error."""
        data = {
            "current_phase": "reconnaissance",
            "current_task": None,
            "progress": "",
            "findings": [],
            "tasks": [],
            "hosts": [],
            "configuration": {},
            "created_at": datetime.now().isoformat(),
            "updated_at": datetime.now().isoformat(),
            "metadata": "not a dict",
        }
        self._write_context_file(temp_dir, data)

        with pytest.raises(EngagementStoreSchemaError, match="must be a dict"):
            store.load(temp_dir)

    def test_progress_not_string_raises_error(self, store, temp_dir):
        """Test that progress not being a string raises schema error."""
        data = {
            "current_phase": "reconnaissance",
            "current_task": None,
            "progress": 123,
            "findings": [],
            "tasks": [],
            "hosts": [],
            "configuration": {},
            "created_at": datetime.now().isoformat(),
            "updated_at": datetime.now().isoformat(),
            "metadata": {},
        }
        self._write_context_file(temp_dir, data)

        with pytest.raises(EngagementStoreSchemaError, match="must be a string"):
            store.load(temp_dir)


class TestEngagementStoreExists:
    """Tests for exists method."""

    @pytest.fixture
    def temp_dir(self):
        """Create a temporary directory for testing."""
        with tempfile.TemporaryDirectory() as tmpdir:
            yield Path(tmpdir)

    @pytest.fixture
    def store(self):
        """Create an EngagementStore instance."""
        return EngagementStore()

    def test_exists_returns_false_for_nonexistent_file(self, store, temp_dir):
        """Test that exists returns False when file doesn't exist."""
        assert store.exists(temp_dir) is False

    def test_exists_returns_true_for_existing_file(self, store, temp_dir):
        """Test that exists returns True when file exists."""
        context = EngagementContext()
        store.save(context, temp_dir)

        assert store.exists(temp_dir) is True

    def test_exists_returns_false_for_nonexistent_directory(self, store):
        """Test that exists returns False when directory doesn't exist."""
        with tempfile.TemporaryDirectory() as tmpdir:
            nonexistent = Path(tmpdir) / "nonexistent"
            assert store.exists(nonexistent) is False


class TestEngagementStoreDelete:
    """Tests for delete method."""

    @pytest.fixture
    def temp_dir(self):
        """Create a temporary directory for testing."""
        with tempfile.TemporaryDirectory() as tmpdir:
            yield Path(tmpdir)

    @pytest.fixture
    def store(self):
        """Create an EngagementStore instance."""
        return EngagementStore()

    def test_delete_removes_existing_file(self, store, temp_dir):
        """Test that delete removes an existing context file."""
        context = EngagementContext()
        store.save(context, temp_dir)
        assert store.exists(temp_dir)

        result = store.delete(temp_dir)

        assert result is True
        assert not store.exists(temp_dir)

    def test_delete_returns_false_for_nonexistent_file(self, store, temp_dir):
        """Test that delete returns False when file doesn't exist."""
        result = store.delete(temp_dir)
        assert result is False


class TestEngagementStoreRoundTrip:
    """Tests for save/load round trips."""

    @pytest.fixture
    def temp_dir(self):
        """Create a temporary directory for testing."""
        with tempfile.TemporaryDirectory() as tmpdir:
            yield Path(tmpdir)

    @pytest.fixture
    def store(self):
        """Create an EngagementStore instance."""
        return EngagementStore()

    def test_round_trip_default_context(self, store, temp_dir):
        """Test round trip with default context."""
        original = EngagementContext()

        store.save(original, temp_dir)
        loaded = store.load(temp_dir)

        assert loaded.current_phase == original.current_phase
        assert loaded.current_task == original.current_task
        assert loaded.progress == original.progress
        assert loaded.findings == original.findings
        assert loaded.tasks == original.tasks
        assert loaded.hosts == original.hosts

    def test_round_trip_all_phases(self, store, temp_dir):
        """Test round trip with all phase values."""
        for phase in Phase:
            original = EngagementContext(current_phase=phase)
            store.save(original, temp_dir)
            loaded = store.load(temp_dir)
            assert loaded.current_phase == phase

    def test_round_trip_with_complex_data(self, store, temp_dir):
        """Test round trip with complex nested data."""
        original = EngagementContext(
            current_phase=Phase.EXPLOITATION,
            current_task="TASK-005",
            progress="5/10 tasks completed",
            configuration=Configuration(
                name="Complex Engagement",
                output_dir="/tmp/output",
                evidence_dir="/tmp/evidence",
                max_concurrent_tasks=10,
                timeout_seconds=7200,
                auto_validate_findings=False,
                verbose=True,
                custom_settings={"key1": "value1", "key2": [1, 2, 3]},
            ),
            metadata={
                "project": "test",
                "version": "1.0",
                "tags": ["security", "pentest"],
            },
        )

        # Add complex findings
        original.add_finding({
            "id": "FIND-001",
            "title": "SQL Injection",
            "severity": "high",
            "description": "SQL injection found in login form",
            "evidence": ["screenshot1.png", "request.txt"],
        })

        # Add complex tasks
        original.add_task({
            "id": "TASK-001",
            "type": "port_scan",
            "status": "completed",
            "results": {
                "open_ports": [22, 80, 443],
                "host": "192.168.1.1",
            },
        })

        # Add hosts
        original.add_host("192.168.1.1")
        original.add_host("192.168.1.2")
        original.add_host("10.0.0.1")

        store.save(original, temp_dir)
        loaded = store.load(temp_dir)

        # Verify all complex data
        assert loaded.current_phase == Phase.EXPLOITATION
        assert loaded.current_task == "TASK-005"
        assert loaded.progress == "5/10 tasks completed"
        assert loaded.configuration.name == "Complex Engagement"
        assert loaded.configuration.max_concurrent_tasks == 10
        assert loaded.configuration.custom_settings["key2"] == [1, 2, 3]
        assert len(loaded.findings) == 1
        assert loaded.findings[0]["severity"] == "high"
        assert len(loaded.tasks) == 1
        assert loaded.tasks[0]["results"]["open_ports"] == [22, 80, 443]
        assert set(loaded.hosts) == {"192.168.1.1", "192.168.1.2", "10.0.0.1"}
        assert loaded.metadata["tags"] == ["security", "pentest"]


class TestEngagementStorePathTypes:
    """Tests for different path types (str vs Path)."""

    @pytest.fixture
    def temp_dir(self):
        """Create a temporary directory for testing."""
        with tempfile.TemporaryDirectory() as tmpdir:
            yield tmpdir  # Return as string

    @pytest.fixture
    def store(self):
        """Create an EngagementStore instance."""
        return EngagementStore()

    def test_save_with_string_path(self, store, temp_dir):
        """Test that save works with string paths."""
        context = EngagementContext()
        result = store.save(context, temp_dir)  # temp_dir is a string
        assert result.exists()

    def test_load_with_string_path(self, store, temp_dir):
        """Test that load works with string paths."""
        context = EngagementContext()
        store.save(context, temp_dir)
        loaded = store.load(temp_dir)  # temp_dir is a string
        assert loaded is not None

    def test_save_with_path_object(self, store, temp_dir):
        """Test that save works with Path objects."""
        context = EngagementContext()
        result = store.save(context, Path(temp_dir))
        assert result.exists()

    def test_load_with_path_object(self, store, temp_dir):
        """Test that load works with Path objects."""
        context = EngagementContext()
        store.save(context, Path(temp_dir))
        loaded = store.load(Path(temp_dir))
        assert loaded is not None


class TestEngagementStoreErrorHandling:
    """Tests for error handling."""

    @pytest.fixture
    def temp_dir(self):
        """Create a temporary directory for testing."""
        with tempfile.TemporaryDirectory() as tmpdir:
            yield Path(tmpdir)

    @pytest.fixture
    def store(self):
        """Create an EngagementStore instance."""
        return EngagementStore()

    def test_save_with_readonly_directory_raises_error(self, store):
        """Test that saving to a read-only directory raises an error."""
        with tempfile.TemporaryDirectory() as tmpdir:
            readonly_path = Path(tmpdir) / "readonly"
            readonly_path.mkdir()
            os.chmod(readonly_path, 0o444)

            try:
                context = EngagementContext()
                with pytest.raises(EngagementStoreError):
                    store.save(context, readonly_path)
            finally:
                # Restore permissions for cleanup
                os.chmod(readonly_path, 0o755)

    def test_load_with_unreadable_file_raises_error(self, store, temp_dir):
        """Test that loading an unreadable file raises an error."""
        context_path = temp_dir / ".engagement_context.json"
        context_path.write_text("{}")
        os.chmod(context_path, 0o000)

        try:
            with pytest.raises(EngagementStoreError):
                store.load(temp_dir)
        finally:
            # Restore permissions for cleanup
            os.chmod(context_path, 0o644)
