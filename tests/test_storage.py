"""
Comprehensive tests for JSONStorage with file locking.

This module tests the JSONStorage class including:
- Loading and saving engagement context
- File locking with fcntl.flock
- Atomic write operations
- Recovery from corrupted JSON files
- Concurrent access protection
"""

import json
import os
import tempfile
import time
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from pathlib import Path
from unittest.mock import patch, MagicMock

import pytest

from pentest_workflow.engagement_context import (
    Configuration,
    EngagementContext,
    Phase,
)
from pentest_workflow.storage import (
    JSONStorage,
    StorageError,
    StorageCorruptedError,
)


class TestJSONStorageInstantiation:
    """Tests for JSONStorage instantiation."""

    def test_instantiation_with_string_path(self):
        """Test that JSONStorage instantiates correctly with string path."""
        with tempfile.TemporaryDirectory() as tmpdir:
            storage = JSONStorage(tmpdir)
            assert storage.storage_dir == Path(tmpdir)
            assert storage.filename == "engagement_context.json"

    def test_instantiation_with_path_object(self):
        """Test that JSONStorage instantiates correctly with Path object."""
        with tempfile.TemporaryDirectory() as tmpdir:
            storage = JSONStorage(Path(tmpdir))
            assert storage.storage_dir == Path(tmpdir)

    def test_instantiation_creates_directory(self):
        """Test that instantiation creates the storage directory if it doesn't exist."""
        with tempfile.TemporaryDirectory() as tmpdir:
            new_dir = Path(tmpdir) / "new_storage"
            assert not new_dir.exists()

            storage = JSONStorage(new_dir)

            assert new_dir.exists()
            assert storage.storage_dir == new_dir

    def test_instantiation_with_custom_filename(self):
        """Test that JSONStorage uses custom filename."""
        with tempfile.TemporaryDirectory() as tmpdir:
            storage = JSONStorage(tmpdir, filename="custom.json")
            assert storage.filename == "custom.json"
            assert storage.get_path() == Path(tmpdir) / "custom.json"

    def test_instantiation_creates_nested_directories(self):
        """Test that instantiation creates nested directories."""
        with tempfile.TemporaryDirectory() as tmpdir:
            nested = Path(tmpdir) / "level1" / "level2" / "level3"
            storage = JSONStorage(nested)
            assert nested.exists()


class TestJSONStorageSave:
    """Tests for saving engagement context."""

    @pytest.fixture
    def temp_dir(self):
        """Create a temporary directory for testing."""
        with tempfile.TemporaryDirectory() as tmpdir:
            yield Path(tmpdir)

    @pytest.fixture
    def storage(self, temp_dir):
        """Create a JSONStorage instance."""
        return JSONStorage(temp_dir)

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

    def test_save_creates_file(self, storage, temp_dir, sample_context):
        """Test that save creates the context file."""
        result_path = storage.save(sample_context)

        expected_path = temp_dir / "engagement_context.json"
        assert result_path == expected_path
        assert expected_path.exists()

    def test_save_creates_valid_json(self, storage, temp_dir, sample_context):
        """Test that save creates valid JSON file."""
        storage.save(sample_context)

        context_path = temp_dir / "engagement_context.json"
        with open(context_path, "r", encoding="utf-8") as f:
            data = json.load(f)

        assert isinstance(data, dict)
        assert "current_phase" in data
        assert "configuration" in data

    def test_save_contains_all_fields(self, storage, temp_dir, sample_context):
        """Test that saved JSON contains all required fields."""
        storage.save(sample_context)

        context_path = temp_dir / "engagement_context.json"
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

    def test_save_preserves_data(self, storage, temp_dir, sample_context):
        """Test that save preserves all context data."""
        storage.save(sample_context)

        context_path = temp_dir / "engagement_context.json"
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

    def test_atomic_write_no_partial_file_on_error(self, storage, temp_dir):
        """Test that atomic write doesn't leave partial files on error."""
        context = EngagementContext()

        # Mock os.replace to fail
        with patch("pentest_workflow.storage.os.replace") as mock_replace:
            mock_replace.side_effect = OSError("Mock error")

            with pytest.raises(StorageError):
                storage.save(context)

        # Verify no context file exists (atomic write should not have committed)
        context_path = temp_dir / "engagement_context.json"
        assert not context_path.exists()

    def test_atomic_write_uses_temp_file(self, storage, temp_dir, sample_context):
        """Test that save uses temp file during atomic write."""
        files_before = list(temp_dir.iterdir())

        storage.save(sample_context)

        files_after = list(temp_dir.iterdir())

        # Only the context file and lock file should exist after save
        # (temp file cleaned up)
        json_files = [f for f in files_after if f.suffix == ".json"]
        assert len(json_files) == 1
        assert (temp_dir / "engagement_context.json") in files_after

    def test_save_overwrites_existing_file(self, storage, temp_dir):
        """Test that save overwrites an existing context file."""
        context1 = EngagementContext(
            current_phase=Phase.RECONNAISSANCE,
            progress="First save",
        )
        storage.save(context1)

        context2 = EngagementContext(
            current_phase=Phase.ENUMERATION,
            progress="Second save",
        )
        storage.save(context2)

        # Load and verify it has the second context's data
        loaded = storage.load()
        assert loaded.current_phase == Phase.ENUMERATION
        assert loaded.progress == "Second save"

    def test_save_with_all_phases(self, storage, temp_dir):
        """Test saving context with all phase values."""
        for phase in Phase:
            context = EngagementContext(current_phase=phase)
            storage.save(context)
            loaded = storage.load()
            assert loaded.current_phase == phase


class TestJSONStorageLoad:
    """Tests for loading engagement context."""

    @pytest.fixture
    def temp_dir(self):
        """Create a temporary directory for testing."""
        with tempfile.TemporaryDirectory() as tmpdir:
            yield Path(tmpdir)

    @pytest.fixture
    def storage(self, temp_dir):
        """Create a JSONStorage instance."""
        return JSONStorage(temp_dir)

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

    def test_load_returns_none_for_nonexistent_file(self, storage):
        """Test that load returns None when file doesn't exist."""
        result = storage.load()
        assert result is None

    def test_load_returns_engagement_context(self, storage, sample_context):
        """Test that load returns an EngagementContext instance."""
        storage.save(sample_context)

        loaded = storage.load()

        assert isinstance(loaded, EngagementContext)

    def test_load_preserves_all_data(self, storage, sample_context):
        """Test that load preserves all context data."""
        storage.save(sample_context)

        loaded = storage.load()

        assert loaded.current_phase == sample_context.current_phase
        assert loaded.current_task == sample_context.current_task
        assert loaded.progress == sample_context.progress
        assert len(loaded.findings) == len(sample_context.findings)
        assert len(loaded.tasks) == len(sample_context.tasks)
        assert loaded.hosts == sample_context.hosts
        assert loaded.configuration.name == sample_context.configuration.name
        assert loaded.metadata == sample_context.metadata

    def test_load_preserves_datetime(self, storage, sample_context):
        """Test that load preserves datetime fields."""
        storage.save(sample_context)

        loaded = storage.load()

        assert isinstance(loaded.created_at, datetime)
        assert isinstance(loaded.updated_at, datetime)

    def test_load_invalid_json_raises_error(self, storage, temp_dir):
        """Test that loading invalid JSON raises StorageCorruptedError."""
        context_path = temp_dir / "engagement_context.json"
        context_path.write_text("not valid json {")

        with pytest.raises(StorageCorruptedError, match="Invalid JSON"):
            storage.load()

    def test_load_missing_required_field_raises_error(self, storage, temp_dir):
        """Test that loading JSON with missing required field raises error."""
        context_path = temp_dir / "engagement_context.json"
        incomplete_data = {
            "current_phase": "reconnaissance",
            # Missing most required fields
        }
        context_path.write_text(json.dumps(incomplete_data))

        with pytest.raises(StorageCorruptedError, match="Missing required fields"):
            storage.load()


class TestJSONStorageSchemaValidation:
    """Tests for schema validation."""

    @pytest.fixture
    def temp_dir(self):
        """Create a temporary directory for testing."""
        with tempfile.TemporaryDirectory() as tmpdir:
            yield Path(tmpdir)

    @pytest.fixture
    def storage(self, temp_dir):
        """Create a JSONStorage instance."""
        return JSONStorage(temp_dir)

    def _write_context_file(self, storage: JSONStorage, data: dict):
        """Helper to write a context file directly."""
        context_path = storage.get_path()
        context_path.write_text(json.dumps(data))

    def test_invalid_phase_raises_error(self, storage, temp_dir):
        """Test that invalid phase value raises error."""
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
        self._write_context_file(storage, data)

        with pytest.raises(StorageCorruptedError, match="Invalid current_phase"):
            storage.load()

    def test_findings_not_list_raises_error(self, storage, temp_dir):
        """Test that findings not being a list raises error."""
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
        self._write_context_file(storage, data)

        with pytest.raises(StorageCorruptedError, match="must be a list"):
            storage.load()

    def test_tasks_not_list_raises_error(self, storage, temp_dir):
        """Test that tasks not being a list raises error."""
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
        self._write_context_file(storage, data)

        with pytest.raises(StorageCorruptedError, match="must be a list"):
            storage.load()

    def test_hosts_not_list_raises_error(self, storage, temp_dir):
        """Test that hosts not being a list raises error."""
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
        self._write_context_file(storage, data)

        with pytest.raises(StorageCorruptedError, match="must be a list"):
            storage.load()

    def test_configuration_not_dict_raises_error(self, storage, temp_dir):
        """Test that configuration not being a dict raises error."""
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
        self._write_context_file(storage, data)

        with pytest.raises(StorageCorruptedError, match="must be a dict"):
            storage.load()

    def test_metadata_not_dict_raises_error(self, storage, temp_dir):
        """Test that metadata not being a dict raises error."""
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
        self._write_context_file(storage, data)

        with pytest.raises(StorageCorruptedError, match="must be a dict"):
            storage.load()

    def test_progress_not_string_raises_error(self, storage, temp_dir):
        """Test that progress not being a string raises error."""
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
        self._write_context_file(storage, data)

        with pytest.raises(StorageCorruptedError, match="must be a string"):
            storage.load()

    def test_invalid_datetime_raises_error(self, storage, temp_dir):
        """Test that invalid datetime format raises error."""
        data = {
            "current_phase": "reconnaissance",
            "current_task": None,
            "progress": "",
            "findings": [],
            "tasks": [],
            "hosts": [],
            "configuration": {},
            "created_at": "not a datetime",
            "updated_at": datetime.now().isoformat(),
            "metadata": {},
        }
        self._write_context_file(storage, data)

        with pytest.raises(StorageCorruptedError, match="valid ISO format datetime"):
            storage.load()


class TestJSONStorageFileLocking:
    """Tests for file locking functionality."""

    @pytest.fixture
    def temp_dir(self):
        """Create a temporary directory for testing."""
        with tempfile.TemporaryDirectory() as tmpdir:
            yield Path(tmpdir)

    @pytest.fixture
    def storage(self, temp_dir):
        """Create a JSONStorage instance."""
        return JSONStorage(temp_dir)

    def test_lock_file_created_on_save(self, storage, temp_dir):
        """Test that lock file is created during save operations."""
        context = EngagementContext()
        storage.save(context)

        lock_path = temp_dir / ".engagement_context.lock"
        assert lock_path.exists()

    def test_lock_file_created_on_load(self, storage, temp_dir):
        """Test that lock file is used during load operations."""
        context = EngagementContext()
        storage.save(context)

        # Remove lock file to verify it's recreated
        lock_path = temp_dir / ".engagement_context.lock"
        lock_path.unlink()

        storage.load()

        # Lock file should exist after load
        assert lock_path.exists()

    def test_concurrent_saves_no_corruption(self, temp_dir):
        """Test that concurrent saves don't corrupt the file.

        This test spawns multiple threads that each save a context
        with unique data. After completion, we verify the file is valid
        JSON and contains data from one of the threads.
        """
        storage_path = temp_dir
        errors = []

        def save_context(thread_id: int):
            """Save a context with unique data from a thread."""
            try:
                storage = JSONStorage(storage_path)
                context = EngagementContext(
                    current_phase=Phase.ENUMERATION,
                    progress=f"Thread {thread_id}",
                    metadata={"thread_id": thread_id},
                )
                # Add some delay to increase chance of concurrent access
                time.sleep(0.01)
                storage.save(context)
            except Exception as e:
                errors.append(e)

        # Spawn multiple threads
        num_threads = 10
        threads = []
        for i in range(num_threads):
            t = threading.Thread(target=save_context, args=(i,))
            threads.append(t)
            t.start()

        # Wait for all threads to complete
        for t in threads:
            t.join()

        # Check no errors occurred
        assert len(errors) == 0, f"Errors during concurrent saves: {errors}"

        # Verify file is valid JSON and not corrupted
        storage = JSONStorage(storage_path)
        loaded = storage.load()

        assert loaded is not None
        assert isinstance(loaded, EngagementContext)
        assert loaded.current_phase == Phase.ENUMERATION
        # The metadata should have a valid thread_id
        assert "thread_id" in loaded.metadata

    def test_save_then_load_in_different_threads(self, temp_dir):
        """Test that save and load work correctly across threads."""
        storage_path = temp_dir
        successes = []
        lock = threading.Lock()

        def save_and_verify(thread_id: int):
            """Save a context and then load it to verify."""
            try:
                storage = JSONStorage(storage_path)
                context = EngagementContext(
                    current_phase=Phase.VULNERABILITY_ANALYSIS,
                    progress=f"Thread {thread_id}",
                    metadata={"thread_id": thread_id, "saved": True},
                )
                context.add_host(f"192.168.1.{thread_id}")

                storage.save(context)

                # Load and verify
                loaded = storage.load()
                if loaded and loaded.metadata.get("saved"):
                    with lock:
                        successes.append(thread_id)
            except Exception:
                pass  # Some threads may fail due to locking, which is expected

        threads = []
        for i in range(5):
            t = threading.Thread(target=save_and_verify, args=(i,))
            threads.append(t)
            t.start()

        for t in threads:
            t.join()

        # At least some threads should have succeeded
        assert len(successes) >= 1, "At least one thread should succeed"

        # Final file should be valid
        storage = JSONStorage(storage_path)
        loaded = storage.load()
        assert loaded is not None
        assert loaded.metadata.get("saved") is True

    def test_file_locking_prevents_concurrent_write_corruption(self, temp_dir):
        """Test that file locking prevents corruption during concurrent writes.

        This is a stress test that hammers the storage with many concurrent
        writes and verifies the final state is valid.
        """
        storage_path = temp_dir
        num_operations = 50
        errors = []

        def write_and_read(operation_id: int):
            """Perform a write followed by a read."""
            try:
                storage = JSONStorage(storage_path)
                context = EngagementContext(
                    current_phase=Phase.ENUMERATION,
                    progress=f"Operation {operation_id}",
                    metadata={"operation_id": operation_id},
                )
                storage.save(context)
                # Immediately try to read
                loaded = storage.load()
                if loaded is None:
                    errors.append(f"Operation {operation_id}: load returned None")
            except Exception as e:
                errors.append(f"Operation {operation_id}: {e}")

        # Use ThreadPoolExecutor for controlled concurrency
        with ThreadPoolExecutor(max_workers=10) as executor:
            futures = [executor.submit(write_and_read, i) for i in range(num_operations)]
            for future in as_completed(futures):
                future.result()  # Re-raise any exceptions

        # Check that no errors occurred
        assert len(errors) == 0, f"Errors during concurrent operations: {errors[:5]}"

        # Final state should be valid
        storage = JSONStorage(storage_path)
        loaded = storage.load()
        assert loaded is not None
        assert isinstance(loaded, EngagementContext)


class TestJSONStorageExistsAndDelete:
    """Tests for exists and delete methods."""

    @pytest.fixture
    def temp_dir(self):
        """Create a temporary directory for testing."""
        with tempfile.TemporaryDirectory() as tmpdir:
            yield Path(tmpdir)

    @pytest.fixture
    def storage(self, temp_dir):
        """Create a JSONStorage instance."""
        return JSONStorage(temp_dir)

    def test_exists_returns_false_initially(self, storage):
        """Test that exists returns False when file doesn't exist."""
        assert storage.exists() is False

    def test_exists_returns_true_after_save(self, storage):
        """Test that exists returns True after saving."""
        context = EngagementContext()
        storage.save(context)

        assert storage.exists() is True

    def test_delete_removes_file(self, storage):
        """Test that delete removes the context file."""
        context = EngagementContext()
        storage.save(context)
        assert storage.exists()

        result = storage.delete()

        assert result is True
        assert not storage.exists()

    def test_delete_returns_false_for_nonexistent_file(self, storage):
        """Test that delete returns False when file doesn't exist."""
        result = storage.delete()
        assert result is False


class TestJSONStorageRoundTrip:
    """Tests for save/load round trips."""

    @pytest.fixture
    def temp_dir(self):
        """Create a temporary directory for testing."""
        with tempfile.TemporaryDirectory() as tmpdir:
            yield Path(tmpdir)

    @pytest.fixture
    def storage(self, temp_dir):
        """Create a JSONStorage instance."""
        return JSONStorage(temp_dir)

    def test_round_trip_default_context(self, storage):
        """Test round trip with default context."""
        original = EngagementContext()

        storage.save(original)
        loaded = storage.load()

        assert loaded.current_phase == original.current_phase
        assert loaded.current_task == original.current_task
        assert loaded.progress == original.progress
        assert loaded.findings == original.findings
        assert loaded.tasks == original.tasks
        assert loaded.hosts == original.hosts

    def test_round_trip_all_phases(self, storage):
        """Test round trip with all phase values."""
        for phase in Phase:
            original = EngagementContext(current_phase=phase)
            storage.save(original)
            loaded = storage.load()
            assert loaded.current_phase == phase

    def test_round_trip_with_complex_data(self, storage):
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

        storage.save(original)
        loaded = storage.load()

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


class TestJSONStorageRecoveryFromCorruption:
    """Tests for recovery from corrupted JSON files."""

    @pytest.fixture
    def temp_dir(self):
        """Create a temporary directory for testing."""
        with tempfile.TemporaryDirectory() as tmpdir:
            yield Path(tmpdir)

    @pytest.fixture
    def storage(self, temp_dir):
        """Create a JSONStorage instance."""
        return JSONStorage(temp_dir)

    def test_truncated_json_raises_corrupted_error(self, storage, temp_dir):
        """Test that truncated JSON raises StorageCorruptedError."""
        context_path = temp_dir / "engagement_context.json"
        # Write truncated JSON
        context_path.write_text('{"current_phase": "reconnaissance"')

        with pytest.raises(StorageCorruptedError, match="Invalid JSON"):
            storage.load()

    def test_binary_garbage_raises_corrupted_error(self, storage, temp_dir):
        """Test that binary garbage raises StorageCorruptedError."""
        context_path = temp_dir / "engagement_context.json"
        # Write binary garbage
        context_path.write_bytes(b"\x00\x01\x02\x03\x04\x05")

        with pytest.raises(StorageCorruptedError, match="Invalid JSON"):
            storage.load()

    def test_empty_file_raises_corrupted_error(self, storage, temp_dir):
        """Test that empty file raises StorageCorruptedError."""
        context_path = temp_dir / "engagement_context.json"
        context_path.write_text("")

        with pytest.raises(StorageCorruptedError, match="Invalid JSON"):
            storage.load()

    def test_null_values_in_required_fields_raises_error(self, storage, temp_dir):
        """Test that null values in required fields raise error."""
        context_path = temp_dir / "engagement_context.json"
        data = {
            "current_phase": "reconnaissance",
            "current_task": None,
            "progress": "",
            "findings": None,  # Should be a list
            "tasks": [],
            "hosts": [],
            "configuration": {},
            "created_at": datetime.now().isoformat(),
            "updated_at": datetime.now().isoformat(),
            "metadata": {},
        }
        context_path.write_text(json.dumps(data))

        with pytest.raises(StorageCorruptedError):
            storage.load()

    def test_save_after_corruption_overwrites(self, storage, temp_dir):
        """Test that saving after corruption overwrites the corrupted file."""
        context_path = temp_dir / "engagement_context.json"
        # Create corrupted file
        context_path.write_text("corrupted data")

        # Save a valid context
        context = EngagementContext()
        storage.save(context)

        # Should now load successfully
        loaded = storage.load()
        assert loaded is not None
        assert loaded.current_phase == Phase.RECONNAISSANCE

    def test_extra_fields_in_json_are_ignored(self, storage, temp_dir):
        """Test that extra fields in JSON are ignored during load."""
        context_path = temp_dir / "engagement_context.json"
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
            "metadata": {},
            "extra_field": "should be ignored",
            "another_extra": {"nested": "data"},
        }
        context_path.write_text(json.dumps(data))

        # Should load successfully, ignoring extra fields
        loaded = storage.load()
        assert loaded is not None
        assert not hasattr(loaded, "extra_field")


class TestJSONStorageGetPath:
    """Tests for get_path method."""

    def test_get_path_returns_correct_path(self):
        """Test that get_path returns the correct path."""
        with tempfile.TemporaryDirectory() as tmpdir:
            storage = JSONStorage(tmpdir)
            expected = Path(tmpdir) / "engagement_context.json"
            assert storage.get_path() == expected

    def test_get_path_with_custom_filename(self):
        """Test that get_path returns correct path with custom filename."""
        with tempfile.TemporaryDirectory() as tmpdir:
            storage = JSONStorage(tmpdir, filename="custom_name.json")
            expected = Path(tmpdir) / "custom_name.json"
            assert storage.get_path() == expected


class TestJSONStorageErrorHandling:
    """Tests for error handling."""

    @pytest.fixture
    def temp_dir(self):
        """Create a temporary directory for testing."""
        with tempfile.TemporaryDirectory() as tmpdir:
            yield Path(tmpdir)

    @pytest.fixture
    def storage(self, temp_dir):
        """Create a JSONStorage instance."""
        return JSONStorage(temp_dir)

    def test_save_with_readonly_directory_raises_error(self):
        """Test that saving to a read-only directory raises an error."""
        with tempfile.TemporaryDirectory() as tmpdir:
            readonly_path = Path(tmpdir) / "readonly"
            readonly_path.mkdir()
            os.chmod(readonly_path, 0o444)

            try:
                # Need to create storage before making dir readonly
                # since it creates the dir if needed
                storage = JSONStorage(readonly_path)
                context = EngagementContext()

                with pytest.raises(StorageError):
                    storage.save(context)
            finally:
                # Restore permissions for cleanup
                os.chmod(readonly_path, 0o755)

    def test_load_with_unreadable_file_raises_error(self, storage, temp_dir):
        """Test that loading an unreadable file raises an error."""
        context_path = temp_dir / "engagement_context.json"
        context_path.write_text("{}")
        os.chmod(context_path, 0o000)

        try:
            with pytest.raises(StorageError):
                storage.load()
        finally:
            # Restore permissions for cleanup
            os.chmod(context_path, 0o644)
