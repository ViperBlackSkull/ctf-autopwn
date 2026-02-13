"""
Tests for EvidenceManager - evidence directory creation and file storage.

This module tests the EvidenceManager class functionality including:
- Creating task directories
- Saving command output
- SHA256 hash calculation (string and file-based)
- Large file handling with chunking
- Metadata storage and retrieval
- Integrity verification
"""

import hashlib
import json
import os
import tempfile
from datetime import datetime, timedelta
from pathlib import Path

import pytest

from pentest_workflow.models import ToolResult
from pentest_workflow.evidence import EvidenceManager, DEFAULT_CHUNK_SIZE


class TestEvidenceManagerInit:
    """Tests for EvidenceManager initialization."""

    def test_init_default_path(self, tmp_path):
        """Test initialization with default path."""
        manager = EvidenceManager(base_path=str(tmp_path / "evidence"))
        assert manager.base_path == tmp_path / "evidence"
        assert manager.base_path.exists()

    def test_init_creates_directory(self, tmp_path):
        """Test that initialization creates the base directory."""
        evidence_path = tmp_path / "new_evidence_dir"
        assert not evidence_path.exists()
        manager = EvidenceManager(base_path=str(evidence_path))
        assert evidence_path.exists()
        assert manager.base_path == evidence_path


class TestCreateTaskDir:
    """Tests for create_task_dir method."""

    def test_create_task_dir_basic(self, tmp_path):
        """Test creating a basic task directory."""
        manager = EvidenceManager(base_path=str(tmp_path / "evidence"))
        task_dir = manager.create_task_dir("TASK-001")

        assert task_dir.exists()
        assert task_dir.name == "TASK-001"
        assert task_dir.parent == manager.base_path

    def test_create_task_dir_returns_path(self, tmp_path):
        """Test that create_task_dir returns the correct path."""
        manager = EvidenceManager(base_path=str(tmp_path / "evidence"))
        task_dir = manager.create_task_dir("TASK-001")

        assert isinstance(task_dir, Path)
        assert task_dir == manager.base_path / "TASK-001"

    def test_create_task_dir_already_exists(self, tmp_path):
        """Test creating a directory that already exists."""
        manager = EvidenceManager(base_path=str(tmp_path / "evidence"))
        task_dir1 = manager.create_task_dir("TASK-001")
        task_dir2 = manager.create_task_dir("TASK-001")

        assert task_dir1 == task_dir2
        assert task_dir1.exists()

    def test_create_task_dir_empty_task_id(self, tmp_path):
        """Test that empty task_id raises ValueError."""
        manager = EvidenceManager(base_path=str(tmp_path / "evidence"))
        with pytest.raises(ValueError, match="task_id cannot be empty"):
            manager.create_task_dir("")

    def test_create_task_dir_sanitizes_path_separators(self, tmp_path):
        """Test that path separators are sanitized."""
        manager = EvidenceManager(base_path=str(tmp_path / "evidence"))
        task_dir = manager.create_task_dir("TASK/001")

        assert task_dir.exists()
        assert task_dir.name == "TASK_001"

    def test_create_task_dir_sanitizes_parent_reference(self, tmp_path):
        """Test that parent directory references are sanitized."""
        manager = EvidenceManager(base_path=str(tmp_path / "evidence"))
        task_dir = manager.create_task_dir("TASK..001")

        assert task_dir.exists()
        assert ".." not in task_dir.name
        assert task_dir.parent == manager.base_path


class TestCalculateSHA256:
    """Tests for calculate_sha256 method."""

    def test_calculate_sha256_basic(self):
        """Test basic SHA256 calculation."""
        content = "test content"
        expected_hash = hashlib.sha256(content.encode("utf-8")).hexdigest()

        result = EvidenceManager.calculate_sha256(content)
        assert result == expected_hash
        assert len(result) == 64  # SHA256 produces 64 hex characters

    def test_calculate_sha256_empty_string(self):
        """Test SHA256 of empty string."""
        content = ""
        expected_hash = hashlib.sha256(content.encode("utf-8")).hexdigest()

        result = EvidenceManager.calculate_sha256(content)
        assert result == expected_hash

    def test_calculate_sha256_unicode(self):
        """Test SHA256 with unicode content."""
        content = "Hello, World! \u4e2d\u6587"
        expected_hash = hashlib.sha256(content.encode("utf-8")).hexdigest()

        result = EvidenceManager.calculate_sha256(content)
        assert result == expected_hash

    def test_calculate_sha256_deterministic(self):
        """Test that same content produces same hash."""
        content = "deterministic test"
        hash1 = EvidenceManager.calculate_sha256(content)
        hash2 = EvidenceManager.calculate_sha256(content)

        assert hash1 == hash2


class TestCalculateFileSHA256:
    """Tests for calculate_file_sha256 method with chunking."""

    def test_calculate_file_sha256_basic(self, tmp_path):
        """Test basic file SHA256 calculation."""
        content = "test file content"
        test_file = tmp_path / "test.txt"
        test_file.write_text(content, encoding="utf-8")

        expected_hash = hashlib.sha256(content.encode("utf-8")).hexdigest()
        result = EvidenceManager.calculate_file_sha256(test_file)

        assert result == expected_hash
        assert len(result) == 64  # SHA256 produces 64 hex characters

    def test_calculate_file_sha256_empty_file(self, tmp_path):
        """Test SHA256 of empty file."""
        test_file = tmp_path / "empty.txt"
        test_file.write_text("", encoding="utf-8")

        expected_hash = hashlib.sha256(b"").hexdigest()
        result = EvidenceManager.calculate_file_sha256(test_file)

        assert result == expected_hash

    def test_calculate_file_sha256_binary_file(self, tmp_path):
        """Test SHA256 of binary file."""
        binary_content = bytes(range(256))
        test_file = tmp_path / "binary.bin"
        test_file.write_bytes(binary_content)

        expected_hash = hashlib.sha256(binary_content).hexdigest()
        result = EvidenceManager.calculate_file_sha256(test_file)

        assert result == expected_hash

    def test_calculate_file_sha256_large_file_chunking(self, tmp_path):
        """Test SHA256 of large file to verify chunking works correctly."""
        # Create a file larger than the default chunk size
        chunk_size = DEFAULT_CHUNK_SIZE
        content = b"A" * (chunk_size * 3 + 1234)  # 3+ chunks with remainder
        test_file = tmp_path / "large.bin"
        test_file.write_bytes(content)

        expected_hash = hashlib.sha256(content).hexdigest()
        result = EvidenceManager.calculate_file_sha256(test_file)

        assert result == expected_hash

    def test_calculate_file_sha256_custom_chunk_size(self, tmp_path):
        """Test SHA256 with custom chunk size."""
        content = b"Test content for custom chunk size"
        test_file = tmp_path / "test.bin"
        test_file.write_bytes(content)

        expected_hash = hashlib.sha256(content).hexdigest()
        result = EvidenceManager.calculate_file_sha256(test_file, chunk_size=8)

        assert result == expected_hash

    def test_calculate_file_sha256_small_chunk_size(self, tmp_path):
        """Test SHA256 with very small chunk size to verify chunking."""
        # Create content that requires multiple reads with small chunk size
        content = b"X" * 100
        test_file = tmp_path / "test.bin"
        test_file.write_bytes(content)

        expected_hash = hashlib.sha256(content).hexdigest()
        result = EvidenceManager.calculate_file_sha256(test_file, chunk_size=7)

        assert result == expected_hash

    def test_calculate_file_sha256_file_not_found(self, tmp_path):
        """Test that FileNotFoundError is raised for missing file."""
        non_existent = tmp_path / "does_not_exist.txt"

        with pytest.raises(FileNotFoundError):
            EvidenceManager.calculate_file_sha256(non_existent)

    def test_calculate_file_sha256_unicode_file(self, tmp_path):
        """Test SHA256 of file with unicode content."""
        content = "Hello, World! \u4e2d\u6587 \U0001F600"
        test_file = tmp_path / "unicode.txt"
        test_file.write_text(content, encoding="utf-8")

        expected_hash = hashlib.sha256(content.encode("utf-8")).hexdigest()
        result = EvidenceManager.calculate_file_sha256(test_file)

        assert result == expected_hash

    def test_calculate_file_sha256_matches_string_method(self, tmp_path):
        """Test that file hash matches string hash for same content."""
        content = "same content for both methods"
        test_file = tmp_path / "test.txt"
        test_file.write_text(content, encoding="utf-8")

        file_hash = EvidenceManager.calculate_file_sha256(test_file)
        string_hash = EvidenceManager.calculate_sha256(content)

        assert file_hash == string_hash

    def test_calculate_file_sha256_very_large_file(self, tmp_path):
        """Test SHA256 of a file significantly larger than chunk size."""
        # Create a 1MB file (16 chunks at 64KB default)
        chunk_size = DEFAULT_CHUNK_SIZE
        content = b"Y" * (chunk_size * 16)
        test_file = tmp_path / "large_1mb.bin"
        test_file.write_bytes(content)

        expected_hash = hashlib.sha256(content).hexdigest()
        result = EvidenceManager.calculate_file_sha256(test_file)

        assert result == expected_hash


class TestSaveOutput:
    """Tests for save_output method."""

    def test_save_output_creates_files(self, tmp_path):
        """Test that save_output creates expected files."""
        manager = EvidenceManager(base_path=str(tmp_path / "evidence"))
        result = ToolResult(
            tool="echo",
            command="echo hello",
            exit_code=0,
            stdout="hello\n",
            stderr="",
        )

        task_dir = manager.save_output("TASK-001", result)

        assert (task_dir / "output.txt").exists()
        assert (task_dir / "metadata.json").exists()

    def test_save_output_stdout_content(self, tmp_path):
        """Test that stdout is saved correctly."""
        manager = EvidenceManager(base_path=str(tmp_path / "evidence"))
        result = ToolResult(
            tool="echo",
            command="echo hello",
            exit_code=0,
            stdout="hello\n",
            stderr="",
        )

        task_dir = manager.save_output("TASK-001", result)
        output_content = (task_dir / "output.txt").read_text()

        assert output_content == "hello\n"

    def test_save_output_stderr_file(self, tmp_path):
        """Test that stderr is saved to separate file when present."""
        manager = EvidenceManager(base_path=str(tmp_path / "evidence"))
        result = ToolResult(
            tool="some_tool",
            command="some_command",
            exit_code=1,
            stdout="output",
            stderr="error message",
        )

        task_dir = manager.save_output("TASK-001", result)

        assert (task_dir / "stderr.txt").exists()
        stderr_content = (task_dir / "stderr.txt").read_text()
        assert stderr_content == "error message"

    def test_save_output_no_stderr_file_when_empty(self, tmp_path):
        """Test that stderr.txt is not created when stderr is empty."""
        manager = EvidenceManager(base_path=str(tmp_path / "evidence"))
        result = ToolResult(
            tool="echo",
            command="echo hello",
            exit_code=0,
            stdout="hello",
            stderr="",
        )

        task_dir = manager.save_output("TASK-001", result)

        assert not (task_dir / "stderr.txt").exists()

    def test_save_output_metadata_content(self, tmp_path):
        """Test that metadata.json contains correct fields."""
        manager = EvidenceManager(base_path=str(tmp_path / "evidence"))
        timestamp = datetime(2024, 1, 15, 10, 30, 0)
        result = ToolResult(
            tool="nmap",
            command="nmap -sV 192.168.1.1",
            exit_code=0,
            stdout="Nmap scan results...",
            stderr="",
            timestamp=timestamp,
            duration_seconds=5.5,
        )

        task_dir = manager.save_output("TASK-001", result, timeout=300)
        metadata = json.loads((task_dir / "metadata.json").read_text())

        assert metadata["command"] == "nmap -sV 192.168.1.1"
        assert metadata["exit_code"] == 0
        assert metadata["timeout"] == 300
        assert "stdout_hash" in metadata
        assert "stderr_hash" in metadata
        assert "start_time" in metadata
        assert "end_time" in metadata

    def test_save_output_stdout_hash_correct(self, tmp_path):
        """Test that stdout_hash matches actual content hash."""
        manager = EvidenceManager(base_path=str(tmp_path / "evidence"))
        stdout_content = "test output content"
        result = ToolResult(
            tool="test_tool",
            command="test_command",
            exit_code=0,
            stdout=stdout_content,
            stderr="",
        )

        task_dir = manager.save_output("TASK-001", result)
        metadata = json.loads((task_dir / "metadata.json").read_text())

        expected_hash = hashlib.sha256(stdout_content.encode("utf-8")).hexdigest()
        assert metadata["stdout_hash"] == expected_hash

    def test_save_output_stderr_hash_correct(self, tmp_path):
        """Test that stderr_hash matches actual content hash."""
        manager = EvidenceManager(base_path=str(tmp_path / "evidence"))
        stderr_content = "error output"
        result = ToolResult(
            tool="test_tool",
            command="test_command",
            exit_code=1,
            stdout="",
            stderr=stderr_content,
        )

        task_dir = manager.save_output("TASK-001", result)
        metadata = json.loads((task_dir / "metadata.json").read_text())

        expected_hash = hashlib.sha256(stderr_content.encode("utf-8")).hexdigest()
        assert metadata["stderr_hash"] == expected_hash

    def test_save_output_stderr_hash_none_when_empty(self, tmp_path):
        """Test that stderr_hash is null when stderr is empty."""
        manager = EvidenceManager(base_path=str(tmp_path / "evidence"))
        result = ToolResult(
            tool="test_tool",
            command="test_command",
            exit_code=0,
            stdout="output",
            stderr="",
        )

        task_dir = manager.save_output("TASK-001", result)
        metadata = json.loads((task_dir / "metadata.json").read_text())

        assert metadata["stderr_hash"] is None

    def test_save_output_times_calculated(self, tmp_path):
        """Test that start_time and end_time are calculated from duration."""
        manager = EvidenceManager(base_path=str(tmp_path / "evidence"))
        end_time = datetime(2024, 1, 15, 10, 30, 0)
        result = ToolResult(
            tool="test_tool",
            command="test_command",
            exit_code=0,
            stdout="output",
            stderr="",
            timestamp=end_time,
            duration_seconds=10.5,
        )

        task_dir = manager.save_output("TASK-001", result)
        metadata = json.loads((task_dir / "metadata.json").read_text())

        # end_time should match timestamp
        assert "2024-01-15T10:30:00" in metadata["end_time"]
        # start_time should be 10.5 seconds before end_time
        assert "start_time" in metadata


class TestGetTaskDir:
    """Tests for get_task_dir method."""

    def test_get_task_dir_exists(self, tmp_path):
        """Test getting an existing task directory."""
        manager = EvidenceManager(base_path=str(tmp_path / "evidence"))
        manager.create_task_dir("TASK-001")

        result = manager.get_task_dir("TASK-001")

        assert result is not None
        assert result.name == "TASK-001"

    def test_get_task_dir_not_exists(self, tmp_path):
        """Test getting a non-existing task directory."""
        manager = EvidenceManager(base_path=str(tmp_path / "evidence"))

        result = manager.get_task_dir("TASK-999")

        assert result is None


class TestGetMetadata:
    """Tests for get_metadata method."""

    def test_get_metadata_exists(self, tmp_path):
        """Test getting metadata from existing task."""
        manager = EvidenceManager(base_path=str(tmp_path / "evidence"))
        result = ToolResult(
            tool="test_tool",
            command="test_command",
            exit_code=0,
            stdout="output",
            stderr="",
        )
        manager.save_output("TASK-001", result)

        metadata = manager.get_metadata("TASK-001")

        assert metadata is not None
        assert metadata["command"] == "test_command"
        assert metadata["exit_code"] == 0

    def test_get_metadata_not_exists(self, tmp_path):
        """Test getting metadata from non-existing task."""
        manager = EvidenceManager(base_path=str(tmp_path / "evidence"))

        metadata = manager.get_metadata("TASK-999")

        assert metadata is None

    def test_get_metadata_no_metadata_file(self, tmp_path):
        """Test getting metadata when directory exists but no metadata file."""
        manager = EvidenceManager(base_path=str(tmp_path / "evidence"))
        manager.create_task_dir("TASK-001")

        metadata = manager.get_metadata("TASK-001")

        assert metadata is None


class TestVerifyIntegrity:
    """Tests for verify_integrity method."""

    def test_verify_integrity_valid(self, tmp_path):
        """Test integrity verification with unmodified content."""
        manager = EvidenceManager(base_path=str(tmp_path / "evidence"))
        result = ToolResult(
            tool="test_tool",
            command="test_command",
            exit_code=0,
            stdout="original content",
            stderr="",
        )
        manager.save_output("TASK-001", result)

        is_valid = manager.verify_integrity("TASK-001")

        assert is_valid is True

    def test_verify_integrity_modified(self, tmp_path):
        """Test integrity verification detects modified content."""
        manager = EvidenceManager(base_path=str(tmp_path / "evidence"))
        result = ToolResult(
            tool="test_tool",
            command="test_command",
            exit_code=0,
            stdout="original content",
            stderr="",
        )
        task_dir = manager.save_output("TASK-001", result)

        # Modify the output file
        (task_dir / "output.txt").write_text("modified content")

        is_valid = manager.verify_integrity("TASK-001")

        assert is_valid is False

    def test_verify_integrity_task_not_exists(self, tmp_path):
        """Test integrity verification for non-existing task."""
        manager = EvidenceManager(base_path=str(tmp_path / "evidence"))

        is_valid = manager.verify_integrity("TASK-999")

        assert is_valid is False

    def test_verify_integrity_no_output_file(self, tmp_path):
        """Test integrity verification when output file is missing."""
        manager = EvidenceManager(base_path=str(tmp_path / "evidence"))
        task_dir = manager.create_task_dir("TASK-001")
        # Create metadata but not output file
        metadata = {"stdout_hash": "somehash"}
        (task_dir / "metadata.json").write_text(json.dumps(metadata))

        is_valid = manager.verify_integrity("TASK-001")

        assert is_valid is False

    def test_verify_integrity_with_large_file(self, tmp_path):
        """Test integrity verification with large file using chunked hashing."""
        manager = EvidenceManager(base_path=str(tmp_path / "evidence"))
        # Create large content (larger than default chunk size)
        large_content = "X" * (DEFAULT_CHUNK_SIZE * 3)
        result = ToolResult(
            tool="test_tool",
            command="test_command",
            exit_code=0,
            stdout=large_content,
            stderr="",
        )
        manager.save_output("TASK-001", result)

        is_valid = manager.verify_integrity("TASK-001")

        assert is_valid is True

    def test_verify_integrity_large_file_tampered(self, tmp_path):
        """Test integrity verification detects tampering in large files."""
        manager = EvidenceManager(base_path=str(tmp_path / "evidence"))
        # Create large content
        large_content = "X" * (DEFAULT_CHUNK_SIZE * 3)
        result = ToolResult(
            tool="test_tool",
            command="test_command",
            exit_code=0,
            stdout=large_content,
            stderr="",
        )
        task_dir = manager.save_output("TASK-001", result)

        # Modify the file slightly
        output_file = task_dir / "output.txt"
        content = output_file.read_text()
        modified_content = content[:1000] + "Y" + content[1001:]
        output_file.write_text(modified_content)

        is_valid = manager.verify_integrity("TASK-001")

        assert is_valid is False


class TestVerifyStderrIntegrity:
    """Tests for verify_stderr_integrity method."""

    def test_verify_stderr_integrity_valid(self, tmp_path):
        """Test stderr integrity verification with unmodified content."""
        manager = EvidenceManager(base_path=str(tmp_path / "evidence"))
        result = ToolResult(
            tool="test_tool",
            command="test_command",
            exit_code=1,
            stdout="output",
            stderr="error message",
        )
        manager.save_output("TASK-001", result)

        is_valid = manager.verify_stderr_integrity("TASK-001")

        assert is_valid is True

    def test_verify_stderr_integrity_modified(self, tmp_path):
        """Test stderr integrity verification detects modified content."""
        manager = EvidenceManager(base_path=str(tmp_path / "evidence"))
        result = ToolResult(
            tool="test_tool",
            command="test_command",
            exit_code=1,
            stdout="output",
            stderr="original error",
        )
        task_dir = manager.save_output("TASK-001", result)

        # Modify the stderr file
        (task_dir / "stderr.txt").write_text("modified error")

        is_valid = manager.verify_stderr_integrity("TASK-001")

        assert is_valid is False

    def test_verify_stderr_integrity_no_stderr(self, tmp_path):
        """Test stderr integrity returns None when no stderr was stored."""
        manager = EvidenceManager(base_path=str(tmp_path / "evidence"))
        result = ToolResult(
            tool="test_tool",
            command="test_command",
            exit_code=0,
            stdout="output",
            stderr="",  # No stderr
        )
        manager.save_output("TASK-001", result)

        is_valid = manager.verify_stderr_integrity("TASK-001")

        assert is_valid is None

    def test_verify_stderr_integrity_task_not_exists(self, tmp_path):
        """Test stderr integrity for non-existing task."""
        manager = EvidenceManager(base_path=str(tmp_path / "evidence"))

        is_valid = manager.verify_stderr_integrity("TASK-999")

        assert is_valid is None

    def test_verify_stderr_integrity_file_deleted(self, tmp_path):
        """Test stderr integrity when stderr file is deleted after save."""
        manager = EvidenceManager(base_path=str(tmp_path / "evidence"))
        result = ToolResult(
            tool="test_tool",
            command="test_command",
            exit_code=1,
            stdout="output",
            stderr="error message",
        )
        task_dir = manager.save_output("TASK-001", result)

        # Delete the stderr file
        (task_dir / "stderr.txt").unlink()

        is_valid = manager.verify_stderr_integrity("TASK-001")

        assert is_valid is False

    def test_verify_stderr_integrity_large_file(self, tmp_path):
        """Test stderr integrity verification with large stderr content."""
        manager = EvidenceManager(base_path=str(tmp_path / "evidence"))
        large_stderr = "E" * (DEFAULT_CHUNK_SIZE * 2)
        result = ToolResult(
            tool="test_tool",
            command="test_command",
            exit_code=1,
            stdout="output",
            stderr=large_stderr,
        )
        manager.save_output("TASK-001", result)

        is_valid = manager.verify_stderr_integrity("TASK-001")

        assert is_valid is True


class TestEvidenceManagerIntegration:
    """Integration tests for EvidenceManager."""

    def test_full_workflow(self, tmp_path):
        """Test complete workflow: create dir, save output, verify."""
        manager = EvidenceManager(base_path=str(tmp_path / "evidence"))

        # Step 1: Create task directory
        task_dir = manager.create_task_dir("TASK-001")
        assert task_dir.exists()

        # Step 2: Save output
        result = ToolResult(
            tool="nmap",
            command="nmap -sV 192.168.1.1",
            exit_code=0,
            stdout="PORT    STATE SERVICE VERSION\n22/tcp  open  ssh",
            stderr="",
            duration_seconds=5.0,
        )
        saved_dir = manager.save_output("TASK-001", result, timeout=300)

        # Step 3: Verify files exist
        assert (saved_dir / "output.txt").exists()
        assert (saved_dir / "metadata.json").exists()

        # Step 4: Verify metadata content
        metadata = manager.get_metadata("TASK-001")
        assert metadata["command"] == "nmap -sV 192.168.1.1"
        assert metadata["exit_code"] == 0
        assert metadata["timeout"] == 300
        assert metadata["stdout_hash"] is not None

        # Step 5: Verify integrity
        assert manager.verify_integrity("TASK-001") is True

    def test_multiple_tasks(self, tmp_path):
        """Test managing multiple tasks."""
        manager = EvidenceManager(base_path=str(tmp_path / "evidence"))

        # Create multiple tasks
        for i in range(1, 4):
            result = ToolResult(
                tool=f"tool_{i}",
                command=f"tool_{i} --option",
                exit_code=0,
                stdout=f"output {i}",
                stderr="",
            )
            manager.save_output(f"TASK-{i:03d}", result)

        # Verify all tasks exist
        for i in range(1, 4):
            task_dir = manager.get_task_dir(f"TASK-{i:03d}")
            assert task_dir is not None
            metadata = manager.get_metadata(f"TASK-{i:03d}")
            assert metadata["tool"] == f"tool_{i}"
