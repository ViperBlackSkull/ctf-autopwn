"""
Tests for the Kerberos user enumeration task.
"""

import pytest
from unittest.mock import AsyncMock, patch, MagicMock
from pathlib import Path

from pentest_workflow.tasks.kerberos_enum import (
    KerberosEnumTask,
    KerberosEnumResult,
    KerberosUser,
)
from pentest_workflow.models import (
    FindingSeverity,
    FindingStatus,
    TaskStatus,
    TaskType,
    ToolResult,
)


class TestKerberosUser:
    """Tests for the KerberosUser dataclass."""

    def test_kerberos_user_creation(self):
        """Test creating a KerberosUser instance."""
        user = KerberosUser(
            username="administrator",
            domain="TEST.LOCAL",
            exists=True,
        )
        assert user.username == "administrator"
        assert user.domain == "TEST.LOCAL"
        assert user.exists is True
        assert user.spn == ""

    def test_kerberos_user_to_dict(self):
        """Test converting KerberosUser to dictionary."""
        user = KerberosUser(
            username="jsmith",
            domain="EXAMPLE.COM",
            exists=True,
            spn="HTTP/web.example.com",
        )
        result = user.to_dict()
        assert result["username"] == "jsmith"
        assert result["domain"] == "EXAMPLE.COM"
        assert result["exists"] is True
        assert result["spn"] == "HTTP/web.example.com"

    def test_kerberos_user_str(self):
        """Test string representation of KerberosUser."""
        user = KerberosUser(username="admin", domain="TEST.LOCAL")
        assert str(user) == "admin@TEST.LOCAL"

        user_no_domain = KerberosUser(username="admin")
        assert str(user_no_domain) == "admin"


class TestKerberosEnumResult:
    """Tests for the KerberosEnumResult dataclass."""

    def test_result_creation(self):
        """Test creating a KerberosEnumResult instance."""
        result = KerberosEnumResult(
            success=True,
            domain="TEST.LOCAL",
            users=[
                KerberosUser(username="admin", domain="TEST.LOCAL"),
                KerberosUser(username="guest", domain="TEST.LOCAL"),
            ],
            total_users=2,
            wordlist_used="/path/to/users.txt",
        )
        assert result.success is True
        assert result.domain == "TEST.LOCAL"
        assert result.total_users == 2
        assert len(result.users) == 2


class TestKerberosEnumTask:
    """Tests for the KerberosEnumTask class."""

    def test_task_initialization(self):
        """Test task initialization with basic parameters."""
        task = KerberosEnumTask(domain="test.local")
        assert task.domain == "TEST.LOCAL"  # Should be normalized to uppercase
        assert task.status == TaskStatus.PENDING
        assert task.type == TaskType.KERBEROS_ENUM
        assert task.threads == 10  # Default value

    def test_task_initialization_with_custom_params(self):
        """Test task initialization with custom parameters."""
        task = KerberosEnumTask(
            domain="example.com",
            wordlist="/custom/wordlist.txt",
            dc_ip="192.168.1.10",
            threads=20,
            task_id="CUSTOM-ID",
        )
        assert task.domain == "EXAMPLE.COM"
        assert task.wordlist == "/custom/wordlist.txt"
        assert task.dc_ip == "192.168.1.10"
        assert task.threads == 20
        assert task.id == "CUSTOM-ID"

    def test_normalize_domain(self):
        """Test domain normalization."""
        task = KerberosEnumTask(domain="test.local")
        assert task._normalize_domain("http://test.local") == "TEST.LOCAL"
        assert task._normalize_domain("https://TEST.LOCAL/") == "TEST.LOCAL"
        assert task._normalize_domain("  test.local  ") == "TEST.LOCAL"
        assert task._normalize_domain("kerberos://domain.com") == "DOMAIN.COM"

    def test_get_command_basic(self):
        """Test generating basic kerbrute command."""
        task = KerberosEnumTask(
            domain="test.local",
            wordlist="/path/to/users.txt",
        )
        cmd = task.get_command()
        assert "userenum" in cmd
        assert "-d" in cmd
        assert "TEST.LOCAL" in cmd
        assert "--threads" in cmd
        assert "10" in cmd
        assert "/path/to/users.txt" in cmd

    def test_get_command_with_dc_ip(self):
        """Test generating kerbrute command with DC IP override."""
        task = KerberosEnumTask(
            domain="test.local",
            wordlist="/path/to/users.txt",
            dc_ip="192.168.1.10",
        )
        cmd = task.get_command()
        assert "--dc" in cmd
        assert "192.168.1.10" in cmd

    def test_parse_output_valid_users(self):
        """Test parsing kerbrute output with valid users."""
        task = KerberosEnumTask(domain="test.local")

        # Simulate kerbrute output
        output = """
2024/01/15 10:30:45 >  [+] VALID USERNAME:       administrator@test.local
2024/01/15 10:30:46 >  [+] VALID USERNAME:       jsmith@test.local
2024/01/15 10:30:47 >  [+] VALID USERNAME:       svc-sql@test.local
2024/01/15 10:30:48 >  Done! Tested 100 usernames (3 valid) in 3.5 seconds
"""
        users = task.parse_output(output)
        assert len(users) == 3
        assert users[0].username == "administrator"
        assert users[0].domain == "test.local"
        assert users[1].username == "jsmith"
        assert users[2].username == "svc-sql"

    def test_parse_output_empty(self):
        """Test parsing kerbrute output with no valid users."""
        task = KerberosEnumTask(domain="test.local")

        output = """
2024/01/15 10:30:45 >  Done! Tested 100 usernames (0 valid) in 3.5 seconds
"""
        users = task.parse_output(output)
        assert len(users) == 0

    def test_create_findings_high_value_users(self):
        """Test creating findings for high-value users."""
        task = KerberosEnumTask(domain="test.local")

        users = [
            KerberosUser(username="administrator", domain="test.local"),
            KerberosUser(username="svc-backup", domain="test.local"),
            KerberosUser(username="jsmith", domain="test.local"),
            KerberosUser(username="guest", domain="test.local"),
        ]

        findings = task.create_findings(users, "test output")

        # Should have findings for high-value users (administrator, svc-backup, guest)
        # Plus one summary finding
        high_value_findings = [f for f in findings if "High-Value" in f.title]
        summary_findings = [f for f in findings if "Summary" in f.title or "Success" in f.title]

        assert len(high_value_findings) >= 1  # At least one high-value finding
        assert any("administrator" in f.tags for f in findings)
        assert any("backup" in " ".join(f.tags).lower() for f in findings)

    def test_create_findings_summary(self):
        """Test creating summary finding when many users are found."""
        task = KerberosEnumTask(domain="test.local")

        users = [
            KerberosUser(username=f"user{i}", domain="test.local")
            for i in range(5)
        ]

        findings = task.create_findings(users, "test output")
        summary_findings = [f for f in findings if "enumeration success" in f.title.lower()]

        assert len(summary_findings) == 1
        assert "5 valid Kerberos principals" in summary_findings[0].description

    def test_to_dict(self):
        """Test converting task to dictionary."""
        task = KerberosEnumTask(
            domain="test.local",
            wordlist="/path/to/users.txt",
            task_id="TEST-123",
        )
        task_dict = task.to_dict()

        assert task_dict["id"] == "TEST-123"
        assert task_dict["type"] == "kerberos_enum"
        assert task_dict["domain"] == "TEST.LOCAL"
        assert task_dict["status"] == "pending"
        assert task_dict["wordlist"] == "/path/to/users.txt"

    def test_from_dict(self):
        """Test creating task from dictionary."""
        data = {
            "id": "KERBEROS-ABC123",
            "domain": "example.com",
            "status": "completed",
            "wordlist": "/path/to/users.txt",
            "dc_ip": "192.168.1.10",
        }
        task = KerberosEnumTask.from_dict(data)

        assert task.id == "KERBEROS-ABC123"
        assert task.domain == "EXAMPLE.COM"  # Normalized to uppercase
        assert task.status == TaskStatus.COMPLETED
        assert task.wordlist == "/path/to/users.txt"
        assert task.dc_ip == "192.168.1.10"


class TestKerberosEnumTaskExecute:
    """Tests for the KerberosEnumTask execute method."""

    @pytest.mark.asyncio
    async def test_execute_success_with_users(self, tmp_path):
        """Test successful execution with valid users found."""
        # Create a temporary wordlist
        wordlist = tmp_path / "users.txt"
        wordlist.write_text("administrator\njsmith\nguest\n")

        task = KerberosEnumTask(
            domain="test.local",
            wordlist=str(wordlist),
        )

        # Mock the run_tool function
        mock_result = ToolResult(
            tool="kerbrute",
            command="kerbrute userenum -d TEST.LOCAL /tmp/users.txt",
            exit_code=0,
            stdout="""
2024/01/15 10:30:45 >  [+] VALID USERNAME:       administrator@test.local
2024/01/15 10:30:46 >  [+] VALID USERNAME:       jsmith@test.local
2024/01/15 10:30:47 >  Done! Tested 3 usernames (2 valid) in 1.5 seconds
""",
            stderr="",
            duration_seconds=1.5,
            success=True,
        )

        with patch("pentest_workflow.tasks.kerberos_enum.run_tool", new_callable=AsyncMock) as mock_run:
            mock_run.return_value = mock_result

            result = await task.execute()

            assert result.success is True
            assert result.domain == "TEST.LOCAL"
            assert result.total_users == 2
            assert len(result.users) == 2
            assert result.users[0].username == "administrator"
            assert result.users[1].username == "jsmith"
            assert task.status == TaskStatus.COMPLETED

    @pytest.mark.asyncio
    async def test_execute_no_users_found(self, tmp_path):
        """Test execution when no valid users are found."""
        wordlist = tmp_path / "users.txt"
        wordlist.write_text("nonexistent1\nnonexistent2\n")

        task = KerberosEnumTask(
            domain="test.local",
            wordlist=str(wordlist),
        )

        mock_result = ToolResult(
            tool="kerbrute",
            command="kerbrute userenum -d TEST.LOCAL /tmp/users.txt",
            exit_code=0,
            stdout="2024/01/15 10:30:47 >  Done! Tested 2 usernames (0 valid) in 1.0 seconds\n",
            stderr="",
            duration_seconds=1.0,
            success=True,
        )

        with patch("pentest_workflow.tasks.kerberos_enum.run_tool", new_callable=AsyncMock) as mock_run:
            mock_run.return_value = mock_result

            result = await task.execute()

            # Success is True because tool ran successfully (even with 0 users)
            assert result.success is True
            assert result.total_users == 0
            assert len(result.users) == 0

    @pytest.mark.asyncio
    async def test_execute_with_context(self, tmp_path):
        """Test execution updates engagement context."""
        wordlist = tmp_path / "users.txt"
        wordlist.write_text("administrator\n")

        # Create mock context
        mock_context = MagicMock()
        mock_context.metadata = {}
        mock_context.add_finding = MagicMock()
        mock_context.add_task = MagicMock()

        task = KerberosEnumTask(
            domain="test.local",
            wordlist=str(wordlist),
            context=mock_context,
        )

        mock_result = ToolResult(
            tool="kerbrute",
            command="kerbrute userenum -d TEST.LOCAL /tmp/users.txt",
            exit_code=0,
            stdout="2024/01/15 10:30:45 >  [+] VALID USERNAME:       administrator@test.local\n",
            stderr="",
            duration_seconds=1.0,
            success=True,
        )

        with patch("pentest_workflow.tasks.kerberos_enum.run_tool", new_callable=AsyncMock) as mock_run:
            mock_run.return_value = mock_result

            result = await task.execute()

            # Check context was updated
            assert "kerberos_users" in mock_context.metadata
            assert "TEST.LOCAL" in mock_context.metadata["kerberos_users"]
            mock_context.add_finding.assert_called()
            mock_context.add_task.assert_called_once()

    @pytest.mark.asyncio
    async def test_execute_with_evidence_manager(self, tmp_path):
        """Test execution saves evidence via evidence manager."""
        wordlist = tmp_path / "users.txt"
        wordlist.write_text("administrator\n")

        # Create mock evidence manager
        mock_evidence_manager = MagicMock()
        mock_evidence_manager.save_output = MagicMock(return_value=Path("/evidence/kerberos.txt"))

        task = KerberosEnumTask(
            domain="test.local",
            wordlist=str(wordlist),
            evidence_manager=mock_evidence_manager,
        )

        mock_result = ToolResult(
            tool="kerbrute",
            command="kerbrute userenum -d TEST.LOCAL /tmp/users.txt",
            exit_code=0,
            stdout="2024/01/15 10:30:45 >  [+] VALID USERNAME:       administrator@test.local\n",
            stderr="",
            duration_seconds=1.0,
            success=True,
        )

        with patch("pentest_workflow.tasks.kerberos_enum.run_tool", new_callable=AsyncMock) as mock_run:
            mock_run.return_value = mock_result

            result = await task.execute()

            # Check evidence was saved
            mock_evidence_manager.save_output.assert_called_once()
            assert result.evidence_path == "/evidence/kerberos.txt"

    @pytest.mark.asyncio
    async def test_execute_missing_wordlist(self):
        """Test execution fails when wordlist is missing."""
        task = KerberosEnumTask(
            domain="test.local",
            wordlist="/nonexistent/path/users.txt",
        )

        with pytest.raises(FileNotFoundError):
            await task.execute()

        assert task.status == TaskStatus.FAILED
        assert task.result is not None
        assert "Wordlist not found" in task.result.error

    @pytest.mark.asyncio
    async def test_execute_tool_not_found(self, tmp_path):
        """Test execution fails when kerbrute is not installed."""
        wordlist = tmp_path / "users.txt"
        wordlist.write_text("administrator\n")

        task = KerberosEnumTask(
            domain="test.local",
            wordlist=str(wordlist),
        )

        from pentest_workflow.tool_runner import ToolNotFoundError

        with patch("pentest_workflow.tasks.kerberos_enum.run_tool", new_callable=AsyncMock) as mock_run:
            mock_run.side_effect = ToolNotFoundError("kerbrute")

            with pytest.raises(ToolNotFoundError):
                await task.execute()

            assert task.status == TaskStatus.FAILED
            assert "not found" in task.result.error.lower()


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
