"""
Tests for the credentialed SMB enumeration task.
"""

import pytest
from pathlib import Path
from datetime import datetime

from pentest_workflow.credentials import (
    Credential,
    CredentialType,
    CredentialPurpose,
    CredentialStatus,
)
from pentest_workflow.engagement_context import EngagementContext
from pentest_workflow.evidence import EvidenceManager
from pentest_workflow.tasks.smb_cred_enum import (
    SMBCredEnumTask,
    SMBCredEnumResult,
    SMBShareInfo,
    SMBSessionInfo,
)


class TestSMBShareInfo:
    """Test the SMBShareInfo dataclass."""

    def test_share_creation(self):
        """Test creating a share info object."""
        share = SMBShareInfo(
            name="C$",
            path="C:\\",
            comment="Default share",
            is_readonly=False,
            is_writeable=True,
            access_level="FULL",
        )

        assert share.name == "C$"
        assert share.path == "C:\\"
        assert share.comment == "Default share"
        assert not share.is_readonly
        assert share.is_writeable
        assert share.access_level == "FULL"

    def test_share_to_dict(self):
        """Test converting share to dictionary."""
        share = SMBShareInfo(
            name="ADMIN$",
            comment="Remote Admin",
        )

        data = share.to_dict()

        assert data["name"] == "ADMIN$"
        assert data["comment"] == "Remote Admin"


class TestSMBSessionInfo:
    """Test the SMBSessionInfo dataclass."""

    def test_session_creation(self):
        """Test creating a session info object."""
        session = SMBSessionInfo(
            username="testuser",
            domain="TESTDOMAIN",
            credential_id="CRED-12345678",
            is_admin=True,
            is_domain_admin=False,
            groups=["Domain Users", "Administrators"],
        )

        assert session.username == "testuser"
        assert session.domain == "TESTDOMAIN"
        assert session.credential_id == "CRED-12345678"
        assert session.is_admin
        assert not session.is_domain_admin
        assert "Administrators" in session.groups


class TestSMBCredEnumTask:
    """Test the SMBCredEnumTask class."""

    @pytest.fixture
    def credential(self):
        """Create a test credential."""
        return Credential(
            id="CRED-TEST123",
            name="Test Credential",
            type=CredentialType.USERNAME_PASSWORD,
            purpose=CredentialPurpose.SMB,
            username="testuser",
            password="testpass123",
            domain="TESTDOMAIN",
            status=CredentialStatus.VALID,
        )

    @pytest.fixture
    def task(self, credential):
        """Create an SMBCredEnumTask instance."""
        return SMBCredEnumTask(
            network="192.168.1.0/24",
            credential=credential,
        )

    def test_task_initialization(self, task, credential):
        """Test task initialization with credential."""
        assert task.network == "192.168.1.0/24"
        assert task.credential == credential
        assert task.enumerate_shares is True
        assert task.enumerate_users is True
        assert task.enumerate_groups is True
        assert task.check_permissions is True

    def test_task_initialization_options(self, credential):
        """Test task initialization with custom options."""
        task = SMBCredEnumTask(
            network="10.0.0.1",
            credential=credential,
            enumerate_shares=False,
            enumerate_users=False,
            enumerate_groups=False,
            check_permissions=False,
        )

        assert not task.enumerate_shares
        assert not task.enumerate_users
        assert not task.enumerate_groups
        assert not task.check_permissions

    def test_get_command_password_auth(self, task):
        """Test command generation with password authentication."""
        args = task.get_command()

        assert "smb" in args
        assert "192.168.1.0/24" in args
        assert "-d" in args
        assert "TESTDOMAIN" in args
        assert "-u" in args
        assert "testuser" in args
        assert "-p" in args
        assert "testpass123" in args
        assert "--shares" in args

    def test_get_command_hash_auth(self, credential):
        """Test command generation with hash authentication."""
        credential.password = None
        credential.hash = "aad3b435b51404eeaad3b435b51404ee:aad3b435b51404eeaad3b435b51404ee"

        task = SMBCredEnumTask(
            network="192.168.1.10",
            credential=credential,
        )

        args = task.get_command()

        assert "-H" in args
        assert credential.hash in args
        assert "--local-auth" in args

    def test_get_command_no_domain(self, credential):
        """Test command generation without domain."""
        credential.domain = None

        task = SMBCredEnumTask(
            network="192.168.1.10",
            credential=credential,
            enumerate_shares=True,
        )

        args = task.get_command()

        assert "-d" not in args
        assert "--shares" in args

    def test_parse_shares(self, task):
        """Test parsing share information from output."""
        output = """
Share listing on 192.168.1.10:

C$         Disk     Default share
ADMIN$     Disk     Remote Admin
IPC$       IPC      Remote IPC
DATA       Disk     Data share
"""
        shares = task.parse_shares(output)

        assert len(shares) == 4
        assert any(s.name == "C$" for s in shares)
        assert any(s.name == "ADMIN$" for s in shares)
        assert any(s.name == "IPC$" for s in shares)
        assert any(s.name == "DATA" for s in shares)

    def test_parse_users(self, task):
        """Test parsing user information from output."""
        output = """
[*] Getting users...
[+] TESTDOMAIN\\administrator
[+] TESTDOMAIN\\guest
[+] TESTDOMAIN\\user1
[+] TESTDOMAIN\\user2
"""
        users = task.parse_users(output)

        # Should exclude guest
        assert len(users) >= 2
        assert "administrator" in users
        assert "user1" in users
        assert "user2" in users

    def test_parse_groups(self, task):
        """Test parsing group information from output."""
        output = """
[*] Getting groups...
[+] Domain Admins
[+] Domain Users
[+] Enterprise Admins
"""
        groups = task.parse_groups(output)

        assert len(groups) >= 2
        assert "Domain Admins" in groups
        assert "Domain Users" in groups

    def test_create_session_info_admin(self, task):
        """Test creating session info with admin privileges."""
        output = """
Pwn3d! (ADMINISTRATOR)
[+] Admin access detected
"""
        session = task.create_session_info(output)

        assert session.is_admin
        assert session.username == "testuser"
        assert session.domain == "TESTDOMAIN"

    def test_create_session_info_domain_admin(self, task):
        """Test creating session info with domain admin privileges."""
        output = """
[+] Domain Admin privileges detected
[+] Domain Admin
"""
        session = task.create_session_info(output)

        assert session.is_domain_admin

    def test_parse_shares_empty(self, task):
        """Test parsing output with no shares."""
        output = """
No shares found on target.
"""
        shares = task.parse_shares(output)

        assert len(shares) == 0


class TestSMBCredEnumResult:
    """Test the SMBCredEnumResult class."""

    def test_result_creation(self):
        """Test creating a credentialed enum result."""
        session = SMBSessionInfo(
            username="admin",
            domain="TEST",
            credential_id="CRED-123",
            is_admin=True,
        )

        shares = [
            SMBShareInfo(name="C$", comment="Default share"),
            SMBShareInfo(name="ADMIN$", comment="Remote Admin"),
        ]

        result = SMBCredEnumResult(
            success=True,
            network="192.168.1.0/24",
            credential_used="CRED-123",
            session_info=session,
            shares_discovered=shares,
            total_shares=2,
            users_enumerated=["user1", "user2"],
            total_users=2,
        )

        assert result.success
        assert result.credential_used == "CRED-123"
        assert result.session_info.is_admin
        assert len(result.shares_discovered) == 2
        assert result.total_users == 2


class TestSMBCredEnumTaskIntegration:
    """Integration tests for credentialed SMB enumeration."""

    @pytest.fixture
    def context(self):
        """Create an engagement context."""
        return EngagementContext()

    @pytest.fixture
    def credential(self):
        """Create a test credential."""
        return Credential(
            id="CRED-TEST",
            type=CredentialType.USERNAME_PASSWORD,
            purpose=CredentialPurpose.SMB,
            username="testuser",
            password="testpass",
            domain="TEST",
        )

    def test_task_to_dict(self, credential):
        """Test converting task to dictionary."""
        task = SMBCredEnumTask(
            network="10.0.0.0/24",
            credential=credential,
            enumerate_shares=False,
        )

        data = task.to_dict()

        assert data["network"] == "10.0.0.0/24"
        assert data["credential_used"] == "CRED-TEST"
        assert data["enumerate_shares"] is False
        assert data["enumerate_users"] is True
