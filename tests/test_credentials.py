"""
Tests for the credential management system.
"""

import os
import tempfile
import pytest
from pathlib import Path
from datetime import datetime

from pentest_workflow.credentials import (
    Credential,
    CredentialType,
    CredentialPurpose,
    CredentialStatus,
    CredentialStore,
    CredentialStoreError,
    CredentialNotFoundError,
    get_credential_store,
    reset_credential_store,
)


class TestCredential:
    """Test the Credential dataclass."""

    def test_credential_creation(self):
        """Test creating a basic credential."""
        cred = Credential(
            name="Test Credential",
            type=CredentialType.USERNAME_PASSWORD,
            purpose=CredentialPurpose.SMB,
            username="testuser",
            password="testpass",
            domain="TESTDOMAIN",
        )

        assert cred.name == "Test Credential"
        assert cred.type == CredentialType.USERNAME_PASSWORD
        assert cred.purpose == CredentialPurpose.SMB
        assert cred.username == "testuser"
        assert cred.password == "testpass"
        assert cred.domain == "TESTDOMAIN"
        assert cred.status == CredentialStatus.UNKNOWN

    def test_credential_to_dict(self):
        """Test converting credential to dictionary."""
        cred = Credential(
            name="Test",
            type=CredentialType.USERNAME_PASSWORD,
            purpose=CredentialPurpose.SMB,
            username="user",
            password="pass",
        )

        data = cred.to_dict(include_secrets=True)

        assert data["name"] == "Test"
        assert data["username"] == "user"
        assert data["password"] == "pass"
        assert data["type"] == "username_password"

    def test_credential_to_dict_no_secrets(self):
        """Test converting credential to dictionary without secrets."""
        cred = Credential(
            name="Test",
            username="user",
            password="secret",
        )

        data = cred.to_dict(include_secrets=False)

        assert data["username"] == "user"
        assert "password" not in data

    def test_credential_from_dict(self):
        """Test creating credential from dictionary."""
        data = {
            "id": "CRED-12345678",
            "name": "Test",
            "type": "username_password",
            "purpose": "smb",
            "status": "unknown",
            "username": "user",
            "password": "pass",
            "domain": "TEST",
            "host": None,
            "notes": "",
            "last_validated": None,
            "created_at": datetime.now().isoformat(),
            "updated_at": datetime.now().isoformat(),
            "metadata": {},
        }

        cred = Credential.from_dict(data)

        assert cred.id == "CRED-12345678"
        assert cred.name == "Test"
        assert cred.username == "user"
        assert cred.password == "pass"
        assert cred.domain == "TEST"


class TestCredentialStore:
    """Test the CredentialStore class."""

    @pytest.fixture
    def temp_store_path(self):
        """Create a temporary path for credential storage."""
        with tempfile.TemporaryDirectory() as tmpdir:
            yield Path(tmpdir) / "credentials.json"

    @pytest.fixture
    def credential_store(self, temp_store_path):
        """Create a credential store with a temporary path."""
        reset_credential_store()
        return CredentialStore(
            storage_path=temp_store_path,
            master_password="test_password_123",
        )

    def test_store_initialization(self, credential_store, temp_store_path):
        """Test that the store initializes correctly."""
        assert temp_store_path.exists()
        assert credential_store.storage_path == temp_store_path

    def test_add_credential(self, credential_store):
        """Test adding a credential to the store."""
        cred = Credential(
            name="Test Cred",
            type=CredentialType.USERNAME_PASSWORD,
            purpose=CredentialPurpose.SMB,
            username="user",
            password="pass",
        )

        cred_id = credential_store.add(cred)

        assert cred_id in credential_store.credentials
        assert credential_store.credentials[cred_id].name == "Test Cred"

    def test_add_duplicate_credential_raises_error(self, credential_store):
        """Test that adding a duplicate credential raises an error."""
        cred = Credential(
            id="CRED-12345678",
            name="Test",
        )

        credential_store.add(cred)

        with pytest.raises(CredentialStoreError):
            credential_store.add(cred)

    def test_get_credential(self, credential_store):
        """Test getting a credential by ID."""
        cred = Credential(
            name="Test",
            username="user",
            password="pass",
        )

        cred_id = credential_store.add(cred)
        retrieved = credential_store.get(cred_id)

        assert retrieved.id == cred_id
        assert retrieved.name == "Test"
        assert retrieved.username == "user"
        assert retrieved.password == "pass"

    def test_get_nonexistent_credential_raises_error(self, credential_store):
        """Test that getting a nonexistent credential raises an error."""
        with pytest.raises(CredentialNotFoundError):
            credential_store.get("NONEXISTENT")

    def test_update_credential(self, credential_store):
        """Test updating a credential."""
        cred = Credential(
            name="Original Name",
            username="user",
            password="pass",
        )

        cred_id = credential_store.add(cred)

        updated = credential_store.update(
            cred_id,
            name="Updated Name",
            status=CredentialStatus.VALID,
        )

        assert updated.name == "Updated Name"
        assert updated.status == CredentialStatus.VALID

    def test_delete_credential(self, credential_store):
        """Test deleting a credential."""
        cred = Credential(name="Test")
        cred_id = credential_store.add(cred)

        credential_store.delete(cred_id)

        assert cred_id not in credential_store.credentials

    def test_delete_nonexistent_credential_raises_error(self, credential_store):
        """Test that deleting a nonexistent credential raises an error."""
        with pytest.raises(CredentialNotFoundError):
            credential_store.delete("NONEXISTENT")

    def test_list_credentials(self, credential_store):
        """Test listing credentials with filters."""
        cred1 = Credential(
            name="Cred 1",
            purpose=CredentialPurpose.SMB,
            status=CredentialStatus.VALID,
        )
        cred2 = Credential(
            name="Cred 2",
            purpose=CredentialPurpose.LDAP,
            status=CredentialStatus.VALID,
        )
        cred3 = Credential(
            name="Cred 3",
            purpose=CredentialPurpose.SMB,
            status=CredentialStatus.INVALID,
        )

        credential_store.add(cred1)
        credential_store.add(cred2)
        credential_store.add(cred3)

        all_creds = credential_store.list()
        assert len(all_creds) == 3

        smb_creds = credential_store.list(purpose=CredentialPurpose.SMB)
        assert len(smb_creds) == 2

        valid_creds = credential_store.list(status=CredentialStatus.VALID)
        assert len(valid_creds) == 2

        smb_valid = credential_store.list(
            purpose=CredentialPurpose.SMB,
            status=CredentialStatus.VALID,
        )
        assert len(smb_valid) == 1

    def test_find_valid_credentials(self, credential_store):
        """Test finding valid credentials for a purpose."""
        cred1 = Credential(
            name="Valid SMB",
            purpose=CredentialPurpose.SMB,
            status=CredentialStatus.VALID,
            domain="TEST",
        )
        cred2 = Credential(
            name="Invalid SMB",
            purpose=CredentialPurpose.SMB,
            status=CredentialStatus.INVALID,
            domain="TEST",
        )
        cred3 = Credential(
            name="Valid LDAP",
            purpose=CredentialPurpose.LDAP,
            status=CredentialStatus.VALID,
            domain="TEST",
        )

        credential_store.add(cred1)
        credential_store.add(cred2)
        credential_store.add(cred3)

        smb_valid = credential_store.find_valid(
            purpose=CredentialPurpose.SMB,
            domain="TEST",
        )

        assert len(smb_valid) == 1
        assert smb_valid[0].name == "Valid SMB"

    def test_mark_status(self, credential_store):
        """Test marking credential status."""
        cred = Credential(
            name="Test",
            status=CredentialStatus.UNKNOWN,
        )
        cred_id = credential_store.add(cred)

        credential_store.mark_status(cred_id, CredentialStatus.VALID)

        assert credential_store.credentials[cred_id].status == CredentialStatus.VALID
        assert credential_store.credentials[cred_id].last_validated is not None

    def test_encryption_decryption(self, credential_store):
        """Test that sensitive data is encrypted/decrypted properly."""
        cred = Credential(
            name="Secret",
            username="secretuser",
            password="secret password",
            hash="aabbbccccd",
            key="secret-key-123",
        )

        cred_id = credential_store.add(cred)

        # Reload the store
        credential_store._load_or_initialize()

        retrieved = credential_store.get(cred_id)

        assert retrieved.username == "secretuser"
        assert retrieved.password == "secret password"
        assert retrieved.hash == "aabbbccccd"
        assert retrieved.key == "secret-key-123"


class TestGlobalCredentialStore:
    """Test the global credential store instance."""

    def test_get_credential_store_singleton(self):
        """Test that get_credential_store returns a singleton."""
        reset_credential_store()

        store1 = get_credential_store()
        store2 = get_credential_store()

        assert store1 is store2

    def test_reset_credential_store(self):
        """Test resetting the global credential store."""
        store1 = get_credential_store()
        reset_credential_store()
        store2 = get_credential_store()

        assert store1 is not store2
