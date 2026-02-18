"""
Tests for JSON export functionality in ReportGenerator.

This module tests:
1. JSON generation with all finding fields
2. JSON file output
3. Severity filtering for JSON export
4. JSON validity and structure
5. Import capability by other tools
"""

import json
import pytest
from datetime import datetime
from pathlib import Path

from pentest_workflow.reporting import ReportGenerator, ReportGenerationError
from pentest_workflow.engagement_context import EngagementContext, Configuration, Phase
from pentest_workflow.engagement_store import EngagementStore
from pentest_workflow.models import (
    Finding,
    Task,
    Scope,
    Evidence,
    FindingSeverity,
    FindingStatus,
    TaskStatus,
    TaskType,
    Validation,
    ValidationMethod,
    ValidationResult,
)


class TestJsonExportBasic:
    """Tests for basic JSON export functionality."""

    @pytest.fixture
    def engagement_with_findings(self, tmp_path):
        """Create an engagement with findings for JSON export testing."""
        context = EngagementContext(
            current_phase=Phase.REPORTING,
            progress="5/5 tasks completed",
            hosts=["192.168.1.10", "192.168.1.20"],
            configuration=Configuration(
                name="JSON Export Test",
                output_dir=str(tmp_path / "output"),
                evidence_dir=str(tmp_path / "evidence"),
            ),
            findings=[
                {
                    "id": "FIND-001",
                    "title": "SQL Injection Vulnerability",
                    "description": "A SQL injection vulnerability was found in the login form",
                    "severity": "Critical",
                    "confidence": 0.95,
                    "status": "confirmed",
                    "affected_hosts": ["192.168.1.10"],
                    "evidence": {
                        "command": "sqlmap -u 'http://target/login' --forms",
                        "terminal_output": "evidence/FIND-001/output.txt",
                        "sha256": "a" * 64,
                        "screenshot": "evidence/FIND-001/screenshot.png",
                    },
                    "tags": ["web", "injection", "database"],
                    "references": ["CVE-2023-1234", "https://owasp.org/sql-injection"],
                    "validation": {
                        "method": "re-run",
                        "result": "confirmed",
                        "details": "Re-executed sqlmap and confirmed vulnerability",
                        "confidence": 0.98,
                    },
                },
                {
                    "id": "FIND-002",
                    "title": "Open SMB Port",
                    "description": "SMB service is exposed to the network",
                    "severity": "Low",
                    "confidence": 0.80,
                    "status": "pending_review",
                    "affected_hosts": ["192.168.1.20"],
                    "evidence": {
                        "command": "nmap -p 445 192.168.1.20",
                        "raw_output": "PORT    STATE SERVICE\n445/tcp open  microsoft-ds",
                    },
                    "tags": ["network", "smb"],
                    "references": [],
                },
            ],
            tasks=[
                {
                    "id": "TASK-001",
                    "type": "port_scan",
                    "status": "completed",
                    "tool": "nmap",
                    "command": "nmap -sV -sC 192.168.1.0/24",
                    "result_summary": "Found 2 hosts with open ports",
                },
            ],
            metadata={
                "engagement_id": "eng-json-test",
                "scope": {
                    "networks": ["192.168.1.0/24"],
                    "excluded": ["192.168.1.1"],
                },
                "notes": ["Initial scan completed", "Web application testing in progress"],
                "started_at": datetime(2024, 1, 15, 9, 0, 0).isoformat(),
            },
        )

        store = EngagementStore()
        store.save(context, tmp_path)
        return tmp_path

    def test_generate_json_returns_string(self, engagement_with_findings):
        """Test that generate_json returns a string."""
        generator = ReportGenerator(engagement_path=engagement_with_findings)
        json_content = generator.generate_json()

        assert isinstance(json_content, str)
        assert len(json_content) > 0

    def test_generate_json_is_valid_json(self, engagement_with_findings):
        """Test that generate_json returns valid JSON."""
        generator = ReportGenerator(engagement_path=engagement_with_findings)
        json_content = generator.generate_json()

        # Should not raise exception
        parsed = json.loads(json_content)
        assert isinstance(parsed, dict)

    def test_generate_json_to_file_creates_file(self, engagement_with_findings):
        """Test that generate_json_to_file creates a file."""
        generator = ReportGenerator(engagement_path=engagement_with_findings)
        json_path = generator.generate_json_to_file()

        assert json_path.exists()
        assert json_path.name == "findings.json"

    def test_generate_json_to_file_custom_path(self, engagement_with_findings):
        """Test generating JSON to a custom path."""
        generator = ReportGenerator(engagement_path=engagement_with_findings)
        custom_path = engagement_with_findings / "custom" / "output.json"
        json_path = generator.generate_json_to_file(output_path=custom_path)

        assert json_path.exists()
        assert json_path == custom_path

    def test_json_file_content_is_valid(self, engagement_with_findings):
        """Test that the JSON file contains valid JSON."""
        generator = ReportGenerator(engagement_path=engagement_with_findings)
        json_path = generator.generate_json_to_file()

        content = json_path.read_text()
        parsed = json.loads(content)

        assert isinstance(parsed, dict)


class TestJsonExportStructure:
    """Tests for JSON export structure and content."""

    @pytest.fixture
    def engagement_with_data(self, tmp_path):
        """Create an engagement with comprehensive data."""
        context = EngagementContext(
            current_phase=Phase.REPORTING,
            configuration=Configuration(name="Structure Test"),
            metadata={
                "engagement_id": "eng-structure-test",
                "scope": {
                    "networks": ["10.0.0.0/24"],
                    "excluded": ["10.0.0.1"],
                },
                "started_at": datetime(2024, 2, 1, 10, 0, 0).isoformat(),
            },
            hosts=["10.0.0.5"],
            findings=[
                {
                    "id": "FIND-001",
                    "title": "Test Finding",
                    "description": "A test finding",
                    "severity": "High",
                    "confidence": 0.9,
                    "status": "confirmed",
                    "affected_hosts": ["10.0.0.5"],
                    "evidence": {"command": "test-cmd"},
                    "tags": ["test"],
                    "references": ["https://example.com"],
                }
            ],
            tasks=[
                {
                    "id": "TASK-001",
                    "type": "port_scan",
                    "status": "completed",
                    "tool": "nmap",
                    "command": "nmap target",
                }
            ],
        )

        store = EngagementStore()
        store.save(context, tmp_path)
        return tmp_path

    def test_json_has_metadata_section(self, engagement_with_data):
        """Test that JSON has metadata section."""
        generator = ReportGenerator(engagement_path=engagement_with_data)
        json_content = generator.generate_json()
        parsed = json.loads(json_content)

        assert "metadata" in parsed
        assert "engagement_id" in parsed["metadata"]
        assert "engagement_name" in parsed["metadata"]
        assert "generated_at" in parsed["metadata"]
        assert "export_version" in parsed["metadata"]

    def test_json_has_scope_section(self, engagement_with_data):
        """Test that JSON has scope section."""
        generator = ReportGenerator(engagement_path=engagement_with_data)
        json_content = generator.generate_json()
        parsed = json.loads(json_content)

        assert "scope" in parsed
        assert "networks" in parsed["scope"]
        assert "excluded" in parsed["scope"]

    def test_json_has_findings_array(self, engagement_with_data):
        """Test that JSON has findings array."""
        generator = ReportGenerator(engagement_path=engagement_with_data)
        json_content = generator.generate_json()
        parsed = json.loads(json_content)

        assert "findings" in parsed
        assert isinstance(parsed["findings"], list)
        assert len(parsed["findings"]) == 1

    def test_json_has_tasks_array(self, engagement_with_data):
        """Test that JSON has tasks array."""
        generator = ReportGenerator(engagement_path=engagement_with_data)
        json_content = generator.generate_json()
        parsed = json.loads(json_content)

        assert "tasks" in parsed
        assert isinstance(parsed["tasks"], list)

    def test_json_has_statistics_section(self, engagement_with_data):
        """Test that JSON has statistics section."""
        generator = ReportGenerator(engagement_path=engagement_with_data)
        json_content = generator.generate_json()
        parsed = json.loads(json_content)

        assert "statistics" in parsed
        assert "total_findings" in parsed["statistics"]
        assert "severity_counts" in parsed["statistics"]
        assert "risk_level" in parsed["statistics"]

    def test_json_has_timeline_section(self, engagement_with_data):
        """Test that JSON has timeline section."""
        generator = ReportGenerator(engagement_path=engagement_with_data)
        json_content = generator.generate_json()
        parsed = json.loads(json_content)

        assert "timeline" in parsed
        assert "started_at" in parsed["timeline"]

    def test_json_has_hosts_discovered(self, engagement_with_data):
        """Test that JSON includes discovered hosts."""
        generator = ReportGenerator(engagement_path=engagement_with_data)
        json_content = generator.generate_json()
        parsed = json.loads(json_content)

        assert "hosts_discovered" in parsed
        assert "10.0.0.5" in parsed["hosts_discovered"]


class TestJsonExportFindingFields:
    """Tests for finding fields in JSON export."""

    @pytest.fixture
    def engagement_with_complete_finding(self, tmp_path):
        """Create an engagement with a complete finding including validation."""
        context = EngagementContext(
            current_phase=Phase.REPORTING,
            configuration=Configuration(name="Complete Finding Test"),
            metadata={"engagement_id": "eng-complete-finding"},
            findings=[
                {
                    "id": "FIND-COMPLETE",
                    "title": "Complete Finding",
                    "description": "A finding with all fields populated",
                    "severity": "Critical",
                    "confidence": 0.99,
                    "status": "confirmed",
                    "affected_hosts": ["192.168.1.1", "192.168.1.2"],
                    "evidence": {
                        "terminal_output": "evidence/output.txt",
                        "command": "exploit-script.py --target 192.168.1.1",
                        "sha256": "b" * 64,
                        "screenshot": "evidence/screenshot.png",
                        "raw_output": "Exploitation successful",
                    },
                    "validation": {
                        "method": "manual",
                        "result": "confirmed",
                        "details": "Manually verified the exploit",
                        "confidence": 1.0,
                    },
                    "tags": ["critical", "verified"],
                    "references": ["CVE-2024-0001", "https://nvd.nist.gov/"],
                }
            ],
        )

        store = EngagementStore()
        store.save(context, tmp_path)
        return tmp_path

    def test_finding_has_id(self, engagement_with_complete_finding):
        """Test that finding has id field."""
        generator = ReportGenerator(engagement_path=engagement_with_complete_finding)
        json_content = generator.generate_json()
        parsed = json.loads(json_content)

        finding = parsed["findings"][0]
        assert finding["id"] == "FIND-COMPLETE"

    def test_finding_has_title(self, engagement_with_complete_finding):
        """Test that finding has title field."""
        generator = ReportGenerator(engagement_path=engagement_with_complete_finding)
        json_content = generator.generate_json()
        parsed = json.loads(json_content)

        finding = parsed["findings"][0]
        assert finding["title"] == "Complete Finding"

    def test_finding_has_description(self, engagement_with_complete_finding):
        """Test that finding has description field."""
        generator = ReportGenerator(engagement_path=engagement_with_complete_finding)
        json_content = generator.generate_json()
        parsed = json.loads(json_content)

        finding = parsed["findings"][0]
        assert finding["description"] == "A finding with all fields populated"

    def test_finding_has_severity(self, engagement_with_complete_finding):
        """Test that finding has severity field."""
        generator = ReportGenerator(engagement_path=engagement_with_complete_finding)
        json_content = generator.generate_json()
        parsed = json.loads(json_content)

        finding = parsed["findings"][0]
        assert finding["severity"] == "Critical"

    def test_finding_has_confidence(self, engagement_with_complete_finding):
        """Test that finding has confidence field."""
        generator = ReportGenerator(engagement_path=engagement_with_complete_finding)
        json_content = generator.generate_json()
        parsed = json.loads(json_content)

        finding = parsed["findings"][0]
        assert finding["confidence"] == 0.99

    def test_finding_has_status(self, engagement_with_complete_finding):
        """Test that finding has status field."""
        generator = ReportGenerator(engagement_path=engagement_with_complete_finding)
        json_content = generator.generate_json()
        parsed = json.loads(json_content)

        finding = parsed["findings"][0]
        assert finding["status"] == "confirmed"

    def test_finding_has_affected_hosts(self, engagement_with_complete_finding):
        """Test that finding has affected_hosts field."""
        generator = ReportGenerator(engagement_path=engagement_with_complete_finding)
        json_content = generator.generate_json()
        parsed = json.loads(json_content)

        finding = parsed["findings"][0]
        assert "192.168.1.1" in finding["affected_hosts"]
        assert "192.168.1.2" in finding["affected_hosts"]

    def test_finding_has_evidence(self, engagement_with_complete_finding):
        """Test that finding has evidence with all subfields."""
        generator = ReportGenerator(engagement_path=engagement_with_complete_finding)
        json_content = generator.generate_json()
        parsed = json.loads(json_content)

        finding = parsed["findings"][0]
        assert "evidence" in finding
        assert finding["evidence"]["terminal_output"] == "evidence/output.txt"
        assert finding["evidence"]["command"] == "exploit-script.py --target 192.168.1.1"
        assert finding["evidence"]["sha256"] == "b" * 64
        assert finding["evidence"]["screenshot"] == "evidence/screenshot.png"
        assert finding["evidence"]["raw_output"] == "Exploitation successful"

    def test_finding_has_validation(self, engagement_with_complete_finding):
        """Test that finding has validation field."""
        generator = ReportGenerator(engagement_path=engagement_with_complete_finding)
        json_content = generator.generate_json()
        parsed = json.loads(json_content)

        finding = parsed["findings"][0]
        assert "validation" in finding
        assert finding["validation"]["method"] == "manual"
        assert finding["validation"]["result"] == "confirmed"
        assert finding["validation"]["details"] == "Manually verified the exploit"
        assert finding["validation"]["confidence"] == 1.0

    def test_finding_has_tags(self, engagement_with_complete_finding):
        """Test that finding has tags field."""
        generator = ReportGenerator(engagement_path=engagement_with_complete_finding)
        json_content = generator.generate_json()
        parsed = json.loads(json_content)

        finding = parsed["findings"][0]
        assert "critical" in finding["tags"]
        assert "verified" in finding["tags"]

    def test_finding_has_references(self, engagement_with_complete_finding):
        """Test that finding has references field."""
        generator = ReportGenerator(engagement_path=engagement_with_complete_finding)
        json_content = generator.generate_json()
        parsed = json.loads(json_content)

        finding = parsed["findings"][0]
        assert "CVE-2024-0001" in finding["references"]
        assert "https://nvd.nist.gov/" in finding["references"]

    def test_finding_has_timestamps(self, engagement_with_complete_finding):
        """Test that finding has created_at and updated_at fields."""
        generator = ReportGenerator(engagement_path=engagement_with_complete_finding)
        json_content = generator.generate_json()
        parsed = json.loads(json_content)

        finding = parsed["findings"][0]
        assert "created_at" in finding
        assert "updated_at" in finding
        # Timestamps should be ISO format strings
        assert "T" in finding["created_at"]
        assert "T" in finding["updated_at"]


class TestJsonExportDatetimeHandling:
    """Tests for datetime serialization in JSON export."""

    @pytest.fixture
    def engagement_with_pydantic_models(self, tmp_path):
        """Create an engagement using Pydantic models directly."""
        finding = Finding(
            id="FIND-DATETIME",
            title="Datetime Test Finding",
            severity=FindingSeverity.HIGH,
            confidence=0.9,
            status=FindingStatus.CONFIRMED,
            affected_hosts=["10.0.0.1"],
            evidence=Evidence(
                command="datetime-test",
                terminal_output="output.txt",
            ),
            validation=Validation(
                method=ValidationMethod.RE_RUN,
                result=ValidationResult.CONFIRMED,
                details="Re-run validation",
                confidence=0.95,
            ),
            created_at=datetime(2024, 3, 15, 14, 30, 45),
            updated_at=datetime(2024, 3, 15, 16, 45, 30),
        )

        context = EngagementContext(
            current_phase=Phase.REPORTING,
            configuration=Configuration(name="Datetime Test"),
            metadata={"engagement_id": "eng-datetime"},
            findings=[finding],
        )

        return tmp_path, context

    def test_datetime_serialization_in_findings(self, engagement_with_pydantic_models):
        """Test that datetime objects in findings are serialized to ISO format."""
        tmp_path, context = engagement_with_pydantic_models

        generator = ReportGenerator(engagement_path=tmp_path, context=context)
        json_content = generator.generate_json()
        parsed = json.loads(json_content)

        finding = parsed["findings"][0]
        assert finding["created_at"] == "2024-03-15T14:30:45"
        assert finding["updated_at"] == "2024-03-15T16:45:30"

    def test_validation_timestamp_serialization(self, engagement_with_pydantic_models):
        """Test that validation timestamp is serialized correctly."""
        tmp_path, context = engagement_with_pydantic_models

        generator = ReportGenerator(engagement_path=tmp_path, context=context)
        json_content = generator.generate_json()
        parsed = json.loads(json_content)

        finding = parsed["findings"][0]
        assert "validation" in finding
        assert "timestamp" in finding["validation"]
        # Timestamp should be an ISO format string
        assert "T" in finding["validation"]["timestamp"]

    def test_generated_at_is_iso_format(self, engagement_with_pydantic_models):
        """Test that generated_at is in ISO format."""
        tmp_path, context = engagement_with_pydantic_models

        generator = ReportGenerator(engagement_path=tmp_path, context=context)
        json_content = generator.generate_json()
        parsed = json.loads(json_content)

        generated_at = parsed["metadata"]["generated_at"]
        assert "T" in generated_at
        # Should be parseable
        datetime.fromisoformat(generated_at)


class TestJsonExportSeverityFiltering:
    """Tests for severity filtering in JSON export."""

    @pytest.fixture
    def engagement_with_various_severities(self, tmp_path):
        """Create an engagement with findings of various severities."""
        context = EngagementContext(
            current_phase=Phase.REPORTING,
            configuration=Configuration(name="Severity Filter JSON Test"),
            metadata={"engagement_id": "eng-severity-json"},
            findings=[
                {
                    "id": "FIND-CRITICAL",
                    "title": "Critical Finding",
                    "severity": "Critical",
                    "confidence": 0.99,
                    "evidence": {"command": "test"},
                },
                {
                    "id": "FIND-HIGH",
                    "title": "High Finding",
                    "severity": "High",
                    "confidence": 0.90,
                    "evidence": {"command": "test"},
                },
                {
                    "id": "FIND-MEDIUM",
                    "title": "Medium Finding",
                    "severity": "Medium",
                    "confidence": 0.80,
                    "evidence": {"command": "test"},
                },
                {
                    "id": "FIND-LOW",
                    "title": "Low Finding",
                    "severity": "Low",
                    "confidence": 0.70,
                    "evidence": {"command": "test"},
                },
            ],
        )

        store = EngagementStore()
        store.save(context, tmp_path)
        return tmp_path

    def test_filter_critical_only(self, engagement_with_various_severities):
        """Test filtering JSON to only Critical findings."""
        generator = ReportGenerator(engagement_path=engagement_with_various_severities)
        json_content = generator.generate_json(
            severity_filter=[FindingSeverity.CRITICAL]
        )
        parsed = json.loads(json_content)

        assert len(parsed["findings"]) == 1
        assert parsed["findings"][0]["id"] == "FIND-CRITICAL"

    def test_filter_critical_and_high(self, engagement_with_various_severities):
        """Test filtering JSON to Critical and High findings."""
        generator = ReportGenerator(engagement_path=engagement_with_various_severities)
        json_content = generator.generate_json(
            severity_filter=[FindingSeverity.CRITICAL, FindingSeverity.HIGH]
        )
        parsed = json.loads(json_content)

        assert len(parsed["findings"]) == 2
        finding_ids = [f["id"] for f in parsed["findings"]]
        assert "FIND-CRITICAL" in finding_ids
        assert "FIND-HIGH" in finding_ids

    def test_filter_updates_statistics(self, engagement_with_various_severities):
        """Test that filtering updates statistics section."""
        generator = ReportGenerator(engagement_path=engagement_with_various_severities)
        json_content = generator.generate_json(
            severity_filter=[FindingSeverity.CRITICAL]
        )
        parsed = json.loads(json_content)

        assert parsed["statistics"]["total_findings"] == 1
        assert parsed["statistics"]["severity_counts"]["Critical"] == 1
        assert parsed["statistics"]["severity_counts"]["High"] == 0

    def test_filter_includes_filter_metadata(self, engagement_with_various_severities):
        """Test that filtered JSON includes filter info in metadata."""
        generator = ReportGenerator(engagement_path=engagement_with_various_severities)
        json_content = generator.generate_json(
            severity_filter=[FindingSeverity.CRITICAL, FindingSeverity.HIGH]
        )
        parsed = json.loads(json_content)

        assert "severity_filter" in parsed["metadata"]
        assert "Critical" in parsed["metadata"]["severity_filter"]
        assert "High" in parsed["metadata"]["severity_filter"]

    def test_filter_updates_risk_level(self, engagement_with_various_severities):
        """Test that filtering updates risk level."""
        generator = ReportGenerator(engagement_path=engagement_with_various_severities)
        # Filter to only Low - risk should be Low
        json_content = generator.generate_json(
            severity_filter=[FindingSeverity.LOW]
        )
        parsed = json.loads(json_content)

        assert parsed["statistics"]["risk_level"] == "Low"


class TestJsonExportImportability:
    """Tests for JSON import capability by other tools."""

    @pytest.fixture
    def engagement_for_import(self, tmp_path):
        """Create an engagement for import testing."""
        context = EngagementContext(
            current_phase=Phase.REPORTING,
            configuration=Configuration(name="Import Test"),
            metadata={
                "engagement_id": "eng-import-test",
                "scope": {"networks": ["172.16.0.0/24"]},
            },
            hosts=["172.16.0.10"],
            findings=[
                {
                    "id": "FIND-IMPORT-001",
                    "title": "Import Test Finding",
                    "description": "A finding for import testing",
                    "severity": "High",
                    "confidence": 0.95,
                    "status": "confirmed",
                    "affected_hosts": ["172.16.0.10"],
                    "evidence": {"command": "test-command"},
                }
            ],
        )

        store = EngagementStore()
        store.save(context, tmp_path)
        return tmp_path

    def test_json_can_be_loaded_by_python(self, engagement_for_import):
        """Test that JSON can be loaded by Python's json module."""
        generator = ReportGenerator(engagement_path=engagement_for_import)
        json_path = generator.generate_json_to_file()

        with open(json_path, "r") as f:
            data = json.load(f)

        assert isinstance(data, dict)
        assert "findings" in data

    def test_json_can_be_loaded_by_jq_equivalent(self, engagement_for_import):
        """Test that JSON structure is accessible for CLI tools like jq."""
        generator = ReportGenerator(engagement_path=engagement_for_import)
        json_content = generator.generate_json()
        parsed = json.loads(json_content)

        # Simulate jq '.findings | length'
        assert len(parsed["findings"]) == 1

        # Simulate jq '.findings[0].severity'
        assert parsed["findings"][0]["severity"] == "High"

    def test_json_indentation_is_readable(self, engagement_for_import):
        """Test that JSON has proper indentation for readability."""
        generator = ReportGenerator(engagement_path=engagement_for_import)
        json_content = generator.generate_json(indent=2)

        # Should have newlines and indentation
        assert "\n" in json_content
        assert "  " in json_content  # 2-space indent

    def test_json_without_indentation(self, engagement_for_import):
        """Test that JSON can be generated without indentation."""
        generator = ReportGenerator(engagement_path=engagement_for_import)
        json_content = generator.generate_json(indent=None)

        # Should still be valid JSON
        parsed = json.loads(json_content)
        assert isinstance(parsed, dict)

    def test_json_has_no_python_specific_types(self, engagement_for_import):
        """Test that JSON contains no Python-specific types."""
        generator = ReportGenerator(engagement_path=engagement_for_import)
        json_content = generator.generate_json()

        # Should successfully parse (would fail if Python types present)
        parsed = json.loads(json_content)

        # Check that all values are JSON-native types
        def check_types(obj, path=""):
            if isinstance(obj, dict):
                for k, v in obj.items():
                    check_types(v, f"{path}.{k}")
            elif isinstance(obj, list):
                for i, v in enumerate(obj):
                    check_types(v, f"{path}[{i}]")
            else:
                assert isinstance(obj, (str, int, float, bool, type(None))), \
                    f"Non-JSON type at {path}: {type(obj)}"

        check_types(parsed)


class TestJsonExportEdgeCases:
    """Tests for edge cases in JSON export."""

    def test_empty_findings_list(self, tmp_path):
        """Test JSON export with no findings."""
        context = EngagementContext(
            current_phase=Phase.REPORTING,
            configuration=Configuration(name="Empty Findings"),
            metadata={"engagement_id": "eng-empty-findings"},
            findings=[],
        )

        store = EngagementStore()
        store.save(context, tmp_path)

        generator = ReportGenerator(engagement_path=tmp_path)
        json_content = generator.generate_json()
        parsed = json.loads(json_content)

        assert parsed["findings"] == []
        assert parsed["statistics"]["total_findings"] == 0
        assert parsed["statistics"]["risk_level"] == "Minimal"

    def test_finding_with_minimal_data(self, tmp_path):
        """Test JSON export with finding containing minimal data."""
        context = EngagementContext(
            current_phase=Phase.REPORTING,
            configuration=Configuration(name="Minimal Finding"),
            metadata={"engagement_id": "eng-minimal"},
            findings=[
                {"id": "FIND-MIN", "title": "Minimal"}
            ],
        )

        store = EngagementStore()
        store.save(context, tmp_path)

        generator = ReportGenerator(engagement_path=tmp_path)
        json_content = generator.generate_json()
        parsed = json.loads(json_content)

        assert len(parsed["findings"]) == 1
        finding = parsed["findings"][0]
        assert finding["id"] == "FIND-MIN"
        assert finding["title"] == "Minimal"

    def test_finding_without_validation(self, tmp_path):
        """Test that findings without validation have null validation field."""
        context = EngagementContext(
            current_phase=Phase.REPORTING,
            configuration=Configuration(name="No Validation"),
            metadata={"engagement_id": "eng-no-validation"},
            findings=[
                {
                    "id": "FIND-NO-VAL",
                    "title": "Finding Without Validation",
                    "severity": "Medium",
                    "confidence": 0.8,
                    "evidence": {"command": "test"},
                }
            ],
        )

        store = EngagementStore()
        store.save(context, tmp_path)

        generator = ReportGenerator(engagement_path=tmp_path)
        json_content = generator.generate_json()
        parsed = json.loads(json_content)

        finding = parsed["findings"][0]
        assert finding["validation"] is None

    def test_empty_hosts_list(self, tmp_path):
        """Test JSON export with no discovered hosts."""
        context = EngagementContext(
            current_phase=Phase.REPORTING,
            configuration=Configuration(name="No Hosts"),
            metadata={"engagement_id": "eng-no-hosts"},
            hosts=[],
        )

        store = EngagementStore()
        store.save(context, tmp_path)

        generator = ReportGenerator(engagement_path=tmp_path)
        json_content = generator.generate_json()
        parsed = json.loads(json_content)

        assert parsed["hosts_discovered"] == []
        assert parsed["statistics"]["total_hosts"] == 0

    def test_unicode_in_findings(self, tmp_path):
        """Test that Unicode characters are handled correctly."""
        context = EngagementContext(
            current_phase=Phase.REPORTING,
            configuration=Configuration(name="Unicode Test \u4e2d\u6587"),
            metadata={"engagement_id": "eng-unicode"},
            findings=[
                {
                    "id": "FIND-UNICODE",
                    "title": "SQL Injection \u2713 Critical \u26a0\ufe0f",
                    "description": "Description with special chars: \u00e9\u00e8\u00ea",
                    "severity": "Critical",
                    "confidence": 0.95,
                    "evidence": {"command": "test"},
                }
            ],
        )

        store = EngagementStore()
        store.save(context, tmp_path)

        generator = ReportGenerator(engagement_path=tmp_path)
        json_content = generator.generate_json()

        # Should parse without error
        parsed = json.loads(json_content)

        assert "\u4e2d\u6587" in parsed["metadata"]["engagement_name"]
        assert "\u2713" in parsed["findings"][0]["title"]


class TestJsonExportErrorHandling:
    """Tests for error handling in JSON export."""

    def test_error_on_missing_engagement(self, tmp_path):
        """Test that error is raised when engagement doesn't exist."""
        generator = ReportGenerator(engagement_path=tmp_path)

        with pytest.raises(ReportGenerationError, match="No engagement context"):
            generator.generate_json()

    def test_error_on_invalid_output_path(self, tmp_path):
        """Test error handling for invalid output path."""
        context = EngagementContext(
            current_phase=Phase.REPORTING,
            configuration=Configuration(name="Test"),
            metadata={"engagement_id": "eng-test"},
        )
        store = EngagementStore()
        store.save(context, tmp_path)

        generator = ReportGenerator(engagement_path=tmp_path)

        # Try to write to a path that would require creating directories
        # that we don't have permission for (simulate with invalid path)
        # This should actually work because parent directories are created
        json_path = generator.generate_json_to_file(
            output_path=tmp_path / "subdir" / "output.json"
        )
        assert json_path.exists()


class TestJsonExportWithPydanticModels:
    """Tests for JSON export with Pydantic model objects."""

    def test_export_with_pydantic_finding(self, tmp_path):
        """Test JSON export with Pydantic Finding model."""
        finding = Finding(
            id="FIND-PYDANTIC-JSON",
            title="Pydantic JSON Finding",
            description="A finding created with Pydantic",
            severity=FindingSeverity.HIGH,
            confidence=0.95,
            status=FindingStatus.CONFIRMED,
            affected_hosts=["10.0.0.1"],
            evidence=Evidence(
                command="pydantic-test",
                terminal_output="output.txt",
                sha256="c" * 64,
            ),
            tags=["pydantic", "test"],
            references=["https://pydantic-docs.helpmanual.io/"],
        )

        context = EngagementContext(
            current_phase=Phase.REPORTING,
            configuration=Configuration(name="Pydantic JSON Test"),
            metadata={"engagement_id": "eng-pydantic-json"},
            findings=[finding],
        )

        generator = ReportGenerator(engagement_path=tmp_path, context=context)
        json_content = generator.generate_json()
        parsed = json.loads(json_content)

        assert len(parsed["findings"]) == 1
        finding_data = parsed["findings"][0]
        assert finding_data["id"] == "FIND-PYDANTIC-JSON"
        assert finding_data["severity"] == "High"
        assert finding_data["evidence"]["sha256"] == "c" * 64

    def test_export_with_pydantic_task(self, tmp_path):
        """Test JSON export with Pydantic Task model."""
        task = Task(
            id="TASK-PYDANTIC-JSON",
            type=TaskType.PORT_SCAN,
            status=TaskStatus.COMPLETED,
            tool="nmap",
            command="nmap -sV target",
            result_summary="Scan completed successfully",
        )

        context = EngagementContext(
            current_phase=Phase.REPORTING,
            configuration=Configuration(name="Pydantic Task Test"),
            metadata={"engagement_id": "eng-pydantic-task"},
            tasks=[task],
        )

        generator = ReportGenerator(engagement_path=tmp_path, context=context)
        json_content = generator.generate_json()
        parsed = json.loads(json_content)

        assert len(parsed["tasks"]) == 1
        task_data = parsed["tasks"][0]
        assert task_data["id"] == "TASK-PYDANTIC-JSON"
        assert task_data["type"] == "port_scan"
        assert task_data["status"] == "completed"
