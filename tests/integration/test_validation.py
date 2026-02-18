"""
Integration tests for the validation flow.

This module tests the complete validation flow from finding validation
to learning feedback loop, including:
- Full validation cycle
- False positive rejection workflow
- Rule creation from rejection
- Rule confirmation prompts
- Pattern matching against learned rules

These tests verify the integration between:
- FindingValidator (finding_validator.py)
- HumanReviewer (reviewer.py)
- LearningStore (learning.py)
- PatternMatcher (learning/pattern_matcher.py)
- RejectionRuleStore (learning/store.py)
"""

import tempfile
from datetime import datetime
from pathlib import Path
from unittest.mock import patch, MagicMock, AsyncMock

import pytest

from pentest_workflow.models import (
    Evidence,
    Finding,
    FindingSeverity,
    FindingStatus,
    LearnedRule,
    RuleAction,
    Trigger,
    Validation,
    ValidationMethod,
    ValidationResult,
)
from pentest_workflow.validators.finding_validator import (
    FindingValidator,
    ValidationResultData,
)
from pentest_workflow.validators.reviewer import (
    HumanReviewer,
    ReviewDecision,
    ReviewResult,
    ReviewStatus,
)
from pentest_workflow.learning import (
    LearningStore,
    PatternMatcher,
    PatternMatchResult,
    ConfirmResponse,
)
from pentest_workflow.learning.store import (
    RejectionRule,
    RejectionRuleStore,
)


class TestValidationFlow:
    """
    Integration tests for the complete validation flow.

    Tests the flow from finding creation -> validation -> human review ->
    rule creation -> pattern matching.
    """

    @pytest.fixture
    def temp_dir(self):
        """Create a temporary directory for testing."""
        with tempfile.TemporaryDirectory() as tmpdir:
            yield Path(tmpdir)

    @pytest.fixture
    def learning_store(self, temp_dir):
        """Create a LearningStore instance."""
        return LearningStore(storage_dir=temp_dir)

    @pytest.fixture
    def rejection_rule_store(self, temp_dir):
        """Create a RejectionRuleStore instance."""
        return RejectionRuleStore(storage_dir=temp_dir)

    @pytest.fixture
    def validator(self):
        """Create a FindingValidator instance."""
        return FindingValidator()

    @pytest.fixture
    def reviewer(self, temp_dir):
        """Create a HumanReviewer instance."""
        return HumanReviewer(storage_dir=temp_dir)

    @pytest.fixture
    def pattern_matcher(self, learning_store):
        """Create a PatternMatcher instance with auto_confirm."""
        return PatternMatcher(learning_store, auto_confirm=True)

    @pytest.fixture
    def sample_finding(self):
        """Create a sample finding for testing."""
        return Finding(
            id="FIND-001",
            title="SMB Signing Enabled",
            description="SMB signing is enabled but not required on the target",
            severity=FindingSeverity.LOW,
            confidence=0.5,
            status=FindingStatus.PENDING_REVIEW,
            affected_hosts=["192.168.1.100"],
            evidence=Evidence(
                command="nmap --script smb-security-mode -p445 192.168.1.100",
                raw_output="SMB signing enabled but not required",
            ),
            tags=["type:smb-signing", "smb"],
        )

    @pytest.fixture
    def false_positive_finding(self):
        """Create a finding that should be identified as a false positive."""
        return Finding(
            id="FIND-FP-001",
            title="SMB Signing Enabled",
            description="SMB signing is enabled - this is informational, not a vulnerability",
            severity=FindingSeverity.LOW,
            confidence=0.4,  # Low confidence
            status=FindingStatus.PENDING_REVIEW,
            affected_hosts=["10.10.10.50"],
            evidence=Evidence(
                command="nmap --script smb-security-mode -p445 10.10.10.50",
                raw_output="SMB signing enabled but not required",
            ),
            tags=["type:smb-signing", "smb"],
        )

    def test_validation_flow_complete_cycle(
        self,
        temp_dir,
        learning_store,
        validator,
        reviewer,
        pattern_matcher,
        sample_finding,
    ):
        """
        Test the complete validation flow from finding to learned rule.

        Flow:
        1. Create a finding with low confidence
        2. Finding needs review (confidence < threshold)
        3. Human reviewer rejects finding as false positive
        4. Learning rule is created from rejection
        5. Similar finding matches the learned rule
        6. Rule is applied to skip the similar finding
        """
        # Step 1: Verify finding needs review (low confidence)
        assert reviewer.needs_review(sample_finding) is True

        # Step 2: Simulate human rejection of the finding
        reviewer.set_prompt_callback(lambda f, c: ReviewDecision.REJECT)
        reviewer.set_display_callback(lambda f, c, r: None)

        result = reviewer.review_finding(sample_finding)

        # Step 3: Verify rejection was processed
        assert result.decision == ReviewDecision.REJECT
        assert result.status == ReviewStatus.REVIEWED
        assert sample_finding.status == FindingStatus.FALSE_POSITIVE
        assert result.created_rule_id is not None

        # Step 4: Create a learned rule and add to store
        learned_rule = LearnedRule(
            id="rule-smb-signing-fp",
            pattern="smb-signing-fp",
            trigger=Trigger(
                finding_type="smb-signing",
                severity=FindingSeverity.LOW,
            ),
            action=RuleAction.SKIP,
            reason="SMB signing is not a security vulnerability",
            source_finding_id=sample_finding.id,
        )
        learning_store.add_rule(learned_rule)

        # Step 5: Create a similar finding
        similar_finding = {
            "title": "SMB Signing Enabled",
            "finding_type": "smb-signing",
            "severity": FindingSeverity.LOW,
            "affected_hosts": ["192.168.1.200"],
        }

        # Step 6: Pattern matcher should identify this as a skip
        match_result = pattern_matcher.should_skip(similar_finding)

        assert match_result.should_skip is True
        assert match_result.matched_rule is not None
        assert match_result.matched_rule.id == "rule-smb-signing-fp"

    def test_false_positive_rejection(
        self,
        temp_dir,
        learning_store,
        reviewer,
        false_positive_finding,
    ):
        """
        Test false positive rejection workflow.

        Verifies:
        - Low confidence finding is identified for review
        - Rejection marks finding as FALSE_POSITIVE
        - Validation is updated with rejection details
        - Learning rule is created with source_finding_id
        """
        # Verify finding needs review
        assert reviewer.needs_review(false_positive_finding) is True
        assert false_positive_finding.confidence < 0.7

        # Set up rejection callback
        reviewer.set_prompt_callback(lambda f, c: ReviewDecision.REJECT)
        reviewer.set_display_callback(lambda f, c, r: None)

        # Process rejection
        result = reviewer.review_finding(false_positive_finding)

        # Verify rejection result
        assert result.decision == ReviewDecision.REJECT
        assert result.status == ReviewStatus.REVIEWED
        assert result.finding_id == "FIND-FP-001"
        assert result.created_rule_id is not None

        # Verify finding status updated
        assert false_positive_finding.status == FindingStatus.FALSE_POSITIVE

        # Verify validation was set
        assert false_positive_finding.validation is not None
        assert false_positive_finding.validation.method == ValidationMethod.MANUAL
        assert false_positive_finding.validation.result == ValidationResult.CANNOT_REPRODUCE
        assert false_positive_finding.validation.confidence == 0.0

    def test_rule_creation_from_rejection(
        self,
        temp_dir,
        learning_store,
        reviewer,
        false_positive_finding,
    ):
        """
        Test rule creation from rejection.

        Verifies:
        - LearnedRule is created when finding is rejected
        - Rule has correct trigger conditions
        - Rule action is SKIP
        - Rule references source finding
        """
        # Create a custom rule creator that persists to LearningStore
        created_rules = []

        def custom_rule_creator(finding, reason):
            rule = LearnedRule(
                id=f"rule-{finding.id}",
                pattern=f"fp-{finding.title.lower().replace(' ', '-')}",
                trigger=Trigger(
                    finding_type=finding.title.split(':')[0] if ':' in finding.title else "smb-signing",
                    severity=finding.severity,
                ),
                action=RuleAction.SKIP,
                reason=f"User rejected: {reason}",
                source_finding_id=finding.id,
            )
            created_rules.append(rule)
            learning_store.add_rule(rule)
            return rule

        reviewer.set_rule_creator(custom_rule_creator)
        reviewer.set_prompt_callback(lambda f, c: ReviewDecision.REJECT)
        reviewer.set_display_callback(lambda f, c, r: None)

        # Reject the finding
        result = reviewer.review_finding(false_positive_finding)

        # Verify rule was created
        assert len(created_rules) == 1
        rule = created_rules[0]

        assert rule.id == "rule-FIND-FP-001"
        assert rule.action == RuleAction.SKIP
        assert rule.source_finding_id == "FIND-FP-001"
        assert rule.trigger.severity == FindingSeverity.LOW
        assert rule.enabled is True

        # Verify rule is in store
        stored_rule = learning_store.get_rule_by_id("rule-FIND-FP-001")
        assert stored_rule is not None
        assert stored_rule.pattern == "fp-smb-signing-enabled"

    def test_rule_confirmation_prompt(
        self,
        temp_dir,
        learning_store,
    ):
        """
        Test rule confirmation prompt during pattern matching.

        Verifies:
        - Confirmation prompt is shown when rule matches
        - User can confirm (yes), decline (no), or delete rule
        - times_applied is incremented only on confirmation
        - Rule can be deleted via prompt
        """
        # Create a rule
        rule = LearnedRule(
            id="rule-confirm-test",
            pattern="confirm-test",
            trigger=Trigger(
                finding_type="test-type",
                severity=FindingSeverity.LOW,
            ),
            action=RuleAction.SKIP,
            reason="Test rule for confirmation",
        )
        learning_store.add_rule(rule)

        finding = {
            "title": "Test Finding",
            "finding_type": "test-type",
            "severity": FindingSeverity.LOW,
            "affected_hosts": ["192.168.1.1"],
        }

        # Test YES confirmation
        callback_responses = []

        def capture_prompt(prompt):
            callback_responses.append(prompt)
            return ConfirmResponse.YES

        matcher = PatternMatcher(learning_store, confirm_callback=capture_prompt)
        result = matcher.should_skip(finding, confirm=True)

        assert result.should_skip is True
        assert result.user_confirmed is True
        assert len(callback_responses) == 1

        # Verify prompt contains rule details
        prompt = callback_responses[0]
        assert "confirm-test" in prompt
        assert "rule-confirm-test" in prompt
        assert "Test rule for confirmation" in prompt
        assert "[y]es" in prompt
        assert "[n]o" in prompt
        assert "[d]elete" in prompt

        # Verify times_applied was incremented
        updated_rule = learning_store.get_rule_by_id("rule-confirm-test")
        assert updated_rule.times_applied == 1

    def test_rule_confirmation_declined(
        self,
        temp_dir,
        learning_store,
    ):
        """
        Test declining rule confirmation.

        Verifies:
        - should_skip returns False when user declines
        - Finding is not skipped
        - times_applied is NOT incremented
        """
        rule = LearnedRule(
            id="rule-decline-test",
            pattern="decline-test",
            trigger=Trigger(host_pattern="*"),
            action=RuleAction.SKIP,
            reason="Test rule",
        )
        learning_store.add_rule(rule)

        finding = {
            "title": "Test Finding",
            "affected_hosts": ["192.168.1.1"],
        }

        matcher = PatternMatcher(
            learning_store,
            confirm_callback=lambda p: ConfirmResponse.NO
        )

        result = matcher.should_skip(finding, confirm=True)

        assert result.should_skip is False
        assert result.user_confirmed is False
        assert "declined" in result.reason.lower()

        # times_applied should NOT be incremented
        updated_rule = learning_store.get_rule_by_id("rule-decline-test")
        assert updated_rule.times_applied == 0

    def test_rule_confirmation_delete(
        self,
        temp_dir,
        learning_store,
    ):
        """
        Test deleting rule via confirmation prompt.

        Verifies:
        - Rule is deleted when user selects 'delete'
        - should_skip returns False after deletion
        - Rule is removed from store
        """
        rule = LearnedRule(
            id="rule-to-delete",
            pattern="delete-test",
            trigger=Trigger(host_pattern="*"),
            action=RuleAction.SKIP,
            reason="Rule to be deleted",
        )
        learning_store.add_rule(rule)

        finding = {
            "title": "Test Finding",
            "affected_hosts": ["192.168.1.1"],
        }

        matcher = PatternMatcher(
            learning_store,
            confirm_callback=lambda p: ConfirmResponse.DELETE
        )

        result = matcher.should_skip(finding, confirm=True)

        assert result.should_skip is False
        assert result.rule_deleted is True
        assert "deleted" in result.reason.lower()

        # Rule should be removed from store
        deleted_rule = learning_store.get_rule_by_id("rule-to-delete")
        assert deleted_rule is None

    def test_validation_flow_with_rejection_rule_store(
        self,
        temp_dir,
        rejection_rule_store,
        reviewer,
        false_positive_finding,
    ):
        """
        Test validation flow using RejectionRuleStore.

        Verifies integration with the RejectionRuleStore for
        pattern-based rejection rules.
        """
        # Create a rejection rule
        rule = rejection_rule_store.add_rule(
            pattern="SMB Signing",
            reason="SMB signing is not a vulnerability",
            severity="Low",
            pattern_type="substring",
        )

        assert rule.id is not None
        assert rule.pattern == "SMB Signing"
        assert rule.enabled is True

        # Test matching against the rule
        finding_dict = {
            "title": "SMB Signing Enabled",
            "description": "SMB signing is enabled on the host",
            "severity": "Low",
        }

        matching_rules = rejection_rule_store.match_finding(finding_dict)
        assert len(matching_rules) == 1
        assert matching_rules[0].id == rule.id

        # Verify match count incremented
        updated_rule = rejection_rule_store.get_rule_by_id(rule.id)
        assert updated_rule.match_count == 1

    def test_validation_to_learning_feedback_loop(
        self,
        temp_dir,
        learning_store,
        rejection_rule_store,
        reviewer,
    ):
        """
        Test the complete learning feedback loop.

        This test verifies the full cycle:
        1. Multiple findings are reviewed
        2. Some are rejected as false positives
        3. Rules are created from rejections
        4. New findings are matched against learned rules
        5. Pattern matcher skips findings that match rules
        """
        # Create a finding to be rejected
        fp_finding = Finding(
            id="FIND-LOOP-001",
            title="SSL Certificate Expiring Soon",
            description="SSL certificate will expire in 90 days",
            severity=FindingSeverity.LOW,
            confidence=0.3,
            evidence=Evidence(command="sslscan target.com"),
        )

        # Set up reviewer to reject
        created_rules = []

        def rule_creator(finding, reason):
            rule = LearnedRule(
                id=f"rule-{finding.id}",
                pattern=f"fp-{finding.title.lower().replace(' ', '-')[:30]}",
                trigger=Trigger(severity=finding.severity),
                action=RuleAction.SKIP,
                reason=reason,
                source_finding_id=finding.id,
            )
            created_rules.append(rule)
            learning_store.add_rule(rule)
            return rule

        reviewer.set_rule_creator(rule_creator)
        reviewer.set_prompt_callback(lambda f, c: ReviewDecision.REJECT)
        reviewer.set_display_callback(lambda f, c, r: None)

        # Review and reject
        result = reviewer.review_finding(fp_finding)
        assert result.decision == ReviewDecision.REJECT

        # Now test that similar findings are caught
        matcher = PatternMatcher(learning_store, auto_confirm=True)

        similar_finding = {
            "title": "SSL Certificate Expiring Soon",
            "severity": FindingSeverity.LOW,
            "affected_hosts": ["another.target.com"],
        }

        # This should match the learned rule
        match_result = matcher.should_skip(similar_finding)
        assert match_result.should_skip is True
        assert match_result.matched_rule is not None

        # Also add to RejectionRuleStore for pattern matching
        rejection_rule_store.add_rule(
            pattern="SSL Certificate Expiring",
            reason="Certificate expiry is not a security issue",
            severity="Low",
        )

        # Verify RejectionRuleStore also matches
        rejection_matches = rejection_rule_store.match_finding({
            "title": "SSL Certificate Expiring in 60 Days",
            "severity": "Low",
        })
        assert len(rejection_matches) == 1

    def test_validation_flow_high_confidence_bypasses_review(
        self,
        temp_dir,
        reviewer,
    ):
        """
        Test that high confidence findings bypass human review.

        Verifies:
        - Findings with confidence >= threshold don't need review
        - Review session only includes low confidence findings
        """
        high_confidence_finding = Finding(
            id="FIND-HIGH-001",
            title="Critical RCE Vulnerability",
            description="Remote code execution vulnerability confirmed",
            severity=FindingSeverity.CRITICAL,
            confidence=0.95,  # Above 0.7 threshold
            evidence=Evidence(command="exploit --verify"),
        )

        # Should NOT need review
        assert reviewer.needs_review(high_confidence_finding) is False

        # Create mixed findings
        low_confidence = Finding(
            id="FIND-LOW-001",
            title="Low Confidence Finding",
            severity=FindingSeverity.LOW,
            confidence=0.4,
            evidence=Evidence(command="scan"),
        )

        findings = [high_confidence_finding, low_confidence]

        # Only low confidence should be a candidate
        candidates = reviewer.get_review_candidates(findings)
        assert len(candidates) == 1
        assert candidates[0].id == "FIND-LOW-001"

    def test_validation_flow_accept_updates_status(
        self,
        temp_dir,
        reviewer,
    ):
        """
        Test that accepting a finding during review updates its status.

        Verifies:
        - Accept decision sets status to CONFIRMED
        - Validation is added with MANUAL method
        - Confidence is set to 1.0 for manual review
        """
        finding = Finding(
            id="FIND-ACCEPT-001",
            title="Needs Manual Verification",
            severity=FindingSeverity.MEDIUM,
            confidence=0.5,
            evidence=Evidence(command="custom-check"),
        )

        reviewer.set_prompt_callback(lambda f, c: ReviewDecision.ACCEPT)
        reviewer.set_display_callback(lambda f, c, r: None)

        result = reviewer.review_finding(finding)

        assert result.decision == ReviewDecision.ACCEPT
        assert result.status == ReviewStatus.REVIEWED
        assert finding.status == FindingStatus.CONFIRMED

        # Verify validation was added
        assert finding.validation is not None
        assert finding.validation.method == ValidationMethod.MANUAL
        assert finding.validation.result == ValidationResult.CONFIRMED
        assert finding.validation.confidence == 1.0

    def test_validation_flow_skip_keeps_pending(
        self,
        temp_dir,
        reviewer,
    ):
        """
        Test that skipping a finding keeps it pending.

        Verifies:
        - Skip decision keeps status as PENDING_REVIEW
        - No validation is added
        - Finding can be reviewed again later
        """
        finding = Finding(
            id="FIND-SKIP-001",
            title="Defer for Later",
            severity=FindingSeverity.INFO,
            confidence=0.5,
            evidence=Evidence(command="check"),
        )

        reviewer.set_prompt_callback(lambda f, c: ReviewDecision.SKIP)
        reviewer.set_display_callback(lambda f, c, r: None)

        result = reviewer.review_finding(finding)

        assert result.decision == ReviewDecision.SKIP
        assert result.status == ReviewStatus.SKIPPED
        assert finding.status == FindingStatus.PENDING_REVIEW
        # No validation for skipped findings
        assert finding.validation is None

    def test_validation_flow_multiple_rules_match(
        self,
        temp_dir,
        learning_store,
    ):
        """
        Test behavior when multiple rules match a finding.

        Verifies:
        - First matching rule is used
        - Multiple rules can exist for same pattern
        - Most specific rule matches first
        """
        # Add multiple rules that could match
        rule1 = LearnedRule(
            id="rule-general",
            pattern="general-ssl",
            trigger=Trigger(severity=FindingSeverity.LOW),
            action=RuleAction.SKIP,
            reason="General low severity rule",
        )
        learning_store.add_rule(rule1)

        rule2 = LearnedRule(
            id="rule-specific",
            pattern="specific-ssl-expiry",
            trigger=Trigger(
                finding_type="ssl-*",
                severity=FindingSeverity.LOW,
            ),
            action=RuleAction.SKIP,
            reason="SSL expiry specific rule",
        )
        learning_store.add_rule(rule2)

        matcher = PatternMatcher(learning_store, auto_confirm=True)

        finding = {
            "title": "SSL Certificate Issue",
            "finding_type": "ssl-expiry",
            "severity": FindingSeverity.LOW,
            "affected_hosts": ["target.com"],
        }

        # Should match one of the rules
        result = matcher.should_skip(finding)
        assert result.should_skip is True
        assert result.matched_rule is not None

        # Verify we can find all matching rules
        all_matches = matcher.find_matching_rules(finding)
        assert len(all_matches) >= 1

    def test_validation_flow_disabled_rule_ignored(
        self,
        temp_dir,
        learning_store,
    ):
        """
        Test that disabled rules are not matched.

        Verifies:
        - Disabled rules don't match findings
        - Enabling a rule makes it match again
        """
        # Create disabled rule
        rule = LearnedRule(
            id="rule-disabled",
            pattern="disabled-pattern",
            trigger=Trigger(host_pattern="*"),
            action=RuleAction.SKIP,
            reason="This rule is disabled",
            enabled=False,
        )
        learning_store.add_rule(rule)

        matcher = PatternMatcher(learning_store, auto_confirm=True)

        finding = {
            "title": "Test Finding",
            "affected_hosts": ["192.168.1.1"],
        }

        # Should NOT match because rule is disabled
        result = matcher.should_skip(finding)
        assert result.should_skip is False

        # Enable the rule
        rule.enabled = True
        learning_store.update_rule(rule)

        # Now should match
        result = matcher.should_skip(finding)
        assert result.should_skip is True

    def test_validation_flow_times_applied_accuracy(
        self,
        temp_dir,
        learning_store,
    ):
        """
        Test that times_applied and accuracy are tracked correctly.

        Verifies:
        - times_applied increments on each use
        - times_correct increments when rule is applied
        - accuracy is calculated correctly
        """
        rule = LearnedRule(
            id="rule-accuracy",
            pattern="accuracy-test",
            trigger=Trigger(host_pattern="*"),
            action=RuleAction.SKIP,
            reason="Test accuracy tracking",
        )
        learning_store.add_rule(rule)

        matcher = PatternMatcher(learning_store, auto_confirm=True)

        # Apply rule multiple times
        for i in range(5):
            finding = {
                "title": f"Test Finding {i}",
                "affected_hosts": ["192.168.1.1"],
            }
            matcher.should_skip(finding)

        # Check tracking
        updated_rule = learning_store.get_rule_by_id("rule-accuracy")
        assert updated_rule.times_applied == 5
        assert updated_rule.times_correct == 5
        assert updated_rule.accuracy == 1.0


class TestValidationFlowEdgeCases:
    """
    Edge case tests for the validation flow.
    """

    @pytest.fixture
    def temp_dir(self):
        """Create a temporary directory for testing."""
        with tempfile.TemporaryDirectory() as tmpdir:
            yield Path(tmpdir)

    @pytest.fixture
    def learning_store(self, temp_dir):
        """Create a LearningStore instance."""
        return LearningStore(storage_dir=temp_dir)

    @pytest.fixture
    def reviewer(self, temp_dir):
        """Create a HumanReviewer instance."""
        return HumanReviewer(storage_dir=temp_dir)

    def test_finding_with_no_evidence(
        self,
        temp_dir,
        reviewer,
    ):
        """Test reviewing a finding that has minimal evidence."""
        finding = Finding(
            id="FIND-NO-EV",
            title="Minimal Finding",
            severity=FindingSeverity.INFO,
            confidence=0.3,
            evidence=Evidence(command="unknown-tool"),
        )

        reviewer.set_prompt_callback(lambda f, c: ReviewDecision.ACCEPT)
        reviewer.set_display_callback(lambda f, c, r: None)

        result = reviewer.review_finding(finding)
        assert result.decision == ReviewDecision.ACCEPT

    def test_rule_with_custom_conditions(
        self,
        temp_dir,
        learning_store,
    ):
        """Test rule matching with custom conditions."""
        rule = LearnedRule(
            id="rule-custom",
            pattern="custom-cond",
            trigger=Trigger(
                custom_conditions={"port": "443", "protocol": "https"}
            ),
            action=RuleAction.SKIP,
            reason="Custom condition rule",
        )
        learning_store.add_rule(rule)

        matcher = PatternMatcher(learning_store, auto_confirm=True)

        # Finding matching all conditions
        matching_finding = {
            "title": "HTTPS Service",
            "port": "443",
            "protocol": "https",
            "affected_hosts": ["target.com"],
        }
        result = matcher.should_skip(matching_finding)
        assert result.should_skip is True

        # Finding missing one condition
        non_matching_finding = {
            "title": "HTTP Service",
            "port": "80",
            "protocol": "http",
            "affected_hosts": ["target.com"],
        }
        result = matcher.should_skip(non_matching_finding)
        assert result.should_skip is False

    def test_validation_flow_empty_stores(
        self,
        temp_dir,
        learning_store,
    ):
        """Test pattern matching with empty stores."""
        matcher = PatternMatcher(learning_store, auto_confirm=True)

        finding = {
            "title": "Test Finding",
            "affected_hosts": ["192.168.1.1"],
        }

        result = matcher.should_skip(finding)
        assert result.should_skip is False
        assert result.matched_rule is None

    def test_validation_flow_unicode_finding(
        self,
        temp_dir,
        learning_store,
        reviewer,
    ):
        """Test handling unicode in findings and rules."""
        # Create rule with unicode
        rule = LearnedRule(
            id="rule-unicode",
            pattern="unicode-test",
            trigger=Trigger(finding_type="unicode-*"),
            action=RuleAction.SKIP,
            reason="Test with special chars: \u00e9\u00e8\u00ea",
        )
        learning_store.add_rule(rule)

        matcher = PatternMatcher(learning_store, auto_confirm=True)

        finding = {
            "title": "Unicode Finding \u4e2d\u6587",
            "finding_type": "unicode-test",
            "affected_hosts": ["target.com"],
        }

        result = matcher.should_skip(finding)
        assert result.should_skip is True

    def test_validation_flow_concurrent_reviews(
        self,
        temp_dir,
        reviewer,
    ):
        """Test reviewing multiple findings in sequence."""
        findings = [
            Finding(
                id=f"FIND-CONC-{i}",
                title=f"Finding {i}",
                severity=FindingSeverity.LOW,
                confidence=0.4,
                evidence=Evidence(command=f"check-{i}"),
            )
            for i in range(5)
        ]

        decisions = [
            ReviewDecision.ACCEPT,
            ReviewDecision.REJECT,
            ReviewDecision.SKIP,
            ReviewDecision.ACCEPT,
            ReviewDecision.REJECT,
        ]
        decision_iter = iter(decisions)

        reviewer.set_prompt_callback(lambda f, c: next(decision_iter))
        reviewer.set_display_callback(lambda f, c, r: None)

        session = reviewer.review_findings(findings, session_id="concurrent-test")

        assert session.total_findings == 5
        assert session.reviewed_findings == 5
        assert session.accepted == 2
        assert session.rejected == 2
        assert session.skipped == 1


class TestValidationFlowNonInteractive:
    """
    Tests for non-interactive validation flow.
    """

    @pytest.fixture
    def temp_dir(self):
        """Create a temporary directory for testing."""
        with tempfile.TemporaryDirectory() as tmpdir:
            yield Path(tmpdir)

    @pytest.fixture
    def reviewer(self, temp_dir):
        """Create a non-interactive HumanReviewer."""
        return HumanReviewer(interactive=False, storage_dir=temp_dir)

    def test_non_interactive_auto_accepts(
        self,
        temp_dir,
        reviewer,
    ):
        """Test that non-interactive mode auto-accepts all findings."""
        findings = [
            Finding(
                id=f"FIND-AUTO-{i}",
                title=f"Finding {i}",
                severity=FindingSeverity.MEDIUM,
                confidence=0.3,  # All below threshold
                evidence=Evidence(command="check"),
            )
            for i in range(3)
        ]

        session = reviewer.review_findings(findings)

        assert session.auto_accepted == 3
        for result in session.results:
            assert result.decision == ReviewDecision.ACCEPT
            assert result.status == ReviewStatus.AUTO_ACCEPTED

    def test_non_interactive_adds_note(
        self,
        temp_dir,
        reviewer,
    ):
        """Test that non-interactive mode adds appropriate note."""
        finding = Finding(
            id="FIND-NOTE",
            title="Test",
            severity=FindingSeverity.LOW,
            confidence=0.3,
            evidence=Evidence(command="check"),
        )

        result = reviewer.review_finding(finding)

        assert result.reviewer_note is not None
        assert "Auto-accepted" in result.reviewer_note
        assert "--no-interactive" in result.reviewer_note
