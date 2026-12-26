"""
Unit Tests for Human Review Labelling and Adjudication Workflow.

Verifies:
1. Detection of unlabelled review slots.
2. Flagging of missing rationale and evidence.
3. Detection of invalid priority labels.
4. Identification of dual-reviewer disagreements.
5. Exclusion of unapproved findings from ML training pools.
"""

import csv
from pathlib import Path
import tempfile
import pytest

from app.validate_human_labels import audit_reviews, VALID_PRIORITIES


def test_validation_workflow_identifies_unlabelled_and_invalid():
    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_path = Path(tmp_dir)
        rev_csv = tmp_path / "reviewer_labels.csv"
        adj_csv = tmp_path / "adjudicated.csv"

        fieldnames = [
            "finding_id", "repository_id", "check_id", "resource_id",
            "reviewer_id", "reviewer_priority", "rationale", "evidence",
            "review_status", "check_name", "file_path", "file_line_number"
        ]

        # Scenario 1: f1 - invalid priority
        # Scenario 2: f2 - missing rationale
        # Scenario 3: f3 - consensus agreement (both HIGH)
        # Scenario 4: f4 - disagreement (reviewer 1 HIGH, reviewer 2 LOW)
        rows = [
            # Finding 1
            {
                "finding_id": "f1", "repository_id": "repo1", "check_id": "CKV_1", "resource_id": "res1",
                "reviewer_id": "reviewer_1", "reviewer_priority": "EXTREME_CRITICAL", "rationale": "severe", "evidence": "code",
                "review_status": "COMPLETED", "check_name": "chk1", "file_path": "main.tf", "file_line_number": 1
            },
            {
                "finding_id": "f1", "repository_id": "repo1", "check_id": "CKV_1", "resource_id": "res1",
                "reviewer_id": "reviewer_2", "reviewer_priority": "", "rationale": "", "evidence": "",
                "review_status": "PENDING", "check_name": "chk1", "file_path": "main.tf", "file_line_number": 1
            },
            # Finding 2 (missing rationale)
            {
                "finding_id": "f2", "repository_id": "repo1", "check_id": "CKV_2", "resource_id": "res2",
                "reviewer_id": "reviewer_1", "reviewer_priority": "MEDIUM", "rationale": "", "evidence": "ev",
                "review_status": "COMPLETED", "check_name": "chk2", "file_path": "main.tf", "file_line_number": 5
            },
            {
                "finding_id": "f2", "repository_id": "repo1", "check_id": "CKV_2", "resource_id": "res2",
                "reviewer_id": "reviewer_2", "reviewer_priority": "MEDIUM", "rationale": "valid explanation", "evidence": "ev",
                "review_status": "COMPLETED", "check_name": "chk2", "file_path": "main.tf", "file_line_number": 5
            },
            # Finding 3 (Consensus agreement: both HIGH)
            {
                "finding_id": "f3", "repository_id": "repo1", "check_id": "CKV_3", "resource_id": "res3",
                "reviewer_id": "reviewer_1", "reviewer_priority": "HIGH", "rationale": "Exposed credentials", "evidence": "L10",
                "review_status": "COMPLETED", "check_name": "chk3", "file_path": "main.tf", "file_line_number": 10
            },
            {
                "finding_id": "f3", "repository_id": "repo1", "check_id": "CKV_3", "resource_id": "res3",
                "reviewer_id": "reviewer_2", "reviewer_priority": "HIGH", "rationale": "High blast radius", "evidence": "L10",
                "review_status": "COMPLETED", "check_name": "chk3", "file_path": "main.tf", "file_line_number": 10
            },
            # Finding 4 (Disagreement: HIGH vs LOW)
            {
                "finding_id": "f4", "repository_id": "repo1", "check_id": "CKV_4", "resource_id": "res4",
                "reviewer_id": "reviewer_1", "reviewer_priority": "HIGH", "rationale": "Ingress unrestricted", "evidence": "0.0.0.0/0",
                "review_status": "COMPLETED", "check_name": "chk4", "file_path": "main.tf", "file_line_number": 20
            },
            {
                "finding_id": "f4", "repository_id": "repo1", "check_id": "CKV_4", "resource_id": "res4",
                "reviewer_id": "reviewer_2", "reviewer_priority": "LOW", "rationale": "Non-sensitive module", "evidence": "test",
                "review_status": "COMPLETED", "check_name": "chk4", "file_path": "main.tf", "file_line_number": 20
            },
        ]

        with open(rev_csv, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=fieldnames)
            w.writeheader()
            w.writerows(rows)

        report = audit_reviews(reviewer_file=rev_csv, adjudication_file=adj_csv, approved_file=tmp_path / "approved.csv")

        assert report["invalid_priority_count"] == 1
        assert report["missing_rationale_count"] == 1
        assert report["unlabelled_review_slots"] == 1
        assert report["consensus_agreements"] == 1  # Finding 3
        assert report["disagreements_detected"] == 1 # Finding 4
        assert report["findings_approved_for_training"] == 1  # Only Finding 3 approved
        assert report["findings_excluded_from_training"] == 3 # f1, f2, f4 excluded


def test_adjudication_resolves_disagreement():
    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_path = Path(tmp_dir)
        rev_csv = tmp_path / "reviewer_labels.csv"
        adj_csv = tmp_path / "adjudicated.csv"
        approved_csv = tmp_path / "approved.csv"

        fieldnames = [
            "finding_id", "repository_id", "check_id", "resource_id",
            "reviewer_id", "reviewer_priority", "rationale", "evidence",
            "review_status", "check_name", "file_path", "file_line_number"
        ]

        # Reviewers disagree on f1 (HIGH vs LOW)
        rows = [
            {
                "finding_id": "f1", "repository_id": "repo1", "check_id": "CKV_1", "resource_id": "res1",
                "reviewer_id": "reviewer_1", "reviewer_priority": "HIGH", "rationale": "High impact", "evidence": "ev1",
                "review_status": "COMPLETED", "check_name": "chk1", "file_path": "main.tf", "file_line_number": 10
            },
            {
                "finding_id": "f1", "repository_id": "repo1", "check_id": "CKV_1", "resource_id": "res1",
                "reviewer_id": "reviewer_2", "reviewer_priority": "LOW", "rationale": "Low impact", "evidence": "ev2",
                "review_status": "COMPLETED", "check_name": "chk1", "file_path": "main.tf", "file_line_number": 10
            },
        ]

        with open(rev_csv, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=fieldnames)
            w.writeheader()
            w.writerows(rows)

        # First audit without adjudication: should be excluded
        report_before = audit_reviews(reviewer_file=rev_csv, adjudication_file=adj_csv, approved_file=approved_csv)
        assert report_before["disagreements_detected"] == 1
        assert report_before["findings_approved_for_training"] == 0
        assert report_before["findings_excluded_from_training"] == 1

        # Now simulate adjudicator resolving the disagreement
        adj_fieldnames = [
            "finding_id", "repository_id", "check_id", "resource_id",
            "reviewer_1_priority", "reviewer_2_priority", "agreement_status",
            "is_disagreement", "adjudicated_priority", "adjudicator_id",
            "adjudicator_rationale", "final_approved_label", "final_review_status"
        ]
        with open(adj_csv, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=adj_fieldnames)
            w.writeheader()
            w.writerow({
                "finding_id": "f1",
                "repository_id": "repo1",
                "check_id": "CKV_1",
                "resource_id": "res1",
                "reviewer_1_priority": "HIGH",
                "reviewer_2_priority": "LOW",
                "agreement_status": "DISCORDANT_PENDING_ADJUDICATION",
                "is_disagreement": "TRUE",
                "adjudicated_priority": "HIGH",
                "adjudicator_id": "expert_adjudicator_1",
                "adjudicator_rationale": "Direct internet exposure confirmed on ingress rules",
                "final_approved_label": "",
                "final_review_status": "PENDING"
            })

        # Second audit with valid adjudication: should be approved!
        report_after = audit_reviews(reviewer_file=rev_csv, adjudication_file=adj_csv, approved_file=approved_csv)
        assert report_after["disagreements_detected"] == 1
        assert report_after["findings_approved_for_training"] == 1
        assert report_after["findings_excluded_from_training"] == 0

        # Verify exported approved file content
        assert approved_csv.exists()
        with open(approved_csv, "r", encoding="utf-8") as f:
            approved_rows = list(csv.DictReader(f))
            assert len(approved_rows) == 1
            assert approved_rows[0]["final_approved_label"] == "HIGH"
            assert approved_rows[0]["final_review_status"] == "APPROVED"
            assert approved_rows[0]["adjudicator_id"] == "expert_adjudicator_1"
