"""
Validate Human Review Labels & Manage Dual-Review Adjudication Workflow.

Audits reviewer_labels_template.csv (or completed reviews) to:
1. Identify unlabelled findings.
2. Flag missing reviewer rationale or evidence.
3. Detect disagreements between independent reviewers.
4. Validate priority values against allowed tiers: LOW, MEDIUM, HIGH, CRITICAL.
5. Manage the adjudication reconciliation table (adjudicated_labels.csv).
6. Export training-ready approved findings (approved_human_labels.csv), strictly
   excluding any findings without consensus or approved adjudication.
"""

from __future__ import annotations

import csv
import json
import logging
from pathlib import Path
import sys
from typing import Any, Dict, List, Optional, Set, Tuple

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("validate_human_labels")

BACKEND_DIR = Path(__file__).resolve().parent.parent
PROJECT_ROOT = BACKEND_DIR.parent
RESEARCH_DATA_DIR = PROJECT_ROOT / "research_data"
REVIEWER_CSV = RESEARCH_DATA_DIR / "reviewer_labels_template.csv"
ADJUDICATION_CSV = RESEARCH_DATA_DIR / "adjudicated_labels.csv"
APPROVED_TRAINING_CSV = RESEARCH_DATA_DIR / "approved_human_labels.csv"
BACKEND_DATA_DIR = BACKEND_DIR / "data"

VALID_PRIORITIES = {"LOW", "MEDIUM", "HIGH", "CRITICAL"}
VALID_STATUSES = {"PENDING", "COMPLETED", "SKIPPED_INSUFFICIENT_EVIDENCE"}


def audit_reviews(
    reviewer_file: Path = REVIEWER_CSV,
    adjudication_file: Path = ADJUDICATION_CSV,
    approved_file: Path = APPROVED_TRAINING_CSV,
) -> dict[str, Any]:
    """
    Performs full audit of reviewer entries and dual-review consensus.
    """
    if not reviewer_file.exists():
        raise FileNotFoundError(f"Reviewer labels file not found: {reviewer_file}")

    with open(reviewer_file, "r", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        review_rows = list(reader)

    logger.info(f"Loaded {len(review_rows)} review slots from {reviewer_file}")

    # Track audit metrics
    invalid_priority_rows: list[dict[str, Any]] = []
    missing_rationale_rows: list[dict[str, Any]] = []
    unlabelled_rows: list[dict[str, Any]] = []

    # Map by (finding_id, reviewer_id)
    reviews_by_finding: dict[str, dict[str, dict[str, Any]]] = {}
    finding_metadata: dict[str, dict[str, Any]] = {}

    for row_idx, r in enumerate(review_rows, start=2):
        finding_id = r["finding_id"].strip()
        reviewer_id = r["reviewer_id"].strip()
        raw_prio = r["reviewer_priority"].strip().upper()
        rationale = r["rationale"].strip()
        evidence = r["evidence"].strip()
        status = r["review_status"].strip().upper() or "PENDING"

        finding_metadata[finding_id] = {
            "repository_id": r.get("repository_id", ""),
            "check_id": r.get("check_id", ""),
            "resource_id": r.get("resource_id", ""),
            "check_name": r.get("check_name", ""),
            "file_path": r.get("file_path", ""),
        }

        # Check for unlabelled
        if not raw_prio or status == "PENDING":
            unlabelled_rows.append({
                "row": row_idx,
                "finding_id": finding_id,
                "reviewer_id": reviewer_id,
                "status": status,
            })
        else:
            # Check for invalid priority
            if raw_prio not in VALID_PRIORITIES:
                invalid_priority_rows.append({
                    "row": row_idx,
                    "finding_id": finding_id,
                    "reviewer_id": reviewer_id,
                    "invalid_value": raw_prio,
                })
            # Check for missing rationale when priority is assigned
            if not rationale or len(rationale) < 4:
                missing_rationale_rows.append({
                    "row": row_idx,
                    "finding_id": finding_id,
                    "reviewer_id": reviewer_id,
                    "priority": raw_prio,
                })

        if finding_id not in reviews_by_finding:
            reviews_by_finding[finding_id] = {}

        reviews_by_finding[finding_id][reviewer_id] = {
            "priority": raw_prio,
            "rationale": rationale,
            "evidence": evidence,
            "status": status,
        }

    # Step 2: Compare Dual Reviewers (reviewer_1 vs reviewer_2)
    # Check existing adjudication records
    existing_adjudications: dict[str, dict[str, Any]] = {}
    if adjudication_file.exists():
        with open(adjudication_file, "r", encoding="utf-8") as f:
            adj_reader = csv.DictReader(f)
            for a_row in adj_reader:
                fid = a_row["finding_id"].strip()
                existing_adjudications[fid] = a_row

    adjudication_table_rows: list[dict[str, Any]] = []
    agreed_findings: list[dict[str, Any]] = []
    disagreed_findings: list[dict[str, Any]] = []
    pending_both_count = 0
    pending_partial_count = 0

    for fid, rev_dict in reviews_by_finding.items():
        r1 = rev_dict.get("reviewer_1", {})
        r2 = rev_dict.get("reviewer_2", {})

        prio_1 = r1.get("priority", "")
        prio_2 = r2.get("priority", "")

        status_1 = r1.get("status", "PENDING")
        status_2 = r2.get("status", "PENDING")

        meta = finding_metadata.get(fid, {})

        r1_rat = r1.get("rationale", "").strip()
        r2_rat = r2.get("rationale", "").strip()

        is_both_completed = bool(
            prio_1 in VALID_PRIORITIES
            and prio_2 in VALID_PRIORITIES
            and status_1 == "COMPLETED"
            and status_2 == "COMPLETED"
            and len(r1_rat) >= 4
            and len(r2_rat) >= 4
        )

        if not is_both_completed:
            if not prio_1 and not prio_2:
                pending_both_count += 1
            else:
                pending_partial_count += 1

            # Still prepare adjudication row with PENDING status
            adj_entry = existing_adjudications.get(fid, {})
            adjudication_table_rows.append({
                "finding_id": fid,
                "repository_id": meta.get("repository_id", ""),
                "check_id": meta.get("check_id", ""),
                "resource_id": meta.get("resource_id", ""),
                "reviewer_1_priority": prio_1,
                "reviewer_2_priority": prio_2,
                "agreement_status": "PENDING_REVIEWS",
                "is_disagreement": "FALSE",
                "adjudicated_priority": adj_entry.get("adjudicated_priority", ""),
                "adjudicator_id": adj_entry.get("adjudicator_id", ""),
                "adjudicator_rationale": adj_entry.get("adjudicator_rationale", ""),
                "final_approved_label": "",
                "final_review_status": "EXCLUDED_PENDING_REVIEW",
            })
            continue

        # Both completed
        if prio_1 == prio_2:
            # Consensus achieved!
            agreed_findings.append({
                "finding_id": fid,
                "priority": prio_1,
                "rationale": f"Reviewer consensus: {r1.get('rationale', '')} | {r2.get('rationale', '')}",
            })
            adjudication_table_rows.append({
                "finding_id": fid,
                "repository_id": meta.get("repository_id", ""),
                "check_id": meta.get("check_id", ""),
                "resource_id": meta.get("resource_id", ""),
                "reviewer_1_priority": prio_1,
                "reviewer_2_priority": prio_2,
                "agreement_status": "CONCORDANT",
                "is_disagreement": "FALSE",
                "adjudicated_priority": prio_1,
                "adjudicator_id": "CONSENSUS_AUTO",
                "adjudicator_rationale": "Independent reviewer consensus established",
                "final_approved_label": prio_1,
                "final_review_status": "APPROVED",
            })
        else:
            # Disagreement detected
            disagreed_findings.append({
                "finding_id": fid,
                "prio_1": prio_1,
                "prio_2": prio_2,
            })

            adj_entry = existing_adjudications.get(fid, {})
            adj_prio = adj_entry.get("adjudicated_priority", "").strip().upper()
            adj_rat = adj_entry.get("adjudicator_rationale", "").strip()
            adj_user = adj_entry.get("adjudicator_id", "").strip()

            is_adjudicated = bool(adj_prio in VALID_PRIORITIES and len(adj_rat) >= 4)
            final_prio = adj_prio if is_adjudicated else ""
            final_status = "APPROVED" if is_adjudicated else "EXCLUDED_DISAGREEMENT"

            adjudication_table_rows.append({
                "finding_id": fid,
                "repository_id": meta.get("repository_id", ""),
                "check_id": meta.get("check_id", ""),
                "resource_id": meta.get("resource_id", ""),
                "reviewer_1_priority": prio_1,
                "reviewer_2_priority": prio_2,
                "agreement_status": "DISAGREEMENT",
                "is_disagreement": "TRUE",
                "adjudicated_priority": adj_prio,
                "adjudicator_id": adj_user,
                "adjudicator_rationale": adj_rat,
                "final_approved_label": final_prio,
                "final_review_status": final_status,
            })

    # Step 3: Write / Update Adjudication Table
    adj_fieldnames = [
        "finding_id",
        "repository_id",
        "check_id",
        "resource_id",
        "reviewer_1_priority",
        "reviewer_2_priority",
        "agreement_status",
        "is_disagreement",
        "adjudicated_priority",
        "adjudicator_id",
        "adjudicator_rationale",
        "final_approved_label",
        "final_review_status",
    ]

    with open(adjudication_file, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=adj_fieldnames)
        writer.writeheader()
        writer.writerows(adjudication_table_rows)

    # Step 4: Export Approved Findings for Training
    # Strictly includes findings where final_review_status == "APPROVED"
    approved_rows = [row for row in adjudication_table_rows if row["final_review_status"] == "APPROVED"]

    with open(approved_file, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=adj_fieldnames)
        writer.writeheader()
        if approved_rows:
            writer.writerows(approved_rows)
            logger.info(f"Exported {len(approved_rows)} approved training-ready findings to: {approved_file}")
        else:
            logger.info(f"Zero findings approved yet. Wrote empty approved dataset with headers to: {approved_file}")

    # Step 5: Summary Report
    total_findings = len(reviews_by_finding)
    dual_completed = len(agreed_findings) + len(disagreed_findings)
    agreement_rate = (len(agreed_findings) / dual_completed * 100) if dual_completed > 0 else 0.0

    report = {
        "total_unique_findings": total_findings,
        "total_review_slots": len(review_rows),
        "unlabelled_review_slots": len(unlabelled_rows),
        "missing_rationale_count": len(missing_rationale_rows),
        "invalid_priority_count": len(invalid_priority_rows),
        "dual_reviews_completed": dual_completed,
        "pending_both_reviewers": pending_both_count,
        "pending_partial_reviewer": pending_partial_count,
        "consensus_agreements": len(agreed_findings),
        "disagreements_detected": len(disagreed_findings),
        "reviewer_agreement_rate_pct": round(agreement_rate, 2),
        "findings_approved_for_training": len(approved_rows),
        "findings_excluded_from_training": total_findings - len(approved_rows),
    }

    return report


def print_audit_report(report: dict[str, Any]) -> None:
    print("\n" + "=" * 65)
    print("HUMAN LABELLING AUDIT & ADJUDICATION SUMMARY REPORT")
    print("=" * 65)
    print(f"Total Unique Findings in Scope:      {report['total_unique_findings']}")
    print(f"Total Reviewer Slots (2 per item):   {report['total_review_slots']}")
    print("-" * 65)
    print(f"Unlabelled Review Slots:             {report['unlabelled_review_slots']}")
    print(f"Missing Reviewer Rationales:         {report['missing_rationale_count']}")
    print(f"Invalid Priority Values:             {report['invalid_priority_count']}")
    print("-" * 65)
    print(f"Dual Reviews Fully Completed:        {report['dual_reviews_completed']}")
    print(f" - Pending Both Reviewers:           {report['pending_both_reviewers']}")
    print(f" - Pending One Reviewer:             {report['pending_partial_reviewer']}")
    print(f"Reviewer Consensus (Agreements):     {report['consensus_agreements']}")
    print(f"Disagreements Flagged:               {report['disagreements_detected']}")
    print(f"Inter-Reviewer Agreement Rate:       {report['reviewer_agreement_rate_pct']}%")
    print("-" * 65)
    print(f"FINDINGS APPROVED FOR ML TRAINING:   {report['findings_approved_for_training']}")
    print(f"FINDINGS EXCLUDED (UNAPPROVED):      {report['findings_excluded_from_training']}")
    print("=" * 65 + "\n")


if __name__ == "__main__":
    rep = audit_reviews()
    print_audit_report(rep)
