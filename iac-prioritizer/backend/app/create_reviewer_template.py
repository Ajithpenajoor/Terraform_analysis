"""
Generate Reviewer Labels Template for Independent Human Review.

Reads real_iac_findings.csv and constructs a structured reviewer template
allowing two independent reviewers (reviewer_1 and reviewer_2) to evaluate
each finding without cross-contamination.
"""

from __future__ import annotations

import csv
import logging
from pathlib import Path
import shutil

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("create_reviewer_template")

BACKEND_DIR = Path(__file__).resolve().parent.parent
PROJECT_ROOT = BACKEND_DIR.parent
RESEARCH_DATA_DIR = PROJECT_ROOT / "research_data"
REAL_FINDINGS_CSV = RESEARCH_DATA_DIR / "real_iac_findings.csv"
OUTPUT_TEMPLATE_CSV = RESEARCH_DATA_DIR / "reviewer_labels_template.csv"
BACKEND_DATA_DIR = BACKEND_DIR / "data"


def build_reviewer_template() -> None:
    if not REAL_FINDINGS_CSV.exists():
        raise FileNotFoundError(f"Source findings file not found: {REAL_FINDINGS_CSV}")

    with open(REAL_FINDINGS_CSV, "r", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        findings = list(reader)

    logger.info(f"Loaded {len(findings)} normalized real findings from {REAL_FINDINGS_CSV}")

    # Field structure required by task specifications:
    # finding_id, repository_id, check_id, resource_id, reviewer_id, reviewer_priority, rationale, evidence, review_status
    # We also include check_name, file_path, and file_line_number as reviewer aids
    fieldnames = [
        "finding_id",
        "repository_id",
        "check_id",
        "resource_id",
        "reviewer_id",
        "reviewer_priority",
        "rationale",
        "evidence",
        "review_status",
        "check_name",
        "file_path",
        "file_line_number",
    ]

    template_rows = []

    # For each finding, generate two independent review slots: reviewer_1 and reviewer_2
    for item in findings:
        finding_id = item["finding_id"]
        repo_id = item["repository_name"]
        check_id = item["check_id"]
        resource_id = item["resource_id"]
        check_name = item.get("check_name", "")
        file_path = item.get("file_path", "")
        line_num = item.get("file_line_number", "")

        for rev_id in ["reviewer_1", "reviewer_2"]:
            row = {
                "finding_id": finding_id,
                "repository_id": repo_id,
                "check_id": check_id,
                "resource_id": resource_id,
                "reviewer_id": rev_id,
                "reviewer_priority": "",  # Unassigned: to be filled by reviewer (LOW, MEDIUM, HIGH, CRITICAL)
                "rationale": "",          # Unassigned: human reasoning explaining the priority assignment
                "evidence": "",           # Specific configuration lines, reachability, or impact evidence
                "review_status": "PENDING", # PENDING, COMPLETED, or SKIPPED_INSUFFICIENT_EVIDENCE
                "check_name": check_name,
                "file_path": file_path,
                "file_line_number": line_num,
            }
            template_rows.append(row)

    OUTPUT_TEMPLATE_CSV.parent.mkdir(parents=True, exist_ok=True)
    with open(OUTPUT_TEMPLATE_CSV, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(template_rows)

    logger.info(f"Generated {len(template_rows)} reviewer template rows (2 per finding) at: {OUTPUT_TEMPLATE_CSV}")

    # Mirror copy in backend/data/
    backend_copy = BACKEND_DATA_DIR / "reviewer_labels_template.csv"
    shutil.copy2(OUTPUT_TEMPLATE_CSV, backend_copy)
    logger.info(f"Mirrored copy saved to: {backend_copy}")


if __name__ == "__main__":
    build_reviewer_template()
