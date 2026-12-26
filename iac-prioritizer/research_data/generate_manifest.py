import os
import subprocess
import csv
from pathlib import Path
from datetime import datetime

repos_dir = Path(r"c:\Users\ajith\Desktop\ai\iac-prioritizer\research_data\terraform_repositories")
manifest_file = Path(r"c:\Users\ajith\Desktop\ai\iac-prioritizer\research_data\repository_manifest.csv")

repo_metadata_config = {
    "terragoat": {
        "url": "https://github.com/bridgecrewio/terragoat",
        "type": "Intentionally Vulnerable"
    },
    "terraform-aws-vpc": {
        "url": "https://github.com/terraform-aws-modules/terraform-aws-vpc",
        "type": "Ordinary Infrastructure"
    },
    "terraform-aws-s3-bucket": {
        "url": "https://github.com/terraform-aws-modules/terraform-aws-s3-bucket",
        "type": "Ordinary Infrastructure"
    },
    "terraform-aws-security-group": {
        "url": "https://github.com/terraform-aws-modules/terraform-aws-security-group",
        "type": "Ordinary Infrastructure"
    },
    "terraform-aws-iam": {
        "url": "https://github.com/terraform-aws-modules/terraform-aws-iam",
        "type": "Ordinary Infrastructure"
    },
    "terraform-aws-rds": {
        "url": "https://github.com/terraform-aws-modules/terraform-aws-rds",
        "type": "Ordinary Infrastructure"
    }
}

manifest_rows = []
collection_date = datetime.now().strftime("%Y-%m-%d")

for repo_folder in sorted(repos_dir.iterdir()):
    if not repo_folder.is_dir():
        continue
    name = repo_folder.name
    if name not in repo_metadata_config:
        continue

    # Count .tf files
    tf_files = list(repo_folder.rglob("*.tf"))
    tf_count = len(tf_files)

    # Git metadata
    try:
        commit_hash = subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=repo_folder, text=True
        ).strip()
    except Exception:
        commit_hash = "unknown"

    try:
        branch = subprocess.check_output(
            ["git", "rev-parse", "--abbrev-ref", "HEAD"], cwd=repo_folder, text=True
        ).strip()
    except Exception:
        branch = "unknown"

    row = {
        "repository_name": name,
        "github_url": repo_metadata_config[name]["url"],
        "local_path": str(repo_folder.resolve()).replace("\\", "/"),
        "git_commit_hash": commit_hash,
        "default_branch": branch,
        "collection_date": collection_date,
        "project_type": repo_metadata_config[name]["type"],
        "terraform_file_count": tf_count
    }
    manifest_rows.append(row)
    print(f"Repo: {name} | TF Files: {tf_count} | Commit: {commit_hash[:10]} | Branch: {branch} | Type: {row['project_type']}")

# Write manifest CSV
fieldnames = [
    "repository_name",
    "github_url",
    "local_path",
    "git_commit_hash",
    "default_branch",
    "collection_date",
    "project_type",
    "terraform_file_count"
]

with open(manifest_file, "w", newline="", encoding="utf-8") as f:
    writer = csv.DictWriter(f, fieldnames=fieldnames)
    writer.writeheader()
    writer.writerows(manifest_rows)

print(f"\nManifest successfully written to: {manifest_file}")
