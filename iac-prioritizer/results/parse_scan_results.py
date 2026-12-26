import json
import os
import subprocess
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
PYTHON_EXE = BASE_DIR / "backend" / "venv" / "Scripts" / "python.exe"
RESULTS_DIR = BASE_DIR / "results"

def run_checkov_utf8(target_dir_rel: str, output_file_name: str):
    target_dir = BASE_DIR / target_dir_rel
    cmd = [
        str(PYTHON_EXE),
        "-m", "checkov.main",
        "--framework", "terraform",
        "-d", str(target_dir),
        "--output", "json",
        "--soft-fail"
    ]
    print(f"Executing: {' '.join(cmd)}")
    result = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8")
    
    out_path = RESULTS_DIR / output_file_name
    try:
        data = json.loads(result.stdout)
    except json.JSONDecodeError as e:
        print(f"Failed to parse JSON: {e}")
        print("Raw stdout preview:\n", result.stdout[:500])
        return None

    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
    
    print(f"Saved UTF-8 JSON to {out_path}")
    return data

def analyze_findings(data, label: str):
    print(f"\n==========================================")
    print(f"  ANALYSIS FOR: {label}")
    print(f"==========================================")
    if not data:
        print("No data available.")
        return

    # Checkov can return either a dict (single framework) or a list (multiple frameworks)
    if isinstance(data, list):
        summary = {}
        failed_checks = []
        passed_checks = []
        for item in data:
            if "results" in item:
                failed_checks.extend(item.get("results", {}).get("failed_checks", []))
                passed_checks.extend(item.get("results", {}).get("passed_checks", []))
            if "summary" in item:
                for k, v in item["summary"].items():
                    summary[k] = summary.get(k, 0) + v
    else:
        results = data.get("results", {})
        failed_checks = results.get("failed_checks", [])
        passed_checks = results.get("passed_checks", [])
        summary = data.get("summary", {})

    print(f"Passed Checks : {len(passed_checks)}")
    print(f"Failed Checks : {len(failed_checks)}")
    print(f"Summary Block : {json.dumps(summary)}")

    print("\n--- FAILED CHECKS OBSERVED ---")
    seen_checks = {}
    for c in failed_checks:
        cid = c.get("check_id")
        cname = c.get("check_name")
        res = c.get("resource")
        fpath = c.get("file_path")
        sev = c.get("severity") or "UNSPECIFIED"
        key = (cid, cname, sev)
        if key not in seen_checks:
            seen_checks[key] = []
        seen_checks[key].append(f"{res} ({fpath})")

    for (cid, cname, sev), resources in sorted(seen_checks.items(), key=lambda x: x[0][0]):
        print(f"\n[{cid}] (Severity: {sev}) - {cname}")
        for r in resources:
            print(f"   -> {r}")

    return failed_checks, passed_checks

if __name__ == "__main__":
    insecure_data = run_checkov_utf8("terraform_samples/insecure", "checkov_insecure_scan.json")
    secure_data = run_checkov_utf8("terraform_samples/secure", "checkov_secure_scan.json")

    analyze_findings(insecure_data, "INSECURE SAMPLES")
    analyze_findings(secure_data, "SECURE SAMPLES")
