import csv
from datetime import datetime, timezone

REPORT_FILE = "lynis-report.dat"
OUTPUT_CSV = "automated_test_results.csv"

def parse_lynis_report(filepath):
    findings = {"vulnerable_packages": [], "warnings": [], "suggestions": []}
    with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            line = line.strip()
            if line.startswith("vulnerable_package[]="):
                findings["vulnerable_packages"].append(line.split("=", 1)[1])
            elif line.startswith("warning[]="):
                findings["warnings"].append(line.split("=", 1)[1])
            elif line.startswith("suggestion[]="):
                findings["suggestions"].append(line.split("=", 1)[1])
    return findings

def evaluate_controls(findings):
    results = []
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    # PM-01: Critical Vulnerability Patching
    vuln_count = len(findings["vulnerable_packages"])
    pm01_status = "PASS" if vuln_count == 0 else "FAIL"
    pm01_evidence = "0 vulnerable packages found" if vuln_count == 0 else f"Found {vuln_count}: {', '.join(findings['vulnerable_packages'])}"
    results.append(["PM-01", "Vulnerability Patching", pm01_status, pm01_evidence, timestamp])

    # PM-02: SSH Hardening (Lynis SSH-7408 PermitRootLogin)
    ssh_issues = [
        item for item in (findings["warnings"] + findings["suggestions"])
        if "SSH-7408" in item or "PermitRootLogin" in item
    ]
    pm02_status = "PASS" if len(ssh_issues) == 0 else "FAIL"
    pm02_evidence = "SSH root login disabled (SSH-7408 passed)" if not ssh_issues else f"Failed check: {ssh_issues[0]}"
    results.append(["PM-02", "SSH Root Login Hardening", pm02_status, pm02_evidence, timestamp])

    return results

if __name__ == "__main__":
    data = parse_lynis_report(REPORT_FILE)
    test_results = evaluate_controls(data)

    with open(OUTPUT_CSV, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["Control_ID", "Control_Name", "Result", "Evidence_Summary", "Tested_At"])
        writer.writerows(test_results)

    for row in test_results:
        print(f"[{row[2]}] {row[0]} ({row[1]}): {row[3]}")
