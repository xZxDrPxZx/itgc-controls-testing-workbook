# ITGC Controls Testing & Automated CIS Compliance Workbook

**Target Role:** Jabil — IT Compliance Specialist I ([Job Posting](https://speedrun-talent-network.com/jobs/it-compliance-specialist-i-jabil-1920a477))  
**Core Competencies Demonstrated:** ITGC test design and operating effectiveness evaluation, deterministic pass/fail logic for test automation, CIS benchmark & vulnerability compliance tracking, and audit deficiency/exception documentation.

---

## What I Built

An end-to-end IT General Controls (ITGC) audit workpaper and automated Linux compliance testing pipeline designed to mirror real enterprise audit workflows:

1. **ITGC Testing Workbook (`test-vm-01.xlsx`)**
   * **Control Matrix:** 10 ITGCs spanning Access Controls (`AC-01`–`AC-03`), Change Management (`CM-01`–`CM-02`), Backup & Recovery (`BK-01`–`BK-02`), Patch & Configuration Management (`PM-01`–`PM-02`), and Logging & Monitoring (`LG-01`), complete with test procedures, sampling methodologies, and objective pass/fail rules.
   * **Test Results & Evidence:** Execution results across all 10 controls (8 manual walkthrough/sample tests using fictional audit datasets and 2 automated system checks executed against an AWS Ubuntu EC2 test instance).
   * **Findings & Exceptions:** Formal audit finding (`FND-2026-01`) documenting the intentional SSH hardening failure (`PM-02`), root cause analysis, compensating controls, and a 7-day remediation plan.

2. **Automated Compliance Testing (`evaluate_controls.py` + Lynis)**
   * Executed **Lynis** system security audits against an owned Ubuntu 26.04 LTS EC2 VM (`test-vm-01`).
   * Built a Python parser that ingests raw `lynis-report.dat` telemetry and converts package vulnerability counts (`PM-01`) and SSH configuration checks (`PM-02` / `SSH-7408`) into standardized `PASS`/`FAIL` audit evidence (`evidence/automated_test_results.csv`).

---

## How to Run It

1. **Provision a Linux VM you own** (Ubuntu/Debian) and install Lynis:
   ```bash
   sudo apt update && sudo apt install -y lynis
