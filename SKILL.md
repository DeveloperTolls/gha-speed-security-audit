---
name: gha-speed-security-audit
description: Use when the user asks to audit, harden, speed up, optimize, or review GitHub Actions workflows (`.github/workflows/*.yml` or `*.yaml`) for supply-chain security risks, script injection, unpinned actions, excessive permissions, slow CI builds, missing caching, or high runner costs.
---

# GitHub Actions Security & Speed Quick-Audit

A deterministic, read-only-first skill that scans `.github/workflows/*.yml` and `*.yaml` files to uncover both **supply-chain security vulnerabilities** (`GHA-SEC-001`..`005`) and **CI speed & runner-cost bottlenecks** (`GHA-SPD-001`..`006`), returning a prioritized scorecard, estimated time/cost savings, and PR-ready patches after explicit user approval.

---

## Scope & When to Use

- Auditing one or more `.github/workflows/*.yml` / `*.yaml` files in any repository.
- Hardening pipelines against script injection, `pull_request_target` pwn-requests, mutable action tags, overly broad `GITHUB_TOKEN` permissions, and leaked token literals.
- Cutting CI wall-clock time and GitHub Actions runner bills via concurrency auto-cancellation, dependency caching, Docker Buildx GHA caching, explicit job timeouts, shallow checkouts, path filters, and runner right-sizing.
- Out of scope: modifying live cloud IAM policies, editing GitHub repository/org settings directly via API, or reading `.env` / credential files.

---

## Safety Guardrails (Mandatory)

1. **Read-Only by Default:** Never modify, create, or delete any file during the initial audit phase. Only inspect `.github/workflows/*.yml` and `*.yaml` (and optionally `.github/dependabot.yml` if checking action update automation).
2. **Explicit Approval Gate:** Before applying any workflow YAML edits, creating `.github/dependabot.yml`, or running additional commands, present the audit report and proposed patch plan and wait for explicit user approval (e.g., *"Apply Phase 1"* or *"Apply all patches"*).
3. **Zero Secret Exposure:** NEVER read `.env`, `.env.*`, private keys, `~/.aws/*`, `~/.ssh/*`, or any credential files. If `GHA-SEC-005` detects a hardcoded secret literal inside a workflow file, **never echo the raw secret value**—keep it redacted as `[REDACTED]` and instruct the user to rotate the credential immediately.
4. **No Network / No External Dependencies:** `scripts/audit_workflows.py` uses Python 3 standard library only, performs zero network calls, zero `subprocess` calls, and zero `os.environ` reads.

---

## Deterministic Workflow

Follow these exact steps in order:

### Step 1 — Run the Static Analyzer (Read-Only)
Execute the bundled stdlib-only analyzer against the target repository or workflow file:

```bash
python3 scripts/audit_workflows.py --path <target-path> --format json
```
*(Or `--format markdown` for a quick human-readable dump; JSON is recommended so you can cross-check exact line numbers, severities, and estimated savings.)*

If no workflows are found at `<target-path>`, inform the user cleanly and ask for the correct repository path or workflow file path.

### Step 2 — Contextualize & Validate Findings
Review every finding from `scripts/audit_workflows.py` against the bundled domain references to avoid false positives and tailor remediation advice:
- Supply-chain security rules & remediation patterns: `references/supply-chain-hardening.md`
- CI speed, caching, Docker Buildx, & runner cost multipliers: `references/ci-speed-and-cost-playbook.md`
- Complete rule definitions & scoring weights: `references/rule-catalog.md`

Check for edge cases before recommending patches:
- **`GHA-SPD-004` (`paths-ignore`):** Warn the user if a workflow defines a **required branch-protection status check**, as `paths-ignore` can leave PRs stuck in "Pending" unless handled via a lightweight path-filter job.
- **`GHA-SEC-002` (PR head checkout):** Check whether an `if:` guard limits the step to trusted PRs, and whether later steps run the checked-out code. Do not assume `actions/checkout` protects the job: its fork check is missing from older pins and never covers `git` or `gh` commands. Review `issue_comment` and `workflow_run` workflows by hand, because the analyzer does not flag them.
- **`GHA-SEC-003` (SHA pinning):** When proposing pinned commit SHAs, remind the user to verify the commit SHA against the official upstream release tag (or enable Dependabot for `github-actions` so SHAs stay updated automatically). Do **not** fabricate fake 40-char commit SHAs for actions whose real SHA you cannot verify.
- **`GHA-SEC-005` (Hardcoded literal):** Remind the user that removing a token from YAML does not remove it from git history—it must be rotated immediately.

### Step 3 — Present the Structured Audit Report (Stop at Approval Gate)
Format your response strictly following `templates/workflow-audit-report.md`:
1. **Executive Scorecard** (Security score `/100`, Speed & Cost score `/100`, Overall Grade `A`–`F`, finding counts).
2. **Estimated CI Time & Runner-Minute Savings** (per-run range, 200-run monthly projection, and cost-lever breakdown).
3. **Findings Table** sorted by priority (`Critical` -> `High` -> `Medium` -> `Low`) with exact `file:line`, `rule_id`, `job`, and summary.
4. **Prioritized Patch Plan** grouped into Phase 1 (Security P0/P1), Phase 2 (High-ROI Speed/Cost), and Phase 3 (Runner right-sizing & polish).
5. **Approval Gate Prompt:** Explicitly state that **0 files were modified** and ask which phase(s) or files the user approves to patch.

### Step 4 — Apply Approved Patches & Re-Verify (Only After User Confirmation)
Once the user explicitly approves specific edits:
1. Apply the approved changes cleanly to the target `.github/workflows/*.yml` file(s) (preserving existing comments and formatting where possible).
2. Re-run `python3 scripts/audit_workflows.py --path <target-path> --format markdown` to prove that resolved findings dropped to `0` and no regressions were introduced.
3. Deliver a ready-to-paste PR summary following `templates/pr-optimization-summary.md` showing Before vs. After metrics and verification checklist.

---

## Output Contract

Every initial audit response MUST include:
- `Executive Scorecard` table with numeric Security score, Speed & Cost score, and Overall Grade.
- `Estimated CI Time & Runner-Minute Savings` section grounded in the script's output (clearly labeled as estimates).
- `Findings Table` with exact `rule_id`, `severity`, `file:line`, `job`, and concise summary (zero raw secret values).
- `Prioritized Patch Plan` separating security hardening from speed/cost optimizations.
- `Approval Gate` confirming read-only execution and requesting explicit user approval prior to editing files.

Every post-approval remediation response MUST include:
- Summary of edited file(s) and exact rules resolved.
- Re-audit verification result from `scripts/audit_workflows.py`.
- PR-ready summary matching `templates/pr-optimization-summary.md`.
