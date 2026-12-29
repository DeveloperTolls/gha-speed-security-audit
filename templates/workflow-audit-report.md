# GitHub Actions Security & Speed Audit Report

**Repository / Target:** `<repo-or-path>`  
**Workflows Scanned:** `<count>`  
**Audit Mode:** Read-Only Static Analysis (no files modified)

---

## 1. Executive Scorecard

| Dimension | Score | Grade / Status | Findings |
|-----------|-------|----------------|----------|
| **Supply-Chain Security** | `<sec_score>/100` | `<Critical/High count>` | `<sec_count>` |
| **CI Speed & Runner Cost** | `<spd_score>/100` | `<High/Medium/Low count>` | `<spd_count>` |
| **Overall Pipeline Health** | **`<overall_grade>`** | `<Pass / Action Required / Critical Risk>` | `<total_count>` |

---

## 2. Estimated CI Time & Runner-Minute Savings

- **Estimated Wall-Clock Savings per CI Run:** `~<min>–<max> min/run`
- **Projected Monthly Runner Savings (at 200 runs/mo):** `~<monthly_min>–<monthly_max> runner minutes/mo`
- **Key Cost & Speed Levers Identified:**
  - `<e.g., Dependency caching across N jobs>`
  - `<e.g., Docker Buildx GHA layer caching (mode=max)>`
  - `<e.g., Concurrency auto-cancellation on PR branches>`
  - `<e.g., Runner right-sizing & explicit timeout-minutes guardrails>`

---

## 3. Findings Table

| Priority | Rule ID | Category | Severity | Location (`file:line`) | Job | Issue Summary |
|----------|---------|----------|----------|------------------------|-----|---------------|
| P0 | `GHA-SEC-001` | Security | **CRITICAL** | `.github/workflows/ci.yml:24` | `test` | Script injection via untrusted expression in `run:` |
| P1 | `GHA-SEC-003` | Security | **HIGH** | `.github/workflows/ci.yml:14` | `test` | Unpinned third-party action (`@v4`) |
| P1 | `GHA-SPD-002` | Speed | **HIGH** | `.github/workflows/ci.yml:19` | `test` | Missing dependency cache for `npm ci` |

---

## 4. Prioritized Patch Plan

### Phase 1 — Immediate Security Fixes (P0 / Critical & High)
1. **Eliminate Script Injection & `pull_request_target` Exposure (`GHA-SEC-001`, `GHA-SEC-002`)**
   - File: `<file:line>`
   - Change: Bind untrusted expressions to step `env:` and double-quote `"$VAR"` in `run:`.
2. **Enforce Least-Privilege `permissions:` & SHA Pinning (`GHA-SEC-003`, `GHA-SEC-004`)**
   - File: `<file:line>`
   - Change: Set top-level `permissions: { contents: read }` and pin actions to 40-char commit SHAs + add `.github/dependabot.yml` for weekly updates.
3. **Rotate & Externalize Hardcoded Credentials (`GHA-SEC-005`)** *(if any)*
   - Rotate exposed tokens immediately; move to GitHub Actions Secrets.

### Phase 2 — High-ROI CI Speed & Cost Wins (P1 / High & Medium)
1. **Add `concurrency:` Auto-Cancel (`GHA-SPD-001`)**
2. **Enable Built-in Package & Docker Buildx GHA Caches (`GHA-SPD-002`, `GHA-SPD-005`)**
3. **Add `timeout-minutes`, Remove Unnecessary `fetch-depth: 0`, Add `paths-ignore` (`GHA-SPD-003`, `GHA-SPD-004`)**

### Phase 3 — Runner Right-Sizing & Polish (P2 / Low)
1. **Move Lightweight Lint/Docs Jobs to `ubuntu-latest` (`GHA-SPD-006`)**

---

## 5. Approval Gate (Next Step)

> No workflow files have been modified yet.  
> Reply **"Apply Phase 1"**, **"Apply all patches"**, or specify the exact workflow files you want updated, and I will generate the unified diffs and apply the approved changes.
