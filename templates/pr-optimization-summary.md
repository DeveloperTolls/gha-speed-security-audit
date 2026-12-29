## Summary

Hardens GitHub Actions supply-chain security and optimizes CI wall-clock speed & runner costs across `<N>` workflow file(s).

### Security Hardening
- [ ] **Fixed script injection (`GHA-SEC-001`):** Moved untrusted GitHub event expressions out of `run:` into step `env:` variables referenced via double-quoted `"$VAR"`.
- [ ] **Eliminated `pull_request_target` untrusted checkout (`GHA-SEC-002`):** Switched to `pull_request` (or isolated privileged steps via `workflow_run`).
- [ ] **Pinned external Actions to 40-char commit SHAs (`GHA-SEC-003`):** Eliminates mutable tag/branch hijacking risk (with trailing `# vX.Y.Z` comments for Dependabot).
- [ ] **Enforced least-privilege `GITHUB_TOKEN` (`GHA-SEC-004`):** Added top-level `permissions: { contents: read }` and minimal per-job scopes.
- [ ] **Removed hardcoded token literals (`GHA-SEC-005`):** Replaced with `${{ secrets.* }}` *(confirm exposed credential was rotated)*.

### CI Speed & Runner-Cost Optimizations
- [ ] **Added `concurrency:` auto-cancellation (`GHA-SPD-001`):** Cancels superseded PR runs while allowing `main` runs to complete.
- [ ] **Enabled dependency caching (`GHA-SPD-002`):** Added built-in setup action cache / `actions/cache` for package installs.
- [ ] **Added explicit `timeout-minutes` (`GHA-SPD-003`):** Prevents hung jobs from burning the 360-minute default limit.
- [ ] **Optimized git checkout & doc triggers (`GHA-SPD-004`):** Removed unnecessary `fetch-depth: 0` and added `paths-ignore` for Markdown/docs changes.
- [ ] **Enabled Docker Buildx GHA layer cache (`GHA-SPD-005`):** Configured `cache-from: type=gha` and `cache-to: type=gha,mode=max`.
- [ ] **Right-sized runners (`GHA-SPD-006`):** Moved lightweight lint/check jobs off expensive runners onto `ubuntu-latest`.

---

## Before vs. After Impact

| Metric | Before | After | Delta |
|--------|--------|-------|-------|
| Audit Overall Grade | `<Before Grade>` | `<After Grade>` | `+<Delta>` |
| Critical / High Security Findings | `<Before>` | `0` | `-<Before>` |
| Median CI Wall-Clock Duration | `<Before> min` | `<After> min` | `-<Pct>%` |
| Est. Runner Minutes / Month (200 runs) | `<Before> min` | `<After> min` | `-<Saved> min/mo` |

---

## Verification Checklist
- [ ] Re-ran `audit_workflows.py` — confirmed `0` Critical and `0` High findings.
- [ ] Verified required branch-protection status checks still trigger as expected (check `paths-ignore` impact).
- [ ] Confirmed first post-merge run warms dependency & Buildx caches on `main`.
- [ ] (Optional) Added `.github/dependabot.yml` with `package-ecosystem: "github-actions"` to keep SHA-pinned actions up to date automatically.
