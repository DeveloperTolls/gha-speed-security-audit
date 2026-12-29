# GitHub Actions Security & Speed Audit

An AI agent skill, and a standalone script, that reads your GitHub Actions workflows and reports security holes and wasted CI minutes. It never edits a file without your approval.

- **No install.** One Python 3.9+ file using only the standard library.
- **Read-only.** The script makes no network calls, runs no commands and never writes files.
- **Redacted output.** If it finds a hardcoded token, it prints `[REDACTED]` instead of the value.

## Try it

```bash
git clone https://github.com/DeveloperToolsOps/gha-speed-security-audit.git
python3 gha-speed-security-audit/scripts/audit_workflows.py --path /path/to/your/repo
```

Add `--format json` for machine-readable output, or `--min-severity high` to see only the serious findings.

This is part of the report for the deliberately broken workflow in [`tests/fixtures/bad-repo`](tests/fixtures/bad-repo/.github/workflows/ci.yml):

| Rule | Severity | File:Line | Job | Summary |
|------|----------|-----------|-----|---------|
| `GHA-SEC-002` | **CRITICAL** | `.github/workflows/ci.yml:19` | `lint-docs` | `pull_request_target` checks out untrusted PR head |
| `GHA-SEC-001` | **CRITICAL** | `.github/workflows/ci.yml:37` | `build-and-test` | Script injection via untrusted GitHub expression in `run:` |
| `GHA-SEC-004` | **HIGH** | `.github/workflows/ci.yml:8` | `<workflow>` | Overly broad `permissions: write-all` |
| `GHA-SPD-002` | **HIGH** | `.github/workflows/ci.yml:26` | `lint-docs` | Missing dependency caching for package installation |
| `GHA-SPD-003` | **MEDIUM** | `.github/workflows/ci.yml:14` | `lint-docs` | Missing `timeout-minutes` on job |

## Use it as an agent skill

For Claude Code, clone it into your skills folder:

```bash
git clone https://github.com/DeveloperToolsOps/gha-speed-security-audit.git ~/.claude/skills/gha-speed-security-audit
```

Then ask, for example, "Audit our GitHub Actions workflows for security risks and slow builds." You get a scorecard, a findings table and a patch plan, and the agent waits for your approval before changing anything.

## What it checks

| Security | Speed and cost |
|---|---|
| Script injection through untrusted `${{ }}` expressions | Superseded runs that aren't cancelled |
| `pull_request_target` jobs that check out PR code, through `actions/checkout`, `git` or `gh` | Package installs without a cache |
| Actions not pinned to a full commit SHA | Jobs without `timeout-minutes` |
| Missing or overly broad `permissions:` | Unneeded full-history clones and missing path filters |
| Hardcoded secrets | Docker builds without a layer cache |
| | macOS, Windows or large runners used for light jobs |

Recent `actions/checkout` releases [block the common fork checkouts](https://blog.github.com/changelog/2026-06-18-safer-pull_request_target-defaults-for-github-actions-checkout/), but not `gh pr checkout` or `git` commands in a `run:` step. This audit reports those too.

The [rule catalog](references/rule-catalog.md) has every trigger, fix and scoring weight.

## Limits

- It reads workflow files only. It doesn't see your repository settings, or scripts and composite actions the workflow calls.
- It doesn't evaluate `if:` conditions, so a step limited to trusted PRs can still be reported.
- It doesn't check for fork checkouts in `issue_comment` or `workflow_run` workflows.
- The time savings in the report are estimates, not measurements of your pipeline.

## Tests

```bash
python3 -B tests/test_scripts.py
```

## Contributing

Found a false positive or a missed case? [Open an issue](https://github.com/DeveloperToolsOps/gha-speed-security-audit/issues/new/choose), or see [CONTRIBUTING.md](CONTRIBUTING.md). For a vulnerability in the script itself, follow [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE). Built by [Bruno Garcia](https://github.com/c0dewars), who also sells [other DevOps audit skills](https://brunogrove48.gumroad.com/).
