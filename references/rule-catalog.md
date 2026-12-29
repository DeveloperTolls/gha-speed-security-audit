# GitHub Actions Audit Rule Catalog

Complete reference of all static rules evaluated by `scripts/audit_workflows.py`.

---

## Summary Table

| Rule ID | Category | Severity | Title | Impact |
|---------|----------|----------|-------|--------|
| `GHA-SEC-001` | Security | **Critical** | Script injection via untrusted GitHub expression in `run:` | Remote code execution & secret exfiltration from PR/issue/comment payloads |
| `GHA-SEC-002` | Security | **Critical** | `pull_request_target` + checkout of untrusted PR head (`actions/checkout`, `git` or `gh`) | Fork PR executes untrusted code with write `GITHUB_TOKEN` & repo secrets |
| `GHA-SEC-003` | Security | **High** | Unpinned GitHub Action reference (non-40-char SHA) | Supply-chain takeover via mutable tag/branch hijacking |
| `GHA-SEC-004` | Security | **High** | Missing least-privilege `permissions:` or `permissions: write-all` | Over-privileged `GITHUB_TOKEN` increases blast radius of any compromised step |
| `GHA-SEC-005` | Security | **Medium** | Hardcoded secret/token-like literal in `env:` or `run:` | Credential exposure in git history & logs (always redacted in audit output) |
| `GHA-SPD-001` | Speed/Cost | **High** | Missing `concurrency:` with `cancel-in-progress: true` | Superseded PR commits run to completion, wasting 15%–30% runner minutes |
| `GHA-SPD-002` | Speed/Cost | **High** | Missing dependency caching for package install/build steps | Cold installs re-download packages every run (1.5–4.0 min/run wasted) |
| `GHA-SPD-003` | Speed/Cost | **Medium** | Missing `timeout-minutes` on job | Default 360-min timeout lets hung jobs burn 6 hours of runner billing |
| `GHA-SPD-004` | Speed/Cost | **Medium** | Unnecessary `fetch-depth: 0` or missing `paths-ignore` filter | Slower clones + full CI triggered on README/docs-only edits |
| `GHA-SPD-005` | Speed/Cost | **Medium** | Docker build without Buildx / GHA layer cache | Cold image rebuilds on every run (3–8 min/run wasted) |
| `GHA-SPD-006` | Speed/Cost | **Low** | Expensive runner used for lightweight lint/docs/check job | 2x–10x unnecessary runner-minute billing (`macos`/`windows`/multi-core) |

---

## Security Rules (`GHA-SEC-*`)

### `GHA-SEC-001` — Script Injection in `run:` Blocks (Critical)
- **Trigger:** Any `${{ ... }}` expression inside a `run:` command referencing attacker-controllable fields (`github.event.issue.title`, `github.event.pull_request.title`, `github.event.pull_request.body`, `github.event.comment.body`, `github.head_ref`, `github.event.commits.*.message`, etc.).
- **Safe Pattern:** Bind the expression in step `env:` and read `"$ENV_VAR"` in `run:`.
- **False-Positive Handling:** Does NOT fire when the expression is placed in `env:` (only inside `run:`).

### `GHA-SEC-002` — `pull_request_target` Checking Out PR Head (Critical)
- **Trigger (Action):** Workflow listens to `pull_request_target` AND a step calls `actions/checkout` with `ref:` referencing `github.event.pull_request.head.sha`, `github.event.pull_request.head.ref`, `github.head_ref`, or `refs/pull/.../head` or `/merge`.
- **Trigger (Shell):** Workflow listens to `pull_request_target` AND a `run:` command puts PR code in the workspace: `gh pr checkout`, `gh repo clone` or `git clone` of the fork, or `git checkout`, `switch`, `reset`, `merge`, `pull`, `rebase`, `cherry-pick` or `worktree` on a PR head ref. Refs are followed through `env:`, simple shell variables, `FETCH_HEAD`, fetched local branches and fork remotes. Reported once per step.
- **False-Positive Handling:** Does NOT fire when a PR ref is only fetched or diffed, or on a base-branch checkout. `if:` guards are not evaluated, so check whether one limits the step to trusted PRs.
- **Not Detected:** Other privileged events (`issue_comment`, `workflow_run`), checkouts inside scripts the workflow calls, and refs read from command output such as `$(gh pr view ...)`.
- **Safe Pattern:** Replace `pull_request_target` with `pull_request`, or split build and privileged comment steps across `pull_request` + `workflow_run`.

### `GHA-SEC-003` — Unpinned Action Reference (High)
- **Trigger:** Any remote `uses: owner/repo@ref` where `ref` is not a full 40-character hex commit SHA, or `docker://image:tag` without `@sha256:<64-hex>`.
- **Safe Pattern:** `uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1`.
- **Exemptions:** Local actions (`./.github/actions/...`) and pinned Docker digests (`@sha256:...`).

### `GHA-SEC-004` — Over-Privileged or Missing `permissions:` (High)
- **Trigger:** Either `permissions: write-all` (top-level or job-level), OR no top-level `permissions:` block and one or more jobs omit `permissions:`.
- **Safe Pattern:** Top-level `permissions: { contents: read }` (or `permissions: {}`) plus minimal job-level overrides only when needed.

### `GHA-SEC-005` — Hardcoded Secret/Token Literal (Medium)
- **Trigger:** Known credential prefixes (`ghp_`, `github_pat_`, `AKIA...`, `sk_live_`, `xoxb-`, `AIza...`, `npm_`, `glpat-`, private key headers) in `env:` or `run:`, OR sensitive `env:` variable names (`*_SECRET`, `*_TOKEN`, `*_API_KEY`, `*_PASSWORD`) assigned a non-expression literal string (`len >= 8`).
- **Privacy Guarantee:** The analyzer **never prints raw secret values**—all output messages redact the matched value as `[REDACTED]`.
- **Safe Pattern:** Move credential to GitHub Actions Secrets (`${{ secrets.KEY_NAME }}`) and rotate the exposed secret.

---

## Speed & Runner-Cost Rules (`GHA-SPD-*`)

### `GHA-SPD-001` — Missing `concurrency:` with `cancel-in-progress` (High)
- **Trigger:** Workflow triggered on `push`, `pull_request`, or `pull_request_target` without a `concurrency:` block enabling `cancel-in-progress` (either `true` or an expression like `${{ github.ref != 'refs/heads/main' }}`).
- **Safe Pattern:** Top-level `concurrency:` cancelling superseded PR runs while allowing `main` deploys to finish.

### `GHA-SPD-002` — Missing Dependency Caching (High)
- **Trigger:** Job executes package install/build commands (`npm ci`, `npm install`, `yarn`, `pnpm`, `pip install`, `poetry install`, `uv sync`, `go test`, `go build`, `cargo build`, `cargo test`, `mvn`, `gradle`, `bundle install`) without `cache:` on `actions/setup-*`, `bundler-cache: true`, or a dedicated cache action (`actions/cache`, `Swatinem/rust-cache`, `astral-sh/setup-uv`, `pnpm/action-setup`).
- **Safe Pattern:** Enable built-in `cache:` on the runtime setup action or configure `actions/cache` keyed by lockfile hash.

### `GHA-SPD-003` — Missing `timeout-minutes` on Job (Medium)
- **Trigger:** Job omits `timeout-minutes`.
- **Safe Pattern:** Set `timeout-minutes: 10` to `30` appropriate to the job's expected runtime.

### `GHA-SPD-004` — Unnecessary Full Git History or Missing Path Filters (Medium)
- **Trigger (Checkout):** `actions/checkout` sets `fetch-depth: 0` in a job that does not run git-history/release/scanning tools (`git log`, `semantic-release`, `changesets`, `sonar`, `gitleaks`, `trufflehog`, `codecov`, `release-please`).
- **Trigger (Paths):** Workflow triggered on `push` or `pull_request` lacks both `paths:` and `paths-ignore:`.
- **Safe Pattern:** Remove `fetch-depth: 0` unless ancestry is required; add `paths-ignore: ['**.md', 'docs/**']` on code-only CI workflows (keeping branch-protection required checks in mind).

### `GHA-SPD-005` — Uncached Docker Build (Medium)
- **Trigger:** Job runs raw `docker build` / `docker compose build` without Buildx cache flags, OR calls `docker/build-push-action` without `cache-from: type=gha` (or `type=registry`) or without `docker/setup-buildx-action`.
- **Safe Pattern:** Pair `docker/setup-buildx-action` with `docker/build-push-action` using `cache-from: type=gha` and `cache-to: type=gha,mode=max`.

### `GHA-SPD-006` — Expensive Runner for Lightweight Job (Low)
- **Trigger:** Job ID, name, or steps indicate lightweight checks (`lint`, `format`, `prettier`, `eslint`, `ruff`, `docs`, `markdown`, `typecheck`, `validate`) while `runs-on` specifies `macos-*`, `windows-*`, or larger multi-core runners (`*-8-cores`, `*-16-cores`, `*-large`).
- **Safe Pattern:** Use `runs-on: ubuntu-latest`.

---

## Scoring Formula

- **Security Score (0–100):** `max(0, 100 - (30*Critical + 15*High + 8*Medium + 3*Low))`
- **Speed & Cost Score (0–100):** `max(0, 100 - (25*Critical + 20*High + 10*Medium + 5*Low))`
- **Overall Grade:**
  - Any Critical security finding caps the grade at **D** (or **F** if average score < 50).
  - Otherwise: **A** (>=90), **B** (>=80), **C** (>=65), **D** (>=50), **F** (<50).
