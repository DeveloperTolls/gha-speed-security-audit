# GitHub Actions CI Speed & Runner-Cost Playbook

A practical playbook for cutting CI wall-clock time by 40%–75% and eliminating wasted GitHub Actions runner minutes without sacrificing test coverage.

---

## 1. Runner Cost Ratios & Right-Sizing (`GHA-SPD-006`)

GitHub-hosted runners are billed per minute with steep multipliers across OS and vCPU tiers:

| Runner Label | Relative Minute Multiplier | Best Fit | Common Waste Anti-Pattern |
|--------------|----------------------------|----------|---------------------------|
| `ubuntu-latest` (2–4 vCPU) | **1x** (baseline) | Lint, typecheck, unit tests, builds, Docker | — |
| `windows-latest` | **2x** | Windows-specific binaries / PowerShell / .NET Framework | Running ESLint, Prettier, or doc checks on Windows |
| `ubuntu-latest-8-cores` | **4x** | Heavy C++/Rust compilation, large monorepo builds | Running lightweight lint or matrix fan-out where 2-core suffices |
| `ubuntu-latest-16-cores` | **8x** | Massive native builds or heavy browser E2E sharding | Single-threaded test suites that cannot saturate >2 cores |
| `macos-latest` | **10x** | iOS/macOS signing, Xcode builds, macOS-only native libs | Running Node/Python lint, markdown checks, or generic JS tests |

**Rule of Thumb:** Isolate OS-specific builds to dedicated jobs and keep all platform-independent jobs (`lint`, `format`, `typecheck`, `docs`, `openapi-validate`) on `ubuntu-latest`.

---

## 2. Concurrency Auto-Cancellation (`GHA-SPD-001`)

When developers push 3 commits to a PR in 5 minutes, unconfigured workflows run all 3 pipelines to completion in parallel—burning 3x the runner minutes and saturating concurrency quotas.

### Safe Default Pattern (Cancel PRs, Never Cancel `main` Deploys)
```yaml
concurrency:
  group: ${{ github.workflow }}-${{ github.event.pull_request.number || github.ref }}
  cancel-in-progress: ${{ github.ref != 'refs/heads/main' }}
```

- **PR branches:** Superseded commits cancel immediately, typically cutting PR runner consumption by **15%–30%**.
- **`main` / release branches:** Setting `cancel-in-progress: ${{ github.ref != 'refs/heads/main' }}` queues runs sequentially rather than aborting a mid-flight production deployment or artifact publish.

---

## 3. Language & Ecosystem Caching Matrix (`GHA-SPD-002`)

Re-downloading dependencies on every cold runner typically wastes **1.5–4.0 minutes per job**.

| Ecosystem | Preferred Caching Mechanism | Key Detail / Pitfall |
|-----------|-----------------------------|----------------------|
| **Node.js (npm/yarn/pnpm)** | `actions/setup-node` with `cache: 'npm'` (or `'yarn'` / `'pnpm'`) | Always pair with `npm ci` (deterministic, skips lockfile mutation). For monorepos, pass `cache-dependency-path: '**/package-lock.json'`. |
| **Python (pip / poetry / uv)** | `actions/setup-python` with `cache: 'pip'` or `astral-sh/setup-uv` with `enable-cache: true` | `uv` + cache cuts Python install times from ~90s to <10s. |
| **Go** | `actions/setup-go` with `cache: true` (default in v4+) | Caches both module cache (`GOMODCACHE`) and Go build cache (`GOCACHE`). |
| **Rust** | `Swatinem/rust-cache` | Prefer over manual `actions/cache` on `target/`; automatically prunes stale build artifacts so cache stays under the 10 GB repo cap. |
| **Java (Maven / Gradle)** | `actions/setup-java` with `cache: 'maven'` or `gradle/actions/setup-gradle` | Avoid caching mutable snapshot builds blindly. |
| **Ruby** | `ruby/setup-ruby` with `bundler-cache: true` | Automatically handles `Gemfile.lock` hashing and platform variants. |

### Cache Hygiene Notes
- GitHub Actions enforces a **10 GB cache limit per repository** (FIFO eviction). Do not cache `node_modules` directly when `setup-node` global npm cache + `npm ci` is sufficient, unless cold-install CPU cost dominates.
- On `pull_request` events, caches created on the base branch (`main`) are readable by PRs, so ensure `main` populates the cache cleanly.

---

## 4. Docker Buildx & GHA Layer Caching (`GHA-SPD-005`)

Raw `docker build .` inside an ephemeral GitHub runner starts with an **empty layer cache every single run**, rebuilding OS packages, language runtimes, and app layers from scratch (often 4–10 minutes per run).

### Hardened & Fast Pattern
```yaml
- name: Set up Docker Buildx
  uses: docker/setup-buildx-action@b5ca514318bd6ebac0fb2aedd5d36ec1b5c232a2 # v3.10.0

- name: Build container image (with GHA layer cache)
  uses: docker/build-push-action@471d1dc4e07e5cdedd4c2171150001c434f0b7a4 # v6.15.0
  with:
    context: .
    push: false
    load: true
    tags: myapp:${{ github.sha }}
    cache-from: type=gha
    cache-to: type=gha,mode=max
```

### Why `mode=max` Matters
- `mode=min` (default) only caches layers present in the final runtime stage, forcing multi-stage `builder` stages to recompile every run.
- `mode=max` caches intermediate multi-stage build layers (dependency install + compilation), commonly cutting Docker CI builds from **8 minutes down to 45–90 seconds**.
- Order `Dockerfile` instructions from least-frequently changed (`package.json` / `package-lock.json`, `npm ci`) to most-frequently changed (`COPY . .`) to maximize cache hits.

---

## 5. Explicit `timeout-minutes` Guardrails (`GHA-SPD-003`)

Every GitHub Actions job defaults to **`timeout-minutes: 360` (6 hours)**! A single deadlocked integration test, hanging Playwright browser, or waiting interactive prompt can burn 360 runner minutes (3,600 billed minutes on macOS!) before GitHub terminates it.

### Recommended Timeout Baselines
- Lint / format / typecheck: `timeout-minutes: 10`
- Unit tests / build: `timeout-minutes: 15`
- Integration / E2E / Docker build: `timeout-minutes: 25`
- Terraform / Deploy jobs: `timeout-minutes: 30`

---

## 6. Checkout Depth & Trigger Path Filters (`GHA-SPD-004`)

### Shallow Clones by Default
`actions/checkout` defaults to `fetch-depth: 1` (fast, transfers only the single target commit). Adding `fetch-depth: 0` downloads the entire git history and all tags/branches—often adding 30–180 seconds on mature repositories.

Only keep `fetch-depth: 0` on jobs that genuinely require commit ancestry:
- `semantic-release`, `changesets`, `release-please`, `goreleaser`
- SonarQube / CodeQL blame analysis
- Secret-history scanners (`gitleaks`, `trufflehog`)

### Path Filters for Documentation & Non-Code Edits
Skip expensive build/test/Docker pipelines when a PR only edits Markdown docs or repo metadata:
```yaml
on:
  push:
    branches: [main]
    paths-ignore:
      - '**.md'
      - 'docs/**'
      - 'LICENSE'
  pull_request:
    paths-ignore:
      - '**.md'
      - 'docs/**'
      - 'LICENSE'
```

> **Branch Protection Caveat:** If a required status check is skipped via `paths-ignore`, GitHub may keep the PR in a "Pending" state unless you either use a lightweight path-filter job (`dorny/paths-filter`) or configure a separate fast docs check.

---

## 7. Job Splitting & Matrix Pruning (Beyond Single-File Fixes)

Once single-job bottlenecks are cleared, unlock further wall-clock reductions:
1. **Split sequential steps into parallel jobs:** Run `lint`, `typecheck`, `unit-test`, and `docker-build` concurrently instead of serially in one 12-minute mega-job.
2. **Prune redundant matrix combinations:** Run the full OS × runtime version matrix on `main` and nightly `schedule`, while running only the primary LTS runtime on `pull_request` (e.g., Node 22 on PRs; Node 20 + 22 on `main`).
3. **Fail fast on cheap checks:** Gate expensive E2E or Docker push jobs with `needs: [lint, test]` so broken PRs fail in 45 seconds instead of 10 minutes.
