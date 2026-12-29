# Worked Example: Hardening & Accelerating a 16-Minute Node + Docker SaaS CI Pipeline

This complete end-to-end example shows how `gha-speed-security-audit` diagnoses a realistic SaaS CI workflow, produces a prioritized scorecard, and generates a PR-ready hardened replacement cutting CI duration from **~16 minutes down to ~4 minutes** while eliminating Critical/High supply-chain vulnerabilities.

---

## 1. Input: Before (`.github/workflows/ci.yml` — ~16 min/run)

```yaml
name: SaaS CI

on:
  push:
    branches: [main]
  pull_request:

permissions: write-all

jobs:
  lint:
    runs-on: macos-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: actions/setup-node@v4
        with:
          node-version: 20
      - run: npm install
      - run: npm run lint

  test-and-build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: actions/setup-node@v4
        with:
          node-version: 20
      - name: Log PR title
        run: echo "Testing PR: ${{ github.event.pull_request.title }}"
      - name: Install & test
        run: |
          npm ci
          npm test
      - name: Build Docker image
        run: docker build -t acme/saas-api:${{ github.sha }} .
```

### Why This Pipeline Was Slow & Risky
1. **Critical Script Injection (`GHA-SEC-001`):** `${{ github.event.pull_request.title }}` is interpolated directly into `run:` inside a workflow with `permissions: write-all`. Any contributor opening a PR with shell metacharacters in the title can execute arbitrary code with full repository write permissions.
2. **Mutable Action Tags (`GHA-SEC-003`):** All 4 `uses:` statements reference mutable `@v4` tags instead of 40-char commit SHAs.
3. **Over-Privileged Token (`GHA-SEC-004`):** Top-level `permissions: write-all` grants every write scope to every job.
4. **No Concurrency Cancellation (`GHA-SPD-001`):** Rapid pushes to a PR stack duplicate 16-minute runs in parallel.
5. **Cold Installs & Cold Docker Builds (`GHA-SPD-002`, `GHA-SPD-005`):** Neither `npm` nor Docker Buildx layers are cached, rebuilding dependencies (~3 min/job) and Docker layers (~8 min) from scratch on every commit.
6. **10x Cost Waste & Missing Guardrails (`GHA-SPD-003`, `GHA-SPD-004`, `GHA-SPD-006`):** `lint` runs on `macos-latest` (10x Ubuntu billing), both jobs run `fetch-depth: 0` with no `timeout-minutes` (360-minute default), and README edits trigger full Docker builds.

---

## 2. Structured Audit Output (Read-Only Run)

Running:
```bash
python3 scripts/audit_workflows.py --path . --format markdown
```

Produces:

### Executive Scorecard
| Dimension | Score | Findings |
|-----------|-------|----------|
| **Supply-Chain Security** | **0/100** | 1 Critical, 5 High |
| **CI Speed & Runner Cost** | **0/100** | 3 High, 6 Medium, 1 Low |
| **Overall Pipeline Health** | **F** | 16 total findings |

### Key Findings Summary
| Rule | Severity | Location | Issue |
|------|----------|----------|-------|
| `GHA-SEC-001` | **CRITICAL** | `.github/workflows/ci.yml:32` | Untrusted `${{ github.event.pull_request.title }}` interpolated in `run:` |
| `GHA-SEC-004` | **HIGH** | `.github/workflows/ci.yml:8` | Top-level `permissions: write-all` |
| `GHA-SEC-003` | **HIGH** | `.github/workflows/ci.yml:14,17,26,29` | 4 unpinned `@v4` actions |
| `GHA-SPD-001` | **HIGH** | `.github/workflows/ci.yml:3` | Missing `concurrency:` with `cancel-in-progress` |
| `GHA-SPD-002` | **HIGH** | `.github/workflows/ci.yml:20,35` | Missing npm cache in `lint` and `test-and-build` |
| `GHA-SPD-005` | **MEDIUM** | `.github/workflows/ci.yml:38` | Raw `docker build` without Buildx GHA layer cache |
| `GHA-SPD-003` | **MEDIUM** | `.github/workflows/ci.yml:11,23` | Missing `timeout-minutes` on both jobs |
| `GHA-SPD-004` | **MEDIUM** | `.github/workflows/ci.yml:4,16,28` | Unnecessary `fetch-depth: 0` + missing `paths-ignore` |
| `GHA-SPD-006` | **LOW** | `.github/workflows/ci.yml:12` | Lightweight `lint` job running on `macos-latest` (10x cost) |

**Estimated Impact:** `~6.3–17.5 min saved/run` (~1,260–3,500 runner minutes/month at 200 runs/mo) + 10x cost reduction on `lint` + 15%–30% fewer wasted PR runs via concurrency auto-cancel.

---

## 3. PR-Ready Hardened & Optimized Output (After — ~4 min/run)

```yaml
name: SaaS CI

on:
  push:
    branches: [main]
    paths-ignore:
      - '**.md'
      - 'docs/**'
  pull_request:
    paths-ignore:
      - '**.md'
      - 'docs/**'

permissions:
  contents: read

concurrency:
  group: ${{ github.workflow }}-${{ github.event.pull_request.number || github.ref }}
  cancel-in-progress: ${{ github.ref != 'refs/heads/main' }}

jobs:
  lint:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - uses: actions/setup-node@49933ea5288caeca8642d1e84afbd3f7d6820020 # v4.4.0
        with:
          node-version: 20
          cache: 'npm'
      - run: npm ci
      - run: npm run lint

  test:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - uses: actions/setup-node@49933ea5288caeca8642d1e84afbd3f7d6820020 # v4.4.0
        with:
          node-version: 20
          cache: 'npm'
      - name: Log PR title safely
        env:
          PR_TITLE: ${{ github.event.pull_request.title }}
        run: printf 'Testing PR: %s\n' "$PR_TITLE"
      - name: Install & test
        run: |
          npm ci
          npm test

  docker-build:
    runs-on: ubuntu-latest
    timeout-minutes: 20
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - name: Set up Docker Buildx
        uses: docker/setup-buildx-action@b5ca514318bd6ebac0fb2aedd5d36ec1b5c232a2 # v3.10.0
      - name: Build container image with GHA cache
        uses: docker/build-push-action@471d1dc4e07e5cdedd4c2171150001c434f0b7a4 # v6.15.0
        with:
          context: .
          push: false
          load: true
          tags: acme/saas-api:${{ github.sha }}
          cache-from: type=gha
          cache-to: type=gha,mode=max
```

---

## 4. Illustrative Before vs. After

These figures are estimates for this example, not measurements from a real pipeline.

| Metric | Before | After | Improvement |
|--------|--------|-------|-------------|
| Audit Overall Grade | **F** (`0/100` Sec, `0/100` Speed) | **A** (`100/100` Sec, `100/100` Speed) | 0 Critical / 0 High findings |
| Total CI Wall-Clock Time | ~16 min | ~4 min (parallel `lint`, `test`, `docker-build`) | **-75% wall-clock time** |
| `lint` Billed Runner Minutes | ~30 billed min (`macos-latest` 10x) | ~1.5 billed min (`ubuntu-latest` + npm cache) | **-95% lint runner cost** |
| Docker Build Step Time | ~8.5 min (cold build) | ~1.2 min (Buildx GHA `mode=max`) | **-86% Docker build time** |
| Superseded PR Run Waste | 100% run to completion | Cancelled immediately on new commit | **~20%–30% monthly savings** |
