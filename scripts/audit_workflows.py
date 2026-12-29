#!/usr/bin/env python3
"""Read-only GitHub Actions Security & Speed static analyzer.

Scans `.github/workflows/*.yml` and `*.yaml` files using Python 3 standard
library only (no external YAML parser, no shell execution, no environment
variable reads, no network calls, and no file mutations). Detects supply-chain
security risks (GHA-SEC-001..005) and CI speed/cost bottlenecks
(GHA-SPD-001..006).
"""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass, field
import json
from pathlib import Path
import re
import shlex
import sys
from typing import Dict, Iterable, List, Optional, Set, Tuple


SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1}

UNTRUSTED_EXPRESSION_PATTERNS = [
    r"github\.event\.issue\.title\b",
    r"github\.event\.issue\.body\b",
    r"github\.event\.pull_request\.title\b",
    r"github\.event\.pull_request\.body\b",
    r"github\.event\.pull_request\.head\.ref\b",
    r"github\.event\.pull_request\.head\.label\b",
    r"github\.event\.comment\.body\b",
    r"github\.event\.review\.body\b",
    r"github\.event\.review_comment\.body\b",
    r"github\.event\.discussion\.title\b",
    r"github\.event\.discussion\.body\b",
    r"github\.event\.pages\b[^}]*\.page_name\b",
    r"github\.event\.commits\b[^}]*\.(?:message|author\.email|author\.name)\b",
    r"github\.event\.head_commit\.(?:message|author\.email|author\.name)\b",
    r"github\.event\.workflow_run\.(?:head_branch|head_commit\.message)\b",
    r"github\.head_ref\b",
]
UNTRUSTED_EXPR_RE = re.compile(
    r"\$\{\{[^}]*(?:" + "|".join(UNTRUSTED_EXPRESSION_PATTERNS) + r")[^}]*\}\}"
)

PR_HEAD_REF_RE = re.compile(
    r"(?:github\.event\.pull_request\.head\.(?:sha|ref)|github\.head_ref|"
    r"refs/pull/\$\{\{\s*github\.event\.(?:pull_request\.)?number\s*\}\}/(?:head|merge))"
)

# Shell-level PR head tracking (GHA-SEC-002 in `run:` blocks)
EXPR_RE = re.compile(r"\$\{\{.*?\}\}")
PR_HEAD_EXPR_RE = re.compile(
    r"github\.head_ref\b|github\.event\.pull_request\.head\."
    r"(?:sha|ref|repo\.(?:full_name|clone_url|git_url|ssh_url|html_url))\b"
)
PR_REFSPEC_RE = re.compile(r"(?:^|[+/])pull/[^/\s]+/(?:head|merge)\b")
SHELL_ASSIGN_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)=(.*)$", re.DOTALL)
PR_HEAD_MARK = "@PR_HEAD@"
SHELL_PREFIX_WORDS = {"if", "then", "else", "elif", "do", "while", "until", "!", "{", "sudo", "time", "exec", "command", "env"}
GIT_CHECKOUT_COMMANDS = {
    "checkout", "switch", "reset", "merge", "pull", "rebase", "cherry-pick", "worktree", "clone",
}

SHA_40_RE = re.compile(r"^[0-9a-fA-F]{40}$")
DOCKER_DIGEST_RE = re.compile(r"@sha256:[0-9a-fA-F]{64}$")

SECRET_VALUE_PATTERNS: List[Tuple[str, re.Pattern[str]]] = [
    ("GitHub personal/OAuth token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{20,}\b")),
    ("GitHub fine-grained PAT", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("AWS Access Key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Stripe/OpenAI-style secret key", re.compile(r"\b(?:sk_live|sk_test)_[A-Za-z0-9]{16,}\b")),
    ("Slack token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("npm token", re.compile(r"\bnpm_[A-Za-z0-9]{20,}\b")),
    ("GitLab PAT", re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}\b")),
    ("Private key block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
]

SENSITIVE_ENV_KEY_RE = re.compile(
    r"(?:SECRET|TOKEN|API_KEY|APIKEY|PASSWORD|PASSWD|PRIVATE_KEY|ACCESS_KEY|AUTH_KEY|CLIENT_SECRET)",
    re.IGNORECASE,
)

SAFE_ENV_VALUE_RE = re.compile(
    r"^(?:\$\{\{[^}]+\}\}|\$[A-Za-z_][A-Za-z0-9_]*|\$\{[A-Za-z_][A-Za-z0-9_]*\}|"
    r"true|false|yes|no|null|none|localhost|127\.0\.0\.1|0|1)$",
    re.IGNORECASE,
)

PACKAGE_INSTALL_RE = re.compile(
    r"(?:\bnpm\s+(?:ci|install|i)\b|\byarn(?:\s+install)?(?:\s+--frozen-lockfile)?\b|"
    r"\bpnpm\s+(?:install|i)\b|\bpip3?\s+install\b|\bpoetry\s+install\b|"
    r"\buv\s+(?:sync|pip\s+install)\b|\bgo\s+(?:test|build|mod\s+download)\b|"
    r"\bcargo\s+(?:build|test|check|clippy)\b|\bmvn\s+(?:test|package|verify|install)\b|"
    r"\b(?:gradle|\./gradlew)\s+(?:build|test|check)\b|\bbundle\s+install\b)"
)

CACHE_SETUP_ACTIONS = {
    "actions/setup-node",
    "actions/setup-python",
    "actions/setup-go",
    "actions/setup-java",
    "actions/setup-dotnet",
    "ruby/setup-ruby",
}

DEDICATED_CACHE_ACTIONS = {
    "actions/cache",
    "actions/cache/restore",
    "swatinem/rust-cache",
    "astral-sh/setup-uv",
    "pnpm/action-setup",
}

FULL_HISTORY_NEEDED_RE = re.compile(
    r"(?:git\s+(?:log|describe|rev-list|diff\s+origin)|semantic-release|changesets|"
    r"sonarsource|sonar-scanner|gitleaks|trufflehog|codecov|release-please|goreleaser)",
    re.IGNORECASE,
)

DOCKER_CLI_BUILD_RE = re.compile(r"\bdocker\s+(?:build|compose\s+build)\b")

LIGHTWEIGHT_JOB_RE = re.compile(
    r"(?:lint|format|prettier|eslint|ruff|flake8|black|docs|markdown|spell|check|"
    r"typecheck|mypy|validate|yamllint|shellcheck|commitlint)",
    re.IGNORECASE,
)

EXPENSIVE_RUNNER_RE = re.compile(
    r"(?:macos-[\w.-]+|windows-[\w.-]+|ubuntu-[\w.-]*-(?:4|8|16|32|64)-cores|[\w.-]+-(?:large|xlarge))",
    re.IGNORECASE,
)


@dataclass
class Step:
    start_line: int
    name: str = ""
    uses: Optional[Tuple[int, str]] = None
    with_map: Dict[str, Tuple[int, str]] = field(default_factory=dict)
    env_entries: List[Tuple[int, str, str]] = field(default_factory=list)
    run_lines: List[Tuple[int, str]] = field(default_factory=list)


@dataclass
class Job:
    job_id: str
    start_line: int
    name: str = ""
    runs_on: Optional[Tuple[int, str]] = None
    permissions_line: Optional[int] = None
    permissions_scalar: Optional[str] = None
    permissions_map: Dict[str, Tuple[int, str]] = field(default_factory=dict)
    concurrency_line: Optional[int] = None
    concurrency_cancel_in_progress: Optional[Tuple[int, str]] = None
    timeout_minutes: Optional[Tuple[int, str]] = None
    env_entries: List[Tuple[int, str, str]] = field(default_factory=list)
    steps: List[Step] = field(default_factory=list)


@dataclass
class Workflow:
    path: str
    name: str = ""
    triggers: Dict[str, int] = field(default_factory=dict)
    trigger_has_path_filter: Dict[str, bool] = field(default_factory=dict)
    on_line: Optional[int] = None
    permissions_line: Optional[int] = None
    permissions_scalar: Optional[str] = None
    permissions_map: Dict[str, Tuple[int, str]] = field(default_factory=dict)
    concurrency_line: Optional[int] = None
    concurrency_cancel_in_progress: Optional[Tuple[int, str]] = None
    env_entries: List[Tuple[int, str, str]] = field(default_factory=list)
    jobs: List[Job] = field(default_factory=list)


@dataclass
class Finding:
    rule_id: str
    category: str  # "security" or "speed"
    severity: str  # "critical", "high", "medium", "low"
    file: str
    line: int
    job: str
    title: str
    message: str
    remediation: str


def strip_inline_comment(text: str) -> str:
    """Strip YAML comments outside single or double quotes."""
    in_single = False
    in_double = False
    for idx, ch in enumerate(text):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or text[idx - 1].isspace():
                return text[:idx].rstrip()
    return text.rstrip()


def unquote(val: str) -> str:
    val = val.strip()
    if len(val) >= 2 and ((val[0] == '"' and val[-1] == '"') or (val[0] == "'" and val[-1] == "'")):
        return val[1:-1]
    return val


def split_key_value(stripped: str) -> Optional[Tuple[str, str]]:
    """Parse `key: value` or `key:` from a stripped YAML line."""
    if not stripped or stripped.startswith("-"):
        return None
    in_single = False
    in_double = False
    for idx, ch in enumerate(stripped):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == ":" and not in_single and not in_double:
            if idx + 1 == len(stripped) or stripped[idx + 1].isspace():
                key = unquote(stripped[:idx].strip())
                val = stripped[idx + 1 :].strip()
                return key, val
    return None


def parse_inline_list(val: str) -> List[str]:
    val = val.strip()
    if val.startswith("[") and val.endswith("]"):
        inner = val[1:-1].strip()
        if not inner:
            return []
        return [unquote(item.strip()) for item in inner.split(",") if item.strip()]
    return [unquote(val)] if val else []


def parse_workflow(file_path: Path, display_path: str) -> Workflow:
    """Parse a GitHub Actions workflow YAML file using indentation tracking."""
    raw_text = file_path.read_text(encoding="utf-8", errors="replace")
    lines = raw_text.splitlines()
    wf = Workflow(path=display_path)

    n = len(lines)
    i = 0

    def get_indent(line: str) -> int:
        return len(line) - len(line.lstrip(" "))

    def parse_block_scalar(start_idx: int, parent_indent: int) -> Tuple[List[Tuple[int, str]], int]:
        collected: List[Tuple[int, str]] = []
        idx = start_idx
        block_indent: Optional[int] = None
        while idx < n:
            raw_line = lines[idx]
            if not raw_line.strip():
                collected.append((idx + 1, ""))
                idx += 1
                continue
            ind = get_indent(raw_line)
            if block_indent is None:
                if ind <= parent_indent:
                    break
                block_indent = ind
            if ind < block_indent:
                break
            collected.append((idx + 1, raw_line[block_indent:]))
            idx += 1
        return collected, idx

    # Track top-level context
    top_section: Optional[str] = None
    current_trigger: Optional[str] = None
    trigger_indent: Optional[int] = None

    jobs_indent: Optional[int] = None
    current_job: Optional[Job] = None
    job_prop_indent: Optional[int] = None
    job_section: Optional[str] = None  # "permissions", "concurrency", "env", "steps"

    steps_indent: Optional[int] = None
    current_step: Optional[Step] = None
    step_prop_indent: Optional[int] = None
    step_section: Optional[str] = None  # "with", "env"

    while i < n:
        raw_line = lines[i]
        line_no = i + 1

        if not raw_line.strip() or raw_line.lstrip().startswith("#"):
            i += 1
            continue

        indent = get_indent(raw_line)
        clean = strip_inline_comment(raw_line).strip()
        if not clean:
            i += 1
            continue

        # Top-level key (indent == 0)
        if indent == 0:
            top_section = None
            current_trigger = None
            trigger_indent = None
            jobs_indent = None
            current_job = None
            job_prop_indent = None
            job_section = None
            steps_indent = None
            current_step = None
            step_prop_indent = None
            step_section = None

            kv = split_key_value(clean)
            if kv:
                key, val = kv
                if key == "name":
                    wf.name = unquote(val)
                elif key == "on":
                    wf.on_line = line_no
                    if val:
                        for trig in parse_inline_list(val):
                            wf.triggers[trig] = line_no
                            wf.trigger_has_path_filter.setdefault(trig, False)
                    else:
                        top_section = "on"
                elif key == "permissions":
                    wf.permissions_line = line_no
                    if val:
                        wf.permissions_scalar = unquote(val)
                    else:
                        top_section = "permissions"
                elif key == "concurrency":
                    wf.concurrency_line = line_no
                    if val:
                        # Scalar concurrency group string means cancel-in-progress not set
                        pass
                    else:
                        top_section = "concurrency"
                elif key == "env":
                    if not val:
                        top_section = "env"
                elif key == "jobs":
                    top_section = "jobs"
            i += 1
            continue

        # Inside top-level `on:`
        if top_section == "on":
            if clean.startswith("- "):
                trig = unquote(clean[2:].strip())
                if trig:
                    wf.triggers[trig] = line_no
                    wf.trigger_has_path_filter.setdefault(trig, False)
            else:
                kv = split_key_value(clean)
                if kv:
                    key, _ = kv
                    if trigger_indent is None or indent <= trigger_indent:
                        trigger_indent = indent
                        current_trigger = key
                        wf.triggers[key] = line_no
                        wf.trigger_has_path_filter.setdefault(key, False)
                    elif current_trigger and key in ("paths", "paths-ignore"):
                        wf.trigger_has_path_filter[current_trigger] = True
            i += 1
            continue

        # Inside top-level `permissions:`
        if top_section == "permissions":
            kv = split_key_value(clean)
            if kv:
                k, v = kv
                wf.permissions_map[k] = (line_no, unquote(v))
            i += 1
            continue

        # Inside top-level `concurrency:`
        if top_section == "concurrency":
            kv = split_key_value(clean)
            if kv:
                k, v = kv
                if k == "cancel-in-progress":
                    wf.concurrency_cancel_in_progress = (line_no, unquote(v))
            i += 1
            continue

        # Inside top-level `env:`
        if top_section == "env":
            kv = split_key_value(clean)
            if kv:
                k, v = kv
                wf.env_entries.append((line_no, k, unquote(v)))
            i += 1
            continue

        # Inside top-level `jobs:`
        if top_section == "jobs":
            if jobs_indent is None:
                jobs_indent = indent

            if indent == jobs_indent:
                kv = split_key_value(clean)
                if kv:
                    job_id, _ = kv
                    current_job = Job(job_id=job_id, start_line=line_no)
                    wf.jobs.append(current_job)
                    job_prop_indent = None
                    job_section = None
                    steps_indent = None
                    current_step = None
                    step_prop_indent = None
                    step_section = None
                i += 1
                continue

            if current_job is None:
                i += 1
                continue

            if job_prop_indent is None:
                job_prop_indent = indent

            # Job-level property
            if indent == job_prop_indent:
                job_section = None
                steps_indent = None
                current_step = None
                step_prop_indent = None
                step_section = None

                kv = split_key_value(clean)
                if kv:
                    k, v = kv
                    if k == "name":
                        current_job.name = unquote(v)
                    elif k == "runs-on":
                        if v:
                            current_job.runs_on = (line_no, unquote(v))
                        else:
                            job_section = "runs-on"
                    elif k == "permissions":
                        current_job.permissions_line = line_no
                        if v:
                            current_job.permissions_scalar = unquote(v)
                        else:
                            job_section = "permissions"
                    elif k == "concurrency":
                        current_job.concurrency_line = line_no
                        if not v:
                            job_section = "concurrency"
                    elif k == "timeout-minutes":
                        current_job.timeout_minutes = (line_no, unquote(v))
                    elif k == "env":
                        if not v:
                            job_section = "env"
                    elif k == "steps":
                        job_section = "steps"
                i += 1
                continue

            # Inside job sub-sections
            if job_section == "runs-on":
                if clean.startswith("- "):
                    item = unquote(clean[2:].strip())
                    if current_job.runs_on is None:
                        current_job.runs_on = (line_no, item)
                    else:
                        prev_line, prev_val = current_job.runs_on
                        current_job.runs_on = (prev_line, f"{prev_val}, {item}")
                i += 1
                continue

            if job_section == "permissions":
                kv = split_key_value(clean)
                if kv:
                    k, v = kv
                    current_job.permissions_map[k] = (line_no, unquote(v))
                i += 1
                continue

            if job_section == "concurrency":
                kv = split_key_value(clean)
                if kv:
                    k, v = kv
                    if k == "cancel-in-progress":
                        current_job.concurrency_cancel_in_progress = (line_no, unquote(v))
                i += 1
                continue

            if job_section == "env":
                kv = split_key_value(clean)
                if kv:
                    k, v = kv
                    current_job.env_entries.append((line_no, k, unquote(v)))
                i += 1
                continue

            if job_section == "steps":
                if steps_indent is None and clean.startswith("-"):
                    steps_indent = indent

                # Start of a new step item
                if steps_indent is not None and indent == steps_indent and clean.startswith("-"):
                    current_step = Step(start_line=line_no)
                    current_job.steps.append(current_step)
                    step_section = None
                    step_prop_indent = indent + 2

                    after_dash = clean[1:].strip()
                    if after_dash:
                        kv = split_key_value(after_dash)
                        if kv:
                            k, v = kv
                            if k == "name":
                                current_step.name = unquote(v)
                            elif k == "uses":
                                current_step.uses = (line_no, unquote(v))
                            elif k == "with":
                                step_section = "with"
                            elif k == "env":
                                step_section = "env"
                            elif k == "run":
                                if v in ("|", "|-", "|+", ">", ">-", ">+"):
                                    block, next_i = parse_block_scalar(i + 1, indent)
                                    current_step.run_lines.extend(block)
                                    i = next_i
                                    continue
                                elif v:
                                    current_step.run_lines.append((line_no, unquote(v)))
                    i += 1
                    continue

                if current_step is None:
                    i += 1
                    continue

                # Determine step property indentation if first line after bare `-`
                if step_prop_indent is not None and indent <= step_prop_indent:
                    step_prop_indent = indent
                    step_section = None
                    kv = split_key_value(clean)
                    if kv:
                        k, v = kv
                        if k == "name":
                            current_step.name = unquote(v)
                        elif k == "uses":
                            current_step.uses = (line_no, unquote(v))
                        elif k == "with":
                            if not v:
                                step_section = "with"
                        elif k == "env":
                            if not v:
                                step_section = "env"
                        elif k == "run":
                            if v in ("|", "|-", "|+", ">", ">-", ">+"):
                                block, next_i = parse_block_scalar(i + 1, indent)
                                current_step.run_lines.extend(block)
                                i = next_i
                                continue
                            elif v:
                                current_step.run_lines.append((line_no, unquote(v)))
                    i += 1
                    continue

                # Inside step `with:` or `env:`
                if step_section == "with":
                    kv = split_key_value(clean)
                    if kv:
                        k, v = kv
                        if v in ("|", "|-", "|+", ">", ">-", ">+"):
                            block, next_i = parse_block_scalar(i + 1, indent)
                            joined = "\n".join(text for _, text in block)
                            current_step.with_map[k] = (line_no, joined)
                            i = next_i
                            continue
                        current_step.with_map[k] = (line_no, unquote(v))
                    i += 1
                    continue

                if step_section == "env":
                    kv = split_key_value(clean)
                    if kv:
                        k, v = kv
                        current_step.env_entries.append((line_no, k, unquote(v)))
                    i += 1
                    continue

        i += 1

    return wf


def normalize_action_name(uses_val: str) -> str:
    """Return lowercase `owner/repo` portion of a `uses:` reference."""
    base = uses_val.split("@", 1)[0].strip().lower()
    parts = base.split("/")
    if len(parts) >= 2:
        return f"{parts[0]}/{parts[1]}"
    return base


def is_truthy_cancel(val: str) -> bool:
    low = val.strip().lower()
    if low == "true":
        return True
    if low.startswith("${{") and "false" not in low:
        return True
    return False


def is_pinned_uses(uses_val: str) -> bool:
    """Return True if action uses local path, 40-char commit SHA, or docker digest."""
    if uses_val.startswith("./") or uses_val.startswith(".\\"):
        return True
    if uses_val.startswith("docker://"):
        return bool(DOCKER_DIGEST_RE.search(uses_val))
    if "@" not in uses_val:
        return False
    ref = uses_val.rsplit("@", 1)[1].strip()
    return bool(SHA_40_RE.match(ref))


def check_secret_literal_in_env(key: str, val: str) -> Optional[str]:
    """Return finding reason (redacted) if an env entry holds a hardcoded secret."""
    if not val or SAFE_ENV_VALUE_RE.match(val.strip()):
        return None
    for label, pattern in SECRET_VALUE_PATTERNS:
        if pattern.search(val):
            return f"Hardcoded {label} literal in env key '{key}' (value [REDACTED])."
    if SENSITIVE_ENV_KEY_RE.search(key):
        # Allow expressions referencing secrets/vars/inputs/needs/github
        if "${{" in val:
            return None
        # Flag literal strings of length >= 8 for sensitive env key names
        if len(val.strip()) >= 8:
            return (
                f"Sensitive env key '{key}' is assigned a hardcoded literal instead of "
                f"`${{{{ secrets.* }}}}` (value [REDACTED])."
            )
    return None


def check_secret_literal_in_run(text: str) -> Optional[str]:
    """Return finding reason (redacted) if a shell line contains a token-like literal."""
    for label, pattern in SECRET_VALUE_PATTERNS:
        if pattern.search(text):
            return f"Hardcoded {label} literal detected inside `run:` command (value [REDACTED])."
    return None


def split_shell_commands(line: str) -> List[List[str]]:
    """Split one logical shell line into commands, each a list of unquoted words."""
    lexer = shlex.shlex(line, posix=True, punctuation_chars=";&|()`")
    lexer.whitespace_split = True
    try:
        tokens = list(lexer)
    except ValueError:  # Quote spans several lines; fall back to plain words
        tokens = line.replace('"', "").replace("'", "").split()
    commands: List[List[str]] = [[]]
    for tok in tokens:
        if tok and all(ch in ";&|()`" for ch in tok):
            commands.append([])
        else:
            commands[-1].append(tok)
    return [c for c in commands if c]


def drop_options(words: List[str], with_value: Set[str]) -> List[str]:
    """Drop leading options, including the value of those listed in `with_value`."""
    idx = 0
    while idx < len(words) and words[idx].startswith("-"):
        idx += 2 if words[idx] in with_value else 1
    return words[idx:]


class PrHeadTracker:
    """Track PR head refs through the shell commands of one job.

    Reports commands that place PR head code in the workspace. Fetching a PR ref
    without checking it out (for example to run `git diff`) is not reported.
    """

    def __init__(self, env: Iterable[Tuple[int, str, str]]) -> None:
        self.tainted_refs: Set[str] = set()
        self.fork_remotes: Set[str] = set()
        self.job_vars = self._head_vars(env)

    @staticmethod
    def _head_vars(env: Iterable[Tuple[int, str, str]]) -> Dict[str, bool]:
        return {key: bool(PR_HEAD_EXPR_RE.search(val) or PR_HEAD_REF_RE.search(val)) for _, key, val in env}

    def _is_head(self, word: str) -> bool:
        return (
            PR_HEAD_MARK in word
            or bool(PR_REFSPEC_RE.search(word))
            or re.split(r"[~^]", word, maxsplit=1)[0] in self.tainted_refs
            or word.split("/", 1)[0] in self.fork_remotes
        )

    def _checks_out_head(self, words: List[str]) -> bool:
        tool = words[0].rsplit("/", 1)[-1]
        if tool == "gh":
            args = drop_options(words[1:], {"-R", "--repo"})
            if args[:1] == ["pr"]:
                args = drop_options(args[1:], {"-R", "--repo"})
                return args[:1] in (["checkout"], ["co"])
            return args[:2] == ["repo", "clone"] and any(self._is_head(a) for a in args[2:])
        if tool != "git":
            return False

        args = drop_options(words[1:], {"-C", "-c", "--git-dir", "--work-tree"})
        if not args:
            return False
        sub, rest = args[0], args[1:]
        if sub == "remote" and rest[:1] == ["add"]:
            names = drop_options(rest[1:], {"-t", "-m"})
            if len(names) >= 2 and self._is_head(names[1]):
                self.fork_remotes.add(names[0])
            return False
        if sub == "fetch":
            heads = [a for a in rest if self._is_head(a)]
            self.tainted_refs.discard("FETCH_HEAD")
            if heads:
                self.tainted_refs.add("FETCH_HEAD")
            for refspec in heads:
                if ":" in refspec and "://" not in refspec:
                    dest = refspec.rsplit(":", 1)[1]
                    self.tainted_refs.update({dest, re.sub(r"^refs/(?:heads|remotes)/", "", dest)})
            return False
        if sub not in GIT_CHECKOUT_COMMANDS:
            return False
        # A new branch's own name says nothing about where its code comes from.
        sources = [
            arg
            for pos, arg in enumerate(rest)
            if pos == 0 or rest[pos - 1] not in ("-b", "-B", "-c", "-C", "--orphan")
        ]
        return any(self._is_head(a) for a in sources)

    def scan_step(self, step: Step) -> Optional[Tuple[int, str]]:
        """Return (line, command) for the first PR head checkout in the step."""
        shell_vars = {**self.job_vars, **self._head_vars(step.env_entries)}
        first: Optional[Tuple[int, str]] = None
        pending = ""
        pending_line = 0
        for line_no, text in step.run_lines:
            if not pending:
                pending_line = line_no
            pending += text
            if pending.endswith("\\"):
                pending = pending[:-1] + " "
                continue
            logical, pending = pending, ""

            # Expressions can hold `||` and quotes, so replace them before splitting.
            masked = EXPR_RE.sub(
                lambda m: PR_HEAD_MARK if PR_HEAD_EXPR_RE.search(m.group(0)) else "@EXPR@", logical
            )
            for words in split_shell_commands(masked):
                words = [
                    re.sub(
                        r"\$(?:\{(\w+)\}|(\w+))",
                        lambda m: PR_HEAD_MARK if shell_vars.get(m.group(1) or m.group(2)) else m.group(0),
                        w,
                    )
                    for w in words
                ]
                if words[0] == "export":
                    words = words[1:]
                while words:
                    assign = SHELL_ASSIGN_RE.match(words[0])
                    if assign:
                        shell_vars[assign.group(1)] = self._is_head(assign.group(2))
                    elif words[0] not in SHELL_PREFIX_WORDS:
                        break
                    words = words[1:]
                if words and self._checks_out_head(words) and first is None:
                    first = (pending_line, " ".join(logical.split()))
        return first


def analyze_workflow(wf: Workflow) -> List[Finding]:
    findings: List[Finding] = []
    has_pr_or_push = any(t in wf.triggers for t in ("push", "pull_request", "pull_request_target"))
    has_pr_target = "pull_request_target" in wf.triggers

    # --- Top-level GHA-SEC-004: Permissions ---
    top_has_perms = wf.permissions_line is not None
    if wf.permissions_scalar and wf.permissions_scalar.lower() == "write-all":
        findings.append(
            Finding(
                rule_id="GHA-SEC-004",
                category="security",
                severity="high",
                file=wf.path,
                line=wf.permissions_line or 1,
                job="<workflow>",
                title="Overly broad `permissions: write-all`",
                message="Top-level `permissions: write-all` grants every GITHUB_TOKEN write scope to all jobs.",
                remediation="Replace with top-level `permissions: { contents: read }` and grant minimal write scopes only on the specific job that needs them.",
            )
        )

    # --- Top-level GHA-SEC-005: Hardcoded secrets in workflow env ---
    for line_no, key, val in wf.env_entries:
        reason = check_secret_literal_in_env(key, val)
        if reason:
            findings.append(
                Finding(
                    rule_id="GHA-SEC-005",
                    category="security",
                    severity="medium",
                    file=wf.path,
                    line=line_no,
                    job="<workflow>",
                    title="Hardcoded secret-like literal in workflow `env:`",
                    message=reason,
                    remediation=f"Move the value into GitHub Actions Secrets and reference it as `${{{{ secrets.{key} }}}}`.",
                )
            )

    # --- Top-level GHA-SPD-001: Concurrency with cancel-in-progress ---
    if has_pr_or_push:
        top_cancel_ok = bool(
            wf.concurrency_cancel_in_progress
            and is_truthy_cancel(wf.concurrency_cancel_in_progress[1])
        )
        all_jobs_cancel_ok = bool(wf.jobs) and all(
            j.concurrency_cancel_in_progress
            and is_truthy_cancel(j.concurrency_cancel_in_progress[1])
            for j in wf.jobs
        )
        if not top_cancel_ok and not all_jobs_cancel_ok:
            line = wf.concurrency_line or wf.on_line or 1
            findings.append(
                Finding(
                    rule_id="GHA-SPD-001",
                    category="speed",
                    severity="high",
                    file=wf.path,
                    line=line,
                    job="<workflow>",
                    title="Missing `concurrency` with `cancel-in-progress: true`",
                    message="Workflow runs on `push`/`pull_request` without cancelling superseded runs, wasting runner minutes on rapid commits.",
                    remediation=(
                        "Add a top-level `concurrency:` block:\n"
                        "  concurrency:\n"
                        "    group: ${{ github.workflow }}-${{ github.ref }}\n"
                        "    cancel-in-progress: ${{ github.ref != 'refs/heads/main' }}"
                    ),
                )
            )

    # --- Top-level GHA-SPD-004 (path filters for doc-only changes) ---
    pr_push_triggers = [t for t in ("push", "pull_request") if t in wf.triggers]
    if pr_push_triggers and not any(wf.trigger_has_path_filter.get(t, False) for t in pr_push_triggers):
        first_trig = pr_push_triggers[0]
        findings.append(
            Finding(
                rule_id="GHA-SPD-004",
                category="speed",
                severity="medium",
                file=wf.path,
                line=wf.triggers[first_trig],
                job="<workflow>",
                title="Missing `paths-ignore` / `paths` filter on trigger",
                message=f"Trigger `{first_trig}` runs full CI on documentation-only edits (e.g., README/Markdown updates).",
                remediation="Add `paths-ignore: ['**.md', 'docs/**', '.gitignore']` under `push:` and `pull_request:` unless docs are validated by this workflow.",
            )
        )

    # --- Per-Job Checks ---
    jobs_missing_perms: List[Job] = []

    for job in wf.jobs:
        # Job-level GHA-SEC-004
        if job.permissions_scalar and job.permissions_scalar.lower() == "write-all":
            findings.append(
                Finding(
                    rule_id="GHA-SEC-004",
                    category="security",
                    severity="high",
                    file=wf.path,
                    line=job.permissions_line or job.start_line,
                    job=job.job_id,
                    title="Overly broad job-level `permissions: write-all`",
                    message=f"Job `{job.job_id}` sets `permissions: write-all`, granting full write access to the repository token.",
                    remediation="Restrict job permissions to the exact scopes needed (e.g., `contents: read`).",
                )
            )
        elif not top_has_perms and job.permissions_line is None:
            jobs_missing_perms.append(job)

        # Job-level GHA-SEC-005 (job env)
        for line_no, key, val in job.env_entries:
            reason = check_secret_literal_in_env(key, val)
            if reason:
                findings.append(
                    Finding(
                        rule_id="GHA-SEC-005",
                        category="security",
                        severity="medium",
                        file=wf.path,
                        line=line_no,
                        job=job.job_id,
                        title="Hardcoded secret-like literal in job `env:`",
                        message=reason,
                        remediation=f"Store the secret in GitHub Actions Secrets and reference `${{{{ secrets.{key} }}}}`.",
                    )
                )

        # Job-level GHA-SPD-003: timeout-minutes
        if job.timeout_minutes is None:
            findings.append(
                Finding(
                    rule_id="GHA-SPD-003",
                    category="speed",
                    severity="medium",
                    file=wf.path,
                    line=job.start_line,
                    job=job.job_id,
                    title="Missing `timeout-minutes` on job",
                    message=f"Job `{job.job_id}` omits `timeout-minutes` (defaults to 360 minutes; a hung step can burn 6 hours of runner billing).",
                    remediation="Set an explicit `timeout-minutes` (e.g., `15` for CI/test jobs, `10` for lint jobs).",
                )
            )

        # Job-level GHA-SPD-006: Expensive runner for lightweight job
        if job.runs_on is not None:
            runs_line, runs_val = job.runs_on
            job_descriptor = f"{job.job_id} {job.name} " + " ".join(s.name for s in job.steps)
            if EXPENSIVE_RUNNER_RE.search(runs_val) and LIGHTWEIGHT_JOB_RE.search(job_descriptor):
                findings.append(
                    Finding(
                        rule_id="GHA-SPD-006",
                        category="speed",
                        severity="low",
                        file=wf.path,
                        line=runs_line,
                        job=job.job_id,
                        title="Expensive runner used for lightweight job",
                        message=(
                            f"Job `{job.job_id}` runs lightweight lint/docs/check work on `{runs_val}` "
                            f"(macOS runners cost 10x Ubuntu; Windows costs 2x; larger multi-core runners cost 2x-16x)."
                        ),
                        remediation="Switch `runs-on` to `ubuntu-latest` (or `ubuntu-slim` where supported) for platform-independent checks.",
                    )
                )

        # Gather job-wide context for cross-step rules
        job_has_cache = False
        job_has_buildx = False
        job_needs_full_history = False
        first_pkg_install_line: Optional[Tuple[int, str]] = None
        docker_build_issues: List[Tuple[int, str]] = []
        fetch_depth_zero_lines: List[int] = []
        pr_head_tracker = PrHeadTracker(wf.env_entries + job.env_entries)

        for step in job.steps:
            # Step `uses:` checks
            if step.uses is not None:
                uses_line, uses_val = step.uses
                action_name = normalize_action_name(uses_val)

                # GHA-SEC-003: Unpinned action
                if not is_pinned_uses(uses_val):
                    findings.append(
                        Finding(
                            rule_id="GHA-SEC-003",
                            category="security",
                            severity="high",
                            file=wf.path,
                            line=uses_line,
                            job=job.job_id,
                            title="Unpinned GitHub Action reference",
                            message=f"Action `{uses_val}` is referenced by mutable tag/branch instead of a full 40-character commit SHA.",
                            remediation=f"Pin `{action_name}` to an immutable 40-char commit SHA with a version comment (e.g., `{action_name}@<40-char-sha> # v4`) and enable Dependabot for `github-actions`.",
                        )
                    )

                # GHA-SEC-002: pull_request_target + checkout of PR head
                if has_pr_target and action_name == "actions/checkout":
                    ref_entry = step.with_map.get("ref")
                    if ref_entry and PR_HEAD_REF_RE.search(ref_entry[1]):
                        findings.append(
                            Finding(
                                rule_id="GHA-SEC-002",
                                category="security",
                                severity="critical",
                                file=wf.path,
                                line=ref_entry[0],
                                job=job.job_id,
                                title="`pull_request_target` checks out untrusted PR head",
                                message=(
                                    f"Workflow uses `pull_request_target` (privileged base-repo token/secrets) "
                                    f"and `actions/checkout` checks out untrusted PR ref `{ref_entry[1]}`. "
                                    f"Current checkout releases refuse fork code here unless `allow-unsafe-pr-checkout: true` is set; "
                                    f"older SHA or version pins do not."
                                ),
                                remediation="Use `pull_request` instead of `pull_request_target`, or split untrusted build/test and privileged comment/label steps into separate workflows using `workflow_run`.",
                            )
                        )

                # GHA-SPD-004: fetch-depth: 0 tracking
                if action_name == "actions/checkout":
                    fd = step.with_map.get("fetch-depth")
                    if fd and fd[1].strip() == "0":
                        fetch_depth_zero_lines.append(fd[0])

                # Full history needed hints from actions
                if FULL_HISTORY_NEEDED_RE.search(uses_val):
                    job_needs_full_history = True

                # Caching detection
                if action_name in DEDICATED_CACHE_ACTIONS:
                    job_has_cache = True
                if action_name in CACHE_SETUP_ACTIONS:
                    if "cache" in step.with_map and step.with_map["cache"][1].strip().lower() not in ("", "false"):
                        job_has_cache = True
                    if "bundler-cache" in step.with_map and step.with_map["bundler-cache"][1].strip().lower() == "true":
                        job_has_cache = True

                # Docker Buildx & cache detection
                if action_name == "docker/setup-buildx-action":
                    job_has_buildx = True
                if action_name == "docker/build-push-action":
                    cache_from = step.with_map.get("cache-from")
                    has_gha_cache = bool(
                        cache_from and ("type=gha" in cache_from[1] or "type=registry" in cache_from[1])
                    )
                    if not has_gha_cache:
                        docker_build_issues.append(
                            (
                                uses_line,
                                "`docker/build-push-action` lacks `cache-from: type=gha` and `cache-to: type=gha,mode=max`.",
                            )
                        )

            # Step `env:` GHA-SEC-005
            for line_no, key, val in step.env_entries:
                reason = check_secret_literal_in_env(key, val)
                if reason:
                    findings.append(
                        Finding(
                            rule_id="GHA-SEC-005",
                            category="security",
                            severity="medium",
                            file=wf.path,
                            line=line_no,
                            job=job.job_id,
                            title="Hardcoded secret-like literal in step `env:`",
                            message=reason,
                            remediation=f"Move the secret to GitHub Actions Secrets and reference `${{{{ secrets.{key} }}}}`.",
                        )
                    )

            # GHA-SEC-002: PR head checked out by git/gh, which actions/checkout cannot block
            head_checkout = pr_head_tracker.scan_step(step) if has_pr_target else None
            if head_checkout:
                head_line, head_cmd = head_checkout
                if check_secret_literal_in_run(head_cmd):
                    head_cmd = "[REDACTED]"
                findings.append(
                    Finding(
                        rule_id="GHA-SEC-002",
                        category="security",
                        severity="critical",
                        file=wf.path,
                        line=head_line,
                        job=job.job_id,
                        title="`pull_request_target` checks out untrusted PR head in `run:`",
                        message=(
                            f"Workflow uses `pull_request_target` (privileged base-repo token/secrets) and `{head_cmd}` "
                            f"puts PR code in the workspace. The fork protection in `actions/checkout` does not cover `git` or `gh` commands."
                        ),
                        remediation="Use `pull_request` instead of `pull_request_target`, or split untrusted build/test and privileged comment/label steps into separate workflows using `workflow_run`. To only inspect a PR, use `gh pr diff` or `git diff` without checking it out.",
                    )
                )

            # Step `run:` checks
            for run_line, run_text in step.run_lines:
                # GHA-SEC-001: Expression injection
                match_inj = UNTRUSTED_EXPR_RE.search(run_text)
                if match_inj:
                    findings.append(
                        Finding(
                            rule_id="GHA-SEC-001",
                            category="security",
                            severity="critical",
                            file=wf.path,
                            line=run_line,
                            job=job.job_id,
                            title="Script injection via untrusted GitHub expression in `run:`",
                            message=(
                                f"Untrusted expression `{match_inj.group(0)}` is interpolated directly into a shell `run:` command, "
                                f"allowing arbitrary command execution via attacker-controlled PR/issue text."
                            ),
                            remediation="Pass the expression through a step `env:` variable (e.g., `PR_TITLE: ${{ github.event.pull_request.title }}`) and reference it double-quoted as `\"$PR_TITLE\"` in `run:`.",
                        )
                    )

                # GHA-SEC-005: Hardcoded token in run:
                secret_reason = check_secret_literal_in_run(run_text)
                if secret_reason:
                    findings.append(
                        Finding(
                            rule_id="GHA-SEC-005",
                            category="security",
                            severity="medium",
                            file=wf.path,
                            line=run_line,
                            job=job.job_id,
                            title="Hardcoded secret-like literal in `run:`",
                            message=secret_reason,
                            remediation="Pass the credential via step `env:` from `${{ secrets.* }}` and rotate the exposed token immediately.",
                        )
                    )

                # Full git history check
                if FULL_HISTORY_NEEDED_RE.search(run_text):
                    job_needs_full_history = True

                # Package install detection (for GHA-SPD-002)
                if first_pkg_install_line is None:
                    pkg_match = PACKAGE_INSTALL_RE.search(run_text)
                    if pkg_match:
                        first_pkg_install_line = (run_line, pkg_match.group(0))

                # Docker CLI build without buildx/cache (for GHA-SPD-005)
                if DOCKER_CLI_BUILD_RE.search(run_text):
                    if "buildx" not in run_text or "cache-from" not in run_text:
                        docker_build_issues.append(
                            (
                                run_line,
                                "Raw `docker build` runs without Docker Buildx layer caching (`type=gha`).",
                            )
                        )

        # Emit GHA-SPD-002 if package install found without caching
        if first_pkg_install_line is not None and not job_has_cache:
            pkg_line, pkg_cmd = first_pkg_install_line
            findings.append(
                Finding(
                    rule_id="GHA-SPD-002",
                    category="speed",
                    severity="high",
                    file=wf.path,
                    line=pkg_line,
                    job=job.job_id,
                    title="Missing dependency caching for package installation",
                    message=f"Job `{job.job_id}` executes `{pkg_cmd}` without dependency caching (`cache:` on setup-* or `actions/cache`).",
                    remediation="Enable built-in caching on `actions/setup-node` / `setup-python` / `setup-go` / `setup-java` (e.g., `cache: 'npm'`) or add `actions/cache` keyed by lockfile hash.",
                )
            )

        # Emit GHA-SPD-004 for unnecessary fetch-depth: 0
        if fetch_depth_zero_lines and not job_needs_full_history:
            for fd_line in fetch_depth_zero_lines:
                findings.append(
                    Finding(
                        rule_id="GHA-SPD-004",
                        category="speed",
                        severity="medium",
                        file=wf.path,
                        line=fd_line,
                        job=job.job_id,
                        title="Unnecessary full git clone (`fetch-depth: 0`)",
                        message=f"Job `{job.job_id}` uses `fetch-depth: 0` without an apparent git-history/release/scanning step, slowing checkout on large repositories.",
                        remediation="Remove `fetch-depth: 0` to use the fast default shallow clone (`fetch-depth: 1`).",
                    )
                )

        # Emit GHA-SPD-005 for Docker build caching
        for d_line, d_msg in docker_build_issues:
            extra = "" if job_has_buildx else " Also missing `docker/setup-buildx-action`."
            findings.append(
                Finding(
                    rule_id="GHA-SPD-005",
                    category="speed",
                    severity="medium",
                    file=wf.path,
                    line=d_line,
                    job=job.job_id,
                    title="Docker build without Buildx / GHA layer cache",
                    message=f"Job `{job.job_id}`: {d_msg}{extra}",
                    remediation="Add `docker/setup-buildx-action` and `docker/build-push-action` with `cache-from: type=gha` and `cache-to: type=gha,mode=max`.",
                )
            )

    # Emit GHA-SEC-004 if workflow has no top-level permissions and jobs lack explicit permissions
    if not top_has_perms and jobs_missing_perms:
        missing_names = ", ".join(j.job_id for j in jobs_missing_perms)
        findings.append(
            Finding(
                rule_id="GHA-SEC-004",
                category="security",
                severity="high",
                file=wf.path,
                line=wf.on_line or 1,
                job="<workflow>",
                title="Missing least-privilege `permissions:` block",
                message=f"No top-level `permissions:` declared and jobs lack explicit permissions ({missing_names}); token inherits repository default permissions.",
                remediation="Add top-level `permissions: { contents: read }` and elevate individual jobs only where strictly required.",
            )
        )

    return findings


def discover_workflow_files(target_path: Path) -> List[Tuple[Path, str]]:
    """Find GitHub Actions workflow YAML files under target_path."""
    if not target_path.exists():
        raise FileNotFoundError(f"Path does not exist: {target_path}")

    if target_path.is_file():
        if target_path.suffix.lower() in (".yml", ".yaml"):
            return [(target_path, target_path.name)]
        return []

    workflows_dir = target_path / ".github" / "workflows"
    search_root = workflows_dir if workflows_dir.is_dir() else target_path

    files: List[Path] = []
    if workflows_dir.is_dir():
        for ext in ("*.yml", "*.yaml"):
            files.extend(sorted(workflows_dir.glob(ext)))
    else:
        # Support pointing directly at a workflows directory
        if target_path.name == "workflows":
            for ext in ("*.yml", "*.yaml"):
                files.extend(sorted(target_path.glob(ext)))
        else:
            # Also search nested .github/workflows in monorepo/fixture directories only if direct check empty
            for sub in sorted(target_path.glob(".github/workflows/*.y*ml")):
                if sub.suffix.lower() in (".yml", ".yaml"):
                    files.append(sub)

    result: List[Tuple[Path, str]] = []
    seen = set()
    for f in sorted(files):
        resolved = f.resolve()
        if resolved in seen or not f.is_file():
            continue
        seen.add(resolved)
        try:
            rel = str(f.relative_to(target_path))
        except ValueError:
            rel = f.name
        result.append((f, rel))
    return result


def compute_summary(workflows_count: int, findings: List[Finding]) -> Dict[str, object]:
    sec_findings = [f for f in findings if f.category == "security"]
    spd_findings = [f for f in findings if f.category == "speed"]

    sec_weights = {"critical": 30, "high": 15, "medium": 8, "low": 3}
    spd_weights = {"critical": 25, "high": 20, "medium": 10, "low": 5}

    sec_score = max(0, 100 - sum(sec_weights[f.severity] for f in sec_findings))
    spd_score = max(0, 100 - sum(spd_weights[f.severity] for f in spd_findings))

    has_critical_sec = any(f.severity == "critical" for f in sec_findings)
    avg = (sec_score + spd_score) / 2.0
    if has_critical_sec:
        grade = "F" if avg < 50 else "D"
    elif avg >= 90:
        grade = "A"
    elif avg >= 80:
        grade = "B"
    elif avg >= 65:
        grade = "C"
    elif avg >= 50:
        grade = "D"
    else:
        grade = "F"

    # Estimate time & runner-minute savings conservatively
    min_mins = 0.0
    max_mins = 0.0
    impact_notes: List[str] = []

    spd_counts: Dict[str, int] = {}
    for f in spd_findings:
        spd_counts[f.rule_id] = spd_counts.get(f.rule_id, 0) + 1

    if spd_counts.get("GHA-SPD-002", 0) > 0:
        c = spd_counts["GHA-SPD-002"]
        min_mins += 1.5 * c
        max_mins += 4.0 * c
        impact_notes.append(f"Dependency caching ({c} job(s)): est. {1.5 * c:.1f}-{4.0 * c:.1f} min saved/run")

    if spd_counts.get("GHA-SPD-005", 0) > 0:
        c = spd_counts["GHA-SPD-005"]
        min_mins += 3.0 * c
        max_mins += 8.0 * c
        impact_notes.append(f"Docker Buildx GHA cache ({c} step(s)): est. {3.0 * c:.1f}-{8.0 * c:.1f} min saved/run")

    if spd_counts.get("GHA-SPD-001", 0) > 0:
        impact_notes.append("Concurrency auto-cancel: est. 15%-30% fewer wasted PR runner minutes")

    if spd_counts.get("GHA-SPD-004", 0) > 0:
        min_mins += 0.3
        max_mins += 1.5
        impact_notes.append("Shallow checkout / paths-ignore: skips doc-only runs (~10%-20% fewer triggers) + faster clone")

    if spd_counts.get("GHA-SPD-003", 0) > 0:
        impact_notes.append("Explicit `timeout-minutes`: caps hung-job blast radius from 360 min down to 10-20 min")

    if spd_counts.get("GHA-SPD-006", 0) > 0:
        impact_notes.append("Runner right-sizing: 2x-10x runner-minute cost reduction on affected lint/docs jobs")

    severity_counts = {
        "critical": sum(1 for f in findings if f.severity == "critical"),
        "high": sum(1 for f in findings if f.severity == "high"),
        "medium": sum(1 for f in findings if f.severity == "medium"),
        "low": sum(1 for f in findings if f.severity == "low"),
    }

    return {
        "workflows_scanned": workflows_count,
        "total_findings": len(findings),
        "security_findings": len(sec_findings),
        "speed_findings": len(spd_findings),
        "severity_counts": severity_counts,
        "security_score": sec_score,
        "speed_score": spd_score,
        "overall_grade": grade,
        "estimated_impact": {
            "minutes_saved_per_run_min": round(min_mins, 1),
            "minutes_saved_per_run_max": round(max_mins, 1),
            "monthly_minutes_saved_at_200_runs_min": round(min_mins * 200),
            "monthly_minutes_saved_at_200_runs_max": round(max_mins * 200),
            "notes": impact_notes,
        },
    }


def format_markdown(target: str, summary: Dict[str, object], findings: List[Finding]) -> str:
    lines: List[str] = []
    lines.append("# GitHub Actions Security & Speed Audit Report")
    lines.append("")
    lines.append(f"- **Target:** `{target}`")
    lines.append(f"- **Workflows Scanned:** {summary['workflows_scanned']}")
    lines.append(f"- **Overall Grade:** **{summary['overall_grade']}**")
    lines.append(
        f"- **Scores:** Security `{summary['security_score']}/100` | Speed & Cost `{summary['speed_score']}/100`"
    )
    sev = summary["severity_counts"]
    lines.append(
        f"- **Findings:** {summary['total_findings']} total "
        f"(Critical: {sev['critical']}, High: {sev['high']}, Medium: {sev['medium']}, Low: {sev['low']})"
    )
    lines.append("")

    if summary["workflows_scanned"] == 0:
        lines.append("> No `.github/workflows/*.yml` or `*.yaml` files were found at the target path.")
        return "\n".join(lines)

    est = summary["estimated_impact"]
    lines.append("## Estimated Time & Runner-Cost Impact")
    if est["minutes_saved_per_run_max"] > 0 or est["notes"]:
        if est["minutes_saved_per_run_max"] > 0:
            lines.append(
                f"- **Estimated Wall-Clock Savings per CI Run:** "
                f"~{est['minutes_saved_per_run_min']}–{est['minutes_saved_per_run_max']} min/run "
                f"(~{est['monthly_minutes_saved_at_200_runs_min']}–{est['monthly_minutes_saved_at_200_runs_max']} runner min/month at 200 runs/mo)"
            )
        for note in est["notes"]:
            lines.append(f"- {note}")
    else:
        lines.append("- No major CI speed or runner-cost bottlenecks detected.")
    lines.append("")

    if not findings:
        lines.append("## Findings")
        lines.append("")
        lines.append("All scanned workflows passed all security and speed checks with 0 findings.")
        return "\n".join(lines)

    sorted_findings = sorted(
        findings,
        key=lambda f: (-SEVERITY_ORDER[f.severity], f.category, f.file, f.line, f.rule_id),
    )

    lines.append("## Findings Table")
    lines.append("")
    lines.append("| Rule | Category | Severity | File:Line | Job | Summary |")
    lines.append("|------|----------|----------|-----------|-----|---------|")
    for f in sorted_findings:
        lines.append(
            f"| `{f.rule_id}` | {f.category.title()} | **{f.severity.upper()}** | "
            f"`{f.file}:{f.line}` | `{f.job}` | {f.title} |"
        )
    lines.append("")

    lines.append("## Detailed Findings & Remediations")
    lines.append("")
    for idx, f in enumerate(sorted_findings, start=1):
        lines.append(
            f"### {idx}. [{f.severity.upper()}] `{f.rule_id}` — {f.title} (`{f.file}:{f.line}`)"
        )
        lines.append(f"- **Job:** `{f.job}`")
        lines.append(f"- **Issue:** {f.message}")
        lines.append(f"- **Recommended Fix:** {f.remediation}")
        lines.append("")

    return "\n".join(lines)


def run_audit(target_path: Path, min_severity: str = "low") -> Tuple[Dict[str, object], List[Finding]]:
    wf_files = discover_workflow_files(target_path)
    all_findings: List[Finding] = []
    for file_path, display_path in wf_files:
        wf = parse_workflow(file_path, display_path)
        all_findings.extend(analyze_workflow(wf))

    threshold = SEVERITY_ORDER.get(min_severity.lower(), 1)
    filtered = [f for f in all_findings if SEVERITY_ORDER[f.severity] >= threshold]
    summary = compute_summary(len(wf_files), filtered)
    return summary, filtered


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Read-only GitHub Actions supply-chain security and CI speed/cost static analyzer."
    )
    parser.add_argument(
        "--path",
        default=".",
        help="Repository root, workflows directory, or single workflow YAML file (default: current directory).",
    )
    parser.add_argument(
        "--format",
        choices=("markdown", "json"),
        default="markdown",
        help="Output format: markdown or json (default: markdown).",
    )
    parser.add_argument(
        "--min-severity",
        choices=("low", "medium", "high", "critical"),
        default="low",
        help="Minimum severity level to include in output (default: low).",
    )
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    target = Path(args.path)

    try:
        summary, findings = run_audit(target, min_severity=args.min_severity)
    except FileNotFoundError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    if args.format == "json":
        payload = {
            "target": str(target),
            "summary": summary,
            "findings": [asdict(f) for f in findings],
        }
        print(json.dumps(payload, indent=2))
    else:
        print(format_markdown(str(target), summary, findings))

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
