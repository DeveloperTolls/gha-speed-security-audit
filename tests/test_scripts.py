#!/usr/bin/env python3
"""Unit tests for scripts/audit_workflows.py (in-process, stdlib only)."""

from __future__ import annotations

import contextlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest


SKILL_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = SKILL_ROOT / "scripts"
FIXTURES_DIR = SKILL_ROOT / "tests" / "fixtures"

if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import audit_workflows  # noqa: E402


class TestAuditWorkflows(unittest.TestCase):
    def test_bad_repo_detects_all_security_and_speed_rules(self) -> None:
        bad_repo = FIXTURES_DIR / "bad-repo"
        summary, findings = audit_workflows.run_audit(bad_repo)

        self.assertEqual(summary["workflows_scanned"], 1)
        detected_rules = {f.rule_id for f in findings}

        expected_rules = {
            "GHA-SEC-001",
            "GHA-SEC-002",
            "GHA-SEC-003",
            "GHA-SEC-004",
            "GHA-SEC-005",
            "GHA-SPD-001",
            "GHA-SPD-002",
            "GHA-SPD-003",
            "GHA-SPD-004",
            "GHA-SPD-005",
            "GHA-SPD-006",
        }
        missing = expected_rules - detected_rules
        self.assertEqual(missing, set(), f"Missing expected rules: {sorted(missing)}")

        self.assertIn(summary["overall_grade"], ("D", "F"))
        self.assertGreater(summary["estimated_impact"]["minutes_saved_per_run_max"], 0)

    def test_good_repo_has_zero_critical_or_high_findings(self) -> None:
        good_repo = FIXTURES_DIR / "good-repo"
        summary, findings = audit_workflows.run_audit(good_repo)

        self.assertEqual(summary["workflows_scanned"], 1)
        crit_or_high = [f for f in findings if f.severity in ("critical", "high")]
        self.assertEqual(crit_or_high, [], f"Unexpected Critical/High findings: {crit_or_high}")
        self.assertEqual(len(findings), 0, f"Unexpected findings in good-repo: {findings}")
        self.assertEqual(summary["security_score"], 100)
        self.assertEqual(summary["speed_score"], 100)
        self.assertEqual(summary["overall_grade"], "A")

    def test_secret_values_are_always_redacted(self) -> None:
        bad_repo = FIXTURES_DIR / "bad-repo"

        # Verify JSON output redacts the bad-repo dummy secret value
        buf_json = io.StringIO()
        with contextlib.redirect_stdout(buf_json):
            rc = audit_workflows.main(["--path", str(bad_repo), "--format", "json"])
        self.assertEqual(rc, 0)
        raw_json = buf_json.getvalue()
        self.assertNotIn("fake-demo-placeholder-not-real", raw_json)
        self.assertIn("[REDACTED]", raw_json)

        # Verify Markdown output also redacts it
        buf_md = io.StringIO()
        with contextlib.redirect_stdout(buf_md):
            rc_md = audit_workflows.main(["--path", str(bad_repo), "--format", "markdown"])
        self.assertEqual(rc_md, 0)
        raw_md = buf_md.getvalue()
        self.assertNotIn("fake-demo-placeholder-not-real", raw_md)
        self.assertIn("[REDACTED]", raw_md)

        # Also test runtime-constructed token prefix inside a `run:` command
        synthetic_tok = "ghp" + "_" + ("A1b2C3d4E5" * 4)
        with tempfile.TemporaryDirectory() as tmpdir:
            wf_dir = Path(tmpdir) / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            (wf_dir / "leak.yml").write_text(
                "name: Leak\non: workflow_dispatch\npermissions:\n  contents: read\njobs:\n  j:\n"
                "    runs-on: ubuntu-latest\n    timeout-minutes: 5\n    steps:\n"
                f"      - run: curl -H 'Authorization: token {synthetic_tok}' https://api.example.com\n",
                encoding="utf-8",
            )
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                code = audit_workflows.main(["--path", tmpdir, "--format", "json"])
            self.assertEqual(code, 0)
            out = buf.getvalue()
            parsed = json.loads(out)
            rules = {f["rule_id"] for f in parsed["findings"]}
            self.assertIn("GHA-SEC-005", rules)
            self.assertNotIn(synthetic_tok, out)
            self.assertIn("[REDACTED]", out)

    def test_missing_permissions_block_triggers_sec_004(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            wf_dir = Path(tmpdir) / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            (wf_dir / "noperms.yml").write_text(
                "name: NoPerms\non: workflow_dispatch\njobs:\n  check:\n"
                "    runs-on: ubuntu-latest\n    timeout-minutes: 10\n    steps:\n"
                "      - run: echo ok\n",
                encoding="utf-8",
            )
            _, findings = audit_workflows.run_audit(Path(tmpdir))
            rules = {f.rule_id for f in findings}
            self.assertIn("GHA-SEC-004", rules)

    def _sec_002(self, run: str, trigger: str = "pull_request_target", env: str = "") -> list:
        """Audit a one-job workflow whose steps are the `---`-separated scripts in `run`."""
        steps = ""
        for script in run.split("\n---\n"):
            steps += "      - run: |\n" + "".join(f"          {line}\n" for line in script.split("\n"))
            steps += env
        with tempfile.TemporaryDirectory() as tmpdir:
            wf_dir = Path(tmpdir) / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            (wf_dir / "pr.yml").write_text(
                f"name: PR\non: {trigger}\npermissions:\n  contents: read\njobs:\n  j:\n"
                f"    runs-on: ubuntu-latest\n    timeout-minutes: 5\n    steps:\n{steps}",
                encoding="utf-8",
            )
            _, findings = audit_workflows.run_audit(Path(tmpdir))
        return [f for f in findings if f.rule_id == "GHA-SEC-002"]

    def test_shell_checkout_of_pr_head_triggers_sec_002(self) -> None:
        sha = "${{ github.event.pull_request.head.sha }}"
        num = "${{ github.event.pull_request.number }}"
        env = f"        env:\n          HEAD_SHA: {sha}\n"
        cases = {
            "gh": (f"gh pr checkout {num}\nmake test", ""),
            "gh with repo flag": (f"GH_TOKEN=x gh -R o/r pr checkout {num}", ""),
            "after &&": (f"cd app && gh pr checkout {num}", ""),
            "continuation": (f"gh pr checkout \\\n  {num}", ""),
            "git sha": (f"git fetch origin {sha}\ngit checkout {sha}", ""),
            "env var": ('git fetch origin "$HEAD_SHA"\ngit checkout "$HEAD_SHA"', env),
            "shell var": (f'SHA="{sha}"\ngit reset --hard "${{SHA}}"', ""),
            "fetch head": (f"git fetch origin pull/{num}/head\ngit checkout FETCH_HEAD", ""),
            "local branch": (f"git fetch origin refs/pull/{num}/merge:pr\ngit switch pr", ""),
            "across steps": (f"git fetch origin pull/{num}/head:pr\n---\ngit checkout pr", ""),
            "pull": (f"git pull origin pull/{num}/head", ""),
            "fork clone": ("git clone ${{ github.event.pull_request.head.repo.clone_url }} src", ""),
            "fork remote": (
                "git remote add fork ${{ github.event.pull_request.head.repo.clone_url }}\n"
                "git fetch fork\ngit checkout fork/main",
                "",
            ),
            "fallback expression": ("git checkout ${{ github.head_ref || github.ref_name }}", ""),
        }
        for name, (run, step_env) in cases.items():
            with self.subTest(name):
                hits = self._sec_002(run, env=step_env)
                self.assertEqual([h.severity for h in hits], ["critical"])

        # The finding points at the command, not at the start of the step.
        self.assertEqual(self._sec_002(f"echo start\ngh pr checkout {num}")[0].line, 12)

    def test_safe_shell_commands_do_not_trigger_sec_002(self) -> None:
        sha = "${{ github.event.pull_request.head.sha }}"
        num = "${{ github.event.pull_request.number }}"
        cases = {
            "diff only": f"git fetch origin {sha}\ngit diff --name-only origin/main {sha}",
            "gh diff": f"gh pr diff {num}",
            "base checkout": "git checkout ${{ github.event.pull_request.base.sha }}",
            "base fetched last": f"git fetch origin pull/{num}/head\ngit fetch origin main\ngit checkout FETCH_HEAD",
            "comment": f"# gh pr checkout {num}",
            "echoed": f'echo "run: gh pr checkout {num}; then test"',
            "new branch name": f"git checkout -b review-{sha} origin/main",
        }
        for name, run in cases.items():
            with self.subTest(name):
                self.assertEqual(self._sec_002(run), [])
        # `pull_request` gives fork PRs no secrets and a read-only token.
        self.assertEqual(self._sec_002(f"gh pr checkout {num}", trigger="pull_request"), [])

    def test_checked_out_command_never_prints_a_token(self) -> None:
        token = "ghp" + "_" + ("A1b2C3d4E5" * 4)
        hits = self._sec_002(f"GH_TOKEN={token} gh pr checkout 1")
        self.assertEqual(len(hits), 1)
        self.assertNotIn(token, hits[0].message)

    def test_empty_directory_and_missing_path_handling(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = audit_workflows.main(["--path", tmpdir, "--format", "json"])
            self.assertEqual(rc, 0)
            data = json.loads(buf.getvalue())
            self.assertEqual(data["summary"]["workflows_scanned"], 0)
            self.assertEqual(data["findings"], [])

        err_buf = io.StringIO()
        with contextlib.redirect_stderr(err_buf):
            rc_missing = audit_workflows.main(["--path", "/nonexistent/path/for/audit_test"])
        self.assertEqual(rc_missing, 1)
        self.assertIn("does not exist", err_buf.getvalue())

    def test_cli_json_and_markdown_output_schema(self) -> None:
        bad_repo = FIXTURES_DIR / "bad-repo"
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = audit_workflows.main(["--path", str(bad_repo), "--format", "json"])
        self.assertEqual(rc, 0)
        payload = json.loads(buf.getvalue())
        self.assertIn("target", payload)
        self.assertIn("summary", payload)
        self.assertIn("findings", payload)
        self.assertIn("estimated_impact", payload["summary"])
        for item in payload["findings"]:
            for key in ("rule_id", "category", "severity", "file", "line", "job", "title", "message", "remediation"):
                self.assertIn(key, item)


if __name__ == "__main__":
    unittest.main(verbosity=2)
