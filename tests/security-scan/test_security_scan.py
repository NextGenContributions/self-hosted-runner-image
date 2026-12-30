#!/usr/bin/env python3
"""Stdlib-only test suite for .github/workflows/security-scan.yml.

Extracts the embedded scope-resolution and summary-generator Python scripts
directly from the workflow YAML (no drift) and runs:
  - Matrix A: severity normalization, CVSS v3.1/v3.0/v2.0 math, OSV waterfall,
              multi-module/multi-lockfile parsing, secret redaction, error detection.
  - Matrix B: fail-on-findings x fail-on-severity x fail-on-unrated gating truth table.
  - Matrix C: tri-state scan-scope x GitHub event resolution on a synthetic git repo.
"""

import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
WORKFLOW_PATH = REPO_ROOT / ".github" / "workflows" / "security-scan.yml"


def extract_run_blocks(workflow_text):
    """Extract (step_name, run_script) pairs from security-scan.yml without PyYAML."""
    blocks = []
    lines = workflow_text.splitlines()
    cur_name = None
    i = 0
    while i < len(lines):
        line = lines[i]
        m_name = re.match(r"^\s*-\s+name:\s*(.+?)\s*$", line)
        if m_name:
            cur_name = m_name.group(1)
            i += 1
            continue
        m_run = re.match(r"^(\s*)run:\s*\|\s*$", line)
        if m_run:
            base_indent = len(m_run.group(1))
            i += 1
            body = []
            while i < len(lines):
                ln = lines[i]
                if ln.strip() == "":
                    body.append("")
                    i += 1
                    continue
                indent = len(ln) - len(ln.lstrip(" "))
                if indent <= base_indent:
                    break
                body.append(ln[base_indent + 2 :] if len(ln) >= base_indent + 2 else ln.lstrip(" "))
                i += 1
            blocks.append((cur_name or "unnamed", "\n".join(body) + "\n"))
            continue
        i += 1
    return blocks


def extract_heredoc_python(run_script, marker="PYEOF"):
    """Extract the first python3 ... <<'PYEOF' ... PYEOF body from a run block."""
    pat = re.compile(
        rf"python3[^\n]*<<'{marker}'[^\n]*\n(.*?)\n{marker}(?:\n|$)",
        re.DOTALL,
    )
    m = pat.search(run_script)
    if not m:
        raise AssertionError(f"Could not find python3 heredoc '{marker}' in run block")
    return m.group(1) + "\n"


def get_embedded_scripts():
    text = WORKFLOW_PATH.read_text(encoding="utf-8")
    blocks = dict(extract_run_blocks(text))
    scope_py = extract_heredoc_python(blocks["Resolve scan scope & validate inputs"])
    summary_py = extract_heredoc_python(blocks["Summary & gate"])
    return scope_py, summary_py


SCOPE_PY, SUMMARY_PY = get_embedded_scripts()


def run_summary(reports_dir, env_overrides=None):
    """Run the extracted summary generator against reports_dir."""
    env = os.environ.copy()
    env.update(
        {
            "SUMMARY_PROFILE": "full",
            "REPO_URL": "https://github.com/org/repo",
            "HEAD_SHA": "abc1234",
            "FAIL_ON_FINDINGS": "true",
            "FAIL_ON_SEVERITY": "high",
            "FAIL_ON_UNRATED": "default",
            "DB_UPDATED_AT_PATH": str(pathlib.Path(reports_dir) / "NO_UPDATED_AT"),
        }
    )
    if env_overrides:
        env.update(env_overrides)
    res = subprocess.run(
        [sys.executable, "-c", SUMMARY_PY, str(reports_dir)],
        capture_output=True,
        text=True,
        env=env,
        cwd=str(reports_dir),
    )
    assert res.returncode == 0, f"summary failed: {res.stderr}\n{res.stdout}"
    gate = json.loads((pathlib.Path(reports_dir) / "gate-result.json").read_text(encoding="utf-8"))
    return res.stdout, gate


def write_json(path, obj):
    pathlib.Path(path).write_text(json.dumps(obj), encoding="utf-8")


def write_text(path, text):
    pathlib.Path(path).write_text(text, encoding="utf-8")


class TestMatrixA(unittest.TestCase):
    """Severity extraction, CVSS math, OSV waterfall, redaction, error detection."""

    def test_trivy_vuln_misconfig_secret_and_redaction(self):
        with tempfile.TemporaryDirectory() as td:
            r = pathlib.Path(td)
            secret_val = "AKIAIOSFODNN7EXAMPLE"
            write_text(r / "outcomes.txt", "trivy=1\n")
            write_json(
                r / "trivy.json",
                {
                    "SchemaVersion": 2,
                    "Results": [
                        {
                            "Target": "Dockerfile",
                            "Vulnerabilities": [
                                {"VulnerabilityID": "CVE-1", "Severity": "CRITICAL", "PkgName": "openssl", "InstalledVersion": "1.0", "Title": "Bad"},
                                {"VulnerabilityID": "CVE-2", "Severity": "UNKNOWN", "PkgName": "foo", "InstalledVersion": "0.1", "Title": "Unknown sev"},
                            ],
                            "Misconfigurations": [
                                {"ID": "DS002", "Severity": "MEDIUM", "Title": "Root user"},
                            ],
                            "Secrets": [
                                {"RuleID": "aws-access-key-id", "Severity": "HIGH", "Category": "AWS", "Title": "AWS key", "StartLine": 4, "Match": secret_val, "Code": {"Lines": [{"Content": secret_val}]}},
                            ],
                        }
                    ],
                },
            )
            md, gate = run_summary(r)
            self.assertNotIn(secret_val, md)
            self.assertIn("🔴 1 CRITICAL", md)
            self.assertIn("🟠 1 HIGH", md)
            self.assertIn("🟡 1 MEDIUM", md)
            self.assertIn("⬜ 1 UNRATED", md)
            self.assertTrue(gate["should_fail"])
            self.assertEqual(gate["gated_count"], 2)  # CRITICAL + HIGH

    def test_opengrep_and_bandit_and_gosec_multimodule(self):
        with tempfile.TemporaryDirectory() as td:
            r = pathlib.Path(td)
            write_text(r / "outcomes.txt", "opengrep=1\nbandit=1\ngosec=1\n")
            write_json(
                r / "opengrep.json",
                {
                    "results": [
                        {"check_id": "a.b.err", "path": "a.py", "start": {"line": 1}, "extra": {"severity": "ERROR", "message": "e"}},
                        {"check_id": "a.b.warn", "path": "b.py", "start": {"line": 2}, "extra": {"severity": "WARNING", "message": "w"}},
                        {"check_id": "a.b.info", "path": "c.py", "start": {"line": 3}, "extra": {"severity": "INFO", "message": "i"}},
                    ]
                },
            )
            write_json(
                r / "bandit.json",
                {
                    "results": [
                        {"test_id": "B1", "issue_severity": "HIGH", "filename": "x.py", "line_number": 1, "issue_text": "h"},
                        {"test_id": "B2", "issue_severity": "MEDIUM", "filename": "x.py", "line_number": 2, "issue_text": "m"},
                        {"test_id": "B3", "issue_severity": "LOW", "filename": "x.py", "line_number": 3, "issue_text": "l"},
                    ]
                },
            )
            write_json(r / "gosec-meta.json", {"0": "svc-a", "1": "svc-b"})
            write_json(r / "gosec-0.json", {"Issues": [{"rule_id": "G101", "severity": "HIGH", "file": "main.go", "line": "5", "details": "d1"}]})
            write_json(r / "gosec-1.json", {"Issues": [{"rule_id": "G102", "severity": "LOW", "file": "net.go", "line": "9", "details": "d2"}]})

            md, _ = run_summary(r)
            self.assertIn("🟠 1 HIGH, 🟡 1 MEDIUM, ⚪ 1 INFO", md)
            self.assertIn("🟠 1 HIGH, 🟡 1 MEDIUM, 🔵 1 LOW", md)
            self.assertIn("🟠 1 HIGH, 🔵 1 LOW", md)
            self.assertIn("svc-a/main.go:5", md)
            self.assertIn("svc-b/net.go:9", md)

    def test_zizmor_levels_and_ignored(self):
        with tempfile.TemporaryDirectory() as td:
            r = pathlib.Path(td)
            write_text(r / "outcomes.txt", "zizmor=1\n")
            write_json(
                r / "zizmor.json",
                [
                    {"ident": "a", "desc": "high", "determinations": {"severity": "High"}, "ignored": False, "locations": []},
                    {"ident": "b", "desc": "med", "determinations": {"severity": "Medium"}, "ignored": False, "locations": []},
                    {"ident": "c", "desc": "info", "determinations": {"severity": "Informational"}, "ignored": False, "locations": []},
                    {"ident": "d", "desc": "ignored", "determinations": {"severity": "High"}, "ignored": True, "locations": []},
                ],
            )
            md, gate = run_summary(r)
            self.assertIn("🟠 1 HIGH, 🟡 1 MEDIUM, ⚪ 1 INFO", md)
            self.assertEqual(gate["total_count"], 3)
            self.assertNotIn("**d**", md)

    def test_npm_audit_multilockfile_all_severities(self):
        with tempfile.TemporaryDirectory() as td:
            r = pathlib.Path(td)
            write_text(r / "outcomes.txt", "npm-audit=1\n")
            write_json(r / "npm-audit-meta.json", {"0": ".", "1": "web"})
            write_json(
                r / "npm-audit-0.json",
                {
                    "vulnerabilities": {
                        "p1": {"severity": "critical", "range": "*", "via": [{"title": "c"}]},
                        "p2": {"severity": "high", "range": "*", "via": [{"title": "h"}]},
                        "p3": {"severity": "moderate", "range": "*", "via": [{"title": "m"}]},
                    }
                },
            )
            write_json(
                r / "npm-audit-1.json",
                {
                    "vulnerabilities": {
                        "p4": {"severity": "low", "range": "*", "via": [{"title": "l"}]},
                        "p5": {"severity": "info", "range": "*", "via": [{"title": "i"}]},
                    }
                },
            )
            md, gate = run_summary(r)
            self.assertIn("🔴 1 CRITICAL, 🟠 1 HIGH, 🟡 1 MEDIUM, 🔵 1 LOW, ⚪ 1 INFO", md)
            self.assertEqual(gate["gated_count"], 2)

    def test_cargo_audit_cvss_vectors(self):
        cases = [
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "CRITICAL (9.8)"),
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", "MEDIUM (6.1)"),
            ("CVSS:3.1/AV:A/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", "HIGH (8.0)"),
            ("CVSS:3.0/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H", "HIGH (8.1)"),
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", "INFO (0.0)"),
            (None, "⬜ UNRATED"),
        ]
        with tempfile.TemporaryDirectory() as td:
            r = pathlib.Path(td)
            write_text(r / "outcomes.txt", "cargo-audit=1\n")
            write_json(r / "cargo-audit-meta.json", {"0": "Cargo.lock"})
            write_json(
                r / "cargo-audit-0.json",
                {
                    "vulnerabilities": {
                        "list": [
                            {"advisory": {"id": f"RUSTSEC-2024-000{i}", "title": f"t{i}", "cvss": vec}, "package": {"name": "c", "version": "1.0"}}
                            for i, (vec, _) in enumerate(cases)
                        ]
                    }
                },
            )
            md, _ = run_summary(r)
            for _, expected in cases:
                self.assertIn(expected, md, f"Missing {expected} in output")

    def test_osv_waterfall_cases(self):
        with tempfile.TemporaryDirectory() as td:
            r = pathlib.Path(td)
            write_text(r / "outcomes.txt", "osv=1\n")
            write_json(
                r / "osv.json",
                {
                    "results": [
                        {
                            "packages": [
                                {
                                    "package": {"name": "pkg-v3", "ecosystem": "PyPI"},
                                    "groups": [{"ids": ["GHSA-1", "CVE-1"], "max_severity": "7.5"}],
                                    "vulnerabilities": [
                                        {"id": "GHSA-1", "summary": "v3 high", "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}]},
                                        {"id": "CVE-1", "summary": "v3 crit", "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]},
                                    ],
                                },
                                {
                                    "package": {"name": "pkg-v4", "ecosystem": "npm"},
                                    "groups": [{"ids": ["GHSA-4"], "max_severity": "8.7"}],
                                    "vulnerabilities": [
                                        {"id": "GHSA-4", "summary": "v4", "severity": [{"type": "CVSS_V4", "score": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"}]},
                                    ],
                                },
                                {
                                    "package": {"name": "pkg-v2-high", "ecosystem": "npm"},
                                    "groups": [{"ids": ["GHSA-2H"], "max_severity": ""}],
                                    "vulnerabilities": [
                                        {"id": "GHSA-2H", "summary": "v2h", "severity": [{"type": "CVSS_V2", "score": "AV:N/AC:L/Au:N/C:P/I:P/A:P"}]},
                                    ],
                                },
                                {
                                    "package": {"name": "pkg-v2-low", "ecosystem": "npm"},
                                    "groups": [{"ids": ["GHSA-2L"], "max_severity": ""}],
                                    "vulnerabilities": [
                                        {"id": "GHSA-2L", "summary": "v2l", "severity": [{"type": "CVSS_V2", "score": "AV:L/AC:H/Au:M/C:P/I:N/A:N"}]},
                                    ],
                                },
                                {
                                    "package": {"name": "pkg-db", "ecosystem": "npm"},
                                    "groups": [{"ids": ["GHSA-DB"], "max_severity": ""}],
                                    "vulnerabilities": [
                                        {"id": "GHSA-DB", "summary": "db", "database_specific": {"severity": "MODERATE"}},
                                    ],
                                },
                                {
                                    "package": {"name": "pkg-none", "ecosystem": "npm"},
                                    "groups": [{"ids": ["GHSA-NONE"], "max_severity": ""}],
                                    "vulnerabilities": [{"id": "GHSA-NONE", "summary": "none"}],
                                },
                            ]
                        }
                    ]
                },
            )
            md, gate = run_summary(r)
            self.assertEqual(gate["total_count"], 6)
            self.assertIn("CRITICAL (9.8)", md)
            self.assertIn("HIGH (8.7)", md)
            self.assertIn("HIGH (7.5)", md)
            self.assertIn("LOW (0.8)", md)
            self.assertIn("🟡 1 MEDIUM", md)
            self.assertIn("⬜ 1 UNRATED", md)

    def test_clamscan_found_vs_oom_crash(self):
        with tempfile.TemporaryDirectory() as td:
            r = pathlib.Path(td)
            write_text(r / "outcomes.txt", "clamav=1\n")
            write_text(r / "clamscan.txt", "bad.bin: Eicar-Signature FOUND\nInfected files: 1\n")
            md, gate = run_summary(r)
            self.assertIn("CRITICAL (policy)", md)
            self.assertTrue(gate["should_fail"])
            self.assertEqual(gate["error_tools"], [])

        with tempfile.TemporaryDirectory() as td:
            r = pathlib.Path(td)
            write_text(r / "outcomes.txt", "clamav=2\n")
            write_text(r / "clamscan.txt", "Scanning...\nKilled\n")
            md, gate = run_summary(r)
            self.assertIn("💥 error", md)
            self.assertTrue(gate["should_fail"])
            self.assertEqual(gate["error_tools"], ["clamav"])

    def test_govulncheck_and_cargo_deny_jsonl(self):
        with tempfile.TemporaryDirectory() as td:
            r = pathlib.Path(td)
            write_text(r / "outcomes.txt", "govulncheck=3\ncargo-deny=1\n")
            write_text(
                r / "govulncheck-0.jsonl",
                "\n".join(
                    [
                        json.dumps({"osv": {"id": "GO-1", "summary": "reachable"}}),
                        json.dumps({"osv": {"id": "GO-2", "summary": "pkg-only"}}),
                        json.dumps({"finding": {"osv": "GO-1", "trace": [{"module": "m", "function": "F"}]}}),
                        json.dumps({"finding": {"osv": "GO-2", "trace": [{"module": "m"}]}}),
                    ]
                )
                + "\n",
            )
            write_text(
                r / "cargo-deny-0.jsonl",
                "\n".join(
                    [
                        json.dumps({"type": "diagnostic", "fields": {"severity": "error", "code": "L001", "message": "bad license"}}),
                        json.dumps({"type": "diagnostic", "fields": {"severity": "warning", "code": "W001", "message": "warn"}}),
                    ]
                )
                + "\n",
            )
            md, gate = run_summary(r)
            self.assertIn("GO-1", md)
            self.assertNotIn("GO-2", md)
            self.assertIn("L001", md)
            self.assertNotIn("W001", md)
            self.assertEqual(gate["total_count"], 2)
            self.assertEqual(gate["gated_count"], 2)

    def test_gitleaks_ruff_lockfile_lint_and_secret_redaction(self):
        with tempfile.TemporaryDirectory() as td:
            r = pathlib.Path(td)
            secret = "ghp_secret1234567890"
            write_text(r / "outcomes.txt", "gitleaks=1\nruff=1\nlockfile-lint=1\n")
            write_json(r / "gitleaks.json", [{"RuleID": "github-pat", "Description": "GitHub PAT", "File": "cfg.py", "StartLine": 2, "Secret": secret, "Match": secret}])
            write_json(r / "ruff.json", [{"code": "S101", "message": "Use of assert", "filename": "t.py", "location": {"row": 3}}])
            write_text(r / "lockfile-lint.txt", "=== package-lock.json ===\nHost mismatch\n")
            md, gate = run_summary(r)
            self.assertNotIn(secret, md)
            self.assertEqual(gate["total_count"], 3)
            self.assertEqual(gate["gated_count"], 2)  # gitleaks + lockfile-lint; ruff warn-only


class TestMatrixB(unittest.TestCase):
    """7-case threshold x unrated x legacy gating matrix."""

    def _make_mixed_fixture(self, td):
        r = pathlib.Path(td)
        write_text(r / "outcomes.txt", "trivy=1\nbandit=1\nclamav=1\ngitleaks=1\nruff=1\nosv=1\n")
        write_json(
            r / "trivy.json",
            {
                "Results": [
                    {
                        "Target": "a",
                        "Vulnerabilities": [
                            {"VulnerabilityID": "T1", "Severity": "HIGH", "PkgName": "p", "InstalledVersion": "1", "Title": "th"},
                            {"VulnerabilityID": "T2", "Severity": "MEDIUM", "PkgName": "p", "InstalledVersion": "1", "Title": "tm"},
                        ],
                    }
                ]
            },
        )
        write_json(
            r / "bandit.json",
            {
                "results": [
                    {"test_id": "B1", "issue_severity": "MEDIUM", "filename": "a.py", "line_number": 1, "issue_text": "bm"},
                    {"test_id": "B2", "issue_severity": "LOW", "filename": "a.py", "line_number": 2, "issue_text": "bl"},
                ]
            },
        )
        write_text(r / "clamscan.txt", "bad.bin: Eicar FOUND\nInfected files: 1\n")
        write_json(r / "gitleaks.json", [{"RuleID": "gl", "Description": "sec", "File": "s.txt", "StartLine": 1, "Secret": "TOPSECRET"}])
        write_json(
            r / "ruff.json",
            [
                {"code": "S101", "message": "a1", "filename": "t.py", "location": {"row": 1}},
                {"code": "S101", "message": "a2", "filename": "t.py", "location": {"row": 2}},
            ],
        )
        write_json(
            r / "osv.json",
            {"results": [{"packages": [{"package": {"name": "x", "ecosystem": "npm"}, "groups": [{"ids": ["GHSA-X"], "max_severity": ""}], "vulnerabilities": [{"id": "GHSA-X", "summary": "unr"}]}]}]},
        )
        return r

    def test_matrix_b_cases(self):
        cases = [
            # (name, fail_on_findings, sev, unrated, expected_fail, expected_gated)
            ("B1 default high+default", "true", "high", "default", True, 3),
            ("B2 critical+none", "true", "critical", "none", True, 1),
            ("B3 medium+default,+ruff", "true", "medium", "default,+ruff", True, 7),
            ("B4 high+all", "true", "high", "all", True, 6),
            ("B5 none+default", "true", "none", "default", False, 0),
            ("B6 none+gitleaks", "true", "none", "gitleaks", True, 1),
            ("B7 legacy false", "false", "low", "all", False, 0),
        ]
        for name, fof, sev, unr, exp_fail, exp_gated in cases:
            with self.subTest(name=name):
                with tempfile.TemporaryDirectory() as td:
                    r = self._make_mixed_fixture(td)
                    md, gate = run_summary(
                        r,
                        {
                            "FAIL_ON_FINDINGS": fof,
                            "FAIL_ON_SEVERITY": sev,
                            "FAIL_ON_UNRATED": unr,
                        },
                    )
                    self.assertNotIn("TOPSECRET", md)
                    self.assertEqual(gate["should_fail"], exp_fail, f"{name}: {gate}")
                    self.assertEqual(gate["gated_count"], exp_gated, f"{name}: {gate}")
                    if fof == "false":
                        self.assertIn("fail-on-findings: false", md)


class TestMatrixC(unittest.TestCase):
    """10-case tri-state scan-scope x event resolution matrix."""

    def _init_repo(self, td):
        repo = pathlib.Path(td)
        def git(*args):
            subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True)
        git("init", "-b", "main")
        git("config", "user.email", "t@example.com")
        git("config", "user.name", "Test")
        (repo / "base.txt").write_text("base\n")
        git("add", ".")
        git("commit", "-m", "initial")
        base_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip()
        # Update origin/main ref locally
        git("update-ref", "refs/remotes/origin/main", base_sha)

        # Feature branch commit
        git("checkout", "-b", "feat")
        (repo / "feat.txt").write_text("feat\n")
        git("add", ".")
        git("commit", "-m", "feat commit")
        feat_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip()

        # Synthetic PR merge commit (HEAD^1 == base_sha, HEAD^2 == feat_sha)
        git("checkout", "main")
        git("merge", "--no-ff", "feat", "-m", "merge PR")
        merge_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip()
        return repo, base_sha, feat_sha, merge_sha

    def _run_scope(self, repo, env_overrides):
        gh_out = repo / "gh_output.txt"
        gh_out.write_text("")
        env = os.environ.copy()
        env.update(
            {
                "INPUT_SCAN_SCOPE": "auto",
                "INPUT_FAIL_ON_SEVERITY": "high",
                "INPUT_FAIL_ON_UNRATED": "default",
                "INPUT_PROFILE": "pr",
                "EVENT_NAME": "push",
                "PR_BASE_SHA": "",
                "PR_HEAD_SHA": "",
                "PUSH_BEFORE": "",
                "GITHUB_SHA_VAL": "",
                "DEFAULT_BRANCH": "main",
                "REF_NAME": "main",
                "MG_BASE_SHA": "",
                "MG_HEAD_SHA": "",
                "GITHUB_OUTPUT": str(gh_out),
            }
        )
        env.update(env_overrides)
        res = subprocess.run([sys.executable, "-c", SCOPE_PY], cwd=repo, env=env, capture_output=True, text=True)
        outs = {}
        for ln in gh_out.read_text().splitlines():
            if "=" in ln:
                k, v = ln.split("=", 1)
                outs[k] = v
        return res, outs

    def test_matrix_c_cases(self):
        with tempfile.TemporaryDirectory() as td:
            repo, base_sha, feat_sha, merge_sha = self._init_repo(td)

            # C1: pull_request + auto -> diff, HEAD^1..HEAD^2
            res, out = self._run_scope(repo, {"EVENT_NAME": "pull_request", "INPUT_SCAN_SCOPE": "auto", "PR_BASE_SHA": base_sha, "PR_HEAD_SHA": feat_sha})
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertEqual(out["mode"], "diff")
            self.assertEqual(out["diff_base"], base_sha)
            self.assertEqual(out["gitleaks_range"], f"{base_sha}..{feat_sha}")
            self.assertEqual(out["link_sha"], feat_sha)

            # C2: pull_request + full -> full
            res, out = self._run_scope(repo, {"EVENT_NAME": "pull_request", "INPUT_SCAN_SCOPE": "full", "PR_BASE_SHA": base_sha, "PR_HEAD_SHA": feat_sha})
            self.assertEqual(res.returncode, 0)
            self.assertEqual(out["mode"], "full")

            # C3: push (normal) + auto -> full
            res, out = self._run_scope(repo, {"EVENT_NAME": "push", "INPUT_SCAN_SCOPE": "auto", "PUSH_BEFORE": base_sha, "GITHUB_SHA_VAL": merge_sha})
            self.assertEqual(res.returncode, 0)
            self.assertEqual(out["mode"], "full")
            self.assertEqual(out["link_sha"], merge_sha)

            # C4: push (normal) + diff -> diff before..sha
            res, out = self._run_scope(repo, {"EVENT_NAME": "push", "INPUT_SCAN_SCOPE": "diff", "PUSH_BEFORE": base_sha, "GITHUB_SHA_VAL": merge_sha})
            self.assertEqual(res.returncode, 0)
            self.assertEqual(out["mode"], "diff")
            self.assertEqual(out["gitleaks_range"], f"{base_sha}..{merge_sha}")

            # C5: push (before=0000..., feature branch) + diff -> merge-base(origin/main, HEAD)..HEAD
            subprocess.run(["git", "checkout", "feat"], cwd=repo, check=True, capture_output=True)
            res, out = self._run_scope(repo, {"EVENT_NAME": "push", "INPUT_SCAN_SCOPE": "diff", "PUSH_BEFORE": "0" * 40, "GITHUB_SHA_VAL": feat_sha, "REF_NAME": "feat"})
            self.assertEqual(res.returncode, 0)
            self.assertEqual(out["mode"], "diff")
            self.assertEqual(out["gitleaks_range"], f"{base_sha}..{feat_sha}")

            # C6: push (before=0000..., default branch) + diff -> full fallback
            subprocess.run(["git", "checkout", "main"], cwd=repo, check=True, capture_output=True)
            res, out = self._run_scope(repo, {"EVENT_NAME": "push", "INPUT_SCAN_SCOPE": "diff", "PUSH_BEFORE": "0" * 40, "GITHUB_SHA_VAL": merge_sha, "REF_NAME": "main"})
            self.assertEqual(res.returncode, 0)
            self.assertEqual(out["mode"], "full")
            self.assertTrue(out["fallback_reason"])

            # C7: schedule + diff -> full fallback
            res, out = self._run_scope(repo, {"EVENT_NAME": "schedule", "INPUT_SCAN_SCOPE": "diff"})
            self.assertEqual(res.returncode, 0)
            self.assertEqual(out["mode"], "full")
            self.assertTrue(out["fallback_reason"])

            # C8: workflow_dispatch (default branch) + diff -> full fallback
            res, out = self._run_scope(repo, {"EVENT_NAME": "workflow_dispatch", "INPUT_SCAN_SCOPE": "diff", "REF_NAME": "main"})
            self.assertEqual(res.returncode, 0)
            self.assertEqual(out["mode"], "full")
            self.assertTrue(out["fallback_reason"])

            # C9: workflow_dispatch (feature branch) + diff -> diff against merge-base
            subprocess.run(["git", "checkout", "feat"], cwd=repo, check=True, capture_output=True)
            res, out = self._run_scope(repo, {"EVENT_NAME": "workflow_dispatch", "INPUT_SCAN_SCOPE": "diff", "REF_NAME": "feat"})
            self.assertEqual(res.returncode, 0)
            self.assertEqual(out["mode"], "diff")
            self.assertEqual(out["gitleaks_range"], f"{base_sha}..{feat_sha}")

            # C10: invalid scan-scope -> exit 1
            res, _ = self._run_scope(repo, {"EVENT_NAME": "push", "INPUT_SCAN_SCOPE": "banana"})
            self.assertEqual(res.returncode, 1)
            self.assertIn("Invalid scan-scope", res.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
