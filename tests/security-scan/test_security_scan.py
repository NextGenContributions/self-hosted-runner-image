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
import shutil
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
    comment_py = extract_heredoc_python(blocks["Comment on PR"])
    return scope_py, summary_py, comment_py


def get_missing_gate_bash_guard():
    text = WORKFLOW_PATH.read_text(encoding="utf-8")
    blocks = dict(extract_run_blocks(text))
    s = blocks["Summary & gate"]
    idx = s.rfind("if [ -f reports/gate-result.json ]; then")
    assert idx >= 0, "Could not find missing gate-result.json bash guard"
    return s[idx:]


def get_secrets_run_block():
    text = WORKFLOW_PATH.read_text(encoding="utf-8")
    blocks = dict(extract_run_blocks(text))
    return blocks["Secrets (betterleaks)"]


SCOPE_PY, SUMMARY_PY, COMMENT_PY = get_embedded_scripts()
SECRETS_RUN = get_secrets_run_block()
MISSING_GATE_GUARD = get_missing_gate_bash_guard()


def run_summary(reports_dir, env_overrides=None):
    """Run the extracted summary generator against reports_dir."""
    env = os.environ.copy()
    env.update(
        {
            "SUMMARY_PROFILE": "full",
            "REPO_URL": "https://github.com/org/repo",
            "HEAD_SHA": "abc1234",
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

    def test_betterleaks_ruff_lockfile_lint_and_secret_redaction(self):
        with tempfile.TemporaryDirectory() as td:
            r = pathlib.Path(td)
            s_val = "ghp_secretVAL1234567890"
            s_full = "token = ghp_secretFULL1234567890"
            s_fp = "fp_canary_0b2ec282abcdef1234567890abcdef"
            s_msg = "commit msg secret ghp_CANARYMSG"
            write_text(r / "outcomes.txt", "betterleaks=2\nruff=1\nlockfile-lint=1\n")
            write_json(
                r / "betterleaks.json",
                {
                    "schema_version": "1",
                    "findings": [
                        {
                            "rule_id": "github-pat",
                            "description": "Uncovered a GitHub Personal Access Token, potentially leading to unauthorized access.",
                            "confidence": "high",
                            "match": {"value": s_val, "full": s_full, "fingerprint": s_fp, "entropy": 5.1},
                            "attributes": {"git.sha": "ea193740f89e729d0bc019f358c88182e9a11b9f", "git.message": s_msg},
                            "location": {"path": "cfg.py", "start_line": 2},
                        }
                    ],
                    "scan": {"state": "complete", "num_findings": 1},
                },
            )
            write_json(r / "ruff.json", [{"code": "S101", "message": "Use of assert", "filename": "t.py", "location": {"row": 3}}])
            write_text(r / "lockfile-lint.txt", "=== package-lock.json ===\nHost mismatch\n")
            md, gate = run_summary(r)
            gate_text = (r / "gate-result.json").read_text(encoding="utf-8")
            for canary in (s_val, s_full, s_fp, s_msg):
                self.assertNotIn(canary, md)
                self.assertNotIn(canary, gate_text)
            self.assertIn("[high · ea19374]", md)
            self.assertEqual(gate["total_count"], 3)
            self.assertEqual(gate["gated_count"], 2)  # betterleaks + lockfile-lint; ruff warn-only
            bl_findings = [f for f in gate["blocking_findings"] if f["tool"] == "betterleaks"]
            self.assertEqual(len(bl_findings), 1)
            self.assertEqual(bl_findings[0]["sev"], "UNRATED")

    def test_betterleaks_incomplete_scan_and_missing_report_errors(self):
        # Case 1: exit 1, valid JSON, findings=[], scan.state="incomplete" -> error_tools + should_fail
        with tempfile.TemporaryDirectory() as td:
            r = pathlib.Path(td)
            write_text(r / "outcomes.txt", "betterleaks=1\n")
            write_json(r / "betterleaks.json", {"schema_version": "1", "findings": [], "scan": {"state": "incomplete"}})
            md, gate = run_summary(r)
            self.assertEqual(gate["error_tools"], ["betterleaks"])
            self.assertTrue(gate["should_fail"])
            self.assertIn("💥 error", md)

        # Case 2: exit 1, missing report -> error_tools + should_fail
        with tempfile.TemporaryDirectory() as td:
            r = pathlib.Path(td)
            write_text(r / "outcomes.txt", "betterleaks=1\n")
            _, gate = run_summary(r)
            self.assertEqual(gate["error_tools"], ["betterleaks"])
            self.assertTrue(gate["should_fail"])

        # Case 3: exit 2, 1 finding, scan.state="complete" -> no error, gated=1
        with tempfile.TemporaryDirectory() as td:
            r = pathlib.Path(td)
            write_text(r / "outcomes.txt", "betterleaks=2\n")
            write_json(
                r / "betterleaks.json",
                {
                    "schema_version": "1",
                    "findings": [{"rule_id": "github-pat", "description": "PAT", "confidence": "high", "location": {"path": "a.py", "start_line": 1}}],
                    "scan": {"state": "complete", "num_findings": 1},
                },
            )
            _, gate = run_summary(r)
            self.assertEqual(gate["error_tools"], [])
            self.assertTrue(gate["should_fail"])
            self.assertEqual(gate["gated_count"], 1)

        # Case 4: exit 0, 0 findings, scan.state="complete" -> pass
        with tempfile.TemporaryDirectory() as td:
            r = pathlib.Path(td)
            write_text(r / "outcomes.txt", "betterleaks=0\n")
            write_json(r / "betterleaks.json", {"schema_version": "1", "findings": [], "scan": {"state": "complete", "num_findings": 0}})
            md, gate = run_summary(r)
            self.assertEqual(gate["error_tools"], [])
            self.assertFalse(gate["should_fail"])
            self.assertIn("✅ pass", md)


class TestMatrixB(unittest.TestCase):
    """Threshold x unrated gating matrix, advisory equivalence, and fail-on-findings removal."""

    def _make_mixed_fixture(self, td):
        r = pathlib.Path(td)
        write_text(r / "outcomes.txt", "trivy=1\nbandit=1\nclamav=1\nbetterleaks=2\nruff=1\nosv=1\n")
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
        write_json(
            r / "betterleaks.json",
            {
                "schema_version": "1",
                "findings": [
                    {
                        "rule_id": "bl",
                        "description": "sec",
                        "confidence": "high",
                        "match": {"value": "TOPSECRET", "full": "TOPSECRET", "fingerprint": "0" * 64},
                        "attributes": {"git.sha": "1111111222222333333444444555555666666777"},
                        "location": {"path": "s.txt", "start_line": 1},
                    }
                ],
                "scan": {"state": "complete", "num_findings": 1},
            },
        )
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

    def test_fail_on_findings_removed_from_workflow(self):
        wf_text = WORKFLOW_PATH.read_text(encoding="utf-8")
        self.assertNotIn("fail-on-findings", wf_text)

    def test_matrix_b_cases(self):
        cases = [
            # (name, sev, unrated, expected_fail, expected_gated, expected_advisory)
            ("B1 default high+default", "high", "default", True, 3, False),
            ("B2 critical+none", "critical", "none", True, 1, False),
            ("B3 medium+default,+ruff", "medium", "default,+ruff", True, 7, False),
            ("B4 high+all", "high", "all", True, 6, False),
            ("B5 none+default", "none", "default", False, 0, True),
            ("B6 none+betterleaks", "none", "betterleaks", True, 1, False),
            ("B7 none+none", "none", "none", False, 0, True),
        ]
        for name, sev, unr, exp_fail, exp_gated, exp_adv in cases:
            with self.subTest(name=name):
                with tempfile.TemporaryDirectory() as td:
                    r = self._make_mixed_fixture(td)
                    md, gate = run_summary(
                        r,
                        {
                            "FAIL_ON_SEVERITY": sev,
                            "FAIL_ON_UNRATED": unr,
                        },
                    )
                    self.assertNotIn("TOPSECRET", md)
                    self.assertEqual(gate["should_fail"], exp_fail, f"{name}: {gate}")
                    self.assertEqual(gate["gated_count"], exp_gated, f"{name}: {gate}")
                    self.assertEqual(gate["advisory"], exp_adv, f"{name}: {gate}")
                    if exp_adv:
                        self.assertIn("advisory (report-only", md)

    def test_advisory_mode_with_crashed_scanner(self):
        for unr in ("none", "default"):
            with self.subTest(fail_on_unrated=unr):
                with tempfile.TemporaryDirectory() as td:
                    r = self._make_mixed_fixture(td)
                    write_text(r / "outcomes.txt", "trivy=1\nbandit=1\nclamav=2\nbetterleaks=2\nruff=1\nosv=1\n")
                    write_text(r / "clamscan.txt", "Scanning...\nKilled\n")
                    md, gate = run_summary(r, {"FAIL_ON_SEVERITY": "none", "FAIL_ON_UNRATED": unr})
                    self.assertFalse(gate["should_fail"])
                    self.assertTrue(gate["advisory"])
                    self.assertEqual(gate["gated_count"], 0)
                    self.assertEqual(gate["error_tools"], ["clamav"])
                    self.assertIn("0 (error)", md)

    def test_partial_unrated_gating_scanner_crash(self):
        # Gated tool crash -> should_fail=True
        with tempfile.TemporaryDirectory() as td:
            r = pathlib.Path(td)
            write_text(r / "outcomes.txt", "betterleaks=1\n")
            md, gate = run_summary(r, {"FAIL_ON_SEVERITY": "none", "FAIL_ON_UNRATED": "betterleaks"})
            self.assertTrue(gate["should_fail"])
            self.assertFalse(gate["advisory"])
            self.assertEqual(gate["error_tools"], ["betterleaks"])
            self.assertIn("**error**", md)

        # Non-gated tool crash -> should_fail=False
        with tempfile.TemporaryDirectory() as td:
            r = pathlib.Path(td)
            write_text(r / "outcomes.txt", "trivy=2\n")
            md, gate = run_summary(r, {"FAIL_ON_SEVERITY": "none", "FAIL_ON_UNRATED": "betterleaks"})
            self.assertFalse(gate["should_fail"])
            self.assertFalse(gate["advisory"])
            self.assertEqual(gate["error_tools"], ["trivy"])
            self.assertIn("0 (error)", md)

    def test_fail_on_unrated_gitleaks_deprecated_alias(self):
        # Scope step normalizes gitleaks and default,-gitleaks with deprecation warning
        with tempfile.TemporaryDirectory() as td:
            repo = pathlib.Path(td)
            subprocess.run(["git", "init", "-b", "main"], cwd=repo, check=True, capture_output=True)
            subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=repo, check=True, capture_output=True)
            subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, check=True, capture_output=True)
            (repo / "a.txt").write_text("hi\n")
            subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
            subprocess.run(["git", "commit", "-m", "init"], cwd=repo, check=True, capture_output=True)
            for raw in ("gitleaks", "default,-gitleaks"):
                with self.subTest(raw=raw):
                    gh_out = repo / "gh_out.txt"
                    gh_out.write_text("")
                    env = os.environ.copy()
                    env.update({
                        "INPUT_SCAN_SCOPE": "full",
                        "INPUT_FAIL_ON_SEVERITY": "high",
                        "INPUT_FAIL_ON_UNRATED": raw,
                        "INPUT_PROFILE": "lite",
                        "EVENT_NAME": "push",
                        "GITHUB_OUTPUT": str(gh_out),
                    })
                    res = subprocess.run([sys.executable, "-c", SCOPE_PY], cwd=repo, env=env, capture_output=True, text=True)
                    self.assertEqual(res.returncode, 0, res.stderr)
                    self.assertIn("::warning::", res.stderr)
                    self.assertIn("deprecated", res.stderr)
                    self.assertIn("betterleaks", res.stderr)

        # Summary step gates betterleaks when FAIL_ON_UNRATED="gitleaks"
        with tempfile.TemporaryDirectory() as td:
            r = self._make_mixed_fixture(td)
            _, gate = run_summary(r, {"FAIL_ON_SEVERITY": "none", "FAIL_ON_UNRATED": "gitleaks"})
            self.assertTrue(gate["should_fail"])
            self.assertEqual(gate["gated_count"], 1)
            self.assertEqual(gate["policy"]["fail_on_unrated"], ["betterleaks"])

    def test_missing_gate_result_bash_guard(self):
        cases = [
            ("none", "none", 0, "::warning::"),
            ("none", "default", 0, "::warning::"),
            ("NONE", "", 0, "::warning::"),
            ("none", "betterleaks", 1, "::error::"),
            ("high", "default", 1, "::error::"),
            ("critical", "none", 1, "::error::"),
        ]
        for sev, unr, exp_rc, exp_tag in cases:
            with self.subTest(sev=sev, unr=unr):
                with tempfile.TemporaryDirectory() as td:
                    env = os.environ.copy()
                    env["FAIL_ON_SEVERITY"] = sev
                    env["FAIL_ON_UNRATED"] = unr
                    res = subprocess.run(["bash", "-c", MISSING_GATE_GUARD], cwd=td, env=env, capture_output=True, text=True)
                    self.assertEqual(res.returncode, exp_rc, f"{sev}/{unr}: stdout={res.stdout} stderr={res.stderr}")
                    self.assertIn(exp_tag, res.stdout + res.stderr)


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
                "INPUT_PROFILE": "lite",
                "INPUT_ARTIFACT_RETENTION_DAYS": "14",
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
            self.assertEqual(out["secrets_range"], f"{base_sha}..{feat_sha}")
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
            self.assertEqual(out["secrets_range"], f"{base_sha}..{merge_sha}")

            # C5: push (before=0000..., feature branch) + diff -> merge-base(origin/main, HEAD)..HEAD
            subprocess.run(["git", "checkout", "feat"], cwd=repo, check=True, capture_output=True)
            res, out = self._run_scope(repo, {"EVENT_NAME": "push", "INPUT_SCAN_SCOPE": "diff", "PUSH_BEFORE": "0" * 40, "GITHUB_SHA_VAL": feat_sha, "REF_NAME": "feat"})
            self.assertEqual(res.returncode, 0)
            self.assertEqual(out["mode"], "diff")
            self.assertEqual(out["secrets_range"], f"{base_sha}..{feat_sha}")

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
            self.assertEqual(out["secrets_range"], f"{base_sha}..{feat_sha}")

            # C10: invalid scan-scope -> exit 1
            res, _ = self._run_scope(repo, {"EVENT_NAME": "push", "INPUT_SCAN_SCOPE": "banana"})
            self.assertEqual(res.returncode, 1)
            self.assertIn("Invalid scan-scope", res.stderr)

    def test_profile_validation_and_alias(self):
        with tempfile.TemporaryDirectory() as td:
            repo, _, _, _ = self._init_repo(td)

            # Empty -> lite, no warning
            res, out = self._run_scope(repo, {"INPUT_PROFILE": ""})
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertEqual(out["profile"], "lite")
            self.assertNotIn("::warning::", res.stderr)

            # Canonical lite / FULL
            res, out = self._run_scope(repo, {"INPUT_PROFILE": "lite"})
            self.assertEqual(res.returncode, 0)
            self.assertEqual(out["profile"], "lite")
            self.assertNotIn("::warning::", res.stderr)

            res, out = self._run_scope(repo, {"INPUT_PROFILE": "FULL"})
            self.assertEqual(res.returncode, 0)
            self.assertEqual(out["profile"], "full")
            self.assertNotIn("::warning::", res.stderr)

            # Deprecated alias pr -> lite + warning
            res, out = self._run_scope(repo, {"INPUT_PROFILE": "pr"})
            self.assertEqual(res.returncode, 0)
            self.assertEqual(out["profile"], "lite")
            self.assertIn("::warning::", res.stderr)
            self.assertIn("deprecated", res.stderr)

            # Invalid profile -> exit 1
            res, _ = self._run_scope(repo, {"INPUT_PROFILE": "fast"})
            self.assertEqual(res.returncode, 1)
            self.assertIn("::error::Invalid profile", res.stderr)

    def test_artifact_retention_days_validation_and_wiring(self):
        with tempfile.TemporaryDirectory() as td:
            repo, _, _, _ = self._init_repo(td)

            # Empty -> default 14 (previous hardcoded behaviour)
            res, out = self._run_scope(repo, {"INPUT_ARTIFACT_RETENTION_DAYS": ""})
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertEqual(out["artifact_retention_days"], "14")

            # Explicit values, incl. 0 = repository-default retention
            for raw, expected in (("1", "1"), ("7", "7"), ("0", "0"), ("90", "90")):
                res, out = self._run_scope(repo, {"INPUT_ARTIFACT_RETENTION_DAYS": raw})
                self.assertEqual(res.returncode, 0, res.stderr)
                self.assertEqual(out["artifact_retention_days"], expected)

            # Invalid values -> exit 1 with a clear error
            for raw in ("91", "-1", "banana", "1.5"):
                res, _ = self._run_scope(repo, {"INPUT_ARTIFACT_RETENTION_DAYS": raw})
                self.assertEqual(res.returncode, 1, raw)
                self.assertIn("::error::Invalid artifact-retention-days", res.stderr)

        # Static wiring: input defined (default 14) and the upload step uses
        # it instead of a hardcoded retention; no hardcoded 14 remains there.
        wf_text = WORKFLOW_PATH.read_text(encoding="utf-8")
        self.assertIn("artifact-retention-days:", wf_text)
        self.assertNotIn("retention-days: 14", wf_text)
        self.assertRegex(
            wf_text,
            r"retention-days:\s+\$\{\{\s*steps\.scope\.outputs\.artifact_retention_days",
        )


class TestMatrixD(unittest.TestCase):
    """PR comment rendering, remediation, secret-safety, truncation, and mock-gh API lifecycle."""

    def _run_comment_script(self, reports_dir, bin_dir=None, env_overrides=None):
        env = os.environ.copy()
        if bin_dir:
            env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
        env.update(
            {
                "GH_TOKEN": "ghs_test_token",
                "GITHUB_SERVER_URL": "https://github.com",
                "GITHUB_REPOSITORY": "org/repo",
                "GITHUB_RUN_ID": "123456",
                "EVENT_NAME": "pull_request",
                "PR_NUMBER": "42",
                "PR_HEAD_REPO": "org/repo",
                "HEAD_SHA": "def5678901234567890abcdef1234567890abcde",
                "ARTIFACT_URL": "https://github.com/org/repo/actions/runs/123456/artifacts/789",
            }
        )
        if env_overrides:
            env.update(env_overrides)
        res = subprocess.run(
            [sys.executable, "-c", COMMENT_PY, str(reports_dir)],
            capture_output=True,
            text=True,
            env=env,
            cwd=str(reports_dir),
        )
        return res

    def _make_mock_gh(self, td, responses):
        """Create a mock `gh` executable on PATH that logs calls and returns scripted responses."""
        bin_dir = pathlib.Path(td) / "bin"
        bin_dir.mkdir(exist_ok=True)
        log_path = pathlib.Path(td) / "gh_calls.json"
        spec_path = pathlib.Path(td) / "gh_responses.json"
        write_json(spec_path, responses)
        write_json(log_path, [])

        shim = bin_dir / "gh"
        shim.write_text(
            f"""#!/usr/bin/env python3
import json, pathlib, sys

log_path = pathlib.Path({str(log_path)!r})
spec_path = pathlib.Path({str(spec_path)!r})
args = sys.argv[1:]
payload = None
if "--input" in args:
    idx = args.index("--input")
    if idx + 1 < len(args):
        p = pathlib.Path(args[idx + 1])
        if p.is_file():
            payload = json.loads(p.read_text(encoding="utf-8"))

calls = json.loads(log_path.read_text(encoding="utf-8"))
calls.append({{"args": args, "payload": payload}})
log_path.write_text(json.dumps(calls), encoding="utf-8")

responses = json.loads(spec_path.read_text(encoding="utf-8"))
resp = responses.pop(0) if responses else {{"rc": 0, "stdout": "[]", "stderr": ""}}
spec_path.write_text(json.dumps(responses), encoding="utf-8")

sys.stdout.write(resp.get("stdout", ""))
sys.stderr.write(resp.get("stderr", ""))
sys.exit(int(resp.get("rc", 0)))
""",
            encoding="utf-8",
        )
        shim.chmod(0o755)
        return bin_dir, log_path

    def test_multitool_rendering_remediation_and_secret_safety(self):
        with tempfile.TemporaryDirectory() as td:
            r = pathlib.Path(td)
            write_text(
                r / "outcomes.txt",
                "\n".join([
                    "bandit=1", "betterleaks=2", "trivy=1", "osv=1", "cargo-audit=1",
                    "npm-audit=1", "zizmor=1", "gosec=1", "govulncheck=3",
                    "clamav=1", "opengrep=1", "ruff=1",
                ]) + "\n",
            )
            write_json(
                r / "scope.json",
                {
                    "mode": "diff",
                    "event": "pull_request",
                    "diff_base": "abc1234567890",
                    "diff_head": "def5678901234",
                    "changed_count": 5,
                    "link_sha": "def5678901234567890abcdef1234567890abcde",
                },
            )
            write_json(
                r / "bandit.json",
                {
                    "results": [
                        {"test_id": "B602", "issue_severity": "HIGH", "filename": "app/run.py", "line_number": 42, "issue_text": "shell=True", "more_info": "https://bandit.readthedocs.io/b602"},
                        {"test_id": "B307", "issue_severity": "HIGH", "filename": "app/eval.py", "line_number": 7, "issue_text": "eval call"},
                        {"test_id": "B301", "issue_severity": "HIGH", "filename": "app/p.py", "line_number": 3, "issue_text": "pickle load"},
                        {"test_id": "B324", "issue_severity": "HIGH", "filename": "app/h.py", "line_number": 9, "issue_text": "md5 hash"},
                    ]
                },
            )
            write_json(
                r / "betterleaks.json",
                {
                    "schema_version": "1",
                    "findings": [
                        {
                            "rule_id": "github-pat",
                            "description": "Uncovered a GitHub Personal Access Token, potentially leading to unauthorized repository access and sensitive content exposure.",
                            "confidence": "high",
                            "match": {
                                "value": "ghp_CANARYVALUE123456",
                                "full": "token=ghp_CANARYFULL123456",
                                "fingerprint": "canary_fp_0123456789abcdef0123456789abcdef",
                            },
                            "attributes": {
                                "git.sha": "ea193740f89e729d0bc019f358c88182e9a11b9f",
                                "git.message": "ghp_CANARYMSG123456",
                            },
                            "location": {"path": "cfg.py", "start_line": 12},
                        }
                    ],
                    "scan": {"state": "complete", "num_findings": 1},
                },
            )
            write_json(
                r / "trivy.json",
                {
                    "SchemaVersion": 2,
                    "Results": [
                        {
                            "Target": "package-lock.json",
                            "Vulnerabilities": [
                                {"VulnerabilityID": "CVE-2021-23337", "Severity": "HIGH", "PkgName": "lodash", "InstalledVersion": "4.17.20", "FixedVersion": "4.17.21", "Title": "cmd injection", "PrimaryURL": "https://avd.aquasec.com/nvd/cve-2021-23337"},
                                {"VulnerabilityID": "CVE-2024-99999", "Severity": "HIGH", "PkgName": "unfixed-pkg", "InstalledVersion": "0.1.0", "FixedVersion": "", "Title": "no fix yet"},
                            ],
                            "Misconfigurations": [
                                {"ID": "DS002", "Severity": "HIGH", "Title": "Root user", "Resolution": "Set USER nonroot", "PrimaryURL": "https://avd.aquasec.com/misconfig/ds002"},
                            ],
                            "Secrets": [
                                {"RuleID": "aws-key", "Severity": "HIGH", "Category": "AWS", "Title": "AWS key", "StartLine": 4, "Match": "AKIAIOSFODNN7CANARY", "Code": {"Lines": [{"Content": "AKIAIOSFODNN7CANARY"}]}},
                            ],
                        }
                    ],
                },
            )
            write_json(
                r / "osv.json",
                {
                    "results": [
                        {
                            "packages": [
                                {
                                    "package": {"name": "urllib3", "ecosystem": "PyPI"},
                                    "groups": [{"ids": ["GHSA-OSV-1"], "max_severity": "7.5"}],
                                    "vulnerabilities": [
                                        {
                                            "id": "GHSA-OSV-1",
                                            "summary": "header leak",
                                            "affected": [
                                                {
                                                    "package": {"name": "urllib3"},
                                                    "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": ">=0.6.14"}]}],
                                                }
                                            ],
                                        }
                                    ],
                                }
                            ]
                        }
                    ]
                },
            )
            write_json(
                r / "cargo-audit.json",
                {
                    "vulnerabilities": {
                        "list": [
                            {
                                "advisory": {"id": "RUSTSEC-2024-0001", "title": "oob", "cvss": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
                                "package": {"name": "smallvec", "version": "1.0.0"},
                                "versions": {"patched": [">=1.6.1"]},
                            }
                        ]
                    }
                },
            )
            write_json(
                r / "npm-audit.json",
                {
                    "vulnerabilities": {
                        "semver": {
                            "severity": "high",
                            "range": "<7.5.2",
                            "via": [{"title": "ReDoS", "url": "https://github.com/advisories/GHSA-c2qf-rxjj-qqgw"}],
                            "fixAvailable": {"name": "semver", "version": "7.5.2", "isSemVerMajor": True},
                        },
                        "legacy-pkg": {
                            "severity": "high",
                            "range": "*",
                            "via": [{"title": "unfixed"}],
                            "fixAvailable": False,
                        },
                    }
                },
            )
            write_json(
                r / "zizmor.json",
                [
                    {"ident": "unpinned-uses", "desc": "unpinned action", "determinations": {"severity": "High"}, "ignored": False, "locations": [{"symbolic": {"key": {"Local": {"verbatim_path": ".github/workflows/ci.yml"}}}, "concrete": {"location": {"start_point": {"row": 9}}}}]},
                    {"ident": "excessive-permissions", "desc": "too broad", "determinations": {"severity": "High"}, "ignored": False, "locations": []},
                ],
            )
            write_json(
                r / "gosec.json",
                {
                    "Issues": [
                        {"rule_id": "G101", "severity": "HIGH", "file": "main.go", "line": "5", "details": "hardcoded cred", "cwe": {"url": "https://cwe.mitre.org/data/definitions/798.html"}},
                        {"rule_id": "G201", "severity": "HIGH", "file": "db.go", "line": "14", "details": "sql fmt"},
                    ]
                },
            )
            # Multi-line pretty-printed govulncheck JSON stream (exercises raw_decode fix)
            gv_stream = (
                json.dumps({"osv": {"id": "GO-2024-1234", "summary": "net/http bug"}}, indent=2)
                + "\n"
                + json.dumps({"finding": {"osv": "GO-2024-1234", "fixed_version": "v1.22.3", "trace": [{"module": "stdlib", "function": "ListenAndServe"}]}}, indent=2)
                + "\n"
            )
            write_text(r / "govulncheck-0.jsonl", gv_stream)
            write_text(r / "clamscan.txt", "bad.bin: Eicar-Signature FOUND\nInfected files: 1\n")
            write_json(
                r / "opengrep.json",
                {
                    "results": [
                        {
                            "check_id": "python.lang.security.use-of-md5",
                            "path": "hash.py",
                            "start": {"line": 3},
                            "extra": {
                                "severity": "ERROR",
                                "message": "weak hash",
                                "lines": "TOP_SECRET_LINE",
                                "metadata": {"references": ["https://owasp.org/md5"]},
                            },
                        }
                    ]
                },
            )
            write_json(r / "ruff.json", [{"code": "S602", "message": "subprocess shell", "filename": "s.py", "location": {"row": 5}}])

            _, gate = run_summary(
                r,
                {
                    "SUMMARY_PROFILE": "full",
                    "HEAD_SHA": "def5678901234567890abcdef1234567890abcde",
                    "FAIL_ON_UNRATED": "default,+ruff",
                },
            )
            gate_text = (r / "gate-result.json").read_text(encoding="utf-8")
            self.assertTrue(gate["should_fail"])
            self.assertEqual(gate["profile"], "full")
            self.assertIn("blocking_findings", gate)

            # Render via mock gh CREATE
            bin_dir, log_path = self._make_mock_gh(r, [
                {"rc": 0, "stdout": "[[]]"},
                {"rc": 0, "stdout": json.dumps({"id": 100})},
            ])
            res = self._run_comment_script(r, bin_dir=bin_dir)
            self.assertEqual(res.returncode, 0, res.stderr)
            calls = json.loads(log_path.read_text(encoding="utf-8"))
            self.assertEqual(len(calls), 2)
            body = calls[1]["payload"]["body"]

            self.assertTrue(body.startswith("<!-- security-scan:comment:v1:profile=full -->\n"))
            self.assertIn("/blob/def5678901234567890abcdef1234567890abcde/app/run.py#L42", body)
            for needle in (
                "4.17.21", ">=0.6.14", "v1.22.3", "shell=False",
                "ast.literal_eval", "pickle", "sha256", "40-char commit SHA",
                "parameterized queries", "Quarantine/remove",
            ):
                self.assertIn(needle, body, f"Missing '{needle}' in comment body:\n{body}")

            # Secret-safety assertions
            for canary in (
                "ghp_CANARYVALUE123456",
                "ghp_CANARYFULL123456",
                "canary_fp_0123456789abcdef0123456789abcdef",
                "ghp_CANARYMSG123456",
                "AKIAIOSFODNN7CANARY",
                "TOP_SECRET_LINE",
            ):
                self.assertNotIn(canary, gate_text)
                self.assertNotIn(canary, body)
            self.assertIn("[high · ea19374]", body)
            self.assertIn("betterleaks", body)

    def test_scanner_error_only_comment(self):
        with tempfile.TemporaryDirectory() as td:
            r = pathlib.Path(td)
            write_json(
                r / "gate-result.json",
                {
                    "should_fail": True,
                    "advisory": False,
                    "profile": "full",
                    "gated_count": 0,
                    "total_count": 0,
                    "error_tools": ["clamav"],
                    "summary": "scanner errors: clamav",
                    "policy": {"fail_on_severity": "high", "fail_on_unrated": ["betterleaks"]},
                    "scope": {"mode": "diff", "event": "pull_request", "diff_base": "aaa1111", "diff_head": "bbb2222", "changed_count": 2, "link_sha": "bbb2222"},
                    "blocking_findings": [],
                },
            )
            bin_dir, log_path = self._make_mock_gh(r, [
                {"rc": 0, "stdout": "[[]]"},
                {"rc": 0, "stdout": "{}"},
            ])
            res = self._run_comment_script(r, bin_dir=bin_dir)
            self.assertEqual(res.returncode, 0, res.stderr)
            body = json.loads(log_path.read_text(encoding="utf-8"))[1]["payload"]["body"]
            self.assertNotIn("### Blocking findings", body)
            self.assertIn("### Scanner execution errors", body)
            self.assertIn("4 GB RAM", body)

    def test_truncation_structural_budget(self):
        with tempfile.TemporaryDirectory() as td:
            r = pathlib.Path(td)
            findings = []
            tools = ["bandit", "trivy", "osv", "gosec"]
            for i in range(200):
                findings.append(
                    {
                        "tool": tools[i % 4],
                        "id": f"RULE-{i}",
                        "sev": "HIGH",
                        "score": 8.0,
                        "source": "",
                        "loc": f"path/to/very/long/file_{i}.py:{i}",
                        "msg": "Verbose security finding description " * 10,
                        "pkg": "pkg",
                        "fix": "1.2.3",
                        "url": "https://example.com/advisory/" + str(i),
                        "kind": "vuln",
                    }
                )
            write_json(
                r / "gate-result.json",
                {
                    "should_fail": True,
                    "advisory": False,
                    "profile": "full",
                    "gated_count": 200,
                    "total_count": 200,
                    "error_tools": [],
                    "summary": "200 blocking findings",
                    "policy": {"fail_on_severity": "high", "fail_on_unrated": []},
                    "scope": {"mode": "full", "event": "pull_request", "changed_count": 0, "link_sha": "abcdef1234567"},
                    "blocking_findings": findings,
                },
            )
            bin_dir, log_path = self._make_mock_gh(r, [
                {"rc": 0, "stdout": "[[]]"},
                {"rc": 0, "stdout": "{}"},
            ])
            res = self._run_comment_script(r, bin_dir=bin_dir)
            self.assertEqual(res.returncode, 0, res.stderr)
            body = json.loads(log_path.read_text(encoding="utf-8"))[1]["payload"]["body"]
            self.assertLessEqual(len(body), 65_536)
            self.assertLessEqual(len(body), 60_000)
            self.assertTrue(body.startswith("<!-- security-scan:comment:v1:profile=full -->\n"))
            self.assertRegex(body, r"Showing \d+ of 200 blocking findings")

    def test_mock_gh_lifecycle_create_update_resolve_noop_errors(self):
        sha = "def5678901234567890abcdef1234567890abcde"
        blocking_gate = {
            "should_fail": True,
            "advisory": False,
            "profile": "lite",
            "gated_count": 1,
            "total_count": 1,
            "error_tools": [],
            "summary": "1 blocking finding",
            "policy": {"fail_on_severity": "high", "fail_on_unrated": ["betterleaks"]},
            "scope": {"mode": "diff", "event": "pull_request", "diff_base": "aaa1111", "diff_head": sha, "changed_count": 1, "link_sha": sha},
            "blocking_findings": [
                {"tool": "bandit", "id": "B602", "sev": "HIGH", "score": None, "source": "", "loc": "a.py:1", "msg": "shell", "pkg": "", "fix": "", "url": "", "kind": ""}
            ],
        }
        clean_gate = dict(blocking_gate, should_fail=False, gated_count=0, total_count=0, blocking_findings=[])

        # 1. Create
        with tempfile.TemporaryDirectory() as td:
            r = pathlib.Path(td)
            write_json(r / "gate-result.json", blocking_gate)
            bin_dir, log_path = self._make_mock_gh(r, [
                {"rc": 0, "stdout": "[[]]"},
                {"rc": 0, "stdout": json.dumps({"id": 10})},
            ])
            res = self._run_comment_script(r, bin_dir=bin_dir, env_overrides={"HEAD_SHA": sha})
            self.assertEqual(res.returncode, 0, res.stderr)
            calls = json.loads(log_path.read_text(encoding="utf-8"))
            self.assertEqual(len(calls), 2)
            self.assertIn("POST", calls[1]["args"])
            self.assertIn("repos/org/repo/issues/42/comments", calls[1]["args"])

        # 2. Paginated update + anti-hijack
        with tempfile.TemporaryDirectory() as td:
            r = pathlib.Path(td)
            write_json(r / "gate-result.json", blocking_gate)
            marker = "<!-- security-scan:comment:v1:profile=lite -->"
            pages = [
                [{"id": 111, "user": {"login": "evil-human"}, "body": f"{marker}\nquoted by human"}],
                [{"id": 222, "user": {"login": "github-actions[bot]"}, "body": f"{marker}\nold bot comment"}],
            ]
            bin_dir, log_path = self._make_mock_gh(r, [
                {"rc": 0, "stdout": json.dumps(pages)},
                {"rc": 0, "stdout": json.dumps({"id": 222})},
            ])
            res = self._run_comment_script(r, bin_dir=bin_dir, env_overrides={"HEAD_SHA": sha})
            self.assertEqual(res.returncode, 0, res.stderr)
            calls = json.loads(log_path.read_text(encoding="utf-8"))
            self.assertEqual(len(calls), 2)
            self.assertIn("PATCH", calls[1]["args"])
            self.assertIn("repos/org/repo/issues/comments/222", calls[1]["args"])

        # 3. Resolve stale comment
        with tempfile.TemporaryDirectory() as td:
            r = pathlib.Path(td)
            write_json(r / "gate-result.json", clean_gate)
            marker = "<!-- security-scan:comment:v1:profile=lite -->"
            pages = [[{"id": 222, "user": {"login": "github-actions[bot]"}, "body": f"{marker}\n<!-- security-scan:state=blocking:sha=old -->\nblocked"}]]
            bin_dir, log_path = self._make_mock_gh(r, [
                {"rc": 0, "stdout": json.dumps(pages)},
                {"rc": 0, "stdout": json.dumps({"id": 222})},
            ])
            res = self._run_comment_script(r, bin_dir=bin_dir, env_overrides={"HEAD_SHA": sha})
            self.assertEqual(res.returncode, 0, res.stderr)
            calls = json.loads(log_path.read_text(encoding="utf-8"))
            self.assertEqual(len(calls), 2)
            self.assertIn("PATCH", calls[1]["args"])
            body = calls[1]["payload"]["body"]
            self.assertIn("✅ Security scan resolved", body)
            self.assertIn(f"<!-- security-scan:state=resolved:sha={sha} -->", body)

        # 4. Idempotent resolved re-run (same sha -> 0 writes)
        with tempfile.TemporaryDirectory() as td:
            r = pathlib.Path(td)
            write_json(r / "gate-result.json", clean_gate)
            marker = "<!-- security-scan:comment:v1:profile=lite -->"
            pages = [[{"id": 222, "user": {"login": "github-actions[bot]"}, "body": f"{marker}\n<!-- security-scan:state=resolved:sha={sha} -->\nresolved"}]]
            bin_dir, log_path = self._make_mock_gh(r, [{"rc": 0, "stdout": json.dumps(pages)}])
            res = self._run_comment_script(r, bin_dir=bin_dir, env_overrides={"HEAD_SHA": sha})
            self.assertEqual(res.returncode, 0, res.stderr)
            calls = json.loads(log_path.read_text(encoding="utf-8"))
            self.assertEqual(len(calls), 1)  # GET only

        # 5. Clean PR with no existing comment (0 writes)
        with tempfile.TemporaryDirectory() as td:
            r = pathlib.Path(td)
            write_json(r / "gate-result.json", clean_gate)
            bin_dir, log_path = self._make_mock_gh(r, [{"rc": 0, "stdout": "[[]]"}])
            res = self._run_comment_script(r, bin_dir=bin_dir, env_overrides={"HEAD_SHA": sha})
            self.assertEqual(res.returncode, 0, res.stderr)
            calls = json.loads(log_path.read_text(encoding="utf-8"))
            self.assertEqual(len(calls), 1)  # GET only

        # 6. HTTP 403 same-repo
        with tempfile.TemporaryDirectory() as td:
            r = pathlib.Path(td)
            write_json(r / "gate-result.json", blocking_gate)
            bin_dir, _ = self._make_mock_gh(r, [
                {"rc": 1, "stderr": "gh: Resource not accessible by integration (HTTP 403)"},
            ])
            res = self._run_comment_script(r, bin_dir=bin_dir, env_overrides={"IS_FORK": "false"})
            self.assertEqual(res.returncode, 0)
            self.assertIn("::warning::", res.stderr)
            self.assertIn("pull-requests: write", res.stderr)

        # 7. HTTP 403 fork PR
        with tempfile.TemporaryDirectory() as td:
            r = pathlib.Path(td)
            write_json(r / "gate-result.json", blocking_gate)
            bin_dir, _ = self._make_mock_gh(r, [
                {"rc": 1, "stderr": "gh: Resource not accessible by integration (HTTP 403)"},
            ])
            res = self._run_comment_script(r, bin_dir=bin_dir, env_overrides={"IS_FORK": "true"})
            self.assertEqual(res.returncode, 0)
            self.assertIn("::warning::", res.stderr)
            self.assertIn("fork PR", res.stderr)

        # 8. Transient HTTP 502 then 200 retry succeeds
        with tempfile.TemporaryDirectory() as td:
            r = pathlib.Path(td)
            write_json(r / "gate-result.json", blocking_gate)
            bin_dir, log_path = self._make_mock_gh(r, [
                {"rc": 1, "stderr": "gh: Bad Gateway (HTTP 502)"},
                {"rc": 0, "stdout": "[[]]"},
                {"rc": 0, "stdout": json.dumps({"id": 99})},
            ])
            res = self._run_comment_script(r, bin_dir=bin_dir, env_overrides={"HEAD_SHA": sha})
            self.assertEqual(res.returncode, 0, res.stderr)
            calls = json.loads(log_path.read_text(encoding="utf-8"))
            self.assertEqual(len(calls), 3)  # GET(502), GET(200), POST(200)


class TestMatrixE(unittest.TestCase):
    """Secrets step bash rendering, config/ignore compat ladder, real-binary smoke & grep guards."""

    def _init_repo(self, td):
        repo = pathlib.Path(td)
        def git(*args):
            subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True)
        git("init", "-b", "main")
        git("config", "user.email", "t@example.com")
        git("config", "user.name", "Test")
        (repo / "a.txt").write_text("clean\n")
        git("add", ".")
        git("commit", "-m", "c1")
        c1 = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip()
        (repo / "b.txt").write_text("clean2\n")
        git("add", ".")
        git("commit", "-m", "c2")
        c2 = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip()
        return repo, c1, c2

    def _make_mock_betterleaks(self, td, check_rc=0, scan_rc=0, fail_check_substr=None):
        bin_dir = pathlib.Path(td) / "_mock_bin"
        bin_dir.mkdir(exist_ok=True)
        log_path = pathlib.Path(td) / "_bl_calls.json"
        snap_dir = pathlib.Path(td) / "_bl_snaps"
        snap_dir.mkdir(exist_ok=True)
        shim = bin_dir / "betterleaks"
        shim.write_text(
            "#!/usr/bin/env python3\n"
            "import json, os, pathlib, shutil, sys\n"
            f"LOG = pathlib.Path({str(log_path)!r})\n"
            f"SNAP = pathlib.Path({str(snap_dir)!r})\n"
            f"CHECK_RC = {check_rc!r}\n"
            f"SCAN_RC = {scan_rc!r}\n"
            f"FAIL_SUB = {fail_check_substr!r}\n"
            "args = sys.argv[1:]\n"
            "calls = json.loads(LOG.read_text()) if LOG.exists() else []\n"
            "calls.append(args)\n"
            "LOG.write_text(json.dumps(calls))\n"
            "if len(args) >= 2 and args[0] == 'config' and args[1] == 'check':\n"
            "    cfg = args[2] if len(args) > 2 else ''\n"
            "    if cfg and pathlib.Path(cfg).is_file():\n"
            "        shutil.copy2(cfg, SNAP / f'call_{len(calls)}.toml')\n"
            "    if FAIL_SUB and FAIL_SUB in cfg:\n"
            "        sys.stderr.write('simulated config error\\n')\n"
            "        sys.exit(1)\n"
            "    if CHECK_RC != 0:\n"
            "        sys.stderr.write('simulated check failure\\n')\n"
            "    sys.exit(CHECK_RC)\n"
            "sys.exit(SCAN_RC)\n",
            encoding="utf-8",
        )
        shim.chmod(0o755)
        return bin_dir, log_path, snap_dir

    def _run_secrets(self, repo, bin_dir, env_overrides=None, include_system_path=True):
        env = os.environ.copy()
        if bin_dir is None:
            # Strip any real betterleaks from PATH
            parts = [p for p in env.get("PATH", "").split(os.pathsep) if not (pathlib.Path(p) / "betterleaks").exists()]
            env["PATH"] = os.pathsep.join(parts)
        else:
            env["PATH"] = f"{bin_dir}{os.pathsep}{env.get('PATH', '')}" if include_system_path else str(bin_dir)
        env.update({"SCAN_MODE": "full", "SECRETS_RANGE": ""})
        if env_overrides:
            env.update(env_overrides)
        res = subprocess.run(["bash", "-c", SECRETS_RUN], cwd=repo, env=env, capture_output=True, text=True)
        outcomes = (repo / "reports" / "outcomes.txt").read_text(encoding="utf-8") if (repo / "reports" / "outcomes.txt").exists() else ""
        return res, outcomes

    def test_revision_scoping_and_offline_env(self):
        # Verify YAML env block clears BETTERLEAKS_* offline-guard vars
        wf = WORKFLOW_PATH.read_text(encoding="utf-8")
        for var in ("BETTERLEAKS_VALIDATE: 'false'", "BETTERLEAKS_ANALYZE: 'false'", "BETTERLEAKS_CONFIG: ''", "BETTERLEAKS_CONFIG_TOML: ''", "BETTERLEAKS_IGNORE_FILE: ''"):
            self.assertIn(var, wf)

        # diff mode with C1..C2
        with tempfile.TemporaryDirectory() as td:
            repo, c1, c2 = self._init_repo(td)
            bin_dir, log_path, _ = self._make_mock_betterleaks(td, scan_rc=2)
            res, out = self._run_secrets(repo, bin_dir, {"SCAN_MODE": "diff", "SECRETS_RANGE": f"{c1}..{c2}"})
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("betterleaks=2", out)
            calls = json.loads(log_path.read_text())
            self.assertEqual(calls[-1], ["git", ".", f"--revision={c1}..{c2}", "--redact", "-s", "--exit-code", "2", "-o", "reports/betterleaks.json"])

        # diff mode with empty range C1..C1 -> skipped:no-targets
        with tempfile.TemporaryDirectory() as td:
            repo, c1, _ = self._init_repo(td)
            bin_dir, log_path, _ = self._make_mock_betterleaks(td)
            res, out = self._run_secrets(repo, bin_dir, {"SCAN_MODE": "diff", "SECRETS_RANGE": f"{c1}..{c1}"})
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("betterleaks=skipped:no-targets", out)
            self.assertFalse(log_path.exists())

        # full mode -> --revision=HEAD
        with tempfile.TemporaryDirectory() as td:
            repo, _, _ = self._init_repo(td)
            bin_dir, log_path, _ = self._make_mock_betterleaks(td, scan_rc=0)
            res, out = self._run_secrets(repo, bin_dir, {"SCAN_MODE": "full", "SECRETS_RANGE": ""})
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("betterleaks=0", out)
            calls = json.loads(log_path.read_text())
            self.assertIn("--revision=HEAD", calls[-1])

        # diff mode with empty SECRETS_RANGE -> falls back to --revision=HEAD
        with tempfile.TemporaryDirectory() as td:
            repo, _, _ = self._init_repo(td)
            bin_dir, log_path, _ = self._make_mock_betterleaks(td)
            res, out = self._run_secrets(repo, bin_dir, {"SCAN_MODE": "diff", "SECRETS_RANGE": ""})
            self.assertEqual(res.returncode, 0, res.stderr)
            calls = json.loads(log_path.read_text())
            self.assertIn("--revision=HEAD", calls[-1])

        # missing binary -> skipped:no-binary
        with tempfile.TemporaryDirectory() as td:
            repo, _, _ = self._init_repo(td)
            res, out = self._run_secrets(repo, None)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("betterleaks=skipped:no-binary", out)

    def test_config_and_ignore_compat_ladder(self):
        # 1a: valid .betterleaks.toml -> -c .betterleaks.toml, no warning
        with tempfile.TemporaryDirectory() as td:
            repo, _, _ = self._init_repo(td)
            (repo / ".betterleaks.toml").write_text("[extend]\nuseDefault = true\n")
            bin_dir, log_path, _ = self._make_mock_betterleaks(td, check_rc=0)
            res, _ = self._run_secrets(repo, bin_dir)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertNotIn("::warning::", res.stderr)
            calls = json.loads(log_path.read_text())
            self.assertIn("-c", calls[-1])
            self.assertIn(".betterleaks.toml", calls[-1])

        # 1b: invalid .betterleaks.toml -> omit -c, emit warning
        with tempfile.TemporaryDirectory() as td:
            repo, _, _ = self._init_repo(td)
            (repo / ".betterleaks.toml").write_text("bad = true\n")
            bin_dir, log_path, _ = self._make_mock_betterleaks(td, check_rc=1)
            res, _ = self._run_secrets(repo, bin_dir)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("::warning::Betterleaks config '.betterleaks.toml' failed validation", res.stderr)
            calls = json.loads(log_path.read_text())
            self.assertNotIn("-c", calls[-1])

        # Both .betterleaks.toml and .gitleaks.toml -> prefers native + warning
        with tempfile.TemporaryDirectory() as td:
            repo, _, _ = self._init_repo(td)
            (repo / ".betterleaks.toml").write_text("[extend]\nuseDefault = true\n")
            (repo / ".gitleaks.toml").write_text("[allowlist]\npaths = ['foo']\n")
            bin_dir, log_path, _ = self._make_mock_betterleaks(td, check_rc=0)
            res, _ = self._run_secrets(repo, bin_dir)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("Both '.betterleaks.toml' and '.gitleaks.toml' exist", res.stderr)
            calls = json.loads(log_path.read_text())
            self.assertIn(".betterleaks.toml", calls[-1])

        # 2a: valid .gitleaks.toml -> pass-through + warning
        with tempfile.TemporaryDirectory() as td:
            repo, _, _ = self._init_repo(td)
            (repo / ".gitleaks.toml").write_text("[extend]\nuseDefault = true\n")
            bin_dir, log_path, _ = self._make_mock_betterleaks(td, check_rc=0)
            res, _ = self._run_secrets(repo, bin_dir)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("Found '.gitleaks.toml' (valid under Betterleaks)", res.stderr)
            calls = json.loads(log_path.read_text())
            self.assertIn(".gitleaks.toml", calls[-1])

        # 2b: legacy .gitleaks.toml -> translated to /tmp/betterleaks-compat.toml, prefilter/filter BEFORE [extend]
        with tempfile.TemporaryDirectory() as td:
            repo, _, _ = self._init_repo(td)
            (repo / ".gitleaks.toml").write_text(
                '[allowlist]\npaths = ["fixtures/.*"]\nregexes = ["FAKE_.*"]\nstopwords = ["example"]\n\n'
                '[[allowlists]]\ncondition = "AND"\ncommits = ["' + "a" * 40 + '"]\nregexTarget = "line"\nregexes = ["TEST"]\n\n'
                '[[rules]]\nid = "custom-tok"\ndescription = "Custom token"\nregex = "TOK_[A-Z0-9]{10}"\nentropy = 3.5\nsecretGroup = 1\n'
            )
            bin_dir, log_path, snap_dir = self._make_mock_betterleaks(td, fail_check_substr=".gitleaks.toml")
            res, _ = self._run_secrets(repo, bin_dir)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("Translated legacy '.gitleaks.toml' for Betterleaks compatibility", res.stderr)
            calls = json.loads(log_path.read_text())
            self.assertIn("/tmp/betterleaks-compat.toml", calls[-1])
            snaps = sorted(snap_dir.glob("*.toml"))
            self.assertTrue(snaps)
            generated = snaps[-1].read_text(encoding="utf-8")
            self.assertLess(generated.index("prefilter ="), generated.index("[extend]"))
            self.assertLess(generated.index("filter ="), generated.index("[extend]"))
            self.assertIn("valueGroup = 1", generated)
            self.assertIn('entropy(finding[\\"secret\\"]) <= 3.5', generated)

        # 2c: broken .gitleaks.toml -> warning + omit -c
        with tempfile.TemporaryDirectory() as td:
            repo, _, _ = self._init_repo(td)
            (repo / ".gitleaks.toml").write_text("[allowlist\nbroken toml")
            bin_dir, log_path, _ = self._make_mock_betterleaks(td, fail_check_substr=".gitleaks.toml")
            res, _ = self._run_secrets(repo, bin_dir)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("Could not translate '.gitleaks.toml' for Betterleaks", res.stderr)
            calls = json.loads(log_path.read_text())
            self.assertNotIn("-c", calls[-1])

        # I-1: .betterleaksignore -> --ignore-file=.betterleaksignore
        with tempfile.TemporaryDirectory() as td:
            repo, _, _ = self._init_repo(td)
            (repo / ".betterleaksignore").write_text("a" * 64 + "\n")
            bin_dir, log_path, _ = self._make_mock_betterleaks(td)
            res, _ = self._run_secrets(repo, bin_dir)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertNotIn("::warning::", res.stderr)
            calls = json.loads(log_path.read_text())
            self.assertIn("--ignore-file=.betterleaksignore", calls[-1])

        # I-2a: .gitleaksignore with 4-part commit-pinned + 1 invalid 3-part entry
        with tempfile.TemporaryDirectory() as td:
            repo, _, _ = self._init_repo(td)
            sha = "b" * 40
            (repo / ".gitleaksignore").write_text(f"{sha}:src/a.py:github-pat:10\nsrc/b.py:github-pat:5\n")
            bin_dir, log_path, snap_dir = self._make_mock_betterleaks(td)
            res, _ = self._run_secrets(repo, bin_dir)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("translated 1 commit-pinned entries", res.stderr)
            self.assertIn("1 unpinned/invalid entries skipped", res.stderr)
            snaps = sorted(snap_dir.glob("*.toml"))
            self.assertTrue(snaps)
            generated = snaps[-1].read_text(encoding="utf-8")
            self.assertIn(sha, generated)
            self.assertIn("src/a.py", generated)
            self.assertNotIn("src/b.py", generated)

        # I-2b: .gitleaksignore with only 3-part entry -> skipped with warning
        with tempfile.TemporaryDirectory() as td:
            repo, _, _ = self._init_repo(td)
            (repo / ".gitleaksignore").write_text("src/b.py:github-pat:5\n")
            bin_dir, log_path, _ = self._make_mock_betterleaks(td)
            res, _ = self._run_secrets(repo, bin_dir)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("Legacy '.gitleaksignore' could not be applied", res.stderr)
            calls = json.loads(log_path.read_text())
            self.assertNotIn("-c", calls[-1])

    @unittest.skipUnless(shutil.which("betterleaks"), "betterleaks binary not on PATH")
    def test_real_binary_compat_smoke(self):
        fake_pat = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
        with tempfile.TemporaryDirectory() as td:
            repo = pathlib.Path(td)
            def git(*args):
                subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True)
            git("init", "-b", "main")
            git("config", "user.email", "t@example.com")
            git("config", "user.name", "Test")
            (repo / "fixtures").mkdir()
            (repo / "fixtures" / "sample.txt").write_text(f"tok = {fake_pat}\n")
            (repo / ".gitleaks.toml").write_text('[allowlist]\npaths = ["fixtures/.*"]\n')
            git("add", ".")
            git("commit", "-m", "add fixture")
            env = os.environ.copy()
            env.update({"SCAN_MODE": "full", "SECRETS_RANGE": ""})
            res = subprocess.run(["bash", "-c", SECRETS_RUN], cwd=repo, env=env, capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("betterleaks=0", (repo / "reports" / "outcomes.txt").read_text())
            data = json.loads((repo / "reports" / "betterleaks.json").read_text())
            self.assertEqual(data["scan"]["state"], "complete")
            self.assertEqual(data["findings"], [])

    def test_no_gitleaks_binary_references_remain(self):
        for rel_path in ("Dockerfile", "scripts/update_scanner_pins.py", ".github/workflows/docker-publish.yml"):
            text = (REPO_ROOT / rel_path).read_text(encoding="utf-8")
            self.assertNotIn("gitleaks", text.lower(), f"Unexpected gitleaks reference in {rel_path}")
        wf = WORKFLOW_PATH.read_text(encoding="utf-8")
        for forbidden in ("gitleaks detect", "command -v gitleaks", "gitleaks.json", "GITLEAKS_RANGE", "gitleaks_range", "id: gitleaks", "Secrets (gitleaks)"):
            self.assertNotIn(forbidden, wf, f"Forbidden legacy reference '{forbidden}' in security-scan.yml")


if __name__ == "__main__":
    unittest.main(verbosity=2)
