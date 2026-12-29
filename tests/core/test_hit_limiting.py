"""Tests for per-(rule, file) max_hits limiting and location-based dedup.

Regression tests:
- max_hits is enforced per file, so a cap consumed by benign files cannot
  discard evidence found later in a payload file;
- findings deduplicate by source location, not by identical code snippets,
  so equal snippets in different files (or on different lines) are kept.
"""

from guarddog.analyzer.analyzer import Analyzer
from guarddog.analyzer.risk_engine import (
    Finding,
    Level,
    form_risks_from_findings,
)
from guarddog import ecosystems

import os
import tempfile


def _write(directory, name, content):
    full_path = os.path.join(directory, name)
    os.makedirs(os.path.dirname(full_path), exist_ok=True)
    with open(full_path, "w") as f:
        f.write(content)
    return full_path


def test_max_hits_enforced_per_file_not_per_package():
    """capability-filesystem-read (max_hits=1) must report one hit per file.

    Under the old package-global cap, the sorted-first file consumed the
    budget and the later file's evidence was silently dropped.
    """
    analyzer = Analyzer(ecosystem=ecosystems.ECOSYSTEM.GO)
    with tempfile.TemporaryDirectory() as d:
        _write(
            d, "a_benign_first.go", "package x\n" + 'func f() { os.Open("f") }\n' * 3
        )
        _write(d, "b_payload.go", 'package y\nfunc g() { os.Open("g") }\n')
        result = analyzer.analyze_sourcecode(d, {"capability-filesystem-read"})
    matches = result["results"]["capability-filesystem-read"]
    files = {m["location"].rsplit(":", 1)[0] for m in matches}
    assert files == {"a_benign_first.go", "b_payload.go"}, matches


def test_identical_snippets_in_different_files_are_both_reported():
    """Location dedup: equal code in two files stays; equal code on one line collapses."""
    analyzer = Analyzer(ecosystem=ecosystems.ECOSYSTEM.GO)
    with tempfile.TemporaryDirectory() as d:
        _write(d, "one.go", 'package a\nfunc f() { os.Open("/etc/passwd") }\n')
        _write(d, "two.go", 'package b\nfunc f() { os.Open("/etc/passwd") }\n')
        result = analyzer.analyze_sourcecode(d, {"threat-filesystem-read"})
    matches = result["results"]["threat-filesystem-read"]
    files = sorted(m["location"].rsplit(":", 1)[0] for m in matches)
    assert files == ["one.go", "two.go"], matches


def test_same_line_multiple_string_hits_reported_once():
    """Several YARA string matches landing on the same file:line dedupe to one finding."""
    analyzer = Analyzer(ecosystem=ecosystems.ECOSYSTEM.GO)
    with tempfile.TemporaryDirectory() as d:
        # one line carrying several distinct sensitive-path indicators
        _write(d, "combo.go", 'package a\nvar s = "/etc/passwd /etc/shadow\n')
        result = analyzer.analyze_sourcecode(d, {"threat-filesystem-read"})
    matches = result["results"]["threat-filesystem-read"]
    locations = [m["location"] for m in matches]
    assert len(locations) == len(set(locations)), locations


def test_risk_engine_limits_max_hits_per_rule_file():
    """form_risks_from_findings applies max_hits per (rule, file)."""

    def finding(fpath, n):
        return Finding(
            rule_name="threat_runtime_test",
            file_path=fpath,
            identifies="threat.runtime.obfuscation",
            severity=Level.MEDIUM,
            mitre_tactics=["defense-evasion"],
            specificity=Level.MEDIUM,
            sophistication=Level.MEDIUM,
            max_hits=2,
            location=f"{fpath}:{n}",
        )

    findings = [finding("a.go", i) for i in range(1, 4)] + [  # 3 in a.go -> capped at 2
        finding("b.go", i) for i in range(1, 3)
    ]  # 2 in b.go -> kept
    risks = form_risks_from_findings(findings)
    # runtime threats form standalone risks; 2 (from a.go) + 2 (from b.go) = 4
    assert len(risks) == 4, risks
