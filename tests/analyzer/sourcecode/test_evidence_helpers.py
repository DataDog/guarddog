"""Regression tests for public YARA helper evidence and consumer conditions."""

import os

import pytest
import yara  # type: ignore

from guarddog import ecosystems
import guarddog.analyzer.analyzer as analyzer_module
from guarddog.analyzer.analyzer import Analyzer, SOURCECODE_RULES_PATH
from guarddog.analyzer.sourcecode import get_sourcecode_rules, YaraRule


@pytest.fixture(scope="module")
def analyzer():
    return Analyzer(ecosystem=ecosystems.ECOSYSTEM.GO)


def _scan(analyzer, tmp_path, rule, filename, content):
    target = tmp_path / filename
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content)
    result = analyzer.analyze_sourcecode(str(tmp_path), {rule})
    assert not result["errors"], result["errors"]
    return result["results"].get(rule) or []


def test_lolbas_helper_cannot_report_without_spawn(analyzer, tmp_path):
    findings = _scan(
        analyzer,
        tmp_path,
        "capability-network-lolbas",
        "module.py",
        'command = "curl -s https://example.invalid"\n',
    )
    assert not findings


def test_lolbas_helper_reports_when_consumer_matches(analyzer, tmp_path):
    findings = _scan(
        analyzer,
        tmp_path,
        "capability-network-lolbas",
        "module.py",
        'subprocess.run("curl -s https://example.invalid")\n',
    )
    assert len(findings) == 1
    assert "curl" in findings[0]["match"]


def test_helper_gating_is_per_file(analyzer, tmp_path):
    (tmp_path / "a.py").write_text('command = "curl -s https://example.invalid"\n')
    (tmp_path / "b.py").write_text(
        'subprocess.run("curl -s https://example.invalid")\n'
    )
    result = analyzer.analyze_sourcecode(str(tmp_path), {"capability-network-lolbas"})
    assert not result["errors"], result["errors"]
    findings = result["results"].get("capability-network-lolbas") or []
    assert [finding["location"].split(":")[0] for finding in findings] == ["b.py"]


def test_public_helper_can_supply_all_consumer_evidence(analyzer, tmp_path):
    findings = _scan(
        analyzer,
        tmp_path,
        "threat-process-sysinfo",
        "module.py",
        'subprocess.run("whoami")\n',
    )
    assert findings
    assert "whoami" in findings[0]["match"]


def test_public_hook_helper_preserves_root_manifest_detection(analyzer, tmp_path):
    findings = _scan(
        analyzer,
        tmp_path,
        "capability-process-hooks",
        "package.json",
        '{"scripts":{"preinstall":"node setup.js"}}\n',
    )
    assert len(findings) == 1
    assert "preinstall" in findings[0]["match"]


def test_credential_helper_requires_consumer(analyzer, tmp_path):
    findings = _scan(
        analyzer,
        tmp_path,
        "threat-network-credential-harvesting",
        "module.go",
        'package main\nvar path = "/home/user/.aws/credentials"\n',
    )
    assert not findings


def test_credential_helper_reports_with_consumer(analyzer, tmp_path):
    findings = _scan(
        analyzer,
        tmp_path,
        "threat-network-credential-harvesting",
        "module.go",
        'package main\nvar path = "/home/user/.aws/credentials"\n'
        'func f() { for _, v := range os.Environ() { net.Dial("tcp", v) } }\n',
    )
    assert findings


@pytest.mark.parametrize(
    "rule", ["threat-network-exfiltration", "threat-network-outbound-shady-links"]
)
@pytest.mark.parametrize(
    "domain",
    [
        "webhook.site",
        "webhook.cool",
        "oastify.com",
        "burpcollaborator.net",
        "burpcollaborator.me",
        "pipedream.net",
        "beeceptor.com",
        "ngrok.io",
        "ngrok-free.app",
        "trycloudflare.com",
        "localhost.run",
        "pastebin.com",
        "hastebin.com",
        "ghostbin.site",
        "transfer.sh",
        "filetransfer.io",
    ],
)
def test_shared_domain_reports_under_each_consumer(analyzer, tmp_path, rule, domain):
    findings = _scan(
        analyzer,
        tmp_path,
        rule,
        "module.go",
        f'package main\nvar endpoint = "https://{domain}/path"\n',
    )
    assert findings
    assert domain in findings[0]["match"]


@pytest.mark.parametrize(
    "rule", ["threat-network-exfiltration", "threat-network-outbound-shady-links"]
)
def test_shared_domain_uses_shady_links_boundaries(analyzer, tmp_path, rule):
    findings = _scan(
        analyzer,
        tmp_path,
        rule,
        "module.go",
        'package main\nvar endpoint = "https://webhook.siteevil/path"\n',
    )
    assert not findings


def test_filtered_helper_does_not_consume_independent_rule_limit(
    analyzer, tmp_path, monkeypatch
):
    rules_dir = tmp_path / "rules"
    rules_dir.mkdir()
    (rules_dir / "example.yar").write_text(
        'rule helper { strings: $a = "HELPER" condition: $a }\n'
        'rule example { strings: $a = "GATE" condition: helper and $a }\n'
        'rule independent { strings: $a = "INDEPENDENT" condition: $a }\n'
    )
    sample = tmp_path / "sample"
    sample.mkdir()
    (sample / "module.py").write_text('a = "HELPER"\nb = "INDEPENDENT"\n')
    rule = YaraRule(
        id="example",
        file="example.yar",
        description="Example",
        ecosystem=None,
        evidence_helpers="helper",
        max_hits=1,
        path_include="*.py",
    )
    monkeypatch.setattr(analyzer_module, "SOURCECODE_RULES_PATH", str(rules_dir))
    monkeypatch.setattr(analyzer_module, "get_sourcecode_rules", lambda *args: [rule])
    monkeypatch.setattr(analyzer, "yara_ruleset", {"example"})
    result = analyzer.analyze_sourcecode(str(sample), {"example"})
    assert not result["errors"], result["errors"]
    findings = result["results"]["example"]
    assert len(findings) == 1
    assert findings[0]["match"] == "INDEPENDENT"


def test_declared_helpers_and_consumers_exist():
    """An incorrectly named helper or consumer must not silently bypass gating."""
    for rule in get_sourcecode_rules(ecosystems.ECOSYSTEM.GO, YaraRule):
        if not rule.evidence_helpers:
            continue
        compiled = yara.compile(
            filepath=os.path.join(SOURCECODE_RULES_PATH, rule.file),
            externals={"filename": "", "ecosystem": ""},
        )
        entries = {entry.identifier: entry for entry in compiled}
        names = set(entries)
        consumer = rule.id.replace("-", "_")
        helpers = {name.strip() for name in rule.evidence_helpers.split(",")}
        assert consumer in names, f"{rule.id}: missing consumer {consumer}"
        assert helpers <= names, f"{rule.id}: missing helpers {helpers - names}"
        assert consumer not in helpers
        assert not entries[consumer].is_private, f"{rule.id}: consumer is private"
        for helper in helpers:
            assert not entries[helper].is_private, f"{rule.id}: {helper} is private"
