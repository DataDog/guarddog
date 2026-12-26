import os

import pytest
import yara  # type: ignore

from guarddog import ecosystems
from guarddog.analyzer.analyzer import SOURCECODE_RULES_PATH
from guarddog.analyzer.sourcecode import YaraRule, get_sourcecode_rules

SOURCECODE_RULES_TESTS_PATH = os.path.join(os.path.dirname(__file__))
BENIGN_TESTS_PATH = os.path.join(SOURCECODE_RULES_TESTS_PATH, "benign")

# External variables available to YARA rules (see analyzer.py)
YARA_EXTERNALS_DECL = {"filename": "", "ecosystem": ""}


def match_extras(filename: str) -> dict:
    """Per-file external variable values used when matching rules in tests."""
    return {"filename": filename, "ecosystem": "pypi"}


# any ecosystem will do, since YARA rules are not ecosystem specific
yara_ruleset: set[str] = set(
    r.id for r in get_sourcecode_rules(ecosystems.ECOSYSTEM.PYPI, YaraRule)
)


@pytest.mark.parametrize("rule_name", yara_ruleset)
def test_source_codde_analyzer_yara_compile(rule_name: str):
    """
    This function compiles all yara rules in the soucecode folder
    """

    test_rule_path = {
        rule_name: os.path.join(SOURCECODE_RULES_PATH, f"{rule_name}.yar")
    }

    assert yara.compile(filepaths=test_rule_path, externals=dict(YARA_EXTERNALS_DECL))


@pytest.mark.parametrize("rule_name", yara_ruleset)
def test_source_codde_analyzer_yara_exec(rule_name: str):
    """
    This function tests all the yara rules in the soucecode folder
    """

    SOURCECODE_RULES_TESTS_PATH = os.path.join(os.path.dirname(__file__))

    test_rule_path = {
        rule_name: os.path.join(SOURCECODE_RULES_PATH, f"{rule_name}.yar")
    }

    test_scan_rule = yara.compile(
        filepaths=test_rule_path, externals=dict(YARA_EXTERNALS_DECL)
    )

    for root, _, files in os.walk(SOURCECODE_RULES_TESTS_PATH):
        if "benign" in root:
            continue
        for f in files:
            if not f.startswith(f"{rule_name}."):
                continue

            # testing file against rule
            print(f"Testing YARA rule: {rule_name}")
            assert test_scan_rule.match(
                os.path.join(root, f), externals=match_extras(f)
            )


# Collect rules that have benign test files
benign_test_rules: list[str] = []
if os.path.isdir(BENIGN_TESTS_PATH):
    for f in os.listdir(BENIGN_TESTS_PATH):
        rule_name = os.path.splitext(f)[0]
        if rule_name in yara_ruleset:
            benign_test_rules.append(rule_name)


@pytest.mark.parametrize("rule_name", sorted(benign_test_rules))
def test_sourcecode_analyzer_yara_no_false_positives(rule_name: str):
    """
    Verify that rules do NOT match benign/legitimate code samples.
    Each file in tests/analyzer/sourcecode/benign/{rule_name}.* contains
    code patterns that previously caused false positives.
    """
    test_rule_path = {
        rule_name: os.path.join(SOURCECODE_RULES_PATH, f"{rule_name}.yar")
    }
    compiled_rule = yara.compile(
        filepaths=test_rule_path, externals=dict(YARA_EXTERNALS_DECL)
    )

    for f in os.listdir(BENIGN_TESTS_PATH):
        if not f.startswith(f"{rule_name}."):
            continue
        benign_file = os.path.join(BENIGN_TESTS_PATH, f)
        matches = compiled_rule.match(benign_file, externals=match_extras(f))
        # Filter to the main rule only (ignore private helper rules)
        main_rule_name = rule_name.replace("-", "_")
        main_matches = [m for m in matches if m.rule == main_rule_name]
        assert not main_matches, (
            f"Rule {rule_name} should NOT match benign file {f}, "
            f"but matched: {[m.rule for m in main_matches]}"
        )


@pytest.mark.parametrize(
    "identifier, code",
    [
        ("$claude", 'open(home + "/.claude/.credentials.json")'),
        ("$claude", 'Path.home().joinpath(".claude", ".credentials.json")'),
        ("$codex", "fs.readFileSync(os.homedir() + '/.codex/auth.json')"),
        ("$codex", "path.join(os.homedir(), '.codex', 'auth.json')"),
        ("$gemini", 'open(home + "/.gemini/oauth_creds.json")'),
        ("$opencode", 'open(home + "/.local/share/opencode/auth.json")'),
    ],
)
def test_filesystem_read_matches_ai_assistant_credentials(identifier: str, code: str):
    rule = yara.compile(
        filepath=os.path.join(SOURCECODE_RULES_PATH, "threat-filesystem-read.yar"),
        externals=dict(YARA_EXTERNALS_DECL),
    )
    matches = rule.match(data=code)

    assert [s.identifier for m in matches for s in m.strings] == [identifier]
