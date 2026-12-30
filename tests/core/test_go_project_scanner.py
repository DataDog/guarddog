import os
import pathlib

from guarddog.scanners import GoDependenciesScanner


def test_go_parse_requirements():
    scanner = GoDependenciesScanner()

    with open(
        os.path.join(pathlib.Path(__file__).parent.resolve(), "resources", "go.mod"),
        "r",
    ) as f:
        result = scanner.parse_requirements(f.read())

        for p, v in [
            ("go.uber.org/multierr", "v1.11.0"),
            ("go.uber.org/zap", "v1.27.0"),
        ]:
            lookup = next(filter(lambda r: r.name == p, result), None)
            assert lookup
            assert v in lookup.versions


def test_go_parse_requirements_inline_comment_ending_in_paren():
    # Regression test for #933: a require() dependency whose inline comment ends
    # with ")" (e.g. "// indirect (pinned)") previously matched the block-closing
    # heuristic `line.endswith(")")`, which closed the require block early and
    # silently dropped that dependency and every one after it. The remaining deps
    # must still be parsed.
    scanner = GoDependenciesScanner()

    go_mod = (
        "module example.com/x\n"
        "go 1.22.5\n"
        "require (\n"
        "\tgithub.com/a/b v1.0.0\n"
        "\tgo.uber.org/zap v1.27.0 // indirect (pinned)\n"
        "\tgithub.com/c/d v2.0.0\n"
        ")\n"
    )
    result = scanner.parse_requirements(go_mod)

    for p, v in [
        ("github.com/a/b", "v1.0.0"),
        ("go.uber.org/zap", "v1.27.0"),
        ("github.com/c/d", "v2.0.0"),
    ]:
        lookup = next(filter(lambda r, name=p: r.name == name, result), None)
        assert lookup, f"{p} was dropped"
        assert v in lookup.versions


def test_go_find_requirements():
    scanner = GoDependenciesScanner()

    requirements = scanner.find_requirements(
        os.path.join(pathlib.Path(__file__).parent.resolve(), "resources")
    )
    assert requirements == [
        os.path.join(pathlib.Path(__file__).parent.resolve(), "resources", "go.mod")
    ]
