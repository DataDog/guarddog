"""Tests for the Go metadata detectors:

- bundled_binary: thin adapter over the shared magic-byte detector;
- module_path_mismatch: requested identity vs root go.mod declaration;
- typosquatting: Go-local bounded two-edit comparison.
"""

import builtins
import os
import tempfile

import pytest

from guarddog.analyzer.analyzer import Analyzer
from guarddog.analyzer.metadata.go import module_path_mismatch
from guarddog.analyzer.metadata.go.bundled_binary import GoBundledBinary
from guarddog.analyzer.metadata.go.module_path_mismatch import (
    GoModulePathMismatch,
    ModulePathMismatchUnassessableError,
)
from guarddog.analyzer.metadata.go.typosquatting import GoTyposquatDetector


def _write(directory, name, content):
    full_path = os.path.join(directory, name)
    os.makedirs(os.path.dirname(full_path), exist_ok=True)
    with open(full_path, "w") as f:
        f.write(content)
    return full_path


def _metadata_analyzer(detector):
    analyzer = Analyzer.__new__(Analyzer)
    analyzer.metadata_ruleset = {detector.get_name()}
    analyzer.metadata_detectors = {detector.get_name(): detector}
    return analyzer


# ---------------------------------------------------------------------------
# bundled_binary
# ---------------------------------------------------------------------------


def test_bundled_binary_detects_inert_elf_magic():
    detector = GoBundledBinary()
    with tempfile.TemporaryDirectory() as d:
        with open(os.path.join(d, "driver.bin"), "wb") as f:
            f.write(b"\x7fELF" + b"\x00" * 64)  # inert magic bytes only
        matched, message = detector.detect(
            {}, path=d, name="example.invalid/x", version="v1"
        )
    assert matched
    assert "driver.bin" in message


def test_bundled_binary_clean_source_tree():
    detector = GoBundledBinary()
    with tempfile.TemporaryDirectory() as d:
        _write(d, "main.go", "package main\nfunc main() {}\n")
        matched, _ = detector.detect({}, path=d, name="example.invalid/x", version="v1")
    assert not matched


@pytest.mark.parametrize(
    ("magic", "kind"),
    [
        (b"\xce\xfa\xed\xfe", "macho32_le"),
        (b"\xcf\xfa\xed\xfe", "macho64_le"),
    ],
)
def test_bundled_binary_detects_little_endian_macho(magic, kind):
    detector = GoBundledBinary()
    with tempfile.TemporaryDirectory() as d:
        with open(os.path.join(d, "darwin.bin"), "wb") as f:
            f.write(magic + b"\x00" * 64)
        matched, message = detector.detect(
            {}, path=d, name="example.invalid/x", version="v1"
        )
    assert matched
    assert kind in message


# ---------------------------------------------------------------------------
# module_path_mismatch
# ---------------------------------------------------------------------------


def test_mismatch_exact_declaration_is_clean():
    detector = GoModulePathMismatch()
    with tempfile.TemporaryDirectory() as d:
        _write(d, "go.mod", "module example.invalid/owner/project\n\ngo 1.21\n")
        matched, _ = detector.detect(
            {}, path=d, name="example.invalid/owner/project", version="v1.0.0"
        )
    assert not matched


def test_mismatch_reports_different_declaration():
    detector = GoModulePathMismatch()
    with tempfile.TemporaryDirectory() as d:
        _write(d, "go.mod", "module different-module\n\ngo 1.21\n")
        matched, message = detector.detect(
            {}, path=d, name="example.invalid/owner/project", version="v1.0.0"
        )
    assert matched
    assert "different-module" in message
    assert "example.invalid/owner/project" in message


def test_mismatch_quoted_declaration_and_trailing_comment():
    detector = GoModulePathMismatch()
    with tempfile.TemporaryDirectory() as d:
        _write(d, "go.mod", 'module "github.com/example.invalid/pkg" // fork pin\n')
        matched, _ = detector.detect(
            {}, path=d, name="github.com/example.invalid/pkg", version="v1"
        )
    assert not matched


def test_mismatch_major_version_suffix_is_strict():
    """Module paths are exact: /v2 is a distinct module, not a variant."""
    detector = GoModulePathMismatch()
    with tempfile.TemporaryDirectory() as d:
        _write(d, "go.mod", "module github.com/example.invalid/pkg/v2\n")
        matched, _ = detector.detect(
            {}, path=d, name="github.com/example.invalid/pkg", version="v2.0.0"
        )
    assert matched


def test_mismatch_uses_package_root_and_ignores_nested_vendor():
    detector = GoModulePathMismatch()
    with tempfile.TemporaryDirectory() as d:
        _write(d, "go.mod", "module github.com/example.invalid/root\n")
        _write(d, "vendor/github.com/other/go.mod", "module github.com/other\n")
        matched, _ = detector.detect(
            {}, path=d, name="github.com/example.invalid/root", version="v1"
        )
    assert not matched


def test_mismatch_nested_archive_layout_uses_shallowest_manifest():
    """Module zips carry a <module>@<version>/ prefix; the shallowest
    go.mod is the package root."""
    detector = GoModulePathMismatch()
    with tempfile.TemporaryDirectory() as d:
        root = os.path.join(d, "example.invalid/owner/project@v1.0.0")
        _write(root, "go.mod", "module different-module\n")
        matched, _ = detector.detect(
            {}, path=d, name="example.invalid/owner/project", version="v1.0.0"
        )
    assert matched


def test_mismatch_missing_identity_is_unassessable_not_clean():
    detector = GoModulePathMismatch()
    with pytest.raises(
        ModulePathMismatchUnassessableError, match="identity is unavailable"
    ):
        detector.detect({}, path="unused")


def test_mismatch_no_manifest_is_unassessable_not_clean():
    detector = GoModulePathMismatch()
    with tempfile.TemporaryDirectory() as d:
        _write(d, "main.go", "package main\n")
        with pytest.raises(
            ModulePathMismatchUnassessableError, match="no go.mod manifest found"
        ):
            detector.detect(
                {}, path=d, name="github.com/example.invalid/pkg", version="v1"
            )


def test_mismatch_ambiguous_roots_are_unassessable():
    detector = GoModulePathMismatch()
    with tempfile.TemporaryDirectory() as d:
        _write(d, "a/go.mod", "module github.com/example.invalid/a\n")
        _write(d, "b/go.mod", "module github.com/example.invalid/b\n")
        with pytest.raises(
            ModulePathMismatchUnassessableError,
            match="multiple go.mod manifests at the shallowest",
        ):
            detector.detect(
                {}, path=d, name="github.com/example.invalid/a", version="v1"
            )


def test_mismatch_missing_module_declaration_is_unassessable():
    detector = GoModulePathMismatch()
    with tempfile.TemporaryDirectory() as d:
        _write(d, "go.mod", "go 1.21\n")
        with pytest.raises(
            ModulePathMismatchUnassessableError, match="no module declaration"
        ):
            detector.detect(
                {}, path=d, name="github.com/example.invalid/pkg", version="v1"
            )


def test_mismatch_unreadable_walk_is_distinct_from_missing_manifest(monkeypatch):
    def denied_walk(path, onerror=None):
        if onerror:
            onerror(PermissionError("permission denied"))
        return iter(())

    monkeypatch.setattr(module_path_mismatch.os, "walk", denied_walk)
    with pytest.raises(
        ModulePathMismatchUnassessableError,
        match="cannot inspect package tree for go.mod: permission denied",
    ):
        GoModulePathMismatch().detect(
            {}, path="unreadable", name="github.com/example.invalid/pkg", version="v1"
        )


def test_mismatch_unreadable_go_mod_is_unassessable(monkeypatch):
    original_open = builtins.open

    def unreadable_open(file, *args, **kwargs):
        if os.fspath(file) == os.path.join("root", "go.mod"):
            raise PermissionError("manifest permission denied")
        return original_open(file, *args, **kwargs)

    monkeypatch.setattr(
        module_path_mismatch.os,
        "walk",
        lambda path, onerror=None: iter([("root", [], ["go.mod"])]),
    )
    monkeypatch.setattr(builtins, "open", unreadable_open)
    with pytest.raises(
        ModulePathMismatchUnassessableError,
        match="root go.mod is unreadable; module path cannot be assessed: manifest permission denied",
    ):
        GoModulePathMismatch().detect(
            {}, path="root", name="github.com/example.invalid/pkg", version="v1"
        )


def test_matching_module_path_is_reported_as_clean_by_analyzer(tmp_path):
    _write(tmp_path, "go.mod", "module github.com/example.invalid/pkg\n")
    analyzer = _metadata_analyzer(GoModulePathMismatch())

    result = analyzer.analyze_metadata(
        str(tmp_path),
        {},
        {"module_path_mismatch"},
        name="github.com/example.invalid/pkg",
    )

    assert result["errors"] == {}
    assert result["issues"] == 0
    assert result["results"]["module_path_mismatch"] is None


@pytest.mark.parametrize(
    ("walk_mode", "message"),
    [
        ("empty", "no go.mod manifest found"),
        ("denied", "cannot inspect package tree for go.mod: permission denied"),
    ],
)
def test_unassessable_module_path_is_reported_by_analyzer(
    monkeypatch, walk_mode, message
):
    def mocked_walk(path, onerror=None):
        if walk_mode == "denied" and onerror:
            onerror(PermissionError("permission denied"))
        return iter(())

    monkeypatch.setattr(module_path_mismatch.os, "walk", mocked_walk)
    analyzer = _metadata_analyzer(GoModulePathMismatch())

    result = analyzer.analyze_metadata(
        "in-memory-package",
        {},
        {"module_path_mismatch"},
        name="github.com/example.invalid/pkg",
    )

    assert result["issues"] == 0
    assert "module_path_mismatch" not in result["results"]
    assert message in result["errors"]["module_path_mismatch"]


# ---------------------------------------------------------------------------
# typosquatting (Go-local one-edit comparison)
# ---------------------------------------------------------------------------


@pytest.fixture
def synthetic_typosquat_detector(monkeypatch):
    monkeypatch.setattr(
        GoTyposquatDetector,
        "_get_top_packages",
        lambda self: {"example.invalid/abcdef/library"},
    )
    return GoTyposquatDetector()


@pytest.mark.parametrize(
    "name",
    [
        "example.invalid/abcdef-go/library",  # owner suffix
        "example.invalid/abcdeff/library",  # insertion
        "example.invalid/abcdeg/library",  # substitution
    ],
)
def test_typosquat_detects_synthetic_variants(synthetic_typosquat_detector, name):
    matched, message = synthetic_typosquat_detector.detect({}, name=name)
    assert matched
    assert "example.invalid/abcdef/library" in message


def test_typosquat_documented_two_edit_gap(synthetic_typosquat_detector):
    """Two edits remain outside the one-edit name-similarity threshold."""
    matched, _ = synthetic_typosquat_detector.detect(
        {}, name="example.invalid/abced/library"
    )
    assert matched is False


@pytest.mark.parametrize(
    "legit",
    [
        "github.com/sirupsen/logrus",  # ordinary legitimate module
        "github.com/google/uuid",  # exact popular reference
        "gopkg.in/yaml.v3",  # legitimate vanity path
        "github.com/google/uuid/v2",  # major-version suffix (3+ edits away)
    ],
)
def test_typosquat_does_not_fire_on_legitimate_modules(legit):
    detector = GoTyposquatDetector()
    matched, _ = detector.detect({}, name=legit)
    assert not matched


def test_directive_only_scaffolds_are_insufficient_input():
    """replace/retract/toolchain directives alone are NOT detections.

    A go.mod carrying suspicious-looking directives with a matching identity
    must produce no findings from the new rules — the full predicates need
    target-history/advisory joins the scan does not have.
    """
    from guarddog.analyzer.analyzer import Analyzer
    from guarddog import ecosystems

    analyzer = Analyzer(ecosystem=ecosystems.ECOSYSTEM.GO)
    with tempfile.TemporaryDirectory() as d:
        _write(
            d,
            "go.mod",
            "module github.com/example.invalid/pkg\n\ngo 1.21\n\n"
            "toolchain go1.99.0\n\n"
            "replace github.com/dep/example => github.com/attacker.example/dep v1.0.0\n\n"
            "retract v0.9.0\n",
        )
        # identity matches the declaration: no mismatch finding
        mismatched, _ = GoModulePathMismatch().detect(
            {}, path=d, name="github.com/example.invalid/pkg", version="v1.0.0"
        )
        assert not mismatched
        # no source-code rule fires on a directive-only scaffold
        results = analyzer.analyze_sourcecode(d)
        new_go_rules = {
            "threat-filesystem-trust-weakening",
            "threat-filesystem-ci-env-poisoning",
            "threat-filesystem-write-persistence",
            "threat-network-credential-harvesting",
        }
        for rule in new_go_rules:
            assert not results["results"].get(rule), rule
