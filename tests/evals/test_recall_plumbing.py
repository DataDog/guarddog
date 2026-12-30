"""Unit tests for the reusable helpers in ``evals/recall.py`` and its worker.

Fixtures use temporary files and generic inventory entries. They do not depend
on a local sample corpus or inspect package archives.
"""

import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from evals import recall, recall_worker

SUPPORTED_ECOSYSTEMS = ("pypi", "npm", "go")


def _sample(ecosystem: str, package: str) -> dict:
    return {
        "ecosystem": ecosystem,
        "package": package,
        "category": "malicious_intent",
    }


def _write_inventory(path: Path, samples: list[dict]) -> Path:
    path.write_text(json.dumps({"samples": samples}))
    return path


def test_parse_args_accepts_optional_local_inventory(monkeypatch, tmp_path):
    inventory = tmp_path / "samples.json"
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "recall.py",
            "--samples-file",
            str(inventory),
            "--ecosystems",
            "pypi",
            "npm",
        ],
    )

    args = recall.parse_args()

    assert args.samples_file == inventory
    assert args.ecosystems == ["pypi", "npm"]


def test_load_samples_data_reads_explicit_local_inventory(tmp_path):
    samples = [_sample("npm", "example-package")]
    inventory = _write_inventory(tmp_path / "samples.json", samples)

    assert recall.load_samples_data(inventory) == {"samples": samples}


def test_load_samples_data_missing_file_errors(tmp_path):
    with pytest.raises(SystemExit, match="pointing at an existing inventory"):
        recall.load_samples_data(tmp_path / "missing.json")


def test_select_samples_filters_a_mixed_local_inventory(tmp_path):
    samples = [
        _sample("pypi", "python-package"),
        _sample("npm", "node-package"),
        _sample("go", "go-package"),
    ]
    inventory = _write_inventory(tmp_path / "samples.json", samples)

    local_inventory = recall.load_samples_data(inventory)
    selected = recall.select_samples(local_inventory, ["npm", "go"])
    selected_identities = [
        (sample["ecosystem"], sample["package"]) for sample in selected
    ]

    assert selected_identities == [
        ("npm", "node-package"),
        ("go", "go-package"),
    ]


def test_select_samples_rejects_empty_selection():
    samples = [_sample("pypi", "python-package")]

    with pytest.raises(SystemExit, match="no samples"):
        recall.select_samples({"samples": samples}, ["npm"])


@pytest.mark.parametrize("ecosystem", SUPPORTED_ECOSYSTEMS)
def test_worker_parser_accepts_each_supported_ecosystem(ecosystem):
    args = recall_worker.build_parser().parse_args(
        [
            "--zip-path",
            "package.zip",
            "--ecosystem",
            ecosystem,
            "--output-path",
            "result.json",
        ]
    )

    assert args.ecosystem == ecosystem
    assert args.metadata_file is None


def test_worker_parser_rejects_unsupported_ecosystem():
    with pytest.raises(SystemExit):
        recall_worker.build_parser().parse_args(
            [
                "--zip-path",
                "package.zip",
                "--ecosystem",
                "crates",
                "--output-path",
                "result.json",
            ]
        )


def test_sandbox_grants_read_access_to_external_metadata_sidecar(tmp_path):
    zip_path = tmp_path / "package.zip"
    output_path = tmp_path / "result.json"
    sidecar = tmp_path / "metadata" / "package.json"

    grants = recall_worker.sandbox_file_grants(
        str(zip_path), str(output_path), str(sidecar)
    )

    assert (str(sidecar.resolve()), "read") in grants
    assert (str(output_path.resolve()), "read_write") in grants
    grants_without_sidecar = recall_worker.sandbox_file_grants(
        str(zip_path), str(output_path)
    )
    assert len(grants_without_sidecar) == 2


def test_scan_single_uses_inventory_sidecar(tmp_path, monkeypatch):
    package = "@example/library"
    safe_name = package.replace("@", "_at_").replace("/", "__")
    zip_path = tmp_path / "malicious_zips" / "npm" / f"{safe_name}.zip"
    zip_path.parent.mkdir(parents=True)
    # scan_single checks the staged path; the worker is mocked.
    zip_path.touch()
    sidecar = tmp_path / "metadata" / "npm" / f"{safe_name}.json"
    sidecar.parent.mkdir(parents=True)
    sidecar.write_text(json.dumps({"name": package, "version": "1.0.0"}))
    worker_output = {"results": {"example-rule": [{"location": "index.js:1"}]}}
    observed = {}

    def mocked_run(command, **kwargs):
        observed["command"] = command
        output_path = Path(command[command.index("--output-path") + 1])
        output_path.write_text(json.dumps(worker_output))
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(recall.subprocess, "run", mocked_run)

    result = recall.scan_single(
        _sample("npm", package), tmp_path, "/usr/bin/guarddog", 30, False
    )

    command = observed["command"]
    assert str(zip_path.resolve()) in command
    assert str(sidecar.resolve()) in command
    assert result["scan_output"] == worker_output["results"]
    cached = json.loads(
        (tmp_path / "recall_results" / "npm" / f"{safe_name}.json").read_text()
    )
    assert cached["package"] == package
    assert cached["ecosystem"] == "npm"


def _result(ecosystem: str, package: str) -> dict:
    return {"ecosystem": ecosystem, "package": package, "scan_output": {}}


def test_report_filters_cached_results_to_selected_inventory():
    cached = [
        _result("pypi", "python-package"),
        _result("npm", "node-package"),
        _result("npm", "stale-package"),
    ]
    selected = [
        _sample("pypi", "python-package"),
        _sample("npm", "node-package"),
        _sample("npm", "not-scanned"),
    ]

    kept, missing = recall.filter_results_to_inventory(cached, selected)

    assert [(r["ecosystem"], r["package"]) for r in kept] == [
        ("pypi", "python-package"),
        ("npm", "node-package"),
    ]
    missing_identities = [
        (sample["ecosystem"], sample["package"]) for sample in missing
    ]
    assert missing_identities == [("npm", "not-scanned")]


def test_report_rejects_empty_inventory_selection(tmp_path):
    inventory = _write_inventory(tmp_path / "samples.json", [])
    cached_dir = tmp_path / "recall_results" / "pypi"
    cached_dir.mkdir(parents=True)
    stale_result = _result("pypi", "stale-package")
    (cached_dir / "stale.json").write_text(json.dumps(stale_result))

    with pytest.raises(SystemExit, match="no samples"):
        recall.run_report(tmp_path, ["pypi"], samples_file=inventory)
