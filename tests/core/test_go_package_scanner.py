import pytest
import tempfile
import os

from guarddog.scanners import GoModuleScanner
from guarddog.scanners.go_package_scanner import escape_module_name


def test_download_and_get_package_info_with_version():
    scanner = GoModuleScanner()
    with tempfile.TemporaryDirectory() as tmpdirname:
        test_module = "github.com/DataDog/zstd"
        test_version = "v1.5.5"

        data, path = scanner.download_and_get_package_info(
            tmpdirname, test_module, test_version
        )

        assert path
        assert path.endswith("/github.com-DataDog-zstd")
        assert test_version in data["Version"]


def test_download_and_get_package_info_without_version():
    scanner = GoModuleScanner()
    with tempfile.TemporaryDirectory() as tmpdirname:
        test_module = "github.com/DataDog/zstd"

        data, path = scanner.download_and_get_package_info(tmpdirname, test_module)

        assert path
        assert path.endswith("/github.com-DataDog-zstd")
        assert data["Version"] != ""


def test_download_and_get_package_info_with_uppercase_version():
    # Uppercase characters in the version must be case-encoded too (#930)
    scanner = GoModuleScanner()
    with tempfile.TemporaryDirectory() as tmpdirname:
        test_module = "github.com/nats-io/nats-server/v2"
        test_version = "v2.15.3-RC.2"

        data, path = scanner.download_and_get_package_info(
            tmpdirname, test_module, test_version
        )

        assert path
        assert os.path.isdir(path)
        assert data["Version"] == test_version


@pytest.mark.parametrize(
    "module,expected",
    [
        ("go.uber.org/zap", "go.uber.org/zap"),
        ("github.com/AlecAivazis/survey/v2", "github.com/!alec!aivazis/survey/v2"),
        ("v2.15.3-RC.2", "v2.15.3-!r!c.2"),
        ("v1.0.0+Build.ABC", "v1.0.0+!build.!a!b!c"),
    ],
)
def test_escape_module_name(module, expected):
    assert escape_module_name(module) == expected
