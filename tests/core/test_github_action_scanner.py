import os.path
import tempfile

import pytest

from guarddog.scanners import GithubActionScanner


def test_get_git_tarball_url_for_tag():
    scanner = GithubActionScanner()
    url = scanner._get_git_tarball_url("actions/checkout", "v4.2.2")
    assert url == "https://github.com/actions/checkout/archive/v4.2.2.zip"


def test_get_git_tarball_url_for_commit_sha():
    # A commit-sha pinned action (the case from issue #714). The old
    # tag-only URL "https://github.com/<repo>/archive/refs/tags/<sha>.zip"
    # 404s for a SHA, so the generic /archive/<ref>.zip endpoint must be used.
    scanner = GithubActionScanner()
    sha = "11bd71901bbe5b1630ceea73d27597364c9af683"
    url = scanner._get_git_tarball_url("actions/checkout", sha)
    assert url == f"https://github.com/actions/checkout/archive/{sha}.zip"
    assert "refs/tags" not in url


def test_get_git_tarball_url_for_branch():
    scanner = GithubActionScanner()
    url = scanner._get_git_tarball_url("actions/checkout", "main")
    assert url == "https://github.com/actions/checkout/archive/main.zip"
    assert "refs/tags" not in url


def test_get_git_tarball_url_without_version():
    scanner = GithubActionScanner()
    url = scanner._get_git_tarball_url("actions/checkout")
    assert url == "https://api.github.com/repos/actions/checkout/zipball"


@pytest.mark.parametrize(
    "reference,expected_repo",
    [
        ("actions/checkout", "actions/checkout"),
        ("https://github.com/actions/checkout", "actions/checkout"),
        ("https://github.com/actions/checkout.git", "actions/checkout"),
        # action in a subdirectory
        ("github/codeql-action/init", "github/codeql-action"),
        ("owner/repo/nested/path/to/action", "owner/repo"),
        # reusable workflow
        ("owner/repo/.github/workflows/build.yml", "owner/repo"),
    ],
)
def test_get_repo(reference, expected_repo):
    assert GithubActionScanner()._get_repo(reference) == expected_repo


@pytest.mark.parametrize(
    "reference",
    [
        "checkout",
        "owner//action",
        "github.com/actions/checkout",
        "https://github.com/actions",
        "https://github.com/actions/checkout/tree/main",
        "https://gitlab.com/owner/repo",
    ],
)
def test_get_repo_rejects_invalid_references(reference):
    with pytest.raises(ValueError):
        GithubActionScanner()._get_repo(reference)


@pytest.mark.parametrize(
    "reference",
    ["owner/repo/sub/action", "owner/repo/.github/workflows/build.yml"],
)
def test_reference_with_path_downloads_whole_repository(reference, mocker, tmp_path):
    scanner = GithubActionScanner()
    download = mocker.patch.object(scanner, "download_compressed")

    scanner.download_and_get_package_info(str(tmp_path), reference, "v1")

    url, archive_path, target_path = download.call_args.args
    assert url == "https://github.com/owner/repo/archive/v1.zip"
    # The path of the reference must not turn into nested directories
    assert os.path.dirname(archive_path) == str(tmp_path)
    assert os.path.dirname(target_path) == str(tmp_path)


def test_download_and_get_github_action_by_url():
    scanner = GithubActionScanner()
    with tempfile.TemporaryDirectory() as tmpdirname:
        data, path = scanner.download_and_get_package_info(
            tmpdirname, "https://github.com/actions/checkout.git", "v4.2.2"
        )
        assert not data
        assert os.path.exists(
            os.path.join(
                tmpdirname,
                "https:--github.com-actions-checkout.git",
                "checkout-4.2.2",
                "package.json",
            )
        )


def test_download_and_get_github_action_by_name():
    scanner = GithubActionScanner()
    with tempfile.TemporaryDirectory() as tmpdirname:
        data, path = scanner.download_and_get_package_info(
            tmpdirname, "actions/checkout", "v4.2.2"
        )
        assert not data
        assert os.path.exists(
            os.path.join(
                tmpdirname, "actions-checkout", "checkout-4.2.2", "package.json"
            )
        )
