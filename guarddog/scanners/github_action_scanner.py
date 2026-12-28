import logging
import os
import pathlib
import typing
from urllib.parse import urlparse

from guarddog.analyzer.analyzer import Analyzer
from guarddog.ecosystems import ECOSYSTEM
from guarddog.scanners.scanner import PackageScanner

log = logging.getLogger("guarddog")


class GithubActionScanner(PackageScanner):
    def __init__(self) -> None:
        super().__init__(Analyzer(ECOSYSTEM.GITHUB_ACTION))

    def download_and_get_package_info(
        self, directory: str, package_name: str, version=None
    ) -> typing.Tuple[dict, str]:
        repo = self._get_repo(package_name)
        tarball_url = self._get_git_tarball_url(repo, version)

        log.debug(f"Downloading GitHub Action source from {tarball_url}")

        file_extension = pathlib.Path(tarball_url).suffix
        if file_extension == "":
            file_extension = ".zip"

        zippath = os.path.join(
            directory, package_name.replace("/", "-") + file_extension
        )
        unzippedpath = zippath.removesuffix(file_extension)
        self.download_compressed(tarball_url, zippath, unzippedpath)

        return {}, unzippedpath

    def _get_repo(self, url: str) -> str:
        """
        Resolves a GitHub URL or a workflow `uses` reference to `owner/repo`.

        Besides `owner/repo`, a `uses` reference can point inside a repository:
        `owner/repo/path` for an action in a subdirectory, or
        `owner/repo/.github/workflows/file.yml` for a reusable workflow. The whole
        repository is the unit to scan in every case, because the code such a
        reference runs commonly lives outside of its own path (for instance
        `main: ../lib/init-entry.js` in github/codeql-action/init).
        """
        parsed_url = urlparse(url)

        if parsed_url.hostname and parsed_url.hostname != "github.com":
            raise ValueError("Invalid GitHub repo URL: " + url)

        path = parsed_url.path.removesuffix(".git").strip("/")

        parts = path.split("/")

        # Only `uses` references can carry a path, URLs must designate a repository.
        # GitHub owners cannot contain dots, so a dot there means the reference is a
        # URL without a scheme (github.com/owner/repo).
        can_have_path = not parsed_url.hostname and "." not in parts[0]
        has_valid_length = len(parts) == 2 or (len(parts) > 2 and can_have_path)
        if not has_valid_length or not all(parts):
            raise ValueError("Invalid GitHub repo name: " + path)

        return "/".join(parts[:2])

    def _get_git_tarball_url(self, repo: str, version=None) -> str:
        if not version:
            return f"https://api.github.com/repos/{repo}/zipball"
        # GitHub's /archive/<ref>.zip endpoint resolves any ref type
        # (tag, branch, or commit SHA), so a single form covers all of them.
        # The previous "/archive/refs/tags/<version>.zip" form only worked for
        # tags and 404'd for commit-sha or branch refs (issue #714).
        return f"https://github.com/{repo}/archive/{version}.zip"
