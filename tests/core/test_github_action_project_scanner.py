import os
import pathlib
import textwrap

import pytest

from guarddog.scanners import GitHubActionDependencyScanner
from guarddog.scanners.github_action_project_scanner import (
    parse_action_from_step,
    GitHubWorkflowStep,
    GitHubAction,
)


def test_githubactions_parse_requirements():
    scanner = GitHubActionDependencyScanner()

    with open(
        os.path.join(
            pathlib.Path(__file__).parent.resolve(), "resources", "workflow.yaml"
        ),
        "r",
    ) as f:

        result = scanner.parse_requirements(f.read())

        for p, v in [
            ("actions/checkout", "11bd71901bbe5b1630ceea73d27597364c9af683"),
            ("actions/checkout", "v4.2.2"),
            ("actions/setup-python", "v5.3.0"),
            (
                "actions/create-github-app-token",
                "0d564482f06ca65fa9e77e2510873638c82206f2",
            ),
            ("peter-evans/create-pull-request", "v7"),
        ]:
            lookup = next(filter(lambda r: r.name == p, result), None)
            assert lookup
            assert v in lookup.versions


def test_githubactions_find_requirements():
    scanner = GitHubActionDependencyScanner()
    # This test pulls from the root of repo since a git repo
    # is expected for the parser. In the future should probably
    # fake a git repo in the test folder somehow
    repo_root = pathlib.Path(__file__).parent.parent.parent.resolve()
    requirements = scanner.find_requirements(str(repo_root))
    assert (
        requirements.sort()
        == [
            os.path.join(repo_root, ".github", "workflows", "docker-release.yml"),
            os.path.join(repo_root, ".github", "workflows", "guarddog.yml"),
            os.path.join(repo_root, ".github", "workflows", "pypi-release.yml"),
            os.path.join(repo_root, ".github", "workflows", "test.yml"),
        ].sort()
    )
    requirements.sort()
    expected = [
        os.path.join(repo_root, ".github", "workflows", "checks.yml"),
        os.path.join(repo_root, ".github", "workflows", "docker-publish.yml"),
        os.path.join(repo_root, ".github", "workflows", "guarddog.yml"),
        os.path.join(repo_root, ".github", "workflows", "nightly-evals.yml"),
        os.path.join(repo_root, ".github", "workflows", "pr.yml"),
        os.path.join(repo_root, ".github", "workflows", "pypi-publish.yml"),
        os.path.join(repo_root, ".github", "workflows", "scorecard.yml"),
        os.path.join(repo_root, ".github", "workflows", "tag-release.yml"),
    ]
    expected.sort()
    assert requirements == expected


@pytest.mark.parametrize(
    "step,expected_action",
    [
        (
            GitHubWorkflowStep(
                name="Checkout code",
                uses="actions/checkout@v4.2.2",
            ),
            GitHubAction(name="actions/checkout", ref="v4.2.2"),
        ),
        (
            GitHubWorkflowStep(
                name="Setup Python",
                uses="actions/setup-python@v5.3.0",
            ),
            GitHubAction(name="actions/setup-python", ref="v5.3.0"),
        ),
        (
            GitHubWorkflowStep(
                name="Create GitHub App Token",
                uses="actions/create-github-app-token@0d564482f06ca65fa9e77e2510873638c82206f2",
            ),
            GitHubAction(
                name="actions/create-github-app-token",
                ref="0d564482f06ca65fa9e77e2510873638c82206f2",
            ),
        ),
        (
            GitHubWorkflowStep(
                name="Create Pull Request",
                uses="peter-evans/create-pull-request@v7",
            ),
            GitHubAction(name="peter-evans/create-pull-request", ref="v7"),
        ),
        (
            GitHubWorkflowStep(
                name="non-uses step",
                uses="",
            ),
            None,
        ),
        (
            GitHubWorkflowStep(
                name="Relative path",
                uses="./relative-path",
            ),
            None,
        ),
    ],
)
def test_parse_action_from_step(step, expected_action):
    assert parse_action_from_step(step) == expected_action


def test_githubactions_parse_references_with_path():
    workflow = textwrap.dedent("""\
        name: ci
        on: push
        jobs:
          build:
            runs-on: ubuntu-latest
            steps:
              - uses: github/codeql-action/init@v3
              - run: make
              - uses: github/codeql-action/analyze@v3
              - uses: github/codeql-action/upload-sarif@v2
          release:
            uses: octo-org/shared/.github/workflows/release.yml@v1
            secrets: inherit
          local:
            uses: ./.github/workflows/checks.yml
    """)

    result = GitHubActionDependencyScanner().parse_requirements(workflow)

    # Both v3 references resolve to the same code, which must be scanned only once
    found = [
        (dep.name, version.version, version.location)
        for dep in result
        for version in dep.versions
    ]
    assert sorted(found) == [
        ("github/codeql-action", "v2", 10),
        ("github/codeql-action", "v3", 7),
        ("octo-org/shared", "v1", 12),
    ]
