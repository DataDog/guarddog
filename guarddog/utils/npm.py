"""Shared helpers for resolving npm package versions from the registry."""

import logging
import re

import requests
from semantic_version import NpmSpec, Version  # type: ignore

log = logging.getLogger("guarddog")

# Matches npm alias specifiers, e.g. "npm:react@19.2.3" or "npm:@scope/pkg@^1".
NPM_ALIAS_PATTERN = re.compile(
    r"^npm:(?P<package>@[^/@\s]+/[^@\s]+|[^@\s]+)(?:@(?P<selector>.+))?$"
)

# Keys in the registry `time` object that are not version publish timestamps.
NON_VERSION_TIME_KEYS = {"created", "modified"}


def published_versions_before(package_info: dict, version: str) -> list[str]:
    """Versions of a package published before `version`, most recent publish first.

    Publish times come from the registry `time` map, whose ISO 8601 timestamps sort
    lexicographically. Entries with no matching record under `versions` are dropped so
    unpublished versions don't appear as history. The result is empty when `version`
    itself has no publish timestamp, since then nothing can be ordered against it.
    """
    versions = package_info.get("versions", {})
    published = {
        v: t
        for v, t in package_info.get("time", {}).items()
        if v not in NON_VERSION_TIME_KEYS and v in versions
    }
    current_time = published.get(version)
    if current_time is None:
        return []

    # The version-string tie-break only matters when two versions share an identical
    # timestamp, which does not happen in practice.
    earlier = [(t, v) for v, t in published.items() if t < current_time]
    return [v for _, v in sorted(earlier, reverse=True)]


def parse_semver(version: str) -> Version | None:
    """Parse a version string as semver, or None when it is not valid semver."""
    try:
        return Version(version)
    except ValueError:
        return None


def precedes_in_release_order(
    candidate: str, current_version: str, *, prereleases_inform_stable: bool = True
) -> bool:
    """Whether `candidate` precedes `current_version` in semver release order.

    A version published earlier can still belong to a later release line
    (e.g. an 8.0.0-alpha before a 7.8.2 patch) and is not history the scanned
    version extends.

    `prereleases_inform_stable=False` excludes prereleases from a stable
    version's history (for evidence-of-loss detectors); the default includes
    them (for first-appearance detectors). Falls back to publish order if
    either version isn't valid semver.
    """
    current_semver = parse_semver(current_version)
    candidate_semver = parse_semver(candidate)
    if current_semver is None or candidate_semver is None:
        return True
    if (
        not prereleases_inform_stable
        and candidate_semver.prerelease
        and not current_semver.prerelease
    ):
        return False
    return candidate_semver < current_semver


def resolve_npm_alias(package_name: str, selector: str) -> tuple[str, str]:
    """Normalize an npm alias so scanning targets the real package.

    ex: ("alias", "npm:react@19.2.3") -> ("react", "19.2.3").
    Non-alias specifiers are returned unchanged.
    """
    match = NPM_ALIAS_PATTERN.match(selector)
    if match is None:
        return package_name, selector
    return match.group("package"), match.group("selector") or "*"


def find_all_versions(package_name: str) -> set[str]:
    """Retrieve all published versions of a package from the npm registry."""
    url = f"https://registry.npmjs.org/{package_name}"
    log.debug(f"Retrieving npm package metadata from {url}")
    response = requests.get(url)
    if response.status_code != 200:
        log.debug(f"No version available, status code {response.status_code}")
        return set()

    data = response.json()
    versions = set(data["versions"].keys())
    log.debug(f"Retrieved versions {', '.join(versions)}")
    return versions


def get_matched_versions(
    versions: set[str], semver_range: str, exhaustive: bool = False
) -> set[str]:
    """Return the versions matching a semver selector.

    When `exhaustive` is False only the single highest matching version is kept.
    An unparseable range is returned verbatim so it can still be scanned as-is.
    Unparseable version keys are skipped.
    """
    try:
        spec = NpmSpec(semver_range)
    except ValueError:
        return {semver_range}

    result = []
    for version in versions:
        parsed_version = parse_semver(version)
        if parsed_version is not None and spec.match(parsed_version):
            result.append(parsed_version)

    if not exhaustive and result:
        result = [sorted(result).pop()]

    return {str(r) for r in result}


def highest_matching_version(package_name: str, semver_range: str) -> str | None:
    """Resolve a semver range to the highest published version that matches it.

    Returns None when the package has no published versions, none match, or the
    range is not a concrete semver selector (e.g. a URL or git dependency) so the
    caller can fall back to scanning the latest version.
    """
    matched = get_matched_versions(find_all_versions(package_name), semver_range)
    valid = []
    for m in matched:
        try:
            valid.append(Version(m))
        except ValueError:
            continue
    if not valid:
        return None
    return str(sorted(valid).pop())
