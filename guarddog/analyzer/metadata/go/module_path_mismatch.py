"""Go module-path declaration mismatch detector.

Compares the explicitly supplied/requested module identity with the
package-root go.mod `module` declaration (docker-env's `module redock` is a
retained example). This is a declaration mismatch warning, NOT proof of
source-host or vanity-domain takeover: it never compares a backing
repository path to a valid vanity module path, and treats missing or
ambiguous manifests as unassessable rather than clean.
"""

import logging
import os
import re
from typing import Optional

from guarddog.analyzer.metadata.detector import Detector

log = logging.getLogger("guarddog")

MODULE_DECLARATION = re.compile(r'^\s*module\s+(?:"([^"]+)"|(\S+))')


class ModulePathMismatchUnassessableError(ValueError):
    """The available package data cannot establish a module-path comparison."""


class GoModulePathMismatch(Detector):
    def __init__(self):
        super().__init__(
            name="module_path_mismatch",
            description=(
                "Identify Go packages whose root go.mod module declaration "
                "differs from the requested module identity"
            ),
            identifies="threat.metadata.manifest-mismatch",
            severity="medium",
            mitre_tactics="defense-evasion",
            specificity="medium",
            sophistication="low",
        )

    @staticmethod
    def _parse_module_declaration(line: str) -> Optional[str]:
        """Extract the module path from a go.mod line, honoring quoted
        declarations and trailing // comments."""
        stripped = line.split("//", 1)[0]
        match = MODULE_DECLARATION.match(stripped)
        if not match:
            return None
        return match.group(1) or match.group(2)

    @staticmethod
    def _find_root_manifest(path: str) -> tuple[str, int]:
        """Find the shallowest go.mod (the package root), ignoring vendor copies.

        Raise a distinct unassessable error when traversal fails, no manifest
        exists, or multiple manifests tie for the shallowest package depth.
        """
        candidates: list[tuple[str, int]] = []

        def raise_walk_error(error):
            raise error

        try:
            for root, dirs, files in os.walk(path, onerror=raise_walk_error):
                dirs[:] = [d for d in dirs if d != "vendor"]
                if "go.mod" in files:
                    rel = os.path.relpath(root, path)
                    depth = 0 if rel == "." else rel.count(os.sep) + 1
                    candidates.append((os.path.join(root, "go.mod"), depth))
        except OSError as error:
            raise ModulePathMismatchUnassessableError(
                f"cannot inspect package tree for go.mod: {error}"
            ) from error

        if not candidates:
            raise ModulePathMismatchUnassessableError(
                "no go.mod manifest found; module path cannot be assessed"
            )
        min_depth = min(depth for _, depth in candidates)
        shallowest = [
            candidate for candidate, depth in candidates if depth == min_depth
        ]
        if len(shallowest) != 1:
            log.debug(f"[module_path_mismatch] ambiguous module roots: {shallowest}")
            raise ModulePathMismatchUnassessableError(
                "multiple go.mod manifests at the shallowest package depth; "
                "module path cannot be assessed"
            )
        return shallowest[0], min_depth

    def detect(
        self,
        package_info,
        path: Optional[str] = None,
        name: Optional[str] = None,
        version: Optional[str] = None,
    ) -> tuple[bool, Optional[str]]:
        requested = name or (package_info or {}).get("name")
        if not requested:
            raise ModulePathMismatchUnassessableError(
                "requested module identity is unavailable; module path cannot be assessed"
            )
        if not path:
            raise ModulePathMismatchUnassessableError(
                "package scan path is unavailable; module path cannot be assessed"
            )

        manifest_path, _depth = self._find_root_manifest(path)

        declaration: Optional[str] = None
        try:
            with open(manifest_path, "r", errors="replace") as f:
                for line in f:
                    declaration = self._parse_module_declaration(line)
                    if declaration:
                        break
        except OSError as error:
            raise ModulePathMismatchUnassessableError(
                f"root go.mod is unreadable; module path cannot be assessed: {error}"
            ) from error

        if not declaration:
            raise ModulePathMismatchUnassessableError(
                "root go.mod has no module declaration; module path cannot be assessed"
            )

        if declaration == requested:
            return False, None

        # a declaration mismatch is not proof of takeover: repo renames,
        # transfers and valid vanity import paths can also diverge from the
        # served artifact. This is a warning, not an attribution.
        return True, (
            f"The root go.mod declares module '{declaration}' but the scanned "
            f"module identity is '{requested}'."
        )
