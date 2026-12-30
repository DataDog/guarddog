"""Offline test-environment setup for the source-code rule tests.

Analyzer construction builds metadata detectors, whose popularity caches
refresh over the network when stale. This conftest runs before any test module
in the directory is imported, so it installs a freshened, writable cache copy
and rebinds the already-imported module-level constants before a detector can
be constructed.

Both steps are needed: `GUARDDOG_TOP_PACKAGES_CACHE_LOCATION` only affects
modules imported afterwards, and `guarddog.utils.config` /
`guarddog.analyzer.metadata.typosquatting` bind the path at import time.
"""

import json
import os
import shutil
import tempfile
import time
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[3]
_RESOURCES_DIR = _REPO_ROOT / "guarddog" / "analyzer" / "metadata" / "resources"

_CACHE = Path(tempfile.mkdtemp(prefix="guarddog_test_cache_"))
for _f in _RESOURCES_DIR.glob("top_*.json"):
    _payload = json.loads(_f.read_text())
    _payload["downloaded_timestamp"] = int(time.time())
    (_CACHE / _f.name).write_text(json.dumps(_payload))

os.environ["GUARDDOG_TOP_PACKAGES_CACHE_LOCATION"] = str(_CACHE)


def _rebind_already_imported_modules() -> None:
    """Point the cache constants at the local copy if guarddog is already loaded.

    A full-suite run may import guarddog (and bind these constants) before this
    conftest executes; the environment variable alone would then have no effect.
    """
    import sys

    for mod_name in (
        "guarddog.utils.config",
        "guarddog.analyzer.metadata.typosquatting",
    ):
        mod = sys.modules.get(mod_name)
        if mod is not None and hasattr(mod, "TOP_PACKAGES_CACHE_LOCATION"):
            mod.TOP_PACKAGES_CACHE_LOCATION = str(_CACHE)


# A non-root conftest is imported during collection of this directory, which
# precedes the import of its test modules, so binding here covers them.
_rebind_already_imported_modules()


def pytest_runtest_setup(item):  # noqa: ARG001 - pytest hook signature
    # Cheap idempotent re-assert: another test module may import guarddog after
    # this conftest ran.
    _rebind_already_imported_modules()


def pytest_sessionfinish(session, exitstatus):  # noqa: ARG001 - pytest hook signature
    shutil.rmtree(_CACHE, ignore_errors=True)
