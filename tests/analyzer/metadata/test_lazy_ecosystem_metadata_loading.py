"""Regression tests for cross-ecosystem metadata detector loading (issue #961)."""

import subprocess
import sys
import textwrap

from guarddog.ecosystems import ECOSYSTEM


def _evict_metadata_submodules() -> None:
    for name in list(sys.modules):
        if name == "guarddog.analyzer.metadata" or name.startswith(
            "guarddog.analyzer.metadata."
        ):
            del sys.modules[name]


class TestLazyEcosystemMetadataLoading:
    def test_npm_metadata_loading_does_not_import_rubygems(self) -> None:
        """
        Loading NPM metadata detectors must not import RubyGems (or other
        ecosystems) rule modules, which instantiate typosquat detectors and can
        refresh unrelated top-package lists from the network.
        """
        _evict_metadata_submodules()

        from guarddog.analyzer.metadata import get_metadata_detectors

        assert "guarddog.analyzer.metadata.rubygems" not in sys.modules
        assert "guarddog.analyzer.metadata.pypi" not in sys.modules
        assert "guarddog.analyzer.metadata.go" not in sys.modules

        detectors = get_metadata_detectors(ECOSYSTEM.NPM)

        assert detectors
        assert "guarddog.analyzer.metadata.npm" in sys.modules
        assert "guarddog.analyzer.metadata.rubygems" not in sys.modules

    def test_npm_metadata_loading_does_not_refresh_rubygems_top_packages(self) -> None:
        """
        With an expired cache, NPM metadata loading must not refresh RubyGems
        top packages (mocked network calls).

        Runs in a subprocess so guarddog is imported only after mocks are
        installed (guarddog's package __init__ imports the analyzer at load time).
        """
        script = textwrap.dedent(
            """
            import os
            import tempfile
            from unittest.mock import MagicMock, patch

            os.environ["GUARDDOG_TOP_PACKAGES_CACHE_LOCATION"] = tempfile.mkdtemp()

            network_urls = []

            def mock_get(url, *args, **kwargs):
                network_urls.append(str(url))
                response = MagicMock()
                response.raise_for_status = MagicMock()
                response.json.return_value = ["placeholder-package"]
                return response

            with patch("requests.get", side_effect=mock_get):
                from guarddog.analyzer.metadata import get_metadata_detectors
                from guarddog.ecosystems import ECOSYSTEM

                get_metadata_detectors(ECOSYSTEM.NPM)

            rubygems_refresh_urls = [u for u in network_urls if "rubygems" in u]
            if rubygems_refresh_urls:
                raise SystemExit(f"unexpected rubygems refresh: {rubygems_refresh_urls}")
            """
        )
        result = subprocess.run(
            [sys.executable, "-c", script],
            capture_output=True,
            text=True,
            cwd=str(
                __import__("pathlib").Path(__file__).resolve().parents[3],
            ),
        )
        assert result.returncode == 0, (
            f"subprocess failed (code={result.returncode})\n"
            f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}"
        )
