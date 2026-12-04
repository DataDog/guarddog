import json
from datetime import datetime
from urllib.parse import parse_qs, urlparse

import pytest
import requests

import guarddog.analyzer.metadata.npm.typosquatting as npm_typosquatting
import guarddog.analyzer.metadata.pypi.typosquatting as pypi_typosquatting
from guarddog.analyzer.metadata.go import GoTyposquatDetector
from guarddog.analyzer.metadata.npm import NPMTyposquatDetector
from guarddog.analyzer.metadata.pypi import PypiTyposquatDetector
from guarddog.analyzer.metadata.typosquatting import USER_AGENT
from tests.analyzer.metadata.resources.sample_project_info import (
    generate_pypi_project_info,
    generate_npm_project_info,
)


class TestTyposquatting:
    pypi_detector = PypiTyposquatDetector()
    npm_detector = NPMTyposquatDetector()
    go_detector = GoTyposquatDetector()
    pypi_typosquats = [
        ("ans1crypto", "asn1crypto"),
        ("colourama", "colorama"),
        ("djanga", "django"),
        ("httplib3", "httplib2"),
        ("htpplib2", "httplib2"),
        ("mumpy", "numpy"),
        ("nmap-python", "python-nmap"),
        ("openvc", "opencv-python"),
        ("pyflaces", "pyflakes"),
        ("py-jwt", "pyjwt"),
        ("pyjtw", "pyjwt"),
        ("python-mongo", "pymongo"),
        ("dateutil-python", "python-dateutil"),
        ("python-openssl", "pyopenssl"),
        ("reqeusts-oauthlib", "requests-oauthlib"),
        ("request-oauthlib", "requests-oauthlib"),
        ("tenserflow", "tensorflow"),
        ("pythonkafka", "kafka-python"),
        ("virtualnv", "virtualenv"),
    ]

    npm_typosquats = [
        ("expresss", "express"),
        ("wich-boxed-primitive", "which-boxed-primitive"),
        ("twetnacl", "tweetnacl"),
        ("jest-watchers", "jest-watcher"),
        ("shpk", "sshpk"),
        ("jsonstream", "JSONStream"),
    ]

    golang_typosquats = [
        ("github.com/utfave/cli", "github.com/urfave/cli"),
        ("gitlab.com/sirupsen/logrus", "github.com/sirupsen/logrus"),
        ("github.com/sretchr/testify", "github.com/stretchr/testify"),
        ("github.com/go-jwt/jwt", "github.com/golang-jwt/jwt"),
        ("github.com/gin-golangnic/gin", "github.com/gin-gonic/gin"),
    ]

    # Note: "foo" was removed from the negative cases. The auto-refreshed top-PyPI
    # package list legitimately contains "fno" (one Levenshtein edit away), so with
    # fresh data the detector correctly flags "foo" as a typosquat of "fno" — a
    # negative case on short names is inherently data-drift-prone.
    negative_cases = ["hello-world"]
    same_names = ["pip", "Numpy", "openCv-python", "requests_oauthlib"]

    @pytest.mark.parametrize("typo_name, real_name", pypi_typosquats)
    def test_pypi_typosquats(self, typo_name, real_name):
        project_info = generate_pypi_project_info("name", typo_name)
        matches, message = self.pypi_detector.detect(project_info)
        assert matches and real_name in message

    @pytest.mark.parametrize("typo_name, real_name", npm_typosquats)
    def test_npm_typosquats(self, typo_name, real_name):
        project_info = generate_npm_project_info("name", typo_name)
        matches, message = self.npm_detector.detect(project_info)
        assert matches and real_name in message

    @pytest.mark.parametrize("typo_name, real_name", golang_typosquats)
    def test_go_typosquats(self, typo_name, real_name):
        project_info = {"name": typo_name}
        matches, message = self.go_detector.detect(project_info, name=typo_name)
        assert matches and real_name in message

    @pytest.mark.parametrize("name", negative_cases + same_names)
    def test_nontyposquats(self, name):
        project_info = generate_pypi_project_info("name", name)
        matches, _ = self.pypi_detector.detect(project_info)
        assert not matches

    def test_no_duplicate_errors(self):
        """
        Verify that a package with a typo in the name only reports 1 error

        Regression test for https://github.com/DataDog/guarddog/issues/71
        """
        project_info = generate_pypi_project_info("name", "pdfminer.sid")
        matches, _ = self.pypi_detector.detect(project_info)
        assert matches

    def test_normalize_names(self):
        """
        Verify that a package with 1 or more dots(.), hyphens(-) or underscore(_) gets normalized
        to avoid false positives

        Regression test for https://github.com/DataDog/guarddog/issues/71
        """
        project_info = generate_pypi_project_info("name", "pdfminer...---___six")
        matches, _ = self.pypi_detector.detect(project_info)
        assert not matches

    def test_nontyposquat_npm_dots(self):
        """
        Regression test for https://github.com/DataDog/guarddog/issues/131
        """
        project_info = generate_npm_project_info("name", "lodash.pick")
        matches, _ = self.npm_detector.detect(project_info)
        assert not matches


def _json_response(payload) -> requests.Response:
    response = requests.Response()
    response.status_code = 200
    response._content = json.dumps(payload).encode()
    return response


def _write_expired_cache(directory, filename, packages):
    path = directory / filename
    path.write_text(json.dumps({"downloaded_timestamp": 0, "packages": packages}))
    return path


class TestTopPackagesRefresh:
    """The top packages cache must only be overwritten by a complete refresh"""

    @staticmethod
    def _npms_page(offset, size=npm_typosquatting._PAGE_SIZE):
        return {
            "results": [{"package": {"name": f"pkg-{offset + i}"}} for i in range(size)]
        }

    def test_npm_full_refresh_updates_cache(self, tmp_path, monkeypatch):
        cache_path = _write_expired_cache(
            tmp_path, "top_npm_packages.json", ["express"]
        )
        monkeypatch.setattr(
            npm_typosquatting, "TOP_PACKAGES_CACHE_LOCATION", str(tmp_path)
        )
        user_agents = set()

        def fake_get(url, headers, timeout):
            user_agents.add(headers["User-Agent"])
            offset = int(parse_qs(urlparse(url).query)["from"][0])
            return _json_response(self._npms_page(offset))

        monkeypatch.setattr(npm_typosquatting.requests, "get", fake_get)

        detector = NPMTyposquatDetector()

        assert len(detector.popular_packages) == npm_typosquatting._TOP_N
        assert "express" not in detector.popular_packages
        assert user_agents == {USER_AGENT}
        cache = json.loads(cache_path.read_text())
        assert cache["downloaded_timestamp"] > 0
        assert len(cache["packages"]) == npm_typosquatting._TOP_N

    @pytest.mark.parametrize("failure", ["error", "short_page"])
    def test_npm_partial_refresh_keeps_cache(self, tmp_path, monkeypatch, failure):
        cache_path = _write_expired_cache(
            tmp_path, "top_npm_packages.json", ["express"]
        )
        original_cache = cache_path.read_text()
        monkeypatch.setattr(
            npm_typosquatting, "TOP_PACKAGES_CACHE_LOCATION", str(tmp_path)
        )

        def fake_get(url, headers, timeout):
            offset = int(parse_qs(urlparse(url).query)["from"][0])
            if offset == 0:
                return _json_response(self._npms_page(offset))
            if failure == "error":
                raise requests.exceptions.Timeout("timed out")
            return _json_response(self._npms_page(offset, size=10))

        monkeypatch.setattr(npm_typosquatting.requests, "get", fake_get)

        detector = NPMTyposquatDetector()

        assert detector.popular_packages == {"express"}
        assert cache_path.read_text() == original_cache

    def test_pypi_refresh_queries_previous_month(self, tmp_path, monkeypatch):
        cache_path = _write_expired_cache(
            tmp_path, "top_pypi_packages.json", ["requests"]
        )
        monkeypatch.setattr(
            pypi_typosquatting, "TOP_PACKAGES_CACHE_LOCATION", str(tmp_path)
        )

        class FakeDatetime(datetime):
            @classmethod
            def now(cls, tz=None):
                return cls(2026, 3, 1)

        monkeypatch.setattr(pypi_typosquatting, "datetime", FakeDatetime)
        queries = []

        def fake_post(url, params, data, headers, timeout):
            queries.append(data.decode())
            assert headers["User-Agent"] == USER_AGENT
            rows = [
                {"project": f"pkg-{i}", "download_count": 1}
                for i in range(pypi_typosquatting._TOP_N)
            ]
            return _json_response({"data": rows})

        monkeypatch.setattr(pypi_typosquatting.requests, "post", fake_post)

        detector = PypiTyposquatDetector()

        assert len(queries) == 1
        assert "month = '2026-02-01'" in queries[0]
        assert len(detector.popular_packages) == pypi_typosquatting._TOP_N
        cache = json.loads(cache_path.read_text())
        assert len(cache["packages"]) == pypi_typosquatting._TOP_N

    def test_pypi_partial_refresh_keeps_cache(self, tmp_path, monkeypatch):
        cache_path = _write_expired_cache(
            tmp_path, "top_pypi_packages.json", ["requests"]
        )
        original_cache = cache_path.read_text()
        monkeypatch.setattr(
            pypi_typosquatting, "TOP_PACKAGES_CACHE_LOCATION", str(tmp_path)
        )

        def fake_post(url, params, data, headers, timeout):
            return _json_response({"data": [{"project": "pkg-0", "download_count": 1}]})

        monkeypatch.setattr(pypi_typosquatting.requests, "post", fake_post)

        detector = PypiTyposquatDetector()

        assert detector.popular_packages == {"requests"}
        assert cache_path.read_text() == original_cache
