import pytest

from guarddog.analyzer.metadata.go import GoTyposquatDetector
from guarddog.analyzer.metadata.npm import NPMTyposquatDetector
from guarddog.analyzer.metadata.pypi import PypiTyposquatDetector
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
        ("python-mysql", "mysql-python"),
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

    def test_lookup_matches_bruteforce_for_high_hyphen_and_confused_forms(self):
        """
        Ensure indexed and component-bucketed lookups match exact brute-force
        semantics, including 4+ component hyphenated packages and post-init updates.
        """
        detector = PypiTyposquatDetector()
        detector.popular_packages = {
            "requests",
            "python-dateutil",
            "a-b-c-d",
            "a-b--c",
            "-a-b-c-",
            "alpha-beta-gamma-delta-epsilon",
        }

        def brute_force(name: str) -> set[str]:
            if name in detector.popular_packages:
                return set()
            matched = set()
            for popular in detector.popular_packages:
                if detector._is_length_one_edit_away(name, popular):
                    matched.add(popular)
                for form in detector._get_confused_forms(popular) + detector._generate_permutations(popular):
                    if detector._is_length_one_edit_away(name, form):
                        matched.add(popular)
            return matched

        probe_names = [
            "",
            "requests",
            "reqeusts",
            "request",
            "requestss",
            "py-dateutil",
            "dateutil",
            "d-c-b-a",
            "d-c-b-x",
            "dc-b-a",
            "d-c-ba",
            "d-c-b-a-extra",
            "c-a-b",
            "-c-a-b",
            "c-b-a-",
            "c-b-a",
            "b--c-a-",
            "-a--b-",
            "epsilon-delta-gamma-beta-alpha",
            "epsilon-delta-gamma-beta-alph",
            "epsilon-delta-gamm-beta-alpha",
            "epsilon-delta-gammabeta-alpha",
            "epsilon-delta-gamma_beta-alpha",
            "epsilon-delta-gamma-bet-aalpha",
            "completely-unrelated-pkg",
        ]
        for name in probe_names:
            assert set(detector.get_typosquatted_package(name)) == brute_force(name), name

    def test_lookup_empty_popular_packages_safe(self):
        detector = PypiTyposquatDetector()
        detector.popular_packages = set()
        assert detector.get_typosquatted_package("requests") == []
        assert detector.get_typosquatted_package("") == []
