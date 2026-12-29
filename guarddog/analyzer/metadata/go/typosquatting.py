from typing import Optional

from guarddog.analyzer.metadata.typosquatting import TyposquatDetector


class GoTyposquatDetector(TyposquatDetector):
    """Detector for typosquatting attacks for go modules. Checks for distance one Levenshtein,
    one-off character swaps, permutations around hyphens, and substrings.

    Attributes:
        popular_packages (set): set of top 500 most popular Go packages,
          as determined by count of references across top starred repositories
    """

    def get_typosquatted_package(self, package_name: str) -> list[str]:
        """Go-local comparison: one-edit distance (swap, single
        substitution or insertion) plus the confused-form and hyphen-permutation
        transformations, and owner-suffix stripping.

        Why one edit and not two: both configurations were measured by
        leave-one-out over the same 100 popular modules. The shipped one-edit
        configuration flags 4/100 (hashicorp/hcl vs hcl2+hil, gopkg.in/yaml.v2
        vs v3, and the historical case-only Sirupsen/sirupsen logrus rename);
        the two-edit variant flags 15/100 (additionally golang.org/x/net vs
        x/text, gogo/protobuf vs golang/protobuf, ...). The signal that
        separates those benign siblings from a real 2-edit impersonation (owner
        age and importer asymmetry) is not available to
        a package scan, so a two-edit tolerance cannot be made precise here.

        Known recall gap: two-edit impersonations (e.g. a swapped and a dropped
        letter in the owner name) are not detected here; they must be caught
        behaviorally by the source-code rules. Owner-suffix stripping still
        recovers "owner-go/repo" variants at any edit distance, because the
        edit is a pure suffix insertion.

        Name-only similarity is a warning, not enrichment: a legitimate fork or
        rename can still fire. Precision has NOT been measured on a benign
        corpus of modules outside the popularity list.
        """
        if package_name in self.popular_packages:
            return []

        # Owner-suffix variants: impersonators append "-go"/"-golang" to a
        # well-known owner, which edit distance alone scores as several edits.
        variants = [package_name]
        for suffix in ("-go/", "-golang/"):
            stripped = package_name.replace(suffix, "/")
            if stripped != package_name:
                variants.append(stripped)

        typosquatted = set()
        for popular_package in self.popular_packages:
            for variant in variants:
                if self._is_length_one_edit_away(variant, popular_package):
                    typosquatted.add(popular_package)

            for name in self._get_confused_forms(
                popular_package
            ) + self._generate_permutations(popular_package):
                for variant in variants:
                    if self._is_length_one_edit_away(variant, name):
                        typosquatted.add(popular_package)

        return list(typosquatted)

    def _get_top_packages(self) -> set:
        """
        Gets the top Go packages from local cache.
        Uses the base class implementation without network refresh.
        """
        packages = self._get_top_packages_with_refresh(
            packages_filename="top_go_packages.json",
            popular_packages_url=None,  # No URL = no auto-refresh
        )

        if not packages:
            raise Exception(
                "Could not retrieve top Go packages from top_go_packages.json"
            )

        return packages

    def detect(
        self,
        package_info,
        path: Optional[str] = None,
        name: Optional[str] = None,
        version: Optional[str] = None,
    ) -> tuple[bool, Optional[str]]:
        """
        Uses a Go package's name to determine the
        package is attempting a typosquatting attack

        Args:
            name (str): The name of the package,
                also known as the import path

        Returns:
            Tuple[bool, Optional[str]]: True if package is typosquatted,
               along with a message indicating the similar package name.
               False if not typosquatted and None
        """
        if not name:
            # no module identity supplied: cannot assess (not a clean negative)
            return False, None

        similar_package_names = self.get_typosquatted_package(name)
        if len(similar_package_names) > 0:
            return True, TyposquatDetector.MESSAGE_TEMPLATE % ", ".join(
                similar_package_names
            )
        return False, None

    def _get_confused_forms(self, package_name) -> list:
        """
        Gets confused terms for Go packages
        Confused terms are:
            - golang to go swaps (or vice versa)
            - the removal of go/golang terms
            - gitlab.com to github.com swaps (or vice versa)

        Args:
            package_name (str): name of the package

        Returns:
            list: list of confused terms
        """

        confused_forms = []

        if package_name.startswith("github.com/"):
            replaced = package_name.replace("github.com/", "gitlab.com/", 1)
            confused_forms.append(replaced)
        elif package_name.startswith("gitlab.com/"):
            replaced = package_name.replace("gitlab.com/", "github.com/", 1)
            confused_forms.append(replaced)

        terms = package_name.split("-")

        # Detect swaps like golang-package -> go-package
        for i in range(len(terms)):
            confused_term = None

            if "golang" in terms[i]:
                confused_term = terms[i].replace("golang", "go")
            elif "go" in terms[i]:
                confused_term = terms[i].replace("go", "golang")
            else:
                continue

            # Get form when replacing or removing go/golang term
            replaced_form = terms[:i] + [confused_term] + terms[i + 1 :]
            removed_form = terms[:i] + terms[i + 1 :]

            for form in (replaced_form, removed_form):
                confused_forms.append("-".join(form))

        return confused_forms


if __name__ == "__main__":
    # update top_npm_packages.json
    GoTyposquatDetector()._get_top_packages()
