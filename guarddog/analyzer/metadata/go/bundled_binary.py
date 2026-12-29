from typing import Optional

from guarddog.analyzer.metadata.bundled_binary import BundledBinary


class GoBundledBinary(BundledBinary):
    """Binary-presence warning for Go modules.

    A bundled native binary in a module zip is a warning, not proof of a
    reachable execute chain: legitimate modules ship drivers, plugins and
    migrations they are named for; whether the binary is actually executed is
    judged by the source-code rules.
    """

    def detect(
        self,
        package_info,
        path: Optional[str] = None,
        name: Optional[str] = None,
        version: Optional[str] = None,
    ) -> tuple[bool, str]:
        return super().detect(package_info, path, name, version)
