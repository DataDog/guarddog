from typing import Type

from guarddog.analyzer.metadata import Detector
from guarddog.analyzer.metadata.go.bundled_binary import GoBundledBinary
from guarddog.analyzer.metadata.go.module_path_mismatch import GoModulePathMismatch
from guarddog.analyzer.metadata.go.typosquatting import GoTyposquatDetector

GO_METADATA_RULES = {}

classes: list[Type[Detector]] = [
    GoTyposquatDetector,
    GoBundledBinary,
    GoModulePathMismatch,
]

for detectorClass in classes:
    detectorInstance = detectorClass()  # type: ignore
    GO_METADATA_RULES[detectorInstance.get_name()] = detectorInstance
