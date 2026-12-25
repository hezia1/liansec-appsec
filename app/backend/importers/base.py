"""Base class for external report parsers."""

from abc import ABC, abstractmethod


class ReportParser(ABC):
    @property
    @abstractmethod
    def source_name(self) -> str:
        ...

    @abstractmethod
    def parse(self, raw_data: str | dict) -> list[dict]:
        ...

    @abstractmethod
    def detect(self, raw_data: str | dict) -> bool:
        ...


def detect_and_parse(raw_data: str | dict) -> tuple[str, list[dict]]:
    """Auto-detect format and parse. Returns (source_name, findings)."""
    from backend.importers.jfrog_xray import JFrogXrayParser
    from backend.importers.generic_json import GenericJSONParser

    parsers = [JFrogXrayParser(), GenericJSONParser()]
    for parser in parsers:
        if parser.detect(raw_data):
            return parser.source_name, parser.parse(raw_data)
    return "unknown", []
