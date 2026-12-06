"""YARA compilation and matching."""
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

import yara

from . import config


@dataclass
class ScanResult:
    path: Path
    matched_rules: list[str]
    error: Optional[str] = None

    @property
    def is_threat(self) -> bool:
        return bool(self.matched_rules) and self.error is None


class RulesEngine:
    def __init__(self, rules_folder: Path = config.RULES_FOLDER):
        self.rules_folder = Path(rules_folder)
        self._rules: Optional[yara.Rules] = None
        self.load_error: Optional[str] = None

    def compile(self) -> bool:
        self.load_error = None
        self._rules = None

        if not self.rules_folder.exists():
            self.load_error = f"Rules folder not found: {self.rules_folder}"
            return False

        files = {
            p.name: str(p)
            for p in self.rules_folder.iterdir()
            if p.suffix.lower() in (".yar", ".yara")
        }
        if not files:
            self.load_error = "No .yar or .yara files in the rules folder."
            return False

        try:
            self._rules = yara.compile(filepaths=files)
            return True
        except yara.SyntaxError as exc:
            self.load_error = f"Rule syntax error: {exc}"
            return False
        except yara.Error as exc:
            self.load_error = f"Could not compile rules: {exc}"
            return False

    @property
    def ready(self) -> bool:
        return self._rules is not None

    def scan(self, path: Path) -> ScanResult:
        path = Path(path)

        if not self.ready:
            return ScanResult(path, [], "Rules are not loaded.")

        try:
            if path.stat().st_size > config.MAX_FILE_BYTES:
                return ScanResult(path, [], "File too large to scan.")
        except OSError as exc:
            return ScanResult(path, [], f"Cannot read file: {exc}")

        try:
            hits = self._rules.match(str(path))
            return ScanResult(path, [h.rule for h in hits])
        except yara.Error as exc:
            return ScanResult(path, [], f"Scan error: {exc}")