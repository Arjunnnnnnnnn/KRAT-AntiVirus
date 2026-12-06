"""Quarantine actions for detected files."""
import shutil
from datetime import datetime
from pathlib import Path

from . import config


def ensure_quarantine_folder() -> Path:
    config.QUARANTINE_FOLDER.mkdir(parents=True, exist_ok=True)
    return config.QUARANTINE_FOLDER


def quarantine_file(source: Path, rule_names: list[str]) -> Path:
    source = Path(source)
    folder = ensure_quarantine_folder()

    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    safe_name = f"{stamp}_{source.name}"
    destination = folder / safe_name

    counter = 1
    while destination.exists():
        destination = folder / f"{stamp}_{counter}_{source.name}"
        counter += 1

    shutil.move(str(source), str(destination))

    info = destination.with_suffix(destination.suffix + ".info")
    info.write_text(
        f"original_path: {source}\n"
        f"quarantined_at: {datetime.now().isoformat(timespec='seconds')}\n"
        f"matched_rules: {', '.join(rule_names)}\n",
        encoding="utf-8",
    )
    return destination