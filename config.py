"""Central configuration for Krat."""
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
RULES_FOLDER = PROJECT_ROOT / "rules"
QUARANTINE_FOLDER = PROJECT_ROOT / "quarantine"
LOG_FOLDER = PROJECT_ROOT / "logs"

DEFAULT_WATCH_FOLDER = Path.home() / "Downloads"

SCAN_RECURSIVE = True
SCAN_ON_MODIFIED = True
SETTLE_SECONDS = 0.4
MAX_FILE_BYTES = 50 * 1024 * 1024

FONT_FAMILY = "Consolas"
THEME_MODE = "Dark"

COLOR_OK = "#2a9d6e"
COLOR_OK_HOVER = "#1f7a55"
COLOR_DANGER = "#c0392b"
COLOR_DANGER_HOVER = "#922b21"
COLOR_THREAT = "#ff5555"
COLOR_MUTED = "gray70"