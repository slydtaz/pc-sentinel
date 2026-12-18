"""Caminhos centrais do PC Sentinel."""
from pathlib import Path

APP_NAME = "PC Sentinel"
APP_VERSION = "1.0.0"

APP_ROOT = Path(__file__).resolve().parents[2]
DATA_DIR = APP_ROOT / "data"
CACHE_DIR = DATA_DIR / "cache"
BACKUPS_DIR = DATA_DIR / "backups"
REPORTS_DIR = DATA_DIR / "reports"
LOGS_DIR = DATA_DIR / "logs"
SCRIPTS_DIR = DATA_DIR / "scripts"
CONFIG_PATH = DATA_DIR / "config.json"
TRON_RUNS_PATH = DATA_DIR / "tron_runs.json"
VT_USAGE_PATH = DATA_DIR / "vt_usage.json"
UPDATES_LAST_PATH = DATA_DIR / "updates_last.json"
STATE_DB_PATH = DATA_DIR / "scans.db"


def ensure_dirs() -> None:
    for d in (DATA_DIR, CACHE_DIR, BACKUPS_DIR, REPORTS_DIR, LOGS_DIR, SCRIPTS_DIR):
        d.mkdir(parents=True, exist_ok=True)


def app_version() -> str:
    return APP_VERSION
