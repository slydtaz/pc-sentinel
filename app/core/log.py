"""Logging e redacao de segredos."""
import logging
import re
from logging.handlers import RotatingFileHandler

from . import paths

_KEY_RE = re.compile(r"(?i)(apikey|api_key|x-apikey|authorization)(\s*[=:]\s*)[A-Za-z0-9_\-\.]{8,}")
_HEX64_RE = re.compile(r"\b[0-9a-fA-F]{64}\b")


def redact(text: str) -> str:
    """Remove chaves de API e hashes de 64 hex de qualquer texto antes de logar/exibir."""
    if not text:
        return text
    text = _KEY_RE.sub(r"\1\2[REDACTED]", str(text))
    text = _HEX64_RE.sub("[REDACTED]", text)
    return text


def setup_logging(level: int = logging.INFO) -> logging.Logger:
    paths.ensure_dirs()
    logger = logging.getLogger("sentinel")
    if logger.handlers:
        return logger
    fh = RotatingFileHandler(paths.LOGS_DIR / "sentinel.log", maxBytes=1_000_000, backupCount=3, encoding="utf-8")
    fh.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
    logger.addHandler(fh)
    logger.setLevel(level)
    logger.propagate = False
    return logger
