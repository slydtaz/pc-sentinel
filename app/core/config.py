"""Configuracao persistente + segredos com DPAPI."""
from __future__ import annotations

import base64
import ctypes
import json
import os
from ctypes import wintypes
from pathlib import Path

from . import paths

DEFAULTS = {
    "schema": 1,
    "tron_path": None,
    "hydra_games_dirs": [],
    "vt_daily_budget": 450,
    "vt_scan_cap": 250,
    "vt_allow_upload": False,
    "vt_include_all_files": False,
    "auto_remediate_games": False,
    "first_run": True,
    "tron_profile": "padrão",
    "auto_elevate": True,
}


class _DATA_BLOB(ctypes.Structure):
    _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]


def _blob(data: bytes):
    buf = ctypes.create_string_buffer(data, len(data))
    blob = _DATA_BLOB(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
    return blob, buf


def _crypt32():
    crypt32 = ctypes.windll.crypt32
    crypt32.CryptProtectData.argtypes = [
        ctypes.POINTER(_DATA_BLOB), wintypes.LPCWSTR, ctypes.c_void_p, ctypes.c_void_p,
        ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(_DATA_BLOB),
    ]
    crypt32.CryptProtectData.restype = wintypes.BOOL
    crypt32.CryptUnprotectData.argtypes = [
        ctypes.POINTER(_DATA_BLOB), ctypes.POINTER(wintypes.LPWSTR), ctypes.c_void_p, ctypes.c_void_p,
        ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(_DATA_BLOB),
    ]
    crypt32.CryptUnprotectData.restype = wintypes.BOOL
    return crypt32


def _local_free(ptr) -> None:
    k32 = ctypes.windll.kernel32
    k32.LocalFree.argtypes = [ctypes.c_void_p]
    k32.LocalFree.restype = ctypes.c_void_p
    k32.LocalFree(ctypes.cast(ptr, ctypes.c_void_p))


def dpapi_protect(text: str) -> str:
    if os.name != "nt":
        raise OSError("DPAPI disponivel apenas no Windows")
    blob, _keep = _blob(text.encode("utf-8"))
    out = _DATA_BLOB()
    ok = _crypt32().CryptProtectData(ctypes.byref(blob), "PCSentinel", None, None, None, 0x01, ctypes.byref(out))
    if not ok:
        raise OSError(f"CryptProtectData falhou (erro {ctypes.GetLastError()})")
    try:
        raw = ctypes.string_at(out.pbData, out.cbData)
    finally:
        _local_free(out.pbData)
    return "dpapi:" + base64.b64encode(raw).decode("ascii")


def dpapi_unprotect(token: str) -> str:
    if not token:
        return ""
    if not token.startswith("dpapi:"):
        return ""
    if os.name != "nt":
        raise OSError("DPAPI disponivel apenas no Windows")
    raw = base64.b64decode(token[6:])
    blob, _keep = _blob(raw)
    out = _DATA_BLOB()
    ok = _crypt32().CryptUnprotectData(ctypes.byref(blob), None, None, None, None, 0x01, ctypes.byref(out))
    if not ok:
        raise OSError(f"CryptUnprotectData falhou (erro {ctypes.GetLastError()})")
    try:
        data = ctypes.string_at(out.pbData, out.cbData)
    finally:
        _local_free(out.pbData)
    return data.decode("utf-8", errors="replace")


def mask_secret(s: str) -> str:
    if not s:
        return ""
    if len(s) <= 8:
        return "*" * len(s)
    return s[:4] + "…" + s[-4:]


class Config:
    def __init__(self, data: dict | None = None, path: Path | None = None):
        self.data = dict(DEFAULTS)
        if data:
            self.data.update(data)
        self.path = Path(path) if path else paths.CONFIG_PATH

    @classmethod
    def load(cls, path: Path | None = None) -> "Config":
        p = Path(path) if path else paths.CONFIG_PATH
        data = {}
        if p.exists():
            try:
                data = json.loads(p.read_text(encoding="utf-8"))
            except (json.JSONDecodeError, OSError):
                data = {}
        return cls(data, p)

    def save(self, path: Path | None = None) -> None:
        target = Path(path) if path else self.path
        target.parent.mkdir(parents=True, exist_ok=True)
        tmp = target.with_suffix(target.suffix + ".tmp")
        tmp.write_text(json.dumps(self.data, ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(tmp, target)

    def get(self, key: str, default=None):
        if key in self.data and self.data[key] is not None:
            return self.data[key]
        if key in DEFAULTS:
            return DEFAULTS[key]
        return default

    def set(self, key: str, value) -> None:
        self.data[key] = value

    def set_many(self, values: dict) -> None:
        self.data.update(values)

    def set_secret(self, name: str, value: str) -> None:
        secrets = self.data.setdefault("secrets", {})
        if not value:
            secrets.pop(name, None)
            return
        secrets[name] = dpapi_protect(value)

    def get_secret(self, name: str) -> str:
        token = (self.data.get("secrets") or {}).get(name, "")
        if not token:
            return ""
        try:
            return dpapi_unprotect(token)
        except OSError:
            return ""
