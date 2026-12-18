"""Journal de backups e reversao de alteracoes."""
from __future__ import annotations

import json
import re
import shutil
import subprocess
import time
from datetime import datetime
from pathlib import Path

from . import paths

_REG_KIND = {"REG_SZ": "REG_SZ", "REG_DWORD": "REG_DWORD", "REG_EXPAND_SZ": "REG_EXPAND_SZ", "REG_BINARY": "REG_BINARY"}


def _slug(s: str) -> str:
    s = re.sub(r"[^A-Za-z0-9_.-]+", "-", str(s)).strip("-")
    return s[:40] or "tweak"


def _base(base_dir) -> Path:
    b = Path(base_dir) if base_dir else paths.BACKUPS_DIR
    b.mkdir(parents=True, exist_ok=True)
    return b


def _dir_of(receipt_id: str, base_dir=None) -> Path:
    return _base(base_dir) / receipt_id


def _load(receipt_id: str, base_dir=None) -> dict:
    p = _dir_of(receipt_id, base_dir) / "journal.json"
    return json.loads(p.read_text(encoding="utf-8"))


def _save(receipt_id: str, journal: dict, base_dir=None) -> None:
    p = _dir_of(receipt_id, base_dir) / "journal.json"
    p.write_text(json.dumps(journal, ensure_ascii=False, indent=2), encoding="utf-8")


def journal_begin(tweak_id: str, title: str, base_dir=None) -> str:
    base = _base(base_dir)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    rid = f"{stamp}-{_slug(tweak_id)}"
    n = 1
    while (base / rid).exists():
        n += 1
        rid = f"{stamp}-{_slug(tweak_id)}-{n}"
    (base / rid).mkdir(parents=True)
    journal = {
        "id": rid, "tweak_id": tweak_id, "title": title,
        "created_at": datetime.now().isoformat(timespec="seconds"),
        "status": "pending", "actions": [], "reg_seq": 0,
    }
    _save(rid, journal, base_dir)
    return rid


def journal_record(receipt_id: str, action: dict, base_dir=None) -> None:
    j = _load(receipt_id, base_dir)
    j["actions"].append(action)
    _save(receipt_id, j, base_dir)


def journal_finish(receipt_id: str, status: str = "applied", base_dir=None) -> None:
    j = _load(receipt_id, base_dir)
    j["status"] = status
    j["finished_at"] = datetime.now().isoformat(timespec="seconds")
    _save(receipt_id, j, base_dir)


def export_reg(receipt_id: str, key_path: str, base_dir=None) -> Path:
    """Exporta uma chave do registro para dentro do recibo. Retorna o caminho do .reg."""
    j = _load(receipt_id, base_dir)
    seq = int(j.get("reg_seq", 0)) + 1
    j["reg_seq"] = seq
    _save(receipt_id, j, base_dir)
    out = _dir_of(receipt_id, base_dir) / f"reg_{seq:02d}.reg"
    r = subprocess.run(["reg", "export", key_path, str(out), "/y"], capture_output=True, text=True)
    if r.returncode != 0 or not out.exists():
        raise RuntimeError(f"Falha ao exportar {key_path}: {(r.stderr or r.stdout).strip()}")
    return out


def list_receipts(base_dir=None) -> list[dict]:
    base = _base(base_dir)
    out = []
    for d in base.iterdir():
        jp = d / "journal.json"
        if d.is_dir() and jp.exists():
            try:
                out.append(json.loads(jp.read_text(encoding="utf-8")))
            except (OSError, json.JSONDecodeError):
                continue
    out.sort(key=lambda j: (j.get("created_at", ""), j.get("id", "")), reverse=True)
    return out


def _run(args: list[str]) -> tuple[bool, str]:
    try:
        r = subprocess.run(args, capture_output=True, text=True, timeout=60)
        return r.returncode == 0, (r.stdout or "") + (r.stderr or "")
    except Exception as e:  # noqa: BLE001
        return False, str(e)


def _undo_action(rid: str, action: dict, base_dir=None) -> tuple[bool, str]:
    t = action.get("type")
    if t == "reg_restore":
        f = _dir_of(rid, base_dir) / action["file"]
        if not f.exists():
            return False, f"arquivo de backup ausente: {f}"
        return _run(["reg", "import", str(f)])
    if t == "reg_set":
        if action.get("exists") is False:
            return _run(["reg", "delete", action["key"], "/v", action["name"], "/f"])
        kind = _REG_KIND.get(action.get("kind", "REG_SZ"), "REG_SZ")
        return _run(["reg", "add", action["key"], "/v", action["name"], "/t", kind, "/d", str(action.get("value", "")), "/f"])
    if t == "reg_delete":
        if not action.get("exists", True):
            return True, "nao existia antes"
        kind = _REG_KIND.get(action.get("kind", "REG_SZ"), "REG_SZ")
        return _run(["reg", "add", action["key"], "/v", action["name"], "/t", kind, "/d", str(action.get("value", "")), "/f"])
    if t == "reg_key_delete":
        return _run(["reg", "delete", action["key"], "/f"])
    if t == "reg_remove_value":
        # undo de criar um valor novo: remove o valor
        return _run(["reg", "delete", action["key"], "/v", action["name"], "/f"])
    if t == "service_start":
        prev = action.get("prev", "demand")
        return _run(["sc", "config", action["service"], "start=", prev])
    if t == "file_restore":
        src = _dir_of(rid, base_dir) / action["backup"]
        if not src.exists():
            return False, f"backup ausente: {src}"
        dst = Path(action["path"])
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
        return True, "arquivo restaurado"
    if t == "cmd":
        args = action.get("args") or []
        if not args:
            return False, "acao cmd sem args"
        return _run([str(a) for a in args])
    return False, f"tipo de acao desconhecido: {t}"


def revert(receipt_id: str, base_dir=None) -> tuple[bool, str]:
    j = _load(receipt_id, base_dir)
    if j.get("status") == "reverted":
        return True, "ja revertido"
    errors = []
    for action in reversed(j.get("actions", [])):
        ok, msg = _undo_action(receipt_id, action, base_dir)
        if not ok:
            errors.append(msg.strip()[:200])
    if errors:
        j["status"] = "revert_falhou"
        j["revert_errors"] = errors
        _save(receipt_id, j, base_dir)
        return False, "; ".join(errors)
    j["status"] = "reverted"
    j["reverted_at"] = datetime.now().isoformat(timespec="seconds")
    _save(receipt_id, j, base_dir)
    return True, "Revertido com sucesso"


def revert_all(base_dir=None) -> list[tuple[str, bool, str]]:
    out = []
    for j in list_receipts(base_dir):
        if j.get("status") == "applied":
            ok, msg = revert(j["id"], base_dir)
            out.append((j["id"], ok, msg))
    return out


def backup_file(receipt_id: str, path: str | Path, base_dir=None) -> str:
    """Copia um arquivo para dentro do recibo e retorna o nome relativo do backup."""
    p = Path(path)
    j = _load(receipt_id, base_dir)
    seq = int(j.get("file_seq", 0)) + 1
    j["file_seq"] = seq
    _save(receipt_id, j, base_dir)
    name = f"file_{seq:02d}_{p.name}"
    shutil.copy2(p, _dir_of(receipt_id, base_dir) / name)
    return name


def make_receipt_id(tweak_id: str, base_dir=None) -> str:
    return journal_begin(tweak_id, tweak_id, base_dir)
