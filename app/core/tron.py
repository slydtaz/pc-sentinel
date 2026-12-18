"""Motor do TronScript: descoberta, parser de switches/settings, plano, overlay e execucao."""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from . import paths, proc

TOOL_HINTS = [
    ("kvrt", "Kaspersky Virus Removal Tool (KVRT)"),
    ("kaspersky", "Kaspersky Virus Removal Tool (KVRT)"),
    ("adwcleaner", "AdwCleaner"),
    ("malwarebytes", "Malwarebytes"),
    ("mbam", "Malwarebytes"),
    ("rkill", "Rkill"),
    ("dism", "DISM"),
    ("sfc", "SFC"),
    ("defrag", "Desfragmentação"),
    ("wsus", "WSUS Offline"),
    ("windows update", "Windows Update"),
    ("ccleaner", "CCleaner"),
    ("debloat", "Debloat"),
    ("telemetry", "Remoção de telemetria"),
    ("restore point", "Ponto de restauração"),
    ("chkdsk", "CHKDSK"),
]

_EXCLUDED_SWITCH_VARS = {"CONFIG_DUMP", "HELP"}


@dataclass
class TronOption:
    var: str
    switch: str | None
    default: str
    desc: str
    stage: str
    kind: str  # 'skip' | 'flag'
    is_skip: bool

    @property
    def label(self) -> str:
        return self.desc or self.var


@dataclass
class TronInfo:
    root: Path
    bat: Path
    version: str = "?"
    date: str = ""
    script_version: str = "?"
    settings_path: Path | None = None
    log_path: Path | None = None
    options: list[TronOption] = field(default_factory=list)
    stage_tools: dict[str, list[str]] = field(default_factory=dict)
    unmapped: list[str] = field(default_factory=list)

    def option(self, var: str) -> TronOption | None:
        for o in self.options:
            if o.var == var:
                return o
        return None


@dataclass
class PlanItem:
    text: str
    skipped: bool
    stage: str
    reason: str
    switch: str = ""


@dataclass
class RunHandle:
    pid: int
    log_path: Path
    started_at: str
    args: list[str]
    profile: str


def _read(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _expand_bat_path(value: str, info_root: Path) -> str:
    out = value.strip().strip('"')
    mapping = {
        "%SystemDrive%": os.environ.get("SystemDrive", "C:"),
        "%COMPUTERNAME%": os.environ.get("COMPUTERNAME", "PC"),
        "%USERPROFILE%": os.environ.get("USERPROFILE", ""),
    }
    for k, v in mapping.items():
        out = out.replace(k, v)
    out = re.sub(r"%[A-Za-z_]+%", "", out)
    return out


def _parse_settings(settings_text: str, tron_bat: str, stages_text: dict[str, str], tron_bat_text: str):
    desc_by_switch: dict[str, str] = {}
    desc_var: dict[str, tuple[str, str]] = {}
    for line in settings_text.splitlines():
        m = re.match(r"^::\s*([A-Z][A-Z0-9_]+)\s+\((-\w+)\)\s*=\s*(.+?)\s*$", line)
        if m:
            var, sw, desc = m.group(1), m.group(2).lower(), m.group(3)
            desc_by_switch[sw] = desc
            desc_var[var] = (sw, desc)

    defaults: dict[str, str] = {}
    for line in settings_text.splitlines():
        m = re.match(r"^\s*set\s+([A-Z][A-Z0-9_]+)=(.*?)\s*$", line, flags=re.I)
        if m:
            defaults[m.group(1).upper()] = m.group(2).strip()

    switch_var: dict[str, str] = {}
    for m in re.finditer(r"if\s+/i\s+%%i==(-\w+)\s+set\s+([A-Z][A-Z0-9_]+)=", tron_bat, flags=re.I):
        switch_var[m.group(1).lower()] = m.group(2).upper()
    var_switch: dict[str, str] = {}
    for sw, var in switch_var.items():
        var_switch.setdefault(var, sw)

    # estagio por variavel: primeiro nos arquivos de stage, depois no tron.bat com contexto de label
    stage_file_map: dict[str, str] = {}
    for stage_name in sorted(stages_text):
        text = stages_text[stage_name]
        for line in text.splitlines():
            stripped = line.lstrip()
            if stripped.lower().startswith("::") or stripped.lower().startswith("rem "):
                continue
            for m in re.finditer(r"\b([A-Z][A-Z0-9_]{2,})\b", line):
                name = m.group(1)
                if name.startswith("SKIP_") or name in ("PRESERVE_MALWAREBYTES", "PRESERVE_POWER_SCHEME", "PRESERVE_METRO_APPS"):
                    stage_file_map.setdefault(name, stage_name)

    stage_bat_map: dict[str, str] = {}
    current_label = ""
    for line in tron_bat_text.splitlines():
        stripped = line.strip()
        lm = re.match(r"^:(stage_\d+_[A-Za-z0-9_-]+)", stripped)
        if lm:
            current_label = lm.group(1)
            continue
        if stripped.startswith("::") or not current_label:
            continue
        for m in re.finditer(r"\b([A-Z][A-Z0-9_]{2,})\b", line):
            name = m.group(1)
            if name.startswith("SKIP_"):
                stage_bat_map.setdefault(name, current_label)

    options: list[TronOption] = []
    seen: set[str] = set()
    for var in list(defaults.keys()):
        if var in _EXCLUDED_SWITCH_VARS:
            continue
        sw = var_switch.get(var)
        if not sw:
            continue
        desc = desc_by_switch.get(sw) or desc_var.get(var, ("", ""))[1]
        is_skip = var.startswith("SKIP_")
        stage = stage_file_map.get(var) or stage_bat_map.get(var) or ""
        options.append(TronOption(var=var, switch=sw, default=defaults.get(var, "no"), desc=desc, stage=stage, kind="skip" if is_skip else "flag", is_skip=is_skip))
        seen.add(var)
    # variaveis que so existem no mapa de switches (ex.: UNICORN_POWER_MODE)
    for sw, var in switch_var.items():
        if var in seen or var in _EXCLUDED_SWITCH_VARS or var in defaults and var not in var_switch:
            continue
        if var in seen:
            continue
        desc = desc_by_switch.get(sw, "")
        is_skip = var.startswith("SKIP_")
        stage = stage_file_map.get(var) or stage_bat_map.get(var) or ""
        options.append(TronOption(var=var, switch=sw, default=defaults.get(var, "no"), desc=desc, stage=stage, kind="skip" if is_skip else "flag", is_skip=is_skip))
        seen.add(var)

    unmapped: list[str] = []
    for var, (sw, _desc) in desc_var.items():
        if var.startswith("SKIP_") and var not in seen and sw not in switch_var:
            unmapped.append(var)

    return options, unmapped


def _parse_stage_tools(root: Path) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    res = root / "resources"
    if not res.is_dir():
        return out
    for d in sorted(res.glob("stage_*")):
        if not d.is_dir():
            continue
        text = ""
        for f in d.glob("*.bat"):
            text += "\n" + _read(f)
        low = text.lower()
        tools: list[str] = []
        for key, label in TOOL_HINTS:
            if key in low and label not in tools:
                tools.append(label)
        out[d.name] = tools
    return out


def parse_tron(root: Path) -> TronInfo:
    root = Path(root).resolve()
    bat = root / "tron.bat"
    tron_bat_text = _read(bat)
    init_text = _read(root / "resources" / "functions" / "initialize_environment.bat")
    settings_path = root / "resources" / "functions" / "tron_settings.bat"
    settings_text = _read(settings_path)

    info = TronInfo(root=root, bat=bat, settings_path=settings_path if settings_path.exists() else None)

    m = re.search(r"^\s*set\s+TRON_VERSION=(.+?)\s*$", init_text, flags=re.M | re.I)
    if m:
        info.version = m.group(1).strip()
    else:
        m = re.search(r"^\s*set\s+TRON_VERSION=(.+?)\s*$", tron_bat_text, flags=re.M | re.I)
        if m:
            info.version = m.group(1).strip()
    m = re.search(r"^\s*set\s+TRON_DATE=(.+?)\s*$", init_text, flags=re.M | re.I)
    if m:
        info.date = m.group(1).strip()
    m = re.search(r"^\s*set\s+SCRIPT_VERSION=(.+?)\s*$", tron_bat_text, flags=re.M | re.I)
    if m:
        info.script_version = m.group(1).strip()

    logpath = None
    logfile = "tron.log"
    m = re.search(r"^\s*set\s+LOGPATH=(.+?)\s*$", settings_text, flags=re.M | re.I)
    if m:
        logpath = _expand_bat_path(m.group(1), root)
    m = re.search(r"^\s*set\s+LOGFILE=(.+?)\s*$", settings_text, flags=re.M | re.I)
    if m:
        logfile = m.group(1).strip().strip('"')
    if logpath:
        info.log_path = Path(logpath) / logfile

    stages_text: dict[str, str] = {}
    res = root / "resources"
    if res.is_dir():
        for d in sorted(res.glob("stage_*")):
            if d.is_dir():
                txt = ""
                for f in d.glob("*.bat"):
                    txt += "\n" + _read(f)
                stages_text[d.name] = txt

    info.options, info.unmapped = _parse_settings(settings_text, tron_bat_text, stages_text, tron_bat_text)
    info.stage_tools = _parse_stage_tools(root)
    return info


def discover(cfg=None) -> TronInfo | None:
    candidates: list[Path] = []
    if cfg is not None:
        try:
            configured = cfg.get("tron_path")
        except Exception:
            configured = None
        if configured:
            # caminho configurado manualmente manda: se nao vale, nao sai procurando em outro lugar
            p = Path(configured)
            p = p.parent if p.name.lower() == "tron.bat" else p
            if (p / "tron.bat").exists():
                return parse_tron(p)
            return None
    home = Path.home()
    candidates += [
        home / "Downloads" / "tron cleaner" / "tron",
        home / "Downloads" / "tron",
        home / "tron",
        Path("C:/Tools/tron"),
        paths.APP_ROOT / "tron",
    ]
    dl = home / "Downloads"
    if dl.is_dir():
        try:
            for d in sorted(dl.glob("Tron*")):
                if d.is_dir():
                    candidates.append(d if (d / "tron.bat").exists() else d / "tron")
        except OSError:
            pass
    for c in candidates:
        try:
            c = Path(c)
            if (c / "tron.bat").exists():
                return parse_tron(c)
        except OSError:
            continue
    return None


def presets() -> dict[str, dict[str, bool]]:
    base_flags = {"AUTORUN": True, "NO_PAUSE": True}
    return {
        "padrão": dict(base_flags),
        "só_antivirus": {
            **base_flags,
            "SKIP_DEBLOAT": True, "SKIP_DEBLOAT_UPDATE": True, "SKIP_APP_PATCHES": True,
            "SKIP_TELEMETRY_REMOVAL": True, "SKIP_DISM_CLEANUP": True, "SKIP_DEFRAG": True,
            "SKIP_ONEDRIVE_REMOVAL": True, "SKIP_WINDOWS_UPDATES": True, "SKIP_WSUS_OFFLINE": True,
            "SKIP_PAGEFILE_RESET": True,
        },
        "só_limpeza": {
            **base_flags,
            "SKIP_ANTIVIRUS_SCANS": True, "SKIP_ADWCLEANER_SCAN": True, "SKIP_KASPERSKY_SCAN": True,
            "SKIP_MBAM_INSTALL": True, "SKIP_APP_PATCHES": True, "SKIP_DEFRAG": True,
            "SKIP_PAGEFILE_RESET": True,
        },
    }


def build_args(info: TronInfo, selected: dict[str, bool]) -> list[str]:
    args: list[str] = []
    for opt in info.options:
        if not opt.switch:
            continue
        if selected.get(opt.var):
            if opt.switch not in args:
                args.append(opt.switch)
    return args


def preview_plan(info: TronInfo, selected: dict[str, bool]) -> list[PlanItem]:
    items: list[PlanItem] = []
    for opt in info.options:
        if not opt.switch:
            continue
        chosen = bool(selected.get(opt.var))
        stage = opt.stage or "geral"
        if opt.is_skip:
            text = f"{stage}: {opt.label} ({opt.switch})"
            if chosen:
                reason = "SERÁ PULADO"
            else:
                reason = "será executado"
            items.append(PlanItem(text=text, skipped=chosen, stage=stage, reason=reason, switch=opt.switch))
        else:
            text = f"{stage}: {opt.label} ({opt.switch})"
            reason = "opção ativada" if chosen else "padrão do Tron (desativada)"
            items.append(PlanItem(text=text, skipped=False, stage=stage, reason=reason, switch=opt.switch))
    return items


def apply_settings_overlay(info: TronInfo, overrides: dict[str, str]) -> Path:
    if not info.settings_path or not info.settings_path.exists():
        raise RuntimeError("tron_settings.bat nao encontrado")
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    backup = info.settings_path.with_name(info.settings_path.name + f".bak-{stamp}")
    shutil.copy2(info.settings_path, backup)
    lines = info.settings_path.read_text(encoding="utf-8", errors="replace").splitlines()
    remaining = {k.upper(): str(v) for k, v in overrides.items()}
    out_lines: list[str] = []
    for line in lines:
        m = re.match(r"^\s*set\s+([A-Z][A-Z0-9_]+)=(.*)$", line, flags=re.I)
        if m and m.group(1).upper() in remaining:
            var = m.group(1).upper()
            out_lines.append(f"set {var}={remaining.pop(var)}")
        else:
            out_lines.append(line)
    for var, val in remaining.items():
        out_lines.append(f"set {var}={val}")
    info.settings_path.write_text("\n".join(out_lines) + "\n", encoding="utf-8")
    return backup


def last_backup(info: TronInfo) -> Path | None:
    if not info.settings_path:
        return None
    found = sorted(info.settings_path.parent.glob(info.settings_path.name + ".bak-*"))
    return found[-1] if found else None


def restore_settings(backup: Path) -> None:
    backup = Path(backup)
    if not backup.exists():
        raise RuntimeError(f"backup nao encontrado: {backup}")
    orig = backup.with_name(backup.name.split(".bak-")[0])
    shutil.copy2(backup, orig)


def _history_path() -> Path:
    paths.ensure_dirs()
    return paths.TRON_RUNS_PATH


def run_history() -> list[dict]:
    p = _history_path()
    if not p.exists():
        return []
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        return data if isinstance(data, list) else []
    except (OSError, json.JSONDecodeError):
        return []


def record_run(entry: dict) -> None:
    hist = run_history()
    hist.insert(0, entry)
    _history_path().write_text(json.dumps(hist[:30], ensure_ascii=False, indent=2), encoding="utf-8")


def start_run(info: TronInfo, args: list[str], profile_name: str) -> RunHandle:
    if not proc.is_admin():
        raise RuntimeError("O Tron precisa ser executado como administrador")
    started = datetime.now().isoformat(timespec="seconds")
    creationflags = getattr(subprocess, "CREATE_NEW_CONSOLE", 0)
    p = subprocess.Popen(
        ["cmd", "/c", "start", "PC Sentinel - Tron", "/D", str(info.root), "cmd", "/k", "tron.bat", *args],
        cwd=str(info.root), creationflags=creationflags,
    )
    handle = RunHandle(pid=p.pid, log_path=info.log_path or Path(""), started_at=started, args=list(args), profile=profile_name)
    record_run({
        "started_at": started, "profile": profile_name, "args": list(args),
        "version": info.version, "log_path": str(info.log_path or ""),
    })
    return handle


def is_running(pid: int) -> bool:
    try:
        r = subprocess.run(["tasklist", "/FI", f"PID eq {pid}", "/NH"], capture_output=True, text=True, timeout=10)
        return str(pid) in (r.stdout or "")
    except Exception:
        return False


def tail_log(log_path: Path | None, offset: int = 0, stop_event: threading.Event | None = None, on_line=None, poll: float = 0.5) -> int:
    """Le linhas novas do log do Tron ate stop_event ser setado. Retorna o offset final."""
    if not log_path:
        return offset
    log_path = Path(log_path)
    while True:
        if stop_event is not None and stop_event.is_set():
            return offset
        if log_path.exists():
            try:
                size = log_path.stat().st_size
                if size < offset:
                    offset = 0
                if size > offset:
                    with open(log_path, "r", encoding="utf-8", errors="replace") as f:
                        f.seek(offset)
                        chunk = f.read()
                        offset = f.tell()
                    for line in chunk.splitlines():
                        if on_line:
                            on_line(line)
            except OSError:
                pass
        if stop_event is None:
            return offset
        if stop_event.wait(poll):
            return offset


def _profiles_path() -> Path:
    paths.ensure_dirs()
    return paths.DATA_DIR / "tron_profiles.json"


def profiles_load() -> dict[str, dict[str, bool]]:
    out = dict(presets())
    p = _profiles_path()
    if p.exists():
        try:
            extra = json.loads(p.read_text(encoding="utf-8"))
            if isinstance(extra, dict):
                for k, v in extra.items():
                    if isinstance(v, dict):
                        out[k] = {kk: bool(vv) for kk, vv in v.items()}
        except (OSError, json.JSONDecodeError):
            pass
    return out


def profiles_save(profiles: dict[str, dict[str, bool]]) -> None:
    custom = {k: v for k, v in profiles.items() if k not in presets()}
    _profiles_path().write_text(json.dumps(custom, ensure_ascii=False, indent=2), encoding="utf-8")


def profile_command_preview(info: TronInfo, selected: dict[str, bool]) -> str:
    args = build_args(info, selected)
    return "tron.bat " + " ".join(args) if args else "tron.bat"
