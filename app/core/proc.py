"""Execucao de processos, PowerShell e elevacao UAC."""
from __future__ import annotations

import ctypes
import json
import os
import queue
import shutil
import subprocess
import sys
import textwrap
import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path

from . import paths


@dataclass
class ProcResult:
    returncode: int = -1
    stdout: str = ""
    stderr: str = ""
    canceled: bool = False


def is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def elevate(extra_args: str = "--elevated") -> bool:
    """Relanca sentinel.py elevado via UAC. Retorna True se o UAC foi aceito."""
    script = paths.APP_ROOT / "sentinel.py"
    exe = shutil.which("pythonw") or sys.executable
    try:
        rc = ctypes.windll.shell32.ShellExecuteW(
            None, "runas", exe, f'"{script}" {extra_args}', str(paths.APP_ROOT), 1
        )
        return int(rc) > 32
    except Exception:
        return False


def kill_tree(pid: int) -> None:
    try:
        subprocess.run(["taskkill", "/PID", str(pid), "/T", "/F"], capture_output=True, timeout=15)
    except Exception:
        pass


def run(cmd: list[str], cwd: str | Path | None = None, env: dict | None = None, timeout: float | None = None,
        on_line=None, cancel_event: threading.Event | None = None, poll_interval: float = 0.2) -> ProcResult:
    """Roda um comando e captura stdout+stderr mesclados em UTF-8. Suporta cancelamento e timeout."""
    merged_env = os.environ.copy()
    if env:
        merged_env.update({k: str(v) for k, v in env.items()})
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0
    try:
        p = subprocess.Popen(
            cmd, cwd=str(cwd) if cwd else None, env=merged_env, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, text=True, encoding="utf-8",
            errors="replace", bufsize=1, creationflags=creationflags,
        )
    except OSError as e:
        return ProcResult(-1, "", str(e), False)

    q: "queue.Queue[str | None]" = queue.Queue()

    def reader() -> None:
        try:
            if p.stdout is not None:
                for line in p.stdout:
                    q.put(line.rstrip("\r\n"))
        except Exception:
            pass
        finally:
            q.put(None)

    th = threading.Thread(target=reader, daemon=True)
    th.start()
    lines: list[str] = []
    canceled = False
    timed_out = False
    deadline = time.monotonic() + timeout if timeout else None
    while True:
        try:
            item = q.get(timeout=poll_interval)
        except queue.Empty:
            if cancel_event is not None and cancel_event.is_set():
                canceled = True
                kill_tree(p.pid)
                break
            if deadline is not None and time.monotonic() > deadline:
                timed_out = True
                kill_tree(p.pid)
                break
            if p.poll() is not None and not th.is_alive():
                break
            continue
        if item is None:
            break
        lines.append(item)
        if on_line is not None:
            try:
                on_line(item)
            except Exception:
                pass
    if canceled or timed_out:
        try:
            p.wait(timeout=5)
        except Exception:
            kill_tree(p.pid)
    else:
        try:
            p.wait(timeout=5)
        except Exception:
            kill_tree(p.pid)
    try:
        th.join(timeout=2)
    except Exception:
        pass
    try:
        if p.stdout is not None:
            p.stdout.close()
    except Exception:
        pass
    rc = p.returncode if p.returncode is not None else -1
    if timed_out and rc == 0:
        rc = -2
    return ProcResult(rc, "\n".join(lines), "", canceled)


def pwsh_exe() -> str:
    return shutil.which("pwsh") or shutil.which("powershell") or "powershell.exe"


_PS_PREAMBLE = (
    "$ErrorActionPreference='Stop'\n"
    "[Console]::OutputEncoding=[Text.UTF8Encoding]::new()\n"
    "$ProgressPreference='SilentlyContinue'\n"
    "$__p = $null\n"
    "if ($env:SENTINEL_PARAMS_JSON) {\n"
    "  $__p = $env:SENTINEL_PARAMS_JSON | ConvertFrom-Json\n"
    "  foreach ($__prop in $__p.PSObject.Properties) { Set-Variable -Name $__prop.Name -Value $__prop.Value -Scope Script }\n"
    "}\n"
)


def run_ps(script: str, params: dict | None = None, timeout: float | None = 120, on_line=None,
           cancel_event: threading.Event | None = None, cwd=None) -> tuple[bool, str]:
    """Roda um script PowerShell (arquivo temporario gerado pelo app). Parametros chegam como variaveis."""
    paths.ensure_dirs()
    script_path = paths.SCRIPTS_DIR / f"ps_{uuid.uuid4().hex}.ps1"
    body = _PS_PREAMBLE + "\n" + textwrap.dedent(script)
    script_path.write_text(body, encoding="utf-8-sig")
    env = {}
    if params:
        env["SENTINEL_PARAMS_JSON"] = json.dumps(params, ensure_ascii=False)
    cmd = [pwsh_exe(), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(script_path)]
    try:
        res = run(cmd, cwd=cwd, env=env, timeout=timeout, on_line=on_line, cancel_event=cancel_event)
    finally:
        try:
            script_path.unlink()
        except OSError:
            pass
    out = res.stdout.strip()
    return (res.returncode == 0 and not res.canceled), out


def run_ps_json(script: str, params: dict | None = None, timeout: float | None = 120, on_line=None,
                cancel_event: threading.Event | None = None) -> object:
    """Roda PowerShell esperando JSON no stdout. Levanta RuntimeError com a saida em caso de falha."""
    ok, out = run_ps(script, params=params, timeout=timeout, on_line=on_line, cancel_event=cancel_event)
    if not ok:
        raise RuntimeError(f"PowerShell falhou: {out[-1000:] or 'sem saida'}")
    txt = out.strip()
    if not txt:
        return None
    try:
        return json.loads(txt)
    except json.JSONDecodeError as e:
        raise RuntimeError(f"Saida do PowerShell nao e JSON valido ({e}): {txt[:300]}")
