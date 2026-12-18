//! Execucao de processos, PowerShell e utilitarios de sistema.
use crate::core::tasks::TaskCtx;
use serde_json::Value;
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, OnceLock};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Default)]
pub struct ProcResult {
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
    pub canceled: bool,
    pub timed_out: bool,
}

impl ProcResult {
    pub fn ok(&self) -> bool { self.code == 0 && !self.canceled && !self.timed_out }
}

pub fn is_admin() -> bool {
    #[cfg(windows)]
    unsafe {
        return windows_sys::Win32::UI::Shell::IsUserAnAdmin() != 0;
    }
    #[allow(unreachable_code)]
    false
}

/// Reabre o proprio executavel elevado via UAC. Retorna true se o ShellExecuteW aceitou.
pub fn elevate() -> bool {
    #[cfg(windows)]
    unsafe {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::UI::Shell::ShellExecuteW;
        use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
        let exe = match std::env::current_exe() {
            Ok(p) => p,
            Err(_) => return false,
        };
        let verb: Vec<u16> = "runas\0".encode_utf16().collect();
        let file: Vec<u16> = exe.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
        let params: Vec<u16> = "--elevated\0".encode_utf16().collect();
        let h = ShellExecuteW(
            std::ptr::null_mut(),
            verb.as_ptr(),
            file.as_ptr(),
            params.as_ptr(),
            std::ptr::null(),
            SW_SHOWNORMAL,
        );
        // ShellExecuteW retorna valor > 32 em caso de sucesso
        return (h as isize) > 32;
    }
    #[allow(unreachable_code)]
    false
}

fn decode(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// Mata a árvore de processos de um PID.
pub fn kill_tree(pid: u32) {
    let _ = Command::new("taskkill")
        .args(["/PID", &pid.to_string(), "/T", "/F"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

/// Executa comando capturando stdout/stderr, com timeout opcional.
pub fn run_command(
    program: &str,
    args: &[String],
    cwd: Option<&Path>,
    envs: &[(String, String)],
    timeout: Option<Duration>,
) -> ProcResult {
    let mut cmd = Command::new(program);
    cmd.args(args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    if let Some(c) = cwd {
        cmd.current_dir(c);
    }
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            return ProcResult { code: -1, stderr: format!("falha ao iniciar {program}: {e}"), ..Default::default() };
        }
    };
    let mut out_pipe = child.stdout.take();
    let mut err_pipe = child.stderr.take();
    let out_thread = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(p) = out_pipe.as_mut() {
            let _ = p.read_to_end(&mut buf);
        }
        buf
    });
    let err_thread = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(p) = err_pipe.as_mut() {
            let _ = p.read_to_end(&mut buf);
        }
        buf
    });
    let start = Instant::now();
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Some(st),
            Ok(None) => {
                if let Some(t) = timeout {
                    if start.elapsed() > t {
                        timed_out = true;
                        let _ = child.kill();
                        let _ = child.wait();
                        break None;
                    }
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(_) => break None,
        }
    };
    let stdout = out_thread.join().unwrap_or_default();
    let stderr = err_thread.join().unwrap_or_default();
    ProcResult {
        code: status.and_then(|s| s.code()).unwrap_or(-1),
        stdout: decode(&stdout),
        stderr: decode(&stderr),
        canceled: false,
        timed_out,
    }
}

/// Executa comando transmitindo cada linha (stdout+stderr) para `on_line`; suporta cancelamento.
pub fn run_streaming(
    program: &str,
    args: &[String],
    cwd: Option<&Path>,
    envs: &[(String, String)],
    task: Option<&TaskCtx>,
    on_line: &mut dyn FnMut(&str),
) -> ProcResult {
    let mut cmd = Command::new(program);
    cmd.args(args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    if let Some(c) = cwd {
        cmd.current_dir(c);
    }
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => return ProcResult { code: -1, stderr: format!("falha ao iniciar {program}: {e}"), ..Default::default() },
    };
    let (tx, rx) = mpsc::channel::<String>();
    let out_pipe = child.stdout.take();
    let err_pipe = child.stderr.take();
    let tx2 = tx.clone();
    let t_out = std::thread::spawn(move || {
        if let Some(p) = out_pipe {
            for line in BufReader::new(p).lines().map_while(Result::ok) {
                let _ = tx.send(line);
            }
        }
    });
    let t_err = std::thread::spawn(move || {
        if let Some(p) = err_pipe {
            for line in BufReader::new(p).lines().map_while(Result::ok) {
                let _ = tx2.send(line);
            }
        }
    });
    let mut stdout_lines = Vec::new();
    let mut stderr_lines = Vec::new();
    let mut canceled = false;
    let mut timed_out = false;
    let start = Instant::now();
    let timeout = Duration::from_secs(60 * 60); // teto de seguranca
    loop {
        match rx.recv_timeout(Duration::from_millis(80)) {
            Ok(line) => {
                on_line(&line);
                stdout_lines.push(line);
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
        if task.map(|t| t.cancelled()).unwrap_or(false) {
            canceled = true;
            kill_tree(child.id());
            let _ = child.kill();
            break;
        }
        if start.elapsed() > timeout {
            timed_out = true;
            kill_tree(child.id());
            let _ = child.kill();
            break;
        }
        if let Ok(Some(_)) = child.try_wait() {
            // processo terminou; drena o que resta no canal
            while let Ok(line) = rx.recv_timeout(Duration::from_millis(150)) {
                on_line(&line);
                stdout_lines.push(line);
            }
            break;
        }
    }
    let _ = t_out.join();
    let _ = t_err.join();
    // drena linhas restantes
    while let Ok(line) = rx.try_recv() {
        stderr_lines.push(line);
    }
    let status = if canceled {
        let _ = child.kill();
        None
    } else {
        child.wait().ok()
    };
    ProcResult {
        code: status.and_then(|s| s.code()).unwrap_or(-1),
        stdout: stdout_lines.join("\n"),
        stderr: stderr_lines.join("\n"),
        canceled,
        timed_out,
    }
}

static PS_EXE: OnceLock<String> = OnceLock::new();

pub fn ps_exe() -> &'static str {
    PS_EXE.get_or_init(|| {
        if Command::new("pwsh").arg("-NoLogo").arg("-NoProfile").arg("-Command").arg("exit 0")
            .stdout(Stdio::null()).stderr(Stdio::null()).status().map(|s| s.success()).unwrap_or(false)
        {
            "pwsh".to_string()
        } else {
            "powershell".to_string()
        }
    })
}

static SCRIPT_SEQ: AtomicU64 = AtomicU64::new(0);

fn preamble() -> &'static str {
    "$ErrorActionPreference = 'Stop'\n\
     $ProgressPreference = 'SilentlyContinue'\n\
     try { [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false) } catch {}\n\
     $OutputEncoding = [System.Text.UTF8Encoding]::new($false)\n\
     try { $__p = $env:SENTINEL_PARAMS_JSON | ConvertFrom-Json; if ($__p) { $__p.PSObject.Properties | ForEach-Object { Set-Variable -Name $_.Name -Value $_.Value -Scope Script } } } catch {}\n"
}

fn write_script(body: &str) -> Result<PathBuf, String> {
    crate::core::paths::ensure_dirs();
    let dir = crate::core::paths::scripts_dir();
    let seq = SCRIPT_SEQ.fetch_add(1, Ordering::SeqCst);
    let path = dir.join(format!("ps_{}_{}.ps1", std::process::id(), seq));
    let content = format!("{}\n{}\n", preamble(), body);
    std::fs::write(&path, content).map_err(|e| format!("falha ao gravar script ps1: {e}"))?;
    Ok(path)
}

fn ps_args(script: &Path) -> Vec<String> {
    vec![
        "-NoLogo".into(),
        "-NoProfile".into(),
        "-NonInteractive".into(),
        "-ExecutionPolicy".into(),
        "Bypass".into(),
        "-File".into(),
        script.to_string_lossy().into_owned(),
    ]
}

fn params_env(params: Option<&Value>) -> Vec<(String, String)> {
    match params {
        Some(v) => vec![("SENTINEL_PARAMS_JSON".into(), serde_json::to_string(v).unwrap_or_else(|_| "null".into()))],
        None => Vec::new(),
    }
}

/// Roda um script PowerShell e retorna (sucesso, saida_combinada).
pub fn run_ps(script: &str, params: Option<&Value>, timeout_secs: u64) -> (bool, String) {
    let path = match write_script(script) {
        Ok(p) => p,
        Err(e) => return (false, e),
    };
    let args = ps_args(&path);
    let r = run_command(ps_exe(), &args, None, &params_env(params), Some(Duration::from_secs(timeout_secs)));
    let _ = std::fs::remove_file(&path);
    let ok = r.ok();
    let mut out = r.stdout;
    if !r.stderr.trim().is_empty() {
        if !out.is_empty() { out.push('\n'); }
        out.push_str(r.stderr.trim());
    }
    (ok, out)
}

/// Roda script PowerShell transmitindo linhas ao vivo e respeitando cancelamento.
pub fn run_ps_streaming(
    script: &str,
    params: Option<&Value>,
    task: Option<&TaskCtx>,
    on_line: &mut dyn FnMut(&str),
) -> ProcResult {
    let path = match write_script(script) {
        Ok(p) => p,
        Err(e) => return ProcResult { code: -1, stderr: e, ..Default::default() },
    };
    let args = ps_args(&path);
    let r = run_streaming(ps_exe(), &args, None, &params_env(params), task, on_line);
    let _ = std::fs::remove_file(&path);
    r
}

/// Roda script PowerShell cujo resultado e serializado em JSON.
pub fn run_ps_json(script: &str, params: Option<&Value>, timeout_secs: u64) -> Result<Value, String> {
    let wrapped = format!("$__out = & {{\n{}\n}}\nif ($null -eq $__out) {{ 'null' }} else {{ $__out | ConvertTo-Json -Depth 10 -Compress }}", script);
    let (ok, out) = run_ps(&wrapped, params, timeout_secs);
    if !ok && out.trim().is_empty() {
        return Err("PowerShell retornou erro sem mensagem".into());
    }
    let trimmed = out.trim();
    // pega a ultima linha nao vazia (JSON comprimido)
    let last = trimmed.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or("").trim();
    match serde_json::from_str::<Value>(last) {
        Ok(v) => Ok(v),
        Err(e) => {
            if !ok {
                Err(format!("PowerShell falhou: {}", out.chars().take(800).collect::<String>()))
            } else {
                Err(format!("resposta JSON invalida: {e} — saida: {}", trimmed.chars().take(400).collect::<String>()))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn run_ps_json_roundtrip() {
        let v = run_ps_json("@{ a = 1; b = 'ola' }", None, 60).expect("ps json");
        assert_eq!(v["a"], 1);
        assert_eq!(v["b"], "ola");
    }

    #[test]
    fn spaces_and_accents_in_path_param() {
        let p = "C:\\Users\\MARY\\Downloads\\hydra games\\Ação Çãé";
        let v = run_ps_json("if ($path -ne 'C:\\Users\\MARY\\Downloads\\hydra games\\Ação Çãé') { throw 'mismatch' }; @{ ok = $true; p = $path }", Some(&json!({"path": p})), 60).expect("param");
        assert_eq!(v["ok"], true);
        assert_eq!(v["p"], p);
    }

    #[test]
    fn ps_exe_found() {
        assert!(ps_exe() == "pwsh" || ps_exe() == "powershell");
    }

    #[test]
    fn run_command_missing_program_returns_error() {
        let r = run_command("programa-que-nao-existe-xyz", &[], None, &[], Some(Duration::from_secs(5)));
        assert!(!r.ok());
        assert!(r.code == -1);
    }
}
