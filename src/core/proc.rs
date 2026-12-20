//! Execucao de processos, PowerShell e utilitarios de sistema.
//!
//! Os scripts PowerShell sao entregues por stdin (`-Command -`), nunca gravados
//! em disco: o app costuma rodar elevado e um script temporario em pasta do
//! usuario poderia ser alterado por outro processo antes de ser executado.
use crate::core::tasks::TaskCtx;
use serde_json::Value;
use std::collections::HashSet;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::sync::{Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Default)]
pub struct ProcResult {
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
    pub canceled: bool,
    pub timed_out: bool,
    /// true quando o processo nem chegou a iniciar (ex.: executavel nao encontrado).
    pub spawn_failed: bool,
}

impl ProcResult {
    pub fn ok(&self) -> bool {
        self.code == 0 && !self.canceled && !self.timed_out && !self.spawn_failed
    }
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
        let file: Vec<u16> = exe
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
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

/// Remove sequencias de escape ANSI (cores/formatacao) e caracteres de controle
/// de uma saida de processo, preservando `\n` e `\t`.
///
/// O PowerShell 7 coloriza erros (`\x1b[31;1m ... \x1b[0m`) e esse lixo vaza para
/// os logs/toasts da UI. O formato coberto e o CSI: `ESC [` seguido de bytes
/// intermediarios e um byte final 0x40..=0x7E (ex.: `\x1b[31;1m`).
pub fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        match c {
            '\u{1b}' => {
                if it.peek() == Some(&'[') {
                    it.next(); // '['
                    for c2 in it.by_ref() {
                        // byte final do CSI: 0x40..=0x7E
                        if ('\u{40}'..='\u{7e}').contains(&c2) {
                            break;
                        }
                    }
                } else {
                    // ESC seguido de um unico caractere (ex.: ESC c): descarta os dois.
                    it.next();
                }
            }
            '\n' => out.push('\n'),
            '\t' => out.push('\t'),
            '\r' => {
                // CRLF vira LF; CR solto vira LF.
                if it.peek() == Some(&'\n') {
                    it.next();
                }
                out.push('\n');
            }
            c if (c as u32) < 0x20 || c == '\u{7f}' => {}
            c => out.push(c),
        }
    }
    out
}

/// Primeira linha "util" de uma saida de PowerShell: nao vazia, sem ANSI e sem o
/// prefixo `Invoke-Expression:` que o PowerShell 7 coloca nos erros.
pub fn first_useful_line(text: &str) -> Option<String> {
    for l in text.lines() {
        let mut s = l.trim();
        if s.is_empty() {
            continue;
        }
        loop {
            match s.strip_prefix("Invoke-Expression: ") {
                Some(rest) => {
                    s = rest.trim_start();
                }
                None => break,
            }
        }
        if s.is_empty() {
            continue;
        }
        return Some(strip_ansi(s));
    }
    None
}

/// Corta um texto em `max` caracteres, acrescentando `…` quando corta.
pub fn clip_text(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    let mut out: String = s.chars().take(max.saturating_sub(1)).collect();
    out.push('\u{2026}');
    out
}

/// Decodifica saida de processos nativos: UTF-8 quando valido; senao OEM (pt-BR/ANSI).
/// O resultado sempre vem sem sequencias ANSI (ver `strip_ansi`).
#[cfg(windows)]
fn decode(bytes: &[u8]) -> String {
    let raw = if let Ok(s) = std::str::from_utf8(bytes) {
        s.to_string()
    } else {
        use windows_sys::Win32::Globalization::{MultiByteToWideChar, CP_ACP, CP_OEMCP};
        fn decode_cp(bytes: &[u8], cp: u32) -> Option<String> {
            if bytes.is_empty() {
                return Some(String::new());
            }
            let n = bytes.len().min(i32::MAX as usize) as i32;
            let need =
                unsafe { MultiByteToWideChar(cp, 0, bytes.as_ptr(), n, std::ptr::null_mut(), 0) };
            if need <= 0 {
                return None;
            }
            let mut wide = vec![0u16; need as usize];
            let got =
                unsafe { MultiByteToWideChar(cp, 0, bytes.as_ptr(), n, wide.as_mut_ptr(), need) };
            if got <= 0 {
                return None;
            }
            wide.truncate(got as usize);
            Some(String::from_utf16_lossy(&wide))
        }
        decode_cp(bytes, CP_OEMCP)
            .or_else(|| decode_cp(bytes, CP_ACP))
            .unwrap_or_else(|| String::from_utf8_lossy(bytes).into_owned())
    };
    strip_ansi(&raw)
}

#[cfg(not(windows))]
fn decode(bytes: &[u8]) -> String {
    strip_ansi(&String::from_utf8_lossy(bytes))
}

/// Caminho absoluto de um executavel do System32 (evita plantar `sc.exe` etc. ao lado do app).
pub fn system32_exe(name: &str) -> String {
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    let p = PathBuf::from(root).join("System32").join(name);
    if p.is_file() {
        p.to_string_lossy().into_owned()
    } else {
        name.to_string()
    }
}

/// Impede que o processo filho abra uma janela de console (CREATE_NO_WINDOW).
///
/// Sem isso, cada `pwsh`/`powershell`/`taskkill`/`netsh` etc. iniciado pelo app
/// pisca uma janela de console na area de trabalho. Processos que DEVEM aparecer
/// (console do TronScript, `explorer.exe` abrindo pasta/jogo) nao passam por aqui.
#[cfg(windows)]
pub(crate) fn hide_console(cmd: &mut Command) {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    cmd.creation_flags(CREATE_NO_WINDOW);
}

#[cfg(not(windows))]
pub(crate) fn hide_console(_cmd: &mut Command) {}

/// Registro central dos PIDs filhos criados por este modulo.
static CHILDREN: OnceLock<Mutex<HashSet<u32>>> = OnceLock::new();

fn children() -> &'static Mutex<HashSet<u32>> {
    CHILDREN.get_or_init(|| Mutex::new(HashSet::new()))
}

/// Lock do registro; tolera mutex envenenado (um panic em outra thread nao pode
/// derrubar o encerramento do app).
fn children_lock() -> MutexGuard<'static, HashSet<u32>> {
    children().lock().unwrap_or_else(|e| e.into_inner())
}

/// Registra um PID recem-criado (filho direto do app).
fn register_child(pid: u32) {
    if pid == 0 {
        return;
    }
    children_lock().insert(pid);
}

/// Remove um PID do registro. Chamado em todos os caminhos de saida.
fn unregister_child(pid: u32) {
    children_lock().remove(&pid);
}

/// Quantos processos auxiliares estao vivos agora (para a UI).
pub fn live_children() -> usize {
    children_lock().len()
}

/// Mata as arvores dos PIDs informados; nunca mata o proprio processo nem pid 0.
fn kill_pids(pids: &[u32]) {
    let me = std::process::id();
    for &pid in pids {
        if pid == 0 || pid == me {
            continue;
        }
        kill_tree(pid);
    }
}

/// Encerra todos os processos filhos registrados (e suas arvores).
///
/// Nunca encerra o proprio processo do app. O registro e limpo ao final.
pub fn kill_all_children() {
    let pids: Vec<u32> = children_lock().iter().copied().collect();
    kill_pids(&pids);
    children_lock().clear();
}

/// Guarda que remove o PID do registro quando sai do escopo: cobre todos os
/// caminhos de saida (processo terminou, timeout, cancelado, erro de wait).
struct ChildRegistration {
    pid: u32,
}

impl ChildRegistration {
    fn new(pid: u32) -> Self {
        register_child(pid);
        Self { pid }
    }
}

impl Drop for ChildRegistration {
    fn drop(&mut self) {
        unregister_child(self.pid);
    }
}

/// Mata a árvore de processos de um PID.
pub fn kill_tree(pid: u32) {
    let mut cmd = Command::new(system32_exe("taskkill.exe"));
    cmd.args(["/PID", &pid.to_string(), "/T", "/F"])
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    hide_console(&mut cmd);
    let _ = cmd.status();
}

/// Executa comando capturando stdout/stderr, com timeout opcional.
pub fn run_command(
    program: &str,
    args: &[String],
    cwd: Option<&Path>,
    envs: &[(String, String)],
    timeout: Option<Duration>,
) -> ProcResult {
    run_command_stdin(program, args, None, cwd, envs, timeout)
}

/// Como `run_command`, opcionalmente enviando `stdin_data` para a entrada padrao do processo.
pub fn run_command_stdin(
    program: &str,
    args: &[String],
    stdin_data: Option<&str>,
    cwd: Option<&Path>,
    envs: &[(String, String)],
    timeout: Option<Duration>,
) -> ProcResult {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(if stdin_data.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(c) = cwd {
        cmd.current_dir(c);
    }
    for (k, v) in envs {
        cmd.env(k, v);
    }
    hide_console(&mut cmd);
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            return ProcResult {
                code: -1,
                stderr: format!("falha ao iniciar {program}: {e}"),
                spawn_failed: true,
                ..Default::default()
            };
        }
    };
    let pid = child.id();
    // remove do registro quando a funcao sair (todos os caminhos: fim, timeout, cancelado, erro)
    let _registration = ChildRegistration::new(pid);
    if let Some(data) = stdin_data {
        if let Some(mut si) = child.stdin.take() {
            let bytes = data.as_bytes().to_vec();
            std::thread::spawn(move || {
                let _ = si.write_all(&bytes);
                let _ = si.flush();
                // si e dropado aqui -> EOF para o filho
            });
        }
    }
    let (otx, orx) = mpsc::channel::<Vec<u8>>();
    let (etx, erx) = mpsc::channel::<Vec<u8>>();
    let mut out_pipe = child.stdout.take();
    let mut err_pipe = child.stderr.take();
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(p) = out_pipe.as_mut() {
            let _ = p.read_to_end(&mut buf);
        }
        let _ = otx.send(buf);
    });
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(p) = err_pipe.as_mut() {
            let _ = p.read_to_end(&mut buf);
        }
        let _ = etx.send(buf);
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
                        kill_tree(pid);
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
    // Depois de encerrar a arvore os pipes fecham; ainda assim limitamos a espera.
    let stdout = orx
        .recv_timeout(Duration::from_secs(10))
        .unwrap_or_default();
    let stderr = erx
        .recv_timeout(Duration::from_secs(10))
        .unwrap_or_default();
    ProcResult {
        code: status.and_then(|s| s.code()).unwrap_or(-1),
        stdout: decode(&stdout),
        stderr: decode(&stderr),
        canceled: false,
        timed_out,
        spawn_failed: false,
    }
}

/// Executa comando transmitindo cada linha (stdout e stderr) para `on_line`; suporta cancelamento.
pub fn run_streaming(
    program: &str,
    args: &[String],
    cwd: Option<&Path>,
    envs: &[(String, String)],
    task: Option<&TaskCtx>,
    on_line: &mut dyn FnMut(&str),
) -> ProcResult {
    run_streaming_stdin(program, args, None, cwd, envs, task, on_line)
}

/// Como `run_streaming`, opcionalmente enviando `stdin_data` ao processo.
pub fn run_streaming_stdin(
    program: &str,
    args: &[String],
    stdin_data: Option<&str>,
    cwd: Option<&Path>,
    envs: &[(String, String)],
    task: Option<&TaskCtx>,
    on_line: &mut dyn FnMut(&str),
) -> ProcResult {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(if stdin_data.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(c) = cwd {
        cmd.current_dir(c);
    }
    for (k, v) in envs {
        cmd.env(k, v);
    }
    hide_console(&mut cmd);
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            return ProcResult {
                code: -1,
                stderr: format!("falha ao iniciar {program}: {e}"),
                spawn_failed: true,
                ..Default::default()
            };
        }
    };
    let pid = child.id();
    // remove do registro quando a funcao sair (todos os caminhos: fim, timeout, cancelado, erro)
    let _registration = ChildRegistration::new(pid);
    if let Some(data) = stdin_data {
        if let Some(mut si) = child.stdin.take() {
            let bytes = data.as_bytes().to_vec();
            std::thread::spawn(move || {
                let _ = si.write_all(&bytes);
                let _ = si.flush();
            });
        }
    }
    // (eh_stderr, linha)
    let (tx, rx) = mpsc::channel::<(bool, String)>();
    let out_pipe = child.stdout.take();
    let err_pipe = child.stderr.take();
    let tx_out = tx.clone();
    std::thread::spawn(move || {
        if let Some(p) = out_pipe {
            read_lines_lossy(p, tx_out, false);
        }
    });
    std::thread::spawn(move || {
        if let Some(p) = err_pipe {
            read_lines_lossy(p, tx, true);
        }
    });
    let mut stdout_lines = Vec::new();
    let mut stderr_lines = Vec::new();
    let mut canceled = false;
    let mut timed_out = false;
    let start = Instant::now();
    let timeout = Duration::from_secs(60 * 60); // teto de seguranca
    let mut push_line = |is_err: bool, line: String, on_line: &mut dyn FnMut(&str)| {
        on_line(&line);
        if is_err {
            stderr_lines.push(line);
        } else {
            stdout_lines.push(line);
        }
    };
    'outer: loop {
        match rx.recv_timeout(Duration::from_millis(80)) {
            Ok((is_err, line)) => push_line(is_err, line, on_line),
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break 'outer,
        }
        if task.map(|t| t.cancelled()).unwrap_or(false) {
            canceled = true;
            kill_tree(pid);
            let _ = child.kill();
            break 'outer;
        }
        if start.elapsed() > timeout {
            timed_out = true;
            kill_tree(pid);
            let _ = child.kill();
            break 'outer;
        }
        if let Ok(Some(_)) = child.try_wait() {
            // processo terminou; drena o que resta no canal
            let drain = Instant::now();
            while drain.elapsed() < Duration::from_millis(300) {
                match rx.recv_timeout(Duration::from_millis(50)) {
                    Ok((is_err, line)) => push_line(is_err, line, on_line),
                    Err(mpsc::RecvTimeoutError::Timeout) => {}
                    Err(mpsc::RecvTimeoutError::Disconnected) => break,
                }
            }
            break 'outer;
        }
    }
    // drena linhas restantes
    while let Ok((is_err, line)) = rx.try_recv() {
        push_line(is_err, line, on_line);
    }
    let status = if canceled || timed_out {
        let _ = child.kill();
        let _ = child.wait();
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
        spawn_failed: false,
    }
}

/// Le um pipe linha a linha tolerando bytes invalidos em UTF-8 (nunca para no meio).
fn read_lines_lossy<R: Read>(pipe: R, tx: mpsc::Sender<(bool, String)>, is_err: bool) {
    let mut reader = BufReader::new(pipe);
    let mut buf: Vec<u8> = Vec::new();
    loop {
        buf.clear();
        match reader.read_until(b'\n', &mut buf) {
            Ok(0) => break,
            Ok(_) => {
                while matches!(buf.last(), Some(b'\n') | Some(b'\r')) {
                    buf.pop();
                }
                let line = decode(&buf);
                if tx.send((is_err, line)).is_err() {
                    break;
                }
            }
            Err(_) => break,
        }
    }
}

static PS_EXE: OnceLock<String> = OnceLock::new();

/// Caminho absoluto do PowerShell preferido (pwsh 7+ se instalado, senao Windows PowerShell 5.1).
/// Nao usa busca por PATH: o app pode rodar elevado e um `pwsh.exe` plantado ao lado seria executado como admin.
pub fn ps_exe() -> &'static str {
    PS_EXE.get_or_init(|| {
        let mut cands: Vec<PathBuf> = Vec::new();
        if let Ok(pf) = std::env::var("ProgramFiles") {
            cands.push(
                PathBuf::from(&pf)
                    .join("PowerShell")
                    .join("7")
                    .join("pwsh.exe"),
            );
            cands.push(
                PathBuf::from(&pf)
                    .join("PowerShell")
                    .join("7-preview")
                    .join("pwsh.exe"),
            );
        }
        if let Ok(pf86) = std::env::var("ProgramFiles(x86)") {
            cands.push(
                PathBuf::from(pf86)
                    .join("PowerShell")
                    .join("7")
                    .join("pwsh.exe"),
            );
        }
        if let Ok(la) = std::env::var("LOCALAPPDATA") {
            cands.push(
                PathBuf::from(la)
                    .join("Microsoft")
                    .join("WindowsApps")
                    .join("pwsh.exe"),
            );
        }
        for c in cands {
            if c.is_file() {
                return c.to_string_lossy().into_owned();
            }
        }
        system32_exe(r"WindowsPowerShell\v1.0\powershell.exe")
    })
}

fn preamble() -> &'static str {
    "$ErrorActionPreference = 'Stop'\n\
     $ProgressPreference = 'SilentlyContinue'\n\
     try { [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false) } catch {}\n\
     $OutputEncoding = [System.Text.UTF8Encoding]::new($false)\n\
     try { $PSStyle.OutputRendering = 'PlainText' } catch {}\n\
     try { $ErrorView = 'ConciseView' } catch {}\n\
     try { $__p = $env:SENTINEL_PARAMS_JSON | ConvertFrom-Json; if ($__p) { $__p.PSObject.Properties | ForEach-Object { Set-Variable -Name $_.Name -Value $_.Value -Scope Script } } } catch {}\n"
}

/// Argumentos para PowerShell executando o script lido integralmente da entrada padrao.
///
/// Nao da para usar `-Command -` com scripts multi-linha: o PowerShell le a entrada linha a
/// linha (o `& {` no fim de linha vira job em background no PS7). Em vez disso o comando
/// carrega o restante do stdin como texto UTF-8 e executa com `iex` — sem arquivo em disco
/// (o app roda elevado e scripts temporarios em pasta do usuario poderiam ser adulterados).
fn ps_args() -> Vec<String> {
    const LOAD_STDIN: &str = "iex ([System.IO.StreamReader]::new([Console]::OpenStandardInput(), [System.Text.UTF8Encoding]::new($false)).ReadToEnd())";
    vec![
        "-NoLogo".into(),
        "-NoProfile".into(),
        "-NonInteractive".into(),
        "-ExecutionPolicy".into(),
        "Bypass".into(),
        "-Command".into(),
        LOAD_STDIN.into(),
    ]
}

/// Monta o payload enviado ao PowerShell: preambulo + corpo.
///
/// O corpo vai dentro de um `try/catch` que escreve **uma unica linha** de erro
/// no stderr e sai com codigo 1. Sem isso o Windows PowerShell 5.1 despeja o
/// bloco verbose ("No linha:... / CategoryInfo / FullyQualifiedErrorId") e o
/// PowerShell 7 ainda colore a saida com sequencias ANSI.
fn script_payload(body: &str) -> String {
    format!(
        "{}\ntry {{\n{}\n}} catch {{\n  $__m = $_.Exception.Message\n  if (-not $__m) {{ $__m = $_.ToString() }}\n  [Console]::Error.WriteLine($__m)\n  exit 1\n}}\n",
        preamble(),
        body
    )
}

fn params_env(params: Option<&Value>) -> Vec<(String, String)> {
    match params {
        Some(v) => vec![(
            "SENTINEL_PARAMS_JSON".into(),
            serde_json::to_string(v).unwrap_or_else(|_| "null".into()),
        )],
        None => Vec::new(),
    }
}

/// Roda um script PowerShell via stdin e retorna (sucesso, saida_combinada).
pub fn run_ps(script: &str, params: Option<&Value>, timeout_secs: u64) -> (bool, String) {
    let payload = script_payload(script);
    let args = ps_args();
    let r = run_command_stdin(
        ps_exe(),
        &args,
        Some(&payload),
        None,
        &params_env(params),
        Some(Duration::from_secs(timeout_secs)),
    );
    let ok = r.ok();
    let mut out = r.stdout;
    if !r.stderr.trim().is_empty() {
        if !out.is_empty() {
            out.push('\n');
        }
        out.push_str(r.stderr.trim());
    }
    (ok, out)
}

/// Igual a [`run_ps`], mas com o executavel PowerShell escolhido pelo chamador.
///
/// Usado pelos seletores nativos (WinForms), que exigem o Windows PowerShell 5.1
/// (o PowerShell 7 roda em MTA e nao abre dialogos).
pub fn run_ps_with(
    exe: &str,
    script: &str,
    params: Option<&Value>,
    timeout_secs: u64,
) -> (bool, String) {
    let payload = script_payload(script);
    let args = ps_args();
    let r = run_command_stdin(
        exe,
        &args,
        Some(&payload),
        None,
        &params_env(params),
        Some(Duration::from_secs(timeout_secs)),
    );
    let ok = r.ok();
    let mut out = r.stdout;
    if !r.stderr.trim().is_empty() {
        if !out.is_empty() {
            out.push('\n');
        }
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
    let payload = script_payload(script);
    let args = ps_args();
    run_streaming_stdin(
        ps_exe(),
        &args,
        Some(&payload),
        None,
        &params_env(params),
        task,
        on_line,
    )
}

/// Roda script PowerShell cujo resultado e serializado em JSON (ultima linha do stdout).
/// Roda script PowerShell (executavel padrao `ps_exe`) cujo resultado e serializado em JSON.
pub fn run_ps_json(
    script: &str,
    params: Option<&Value>,
    timeout_secs: u64,
) -> Result<Value, String> {
    run_ps_json_with(ps_exe(), script, params, timeout_secs)
}

/// Windows PowerShell 5.1 (System32), para cmdlets que o PowerShell 7 nao tem
/// (ex.: Checkpoint-Computer / Get-ComputerRestorePoint / Enable-ComputerRestore).
pub fn winps_exe() -> String {
    system32_exe(r"WindowsPowerShell\v1.0\powershell.exe")
}

/// Como `run_ps_json`, mas com o executavel PowerShell escolhido pelo chamador.
pub fn run_ps_json_with(
    exe: &str,
    script: &str,
    params: Option<&Value>,
    timeout_secs: u64,
) -> Result<Value, String> {
    let wrapped = format!(
        "$__out = & {{\n{}\n}}\nif ($null -eq $__out) {{ 'null' }} else {{ $__out | ConvertTo-Json -Depth 10 -Compress }}",
        script
    );
    let payload = script_payload(&wrapped);
    let args = ps_args();
    let r = run_command_stdin(
        exe,
        &args,
        Some(&payload),
        None,
        &params_env(params),
        Some(Duration::from_secs(timeout_secs)),
    );
    if r.timed_out {
        return Err(format!(
            "PowerShell excedeu o tempo limite de {timeout_secs}s"
        ));
    }
    if r.spawn_failed {
        return Err(clip_text(r.stderr.trim(), 300));
    }
    if !r.ok() {
        // Mensagem curta e legivel: primeira linha util do stderr (ou do stdout),
        // sem despejar o stack completo do PowerShell.
        let msg = first_useful_line(&r.stderr)
            .or_else(|| first_useful_line(&r.stdout))
            .unwrap_or_else(|| format!("codigo de saida {}", r.code));
        return Err(format!("PowerShell falhou: {}", clip_text(&msg, 400)));
    }
    let stdout = r.stdout.trim();
    // pega a ultima linha nao vazia do STDOUT (JSON comprimido)
    let last = stdout
        .lines()
        .rev()
        .find(|l| !l.trim().is_empty())
        .unwrap_or("")
        .trim();
    serde_json::from_str::<Value>(last).map_err(|e| {
        format!(
            "resposta JSON invalida: {e} — saida: {}",
            clip_text(stdout, 200)
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::sync::Mutex;

    /// O registro de filhos e global e `kill_all_children` mata em massa:
    /// os testes que rodam processos precisam ficar serializados para nao
    /// interferir uns nos outros (o cargo roda os testes em paralelo).
    static TEST_LOCK: Mutex<()> = Mutex::new(());

    fn test_lock() -> std::sync::MutexGuard<'static, ()> {
        TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner())
    }

    #[test]
    fn run_ps_json_roundtrip() {
        let _l = test_lock();
        let v = run_ps_json("@{ a = 1; b = 'ola' }", None, 60).expect("ps json");
        assert_eq!(v["a"], 1);
        assert_eq!(v["b"], "ola");
    }

    #[test]
    fn spaces_and_accents_in_path_param() {
        let _l = test_lock();
        let p = "C:\\Pasta de Teste\\Ação Çãé";
        let v = run_ps_json("if ($path -ne 'C:\\Pasta de Teste\\Ação Çãé') { throw 'mismatch' }; @{ ok = $true; p = $path }", Some(&json!({"path": p})), 60).expect("param");
        assert_eq!(v["ok"], true);
        assert_eq!(v["p"], p);
    }

    #[test]
    fn ps_exe_found() {
        let exe = ps_exe();
        let low = exe.to_lowercase();
        assert!(
            low.ends_with("pwsh.exe") || low.ends_with("powershell.exe"),
            "ps_exe inesperado: {exe}"
        );
        assert!(Path::new(exe).is_file(), "ps_exe nao existe: {exe}");
    }

    #[test]
    fn run_command_missing_program_returns_error() {
        let r = run_command(
            "programa-que-nao-existe-xyz",
            &[],
            None,
            &[],
            Some(Duration::from_secs(5)),
        );
        assert!(!r.ok());
        assert!(r.code == -1);
        assert!(r.spawn_failed);
    }

    #[test]
    fn run_ps_json_failure_is_error_even_with_json_on_stdout() {
        let _l = test_lock();
        let r = run_ps_json("'{\"a\":1}'; throw 'falhou de proposito'", None, 30);
        assert!(r.is_err(), "esperava Err, veio {r:?}");
    }

    #[test]
    fn run_ps_does_not_leave_script_files() {
        let _l = test_lock();
        let before = std::fs::read_dir(crate::core::paths::scripts_dir())
            .map(|rd| {
                rd.flatten()
                    .filter(|e| e.file_name().to_string_lossy().starts_with("ps_"))
                    .count()
            })
            .unwrap_or(0);
        let (ok, out) = run_ps("'ok-sem-arquivo'", None, 30);
        assert!(ok, "saida: {out}");
        assert!(out.contains("ok-sem-arquivo"));
        let after = std::fs::read_dir(crate::core::paths::scripts_dir())
            .map(|rd| {
                rd.flatten()
                    .filter(|e| e.file_name().to_string_lossy().starts_with("ps_"))
                    .count()
            })
            .unwrap_or(0);
        assert_eq!(
            before, after,
            "nenhum script temporario deve ser gravado em disco"
        );
    }

    #[test]
    fn run_streaming_separates_stderr() {
        let _l = test_lock();
        let script = "[Console]::Error.WriteLine('linha-err'); Write-Output 'linha-out'";
        let r = run_ps_streaming(script, None, None, &mut |_| {});
        assert!(r.ok(), "{r:?}");
        assert!(r.stdout.contains("linha-out"), "stdout: {}", r.stdout);
        assert!(
            !r.stdout.contains("linha-err"),
            "stdout contaminado: {}",
            r.stdout
        );
        assert!(r.stderr.contains("linha-err"), "stderr: {}", r.stderr);
    }

    #[test]
    fn strip_ansi_removes_escape_sequences() {
        let s = "\u{1b}[31;1mInvoke-Expression: \u{1b}[0merro\u{1b}[0m";
        assert_eq!(strip_ansi(s), "Invoke-Expression: erro");
        assert_eq!(strip_ansi("\u{1b}[1;31;40mX\u{1b}[0m"), "X");
        // ESC + caractere unico tambem e descartado
        assert_eq!(strip_ansi("a\u{1b}cb"), "ab");
    }

    #[test]
    fn strip_ansi_keeps_newlines_and_tabs() {
        assert_eq!(strip_ansi("a\r\nb\tc"), "a\nb\tc");
        assert_eq!(strip_ansi("linha1\nlinha2"), "linha1\nlinha2");
    }

    #[test]
    fn strip_ansi_removes_control_chars() {
        assert_eq!(strip_ansi("a\u{7}b\u{1}c"), "abc");
    }

    #[test]
    fn first_useful_line_skips_empty_and_invoke_prefix() {
        assert_eq!(
            first_useful_line("\n\nInvoke-Expression: erro real\noutra"),
            Some("erro real".to_string())
        );
        assert_eq!(first_useful_line("   \n\t"), None);
        assert_eq!(
            first_useful_line("Invoke-Expression: \u{1b}[31;1mboom\u{1b}[0m"),
            Some("boom".to_string())
        );
    }

    #[test]
    fn clip_text_marks_truncation() {
        assert_eq!(clip_text("abcdef", 10), "abcdef");
        assert_eq!(clip_text("abcdef", 4), "abc…");
    }

    #[test]
    fn run_ps_json_error_is_short_and_without_ansi() {
        let _l = test_lock();
        let e = run_ps_json(
            "Write-Error \"\u{1b}[31;1mfalha proposital\u{1b}[0m\"",
            None,
            30,
        )
        .expect_err("deve falhar");
        assert!(!e.contains('\u{1b}'), "mensagem com ANSI: {e}");
        assert!(e.chars().count() < 400, "mensagem longa demais: {e}");
        assert!(e.contains("falha"), "mensagem: {e}");
    }

    #[test]
    fn run_ps_output_has_no_ansi() {
        let _l = test_lock();
        let (ok, out) = run_ps("Write-Output \"\u{1b}[32mok-sem-ansi\u{1b}[0m\"", None, 30);
        assert!(ok, "saida: {out}");
        assert!(!out.contains('\u{1b}'), "saida com ANSI: {out}");
        assert!(out.contains("ok-sem-ansi"), "saida: {out}");
    }

    #[test]
    fn child_registry_register_and_unregister() {
        let _l = test_lock();
        register_child(424_242);
        assert!(
            children_lock().contains(&424_242),
            "pid nao entrou no registro"
        );
        unregister_child(424_242);
        assert!(
            !children_lock().contains(&424_242),
            "pid nao saiu do registro"
        );
    }

    #[test]
    fn kill_pids_kills_child_and_never_self() {
        let _l = test_lock();
        let mut cmd = Command::new(winps_exe());
        cmd.args([
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "Start-Sleep -Seconds 30",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
        hide_console(&mut cmd);
        let mut child = cmd.spawn().expect("spawn powershell filho");
        let me = std::process::id();
        // kill_pids nao pode matar o proprio processo (se matasse, o teste nao chegaria ao fim)
        kill_pids(&[0, me, child.id()]);

        let deadline = Instant::now() + Duration::from_secs(5);
        let mut finished = false;
        while Instant::now() < deadline {
            if matches!(child.try_wait(), Ok(Some(_))) {
                finished = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        assert!(finished, "processo filho nao foi encerrado por kill_pids");
    }
}
