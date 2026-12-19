//! Ferramentas do Windows: limpeza de temporarios, disco, Defender, reparo e rede.
use crate::core::proc;
use crate::core::tasks::TaskCtx;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::time::Duration;
use walkdir::WalkDir;

#[derive(Debug, Clone)]
pub struct TempCategory {
    pub id: &'static str,
    pub label: &'static str,
    pub paths: Vec<PathBuf>,
    pub patterns: Vec<&'static str>,
    pub recurse: bool,
    pub needs_admin: bool,
    pub recycle_bin: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TempScan {
    pub category_id: String,
    pub label: String,
    pub bytes: u64,
    pub files: u64,
    pub needs_admin: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CleanResult {
    pub freed_bytes: u64,
    pub deleted: u64,
    pub failed: u64,
    pub details: Vec<String>,
}

fn env_path(key: &str) -> PathBuf {
    PathBuf::from(std::env::var(key).unwrap_or_default())
}

pub fn expand_env(path: &str) -> PathBuf {
    let mut out = path.to_string();
    for (k, v) in std::env::vars() {
        let needle = format!("%{k}%");
        if out.to_lowercase().contains(&needle.to_lowercase()) {
            out = out.replace(&needle, &v);
        }
    }
    PathBuf::from(out)
}

pub fn temp_categories() -> Vec<TempCategory> {
    let local = env_path("LOCALAPPDATA");
    let windir = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    let sysdrive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
    vec![
        TempCategory {
            id: "user_temp",
            label: "Temporarios do usuario (%TEMP%)",
            paths: vec![env_path("TEMP")],
            patterns: vec![],
            recurse: true,
            needs_admin: false,
            recycle_bin: false,
        },
        TempCategory {
            id: "windows_temp",
            label: "Temporarios do Windows",
            paths: vec![PathBuf::from(&windir).join("Temp")],
            patterns: vec![],
            recurse: true,
            needs_admin: true,
            recycle_bin: false,
        },
        TempCategory {
            id: "prefetch",
            label: "Prefetch",
            paths: vec![PathBuf::from(&windir).join("Prefetch")],
            patterns: vec![],
            recurse: false,
            needs_admin: true,
            recycle_bin: false,
        },
        TempCategory {
            id: "thumbcache",
            label: "Cache de miniaturas",
            paths: vec![local.join("Microsoft").join("Windows").join("Explorer")],
            patterns: vec!["thumbcache_*.db"],
            recurse: false,
            needs_admin: false,
            recycle_bin: false,
        },
        TempCategory {
            id: "wu_cache",
            label: "Cache do Windows Update",
            paths: vec![PathBuf::from(&windir)
                .join("SoftwareDistribution")
                .join("Download")],
            patterns: vec![],
            recurse: true,
            needs_admin: true,
            recycle_bin: false,
        },
        TempCategory {
            id: "inet_cache",
            label: "Cache da Internet",
            paths: vec![local.join("Microsoft").join("Windows").join("INetCache")],
            patterns: vec![],
            recurse: true,
            needs_admin: false,
            recycle_bin: false,
        },
        TempCategory {
            id: "crash_dumps",
            label: "Dumps de falha",
            paths: vec![
                local.join("CrashDumps"),
                PathBuf::from(&windir).join("Minidump"),
            ],
            patterns: vec![],
            recurse: true,
            needs_admin: false,
            recycle_bin: false,
        },
        TempCategory {
            id: "recycle_bin",
            label: "Lixeira",
            paths: vec![PathBuf::from(format!("{sysdrive}\\$Recycle.Bin"))],
            patterns: vec![],
            recurse: true,
            needs_admin: false,
            recycle_bin: true,
        },
        TempCategory {
            id: "dx_cache",
            label: "Cache DirectX (D3DSCache)",
            paths: vec![local.join("D3DSCache")],
            patterns: vec![],
            recurse: true,
            needs_admin: false,
            recycle_bin: false,
        },
    ]
}

pub fn pattern_match(name: &str, pat: &str) -> bool {
    let n = name.to_lowercase();
    let p = pat.to_lowercase();
    let parts: Vec<&str> = p.split('*').collect();
    if parts.len() == 1 {
        return n == p;
    }
    if !n.starts_with(parts[0]) {
        return false;
    }
    let mut pos = parts[0].len();
    for part in &parts[1..parts.len() - 1] {
        if part.is_empty() {
            continue;
        }
        match n[pos..].find(part) {
            Some(i) => pos += i + part.len(),
            None => return false,
        }
    }
    let last = parts[parts.len() - 1];
    if last.is_empty() {
        true
    } else {
        n.len() >= pos + last.len() && n.ends_with(last)
    }
}

fn collect_files(paths: &[PathBuf], recurse: bool, patterns: &[&str]) -> Vec<(PathBuf, u64)> {
    let mut out = Vec::new();
    for root in paths {
        if root.as_os_str().is_empty() {
            continue;
        }
        if root.is_file() {
            if let Ok(m) = root.metadata() {
                out.push((root.clone(), m.len()));
            }
            continue;
        }
        if !root.exists() {
            continue;
        }
        let mut wd = WalkDir::new(root).follow_links(false);
        if !recurse {
            wd = wd.max_depth(1);
        }
        for entry in wd.into_iter().filter_map(Result::ok) {
            if !entry.file_type().is_file() {
                continue;
            }
            let name = entry.file_name().to_string_lossy();
            if !patterns.is_empty() && !patterns.iter().any(|p| pattern_match(&name, p)) {
                continue;
            }
            if let Ok(m) = entry.metadata() {
                out.push((entry.path().to_path_buf(), m.len()));
            }
        }
    }
    out
}

pub fn scan_paths(paths: &[PathBuf], recurse: bool, patterns: &[&str]) -> (u64, u64) {
    let files = collect_files(paths, recurse, patterns);
    (files.iter().map(|(_, s)| *s).sum(), files.len() as u64)
}

pub fn clean_paths(
    paths: &[PathBuf],
    recurse: bool,
    patterns: &[&str],
    dry_run: bool,
) -> CleanResult {
    let files = collect_files(paths, recurse, patterns);
    let mut res = CleanResult::default();
    for (p, size) in files {
        if dry_run {
            res.freed_bytes += size;
            res.deleted += 1;
            continue;
        }
        match std::fs::remove_file(&p) {
            Ok(()) => {
                res.freed_bytes += size;
                res.deleted += 1;
            }
            Err(e) => {
                res.failed += 1;
                if res.details.len() < 25 {
                    res.details.push(format!(
                        "{}: {e}",
                        p.file_name().unwrap_or_default().to_string_lossy()
                    ));
                }
            }
        }
    }
    res
}

fn recycle_bin_info() -> (u64, u64) {
    // Conta apenas itens cujo caminho original esta na unidade do sistema (o mesmo
    // escopo de `Clear-RecycleBin -DriveLetter` usado na limpeza).
    let script = "$shell = New-Object -ComObject Shell.Application; $bin = $shell.NameSpace(10); $b = [int64]0; $n = 0; $sd = [string]$env:SystemDrive; foreach ($i in @($bin.Items())) { $p = [string]$i.Path; if ($p -and $p.StartsWith($sd, [System.StringComparison]::OrdinalIgnoreCase)) { $b += $i.Size; $n++ } }; @{ bytes = $b; files = $n }";
    match proc::run_ps_json(script, None, 60) {
        Ok(v) => (
            v["bytes"].as_u64().unwrap_or(0),
            v["files"].as_u64().unwrap_or(0),
        ),
        Err(_) => (0, 0),
    }
}

/// Extrai a letra da unidade de entradas como `C:`, `C:\`, `"C:"` ou `c`.
pub fn normalize_drive_letter(drive: &str) -> Result<char, String> {
    let t = drive
        .trim()
        .trim_matches('"')
        .trim_end_matches(['\\', '/'])
        .trim_end_matches(':')
        .trim();
    let mut chars = t.chars();
    match (chars.next(), chars.next()) {
        (Some(c), None) if c.is_ascii_alphabetic() => Ok(c.to_ascii_uppercase()),
        _ => Err(format!(
            "unidade invalida: {drive:?} (use uma letra, ex.: C:)"
        )),
    }
}

pub fn scan_temp() -> Vec<TempScan> {
    temp_categories()
        .into_iter()
        .map(|c| {
            let (bytes, files) = if c.recycle_bin {
                recycle_bin_info()
            } else {
                scan_paths(&c.paths, c.recurse, &c.patterns)
            };
            TempScan {
                category_id: c.id.to_string(),
                label: c.label.to_string(),
                bytes,
                files,
                needs_admin: c.needs_admin,
            }
        })
        .collect()
}

pub fn clean_temp(category_ids: &[String], dry_run: bool) -> CleanResult {
    let mut total = CleanResult::default();
    for c in temp_categories() {
        if !category_ids.iter().any(|id| id == c.id) {
            continue;
        }
        let mut r = if c.recycle_bin {
            let (bytes, files) = recycle_bin_info();
            if dry_run {
                CleanResult {
                    freed_bytes: bytes,
                    deleted: files,
                    failed: 0,
                    details: vec![],
                }
            } else {
                let letter = normalize_drive_letter(
                    &std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into()),
                )
                .unwrap_or('C')
                .to_string();
                let (ok, out) = proc::run_ps(
                    "Clear-RecycleBin -DriveLetter $letter -Force -Confirm:$false -ErrorAction Stop; 'ok'",
                    Some(&json!({"letter": letter})),
                    120,
                );
                if ok {
                    CleanResult {
                        freed_bytes: bytes,
                        deleted: files,
                        failed: 0,
                        details: vec![],
                    }
                } else {
                    CleanResult {
                        freed_bytes: 0,
                        deleted: 0,
                        failed: 1,
                        details: vec![out.chars().take(300).collect()],
                    }
                }
            }
        } else {
            clean_paths(&c.paths, c.recurse, &c.patterns, dry_run)
        };
        total.freed_bytes += r.freed_bytes;
        total.deleted += r.deleted;
        total.failed += r.failed;
        total.details.append(&mut r.details);
    }
    total
}

// ------------------------- Disco -------------------------

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DiskReport {
    pub total_bytes: u64,
    pub top_dirs: Vec<(String, u64)>,
    pub top_files: Vec<(String, u64)>,
    pub error: Option<String>,
}

pub fn analyze_disk(path: &Path, top: usize) -> DiskReport {
    if !path.exists() {
        return DiskReport {
            error: Some(format!("caminho nao encontrado: {}", path.display())),
            ..Default::default()
        };
    }
    let mut total = 0u64;
    let mut dir_sizes: std::collections::HashMap<PathBuf, u64> = std::collections::HashMap::new();
    let mut files: Vec<(String, u64)> = Vec::new();
    for entry in WalkDir::new(path)
        .follow_links(false)
        .into_iter()
        .filter_map(Result::ok)
    {
        if !entry.file_type().is_file() {
            continue;
        }
        let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
        total += size;
        let p = entry.path();
        // pasta de primeiro nivel abaixo de `path`
        if let Ok(rel) = p.strip_prefix(path) {
            if let Some(first) = rel.components().next() {
                let key = path.join(first.as_os_str());
                *dir_sizes.entry(key).or_insert(0) += size;
            }
        }
        let s = p.to_string_lossy().into_owned();
        files.push((s, size));
    }
    let mut top_dirs: Vec<(String, u64)> = dir_sizes
        .into_iter()
        .map(|(k, v)| (k.to_string_lossy().into_owned(), v))
        .collect();
    top_dirs.sort_by(|a, b| b.1.cmp(&a.1));
    top_dirs.truncate(top);
    files.sort_by(|a, b| b.1.cmp(&a.1));
    files.truncate(top);
    DiskReport {
        total_bytes: total,
        top_dirs,
        top_files: files,
        error: None,
    }
}

// ------------------------- Defender -------------------------

pub fn find_mpcmdrun() -> Option<PathBuf> {
    let pd = std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".into());
    let platform = PathBuf::from(pd)
        .join("Microsoft")
        .join("Windows Defender")
        .join("Platform");
    let mut best: Option<(Vec<u32>, PathBuf)> = None;
    if let Ok(rd) = std::fs::read_dir(&platform) {
        for e in rd.flatten() {
            let p = e.path().join("MpCmdRun.exe");
            if p.exists() {
                let ver: Vec<u32> = e
                    .file_name()
                    .to_string_lossy()
                    .split('.')
                    .filter_map(|x| x.parse().ok())
                    .collect();
                if best.as_ref().map(|(b, _)| ver > *b).unwrap_or(true) {
                    best = Some((ver, p));
                }
            }
        }
    }
    if let Some((_, p)) = best {
        return Some(p);
    }
    let pf = std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".into());
    let fallback = PathBuf::from(pf)
        .join("Windows Defender")
        .join("MpCmdRun.exe");
    if fallback.exists() {
        Some(fallback)
    } else {
        None
    }
}

pub fn defender_status() -> Value {
    let script = r#"
$s = Get-MpComputerStatus
$tp = $false
try { $tp = [bool]$s.IsTamperProtected } catch {}
[pscustomobject]@{
  AntivirusEnabled = [bool]$s.AntivirusEnabled
  RealTimeProtectionEnabled = [bool]$s.RealTimeProtectionEnabled
  SignatureVersion = [string]$s.AntivirusSignatureVersion
  SignatureAgeDays = if ($null -ne $s.AntivirusSignatureAge) { [int]$s.AntivirusSignatureAge } else { -1 }
  SignatureLastUpdated = if ($s.AntivirusSignatureLastUpdated) { [string]$s.AntivirusSignatureLastUpdated } else { '' }
  EngineVersion = [string]$s.AMEngineVersion
  TamperProtected = [bool]$tp
  AMRunningMode = [string]$s.AMRunningMode
}
"#;
    match proc::run_ps_json(script, None, 60) {
        Ok(v) => v,
        Err(e) => json!({"error": e}),
    }
}

fn as_array(v: Value) -> Vec<Value> {
    match v {
        Value::Array(a) => a,
        Value::Null => vec![],
        other => vec![other],
    }
}

pub fn defender_threats() -> Vec<Value> {
    let script = r#"
$names = @{}
Get-MpThreat -ErrorAction SilentlyContinue | ForEach-Object { $names[[string]$_.ThreatID] = [string]$_.ThreatName }
$rows = @(Get-MpThreatDetection -ErrorAction SilentlyContinue | Sort-Object InitialDetectionTime -Descending | Select-Object -First 40 | ForEach-Object {
  [pscustomobject]@{
    ThreatID = [int64]$_.ThreatID
    ThreatName = if ($names.ContainsKey([string]$_.ThreatID)) { $names[[string]$_.ThreatID] } else { [string]$_.ThreatID }
    SeverityID = [int]$_.SeverityID
    Resources = (@($_.Resources) -join '; ')
    InitialDetectionTime = [string]$_.InitialDetectionTime
    ActionSuccess = [bool]$_.ActionSuccess
    IsActive = [bool]$_.IsActive
  }
})
$rows
"#;
    match proc::run_ps_json(script, None, 60) {
        Ok(v) => as_array(v),
        Err(_) => vec![],
    }
}

pub fn defender_update_signatures(
    task: Option<&TaskCtx>,
    log: &mut dyn FnMut(&str),
) -> Result<String, String> {
    let r = proc::run_ps_streaming("Update-MpSignature", None, task, log);
    if r.ok() {
        Ok("Assinaturas atualizadas".into())
    } else {
        Err(r.stderr.chars().take(300).collect())
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScanOutcome {
    pub exit_code: i32,
    pub output_tail: Vec<String>,
    pub detections: Vec<String>,
    pub canceled: bool,
    /// O teto de tempo estourou e o MpCmdRun foi encerrado: NAO conta como cobertura.
    #[serde(default)]
    pub timed_out: bool,
    /// O processo nem iniciou (ex.: executavel ausente): NAO conta como cobertura.
    #[serde(default)]
    pub spawn_failed: bool,
}

impl ScanOutcome {
    /// Exit codes documentados do MpCmdRun -Scan: 0 = nada encontrado, 2 = ameaca encontrada.
    /// Qualquer outra coisa (erro de uso, timeout, cancelamento, falha ao iniciar) nao e cobertura valida.
    pub fn scan_completed(&self) -> bool {
        !self.canceled
            && !self.timed_out
            && !self.spawn_failed
            && (self.exit_code == 0 || self.exit_code == 2)
    }

    pub fn described_failure(&self) -> Option<String> {
        if self.scan_completed() {
            return None;
        }
        if self.spawn_failed {
            Some("MpCmdRun nao pode ser iniciado".into())
        } else if self.canceled {
            Some("scan cancelado pelo usuario".into())
        } else if self.timed_out {
            Some("scan excedeu o tempo limite e foi encerrado".into())
        } else {
            Some(format!(
                "codigo de saida {} do MpCmdRun indica falha/uso invalido",
                self.exit_code
            ))
        }
    }
}

/// Roda MpCmdRun. kind: "Quick" | "Full" | "Custom"; path obrigatorio em Custom.
/// `-DisableRemediation` so tem efeito no scan Custom (limitacao documentada do MpCmdRun).
pub fn defender_scan(
    kind: &str,
    path: Option<&Path>,
    disable_remediation: bool,
    task: Option<&TaskCtx>,
    log: &mut dyn FnMut(&str),
) -> Result<ScanOutcome, String> {
    let exe = find_mpcmdrun().ok_or("MpCmdRun.exe nao encontrado")?;
    let mut args: Vec<String> = vec!["-Scan".into(), "-ScanType".into()];
    let scan_type = match kind {
        "Full" => "2",
        "Custom" => "3",
        _ => "1",
    };
    args.push(scan_type.into());
    if kind == "Custom" {
        let p = path.ok_or("caminho obrigatorio para scan Custom")?;
        if !p.exists() {
            return Err(format!("caminho do scan nao encontrado: {}", p.display()));
        }
        if disable_remediation {
            args.push("-DisableRemediation".into());
        }
        // O flag do MpCmdRun para -ScanType 3 e `-File` (nao `-FilePath`, que e do -Restore).
        args.push("-File".into());
        args.push(p.to_string_lossy().into_owned());
    } else if disable_remediation {
        log("Aviso: -DisableRemediation so vale para scan Custom; no scan rapido/completo o Defender pode remediar.");
    }
    log(&format!("MpCmdRun {} {}", exe.display(), args.join(" ")));
    let r = proc::run_streaming(exe.to_string_lossy().as_ref(), &args, None, &[], task, log);
    let lines: Vec<String> = r.stdout.lines().map(|s| s.to_string()).collect();
    let mut detections = Vec::new();
    for l in &lines {
        let low = l.to_lowercase();
        if low.contains("threat")
            || low.contains("found")
            || low.contains("detected")
            || low.contains("ameaça")
            || low.contains("ameaca")
        {
            if !low.contains("no threat") && !low.contains("0 threat") && !low.contains("found 0") {
                detections.push(l.trim().to_string());
            }
        }
    }
    let tail: Vec<String> = lines
        .iter()
        .rev()
        .take(25)
        .cloned()
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    if r.code != 0 && !r.stderr.trim().is_empty() {
        log(&format!("MpCmdRun codigo {}: {}", r.code, r.stderr.trim()));
    }
    Ok(ScanOutcome {
        exit_code: r.code,
        output_tail: if tail.is_empty() {
            r.stderr.lines().map(|s| s.to_string()).collect()
        } else {
            tail
        },
        detections,
        canceled: r.canceled,
        timed_out: r.timed_out,
        spawn_failed: r.spawn_failed,
    })
}

pub fn defender_remove_threat(ids: &[i64]) -> Result<String, String> {
    if ids.is_empty() {
        return Err("nenhuma ameaca selecionada".into());
    }
    let list = ids
        .iter()
        .map(|i| i.to_string())
        .collect::<Vec<_>>()
        .join(",");
    let script = format!(
        "foreach ($id in @({list})) {{ Remove-MpThreat -ThreatID $id -ErrorAction Stop }}; 'ok'"
    );
    let (ok, out) = proc::run_ps(&script, None, 120);
    if ok {
        Ok("Ameaças removidas".into())
    } else {
        Err(out.chars().take(400).collect())
    }
}

// ------------------------- Reparo / sistema / rede -------------------------

pub fn run_stream(
    program: &str,
    args: &[String],
    task: Option<&TaskCtx>,
    log: &mut dyn FnMut(&str),
) -> proc::ProcResult {
    log(&format!("> {program} {}", args.join(" ")));
    let exe = if program.contains(['\\', '/']) {
        program.to_string()
    } else {
        proc::system32_exe(program)
    };
    proc::run_streaming(&exe, args, None, &[], task, log)
}

pub fn create_restore_point(
    desc: &str,
    _task: Option<&TaskCtx>,
    log: &mut dyn FnMut(&str),
) -> Result<String, String> {
    // Habilita System Restore se necessario e cria o ponto (requer admin). Depois confere
    // se o ponto existe de fato: o Checkpoint-Computer tem limite padrao de 1 ponto/24h e
    // pode ser bloqueado silenciosamente.
    let script = "\
$ErrorActionPreference='Stop'
try { Enable-ComputerRestore -Drive \"$env:SystemDrive\\\" } catch {}
Checkpoint-Computer -Description $desc -RestorePointType 'MODIFY_SETTINGS'
$last = Get-ComputerRestorePoint -ErrorAction SilentlyContinue | Sort-Object SequenceNumber -Descending | Select-Object -First 1
if ($null -eq $last) { throw 'nenhum ponto de restauracao encontrado apos a tentativa (limite de 1 ponto a cada 24h ou Protecao do Sistema desativada)' }
@{ seq = [int]$last.SequenceNumber; desc = [string]$last.Description; created = [string]$last.CreationTime }";
    log(&format!("Criando ponto de restauracao: {desc}"));
    match proc::run_ps_json_with(
        &proc::winps_exe(),
        script,
        Some(&json!({"desc": desc})),
        300,
    ) {
        Ok(v) => {
            let seq = v.get("seq").and_then(|x| x.as_i64()).unwrap_or(0);
            let created = v.get("created").and_then(|x| x.as_str()).unwrap_or("");
            let msg = format!("Ponto de restauração verificado (seq {seq}, {created})");
            log(&msg);
            Ok(msg)
        }
        Err(e) => Err(format!(
            "falha ao criar ponto: {}",
            e.chars().take(400).collect::<String>()
        )),
    }
}

pub fn dism_component_cleanup(
    task: Option<&TaskCtx>,
    log: &mut dyn FnMut(&str),
) -> proc::ProcResult {
    run_stream(
        "dism.exe",
        &[
            "/Online".into(),
            "/Cleanup-Image".into(),
            "/StartComponentCleanup".into(),
        ],
        task,
        log,
    )
}

pub fn sfc_scan(task: Option<&TaskCtx>, log: &mut dyn FnMut(&str)) -> proc::ProcResult {
    run_stream("sfc.exe", &["/scannow".into()], task, log)
}

pub fn chkdsk_readonly(
    drive: &str,
    task: Option<&TaskCtx>,
    log: &mut dyn FnMut(&str),
) -> proc::ProcResult {
    let letter = match normalize_drive_letter(drive) {
        Ok(l) => l,
        Err(e) => {
            return proc::ProcResult {
                code: -1,
                stderr: e,
                ..Default::default()
            }
        }
    };
    run_stream(
        "chkdsk.exe",
        &[format!("{letter}:"), "/scan".into()],
        task,
        log,
    )
}

pub fn optimize_volume(
    drive: &str,
    task: Option<&TaskCtx>,
    log: &mut dyn FnMut(&str),
) -> proc::ProcResult {
    let letter = match normalize_drive_letter(drive) {
        Ok(l) => l,
        Err(e) => {
            return proc::ProcResult {
                code: -1,
                stderr: e,
                ..Default::default()
            }
        }
    };
    let script = "Optimize-Volume -DriveLetter $drive -ReTrim -Defrag -Verbose";
    proc::run_ps_streaming(
        script,
        Some(&json!({"drive": letter.to_string()})),
        task,
        log,
    )
}

pub fn dns_flush() -> Result<String, String> {
    let r = proc::run_command(
        &proc::system32_exe("ipconfig.exe"),
        &["/flushdns".into()],
        None,
        &[],
        Some(Duration::from_secs(30)),
    );
    if r.ok() {
        Ok("Cache DNS limpo".into())
    } else {
        Err(r.stderr.chars().take(300).collect())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsProbe {
    pub server: String,
    pub label: String,
    pub ms: f64,
    pub ok: bool,
}

pub fn parse_dns_benchmark(v: &Value) -> Vec<DnsProbe> {
    as_array(v.clone())
        .into_iter()
        .map(|item| DnsProbe {
            server: item["server"].as_str().unwrap_or("").to_string(),
            label: item["label"].as_str().unwrap_or("").to_string(),
            ms: item["ms"].as_f64().unwrap_or(-1.0),
            ok: item["ok"].as_bool().unwrap_or(false),
        })
        .collect()
}

pub fn dns_benchmark() -> Vec<DnsProbe> {
    let script = r#"
$servers = @(
  @{ server = '1.1.1.1'; label = 'Cloudflare' },
  @{ server = '8.8.8.8'; label = 'Google' },
  @{ server = '9.9.9.9'; label = 'Quad9' },
  @{ server = '208.67.222.222'; label = 'OpenDNS' }
)
$out = @()
foreach ($s in $servers) {
  $sw = [System.Diagnostics.Stopwatch]::StartNew()
  try {
    $null = Resolve-DnsName -Name 'www.msftconnecttest.com' -Server $s.server -Type A -DnsOnly -QuickTimeout -ErrorAction Stop
    $sw.Stop()
    $out += [pscustomobject]@{ server = $s.server; label = $s.label; ms = [math]::Round($sw.Elapsed.TotalMilliseconds, 1); ok = $true }
  } catch {
    $sw.Stop()
    $out += [pscustomobject]@{ server = $s.server; label = $s.label; ms = [math]::Round($sw.Elapsed.TotalMilliseconds, 1); ok = $false }
  }
}
$out
"#;
    match proc::run_ps_json(script, None, 60) {
        Ok(v) => parse_dns_benchmark(&v),
        Err(_) => vec![],
    }
}

pub fn net_config() -> Value {
    let script = r#"
$adapters = @(Get-NetAdapter -Physical -ErrorAction SilentlyContinue | Where-Object Status -eq 'Up')
$rows = @()
foreach ($a in $adapters) {
  $dns = @(Get-DnsClientServerAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | ForEach-Object { @($_.ServerAddresses) })
  $ip = @(Get-NetIPAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object -ExpandProperty IPAddress)
  $rows += [pscustomobject]@{ name = $a.Name; description = $a.InterfaceDescription; status = [string]$a.Status; speed = [string]$a.LinkSpeed; ipv4 = ($ip -join ', '); dns = ($dns -join ', ') }
}
$rows
"#;
    proc::run_ps_json(script, None, 45).unwrap_or_else(|e| json!({"error": e}))
}

pub fn reset_winsock(task: Option<&TaskCtx>, log: &mut dyn FnMut(&str)) -> proc::ProcResult {
    run_stream("netsh.exe", &["winsock".into(), "reset".into()], task, log)
}

/// Motivos de "reinício pendente" detectaveis no registro (somente leitura).
/// CBS/DISM/SFC deixam `RebootPending`; Windows Update deixa `RebootRequired`;
/// instaladores deixam `PendingFileRenameOperations` na Session Manager.
pub fn pending_reboot_reasons() -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    #[cfg(windows)]
    {
        use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ};
        use winreg::RegKey;
        let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
        for (path, label) in [
            (
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending",
                "Component Based Servicing (DISM/SFC) aguardando reinício",
            ),
            (
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired",
                "Windows Update aguardando reinício",
            ),
        ] {
            if hklm.open_subkey_with_flags(path, KEY_READ).is_ok() {
                out.push(label.to_string());
            }
        }
        if let Ok(k) = hklm.open_subkey_with_flags(
            r"SYSTEM\CurrentControlSet\Control\Session Manager",
            KEY_READ,
        ) {
            if let Ok(v) = k.get_raw_value("PendingFileRenameOperations") {
                if v.bytes.iter().any(|b| *b != 0) {
                    out.push("PendingFileRenameOperations: arquivos em uso serão substituídos no próximo boot".to_string());
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("pcs-win-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn scan_clean_only_listed_paths() {
        let root = tmp("clean");
        let cat = root.join("cat");
        std::fs::create_dir_all(&cat).unwrap();
        let a = cat.join("a.tmp");
        let b = cat.join("sub").join("b.tmp");
        std::fs::create_dir_all(b.parent().unwrap()).unwrap();
        std::fs::write(&a, vec![b'x'; 100]).unwrap();
        std::fs::write(&b, vec![b'x'; 50]).unwrap();
        let personal = root.join("pessoal.txt");
        std::fs::write(&personal, b"nao apagar").unwrap();
        let (bytes, files) = scan_paths(&[cat.clone()], true, &[]);
        assert_eq!(files, 2);
        assert_eq!(bytes, 150);
        let dry = clean_paths(&[cat.clone()], true, &[], true);
        assert_eq!(dry.deleted, 2);
        assert!(a.exists());
        let res = clean_paths(&[cat.clone()], true, &[], false);
        assert_eq!(res.deleted, 2);
        assert_eq!(res.failed, 0);
        assert!(!a.exists() && !b.exists());
        assert!(personal.exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn clean_skips_locked_file() {
        use std::os::windows::fs::OpenOptionsExt;
        let root = tmp("locked");
        let f = root.join("preso.tmp");
        std::fs::write(&f, b"abc").unwrap();
        // share mode 0 = sem compartilhamento: impede delete enquanto aberto
        let handle = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(&f)
            .unwrap();
        let res = clean_paths(&[root.clone()], true, &[], false);
        assert_eq!(res.deleted, 0);
        assert_eq!(res.failed, 1);
        drop(handle);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn pattern_match_globs() {
        assert!(pattern_match("thumbcache_256.db", "thumbcache_*.db"));
        assert!(!pattern_match("outro.db", "thumbcache_*.db"));
        assert!(pattern_match("icone.ICO", "icone.ico"));
    }

    #[test]
    fn analyze_disk_counts_top_dirs() {
        let root = tmp("disk");
        std::fs::create_dir_all(root.join("a")).unwrap();
        std::fs::create_dir_all(root.join("b")).unwrap();
        std::fs::write(root.join("a").join("1.bin"), vec![0u8; 100]).unwrap();
        std::fs::write(root.join("b").join("2.bin"), vec![0u8; 300]).unwrap();
        let rep = analyze_disk(&root, 5);
        assert!(rep.error.is_none());
        assert_eq!(rep.total_bytes, 400);
        assert_eq!(rep.top_dirs[0].1, 300);
        assert_eq!(rep.top_files[0].1, 300);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn defender_status_live_readonly() {
        let st = defender_status();
        if st.get("error").is_some() {
            return;
        }
        assert!(st["AntivirusEnabled"].is_boolean());
        assert!(st["RealTimeProtectionEnabled"].is_boolean());
    }

    #[test]
    fn dns_benchmark_parser() {
        let sample = json!([
            {"server":"1.1.1.1","label":"Cloudflare","ms":12.5,"ok":true},
            {"server":"8.8.8.8","label":"Google","ms":30.0,"ok":true}
        ]);
        let probes = parse_dns_benchmark(&sample);
        assert_eq!(probes.len(), 2);
        assert_eq!(probes[0].label, "Cloudflare");
        assert!((probes[0].ms - 12.5).abs() < 0.001);
        assert!(probes[1].ok);
        let single =
            parse_dns_benchmark(&json!({"server":"9.9.9.9","label":"Quad9","ms":5,"ok":true}));
        assert_eq!(single.len(), 1);
    }

    #[test]
    fn normalize_drive_letter_variants() {
        for input in ["C:", "C:\\", "c:/", " \"C:\" ", "C"] {
            assert_eq!(
                normalize_drive_letter(input).unwrap(),
                'C',
                "entrada {input:?}"
            );
        }
        assert!(normalize_drive_letter("").is_err());
        assert!(normalize_drive_letter("CC").is_err());
        assert!(normalize_drive_letter("1:").is_err());
        assert!(normalize_drive_letter("C:\\pasta").is_err());
    }

    #[test]
    fn scan_outcome_codes_define_coverage() {
        let ok0 = ScanOutcome {
            exit_code: 9,
            ..Default::default()
        };
        assert_eq!(ok0.exit_code, 9);
        let ok0 = ScanOutcome {
            exit_code: -1,
            ..Default::default()
        };
        assert!(
            !ok0.scan_completed(),
            "falha/uso invalido nao pode contar como cobertura"
        );
        assert!(ok0.described_failure().is_some());
        let ok0 = ScanOutcome::default();
        assert!(ok0.scan_completed(), "exit 0 = concluido");
        let ok2 = ScanOutcome {
            exit_code: 2,
            detections: vec!["Threat found".into()],
            ..Default::default()
        };
        assert!(ok2.scan_completed(), "exit 2 = concluido com deteccao");
        let created = ScanOutcome {
            exit_code: 0,
            canceled: true,
            ..Default::default()
        };
        assert!(!created.scan_completed());
        let timeout = ScanOutcome {
            exit_code: 0,
            timed_out: true,
            ..Default::default()
        };
        assert!(!timeout.scan_completed());
        let nf = ScanOutcome {
            exit_code: 0,
            spawn_failed: true,
            ..Default::default()
        };
        assert!(!nf.scan_completed());
    }
}
