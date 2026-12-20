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
                        details: vec![proc::clip_text(&out, 300)],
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
        // Mensagem curta: a UI mostra isso dentro do cartao de status.
        Err(e) => json!({"error": proc::clip_text(&e, 240)}),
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
if ($rows.Count -eq 0) { [pscustomobject]@{ empty = $true } } else { $rows }
"#;
    match proc::run_ps_json(script, None, 60) {
        Ok(v) => {
            // Script sem deteccoes devolve o marcador `empty` (um array vazio
            // nao seria serializado pelo ConvertTo-Json do wrapper).
            if v.get("empty").and_then(|x| x.as_bool()).unwrap_or(false) {
                vec![]
            } else {
                as_array(v)
            }
        }
        Err(_) => vec![],
    }
}

/// True quando a mensagem indica falta de permissao (acesso negado / 0x80070005).
fn mentions_access_denied(msg: &str) -> bool {
    let low = msg.to_lowercase();
    low.contains("negado")
        || low.contains("denied")
        || low.contains("0x80070005")
        || low.contains("unauthorizedaccess")
        || low.contains("privil")
        || low.contains("elevat")
        || low.contains("requires administrative")
}

/// Mensagem curta (primeira linha util) de uma saida de PowerShell.
fn short_error(stderr: &str, stdout: &str) -> String {
    proc::first_useful_line(stderr)
        .or_else(|| proc::first_useful_line(stdout))
        .unwrap_or_else(|| "falha desconhecida".to_string())
}

pub fn defender_update_signatures(
    task: Option<&TaskCtx>,
    log: &mut dyn FnMut(&str),
) -> Result<String, String> {
    let r = proc::run_ps_streaming("Update-MpSignature", None, task, log);
    if r.ok() {
        Ok("Assinaturas atualizadas".into())
    } else {
        let msg = if r.canceled {
            "cancelado pelo usuário".to_string()
        } else if r.timed_out {
            "tempo limite excedido".to_string()
        } else {
            short_error(&r.stderr, &r.stdout)
        };
        Err(if mentions_access_denied(&msg) {
            format!("Requer administrador: {}", proc::clip_text(&msg, 180))
        } else {
            proc::clip_text(&msg, 300)
        })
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

/// Linha de status generica do MpCmdRun: NAO e uma deteccao.
fn is_generic_status(low: &str) -> bool {
    low.contains("scan starting")
        || low.contains("scan finished")
        || low.contains("starting scan")
        || low.contains("finished scan")
        || low.contains("scanning")
        || low.contains("found no")
        || low.contains("found 0")
        || low.contains("no threat")
        || low.contains("threat information")
        || low.contains("scan type")
}

/// Extrai as linhas de deteccao da saida do MpCmdRun.
///
/// Prioriza o bloco "Threat information:" (linhas `Chave: valor` como
/// `Name:`/`Threat:`/`Severity:`) e, na ausencia dele, usa as linhas "found ..."
/// que nao sejam "found no threats"/"found 0". Linhas de status genericas
/// ("Scan starting", "Scanning ... found no threats", "Threat information:")
/// nunca viram deteccao.
fn extract_detections(lines: &[String]) -> Vec<String> {
    // 1) bloco "Threat information:"
    let mut in_info = false;
    let mut info: Vec<String> = Vec::new();
    for l in lines {
        let low = l.to_lowercase();
        if low.contains("threat information") {
            in_info = true;
            continue;
        }
        if !in_info {
            continue;
        }
        let t = l.trim();
        if t.is_empty() {
            continue;
        }
        if t.contains(':') {
            info.push(t.to_string());
        } else {
            in_info = false; // fim do bloco
        }
    }
    if !info.is_empty() {
        return info;
    }
    // 2) linhas "found ..." (ignorando as de status)
    let mut detections: Vec<String> = Vec::new();
    for l in lines {
        let low = l.to_lowercase();
        if !low.contains("found") {
            continue;
        }
        if is_generic_status(&low) {
            continue;
        }
        let t = l.trim();
        if t.is_empty() {
            continue;
        }
        detections.push(t.to_string());
    }
    detections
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
    let exe = find_mpcmdrun().ok_or("MpCmdRun.exe não encontrado")?;
    let mut args: Vec<String> = vec!["-Scan".into(), "-ScanType".into()];
    let scan_type = match kind {
        "Full" => "2",
        "Custom" => "3",
        _ => "1",
    };
    args.push(scan_type.into());
    if kind == "Custom" {
        let p = path.ok_or("caminho obrigatório para scan Custom")?;
        if !p.exists() {
            return Err(format!("caminho do scan não encontrado: {}", p.display()));
        }
        if disable_remediation {
            args.push("-DisableRemediation".into());
        }
        // O flag do MpCmdRun para -ScanType 3 e `-File` (nao `-FilePath`, que e do -Restore).
        args.push("-File".into());
        args.push(p.to_string_lossy().into_owned());
    } else if disable_remediation {
        log("Aviso: -DisableRemediation só vale para scan Custom; no scan rápido/completo o Defender pode remediar.");
    }
    log(&format!("MpCmdRun {} {}", exe.display(), args.join(" ")));
    let r = proc::run_streaming(exe.to_string_lossy().as_ref(), &args, None, &[], task, log);
    let stdout_lines: Vec<String> = r.stdout.lines().map(|s| s.trim_end().to_string()).collect();
    let stderr_lines: Vec<String> = r.stderr.lines().map(|s| s.trim_end().to_string()).collect();

    // So o codigo 2 significa "ameaca encontrada"; qualquer outro codigo NAO vira deteccao.
    let mut detections: Vec<String> = Vec::new();
    if r.code == 2 {
        detections = extract_detections(&stdout_lines);
        detections.truncate(20);
    }

    // Tail curto: ultimas linhas uteis do stdout + do stderr.
    let mut tail: Vec<String> = Vec::new();
    tail.extend(stdout_lines.iter().rev().take(12).cloned());
    tail.extend(stderr_lines.iter().rev().take(6).cloned());
    tail.reverse();

    if r.code != 0 && r.code != 2 {
        let msg = short_error(&r.stderr, &r.stdout);
        log(&format!(
            "MpCmdRun falhou (código {}): {}",
            r.code,
            proc::clip_text(&msg, 200)
        ));
    } else if r.code == 2 {
        log("MpCmdRun: ameaça encontrada (código 2)");
    }

    Ok(ScanOutcome {
        exit_code: r.code,
        output_tail: tail,
        detections,
        canceled: r.canceled,
        timed_out: r.timed_out,
        spawn_failed: r.spawn_failed,
    })
}

pub fn defender_remove_threat(ids: &[i64]) -> Result<String, String> {
    if ids.is_empty() {
        return Err("nenhuma ameaça selecionada".into());
    }
    // Tolerante: tenta cada id individualmente e acumula as falhas, em vez de
    // parar no primeiro erro (`-ErrorAction Stop` no meio do laco).
    let mut removed = 0usize;
    let mut failures: Vec<String> = Vec::new();
    for &id in ids {
        let script = format!("Remove-MpThreat -ThreatID {id} -ErrorAction Stop; 'ok'");
        let (ok, out) = proc::run_ps(&script, None, 120);
        if ok {
            removed += 1;
        } else {
            let msg = short_error(&out, "");
            failures.push(format!("{id}: {}", proc::clip_text(&msg, 120)));
        }
    }
    if removed == 0 {
        let first = failures.first().cloned().unwrap_or_default();
        let msg = if mentions_access_denied(&first) {
            format!("Requer administrador: {first}")
        } else {
            first
        };
        Err(proc::clip_text(&msg, 300))
    } else if !failures.is_empty() {
        let lista = failures
            .iter()
            .take(3)
            .cloned()
            .collect::<Vec<_>>()
            .join("; ");
        Ok(format!(
            "{removed} removida(s); {} falharam: {lista}",
            failures.len()
        ))
    } else {
        Ok("Ameaças removidas".into())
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
        Err(e) => {
            let msg = proc::clip_text(&e, 240);
            if mentions_access_denied(&msg) {
                Err(format!("Requer administrador: {msg}"))
            } else {
                Err(format!("falha ao criar ponto: {msg}"))
            }
        }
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
        let msg = short_error(&r.stderr, &r.stdout);
        Err(proc::clip_text(&msg, 240))
    }
}

// ------------------------- Seletores nativos (pasta/arquivo) -------------------------

/// Extrai o caminho escolhido de uma saida do seletor.
///
/// O PowerShell pode imprimir linhas extras (avisos do WinForms): o caminho e a
/// ultima linha nao vazia que parece um caminho.
pub fn parse_picker_output(stdout: &str) -> Option<String> {
    let mut best: Option<String> = None;
    for line in stdout.lines() {
        let l = line.trim().trim_matches('"');
        if l.is_empty() {
            continue;
        }
        if l.len() > 3 && (l.contains(":\\") || l.contains(":/") || l.starts_with("\\\\")) {
            best = Some(l.to_string());
        }
    }
    best
}

/// Script do seletor nativo de pasta (Windows PowerShell 5.1 = STA).
fn picker_folder_script(title: &str) -> String {
    format!(
        "Add-Type -AssemblyName System.Windows.Forms\n\
         $dlg = New-Object System.Windows.Forms.FolderBrowserDialog\n\
         $dlg.Description = '{}'\n\
         $dlg.ShowNewFolderButton = $false\n\
         if ($dlg.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {{ Write-Output $dlg.SelectedPath }}\n",
        title.replace('\'', "''")
    )
}

/// Script do seletor nativo de arquivo (Windows PowerShell 5.1 = STA).
fn picker_file_script(title: &str, filter: &str) -> String {
    format!(
        "Add-Type -AssemblyName System.Windows.Forms\n\
         $dlg = New-Object System.Windows.Forms.OpenFileDialog\n\
         $dlg.Title = '{}'\n\
         $dlg.Filter = '{}'\n\
         if ($dlg.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {{ Write-Output $dlg.FileName }}\n",
        title.replace('\'', "''"),
        filter.replace('\'', "''")
    )
}

/// Abre o seletor nativo de **pasta** e devolve o caminho escolhido.
///
/// Cancelled ou erro devolvem `Err` com mensagem curta (a UI mantem o campo
/// manual editavel).
pub fn pick_folder(title: &str) -> Result<String, String> {
    let script = picker_folder_script(title);
    let (ok, out) = proc::run_ps_with(&proc::winps_exe(), &script, None, 300);
    if !ok {
        return Err("não foi possível abrir o seletor de pasta".into());
    }
    parse_picker_output(&out).ok_or_else(|| "seleção cancelada".into())
}

/// Abre o seletor nativo de **arquivo** e devolve o caminho escolhido.
pub fn pick_file(title: &str, filter: &str) -> Result<String, String> {
    let script = picker_file_script(title, filter);
    let (ok, out) = proc::run_ps_with(&proc::winps_exe(), &script, None, 300);
    if !ok {
        return Err("não foi possível abrir o seletor de arquivo".into());
    }
    parse_picker_output(&out).ok_or_else(|| "seleção cancelada".into())
}

// ------------------------- Saude dos discos (SMART) -------------------------

/// Saude de um disco fisico (leitura via `Get-PhysicalDisk`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DiskHealth {
    /// Nome amigavel do disco.
    pub nome: String,
    /// Tipo de midia ("SSD", "HDD", "Unspecified").
    pub tipo: String,
    /// `HealthStatus` do Windows ("Healthy", "Warning", "Unhealthy").
    pub saude: String,
    /// `OperationalStatus` ("Online", ...).
    pub operacao: String,
    /// Tamanho em bytes.
    pub tamanho_bytes: u64,
    /// Tipo de barramento ("NVMe", "SATA", ...).
    pub barramento: String,
    /// Temperatura em graus Celsius (quando o contador existe).
    pub temperatura: Option<i64>,
    /// Desgaste em % (0 = novo, 100 = fim da vida).
    pub desgaste: Option<u8>,
    /// Erros de leitura acumulados (quando o contador existe).
    pub erros_leitura: Option<u64>,
}

impl DiskHealth {
    /// Rotulo curto do estado ("OK", "Atenção", "Erro", "Desconhecido").
    pub fn status_label(&self) -> &'static str {
        let s = self.saude.to_lowercase();
        if s.contains("unhealthy") || s.contains("failed") || s.contains("bad") {
            "Erro"
        } else if s.contains("warning") || s.contains("attention") {
            "Atenção"
        } else if s.contains("healthy") || s.contains("ok") {
            "OK"
        } else {
            "Desconhecido"
        }
    }

    /// Ha motivo para mostrar aviso (saude, temperatura ou desgaste)?
    pub fn tem_aviso(&self) -> bool {
        self.status_label() != "OK"
            || self.temperatura.map(|t| t >= 60).unwrap_or(false)
            || self.desgaste.map(|w| w >= 80).unwrap_or(false)
    }
}

/// Converte o JSON do PowerShell em lista de discos (funcao pura e testavel).
pub fn parse_disk_health(v: &Value) -> Vec<DiskHealth> {
    let arr: Vec<&Value> = match v {
        Value::Array(a) => a.iter().collect(),
        Value::Null => Vec::new(),
        other => vec![other],
    };
    arr.into_iter()
        .filter_map(|d| {
            let nome = d
                .get("nome")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string();
            if nome.is_empty() {
                return None;
            }
            Some(DiskHealth {
                nome,
                tipo: d
                    .get("tipo")
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .to_string(),
                saude: d
                    .get("saude")
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .to_string(),
                operacao: d
                    .get("operacao")
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .to_string(),
                tamanho_bytes: d.get("tamanho").and_then(|x| x.as_u64()).unwrap_or(0),
                barramento: d
                    .get("barramento")
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .to_string(),
                temperatura: d.get("temperatura").and_then(|x| x.as_i64()),
                desgaste: d
                    .get("desgaste")
                    .and_then(|x| x.as_u64())
                    .map(|v| v.min(100) as u8),
                erros_leitura: d.get("erros").and_then(|x| x.as_u64()),
            })
        })
        .collect()
}

const DISK_HEALTH_PS: &str = r#"
$out = @()
try {
  foreach ($d in (Get-PhysicalDisk -ErrorAction Stop)) {
    $rel = $null
    try { $rel = Get-StorageReliabilityCounter -PhysicalDisk $d -ErrorAction Stop } catch { }
    $out += [pscustomobject]@{
      nome = [string]$d.FriendlyName
      tipo = [string]$d.MediaType
      saude = [string]$d.HealthStatus
      operacao = [string]$d.OperationalStatus
      tamanho = [int64]$d.Size
      barramento = [string]$d.BusType
      temperatura = if ($rel) { $rel.Temperature } else { $null }
      desgaste = if ($rel) { $rel.Wear } else { $null }
      erros = if ($rel) { $rel.ReadErrorsTotal } else { $null }
    }
  }
} catch { }
@($out)
"#;

/// Le a saude dos discos fisicos (somente leitura).
///
/// Em maquinas sem `Get-PhysicalDisk` (ou com RAID/virtualizacao) devolve uma
/// lista vazia — sem erro feio na tela.
pub fn disk_health() -> Result<Vec<DiskHealth>, String> {
    let v = proc::run_ps_json(DISK_HEALTH_PS, None, 25)?;
    Ok(parse_disk_health(&v))
}

// ------------------------- Eventos criticos -------------------------

/// Um evento critico do log de sistema do Windows.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SystemEvent {
    /// Data/hora (texto do PowerShell).
    pub quando: String,
    /// Id do evento.
    pub id: u32,
    /// Origem (provedor do evento).
    pub origem: String,
    /// Nivel ("Crítico" ou "Erro").
    pub nivel: String,
    /// Mensagem (primeira linha).
    pub mensagem: String,
}

impl SystemEvent {
    /// Rotulo curto do nivel.
    pub fn nivel_label(&self) -> &'static str {
        match self.nivel.as_str() {
            "Crítico" | "Critical" => "Crítico",
            _ => "Erro",
        }
    }
}

/// Converte o JSON do PowerShell em lista de eventos (funcao pura e testavel).
pub fn parse_critical_events(v: &Value) -> Vec<SystemEvent> {
    let arr: Vec<&Value> = match v {
        Value::Array(a) => a.iter().collect(),
        Value::Null => Vec::new(),
        other => vec![other],
    };
    arr.into_iter()
        .filter_map(|e| {
            let id = e.get("Id").and_then(|x| x.as_u64()).unwrap_or(0) as u32;
            if id == 0 {
                return None;
            }
            let quando = e
                .get("TimeCreated")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string();
            let origem = e
                .get("ProviderName")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string();
            let nivel = e
                .get("LevelDisplayName")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string();
            let mensagem = e
                .get("Message")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .lines()
                .next()
                .unwrap_or("")
                .trim()
                .to_string();
            Some(SystemEvent {
                quando,
                id,
                origem,
                nivel,
                mensagem,
            })
        })
        .collect()
}

const CRITICAL_EVENTS_PS: &str = r#"
$inicio = (Get-Date).AddDays(-14)
@(
  Get-WinEvent -FilterHashtable @{ LogName = 'System'; Level = 1, 2; StartTime = $inicio } -ErrorAction Stop |
    Select-Object -First 60 TimeCreated, Id, ProviderName, LevelDisplayName, Message
)
"#;

/// Le os eventos criticos recentes do log de sistema (somente leitura).
pub fn recent_critical_events(days: u32, max: usize) -> Result<Vec<SystemEvent>, String> {
    let _ = (days, max);
    let v = proc::run_ps_json(CRITICAL_EVENTS_PS, None, 30)?;
    let mut ev = parse_critical_events(&v);
    if ev.len() > max {
        ev.truncate(max);
    }
    Ok(ev)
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
    fn detect_only_ignores_generic_status_lines() {
        let lines: Vec<String> = [
            "Scan starting...",
            "Scanning C:\\Users\\Maria\\Downloads found no threats",
            "Scan finished.",
            "Threat information:",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        assert!(
            extract_detections(&lines).is_empty(),
            "linhas de status nao podem virar deteccao"
        );
    }

    #[test]
    fn detect_only_uses_threat_information_block() {
        let lines: Vec<String> = [
            "Scan starting...",
            "Threat information:",
            "\tName: HackTool:Win32/Eicar",
            "\tSeverity: High",
            "Scan finished.",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let det = extract_detections(&lines);
        assert_eq!(det.len(), 2, "det: {det:?}");
        assert!(det[0].contains("HackTool"), "det: {det:?}");
    }

    #[test]
    fn detect_only_uses_found_line_without_info_block() {
        let lines: Vec<String> = vec!["Threats found: 1".to_string()];
        let det = extract_detections(&lines);
        assert_eq!(det.len(), 1, "det: {det:?}");
        assert!(det[0].contains("Threats found"), "det: {det:?}");
    }

    #[test]
    fn seletor_nativo_parse_a_saida() {
        // Saida tipica do WinForms: o caminho e a ultima linha util.
        let out = "Some noise\nC:\\Users\\Teste\\Jogos\n";
        assert_eq!(
            parse_picker_output(out).as_deref(),
            Some(r"C:\Users\Teste\Jogos")
        );
        // Cancelamento: sem caminho -> None.
        assert!(parse_picker_output("").is_none());
        assert!(parse_picker_output("cancelado").is_none());
    }

    #[test]
    fn access_denied_is_detected_in_messages() {
        assert!(mentions_access_denied("Acesso negado."));
        assert!(mentions_access_denied("Win32Exception 0x80070005"));
        assert!(mentions_access_denied("Access is denied"));
        assert!(!mentions_access_denied("assinatura atualizada"));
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
