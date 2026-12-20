//! Baixar e instalar o **TronScript** a partir da fonte oficial (bmrf.org).
//!
//! Fluxo seguro (sempre com confirmacao do usuario):
//! 1. le o indice oficial (`https://www.bmrf.org/repos/tron/`) e escolhe a
//!    **maior versao**;
//! 2. le o `sha256sums.txt` (formato hashdeep: `tamanho,sha256,arquivo`) e
//!    exige o **SHA-256** do arquivo escolhido;
//! 3. baixa o `.exe` com streaming (progresso + cancelamento), calculando o
//!    SHA-256 **durante** a escrita e conferindo no fim;
//! 4. extrai o pacote com o **7-Zip** (`7z x`) — o `.exe` e um SFX: ele
//!    **nunca** e executado;
//! 5. localiza a subpasta com `tron.bat` e instala numa **pasta gerenciada**
//!    do app, guardando a versao anterior (`.old`).
//!
//! A instalacao do usuario (em `Downloads`, etc.) **nunca** e apagada.
//! O **Hydra** nao faz parte deste fluxo (o app nao baixa o Hydra).

use crate::core::paths;
use crate::core::proc;
use crate::core::tasks::TaskCtx;
use regex::Regex;
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Base oficial dos arquivos do TronScript (unica origem aceita).
pub const TRON_BASE_URL: &str = "https://www.bmrf.org/repos/tron/";
/// User-Agent das consultas.
const USER_AGENT: &str = "pc-sentinel/1.1";
/// Limite do download (600 MB — o pacote do v13 tem ~431 MB).
pub const MAX_DOWNLOAD_BYTES: u64 = 600 * 1024 * 1024;
/// Espaco livre recomendado antes de baixar (~1,5 GB).
pub const MIN_FREE_BYTES: u64 = 1_500 * 1024 * 1024;

/// Uma entrada do indice oficial (ainda sem checksum).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexEntry {
    /// Versao (sem o "v"): "13.0.0".
    pub version: String,
    /// Data do release ("2026-11-05").
    pub date: String,
    /// Nome do arquivo ("Tron v13.0.0 (2026-11-05).exe").
    pub file: String,
}

/// Uma versao do TronScript pronta para baixar (com tamanho e SHA-256).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TronRelease {
    /// Versao (sem o "v").
    pub version: String,
    /// Data do release.
    pub date: String,
    /// Nome do arquivo.
    pub file: String,
    /// URL oficial (sempre `https://www.bmrf.org/repos/tron/...`).
    pub url: String,
    /// Tamanho em bytes (do `sha256sums.txt`).
    pub size: u64,
    /// SHA-256 (64 caracteres hex).
    pub sha256: String,
}

/// Uma linha do `sha256sums.txt` (formato hashdeep).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HashdeepEntry {
    pub size: u64,
    pub sha256: String,
    pub file: String,
}

// ------------------------------- Parsing (puro) -------------------------------

/// Decodifica `%20` e friends.
pub fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = (bytes[i + 1] as char).to_digit(16);
            let lo = (bytes[i + 2] as char).to_digit(16);
            if let (Some(h), Some(l)) = (hi, lo) {
                out.push((h * 16 + l) as u8);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Codifica um nome de arquivo para a URL (espaco vira `%20`).
///
/// Mantem os caracteres que sao validos no caminho de uma URL
/// (`A-Z a-z 0-9 - . _ ~ ( ) ! * '`).
pub fn percent_encode_path(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.as_bytes() {
        let c = *b as char;
        if c.is_ascii_alphanumeric() || "-._~()!*'".contains(c) {
            out.push(c);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

/// Interpreta o nome do release: `Tron v13.0.0 (2026-11-05).exe`.
pub fn parse_release_name(name: &str) -> Option<(String, String)> {
    let re =
        Regex::new(r"(?i)^tron\s*v(\d+)\.(\d+)\.(\d+)\s*\((\d{4}-\d{2}-\d{2})\)\.exe$").ok()?;
    let cap = re.captures(name.trim())?;
    Some((
        format!("{}.{}.{}", &cap[1], &cap[2], &cap[3]),
        cap[4].to_string(),
    ))
}

/// Le o indice HTML oficial e devolve as versoes encontradas.
///
/// Aceita `href` com ou sem encoding (`%20`), ignora links de outros hosts e
/// arquivos que nao sejam o pacote do Tron.
pub fn parse_index(html: &str) -> Vec<IndexEntry> {
    let re = match Regex::new(r#"(?i)href\s*=\s*["']([^"']+)["']"#) {
        Ok(r) => r,
        Err(_) => return Vec::new(),
    };
    let mut out: Vec<IndexEntry> = Vec::new();
    for cap in re.captures_iter(html) {
        let raw = cap.get(1).map(|m| m.as_str()).unwrap_or("");
        // Link absoluto: so a fonte oficial vale.
        if raw.contains("://") && !raw.starts_with(TRON_BASE_URL) {
            continue;
        }
        let decoded = percent_decode(raw);
        // So o nome do arquivo (sem caminho).
        let name = decoded.rsplit('/').next().unwrap_or("").trim().to_string();
        if name.is_empty() {
            continue;
        }
        // Rejeita caminhos/hosts estranhos.
        if name.contains('\\') || name.contains("..") {
            continue;
        }
        let Some((version, date)) = parse_release_name(&name) else {
            continue;
        };
        if out.iter().any(|e| e.file.eq_ignore_ascii_case(&name)) {
            continue;
        }
        out.push(IndexEntry {
            version,
            date,
            file: name,
        });
    }
    out
}

/// Le o `sha256sums.txt` (formato hashdeep: `tamanho,sha256,arquivo`).
pub fn parse_sha256sums(text: &str) -> Vec<HashdeepEntry> {
    let mut out = Vec::new();
    for line in text.lines() {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        let mut parts = l.splitn(3, ',');
        let Some(size) = parts.next().and_then(|s| s.trim().parse::<u64>().ok()) else {
            continue;
        };
        let Some(sha) = parts.next().map(|s| s.trim().to_ascii_lowercase()) else {
            continue;
        };
        let Some(file) = parts.next().map(|s| s.trim().to_string()) else {
            continue;
        };
        if sha.len() != 64 || !sha.chars().all(|c| c.is_ascii_hexdigit()) {
            continue;
        }
        if file.is_empty() {
            continue;
        }
        out.push(HashdeepEntry {
            size,
            sha256: sha,
            file,
        });
    }
    out
}

/// Procura a entrada do hashdeep que casa com o arquivo.
pub fn find_hashdeep<'a>(entries: &'a [HashdeepEntry], file: &str) -> Option<&'a HashdeepEntry> {
    entries.iter().find(|e| e.file.eq_ignore_ascii_case(file))
}

/// Compara duas versoes "13.0.0" (numericamente, por parte).
pub fn compare_version(a: &str, b: &str) -> std::cmp::Ordering {
    let pa: Vec<u64> = a
        .split('.')
        .map(|p| p.trim().parse::<u64>().unwrap_or(0))
        .collect();
    let pb: Vec<u64> = b
        .split('.')
        .map(|p| p.trim().parse::<u64>().unwrap_or(0))
        .collect();
    let n = pa.len().max(pb.len());
    for i in 0..n {
        let x = pa.get(i).copied().unwrap_or(0);
        let y = pb.get(i).copied().unwrap_or(0);
        match x.cmp(&y) {
            std::cmp::Ordering::Equal => {}
            other => return other,
        }
    }
    std::cmp::Ordering::Equal
}

/// URL oficial de download (sempre HTTPS no host oficial).
///
/// Recusa qualquer caminho/host diferente — o app so baixa da fonte oficial.
pub fn official_url(file: &str) -> Option<String> {
    let f = file.trim();
    if f.is_empty()
        || f.contains('/')
        || f.contains('\\')
        || f.contains("..")
        || f.contains(':')
        || f.contains('?')
        || f.contains('#')
    {
        return None;
    }
    Some(format!("{TRON_BASE_URL}{}", percent_encode_path(f)))
}

/// Junta o indice com os hashes e devolve a **maior** versao pronta.
pub fn pick_latest(entries: &[IndexEntry], hashes: &[HashdeepEntry]) -> Option<TronRelease> {
    let mut best: Option<TronRelease> = None;
    for e in entries {
        let Some(h) = find_hashdeep(hashes, &e.file) else {
            continue; // sem checksum oficial: nao pode baixar
        };
        let Some(url) = official_url(&e.file) else {
            continue;
        };
        let rel = TronRelease {
            version: e.version.clone(),
            date: e.date.clone(),
            file: e.file.clone(),
            url,
            size: h.size,
            sha256: h.sha256.clone(),
        };
        best = Some(match best {
            None => rel,
            Some(b) => {
                if compare_version(&rel.version, &b.version) == std::cmp::Ordering::Greater {
                    rel
                } else {
                    b
                }
            }
        });
    }
    best
}

// --------------------------------- Rede ----------------------------------

/// Agente HTTP com timeouts generosos (o link oficial e lento).
fn agent() -> ureq::Agent {
    ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(20))
        .timeout_read(Duration::from_secs(120))
        .timeout_write(Duration::from_secs(60))
        .user_agent(USER_AGENT)
        .build()
}

/// Baixa um texto (indice/checksum).
fn get_text(ag: &ureq::Agent, url: &str) -> Result<String, String> {
    let resp = ag
        .get(url)
        .set("User-Agent", USER_AGENT)
        .call()
        .map_err(|e| format!("falha ao consultar {url}: {e}"))?;
    let mut text = String::new();
    resp.into_reader()
        .read_to_string(&mut text)
        .map_err(|e| format!("resposta ilegível de {url}: {e}"))?;
    Ok(text)
}

/// Consulta a fonte oficial e devolve a maior versao com checksum.
pub fn fetch_latest_tron() -> Result<TronRelease, String> {
    let ag = agent();
    let html = get_text(&ag, TRON_BASE_URL)?;
    let entries = parse_index(&html);
    if entries.is_empty() {
        return Err("nenhuma versão do TronScript encontrada na fonte oficial".into());
    }
    let sums = get_text(&ag, &format!("{TRON_BASE_URL}sha256sums.txt"))?;
    let hashes = parse_sha256sums(&sums);
    pick_latest(&entries, &hashes).ok_or_else(|| {
        "nenhuma versão com checksum oficial foi encontrada (sha256sums.txt)".to_string()
    })
}

/// Espaco livre (em bytes) na unidade onde a pasta esta.
pub fn free_space_bytes(path: &Path) -> Option<u64> {
    let p = path.display().to_string().replace('\'', "''");
    let script = format!(
        "$p = '{p}'; \
         $r = [System.IO.Path]::GetPathRoot($p); \
         $d = (Get-CimInstance Win32_LogicalDisk -ErrorAction SilentlyContinue | \
               Where-Object {{ $_.DeviceID -eq $r.TrimEnd('\\') }} | \
               Select-Object -First 1 -ExpandProperty FreeSpace); \
         if ($null -eq $d) {{ 0 }} else {{ [int64]$d }}"
    );
    match proc::run_ps_json(&script, None, 25) {
        Ok(v) => v.as_u64(),
        Err(_) => None,
    }
}

/// Resultado de um download conferido.
#[derive(Debug, Clone)]
pub struct DownloadOutcome {
    /// Caminho do arquivo baixado (ja verificado).
    pub path: PathBuf,
    /// SHA-256 conferido.
    pub sha256: String,
    /// Bytes baixados.
    pub bytes: u64,
}

/// Baixa o pacote do TronScript, conferindo o SHA-256 durante a escrita.
///
/// `progress(done, total, texto)` recebe o progresso; o `TaskCtx` (quando
/// informado) permite cancelar (o parcial e apagado).
pub fn download_and_verify(
    rel: &TronRelease,
    dest_dir: &Path,
    task: Option<&TaskCtx>,
    progress: &mut dyn FnMut(u64, u64, &str),
) -> Result<DownloadOutcome, String> {
    // A URL tem de ser a oficial (defesa extra).
    let url = official_url(&rel.file).ok_or("arquivo do Tron fora da fonte oficial")?;
    std::fs::create_dir_all(dest_dir).map_err(|e| format!("criar pasta de downloads: {e}"))?;

    if let Some(free) = free_space_bytes(dest_dir) {
        if free < MIN_FREE_BYTES {
            return Err(format!(
                "espaço livre insuficiente ({} MB; são necessários ~1,5 GB)",
                free / 1024 / 1024
            ));
        }
    }

    let tmp = dest_dir.join(format!("tron-{}.exe.tmp", rel.version));
    let _ = std::fs::remove_file(&tmp);

    let ag = agent();
    let resp = ag
        .get(&url)
        .set("User-Agent", USER_AGENT)
        .call()
        .map_err(|e| format!("falha ao baixar o TronScript: {e}"))?;
    let total = resp
        .header("Content-Length")
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(rel.size);

    let mut reader = resp.into_reader();
    let mut f =
        std::fs::File::create(&tmp).map_err(|e| format!("criar arquivo temporário: {e}"))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 256 * 1024];
    let mut done = 0u64;
    loop {
        if let Some(t) = task {
            if t.cancelled() {
                let _ = std::fs::remove_file(&tmp);
                return Err("cancelado".into());
            }
        }
        let n = reader
            .read(&mut buf)
            .map_err(|e| format!("falha na leitura do download: {e}"))?;
        if n == 0 {
            break;
        }
        f.write_all(&buf[..n])
            .map_err(|e| format!("falha ao gravar o download: {e}"))?;
        hasher.update(&buf[..n]);
        done += n as u64;
        if done > MAX_DOWNLOAD_BYTES {
            let _ = std::fs::remove_file(&tmp);
            return Err("download maior que o limite permitido (600 MB)".into());
        }
        progress(
            done,
            total,
            &format!(
                "Baixando Tron v{}… {}/{} MB",
                rel.version,
                done / 1024 / 1024,
                total.max(1) / 1024 / 1024
            ),
        );
    }
    f.flush().map_err(|e| format!("gravar o download: {e}"))?;
    drop(f);

    let sha = format!("{:x}", hasher.finalize());
    if !sha.eq_ignore_ascii_case(&rel.sha256) {
        let _ = std::fs::remove_file(&tmp);
        return Err("SHA-256 divergente — download descartado".into());
    }
    if rel.size > 0 {
        let real = std::fs::metadata(&tmp).map(|m| m.len()).unwrap_or(0);
        if real != rel.size {
            let _ = std::fs::remove_file(&tmp);
            return Err("tamanho do download diferente do oficial — descartado".into());
        }
    }

    let destino = dest_dir.join(&rel.file);
    let _ = std::fs::remove_file(&destino);
    std::fs::rename(&tmp, &destino).map_err(|e| format!("renomear o download: {e}"))?;
    Ok(DownloadOutcome {
        path: destino,
        sha256: sha,
        bytes: done,
    })
}

// ------------------------------ 7-Zip / instalacao ------------------------------

/// Procura o `7z.exe` instalado (Program Files, LOCALAPPDATA ou PATH).
pub fn find_7zip() -> Option<PathBuf> {
    let fixos = [
        r"C:\Program Files\7-Zip\7z.exe",
        r"C:\Program Files (x86)\7-Zip\7z.exe",
    ];
    for c in fixos {
        let p = PathBuf::from(c);
        if p.is_file() {
            return Some(p);
        }
    }
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        let p = PathBuf::from(local)
            .join("Programs")
            .join("7-Zip")
            .join("7z.exe");
        if p.is_file() {
            return Some(p);
        }
    }
    if let Ok(path) = std::env::var("PATH") {
        for dir in path.split(';') {
            if dir.trim().is_empty() {
                continue;
            }
            let p = PathBuf::from(dir).join("7z.exe");
            if p.is_file() {
                return Some(p);
            }
        }
    }
    None
}

/// Procura (ate 3 niveis) a pasta que contem `tron.bat`.
pub fn find_tron_dir(root: &Path) -> Option<PathBuf> {
    if root.join("tron.bat").is_file() {
        return Some(root.to_path_buf());
    }
    fn search(dir: &Path, depth: usize) -> Option<PathBuf> {
        if depth == 0 {
            return None;
        }
        let Ok(rd) = std::fs::read_dir(dir) else {
            return None;
        };
        let mut subs: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
        subs.sort();
        for p in subs {
            if !p.is_dir() {
                continue;
            }
            if p.join("tron.bat").is_file() {
                return Some(p);
            }
            if let Some(f) = search(&p, depth - 1) {
                return Some(f);
            }
        }
        None
    }
    search(root, 3)
}

/// Extrai o pacote (SFX do 7-Zip) e devolve a pasta com `tron.bat`.
///
/// O `.exe` **nunca** e executado: e extraido como arquivo.
pub fn extract_tron(
    exe: &Path,
    staging: &Path,
    task: Option<&TaskCtx>,
    log: &mut dyn FnMut(&str),
) -> Result<PathBuf, String> {
    let seven =
        find_7zip().ok_or("7-Zip não encontrado — instale o 7-Zip para instalar o TronScript")?;
    let _ = std::fs::remove_dir_all(staging);
    std::fs::create_dir_all(staging).map_err(|e| format!("criar pasta de extração: {e}"))?;
    let args = vec![
        "x".to_string(),
        "-y".to_string(),
        format!("-o{}", staging.display()),
        "-bso0".to_string(),
        "-bsp0".to_string(),
        exe.display().to_string(),
    ];
    log("Extraindo o pacote com o 7-Zip (o instalador não é executado)…");
    let r = proc::run_streaming(&seven.display().to_string(), &args, None, &[], task, log);
    if !r.ok() {
        return Err(if r.canceled {
            "cancelado".into()
        } else {
            format!(
                "falha na extração (7-Zip): {}",
                proc::clip_text(&r.stderr, 200)
            )
        });
    }
    find_tron_dir(staging).ok_or_else(|| "o pacote extraído não contém um tron.bat".to_string())
}

/// Pasta gerenciada do app onde o TronScript fica instalado.
pub fn managed_tron_dir() -> PathBuf {
    paths::data_dir().join("tron")
}

/// Pasta do backup da versao gerenciada anterior.
pub fn backup_tron_dir(dest: &Path) -> PathBuf {
    let name = dest
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "tron".to_string());
    dest.parent()
        .map(|p| p.join(format!("{name}.old")))
        .unwrap_or_else(|| PathBuf::from(format!("{name}.old")))
}

/// Copia uma pasta recursivamente.
fn copy_dir(src: &Path, dest: &Path) -> Result<(), String> {
    std::fs::create_dir_all(dest).map_err(|e| format!("criar pasta: {e}"))?;
    let rd = std::fs::read_dir(src).map_err(|e| format!("ler pasta: {e}"))?;
    for e in rd.flatten() {
        let from = e.path();
        let to = dest.join(e.file_name());
        if from.is_dir() {
            copy_dir(&from, &to)?;
        } else {
            std::fs::copy(&from, &to).map_err(|e| format!("copiar arquivo: {e}"))?;
        }
    }
    Ok(())
}

/// Instala a pasta do Tron na pasta gerenciada (guardando a anterior).
///
/// A instalacao do usuario (em `Downloads`, etc.) **nao** e tocada.
pub fn install_managed(src: &Path, dest: &Path) -> Result<(), String> {
    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("criar pasta gerenciada: {e}"))?;
    }
    // Guarda (1) backup da versao gerenciada anterior.
    if dest.exists() {
        let backup = backup_tron_dir(dest);
        let _ = std::fs::remove_dir_all(&backup);
        std::fs::rename(dest, &backup)
            .map_err(|e| format!("guardar a versão anterior do Tron: {e}"))?;
    }
    match std::fs::rename(src, dest) {
        Ok(()) => Ok(()),
        Err(_) => {
            // Pastas em volumes diferentes: copia.
            copy_dir(src, dest)?;
            let _ = std::fs::remove_dir_all(src);
            Ok(())
        }
    }
}

/// Resultado da instalacao do Tron.
#[derive(Debug, Clone)]
pub struct InstallOutcome {
    /// Pasta gerenciada onde o Tron foi instalado.
    pub dest: PathBuf,
    /// Versao instalada.
    pub version: String,
    /// SHA-256 do pacote baixado.
    pub sha256: String,
    /// Caminho do pacote baixado (fica em `data/updates`).
    pub package: PathBuf,
}

/// Baixa, confere, extrai e instala o TronScript (fluxo completo).
///
/// Faz tudo em background: o `TaskCtx` permite cancelar (o parcial e apagado e
/// o 7-Zip e encerrado).
pub fn install_latest_tron(
    rel: &TronRelease,
    task: Option<&TaskCtx>,
    progress: &mut dyn FnMut(u64, u64, &str),
    log: &mut dyn FnMut(&str),
) -> Result<InstallOutcome, String> {
    let updates = paths::data_dir().join("updates");
    let staging = paths::data_dir().join("updates").join("tron-staging");
    let dest = managed_tron_dir();

    log(&format!(
        "Baixando o Tron v{} ({:.0} MB) da fonte oficial…",
        rel.version,
        rel.size as f64 / 1024.0 / 1024.0
    ));
    let down = download_and_verify(rel, &updates, task, progress)?;
    log(&format!("SHA-256 conferido: {}", down.sha256));

    if let Some(t) = task {
        if t.cancelled() {
            return Err("cancelado".into());
        }
    }

    let tron_dir = extract_tron(&down.path, &staging, task, log)?;
    if let Some(t) = task {
        if t.cancelled() {
            let _ = std::fs::remove_dir_all(&staging);
            return Err("cancelado".into());
        }
    }

    install_managed(&tron_dir, &dest)?;
    let _ = std::fs::remove_dir_all(&staging);

    Ok(InstallOutcome {
        dest,
        version: rel.version.clone(),
        sha256: down.sha256,
        package: down.path,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const HTML: &str = r#"
<html><body>
<a href="Tron%20v13.0.0%20(2026-11-05).exe">Tron v13.0.0 (2026-11-05).exe</a>
<a href="Tron v12.0.8 (2025-01-02).exe">Tron v12.0.8 (2025-01-02).exe</a>
<a href="Tron v13.0.0 (2026-11-05).torrent">torrent</a>
<a href="sha256sums.txt">sha256</a>
<a href="https://outro-site.example/Tron v99.0.0 (2027-01-01).exe">fora</a>
</body></html>
"#;

    const SUMS: &str = "451579683,4806f37a1b9175886163de3bf9f8a6a0a9e673e939f77e234dfcc9fd91aa3905,Tron v13.0.0 (2026-11-05).exe\n\
123456789,0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef,Tron v12.0.8 (2025-01-02).exe\n\
linha,nao,valida\n";

    #[test]
    fn le_o_indice_e_so_aceita_o_pacote_do_tron() {
        let e = parse_index(HTML);
        assert_eq!(e.len(), 2, "entradas: {:?}", e);
        assert_eq!(e[0].version, "13.0.0");
        assert_eq!(e[0].date, "2026-11-05");
        assert_eq!(e[0].file, "Tron v13.0.0 (2026-11-05).exe");
        assert_eq!(e[1].version, "12.0.8");
    }

    #[test]
    fn le_o_sha256sums_no_formato_hashdeep() {
        let h = parse_sha256sums(SUMS);
        assert_eq!(h.len(), 2, "entradas: {:?}", h);
        assert_eq!(h[0].size, 451_579_683);
        assert_eq!(
            h[0].sha256,
            "4806f37a1b9175886163de3bf9f8a6a0a9e673e939f77e234dfcc9fd91aa3905"
        );
        assert_eq!(h[0].file, "Tron v13.0.0 (2026-11-05).exe");
        // Linhas invalidas sao ignoradas.
        assert!(parse_sha256sums("abc,def,ghi").is_empty());
        assert!(parse_sha256sums("10,zz,file.exe").is_empty());
    }

    #[test]
    fn escolhe_a_maior_versao_com_checksum() {
        let e = parse_index(HTML);
        let h = parse_sha256sums(SUMS);
        let best = pick_latest(&e, &h).expect("deve achar o v13");
        assert_eq!(best.version, "13.0.0");
        assert_eq!(best.size, 451_579_683);
        assert_eq!(
            best.sha256,
            "4806f37a1b9175886163de3bf9f8a6a0a9e673e939f77e234dfcc9fd91aa3905"
        );
        assert!(best.url.starts_with(TRON_BASE_URL));
        assert!(best.url.contains("Tron%20v13.0.0%20(2026-11-05).exe"));
        assert!(!best.url.contains("http://"));
    }

    #[test]
    fn sem_checksum_nao_ha_release() {
        let e = parse_index(HTML);
        assert!(pick_latest(&e, &[]).is_none());
    }

    #[test]
    fn url_oficial_recusa_host_e_caminho_diferentes() {
        assert!(official_url("Tron v13.0.0 (2026-11-05).exe").is_some());
        assert!(official_url("../segredo.exe").is_none());
        assert!(official_url("sub/pasta/x.exe").is_none());
        assert!(official_url("x.exe").is_some());
        // Hosts externos nunca passam.
        let u = official_url("Tron v13.0.0 (2026-11-05).exe").unwrap();
        assert!(u.starts_with("https://www.bmrf.org/repos/tron/"));
        assert!(!u.contains("http://"));
    }

    #[test]
    fn compara_versoes_numericamente() {
        use std::cmp::Ordering;
        assert_eq!(compare_version("13.0.0", "12.0.8"), Ordering::Greater);
        assert_eq!(compare_version("12.0.8", "13.0.0"), Ordering::Less);
        assert_eq!(compare_version("13.0.0", "13.0.0"), Ordering::Equal);
        assert_eq!(compare_version("9.9.9", "10.0.0"), Ordering::Less);
    }

    #[test]
    fn percent_encode_e_decode() {
        assert_eq!(percent_decode("Tron%20v13.0.0"), "Tron v13.0.0");
        assert_eq!(percent_encode_path("Tron v13"), "Tron%20v13");
    }

    #[test]
    fn pasta_gerenciada_e_backup() {
        let d = managed_tron_dir();
        assert!(d.ends_with("tron"));
        let b = backup_tron_dir(&d);
        assert!(b.to_string_lossy().contains("tron.old"));
    }

    #[test]
    fn localiza_a_pasta_com_tron_bat() {
        let base = std::env::temp_dir().join(format!("pcs-tron-extract-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let staging = base.join("staging");
        let inner = staging.join("integrity_verification");
        let tron = staging.join("tron");
        std::fs::create_dir_all(&inner).unwrap();
        std::fs::create_dir_all(&tron).unwrap();
        std::fs::write(tron.join("tron.bat"), "@echo off").unwrap();
        std::fs::write(inner.join("readme.txt"), "x").unwrap();
        let achado = find_tron_dir(&staging).expect("deve achar a pasta do tron");
        assert_eq!(achado.file_name().unwrap().to_string_lossy(), "tron");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn instala_guardando_a_versao_anterior() {
        let base = std::env::temp_dir().join(format!("pcs-tron-install-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let src = base.join("src");
        let dest = base.join("gerenciado");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(src.join("tron.bat"), "novo").unwrap();
        std::fs::create_dir_all(&dest).unwrap();
        std::fs::write(dest.join("tron.bat"), "antigo").unwrap();
        install_managed(&src, &dest).unwrap();
        assert_eq!(
            std::fs::read_to_string(dest.join("tron.bat")).unwrap(),
            "novo"
        );
        let backup = backup_tron_dir(&dest);
        assert!(backup.exists(), "o backup da versão anterior deve existir");
        assert_eq!(
            std::fs::read_to_string(backup.join("tron.bat")).unwrap(),
            "antigo"
        );
        let _ = std::fs::remove_dir_all(&base);
    }
}
