//! Motor do TronScript: descoberta, parser de switches/settings, plano, overlay e execucao.
use chrono::Local;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};

use crate::core::{paths, proc};

pub const TOOL_HINTS: &[(&str, &str)] = &[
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
];

const EXCLUDED_SWITCH_VARS: &[&str] = &["CONFIG_DUMP", "HELP"];
const PRESERVE_VARS: &[&str] = &[
    "PRESERVE_MALWAREBYTES",
    "PRESERVE_POWER_SCHEME",
    "PRESERVE_METRO_APPS",
];

/// Serializa as escritas em disco (historico, perfis, overlay) dentro do processo.
static WRITE_LOCK: OnceLock<Mutex<()>> = OnceLock::new();
/// Contador para nomes de arquivo temporario unicos.
static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn write_lock() -> &'static Mutex<()> {
    WRITE_LOCK.get_or_init(|| Mutex::new(()))
}

/// Remove o prefixo verbatim (`\\?\`) que o `canonicalize` do Windows devolve.
/// `cmd.exe`, `start` e `current_dir` nao lidam bem com esse prefixo.
fn strip_verbatim_prefix(path: &Path) -> PathBuf {
    let raw = path.to_string_lossy();
    let Some(rest) = raw.strip_prefix(r"\\?\") else {
        return path.to_path_buf();
    };
    // `\\?\UNC\servidor\share` volta a ser `\\servidor\share`.
    if let Some(unc) = rest.strip_prefix(r"UNC\") {
        return PathBuf::from(format!(r"\\{unc}"));
    }
    PathBuf::from(rest)
}

/// Caminho absoluto de um binario do System32 (evita binary planting via PATH).
fn system32_binary(name: &str) -> String {
    if let Ok(root) = std::env::var("SystemRoot") {
        if !root.trim().is_empty() {
            let candidate = PathBuf::from(&root).join("System32").join(name);
            if candidate.exists() {
                return candidate.to_string_lossy().into_owned();
            }
        }
    }
    name.to_string()
}

/// Switch aceito na linha de comando do Tron: `-a`, `-sdb`, ...
/// Qualquer outra coisa e recusada (o `cmd.exe` interpretaria metacaracteres).
fn is_safe_switch(arg: &str) -> bool {
    let Some(rest) = arg.strip_prefix('-') else {
        return false;
    };
    !rest.is_empty() && rest.chars().all(|c| c.is_ascii_alphanumeric())
}

/// Regex do nome de variavel aceito no overlay do `tron_settings.bat`.
fn re_var_name() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[A-Z][A-Z0-9_]+$").unwrap())
}

/// Valor aceito no overlay: apenas alfanumericos, espaco e `.:\/-`.
/// Rejeita vazio, quebras de linha e metacaracteres do `cmd` (`&|<>^%!`).
fn is_safe_var_value(value: &str) -> bool {
    if value.is_empty() {
        return false;
    }
    value
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '.' | ':' | '\\' | '/' | '-'))
}

/// Escrita atomica: grava em arquivo temporario e renomeia por cima do destino.
fn write_atomic(path: &Path, data: &[u8]) -> Result<(), String> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."));
    let name = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "arquivo".to_string());
    let seq = TMP_COUNTER.fetch_add(1, Ordering::SeqCst);
    let tmp = parent.join(format!(".{name}.tmp-{}-{seq}", std::process::id()));
    {
        let mut f = std::fs::File::create(&tmp).map_err(|e| e.to_string())?;
        f.write_all(data).map_err(|e| e.to_string())?;
        let _ = f.sync_all();
    }
    match std::fs::rename(&tmp, path) {
        Ok(()) => Ok(()),
        Err(_) => {
            // O destino pode estar aberto por outro processo (o Tron lendo o settings):
            // nesse caso cai para escrita direta em vez de perder a alteracao.
            let _ = std::fs::remove_file(&tmp);
            std::fs::write(path, data).map_err(|e| e.to_string())
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TronOption {
    pub var: String,
    pub switch: Option<String>,
    pub default: String,
    pub desc: String,
    pub stage: String,
    pub kind: String,
    pub is_skip: bool,
}

impl TronOption {
    pub fn label(&self) -> &str {
        if self.desc.is_empty() {
            &self.var
        } else {
            &self.desc
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct TronInfo {
    pub root: PathBuf,
    pub bat: PathBuf,
    pub version: String,
    pub date: String,
    pub script_version: String,
    pub settings_path: Option<PathBuf>,
    pub log_path: Option<PathBuf>,
    pub options: Vec<TronOption>,
    pub stage_tools: BTreeMap<String, Vec<String>>,
    pub unmapped: Vec<String>,
}

impl TronInfo {
    pub fn option(&self, var: &str) -> Option<&TronOption> {
        self.options.iter().find(|o| o.var == var)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlanItem {
    pub text: String,
    pub skipped: bool,
    pub stage: String,
    pub reason: String,
    pub switch: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunHandle {
    pub pid: u32,
    pub log_path: PathBuf,
    pub started_at: String,
    pub args: Vec<String>,
    pub profile: String,
}

fn read_text(path: &Path) -> String {
    std::fs::read(path)
        .map(|b| String::from_utf8_lossy(&b).into_owned())
        .unwrap_or_default()
}

fn expand_bat_path(value: &str) -> String {
    let mut out = value.trim().trim_matches('"').to_string();
    let sd = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
    let cn = std::env::var("COMPUTERNAME").unwrap_or_else(|_| "PC".into());
    let up = std::env::var("USERPROFILE").unwrap_or_default();
    for (k, v) in [
        ("%SystemDrive%", sd.as_str()),
        ("%COMPUTERNAME%", cn.as_str()),
        ("%USERPROFILE%", up.as_str()),
    ] {
        out = out.replace(k, v);
    }
    let re = Regex::new(r"%[A-Za-z_]+%").unwrap();
    re.replace_all(&out, "").into_owned()
}

struct ParsedSettings {
    options: Vec<TronOption>,
    unmapped: Vec<String>,
}

fn parse_settings(
    settings_text: &str,
    tron_bat_text: &str,
    stages_text: &BTreeMap<String, String>,
) -> ParsedSettings {
    let re_desc = Regex::new(r"(?m)^::\s*([A-Z][A-Z0-9_]+)\s+\((-\w+)\)\s*=\s*(.+?)\s*$").unwrap();
    let re_default = Regex::new(r"(?im)^\s*set\s+([A-Z][A-Z0-9_]+)=(.*?)\s*$").unwrap();
    let re_switch = Regex::new(r"(?i)if\s+/i\s+%%i==(-\w+)\s+set\s+([A-Z][A-Z0-9_]+)=").unwrap();
    let re_ident = Regex::new(r"\b([A-Z][A-Z0-9_]{2,})\b").unwrap();
    let re_label = Regex::new(r"^:(stage_\d+_[A-Za-z0-9_-]+)").unwrap();

    let mut desc_by_switch: BTreeMap<String, String> = BTreeMap::new();
    let mut desc_var: BTreeMap<String, (String, String)> = BTreeMap::new();
    for line in settings_text.lines() {
        if let Some(c) = re_desc.captures(line) {
            let var = c[1].to_string();
            let sw = c[2].to_lowercase();
            let desc = c[3].to_string();
            desc_by_switch.insert(sw.clone(), desc.clone());
            desc_var.insert(var, (sw, desc));
        }
    }

    let mut defaults: BTreeMap<String, String> = BTreeMap::new();
    for line in settings_text.lines() {
        if let Some(c) = re_default.captures(line) {
            defaults.insert(c[1].to_uppercase(), c[2].trim().to_string());
        }
    }

    let mut switch_var: BTreeMap<String, String> = BTreeMap::new();
    for c in re_switch.captures_iter(tron_bat_text) {
        switch_var.insert(c[1].to_lowercase(), c[2].to_uppercase());
    }
    let mut var_switch: BTreeMap<String, String> = BTreeMap::new();
    for (sw, var) in &switch_var {
        var_switch.entry(var.clone()).or_insert_with(|| sw.clone());
    }

    let mut stage_file_map: BTreeMap<String, String> = BTreeMap::new();
    for (stage_name, text) in stages_text {
        for line in text.lines() {
            let stripped = line.trim_start();
            let low = stripped.to_lowercase();
            if low.starts_with("::") || low.starts_with("rem ") {
                continue;
            }
            for c in re_ident.captures_iter(line) {
                let name = &c[1];
                if (name.starts_with("SKIP_") || PRESERVE_VARS.contains(&name))
                    && !stage_file_map.contains_key(name)
                {
                    stage_file_map.insert(name.to_string(), stage_name.clone());
                }
            }
        }
    }

    let mut stage_bat_map: BTreeMap<String, String> = BTreeMap::new();
    let mut current_label = String::new();
    for line in tron_bat_text.lines() {
        let stripped = line.trim();
        if let Some(c) = re_label.captures(stripped) {
            current_label = c[1].to_string();
            continue;
        }
        if stripped.starts_with("::") || current_label.is_empty() {
            continue;
        }
        for c in re_ident.captures_iter(line) {
            let name = &c[1];
            if name.starts_with("SKIP_") && !stage_bat_map.contains_key(name) {
                stage_bat_map.insert(name.to_string(), current_label.clone());
            }
        }
    }

    let mut options: Vec<TronOption> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let push_option =
        |var: &str, sw: &str, options: &mut Vec<TronOption>, seen: &mut HashSet<String>| {
            if EXCLUDED_SWITCH_VARS.contains(&var) || seen.contains(var) {
                return;
            }
            let desc = desc_by_switch
                .get(sw)
                .cloned()
                .or_else(|| desc_var.get(var).map(|x| x.1.clone()))
                .unwrap_or_default();
            let is_skip = var.starts_with("SKIP_");
            let stage = stage_file_map
                .get(var)
                .or_else(|| stage_bat_map.get(var))
                .cloned()
                .unwrap_or_default();
            options.push(TronOption {
                var: var.to_string(),
                switch: Some(sw.to_string()),
                default: defaults.get(var).cloned().unwrap_or_else(|| "no".into()),
                desc,
                stage,
                kind: if is_skip {
                    "skip".into()
                } else {
                    "flag".into()
                },
                is_skip,
            });
            seen.insert(var.to_string());
        };

    for var in defaults.keys() {
        if let Some(sw) = var_switch.get(var) {
            push_option(var, sw, &mut options, &mut seen);
        }
    }
    for (sw, var) in &switch_var {
        push_option(var, sw, &mut options, &mut seen);
    }

    let mut unmapped = Vec::new();
    for (var, (sw, _)) in &desc_var {
        if var.starts_with("SKIP_") && !seen.contains(var) && !switch_var.contains_key(sw) {
            unmapped.push(var.clone());
        }
    }
    ParsedSettings { options, unmapped }
}

fn parse_stage_tools(root: &Path) -> BTreeMap<String, Vec<String>> {
    let mut out = BTreeMap::new();
    let res = root.join("resources");
    let Ok(rd) = std::fs::read_dir(&res) else {
        return out;
    };
    let mut dirs: Vec<PathBuf> = rd
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    dirs.sort();
    for d in dirs {
        let name = d
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_string();
        if !name.starts_with("stage_") {
            continue;
        }
        let mut text = String::new();
        if let Ok(files) = std::fs::read_dir(&d) {
            for f in files.flatten() {
                let p = f.path();
                if p.extension()
                    .and_then(|s| s.to_str())
                    .map(|s| s.eq_ignore_ascii_case("bat"))
                    .unwrap_or(false)
                {
                    text.push('\n');
                    text.push_str(&read_text(&p));
                }
            }
        }
        let low = text.to_lowercase();
        let mut tools: Vec<String> = Vec::new();
        for (key, label) in TOOL_HINTS {
            if low.contains(key) && !tools.iter().any(|t| t == label) {
                tools.push((*label).to_string());
            }
        }
        out.insert(name, tools);
    }
    out
}

pub fn parse_tron(root: &Path) -> TronInfo {
    // `canonicalize` no Windows devolve `\\?\C:\...`; esse prefixo quebra o `cmd.exe`
    // e o `current_dir`, entao a raiz guardada fica sempre no formato normal.
    let root = strip_verbatim_prefix(&root.canonicalize().unwrap_or_else(|_| root.to_path_buf()));
    let bat = root.join("tron.bat");
    let tron_bat_text = read_text(&bat);
    let init_text = read_text(
        &root
            .join("resources")
            .join("functions")
            .join("initialize_environment.bat"),
    );
    let settings_path = root
        .join("resources")
        .join("functions")
        .join("tron_settings.bat");
    let settings_text = read_text(&settings_path);

    let mut info = TronInfo {
        root: root.clone(),
        bat,
        version: "?".into(),
        ..Default::default()
    };
    if settings_path.exists() {
        info.settings_path = Some(settings_path);
    }

    let re_ver = Regex::new(r"(?im)^\s*set\s+TRON_VERSION=(.+?)\s*$").unwrap();
    if let Some(c) = re_ver
        .captures(&init_text)
        .or_else(|| re_ver.captures(&tron_bat_text))
    {
        info.version = c[1].trim().to_string();
    }
    let re_date = Regex::new(r"(?im)^\s*set\s+TRON_DATE=(.+?)\s*$").unwrap();
    if let Some(c) = re_date.captures(&init_text) {
        info.date = c[1].trim().to_string();
    }
    let re_script = Regex::new(r"(?im)^\s*set\s+SCRIPT_VERSION=(.+?)\s*$").unwrap();
    if let Some(c) = re_script.captures(&tron_bat_text) {
        info.script_version = c[1].trim().to_string();
    }

    let re_logpath = Regex::new(r"(?im)^\s*set\s+LOGPATH=(.+?)\s*$").unwrap();
    let re_logfile = Regex::new(r"(?im)^\s*set\s+LOGFILE=(.+?)\s*$").unwrap();
    let logpath = re_logpath
        .captures(&settings_text)
        .map(|c| expand_bat_path(&c[1]));
    let logfile = re_logfile
        .captures(&settings_text)
        .map(|c| c[1].trim().trim_matches('"').to_string())
        .unwrap_or_else(|| "tron.log".into());
    if let Some(lp) = logpath {
        info.log_path = Some(PathBuf::from(lp).join(logfile));
    }

    let mut stages_text: BTreeMap<String, String> = BTreeMap::new();
    let res = root.join("resources");
    if let Ok(rd) = std::fs::read_dir(&res) {
        let mut dirs: Vec<PathBuf> = rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_dir())
            .collect();
        dirs.sort();
        for d in dirs {
            let name = d
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_string();
            if !name.starts_with("stage_") {
                continue;
            }
            let mut txt = String::new();
            if let Ok(files) = std::fs::read_dir(&d) {
                for f in files.flatten() {
                    let p = f.path();
                    if p.extension()
                        .and_then(|s| s.to_str())
                        .map(|s| s.eq_ignore_ascii_case("bat"))
                        .unwrap_or(false)
                    {
                        txt.push('\n');
                        txt.push_str(&read_text(&p));
                    }
                }
            }
            stages_text.insert(name, txt);
        }
    }

    let parsed = parse_settings(&settings_text, &tron_bat_text, &stages_text);
    info.options = parsed.options;
    info.unmapped = parsed.unmapped;
    info.stage_tools = parse_stage_tools(&root);
    info
}

pub fn discover(cfg: Option<&crate::core::config::Config>) -> Option<TronInfo> {
    if let Some(c) = cfg {
        if let Some(configured) = c.get_str("tron_path") {
            let p = PathBuf::from(configured);
            let dir = if p
                .file_name()
                .and_then(|s| s.to_str())
                .map(|s| s.eq_ignore_ascii_case("tron.bat"))
                .unwrap_or(false)
            {
                p.parent().map(|x| x.to_path_buf()).unwrap_or(p.clone())
            } else {
                p
            };
            return if dir.join("tron.bat").exists() {
                Some(parse_tron(&dir))
            } else {
                None
            };
        }
    }
    let home = std::env::var("USERPROFILE")
        .or_else(|_| std::env::var("HOME"))
        .map(PathBuf::from)
        .unwrap_or_else(|_| paths::app_root());
    let mut candidates = vec![
        home.join("Downloads").join("tron cleaner").join("tron"),
        home.join("Downloads").join("tron"),
        home.join("tron"),
        PathBuf::from("C:/Tools/tron"),
        paths::app_root().join("tron"),
    ];
    if let Ok(rd) = std::fs::read_dir(home.join("Downloads")) {
        let mut found: Vec<PathBuf> = rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.is_dir()
                    && p.file_name()
                        .and_then(|s| s.to_str())
                        .map(|s| s.to_lowercase().starts_with("tron"))
                        .unwrap_or(false)
            })
            .collect();
        found.sort();
        for d in found {
            candidates.push(if d.join("tron.bat").exists() {
                d
            } else {
                d.join("tron")
            });
        }
    }
    for c in candidates {
        if c.join("tron.bat").exists() {
            return Some(parse_tron(&c));
        }
    }
    None
}

pub type Selection = BTreeMap<String, bool>;

/// Variaveis `SKIP_*` que existem no TronScript 12.x (catalogo real do `tron.bat`).
/// `so_antivirus` pula todas menos as de antivirus; `so_limpeza` pula as de antivirus
/// e as etapas destrutivas/debloat/otimizacao/rede.
const SKIP_AV: &[&str] = &[
    "SKIP_ANTIVIRUS_SCANS",
    "SKIP_ADWCLEANER_SCAN",
    "SKIP_KASPERSKY_SCAN",
    "SKIP_MBAM_INSTALL",
];

/// Etapas de limpeza/otimizacao/geracao de rede que nao fazem parte de uma limpeza.
const SKIP_NON_CLEANUP: &[&str] = &[
    "SKIP_APP_PATCHES",
    "SKIP_CUSTOM_SCRIPTS",
    "SKIP_DEBLOAT",
    "SKIP_DEBLOAT_UPDATE",
    "SKIP_DEFRAG",
    "SKIP_DISM_CLEANUP",
    "SKIP_EVENT_LOG_CLEAR",
    "SKIP_ONEDRIVE_REMOVAL",
    "SKIP_PAGEFILE_RESET",
    "SKIP_TELEMETRY_REMOVAL",
    "SKIP_WINDOWS_UPDATES",
    "SKIP_WSUS_OFFLINE",
];

/// Limpeza de cookies: faz parte da limpeza, entao so e pulada no preset de antivirus.
const SKIP_COOKIE_CLEANUP: &str = "SKIP_COOKIE_CLEANUP";

pub fn presets() -> Vec<(&'static str, Selection)> {
    let base = || {
        let mut m = Selection::new();
        m.insert("AUTORUN".into(), true);
        m.insert("NO_PAUSE".into(), true);
        m
    };
    let mut padrao = base();
    padrao.entry("AUTORUN".into()).or_insert(true);

    // "So antivirus": pula debloat, limpezas, otimizacoes, scripts customizados,
    // rede e Windows Update; deixa ligado apenas os scans de antivirus.
    let mut so_antivirus = base();
    for k in SKIP_NON_CLEANUP
        .iter()
        .chain(std::iter::once(&SKIP_COOKIE_CLEANUP))
    {
        so_antivirus.insert((*k).into(), true);
    }

    // "So limpeza": mantem apenas a etapa de limpeza (temporarios/cookies) e pula
    // antivirus, debloat, telemetria, OneDrive, WU, DISM, scripts e etapas destrutivas.
    let mut so_limpeza = base();
    for k in SKIP_AV.iter().chain(SKIP_NON_CLEANUP.iter()) {
        so_limpeza.insert((*k).into(), true);
    }

    vec![
        ("padrão", padrao),
        ("só_antivirus", so_antivirus),
        ("só_limpeza", so_limpeza),
    ]
}

pub fn preset(name: &str) -> Selection {
    presets()
        .into_iter()
        .find(|(n, _)| *n == name)
        .map(|(_, s)| s)
        .unwrap_or_default()
}

pub fn build_args(info: &TronInfo, selected: &Selection) -> Vec<String> {
    let mut args: Vec<String> = Vec::new();
    for opt in &info.options {
        if let Some(sw) = &opt.switch {
            if selected.get(&opt.var).copied().unwrap_or(false) && !args.contains(sw) {
                args.push(sw.clone());
            }
        }
    }
    args
}

pub fn preview_plan(info: &TronInfo, selected: &Selection) -> Vec<PlanItem> {
    let mut items = Vec::new();
    for opt in &info.options {
        let Some(sw) = &opt.switch else {
            continue;
        };
        let chosen = selected.get(&opt.var).copied().unwrap_or(false);
        let stage = if opt.stage.is_empty() {
            "geral".to_string()
        } else {
            opt.stage.clone()
        };
        let text = format!("{stage}: {} ({sw})", opt.label());
        if opt.is_skip {
            items.push(PlanItem {
                text,
                skipped: chosen,
                stage,
                reason: if chosen {
                    "SERÁ PULADO".into()
                } else {
                    "será executado".into()
                },
                switch: sw.clone(),
            });
        } else {
            items.push(PlanItem {
                text,
                skipped: false,
                stage,
                reason: if chosen {
                    "opção ativada".into()
                } else {
                    "padrão do Tron (desativada)".into()
                },
                switch: sw.clone(),
            });
        }
    }
    items
}

/// Cria um backup unico do arquivo (nunca sobrescreve um backup existente).
fn create_backup(settings: &Path) -> Result<PathBuf, String> {
    let parent = settings.parent().ok_or("caminho de settings invalido")?;
    let file_name = settings
        .file_name()
        .ok_or("nome de settings invalido")?
        .to_string_lossy()
        .into_owned();
    let stamp = Local::now().format("%Y%m%d-%H%M%S").to_string();
    let base = format!("{file_name}.bak-{stamp}");
    let data = std::fs::read(settings).map_err(|e| e.to_string())?;
    // Duas aplicacoes no mesmo segundo geram arquivos distintos (`-1`, `-2`, ...).
    for attempt in 0..1000u32 {
        let name = if attempt == 0 {
            base.clone()
        } else {
            format!("{base}-{attempt}")
        };
        let dest = parent.join(name);
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&dest)
        {
            Ok(mut f) => {
                if let Err(e) = f.write_all(&data) {
                    let _ = std::fs::remove_file(&dest);
                    return Err(e.to_string());
                }
                return Ok(dest);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e.to_string()),
        }
    }
    Err("nao foi possivel criar um backup unico do tron_settings.bat".into())
}

/// Aplica overrides no `tron_settings.bat` do Tron.
///
/// `overrides` aceita apenas variaveis `^[A-Z][A-Z0-9_]+$` e valores com
/// caracteres inofensivos: assim nenhum `.bat` elevado consegue ser injetado
/// com `&`, `|`, `>`, `%`, `^`, `!` ou quebra de linha.
pub fn apply_settings_overlay(
    info: &TronInfo,
    overrides: &BTreeMap<String, String>,
) -> Result<PathBuf, String> {
    let settings = info
        .settings_path
        .as_ref()
        .ok_or("tron_settings.bat nao encontrado")?;
    if !settings.exists() {
        return Err("tron_settings.bat nao encontrado".into());
    }

    // 1) Valida tudo ANTES de tocar no disco.
    let mut wanted: BTreeMap<String, String> = BTreeMap::new();
    for (var, val) in overrides {
        let var_up = var.trim().to_uppercase();
        if !re_var_name().is_match(&var_up) {
            return Err(format!("variavel invalida no overlay: {var}"));
        }
        if !is_safe_var_value(val) {
            return Err(format!(
                "valor invalido para {var_up}: use apenas letras, numeros, espaco e . : \\ / -"
            ));
        }
        wanted.insert(var_up, val.clone());
    }

    // 2) Backup unico antes de qualquer alteracao.
    let backup = create_backup(settings)?;

    // 3) Reescreve o arquivo preservando o estilo de fim de linha original.
    let original = read_text(settings);
    let eol = if original.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    };
    let re_set = Regex::new(r"(?i)^(\s*)set\s+([A-Za-z][A-Za-z0-9_]*)=(.*)$").unwrap();
    let mut out_lines: Vec<String> = Vec::new();
    let mut remaining = wanted.clone();
    for line in original.lines() {
        if let Some(c) = re_set.captures(line) {
            let var_key = c[2].to_uppercase();
            if let Some(val) = wanted.get(&var_key) {
                // Preserva o nome da variavel como esta no arquivo e atualiza
                // TODAS as ocorrencias (no `cmd` a ultima ganha, entao todas
                // precisam ficar iguais).
                let prefix = &c[1];
                let nome = &c[2];
                out_lines.push(format!("{prefix}set {nome}={val}"));
                remaining.remove(&var_key);
                continue;
            }
        }
        out_lines.push(line.to_string());
    }
    // Variaveis que nao existiam no arquivo entram no fim.
    for (var, val) in remaining {
        out_lines.push(format!("set {var}={val}"));
    }
    let mut content = out_lines.join(eol);
    if !content.is_empty() {
        content.push_str(eol);
    }
    write_atomic(settings, content.as_bytes()).map_err(|e| e.to_string())?;
    Ok(backup)
}

pub fn last_backup(info: &TronInfo) -> Option<PathBuf> {
    let settings = info.settings_path.as_ref()?;
    let parent = settings.parent()?;
    let prefix = format!("{}.bak-", settings.file_name()?.to_string_lossy());
    let mut found: Vec<(std::time::SystemTime, PathBuf)> = std::fs::read_dir(parent)
        .ok()?
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|s| s.to_str())
                .map(|s| s.starts_with(&prefix))
                .unwrap_or(false)
        })
        .map(|p| {
            let mtime = p
                .metadata()
                .and_then(|m| m.modified())
                .unwrap_or(std::time::UNIX_EPOCH);
            (mtime, p)
        })
        .collect();
    // Mais recente primeiro; desempate pelo nome (`...-1` > `...`).
    found.sort();
    found.pop().map(|(_, p)| p)
}

pub fn restore_settings(backup: &Path) -> Result<(), String> {
    if !backup.exists() {
        return Err(format!("backup nao encontrado: {}", backup.display()));
    }
    let name = backup.file_name().and_then(|s| s.to_str()).unwrap_or("");
    let orig_name = name.split(".bak-").next().unwrap_or(name);
    let orig = backup.with_file_name(orig_name);
    std::fs::copy(backup, orig)
        .map(|_| ())
        .map_err(|e| e.to_string())
}

pub fn run_history() -> Vec<Value> {
    std::fs::read_to_string(paths::tron_runs_path())
        .ok()
        .and_then(|s| serde_json::from_str::<Vec<Value>>(&s).ok())
        .unwrap_or_default()
}

pub fn record_run(entry: Value) {
    paths::ensure_dirs();
    // Serializa leitura+escrita para nao perder execucoes em chamadas concorrentes.
    let _guard = write_lock().lock().ok();
    let mut hist = run_history();
    hist.insert(0, entry);
    hist.truncate(30);
    if let Ok(json) = serde_json::to_string_pretty(&hist) {
        let _ = write_atomic(&paths::tron_runs_path(), json.as_bytes());
    }
}

pub fn start_run(
    info: &TronInfo,
    args: &[String],
    profile_name: &str,
) -> Result<RunHandle, String> {
    if !proc::is_admin() {
        return Err("O Tron precisa ser executado como administrador".into());
    }
    // Anti-burrice: dois TronScripts simultâneos (outra janela, execução anterior ou manual) alterando
    // o Windows ao mesmo tempo é receita para quebrar o sistema. Bloqueia se já houver um cmd com tron.bat.
    if let Some(pid) = other_tron_running() {
        return Err(format!(
            "já existe uma execução do TronScript em andamento (PID {pid}). Aguarde terminar ou feche a janela do Tron antes de iniciar outro."
        ));
    }
    // So switches simples (`-a`, `-sdb`, ...) chegam ao `cmd.exe`: qualquer outro
    // texto poderia ser interpretado como metacaractere do shell.
    for a in args {
        if !is_safe_switch(a) {
            return Err(format!("switch invalido (recusado por seguranca): {a}"));
        }
    }
    let started = Local::now().to_rfc3339();
    // `cmd.exe /k tron.bat <switches>` direto, sem `start`: o PID devolvido e o do
    // console que hospeda o Tron (com `start` o PID era do `cmd` transitorio e
    // a UI achava que o Tron ja tinha terminado).
    // A pasta vai em `current_dir` (nao na linha de comando) e o `tron.bat` e literal.
    let cmd_exe = system32_binary("cmd.exe");
    let mut cmd_args: Vec<String> = vec!["/k".into(), "tron.bat".into()];
    cmd_args.extend(args.iter().cloned());
    let mut cmd = std::process::Command::new(&cmd_exe);
    cmd.args(&cmd_args).current_dir(&info.root);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x00000010); // CREATE_NEW_CONSOLE
    }
    let child = cmd
        .spawn()
        .map_err(|e| format!("falha ao iniciar Tron: {e}"))?;
    let log_path = info.log_path.clone().unwrap_or_default();
    let handle = RunHandle {
        pid: child.id(),
        log_path: log_path.clone(),
        started_at: started.clone(),
        args: args.to_vec(),
        profile: profile_name.to_string(),
    };
    record_run(json!({
        "started_at": started, "profile": profile_name, "args": args,
        "version": info.version, "log_path": log_path.to_string_lossy(),
    }));
    Ok(handle)
}

/// `OpenProcess` + `GetExitCodeProcess`: `None` quando nao deu para saber.
#[cfg(windows)]
fn process_alive(pid: u32) -> Option<bool> {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Threading::{
        GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    };
    const STILL_ACTIVE: u32 = 259;
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return None;
        }
        let mut code: u32 = 0;
        let ok = GetExitCodeProcess(handle, &mut code);
        CloseHandle(handle);
        if ok == 0 {
            return None;
        }
        Some(code == STILL_ACTIVE)
    }
}

#[cfg(not(windows))]
fn process_alive(_pid: u32) -> Option<bool> {
    None
}

/// Fallback do `is_running`: `tasklist /FI "PID eq N" /FO CSV /NH` comparando
/// o campo PID exato (substring daria falso positivo, ex.: 123 dentro de 1234).
fn tasklist_has_pid(pid: u32) -> bool {
    let filter = format!("PID eq {pid}");
    let out = std::process::Command::new(system32_binary("tasklist.exe"))
        .args(["/FI", &filter, "/FO", "CSV", "/NH"])
        .output();
    let Ok(o) = out else {
        return false;
    };
    let text = String::from_utf8_lossy(&o.stdout);
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty()
            || line.starts_with("INFO")
            || line.starts_with("ERRO")
            || line.starts_with("ERROR")
        {
            continue;
        }
        // Formato CSV: "nome.exe","1234","Sessao","1","12.345 K"
        let inner = line.trim_start_matches('"').trim_end_matches('"');
        let fields: Vec<&str> = inner.split("\",\"").collect();
        if fields.len() >= 2 && fields[1].trim().parse::<u32>() == Ok(pid) {
            return true;
        }
    }
    false
}

/// Confere se o processo do Tron continua vivo.
pub fn is_running(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    if let Some(alive) = process_alive(pid) {
        return alive;
    }
    tasklist_has_pid(pid)
}

/// Le as linhas novas do log do Tron e chama `on_line` para cada uma.
///
/// `offset` e o byte onde a proxima leitura comeca: so linhas completas sao
/// entregadas (uma linha parcial fica para a proxima chamada, evitando linhas
/// duplicadas). `stop` e opcional e interrompe a leitura quando ligada.
pub fn tail_log(
    log_path: &Path,
    offset: &mut u64,
    stop: Option<&AtomicBool>,
    mut on_line: impl FnMut(&str),
) {
    use std::io::{Read, Seek, SeekFrom};
    if let Some(s) = stop {
        if s.load(Ordering::SeqCst) {
            return;
        }
    }
    if let Ok(mut f) = std::fs::File::open(log_path) {
        let size = f.metadata().map(|m| m.len()).unwrap_or(0);
        if size < *offset {
            *offset = 0;
        }
        if size > *offset {
            let _ = f.seek(SeekFrom::Start(*offset));
            let mut buf = Vec::new();
            if f.read_to_end(&mut buf).is_ok() {
                // Corta no ultimo `\n`: o resto (linha parcial) fica para a proxima leitura.
                let completo = buf
                    .iter()
                    .rposition(|b| *b == b'\n')
                    .map(|i| i + 1)
                    .unwrap_or(0);
                let text = String::from_utf8_lossy(&buf[..completo]);
                let mut consumed = 0u64;
                for piece in text.split_inclusive('\n') {
                    if let Some(s) = stop {
                        if s.load(Ordering::SeqCst) {
                            break;
                        }
                    }
                    let linha = piece.trim_end_matches('\n').trim_end_matches('\r');
                    on_line(linha);
                    consumed += piece.len() as u64;
                }
                *offset += consumed;
            }
        }
    }
}

pub fn profiles_path() -> PathBuf {
    paths::ensure_dirs();
    paths::tron_profiles_path()
}

pub fn profiles_load() -> Vec<(String, Selection)> {
    let mut out: Vec<(String, Selection)> = presets()
        .into_iter()
        .map(|(n, s)| (n.to_string(), s))
        .collect();
    if let Ok(text) = std::fs::read_to_string(profiles_path()) {
        if let Ok(extra) = serde_json::from_str::<BTreeMap<String, Selection>>(&text) {
            for (k, v) in extra {
                // Perfis embutidos sao autoritativos: um custom com o mesmo nome e ignorado.
                if out.iter().any(|(n, _)| *n == k) {
                    continue;
                }
                out.push((k, v));
            }
        }
    }
    out
}

/// Salva os perfis customizados.
///
/// Perfis embutidos nao sao sobrescreviveis: se vierem alterados, a funcao
/// devolve erro em vez de descartar a edicao silenciosamente.
pub fn profiles_save(profiles: &[(String, Selection)]) -> Result<(), String> {
    let path = profiles_path();
    profiles_save_to(&path, profiles)
}

/// Salva os perfis customizados no arquivo `path` (escrita atomica).
fn profiles_save_to(path: &Path, profiles: &[(String, Selection)]) -> Result<(), String> {
    let defs = presets();
    for (name, sel) in profiles {
        if let Some((_, def)) = defs.iter().find(|(n, _)| *n == name.as_str()) {
            if sel != def {
                return Err(format!(
                    "perfil embutido \"{name}\" nao pode ser sobrescrito"
                ));
            }
        }
    }
    let builtin: HashSet<String> = defs.into_iter().map(|(n, _)| n.to_string()).collect();
    let custom: BTreeMap<String, Selection> = profiles
        .iter()
        .filter(|(n, _)| !builtin.contains(n))
        .map(|(n, s)| (n.clone(), s.clone()))
        .collect();
    let data = serde_json::to_string_pretty(&custom).map_err(|e| e.to_string())?;
    let _guard = write_lock().lock().ok();
    write_atomic(path, data.as_bytes())
}

pub fn profile_command_preview(info: &TronInfo, selected: &Selection) -> String {
    let args = build_args(info, selected);
    if args.is_empty() {
        "tron.bat".into()
    } else {
        format!("tron.bat {}", args.join(" "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Pasta do Tron real para testes de integracao local (opcional).
    /// Defina `PCSENTINEL_REAL_TRON` ou tenha uma instalacao em `%USERPROFILE%\Downloads\tron...`.
    fn real_tron() -> PathBuf {
        if let Ok(p) = std::env::var("PCSENTINEL_REAL_TRON") {
            return PathBuf::from(p);
        }
        let home = std::env::var("USERPROFILE")
            .map(PathBuf::from)
            .unwrap_or_else(|_| std::env::temp_dir());
        for c in [
            home.join("Downloads").join("tron cleaner").join("tron"),
            home.join("Downloads").join("tron"),
            home.join("tron"),
        ] {
            if c.join("tron.bat").exists() {
                return c;
            }
        }
        home.join("__pc_sentinel_tron_ausente__")
    }

    fn write(path: &Path, text: &str) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    fn make_fixture(root: &Path) {
        write(
            &root.join("resources/functions/initialize_environment.bat"),
            "set TRON_VERSION=9.9.9\nset TRON_DATE=2030-01-01\n",
        );
        write(&root.join("tron.bat"), "set SCRIPT_VERSION=2.0.0\n:parse_cmdline_args\nfor %%i in (%*) do (\n  if /i %%i==-a set AUTORUN=yes\n  if /i %%i==-sdb set SKIP_DEBLOAT=yes\n  if /i %%i==-sk set SKIP_KASPERSKY_SCAN=yes\n  if /i %%i==-sd set SKIP_DEFRAG=yes\n)\n:stage_2_de-bloat\nif /i %SKIP_DEBLOAT%==no call x.bat\n:stage_3_disinfect\nif /i %SKIP_KASPERSKY_SCAN%==no call y.bat\n:stage_6_optimize\nif /i %SKIP_DEFRAG%==no call z.bat\n");
        write(&root.join("resources/functions/tron_settings.bat"), ":: AUTORUN        (-a)  = Automatic execution\n:: SKIP_DEBLOAT   (-sdb) = Skip de-bloat section\n:: SKIP_KASPERSKY_SCAN (-sk) = Skip Kaspersky scan\n:: SKIP_DEFRAG    (-sd) = Skip defrag\n:: SKIP_MYSTERY   (-smy) = No such switch in tron.bat\nset LOGPATH=%SystemDrive%\\logs\\tron\nset LOGFILE=tron.log\nset AUTORUN=no\nset SKIP_DEBLOAT=no\nset SKIP_KASPERSKY_SCAN=no\nset SKIP_DEFRAG=no\nset SKIP_MYSTERY=no\n");
        write(
            &root.join("resources/stage_3_disinfect/stage_3_disinfect.bat"),
            "if /i %SKIP_KASPERSKY_SCAN%==no call run_kvrt.bat\n",
        );
        write(
            &root.join("resources/stage_6_optimize/stage_6_optimize.bat"),
            "if /i %SKIP_DEFRAG%==no call defrag.bat\n",
        );
    }

    /// Catalogo completo de switches do Tron 12.x (fonte: `tron.bat` real).
    const FULL_SWITCHES: &[(&str, &str)] = &[
        ("-a", "AUTORUN"),
        ("-np", "NO_PAUSE"),
        ("-sa", "SKIP_ANTIVIRUS_SCANS"),
        ("-sac", "SKIP_ADWCLEANER_SCAN"),
        ("-sap", "SKIP_APP_PATCHES"),
        ("-scs", "SKIP_CUSTOM_SCRIPTS"),
        ("-scc", "SKIP_COOKIE_CLEANUP"),
        ("-sd", "SKIP_DEFRAG"),
        ("-sdb", "SKIP_DEBLOAT"),
        ("-sdc", "SKIP_DISM_CLEANUP"),
        ("-sdu", "SKIP_DEBLOAT_UPDATE"),
        ("-se", "SKIP_EVENT_LOG_CLEAR"),
        ("-sk", "SKIP_KASPERSKY_SCAN"),
        ("-sm", "SKIP_MBAM_INSTALL"),
        ("-sor", "SKIP_ONEDRIVE_REMOVAL"),
        ("-spr", "SKIP_PAGEFILE_RESET"),
        ("-str", "SKIP_TELEMETRY_REMOVAL"),
        ("-swu", "SKIP_WINDOWS_UPDATES"),
        ("-swo", "SKIP_WSUS_OFFLINE"),
    ];

    /// Fixture com o catalogo completo de opcoes do Tron.
    fn make_full_fixture(root: &Path) {
        write(
            &root.join("resources/functions/initialize_environment.bat"),
            "set TRON_VERSION=12.0.8\nset TRON_DATE=2025-01-09\n",
        );
        let mut tron =
            String::from("set SCRIPT_VERSION=3.0.0\n:parse_cmdline_args\nfor %%i in (%*) do (\n");
        for (sw, var) in FULL_SWITCHES {
            tron.push_str(&format!("  if /i %%i=={sw} set {var}=yes\n"));
        }
        tron.push_str(")\n");
        write(&root.join("tron.bat"), &tron);
        let mut settings =
            String::from(":: LOG\nset LOGPATH=%SystemDrive%\\logs\\tron\nset LOGFILE=tron.log\n");
        for (_, var) in FULL_SWITCHES {
            settings.push_str(&format!("set {var}=no\n"));
        }
        write(
            &root.join("resources/functions/tron_settings.bat"),
            &settings,
        );
    }

    fn tmp_root(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("pcs-tron-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        p
    }

    #[test]
    fn parse_real_tron_files() {
        let root = real_tron();
        if !root.join("tron.bat").exists() {
            return;
        }
        let info = parse_tron(&root);
        assert_eq!(info.version, "12.0.8");
        assert_eq!(info.date, "2025-01-09");
        assert!(info.options.len() >= 20, "opcoes: {}", info.options.len());
        let by_var = |v: &str| info.option(v).unwrap_or_else(|| panic!("sem {v}")).clone();
        assert_eq!(by_var("SKIP_DEBLOAT").switch.as_deref(), Some("-sdb"));
        assert_eq!(by_var("SKIP_KASPERSKY_SCAN").switch.as_deref(), Some("-sk"));
        assert!(by_var("SKIP_DEBLOAT").is_skip);
        assert_eq!(by_var("SKIP_DEFRAG").stage, "stage_6_optimize");
        assert_eq!(by_var("SKIP_KASPERSKY_SCAN").stage, "stage_3_disinfect");
        assert_eq!(by_var("SKIP_DEBLOAT").stage, "stage_2_de-bloat");
        assert_eq!(by_var("AUTORUN").switch.as_deref(), Some("-a"));
        assert!(!by_var("AUTORUN").is_skip);
        assert!(info.unmapped.is_empty(), "unmapped: {:?}", info.unmapped);
        let lp = info.log_path.unwrap().to_string_lossy().to_lowercase();
        assert!(lp.ends_with(r"logs\tron\tron.log"), "log path: {lp}");
        let tools3 = info
            .stage_tools
            .get("stage_3_disinfect")
            .cloned()
            .unwrap_or_default()
            .join(" ")
            .to_lowercase();
        assert!(
            tools3.contains("kaspersky")
                || tools3.contains("adwcleaner")
                || tools3.contains("malwarebytes")
        );
        for o in &info.options {
            if o.is_skip {
                assert!(!o.stage.is_empty(), "{} sem stage", o.var);
            }
        }
    }

    #[test]
    fn fixture_basic_parse_and_unknown_unmapped() {
        let root = tmp_root("basic");
        make_fixture(&root);
        let info = parse_tron(&root);
        assert_eq!(info.version, "9.9.9");
        assert_eq!(info.script_version, "2.0.0");
        assert!(info.unmapped.contains(&"SKIP_MYSTERY".to_string()));
        assert!(info.option("SKIP_MYSTERY").is_none());
        let mut sel = Selection::new();
        sel.insert("SKIP_MYSTERY".into(), true);
        let args = build_args(&info, &sel);
        assert!(!args.contains(&"-smy".to_string()));
        assert_eq!(
            info.option("SKIP_DEFRAG").unwrap().stage,
            "stage_6_optimize"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn build_args_skip_selected() {
        let root = tmp_root("args");
        make_fixture(&root);
        let info = parse_tron(&root);
        let mut sel = Selection::new();
        sel.insert("SKIP_DEBLOAT".into(), true);
        sel.insert("SKIP_KASPERSKY_SCAN".into(), false);
        sel.insert("AUTORUN".into(), true);
        let args = build_args(&info, &sel);
        assert!(args.contains(&"-sdb".to_string()));
        assert!(args.contains(&"-a".to_string()));
        assert!(!args.contains(&"-sk".to_string()));
        assert!(!args.contains(&"-sd".to_string()));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn preview_plan_marks_skipped() {
        let root = tmp_root("plan");
        make_fixture(&root);
        let info = parse_tron(&root);
        let mut sel = Selection::new();
        sel.insert("SKIP_DEBLOAT".into(), true);
        let items = preview_plan(&info, &sel);
        let sdb = items.iter().find(|i| i.switch == "-sdb").unwrap();
        let sk = items.iter().find(|i| i.switch == "-sk").unwrap();
        assert!(sdb.skipped);
        assert!(!sk.skipped);
        assert!(sdb.text.to_lowercase().contains("de-bloat"));
        assert!(sdb.reason.contains("PULADO"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn overlay_and_restore_roundtrip() {
        let root = tmp_root("overlay");
        make_fixture(&root);
        let info = parse_tron(&root);
        let settings = info.settings_path.clone().unwrap();
        let original = std::fs::read_to_string(&settings).unwrap();
        let mut ov = BTreeMap::new();
        ov.insert("AUTO_REBOOT_DELAY".to_string(), "30".to_string());
        let backup = apply_settings_overlay(&info, &ov).unwrap();
        assert!(backup.exists());
        assert!(std::fs::read_to_string(&settings)
            .unwrap()
            .contains("AUTO_REBOOT_DELAY=30"));
        assert_eq!(last_backup(&info).unwrap(), backup);
        restore_settings(&backup).unwrap();
        assert_eq!(std::fs::read_to_string(&settings).unwrap(), original);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn discover_config_path_and_none() {
        let root = tmp_root("discover");
        make_fixture(&root);
        let mut cfg = crate::core::config::Config::new(None, Some(root.join("cfg.json")));
        cfg.set("tron_path", serde_json::json!(root.to_string_lossy()));
        let found = discover(Some(&cfg)).unwrap();
        // A raiz guardada nunca vem com o prefixo verbatim (`\\?\`) do canonicalize.
        assert_eq!(
            found.root,
            strip_verbatim_prefix(&root.canonicalize().unwrap())
        );
        assert!(!found.root.to_string_lossy().starts_with(r"\\?\"));

        let empty = tmp_root("empty");
        std::fs::create_dir_all(&empty).unwrap();
        let mut cfg2 = crate::core::config::Config::new(None, Some(empty.join("cfg.json")));
        cfg2.set("tron_path", serde_json::json!(empty.to_string_lossy()));
        assert!(discover(Some(&cfg2)).is_none());
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&empty);
    }

    #[test]
    fn presets_have_required_keys() {
        let names: Vec<String> = presets().into_iter().map(|(n, _)| n.to_string()).collect();
        for n in ["padrão", "só_antivirus", "só_limpeza"] {
            assert!(names.contains(&n.to_string()), "falta preset {n}");
        }
        let p = preset("padrão");
        assert!(p.get("AUTORUN").copied().unwrap_or(false));
        assert!(!p.get("SKIP_DEBLOAT").copied().unwrap_or(false));
        let av = preset("só_antivirus");
        assert!(av.get("SKIP_DEBLOAT").copied().unwrap_or(false));
        assert!(!av.get("SKIP_ANTIVIRUS_SCANS").copied().unwrap_or(false));
        let lim = preset("só_limpeza");
        assert!(lim.get("SKIP_ANTIVIRUS_SCANS").copied().unwrap_or(false));
        // "so_limpeza" tambem pula debloat: o preset antigo deixava o debloat
        // ligado, que era justamente o bug apontado na revisao.
        assert!(lim.get("SKIP_DEBLOAT").copied().unwrap_or(false));
    }

    #[test]
    fn preset_so_antivirus_pula_tudo_menos_antivirus() {
        let av = preset("só_antivirus");
        // Custom scripts, limpeza de log de eventos e cookies nao podem rodar.
        for k in [
            "SKIP_CUSTOM_SCRIPTS",
            "SKIP_EVENT_LOG_CLEAR",
            "SKIP_COOKIE_CLEANUP",
        ] {
            assert!(
                av.get(k).copied().unwrap_or(false),
                "{k} deveria ser pulado"
            );
        }
        // Debloat, otimizacoes, rede e Windows Update tambem ficam de fora.
        for k in [
            "SKIP_DEBLOAT",
            "SKIP_DEBLOAT_UPDATE",
            "SKIP_APP_PATCHES",
            "SKIP_TELEMETRY_REMOVAL",
            "SKIP_DISM_CLEANUP",
            "SKIP_DEFRAG",
            "SKIP_ONEDRIVE_REMOVAL",
            "SKIP_WINDOWS_UPDATES",
            "SKIP_WSUS_OFFLINE",
            "SKIP_PAGEFILE_RESET",
        ] {
            assert!(
                av.get(k).copied().unwrap_or(false),
                "{k} deveria ser pulado"
            );
        }
        // Os scans de antivirus continuam ligados.
        for k in [
            "SKIP_ANTIVIRUS_SCANS",
            "SKIP_ADWCLEANER_SCAN",
            "SKIP_KASPERSKY_SCAN",
            "SKIP_MBAM_INSTALL",
        ] {
            assert!(
                !av.get(k).copied().unwrap_or(false),
                "{k} nao deveria ser pulado"
            );
        }
    }

    #[test]
    fn preset_so_limpeza_pula_antivirus_e_etapas_destrutivas() {
        let lim = preset("só_limpeza");
        for k in [
            "SKIP_ANTIVIRUS_SCANS",
            "SKIP_ADWCLEANER_SCAN",
            "SKIP_KASPERSKY_SCAN",
            "SKIP_MBAM_INSTALL",
        ] {
            assert!(
                lim.get(k).copied().unwrap_or(false),
                "{k} deveria ser pulado"
            );
        }
        for k in [
            "SKIP_DEBLOAT",
            "SKIP_DEBLOAT_UPDATE",
            "SKIP_TELEMETRY_REMOVAL",
            "SKIP_ONEDRIVE_REMOVAL",
            "SKIP_WINDOWS_UPDATES",
            "SKIP_WSUS_OFFLINE",
            "SKIP_DISM_CLEANUP",
            "SKIP_CUSTOM_SCRIPTS",
            "SKIP_EVENT_LOG_CLEAR",
            "SKIP_APP_PATCHES",
            "SKIP_DEFRAG",
            "SKIP_PAGEFILE_RESET",
        ] {
            assert!(
                lim.get(k).copied().unwrap_or(false),
                "{k} deveria ser pulado"
            );
        }
    }

    #[test]
    fn preset_keys_exist_in_catalogue() {
        let root = tmp_root("catalogo");
        make_full_fixture(&root);
        let info = parse_tron(&root);
        for (name, sel) in presets() {
            for var in sel.keys() {
                assert!(
                    info.option(var).is_some(),
                    "preset {name}: chave {var} nao existe no catalogo"
                );
            }
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn preset_keys_exist_in_real_tron_catalogue() {
        let root = real_tron();
        if !root.join("tron.bat").exists() {
            return;
        }
        let info = parse_tron(&root);
        for (name, sel) in presets() {
            for var in sel.keys() {
                assert!(
                    info.option(var).is_some(),
                    "preset {name}: chave {var} nao existe no catalogo real"
                );
            }
        }
    }

    #[test]
    fn strip_verbatim_prefix_remove_prefixo_windows() {
        assert_eq!(
            strip_verbatim_prefix(Path::new(r"\\?\C:\tron")),
            PathBuf::from(r"C:\tron")
        );
        assert_eq!(
            strip_verbatim_prefix(Path::new(r"\\?\UNC\srv\share")),
            PathBuf::from(r"\\srv\share")
        );
        assert_eq!(
            strip_verbatim_prefix(Path::new(r"C:\tron")),
            PathBuf::from(r"C:\tron")
        );
    }

    #[test]
    fn switches_invalidos_sao_recusados() {
        for ok in ["-a", "-sdb", "-np"] {
            assert!(is_safe_switch(ok), "{ok} deveria ser aceito");
        }
        for ruim in [
            "", "tron.bat", "-a&calc", "-a b", "a", "-", "-a|c", "-a%PATH%", r"-\",
        ] {
            assert!(!is_safe_switch(ruim), "{ruim:?} deveria ser recusado");
        }
    }

    #[test]
    fn overlay_rejeita_overrides_maliciosos() {
        let root = tmp_root("overlay-seg");
        make_fixture(&root);
        let info = parse_tron(&root);
        let settings = info.settings_path.clone().unwrap();
        let before = std::fs::read_to_string(&settings).unwrap();

        // Variavel com metacaractere do cmd.
        let mut ov = BTreeMap::new();
        ov.insert("SKIP_DEBLOAT & calc".to_string(), "no".to_string());
        assert!(
            apply_settings_overlay(&info, &ov).is_err(),
            "variavel maliciosa deveria ser recusada"
        );

        // Variavel invalida (sem maiuscula inicial).
        let mut ov = BTreeMap::new();
        ov.insert("skip debloat".to_string(), "no".to_string());
        assert!(
            apply_settings_overlay(&info, &ov).is_err(),
            "variavel invalida deveria ser recusada"
        );

        // Valor com metacaractere do cmd.
        for ruim in [
            "no & calc.exe",
            "no | calc.exe",
            "no > out.txt",
            "no ^ calc",
            "%PATH%",
            "no!x",
            "a\"b",
            "a=b",
        ] {
            let mut ov = BTreeMap::new();
            ov.insert("SKIP_DEBLOAT".to_string(), ruim.to_string());
            assert!(
                apply_settings_overlay(&info, &ov).is_err(),
                "valor {ruim:?} deveria ser recusado"
            );
        }

        // Valor com quebra de linha (injeta outro comando no .bat).
        let mut ov = BTreeMap::new();
        ov.insert("SKIP_DEBLOAT".to_string(), "no\r\ncalc.exe".to_string());
        assert!(
            apply_settings_overlay(&info, &ov).is_err(),
            "valor com quebra de linha deveria ser recusado"
        );

        // Nada foi alterado no arquivo original.
        assert_eq!(std::fs::read_to_string(&settings).unwrap(), before);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn overlay_gera_backups_unicos_no_mesmo_segundo() {
        let root = tmp_root("overlay-bak");
        make_fixture(&root);
        let info = parse_tron(&root);
        let mut ov = BTreeMap::new();
        ov.insert("SKIP_DEBLOAT".to_string(), "yes".to_string());
        let b1 = apply_settings_overlay(&info, &ov).unwrap();
        let b2 = apply_settings_overlay(&info, &ov).unwrap();
        assert_ne!(
            b1, b2,
            "dois backups no mesmo segundo precisam ser arquivos distintos"
        );
        assert!(b1.exists() && b2.exists());
        let parent = b1.parent().unwrap().to_path_buf();
        let backups = std::fs::read_dir(&parent)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().contains(".bak-"))
            .count();
        assert!(backups >= 2, "backups encontrados: {backups}");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn overlay_atualiza_todas_as_ocorrencias_duplicadas() {
        let root = tmp_root("overlay-dup");
        make_fixture(&root);
        let settings = root.join("resources/functions/tron_settings.bat");
        let mut text = std::fs::read_to_string(&settings).unwrap();
        text.push_str("set SKIP_DEBLOAT=yes\n");
        std::fs::write(&settings, &text).unwrap();
        let info = parse_tron(&root);
        let mut ov = BTreeMap::new();
        ov.insert("SKIP_DEBLOAT".to_string(), "no".to_string());
        apply_settings_overlay(&info, &ov).unwrap();
        let out = std::fs::read_to_string(&settings).unwrap();
        let ocorrencias = out
            .lines()
            .filter(|l| l.trim().eq_ignore_ascii_case("set SKIP_DEBLOAT=no"))
            .count();
        assert_eq!(ocorrencias, 2, "conteudo:\n{out}");
        assert!(
            !out.contains("SKIP_DEBLOAT=yes"),
            "ocorrencia antiga ficou valendo:\n{out}"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn overlay_preserva_fim_de_linha_crlf() {
        let root = tmp_root("overlay-eol");
        make_fixture(&root);
        let settings = root.join("resources/functions/tron_settings.bat");
        let original = std::fs::read_to_string(&settings)
            .unwrap()
            .replace('\n', "\r\n");
        std::fs::write(&settings, &original).unwrap();
        let info = parse_tron(&root);
        let mut ov = BTreeMap::new();
        ov.insert("SKIP_DEBLOAT".to_string(), "yes".to_string());
        apply_settings_overlay(&info, &ov).unwrap();
        let out = std::fs::read_to_string(&settings).unwrap();
        assert!(out.contains("set SKIP_DEBLOAT=yes"));
        for (i, l) in out.split_inclusive('\n').enumerate() {
            assert!(l.ends_with("\r\n"), "linha {i} nao terminou em CRLF: {l:?}");
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn overlay_escreve_yes_no_como_o_tron_espera() {
        let root = tmp_root("overlay-yesno");
        make_fixture(&root);
        let info = parse_tron(&root);
        let mut ov = BTreeMap::new();
        ov.insert("SKIP_DEBLOAT".to_string(), "yes".to_string());
        ov.insert("SKIP_DEFRAG".to_string(), "no".to_string());
        apply_settings_overlay(&info, &ov).unwrap();
        let out = std::fs::read_to_string(info.settings_path.clone().unwrap()).unwrap();
        assert!(out.contains("set SKIP_DEBLOAT=yes"), "conteudo:\n{out}");
        assert!(out.contains("set SKIP_DEFRAG=no"), "conteudo:\n{out}");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn tail_log_le_linhas_novas_uma_vez_so() {
        let root = tmp_root("tail");
        std::fs::create_dir_all(&root).unwrap();
        let log = root.join("tron.log");
        std::fs::write(&log, "linha 1\nlinha 2\n").unwrap();

        let mut offset = 0u64;
        let mut linhas = Vec::new();
        tail_log(&log, &mut offset, None, |l| linhas.push(l.to_string()));
        assert_eq!(linhas, vec!["linha 1", "linha 2"]);

        // Sem novidade: nao repete nada.
        let mut linhas2 = Vec::new();
        tail_log(&log, &mut offset, None, |l| linhas2.push(l.to_string()));
        assert!(linhas2.is_empty(), "repitiu linhas: {linhas2:?}");

        // Linha parcial: nao entrega e nao avanca o offset.
        std::fs::write(&log, "linha 1\nlinha 2\nparci").unwrap();
        let mut linhas3 = Vec::new();
        tail_log(&log, &mut offset, None, |l| linhas3.push(l.to_string()));
        assert!(linhas3.is_empty(), "entregou linha parcial: {linhas3:?}");

        // Linha completada: entra uma vez so.
        let mut f = std::fs::OpenOptions::new().append(true).open(&log).unwrap();
        f.write_all(b"al\n").unwrap();
        drop(f);
        let mut linhas4 = Vec::new();
        tail_log(&log, &mut offset, None, |l| linhas4.push(l.to_string()));
        assert_eq!(linhas4, vec!["parcial"]);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn tail_log_respeita_flag_stop() {
        let root = tmp_root("tail-stop");
        std::fs::create_dir_all(&root).unwrap();
        let log = root.join("tron.log");
        std::fs::write(&log, "linha 1\nlinha 2\n").unwrap();
        let stop = AtomicBool::new(true);
        let mut offset = 0u64;
        let mut linhas = Vec::new();
        tail_log(&log, &mut offset, Some(&stop), |l| {
            linhas.push(l.to_string())
        });
        assert!(linhas.is_empty(), "stop ligado nao deveria ler nada");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn profiles_save_recusa_sobrescrever_perfil_embutido() {
        let mut alterado = preset("padrão");
        alterado.insert("SKIP_DEBLOAT".into(), true);
        let perfis = vec![("padrão".to_string(), alterado)];
        let err = profiles_save(&perfis).unwrap_err();
        assert!(err.contains("embutido"), "erro inesperado: {err}");

        // Salvar um custom com o nome de um embutido tambem e recusado.
        let mut igual = preset("padrão");
        igual.insert("SKIP_DEBLOAT".into(), true);
        let perfis = vec![
            ("padrão".to_string(), igual),
            ("meu".to_string(), Selection::new()),
        ];
        assert!(profiles_save(&perfis).is_err());
    }

    #[test]
    fn profiles_save_grava_custom_e_ignora_embutidos() {
        let root = tmp_root("profiles");
        std::fs::create_dir_all(&root).unwrap();
        let arquivo = root.join("tron_profiles.json");
        let mut custom = Selection::new();
        custom.insert("SKIP_DEBLOAT".into(), true);
        let perfis = vec![
            ("padrão".to_string(), preset("padrão")),
            ("meu".to_string(), custom),
        ];
        profiles_save_to(&arquivo, &perfis).unwrap();
        let salvo: BTreeMap<String, Selection> =
            serde_json::from_str(&std::fs::read_to_string(&arquivo).unwrap()).unwrap();
        assert!(salvo.contains_key("meu"));
        assert!(
            !salvo.contains_key("padrão"),
            "perfil embutido nao pode ser gravado"
        );
        // Nenhum arquivo temporario sobrou.
        let sobras: Vec<PathBuf> = std::fs::read_dir(&root)
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .collect();
        assert_eq!(sobras.len(), 1, "sobrou arquivo temporario: {sobras:?}");
        let _ = std::fs::remove_dir_all(&root);
    }
}

/// PID de um `cmd.exe` rodando `tron.bat` (checagem read-only via CIM), se houver.
pub fn other_tron_running() -> Option<u32> {
    let script = r#"
$p = Get-CimInstance Win32_Process -Filter "Name='cmd.exe'" -ErrorAction SilentlyContinue |
  Where-Object { $_.CommandLine -and ($_.CommandLine -match '(?i)tron\.bat') } |
  Select-Object -First 1 -ExpandProperty ProcessId
if ($null -eq $p) { 0 } else { [int]$p }
"#;
    match crate::core::proc::run_ps_json(script, None, 15) {
        Ok(serde_json::Value::Number(n)) => n.as_u64().filter(|v| *v > 0).map(|v| v as u32),
        _ => None,
    }
}
