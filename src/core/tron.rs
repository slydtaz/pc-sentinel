//! Motor do TronScript: descoberta, parser de switches/settings, plano, overlay e execucao.
use chrono::Local;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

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
const PRESERVE_VARS: &[&str] = &["PRESERVE_MALWAREBYTES", "PRESERVE_POWER_SCHEME", "PRESERVE_METRO_APPS"];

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
        if self.desc.is_empty() { &self.var } else { &self.desc }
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
    std::fs::read(path).map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default()
}

fn expand_bat_path(value: &str) -> String {
    let mut out = value.trim().trim_matches('"').to_string();
    let sd = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
    let cn = std::env::var("COMPUTERNAME").unwrap_or_else(|_| "PC".into());
    let up = std::env::var("USERPROFILE").unwrap_or_default();
    for (k, v) in [("%SystemDrive%", sd.as_str()), ("%COMPUTERNAME%", cn.as_str()), ("%USERPROFILE%", up.as_str())] {
        out = out.replace(k, v);
    }
    let re = Regex::new(r"%[A-Za-z_]+%").unwrap();
    re.replace_all(&out, "").into_owned()
}

struct ParsedSettings {
    options: Vec<TronOption>,
    unmapped: Vec<String>,
}

fn parse_settings(settings_text: &str, tron_bat_text: &str, stages_text: &BTreeMap<String, String>) -> ParsedSettings {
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
                if (name.starts_with("SKIP_") || PRESERVE_VARS.contains(&name)) && !stage_file_map.contains_key(name) {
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
    let push_option = |var: &str, sw: &str, options: &mut Vec<TronOption>, seen: &mut HashSet<String>| {
        if EXCLUDED_SWITCH_VARS.contains(&var) || seen.contains(var) {
            return;
        }
        let desc = desc_by_switch.get(sw).cloned().or_else(|| desc_var.get(var).map(|x| x.1.clone())).unwrap_or_default();
        let is_skip = var.starts_with("SKIP_");
        let stage = stage_file_map.get(var).or_else(|| stage_bat_map.get(var)).cloned().unwrap_or_default();
        options.push(TronOption {
            var: var.to_string(),
            switch: Some(sw.to_string()),
            default: defaults.get(var).cloned().unwrap_or_else(|| "no".into()),
            desc,
            stage,
            kind: if is_skip { "skip".into() } else { "flag".into() },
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
    let Ok(rd) = std::fs::read_dir(&res) else { return out; };
    let mut dirs: Vec<PathBuf> = rd.flatten().map(|e| e.path()).filter(|p| p.is_dir()).collect();
    dirs.sort();
    for d in dirs {
        let name = d.file_name().and_then(|s| s.to_str()).unwrap_or("").to_string();
        if !name.starts_with("stage_") {
            continue;
        }
        let mut text = String::new();
        if let Ok(files) = std::fs::read_dir(&d) {
            for f in files.flatten() {
                let p = f.path();
                if p.extension().and_then(|s| s.to_str()).map(|s| s.eq_ignore_ascii_case("bat")).unwrap_or(false) {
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
    let root = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
    let bat = root.join("tron.bat");
    let tron_bat_text = read_text(&bat);
    let init_text = read_text(&root.join("resources").join("functions").join("initialize_environment.bat"));
    let settings_path = root.join("resources").join("functions").join("tron_settings.bat");
    let settings_text = read_text(&settings_path);

    let mut info = TronInfo { root: root.clone(), bat, version: "?".into(), ..Default::default() };
    if settings_path.exists() {
        info.settings_path = Some(settings_path);
    }

    let re_ver = Regex::new(r"(?im)^\s*set\s+TRON_VERSION=(.+?)\s*$").unwrap();
    if let Some(c) = re_ver.captures(&init_text).or_else(|| re_ver.captures(&tron_bat_text)) {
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
    let logpath = re_logpath.captures(&settings_text).map(|c| expand_bat_path(&c[1]));
    let logfile = re_logfile.captures(&settings_text).map(|c| c[1].trim().trim_matches('"').to_string()).unwrap_or_else(|| "tron.log".into());
    if let Some(lp) = logpath {
        info.log_path = Some(PathBuf::from(lp).join(logfile));
    }

    let mut stages_text: BTreeMap<String, String> = BTreeMap::new();
    let res = root.join("resources");
    if let Ok(rd) = std::fs::read_dir(&res) {
        let mut dirs: Vec<PathBuf> = rd.flatten().map(|e| e.path()).filter(|p| p.is_dir()).collect();
        dirs.sort();
        for d in dirs {
            let name = d.file_name().and_then(|s| s.to_str()).unwrap_or("").to_string();
            if !name.starts_with("stage_") {
                continue;
            }
            let mut txt = String::new();
            if let Ok(files) = std::fs::read_dir(&d) {
                for f in files.flatten() {
                    let p = f.path();
                    if p.extension().and_then(|s| s.to_str()).map(|s| s.eq_ignore_ascii_case("bat")).unwrap_or(false) {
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
            let dir = if p.file_name().and_then(|s| s.to_str()).map(|s| s.eq_ignore_ascii_case("tron.bat")).unwrap_or(false) {
                p.parent().map(|x| x.to_path_buf()).unwrap_or(p.clone())
            } else {
                p
            };
            return if dir.join("tron.bat").exists() { Some(parse_tron(&dir)) } else { None };
        }
    }
    let home = std::env::var("USERPROFILE").map(PathBuf::from).unwrap_or_else(|_| PathBuf::from("C:/Users/MARY"));
    let mut candidates = vec![
        home.join("Downloads").join("tron cleaner").join("tron"),
        home.join("Downloads").join("tron"),
        home.join("tron"),
        PathBuf::from("C:/Tools/tron"),
        paths::app_root().join("tron"),
    ];
    if let Ok(rd) = std::fs::read_dir(home.join("Downloads")) {
        let mut found: Vec<PathBuf> = rd.flatten().map(|e| e.path()).filter(|p| {
            p.is_dir() && p.file_name().and_then(|s| s.to_str()).map(|s| s.to_lowercase().starts_with("tron")).unwrap_or(false)
        }).collect();
        found.sort();
        for d in found {
            candidates.push(if d.join("tron.bat").exists() { d } else { d.join("tron") });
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

pub fn presets() -> Vec<(&'static str, Selection)> {
    let base = || {
        let mut m = Selection::new();
        m.insert("AUTORUN".into(), true);
        m.insert("NO_PAUSE".into(), true);
        m
    };
    let mut padrao = base();
    padrao.entry("AUTORUN".into()).or_insert(true);

    let mut so_antivirus = base();
    for k in ["SKIP_DEBLOAT", "SKIP_DEBLOAT_UPDATE", "SKIP_APP_PATCHES", "SKIP_TELEMETRY_REMOVAL", "SKIP_DISM_CLEANUP",
        "SKIP_DEFRAG", "SKIP_ONEDRIVE_REMOVAL", "SKIP_WINDOWS_UPDATES", "SKIP_WSUS_OFFLINE", "SKIP_PAGEFILE_RESET"] {
        so_antivirus.insert(k.into(), true);
    }

    let mut so_limpeza = base();
    for k in ["SKIP_ANTIVIRUS_SCANS", "SKIP_ADWCLEANER_SCAN", "SKIP_KASPERSKY_SCAN", "SKIP_MBAM_INSTALL",
        "SKIP_APP_PATCHES", "SKIP_DEFRAG", "SKIP_PAGEFILE_RESET"] {
        so_limpeza.insert(k.into(), true);
    }

    vec![("padrão", padrao), ("só_antivirus", so_antivirus), ("só_limpeza", so_limpeza)]
}

pub fn preset(name: &str) -> Selection {
    presets().into_iter().find(|(n, _)| *n == name).map(|(_, s)| s).unwrap_or_default()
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
        let Some(sw) = &opt.switch else { continue; };
        let chosen = selected.get(&opt.var).copied().unwrap_or(false);
        let stage = if opt.stage.is_empty() { "geral".to_string() } else { opt.stage.clone() };
        let text = format!("{stage}: {} ({sw})", opt.label());
        if opt.is_skip {
            items.push(PlanItem {
                text,
                skipped: chosen,
                stage,
                reason: if chosen { "SERÁ PULADO".into() } else { "será executado".into() },
                switch: sw.clone(),
            });
        } else {
            items.push(PlanItem {
                text,
                skipped: false,
                stage,
                reason: if chosen { "opção ativada".into() } else { "padrão do Tron (desativada)".into() },
                switch: sw.clone(),
            });
        }
    }
    items
}

pub fn apply_settings_overlay(info: &TronInfo, overrides: &BTreeMap<String, String>) -> Result<PathBuf, String> {
    let settings = info.settings_path.as_ref().ok_or("tron_settings.bat nao encontrado")?;
    if !settings.exists() {
        return Err("tron_settings.bat nao encontrado".into());
    }
    let stamp = Local::now().format("%Y%m%d-%H%M%S").to_string();
    let backup = settings.with_file_name(format!("{}.bak-{stamp}", settings.file_name().unwrap().to_string_lossy()));
    std::fs::copy(settings, &backup).map_err(|e| e.to_string())?;
    let original = read_text(settings);
    let re_set = Regex::new(r"(?i)^\s*set\s+([A-Z][A-Z0-9_]+)=(.*)$").unwrap();
    let mut remaining: BTreeMap<String, String> = overrides.iter().map(|(k, v)| (k.to_uppercase(), v.clone())).collect();
    let mut out_lines: Vec<String> = Vec::new();
    for line in original.lines() {
        if let Some(c) = re_set.captures(line) {
            let var = c[1].to_uppercase();
            if let Some(val) = remaining.remove(&var) {
                out_lines.push(format!("set {var}={val}"));
                continue;
            }
        }
        out_lines.push(line.to_string());
    }
    for (var, val) in remaining {
        out_lines.push(format!("set {var}={val}"));
    }
    std::fs::write(settings, out_lines.join("\n") + "\n").map_err(|e| e.to_string())?;
    Ok(backup)
}

pub fn last_backup(info: &TronInfo) -> Option<PathBuf> {
    let settings = info.settings_path.as_ref()?;
    let parent = settings.parent()?;
    let prefix = format!("{}.bak-", settings.file_name()?.to_string_lossy());
    let mut found: Vec<PathBuf> = std::fs::read_dir(parent).ok()?.flatten().map(|e| e.path())
        .filter(|p| p.file_name().and_then(|s| s.to_str()).map(|s| s.starts_with(&prefix)).unwrap_or(false))
        .collect();
    found.sort();
    found.pop()
}

pub fn restore_settings(backup: &Path) -> Result<(), String> {
    if !backup.exists() {
        return Err(format!("backup nao encontrado: {}", backup.display()));
    }
    let name = backup.file_name().and_then(|s| s.to_str()).unwrap_or("");
    let orig_name = name.split(".bak-").next().unwrap_or(name);
    let orig = backup.with_file_name(orig_name);
    std::fs::copy(backup, orig).map(|_| ()).map_err(|e| e.to_string())
}

pub fn run_history() -> Vec<Value> {
    std::fs::read_to_string(paths::tron_runs_path()).ok()
        .and_then(|s| serde_json::from_str::<Vec<Value>>(&s).ok())
        .unwrap_or_default()
}

pub fn record_run(entry: Value) {
    paths::ensure_dirs();
    let mut hist = run_history();
    hist.insert(0, entry);
    hist.truncate(30);
    let _ = std::fs::write(paths::tron_runs_path(), serde_json::to_string_pretty(&hist).unwrap_or_else(|_| "[]".into()));
}

pub fn start_run(info: &TronInfo, args: &[String], profile_name: &str) -> Result<RunHandle, String> {
    if !proc::is_admin() {
        return Err("O Tron precisa ser executado como administrador".into());
    }
    let started = Local::now().to_rfc3339();
    let root = info.root.to_string_lossy().into_owned();
    let mut cmd_args: Vec<String> = vec!["/C".into(), "start".into(), "PC Sentinel - Tron".into(), "/D".into(), root, "cmd".into(), "/k".into(), "tron.bat".into()];
    cmd_args.extend(args.iter().cloned());
    let mut cmd = std::process::Command::new("cmd");
    cmd.args(&cmd_args).current_dir(&info.root);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x00000010); // CREATE_NEW_CONSOLE
    }
    let child = cmd.spawn().map_err(|e| format!("falha ao iniciar Tron: {e}"))?;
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

pub fn is_running(pid: u32) -> bool {
    let out = std::process::Command::new("tasklist").args(["/FI", &format!("PID eq {pid}"), "/NH"]).output();
    match out {
        Ok(o) => String::from_utf8_lossy(&o.stdout).contains(&pid.to_string()),
        Err(_) => false,
    }
}

/// Le linhas novas do log do Tron e chama `on_line`. Retorna o offset final.
pub fn tail_log(log_path: &Path, offset: &mut u64, stop: Option<&AtomicBool>, mut on_line: impl FnMut(&str)) {
    use std::io::{Read, Seek, SeekFrom};
    if let Ok(mut f) = std::fs::File::open(log_path) {
        let size = f.metadata().map(|m| m.len()).unwrap_or(0);
        if size < *offset { *offset = 0; }
        if size > *offset {
            let _ = f.seek(SeekFrom::Start(*offset));
            let mut buf = Vec::new();
            if f.read_to_end(&mut buf).is_ok() {
                *offset += buf.len() as u64;
                let text = String::from_utf8_lossy(&buf);
                for line in text.lines() {
                    on_line(line);
                }
            }
        }
    }
    let _ = stop.map(|s| s.load(Ordering::SeqCst));
}

pub fn profiles_path() -> PathBuf {
    paths::ensure_dirs();
    paths::tron_profiles_path()
}

pub fn profiles_load() -> Vec<(String, Selection)> {
    let mut out: Vec<(String, Selection)> = presets().into_iter().map(|(n, s)| (n.to_string(), s)).collect();
    if let Ok(text) = std::fs::read_to_string(profiles_path()) {
        if let Ok(extra) = serde_json::from_str::<BTreeMap<String, Selection>>(&text) {
            for (k, v) in extra {
                if let Some(existing) = out.iter_mut().find(|(n, _)| *n == k) {
                    existing.1 = v;
                } else {
                    out.push((k, v));
                }
            }
        }
    }
    out
}

pub fn profiles_save(profiles: &[(String, Selection)]) -> Result<(), String> {
    let builtin: HashSet<String> = presets().into_iter().map(|(n, _)| n.to_string()).collect();
    let custom: BTreeMap<String, Selection> = profiles.iter()
        .filter(|(n, _)| !builtin.contains(n))
        .map(|(n, s)| (n.clone(), s.clone()))
        .collect();
    std::fs::write(profiles_path(), serde_json::to_string_pretty(&custom).map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())
}

pub fn profile_command_preview(info: &TronInfo, selected: &Selection) -> String {
    let args = build_args(info, selected);
    if args.is_empty() { "tron.bat".into() } else { format!("tron.bat {}", args.join(" ")) }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn real_tron() -> PathBuf {
        PathBuf::from(r"C:\Users\MARY\Downloads\tron cleaner\tron")
    }

    fn write(path: &Path, text: &str) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    fn make_fixture(root: &Path) {
        write(&root.join("resources/functions/initialize_environment.bat"), "set TRON_VERSION=9.9.9\nset TRON_DATE=2030-01-01\n");
        write(&root.join("tron.bat"), "set SCRIPT_VERSION=2.0.0\n:parse_cmdline_args\nfor %%i in (%*) do (\n  if /i %%i==-a set AUTORUN=yes\n  if /i %%i==-sdb set SKIP_DEBLOAT=yes\n  if /i %%i==-sk set SKIP_KASPERSKY_SCAN=yes\n  if /i %%i==-sd set SKIP_DEFRAG=yes\n)\n:stage_2_de-bloat\nif /i %SKIP_DEBLOAT%==no call x.bat\n:stage_3_disinfect\nif /i %SKIP_KASPERSKY_SCAN%==no call y.bat\n:stage_6_optimize\nif /i %SKIP_DEFRAG%==no call z.bat\n");
        write(&root.join("resources/functions/tron_settings.bat"), ":: AUTORUN        (-a)  = Automatic execution\n:: SKIP_DEBLOAT   (-sdb) = Skip de-bloat section\n:: SKIP_KASPERSKY_SCAN (-sk) = Skip Kaspersky scan\n:: SKIP_DEFRAG    (-sd) = Skip defrag\n:: SKIP_MYSTERY   (-smy) = No such switch in tron.bat\nset LOGPATH=%SystemDrive%\\logs\\tron\nset LOGFILE=tron.log\nset AUTORUN=no\nset SKIP_DEBLOAT=no\nset SKIP_KASPERSKY_SCAN=no\nset SKIP_DEFRAG=no\nset SKIP_MYSTERY=no\n");
        write(&root.join("resources/stage_3_disinfect/stage_3_disinfect.bat"), "if /i %SKIP_KASPERSKY_SCAN%==no call run_kvrt.bat\n");
        write(&root.join("resources/stage_6_optimize/stage_6_optimize.bat"), "if /i %SKIP_DEFRAG%==no call defrag.bat\n");
    }

    fn tmp_root(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("pcs-tron-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        p
    }

    #[test]
    fn parse_real_tron_files() {
        let root = real_tron();
        if !root.join("tron.bat").exists() { return; }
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
        let tools3 = info.stage_tools.get("stage_3_disinfect").cloned().unwrap_or_default().join(" ").to_lowercase();
        assert!(tools3.contains("kaspersky") || tools3.contains("adwcleaner") || tools3.contains("malwarebytes"));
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
        assert_eq!(info.option("SKIP_DEFRAG").unwrap().stage, "stage_6_optimize");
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
        assert!(std::fs::read_to_string(&settings).unwrap().contains("AUTO_REBOOT_DELAY=30"));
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
        assert_eq!(found.root, root.canonicalize().unwrap());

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
        assert!(!lim.get("SKIP_DEBLOAT").copied().unwrap_or(false));
    }
}
