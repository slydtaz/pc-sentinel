//! Caminhos centrais do PC Sentinel.
use std::path::PathBuf;
use std::sync::OnceLock;

pub const APP_NAME: &str = "PC Sentinel";
/// Versao do app: sempre a mesma do `Cargo.toml` (nunca hardcoded).
pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");

pub fn app_version() -> &'static str {
    APP_VERSION
}

fn manifest_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// Raiz do app: pasta do executavel em producao; pasta do projeto em dev.
pub fn app_root() -> PathBuf {
    if let Ok(v) = std::env::var("PCSENTINEL_ROOT") {
        if !v.trim().is_empty() {
            return PathBuf::from(v);
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            let pname = parent.file_name().and_then(|s| s.to_str()).unwrap_or("");
            let gpname = parent
                .parent()
                .and_then(|p| p.file_name())
                .and_then(|s| s.to_str())
                .unwrap_or("");
            if (pname == "debug" || pname == "release") && gpname == "target" {
                return manifest_dir();
            }
            return parent.to_path_buf();
        }
    }
    manifest_dir()
}

pub fn data_dir() -> PathBuf {
    if let Ok(v) = std::env::var("PCSENTINEL_DATA_DIR") {
        if !v.trim().is_empty() {
            return PathBuf::from(v);
        }
    }
    app_root().join("data")
}

pub fn cache_dir() -> PathBuf {
    data_dir().join("cache")
}
pub fn backups_dir() -> PathBuf {
    data_dir().join("backups")
}
pub fn reports_dir() -> PathBuf {
    data_dir().join("reports")
}
pub fn logs_dir() -> PathBuf {
    data_dir().join("logs")
}
pub fn scripts_dir() -> PathBuf {
    data_dir().join("scripts")
}
pub fn config_path() -> PathBuf {
    data_dir().join("config.json")
}
pub fn tron_runs_path() -> PathBuf {
    data_dir().join("tron_runs.json")
}
pub fn vt_usage_path() -> PathBuf {
    data_dir().join("vt_usage.json")
}
pub fn updates_last_path() -> PathBuf {
    data_dir().join("updates_last.json")
}
pub fn state_db_path() -> PathBuf {
    data_dir().join("scans.db")
}
pub fn tron_profiles_path() -> PathBuf {
    data_dir().join("tron_profiles.json")
}

pub fn ensure_dirs() {
    for d in [
        data_dir(),
        cache_dir(),
        backups_dir(),
        reports_dir(),
        logs_dir(),
        scripts_dir(),
    ] {
        let _ = std::fs::create_dir_all(d);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A versao mostrada na UI/auto-atualizacao tem de ser a do `Cargo.toml`.
    #[test]
    fn app_version_bate_com_o_cargo() {
        assert_eq!(APP_VERSION, env!("CARGO_PKG_VERSION"));
        assert_eq!(app_version(), env!("CARGO_PKG_VERSION"));
        // Sem espacos e sem prefixo "v" (a UI ja coloca o "v").
        assert!(!APP_VERSION.contains(char::is_whitespace));
        assert!(!APP_VERSION.starts_with('v'));
    }
}

/// Versao do SO a partir do build do Windows (registry), sem hardcode.
pub fn windows_build() -> u32 {
    static CACHE: OnceLock<u32> = OnceLock::new();
    *CACHE.get_or_init(|| {
        let out = crate::core::proc::run_ps_json(
            "$k = Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion'; [pscustomobject]@{ build = [int]$k.CurrentBuild; display = [string]$k.DisplayVersion; product = [string]$k.ProductName }",
            None,
            20,
        );
        match out {
            Ok(v) => v.get("build").and_then(|b| b.as_u64()).unwrap_or(0) as u32,
            Err(_) => 0,
        }
    })
}
