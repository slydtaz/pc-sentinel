//! Caminhos centrais do PC Sentinel.
use std::path::PathBuf;
use std::sync::OnceLock;
static MIGRATION_STATUS: OnceLock<String> = OnceLock::new();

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
    #[cfg(test)]
    {
        std::env::temp_dir().join(format!(
            "pc-sentinel-tests-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ))
    }

    #[cfg(not(test))]
    {
        if let Ok(v) = std::env::var("PCSENTINEL_DATA_DIR") {
            if !v.trim().is_empty() {
                return PathBuf::from(v);
            }
        }
        if let Some(local) = std::env::var_os("LOCALAPPDATA").filter(|v| !v.is_empty()) {
            return PathBuf::from(local).join("PCSentinel").join("data");
        }
        app_root().join("data")
    }
}

/// Copia dados das versões que gravavam ao lado do executável ou do projeto.
/// Arquivos válidos mais recentes vencem; origens nunca são removidas.
pub fn migrate_legacy_data_to(
    destination: &std::path::Path,
    legacy_roots: &[PathBuf],
) -> Result<usize, String> {
    use std::time::SystemTime;
    std::fs::create_dir_all(destination).map_err(|e| format!("criar dados: {e}"))?;
    let mut copied = 0;
    for root in legacy_roots {
        let source = root.join("data");
        if !source.is_dir() || source == destination {
            continue;
        }
        let mut pending = vec![source.clone()];
        while let Some(dir) = pending.pop() {
            for entry in std::fs::read_dir(&dir).map_err(|e| format!("ler dados legados: {e}"))? {
                let entry = entry.map_err(|e| e.to_string())?;
                let from = entry.path();
                let kind = entry.file_type().map_err(|e| e.to_string())?;
                if kind.is_symlink() {
                    continue;
                }
                let relative = from.strip_prefix(&source).map_err(|e| e.to_string())?;
                let to = destination.join(relative);
                if kind.is_dir() {
                    std::fs::create_dir_all(&to).map_err(|e| e.to_string())?;
                    pending.push(from);
                    continue;
                }
                if !kind.is_file() {
                    continue;
                }
                let src_time = entry
                    .metadata()
                    .and_then(|m| m.modified())
                    .unwrap_or(SystemTime::UNIX_EPOCH);
                let dst_time = std::fs::metadata(&to)
                    .and_then(|m| m.modified())
                    .unwrap_or(SystemTime::UNIX_EPOCH);
                let bytes =
                    std::fs::read(&from).map_err(|e| format!("ler {}: {e}", from.display()))?;
                let filename = relative.to_string_lossy().replace('\\', "/");
                if to.exists()
                    && dst_time >= src_time
                    && filename != "config.json"
                    && filename != "vt_usage.json"
                {
                    continue;
                }
                if is_json_file(entry.file_name().as_os_str())
                    && serde_json::from_slice::<serde_json::Value>(&bytes).is_err()
                {
                    let corrupt = to.with_extension(format!(
                        "{}.corrompido",
                        to.extension().and_then(|x| x.to_str()).unwrap_or("json")
                    ));
                    std::fs::create_dir_all(to.parent().unwrap_or(destination))
                        .map_err(|e| e.to_string())?;
                    if !corrupt.exists() {
                        let _ = std::fs::copy(&from, corrupt);
                    }
                    continue;
                }
                std::fs::create_dir_all(to.parent().unwrap_or(destination))
                    .map_err(|e| e.to_string())?;
                if to.exists() && (filename == "config.json" || filename == "vt_usage.json") {
                    if let Ok(existing) = std::fs::read(&to) {
                        if let Some(merged) =
                            merge_json_state(&filename, &existing, &bytes, src_time > dst_time)
                        {
                            if merged != existing {
                                write_migration_file(&to, &merged)?;
                                copied += 1;
                            }
                            continue;
                        }
                    }
                }
                write_migration_file(&to, &bytes)?;
                copied += 1;
            }
        }
    }
    Ok(copied)
}

fn write_migration_file(to: &std::path::Path, bytes: &[u8]) -> Result<(), String> {
    if to.exists() {
        let stamp = chrono::Local::now().format("%Y%m%d-%H%M%S");
        let backup = to.with_file_name(format!(
            "{}.{}.bak",
            to.file_name().unwrap_or_default().to_string_lossy(),
            stamp
        ));
        if !backup.exists() {
            std::fs::copy(to, backup).map_err(|e| format!("backup {}: {e}", to.display()))?;
        }
    }
    let temp = to.with_extension(format!("migrating-{}", std::process::id()));
    std::fs::write(&temp, bytes).map_err(|e| e.to_string())?;
    if to.exists() {
        std::fs::remove_file(to).map_err(|e| e.to_string())?;
    }
    std::fs::rename(&temp, to).map_err(|e| e.to_string())
}

fn merge_json_state(
    filename: &str,
    old: &[u8],
    new: &[u8],
    incoming_is_newer: bool,
) -> Option<Vec<u8>> {
    let mut current: serde_json::Value = serde_json::from_slice(old).ok()?;
    let incoming: serde_json::Value = serde_json::from_slice(new).ok()?;
    if filename == "config.json" {
        let a = current.as_object_mut()?;
        let b = incoming.as_object()?;
        let mut secrets = a
            .get("secrets")
            .and_then(|v| v.as_object())
            .cloned()
            .unwrap_or_default();
        let older_secrets = if incoming_is_newer {
            a.get("secrets").and_then(|v| v.as_object())
        } else {
            b.get("secrets").and_then(|v| v.as_object())
        };
        let newer_secrets = if incoming_is_newer {
            b.get("secrets").and_then(|v| v.as_object())
        } else {
            a.get("secrets").and_then(|v| v.as_object())
        };
        for (key, value) in older_secrets.into_iter().flatten() {
            secrets.insert(key.clone(), value.clone());
        }
        for (key, value) in newer_secrets.into_iter().flatten() {
            secrets.insert(key.clone(), value.clone());
        }
        if !secrets.is_empty() {
            a.insert("secrets".into(), serde_json::Value::Object(secrets));
        }
        if incoming_is_newer {
            for (key, value) in b {
                if key != "secrets" {
                    a.insert(key.clone(), value.clone());
                }
            }
        }
    } else if filename == "vt_usage.json" {
        let a = current.as_object_mut()?;
        let b = incoming.as_object()?;
        let mut keys = a
            .get("keys")
            .and_then(|v| v.as_object())
            .cloned()
            .unwrap_or_default();
        let older_keys = if incoming_is_newer {
            a.get("keys").and_then(|v| v.as_object())
        } else {
            b.get("keys").and_then(|v| v.as_object())
        };
        let newer_keys = if incoming_is_newer {
            b.get("keys").and_then(|v| v.as_object())
        } else {
            a.get("keys").and_then(|v| v.as_object())
        };
        for (id, usage) in older_keys.into_iter().flatten() {
            keys.insert(id.clone(), usage.clone());
        }
        for (id, usage) in newer_keys.into_iter().flatten() {
            keys.insert(id.clone(), usage.clone());
        }
        a.insert("keys".into(), serde_json::Value::Object(keys));
        if incoming_is_newer {
            if let Some(schema) = b.get("schema") {
                a.insert("schema".into(), schema.clone());
            }
        }
    }
    serde_json::to_vec_pretty(&current).ok()
}

fn is_json_file(name: &std::ffi::OsStr) -> bool {
    std::path::Path::new(name)
        .extension()
        .is_some_and(|x| x.eq_ignore_ascii_case("json"))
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
    let override_set = std::env::var("PCSENTINEL_DATA_DIR")
        .map(|v| !v.trim().is_empty())
        .unwrap_or(false);
    if !override_set {
        // `app_root()` ja aponta para a raiz do projeto em builds de
        // desenvolvimento (target/debug|release) e para a pasta do executavel
        // em producao. Nao migrar `CARGO_MANIFEST_DIR` em producao: isso
        // copiaria dados da maquina que compilou o binario para o usuario.
        let legacy = vec![app_root()];
        let result = migrate_legacy_data_to(&data_dir(), &legacy);
        let status = match result {
            Ok(n) if n == 0 => {
                "Dados no diretório canônico; nenhuma migração pendente.".to_string()
            }
            Ok(n) => format!("Migração concluída: {n} arquivo(s) copiado(s)/mesclado(s)."),
            Err(e) => format!("Migração de dados pendente: {e}"),
        };
        let _ = MIGRATION_STATUS.set(status);
    } else {
        let _ = MIGRATION_STATUS.set("Diretório temporário configurado por PCSENTINEL_DATA_DIR; migração automática ignorada.".into());
    }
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

pub fn migration_status() -> &'static str {
    MIGRATION_STATUS
        .get()
        .map(String::as_str)
        .unwrap_or("Status de migração ainda não disponível.")
}

#[cfg(test)]
mod tests {
    use super::*;
    fn temp_root(label: &str) -> PathBuf {
        let tick = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("pcs-path-{label}-{}-{tick}", std::process::id()))
    }

    #[test]
    fn migra_arquivos_legados_mescla_secrets_e_cotas_sem_apagar_origens() {
        let base = temp_root("merge");
        let dest = base.join("canonical");
        let old_root = base.join("legacy");
        std::fs::create_dir_all(dest.as_path()).unwrap();
        std::fs::create_dir_all(old_root.join("data/backups/r1")).unwrap();
        std::fs::write(
            old_root.join("data/backups/r1/journal.json"),
            "{\"receipt\":true}",
        )
        .unwrap();
        std::fs::write(dest.join("config.json"), r#"{"schema":1,"first_run":false,"secrets":{"vt_key_k1":"dpapi:a","custom":"dpapi:x"}}"#).unwrap();
        std::fs::write(
            old_root.join("data/config.json"),
            r#"{"schema":1,"first_run":true,"secrets":{"vt_key_k2":"dpapi:b","custom":"dpapi:y"}}"#,
        )
        .unwrap();
        std::fs::write(
            dest.join("vt_usage.json"),
            r#"{"schema":2,"keys":{"k1":{"day":"2026-12-20","used":81}}}"#,
        )
        .unwrap();
        std::fs::write(
            old_root.join("data/vt_usage.json"),
            r#"{"schema":2,"keys":{"k2":{"day":"2026-12-20","used":19}}}"#,
        )
        .unwrap();
        migrate_legacy_data_to(&dest, &[old_root.clone()]).unwrap();
        let config: serde_json::Value =
            serde_json::from_slice(&std::fs::read(dest.join("config.json")).unwrap()).unwrap();
        assert_eq!(config["secrets"]["vt_key_k1"], "dpapi:a");
        assert_eq!(config["secrets"]["vt_key_k2"], "dpapi:b");
        assert!(matches!(
            config["secrets"]["custom"].as_str(),
            Some("dpapi:x" | "dpapi:y")
        ));
        let usage: serde_json::Value =
            serde_json::from_slice(&std::fs::read(dest.join("vt_usage.json")).unwrap()).unwrap();
        assert_eq!(usage["keys"]["k1"]["used"], 81);
        assert_eq!(usage["keys"]["k2"]["used"], 19);
        assert!(
            dest.join("backups/r1/journal.json").exists(),
            "subpastas de recibos também migram"
        );
        assert!(
            old_root.join("data/config.json").exists(),
            "origem nunca removida"
        );
        assert!(std::fs::read_dir(&dest).unwrap().any(|e| e
            .unwrap()
            .file_name()
            .to_string_lossy()
            .contains(".bak")));
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn json_corrompido_na_origem_e_preservado_com_sufixo() {
        let base = temp_root("corrupt");
        let dest = base.join("canonical");
        let root = base.join("legacy");
        std::fs::create_dir_all(root.join("data")).unwrap();
        std::fs::create_dir_all(&dest).unwrap();
        std::fs::write(root.join("data/config.json"), "{broken").unwrap();
        migrate_legacy_data_to(&dest, &[root.clone()]).unwrap();
        assert!(!dest.join("config.json").exists());
        assert!(dest.join("config.json.corrompido").exists());
        assert!(root.join("data/config.json").exists());
        let _ = std::fs::remove_dir_all(base);
    }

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
