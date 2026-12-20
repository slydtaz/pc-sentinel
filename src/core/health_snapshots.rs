//! Snapshots locais da saúde do sistema para comparação do Booster.
use chrono::Local;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fmt::Display;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

const SCHEMA_VERSION: u32 = 1;
static FILE_SEQUENCE: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HealthSnapshot {
    pub schema_version: u32,
    pub captured_at: String,
    pub ram_total_mb: Option<u64>,
    pub ram_free_mb: Option<u64>,
    pub disk_free_gb: Option<f64>,
    pub disk_used_gb: Option<f64>,
    pub startup_count: Option<u64>,
    pub defender_on: Option<bool>,
    pub pending_reboot: Option<bool>,
    pub uptime_seconds: Option<i64>,
}

impl HealthSnapshot {
    fn validate(&self) -> Result<(), String> {
        if self.schema_version != SCHEMA_VERSION {
            return Err(format!(
                "Versão de snapshot não suportada: {} (esperada: {})",
                self.schema_version, SCHEMA_VERSION
            ));
        }
        if self.captured_at.trim().is_empty() {
            return Err("O horário da coleta está vazio".to_string());
        }
        Ok(())
    }
}

pub fn from_health_json(value: &Value, captured_at: String) -> Result<HealthSnapshot, String> {
    if !value.is_object() {
        return Err("A coleta de saúde não retornou um objeto válido".to_string());
    }
    if let Some(error) = value.get("error") {
        let detail = error
            .as_str()
            .map(str::to_string)
            .unwrap_or_else(|| error.to_string());
        return Err(format!("Falha ao coletar a saúde do sistema: {detail}"));
    }
    if captured_at.trim().is_empty() {
        return Err("O horário da coleta está vazio".to_string());
    }

    Ok(HealthSnapshot {
        schema_version: SCHEMA_VERSION,
        captured_at,
        ram_total_mb: value.get("ram_total_mb").and_then(Value::as_u64),
        ram_free_mb: value.get("ram_free_mb").and_then(Value::as_u64),
        disk_free_gb: value.get("disk_free_gb").and_then(Value::as_f64),
        disk_used_gb: value.get("disk_used_gb").and_then(Value::as_f64),
        startup_count: value.get("startup_count").and_then(Value::as_u64),
        defender_on: value.get("defender_on").and_then(Value::as_bool),
        pending_reboot: value.get("pending_reboot").and_then(Value::as_bool),
        uptime_seconds: value.get("uptime_seconds").and_then(Value::as_i64),
    })
}

pub fn compare_markdown(before: &HealthSnapshot, after: &HealthSnapshot) -> String {
    let mut report = String::new();
    report.push_str("# Comparação da saúde do sistema\n\n");
    report.push_str(&format!("**Referência:** {}\n\n", before.captured_at));
    report.push_str(&format!("**Coleta atual:** {}\n\n", after.captured_at));
    report.push_str("| Indicador | Antes | Agora | Variação |\n");
    report.push_str("|---|---:|---:|---:|\n");

    push_row(
        &mut report,
        "RAM livre (MB)",
        display_option(before.ram_free_mb),
        display_option(after.ram_free_mb),
        delta_u64(before.ram_free_mb, after.ram_free_mb, " MB"),
    );
    push_row(
        &mut report,
        "RAM total (MB)",
        display_option(before.ram_total_mb),
        display_option(after.ram_total_mb),
        delta_u64(before.ram_total_mb, after.ram_total_mb, " MB"),
    );
    push_row(
        &mut report,
        "Espaço livre (GB)",
        display_option_f64(before.disk_free_gb),
        display_option_f64(after.disk_free_gb),
        delta_f64(before.disk_free_gb, after.disk_free_gb, " GB"),
    );
    push_row(
        &mut report,
        "Espaço usado (GB)",
        display_option_f64(before.disk_used_gb),
        display_option_f64(after.disk_used_gb),
        delta_f64(before.disk_used_gb, after.disk_used_gb, " GB"),
    );
    push_row(
        &mut report,
        "Itens de inicialização",
        display_option(before.startup_count),
        display_option(after.startup_count),
        delta_u64(before.startup_count, after.startup_count, ""),
    );
    push_row(
        &mut report,
        "Defender em tempo real",
        display_bool(before.defender_on),
        display_bool(after.defender_on),
        state_change(before.defender_on, after.defender_on),
    );
    push_row(
        &mut report,
        "Reinício pendente",
        display_bool(before.pending_reboot),
        display_bool(after.pending_reboot),
        state_change(before.pending_reboot, after.pending_reboot),
    );
    push_row(
        &mut report,
        "Tempo ligado",
        display_uptime(before.uptime_seconds),
        display_uptime(after.uptime_seconds),
        delta_i64(before.uptime_seconds, after.uptime_seconds),
    );

    report.push_str(
        "\n> **Importante:** esta comparação registra diferenças observadas entre duas coletas. \
         Ela não mede desempenho em condições controladas e não prova que a alteração foi causada pelo Booster. \
         Reinicializações, programas abertos, tarefas em segundo plano e mudanças externas podem afetar os valores.\n",
    );
    report
}

pub fn save_reference(path: &Path, snapshot: &HealthSnapshot) -> Result<(), String> {
    snapshot.validate()?;
    let data = serde_json::to_vec_pretty(snapshot)
        .map_err(|e| format!("Não foi possível serializar a referência: {e}"))?;
    write_atomically(path, &data)
}

pub fn load_reference(path: &Path) -> Result<HealthSnapshot, String> {
    let data = fs::read(path).map_err(|e| format!("Não foi possível ler a referência: {e}"))?;
    let value: Value = serde_json::from_slice(&data)
        .map_err(|e| format!("A referência está inválida ou corrompida: {e}"))?;
    let version = value
        .get("schema_version")
        .and_then(Value::as_u64)
        .ok_or_else(|| "A referência não informa a versão do formato".to_string())?;
    if version != u64::from(SCHEMA_VERSION) {
        return Err(format!("Versão de snapshot não suportada: {version}"));
    }
    let snapshot: HealthSnapshot = serde_json::from_value(value)
        .map_err(|e| format!("A referência não corresponde ao formato esperado: {e}"))?;
    snapshot.validate()?;
    Ok(snapshot)
}

pub fn write_comparison_report(
    reports_dir: &Path,
    before: &HealthSnapshot,
    after: &HealthSnapshot,
) -> Result<PathBuf, String> {
    before.validate()?;
    after.validate()?;
    fs::create_dir_all(reports_dir)
        .map_err(|e| format!("Não foi possível criar a pasta de relatórios: {e}"))?;

    let stamp = Local::now().format("%Y%m%d-%H%M%S").to_string();
    let content = compare_markdown(before, after);
    for _ in 0..100 {
        let sequence = FILE_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let name = format!(
            "booster-comparacao-{stamp}-{}-{sequence}.md",
            std::process::id()
        );
        let path = reports_dir.join(name);
        match OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(mut file) => {
                if let Err(error) = file
                    .write_all(content.as_bytes())
                    .and_then(|_| file.sync_all())
                {
                    let _ = fs::remove_file(&path);
                    return Err(format!("Não foi possível gravar o relatório: {error}"));
                }
                return Ok(path);
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => {
                return Err(format!("Não foi possível criar o relatório: {error}"));
            }
        }
    }
    Err("Não foi possível gerar um nome único para o relatório".to_string())
}

fn write_atomically(path: &Path, data: &[u8]) -> Result<(), String> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)
        .map_err(|e| format!("Não foi possível criar a pasta da referência: {e}"))?;
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("booster-reference.json");

    let mut temp_path = None;
    let mut file: Option<File> = None;
    for _ in 0..100 {
        let sequence = FILE_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let candidate = parent.join(format!(
            ".{file_name}.tmp-{}-{sequence}",
            std::process::id()
        ));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(opened) => {
                temp_path = Some(candidate);
                file = Some(opened);
                break;
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => {
                return Err(format!(
                    "Não foi possível criar arquivo temporário: {error}"
                ));
            }
        }
    }

    let temp_path = temp_path.ok_or_else(|| {
        "Não foi possível criar um arquivo temporário exclusivo para a referência".to_string()
    })?;
    let mut file = file.expect("arquivo temporário definido junto com o caminho");
    let write_result = file.write_all(data).and_then(|_| file.sync_all());
    drop(file);
    if let Err(error) = write_result {
        let _ = fs::remove_file(&temp_path);
        return Err(format!("Não foi possível gravar a referência: {error}"));
    }

    if let Err(error) = fs::rename(&temp_path, path) {
        let _ = fs::remove_file(&temp_path);
        return Err(format!(
            "Não foi possível substituir a referência anterior: {error}"
        ));
    }
    Ok(())
}

fn push_row(report: &mut String, label: &str, before: String, after: String, delta: String) {
    report.push_str(&format!("| {label} | {before} | {after} | {delta} |\n"));
}

fn display_option<T: Display>(value: Option<T>) -> String {
    value
        .map(|v| v.to_string())
        .unwrap_or_else(|| "Não disponível".to_string())
}

fn display_option_f64(value: Option<f64>) -> String {
    value
        .map(|v| format!("{v:.1}"))
        .unwrap_or_else(|| "Não disponível".to_string())
}

fn display_bool(value: Option<bool>) -> String {
    match value {
        Some(true) => "Ativo".to_string(),
        Some(false) => "Inativo".to_string(),
        None => "Não disponível".to_string(),
    }
}

fn display_uptime(value: Option<i64>) -> String {
    value
        .map(|seconds| {
            if seconds < 0 {
                return "Inválido".to_string();
            }
            let hours = seconds / 3600;
            let minutes = (seconds % 3600) / 60;
            format!("{hours}h {minutes}min")
        })
        .unwrap_or_else(|| "Não disponível".to_string())
}

fn delta_u64(before: Option<u64>, after: Option<u64>, unit: &str) -> String {
    match (before, after) {
        (Some(before), Some(after)) => {
            let delta = i128::from(after) - i128::from(before);
            format!("{delta:+}{unit}")
        }
        _ => "Não disponível".to_string(),
    }
}

fn delta_i64(before: Option<i64>, after: Option<i64>) -> String {
    match (before, after) {
        (Some(before), Some(after)) => {
            let delta = i128::from(after) - i128::from(before);
            format!("{delta:+} s")
        }
        _ => "Não disponível".to_string(),
    }
}

fn delta_f64(before: Option<f64>, after: Option<f64>, unit: &str) -> String {
    match (before, after) {
        (Some(before), Some(after)) => format!("{:+.1}{unit}", after - before),
        _ => "Não disponível".to_string(),
    }
}

fn state_change(before: Option<bool>, after: Option<bool>) -> String {
    match (before, after) {
        (Some(a), Some(b)) if a == b => "Sem mudança".to_string(),
        (Some(false), Some(true)) => "Ativado".to_string(),
        (Some(true), Some(false)) => "Desativado".to_string(),
        (Some(_), Some(_)) => "Mudou".to_string(),
        _ => "Não disponível".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn rejeita_erro_de_coleta_em_vez_de_salvar_snapshot_vazio() {
        let err = from_health_json(
            &json!({"error": "Defender indisponível"}),
            "2026-12-20T12:00:00-03:00".to_string(),
        )
        .unwrap_err();
        assert!(err.contains("Defender indisponível"));
    }

    #[test]
    fn metricas_ausentes_permanecem_indisponiveis() {
        let snapshot = from_health_json(
            &json!({
                "ram_total_mb": 8192,
                "ram_free_mb": 4096,
                "disk_free_gb": 100.0,
                "disk_used_gb": 200.0,
                "startup_count": 12,
                "defender_on": null,
                "pending_reboot": false,
                "uptime_seconds": 3600
            }),
            "2026-12-20T12:00:00-03:00".to_string(),
        )
        .unwrap();

        assert_eq!(snapshot.ram_total_mb, Some(8192));
        assert_eq!(snapshot.defender_on, None);
    }

    #[test]
    fn compara_metricas_e_explica_dados_indisponiveis() {
        let before = HealthSnapshot {
            schema_version: 1,
            captured_at: "2026-12-20T11:00:00-03:00".into(),
            ram_total_mb: Some(8192),
            ram_free_mb: Some(2048),
            disk_free_gb: Some(50.0),
            disk_used_gb: Some(150.0),
            startup_count: Some(10),
            defender_on: Some(true),
            pending_reboot: Some(false),
            uptime_seconds: Some(7200),
        };
        let after = HealthSnapshot {
            schema_version: 1,
            captured_at: "2026-12-20T12:00:00-03:00".into(),
            ram_total_mb: Some(8192),
            ram_free_mb: Some(3072),
            disk_free_gb: Some(45.0),
            disk_used_gb: Some(155.0),
            startup_count: Some(8),
            defender_on: None,
            pending_reboot: Some(true),
            uptime_seconds: Some(10800),
        };

        let report = compare_markdown(&before, &after);
        assert!(report.contains("+1024 MB"));
        assert!(report.contains("-5.0 GB"));
        assert!(report.contains("Não disponível"));
        assert!(report.contains("não prova que a alteração foi causada pelo Booster"));
    }

    #[test]
    fn referencia_persiste_e_rejeita_schema_desconhecido() {
        let dir = std::env::temp_dir().join(format!("pc-sentinel-health-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("reference.json");
        let snapshot = HealthSnapshot {
            schema_version: 1,
            captured_at: "2026-12-20T12:00:00-03:00".into(),
            ram_total_mb: Some(8192),
            ram_free_mb: None,
            disk_free_gb: Some(100.0),
            disk_used_gb: Some(200.0),
            startup_count: Some(12),
            defender_on: None,
            pending_reboot: Some(false),
            uptime_seconds: Some(3600),
        };

        save_reference(&path, &snapshot).unwrap();
        assert_eq!(load_reference(&path).unwrap(), snapshot);

        let unknown_path = dir.join("unknown.json");
        std::fs::write(
            &unknown_path,
            r#"{"schema_version":999,"captured_at":"2026-12-20","ram_total_mb":null}"#,
        )
        .unwrap();
        assert!(load_reference(&unknown_path)
            .unwrap_err()
            .contains("versão"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
