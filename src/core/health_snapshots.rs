//! Snapshots locais da saúde do sistema para comparação do Booster.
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
            r#"{
                "schema_version": 999,
                "captured_at": "2026-12-20",
                "ram_total_mb": null,
                "ram_free_mb": null,
                "disk_free_gb": null,
                "disk_used_gb": null,
                "startup_count": null,
                "defender_on": null,
                "pending_reboot": null,
                "uptime_seconds": null
            }"#,
        )
        .unwrap();
        assert!(load_reference(&unknown_path)
            .unwrap_err()
            .contains("versão"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
