//! Testes da camada de traducao (core -> contrato da interface).
//!
//! Sao testes **puros**: nao tocam registro, rede, arquivos do usuario nem
//! segredos. O unico arquivo usado e um temporario com um `vt_usage.json`
//! sintetico.
use std::path::PathBuf;

use pc_sentinel::core::config::Config;
use pc_sentinel::core::protection::ProtectionSnapshot;
use pc_sentinel::core::tron::{TronInfo, TronOption};

use crate::dto::Tone;
use crate::mapping;

fn temp_dir(label: &str) -> PathBuf {
    let tick = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!("pcs-tauri-{label}-{}-{tick}", std::process::id()))
}

#[test]
fn protecao_mapeia_indicadores_e_tons() {
    let snap = ProtectionSnapshot {
        defender_dias: Some(5),
        defender_protecao: Some(true),
        tron_rodando: Some(false),
        ultimo_scan: Some(("Limpo".into(), "2026-12-20".into())),
        atualizacoes_disponiveis: Some(2),
        atualizacoes_verificadas: true,
        reinicio_pendente: Some(false),
    };
    let items = mapping::protection_items(&snap);
    assert_eq!(items.len(), 5);
    let defender = items.iter().find(|i| i.id == "defender").unwrap();
    assert_eq!(defender.label, "Defender");
    assert_eq!(defender.status, Tone::Warn);
    assert!(defender.detail.contains("5 dias"), "{}", defender.detail);
    let jogos = items.iter().find(|i| i.id == "jogos").unwrap();
    assert_eq!(jogos.status, Tone::Ok);
    let atualizacoes = items.iter().find(|i| i.id == "updates").unwrap();
    assert_eq!(atualizacoes.status, Tone::Warn);
    let sistema = items.iter().find(|i| i.id == "system").unwrap();
    assert_eq!(sistema.status, Tone::Ok);
}

#[test]
fn protecao_sem_informacao_fica_neutra_e_nao_ok() {
    let items = mapping::protection_items(&ProtectionSnapshot::default());
    assert!(items.iter().all(|i| i.status != Tone::Ok));
    assert!(items.iter().all(|i| i.status == Tone::Neutral));
}

#[test]
fn veredito_do_core_vira_tom_da_interface() {
    assert_eq!(mapping::verdict_tone("Limpo"), Tone::Ok);
    assert_eq!(mapping::verdict_tone("Suspeito"), Tone::Warn);
    assert_eq!(mapping::verdict_tone("Ameaça"), Tone::Error);
    assert_eq!(mapping::verdict_tone("Inconclusivo"), Tone::Neutral);
}

#[test]
fn uso_das_chaves_vem_do_arquivo_de_cota() {
    let dir = temp_dir("vt-usage");
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("vt_usage.json");

    // Schema 2: uma entrada por chave.
    std::fs::write(
        &path,
        r#"{"schema":2,"keys":{"k1":{"day":"2026-12-21","used":42},"k2":{"day":"2026-12-21","used":7}}}"#,
    )
    .unwrap();
    let ids = vec!["k1".to_string(), "k2".to_string()];
    let usage = mapping::vt_usage_map(&path, &ids);
    assert_eq!(usage.get("k1"), Some(&42));
    assert_eq!(usage.get("k2"), Some(&7));

    // Schema 1 (chave unica): o contador pertence a unica chave conhecida.
    std::fs::write(&path, r#"{"day":"2026-12-21","used":19}"#).unwrap();
    let usage = mapping::vt_usage_map(&path, &ids);
    assert_eq!(usage.get("k1"), Some(&19));
    assert_eq!(usage.get("k2"), None);

    // Arquivo ausente: cota zerada (nunca inventa numero).
    let usage = mapping::vt_usage_map(&dir.join("nao-existe.json"), &ids);
    assert!(usage.is_empty());

    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn chave_ilegivel_vira_estado_sem_segredo() {
    let dir = temp_dir("vt-key");
    std::fs::create_dir_all(&dir).unwrap();
    let usage = dir.join("vt_usage.json");
    std::fs::write(&usage, r#"{"schema":2,"keys":{}}"#).unwrap();

    let mut cfg = Config::new(None, Some(dir.join("config.json")));
    let id = cfg.vt_add_key("Conta", "segredo-de-teste").unwrap();
    cfg.save().unwrap();

    let keys = mapping::vt_keys(&cfg, &usage);
    assert_eq!(keys.len(), 1);
    let key = &keys[0];
    assert_eq!(key.id, id);
    assert_eq!(key.state, "readable");
    assert!(key.enabled);
    // A mascara nunca e o texto puro do segredo.
    assert!(!key.masked.contains("segredo-de-teste"));
    assert!(!key.masked.is_empty());
    assert_eq!(key.usage_today, 0);
    assert_eq!(key.daily_budget, 450);

    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn opcoes_do_tron_marcam_as_somente_alteraveis() {
    let mut info = TronInfo::default();
    info.options = vec![
        TronOption {
            var: "SKIP_DEBLOAT".into(),
            switch: Some("-sdb".into()),
            default: "no".into(),
            desc: "Pula a remocao de bloatware OEM".into(),
            stage: "stage_3_debloating".into(),
            kind: "skip".into(),
            is_skip: true,
        },
        TronOption {
            var: "AUTO_REBOOT_DELAY".into(),
            switch: Some("-r".into()),
            default: "15".into(),
            desc: "Reinicia o PC ao final".into(),
            stage: "stage_9_reboot".into(),
            kind: "flag".into(),
            is_skip: false,
        },
    ];
    let options = mapping::tron_options(&info);
    assert_eq!(options.len(), 2);
    let skip = options.iter().find(|o| o.id == "SKIP_DEBLOAT").unwrap();
    assert!(!skip.read_only, "SKIP_* e alternavel pelo app");
    assert!(!skip.value, "valor no = desligado");
    assert_eq!(skip.flag, "-sdb");
    let reboot = options
        .iter()
        .find(|o| o.id == "AUTO_REBOOT_DELAY")
        .unwrap();
    assert!(
        reboot.read_only,
        "switch numerico nao e interruptor do settings"
    );
}

#[test]
fn inventario_mapeia_escopo_e_tamanho() {
    use pc_sentinel::core::uninstaller::{AppScope, InstalledApp as CoreApp};
    let apps = vec![CoreApp {
        id: "HKLM:64:Teste".into(),
        name: "Teste".into(),
        publisher: "Editor".into(),
        version: "1.0".into(),
        install_date: String::new(),
        estimated_bytes: Some(2 * 1024 * 1024),
        install_location: String::new(),
        scope: AppScope::Maquina,
        system_component: false,
    }];
    let mapped = mapping::installed_apps(&apps);
    assert_eq!(mapped.len(), 1);
    assert_eq!(mapped[0].scope, "Máquina");
    assert_eq!(mapped[0].size_mb, Some(2.0));
    // O core nao le `UninstallString`: o campo fica ausente (interface somente leitura).
    assert!(mapped[0].uninstall.is_none());
}

#[test]
fn atualizacoes_sem_verificacao_sao_honestas() {
    let snapshot = mapping::updates_snapshot(None);
    assert!(snapshot.components.is_empty());
    assert_eq!(snapshot.last_check, "");
    assert_eq!(snapshot.details.len(), 1);
    assert_eq!(snapshot.details[0].status, Tone::Info);
}

#[test]
fn status_do_core_vira_tom_da_interface() {
    use pc_sentinel::core::protection::Status;
    assert_eq!(Tone::from_core_status(Status::Ok), Tone::Ok);
    assert_eq!(Tone::from_core_status(Status::Warn), Tone::Warn);
    assert_eq!(Tone::from_core_status(Status::Err), Tone::Error);
    assert_eq!(Tone::from_core_status(Status::Unknown), Tone::Neutral);
}
