//! Conversoes do core (`pc_sentinel::core`) para o contrato da interface.
//!
//! Regra desta camada: **nenhum segredo atravessa**. As chaves do VirusTotal
//! viram mascara + estado; o texto puro do segredo nunca e devolvido.
use std::collections::HashMap;
use std::path::Path;

use pc_sentinel::core::config::{mask_secret, Config, SecretRead};
use pc_sentinel::core::hydra::{HydraFlavor, HydraGame, HydraInstall};
use pc_sentinel::core::hydra_cleanup::CleanupReport;
use pc_sentinel::core::protection::ProtectionSnapshot;
use pc_sentinel::core::tron::TronInfo;
use pc_sentinel::core::updates::UpdatesReport;

use crate::dto::*;

// --------------------------- protecao ---------------------------

/// Agrupa o painel do core nos cinco indicadores da barra de protecao.
fn protection_id(label: &str) -> &'static str {
    match label {
        "Defender" => "defender",
        "Tron" => "tron",
        "Jogos" => "jogos",
        "Atualizações" => "updates",
        "Sistema" => "system",
        _ => "system",
    }
}

/// Converte o snapshot do core na lista de indicadores da interface.
pub fn protection_items(snap: &ProtectionSnapshot) -> Vec<ProtectionItem> {
    pc_sentinel::core::protection::aggregate(&snap.inputs())
        .into_iter()
        .map(|item| ProtectionItem {
            id: protection_id(&item.label).to_string(),
            label: item.label,
            detail: item.valor,
            status: Tone::from_core_status(item.status),
        })
        .collect()
}

// --------------------------- virustotal ---------------------------

/// Le o uso diario por chave de `vt_usage.json` (schema 2 e o legado schema 1).
///
/// O arquivo nao tem segredo: e apenas contador de cota. Leitura somente.
pub fn vt_usage_map(path: &Path, key_ids: &[String]) -> HashMap<String, u32> {
    let mut out = HashMap::new();
    let Ok(text) = std::fs::read_to_string(path) else {
        return out;
    };
    let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) else {
        return out;
    };
    if let Some(keys) = value.get("keys").and_then(|k| k.as_object()) {
        for (id, entry) in keys {
            let used = entry
                .get("used")
                .and_then(|u| u.as_u64())
                .unwrap_or(0)
                .min(u32::MAX as u64) as u32;
            out.insert(id.clone(), used);
        }
        return out;
    }
    // Schema 1 (chave unica): o contador pertence a unica chave conhecida.
    if let Some(used) = value.get("used").and_then(|u| u.as_u64()) {
        if let Some(first) = key_ids.first() {
            out.insert(first.clone(), used.min(u32::MAX as u64) as u32);
        }
    }
    out
}

/// Lista as chaves do VirusTotal sem expor segredo: mascara + estado + cota.
pub fn vt_keys(cfg: &Config, usage_path: &Path) -> Vec<VtKey> {
    let metas = cfg.vt_keys();
    let ids: Vec<String> = metas.iter().map(|m| m.id.clone()).collect();
    let usage = vt_usage_map(usage_path, &ids);
    let budget = cfg.get_i64("vt_daily_budget").max(0) as u32;
    metas
        .into_iter()
        .map(|meta| {
            let (state, masked) = match cfg.vt_key_read(&meta.id) {
                SecretRead::Readable(secret) => ("readable", mask_secret(&secret)),
                SecretRead::Unreadable => ("unreadable", String::new()),
                SecretRead::Missing => ("missing", String::new()),
            };
            let usage_today = usage.get(&meta.id).copied().unwrap_or(0);
            VtKey {
                id: meta.id,
                label: meta.label,
                enabled: meta.enabled,
                state: state.to_string(),
                masked,
                usage_today,
                daily_budget: budget,
            }
        })
        .collect()
}

// --------------------------- configuracao ---------------------------

/// Monta o snapshot de configuracao a partir do `config.json` real.
pub fn settings_snapshot(
    cfg: &Config,
    tron: Option<&TronInfo>,
    hydras: &[HydraInstall],
    usage_path: &Path,
) -> SettingsSnapshot {
    let hydra_root = |flavor: HydraFlavor| -> String {
        hydras
            .iter()
            .find(|h| h.flavor == flavor)
            .map(|h| h.root.to_string_lossy().to_string())
            .unwrap_or_default()
    };
    let theme = match cfg.get_str("theme").as_deref() {
        Some("dark") => "dark",
        Some("light") => "light",
        _ => "system",
    };
    SettingsSnapshot {
        tron_auto_detect: cfg.get_bool("tron_auto_detect"),
        tron_path: cfg.get_str("tron_path").unwrap_or_default(),
        tron_detected: tron.is_some(),
        tron_detected_version: tron
            .map(|t| t.version.clone())
            .filter(|v| !v.is_empty() && v != "?")
            .unwrap_or_default(),
        hydra_auto_detect: cfg.get_bool("hydra_auto_detect"),
        hydra_neo: hydra_root(HydraFlavor::Neo),
        hydra_electron: hydra_root(HydraFlavor::Electron),
        hydra_dirs: cfg.get_string_list("hydra_games_dirs"),
        vt_daily_budget: cfg.get_i64("vt_daily_budget"),
        vt_scan_cap: cfg.get_i64("vt_scan_cap"),
        vt_allow_upload: cfg.get_bool("vt_allow_upload"),
        vt_keys: vt_keys(cfg, usage_path),
        sound_enabled: cfg.get_bool("sound_enabled"),
        sound_success: cfg.get_str("sound_success").unwrap_or_default(),
        sound_error: cfg.get_str("sound_error").unwrap_or_default(),
        sound_wav: cfg.get_str("sound_wav").unwrap_or_default(),
        auto_check_updates: cfg.get_bool("auto_check_updates"),
        // A auto-atualizacao so vale com o consentimento explicito registrado.
        auto_update_app: cfg.get_bool("auto_update_app")
            && cfg.get_bool("auto_update_app_confirmed"),
        beta_channel: cfg.get_bool("update_beta_channel"),
        theme: theme.to_string(),
    }
}

// --------------------------------- tron ---------------------------------

fn tron_flag(value: &str) -> bool {
    matches!(
        value.trim().to_lowercase().as_str(),
        "yes" | "true" | "1" | "on"
    )
}

/// Converte as opcoes do `tron_settings.bat` no contrato da interface.
pub fn tron_options(info: &TronInfo) -> Vec<TronOption> {
    info.options
        .iter()
        .map(|opt| {
            let help = pc_sentinel::core::tron::var_help(&opt.var);
            let value = tron_flag(&opt.default);
            let default_on = help.and_then(|h| h.default_on).unwrap_or(false);
            let label = pc_sentinel::core::tron::option_title(&opt.var);
            let description = help
                .map(|h| h.what.to_string())
                .filter(|d| !d.trim().is_empty())
                .unwrap_or_else(|| opt.desc.clone());
            let loses = pc_sentinel::core::tron::var_loss(&opt.var)
                .unwrap_or("O app nao altera o que esta opcao faz por fora do interruptor.")
                .to_string();
            let warning = opt.is_skip || help.and_then(|h| h.caution).is_some();
            let group = if opt.stage.trim().is_empty() {
                "Opcoes".to_string()
            } else {
                opt.stage.clone()
            };
            TronOption {
                id: opt.var.clone(),
                label,
                flag: opt.switch.clone().unwrap_or_default(),
                description,
                default_on,
                value,
                loses,
                warning,
                group,
                // So as opcoes SKIP_* sao interruptores do `tron_settings.bat`;
                // as demais sao switches da linha de comando.
                read_only: !opt.is_skip,
            }
        })
        .collect()
}

/// Perfis do Tron: os embutidos do core + os gravados pelo usuario.
pub fn tron_profiles(cfg: &Config) -> Vec<TronProfile> {
    let mut out: Vec<TronProfile> = Vec::new();
    for (name, _) in pc_sentinel::core::tron::presets() {
        out.push(TronProfile {
            id: name.to_string(),
            name: name.to_string(),
            builtin: true,
        });
    }
    for (name, _) in pc_sentinel::core::tron::profiles_load() {
        if out.iter().any(|p| p.id == name) {
            continue;
        }
        out.push(TronProfile {
            id: name.clone(),
            name,
            builtin: false,
        });
    }
    let _ = cfg;
    out
}

/// Historico de execucoes do Tron (arquivo `tron_runs.json`).
pub fn tron_history() -> Vec<TronRun> {
    pc_sentinel::core::tron::run_history()
        .into_iter()
        .enumerate()
        .map(|(index, entry)| {
            let started_at = entry
                .get("started_at")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let profile = entry
                .get("profile")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let pid = entry.get("pid").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
            let running = pid != 0 && pc_sentinel::core::tron::is_running(pid);
            TronRun {
                id: format!("run-{index}"),
                started_at,
                profile,
                duration: "-".to_string(),
                result: if running {
                    "em execucao".to_string()
                } else {
                    "registrada".to_string()
                },
                tone: if running { Tone::Info } else { Tone::Neutral },
            }
        })
        .collect()
}

/// Trecho final do log do Tron (para a tela de "ultima execucao").
pub fn tron_log_excerpt(info: &TronInfo) -> Vec<String> {
    let Some(log) = info.log_path.as_ref() else {
        return Vec::new();
    };
    let Ok(text) = std::fs::read_to_string(log) else {
        return Vec::new();
    };
    let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
    let start = lines.len().saturating_sub(20);
    lines[start..]
        .iter()
        .map(|l| l.trim().to_string())
        .collect()
}

// ------------------------------- windows -------------------------------

/// Converte o catalogo de categorias de temporarios do core.
pub fn temp_categories(scans: &[pc_sentinel::core::windows_tools::TempScan]) -> TempSnapshot {
    let categories: Vec<TempCategory> = scans
        .iter()
        .map(|s| TempCategory {
            id: s.category_id.clone(),
            label: s.label.clone(),
            size_mb: (s.bytes as f64) / (1024.0 * 1024.0),
            files: s.files,
            // Nada vem pré-marcado: a limpeza só roda com escolha explícita.
            selected: false,
            needs_admin: s.needs_admin,
        })
        .collect();
    let total_mb = categories.iter().map(|c| c.size_mb).sum();
    TempSnapshot {
        categories,
        total_mb,
        last_run: None,
    }
}

/// Discos fisicos lidos pelo core (SMART).
pub fn disk_infos(disks: &[pc_sentinel::core::windows_tools::DiskHealth]) -> Vec<DiskInfo> {
    disks
        .iter()
        .enumerate()
        .map(|(i, d)| DiskInfo {
            id: format!("disco-{i}"),
            model: d.nome.clone(),
            kind: if d.tipo.trim().is_empty() {
                d.barramento.clone()
            } else {
                d.tipo.clone()
            },
            health: d.status_label().to_string(),
            temperature: d.temperatura.unwrap_or(0),
            wear: d.desgaste.unwrap_or(0),
        })
        .collect()
}

/// Eventos criticos recentes do log de sistema.
pub fn event_infos(
    events: &[pc_sentinel::core::windows_tools::SystemEvent],
) -> Vec<SystemEventInfo> {
    events
        .iter()
        .map(|e| SystemEventInfo {
            time: e.quando.clone(),
            source: e.origem.clone(),
            id: e.id,
            level: if e.nivel_label() == "Crítico" {
                "critical".to_string()
            } else {
                "error".to_string()
            },
            summary: e.mensagem.clone(),
        })
        .collect()
}

/// Catalogo de ferramentas do Windows exposto na interface.
pub fn windows_tools_catalog() -> Vec<WindowsTool> {
    vec![
        WindowsTool {
            id: "sig".into(),
            name: "Atualizar assinaturas do Defender".into(),
            description: "Baixa definicoes novas pelo MpCmdRun.".into(),
            requires_admin: true,
            danger: false,
        },
        WindowsTool {
            id: "quick".into(),
            name: "Scan rapido".into(),
            description: "Verifica areas de inicializacao e memoria.".into(),
            requires_admin: true,
            danger: false,
        },
        WindowsTool {
            id: "full".into(),
            name: "Scan completo".into(),
            description: "Verifica todos os discos fixos.".into(),
            requires_admin: true,
            danger: false,
        },
        WindowsTool {
            id: "dism".into(),
            name: "Reparar imagem (DISM)".into(),
            description: "Restaura a saude da imagem do Windows.".into(),
            requires_admin: true,
            danger: true,
        },
        WindowsTool {
            id: "sfc".into(),
            name: "Verificar arquivos do sistema (SFC)".into(),
            description: "Compara arquivos protegidos com o cache.".into(),
            requires_admin: true,
            danger: true,
        },
        WindowsTool {
            id: "winsock".into(),
            name: "Resetar Winsock".into(),
            description: "Reinicia a pilha de rede; exige reinicio.".into(),
            requires_admin: true,
            danger: true,
        },
    ]
}

// ------------------------------- booster -------------------------------

/// Saude do sistema (vinda de `core::booster::health`).
pub fn booster_health(raw: &serde_json::Value) -> BoosterHealth {
    let ram_free_mb = raw
        .get("ram_free_mb")
        .and_then(|v| v.as_i64())
        .unwrap_or(0)
        .max(0) as u64;
    let disk_free_gb = raw
        .get("disk_free_gb")
        .and_then(|v| v.as_f64())
        .unwrap_or(0.0);
    let startup_items = raw
        .get("startup_count")
        .and_then(|v| v.as_i64())
        .unwrap_or(0)
        .max(0) as u64;
    let defender = match raw.get("defender_on").and_then(|v| v.as_bool()) {
        Some(true) => "Ativo".to_string(),
        Some(false) => "Desligado".to_string(),
        None => "Indisponivel".to_string(),
    };
    BoosterHealth {
        ram_free_mb,
        disk_free_gb,
        startup_items,
        defender,
    }
}

/// Catalogo de tweaks com o estado ao vivo e o recibo ativo (quando existe).
pub fn tweak_infos(receipts: &[pc_sentinel::core::safety::Receipt]) -> Vec<TweakInfo> {
    pc_sentinel::core::booster::catalog()
        .iter()
        .map(|tweak| {
            let state = pc_sentinel::core::booster::detect(tweak);
            let applied = state.trim() == "Aplicado";
            let receipt = receipts
                .iter()
                .find(|r| r.tweak_id == tweak.id && r.status == "aplicado")
                .map(|r| r.id.clone());
            let help = pc_sentinel::core::booster::tweak_help(tweak.id);
            TweakInfo {
                id: tweak.id.to_string(),
                category: tweak.category.to_string(),
                title: tweak.title.to_string(),
                short: tweak.desc.to_string(),
                purpose: help.0.to_string(),
                loses: help.1.to_string(),
                risk: tweak.risk.to_string(),
                requires_admin: tweak.needs_admin,
                applied,
                receipt,
            }
        })
        .collect()
}

/// Programas de inicializacao lidos pelo core.
pub fn startup_infos(items: &[pc_sentinel::core::startup::StartupItem]) -> Vec<StartupItemInfo> {
    items
        .iter()
        .map(|i| StartupItemInfo {
            id: i.id.clone(),
            name: i.name.clone(),
            command: i.command.clone(),
            source: i.source.clone(),
            enabled: i.enabled,
            can_toggle: i.can_toggle,
        })
        .collect()
}

// --------------------------------- jogos ---------------------------------

/// Converte um jogo do banco do Hydra no contrato da interface.
pub fn game_info(game: &HydraGame) -> Game {
    Game {
        id: if game.key.trim().is_empty() {
            game.folder_name.clone()
        } else {
            game.key.clone()
        },
        title: if game.title.trim().is_empty() {
            game.folder_name.clone()
        } else {
            game.title.clone()
        },
        size_gb: if game.size_bytes > 0 {
            Some((game.size_bytes as f64) / (1024.0 * 1024.0 * 1024.0))
        } else {
            None
        },
        path: game
            .install_dir
            .as_ref()
            .map(|p| p.to_string_lossy().to_string()),
        installed: game.installed,
    }
}

/// Opcoes do scan de jogos. O valor salvo em `config.json` (`scan_options`)
/// vence o padrao do core, para que a tela reflita a ultima escolha do usuario.
pub fn game_scan_options(cfg: &Config) -> Vec<ScanOption> {
    let saved = cfg.get("scan_options");
    let chosen =
        |id: &str, fallback: bool| saved.get(id).and_then(|v| v.as_bool()).unwrap_or(fallback);
    vec![
        ScanOption {
            id: "vt".into(),
            label: "Verificar arquivos no VirusTotal".into(),
            short: "Sim = consulta hashes; Nao = pula".into(),
            description: "Consulta os hashes SHA-256 dos arquivos no VirusTotal.".into(),
            loses: "a reputacao na nuvem e deteccoes que o Defender local nao conhece.".into(),
            default_on: chosen("vt", true),
        },
        ScanOption {
            id: "defender".into(),
            label: "Microsoft Defender (MpCmdRun)".into(),
            short: "Somente detectar (sem remediar)".into(),
            description: "Roda MpCmdRun -Scan -ScanType 3 na pasta do jogo.".into(),
            loses: "a varredura local do Defender.".into(),
            default_on: chosen("defender", true),
        },
        ScanOption {
            id: "deps".into(),
            label: "Dependencias e ativacao".into(),
            short: "Imports, DLLs, URLs e scripts".into(),
            description: "Analisa imports, dependencias e indicadores de ativacao.".into(),
            loses: "o mapa de dependencias e DLLs suspeitas.".into(),
            default_on: chosen("deps", true),
        },
        ScanOption {
            id: "authenticode".into(),
            label: "Assinatura Authenticode".into(),
            short: "Valida assinatura de executaveis".into(),
            description: "Verifica assinaturas digitais dos binarios.".into(),
            loses: "a checagem de assinatura.".into(),
            default_on: chosen("authenticode", true),
        },
    ]
}

/// Restos reais encontrados pelo `hydra_cleanup` (varredura somente leitura).
///
/// Nada e apagado aqui: a tela so mostra o que o core encontrou no disco.
pub fn game_orphans(report: &CleanupReport) -> Vec<GameOrphan> {
    let title_of = |key: Option<&String>| -> String {
        key.and_then(|key| {
            report
                .entries
                .iter()
                .find(|entry| &entry.key == key)
                .map(|entry| entry.title.clone())
        })
        .filter(|title| !title.trim().is_empty())
        .unwrap_or_else(|| "Resto do Hydra".to_string())
    };
    let mut out: Vec<GameOrphan> = report
        .items
        .iter()
        .map(|item| GameOrphan {
            id: item.path.to_string_lossy().to_string(),
            title: title_of(item.entry_key.as_ref()),
            size_gb: (item.bytes as f64) / (1024.0 * 1024.0 * 1024.0),
            reason: format!("{} · {}", item.kind.label(), item.reason),
        })
        .collect();
    out.sort_by(|a, b| b.size_gb.total_cmp(&a.size_gb));
    out.truncate(50);
    out
}

/// Converte o veredito do core no tom da interface.
pub fn verdict_tone(verdict: &str) -> Tone {
    let v = verdict.to_lowercase();
    if v.contains("amea") || v.contains("ameaça") || v.contains("ameaca") {
        Tone::Error
    } else if v.contains("suspe") {
        Tone::Warn
    } else if v.contains("limpo") {
        Tone::Ok
    } else {
        Tone::Neutral
    }
}

// ---------------------------- atualizacoes ------------------------------

fn update_tone(status: &str) -> Tone {
    match status {
        "ok" => Tone::Ok,
        "atualizacao_disponivel" | "desatualizado" => Tone::Warn,
        "erro" => Tone::Error,
        "sem_conexao" => Tone::Warn,
        "nao_configurado" => Tone::Neutral,
        _ => Tone::Info,
    }
}

/// Converte o relatorio de atualizacoes no contrato da interface.
pub fn updates_snapshot(report: Option<&UpdatesReport>) -> UpdatesSnapshot {
    let Some(report) = report else {
        return UpdatesSnapshot {
            last_check: String::new(),
            components: Vec::new(),
            details: vec![UpdateDetail {
                id: "sem-verificacao".into(),
                name: "Verificacao".into(),
                detail: "Nenhuma verificacao foi executada ainda. Use \"Verificar agora\".".into(),
                status: Tone::Info,
            }],
        };
    };
    let mut components = Vec::new();
    let mut details = Vec::new();
    for item in &report.items {
        let app_current = env!("CARGO_PKG_VERSION");
        let app_has_update = item.id == "pc_sentinel"
            && pc_sentinel::core::selfupdate::parse_semver(&item.disponivel)
                .zip(pc_sentinel::core::selfupdate::parse_semver(app_current))
                .is_some_and(|(latest, current)| {
                    pc_sentinel::core::selfupdate::compare_semver(&latest, &current)
                        == std::cmp::Ordering::Greater
                });
        let tone = if item.id == "pc_sentinel" && !app_has_update && !item.disponivel.is_empty() {
            Tone::Ok
        } else {
            update_tone(&item.status)
        };
        let current = if item.id == "pc_sentinel" {
            app_current.to_string()
        } else {
            item.instalado.clone()
        };
        let status = if item.id == "pc_sentinel" && !app_has_update && !item.disponivel.is_empty() {
            "Em dia".to_string()
        } else {
            item.badge().to_string()
        };
        let note = if item.id.starts_with("hydra") {
            Some("Atualize pelo proprio launcher.".to_string())
        } else if item.id == "pc_sentinel" && tone != Tone::Warn {
            Some("Sem atualizacao aplicavel no canal selecionado.".to_string())
        } else if item.id == "pc_sentinel" {
            Some(
                "O executavel oficial sera validado por SHA-256 antes da substituicao.".to_string(),
            )
        } else if item.id == "tron" && tone == Tone::Warn {
            Some(
                "Instalacao oficial com verificacao SHA-256 e backup da versao gerenciada."
                    .to_string(),
            )
        } else if item.status == "atualizacao_disponivel" || item.status == "desatualizado" {
            Some("Este componente nao tem aplicacao automatica segura pelo app.".to_string())
        } else {
            None
        };
        components.push(UpdateComponent {
            id: item.id.clone(),
            name: item.nome.clone(),
            current: current.clone(),
            latest: item.disponivel.clone(),
            status,
            tone,
            action: if item.id == "tron" || item.id == "pc_sentinel" {
                Some("aplicação disponível".into())
            } else {
                None
            },
            note,
        });
        details.push(UpdateDetail {
            id: item.id.clone(),
            name: item.nome.clone(),
            detail: if item.id == "pc_sentinel" {
                format!("Versão deste shell: {current}. {}", item.detalhe)
            } else {
                item.detalhe.clone()
            },
            status: tone,
        });
    }
    UpdatesSnapshot {
        last_check: report.checked_at.clone(),
        components,
        details,
    }
}

// ----------------------------- aplicativos ------------------------------

/// Converte o inventario do core no contrato da interface.
pub fn installed_apps(apps: &[pc_sentinel::core::uninstaller::InstalledApp]) -> Vec<InstalledApp> {
    apps.iter()
        .map(|a| InstalledApp {
            id: a.id.clone(),
            name: a.name.clone(),
            publisher: a.publisher.clone(),
            version: a.version.clone(),
            scope: a.scope.label().to_string(),
            size_mb: a.estimated_bytes.map(|b| (b as f64) / (1024.0 * 1024.0)),
        })
        .collect()
}
