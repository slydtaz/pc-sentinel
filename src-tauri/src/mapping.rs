//! Conversoes do core (`pc_sentinel::core`) para o contrato da interface.
//!
//! Regra desta camada: **nenhum segredo atravessa**. As chaves do VirusTotal
//! viram mascara + estado; o texto puro do segredo nunca e devolvido.
use std::collections::{HashMap, HashSet};
use std::path::Path;

use pc_sentinel::core::config::{mask_secret, Config, SecretRead};
use pc_sentinel::core::hydra::{HydraFlavor, HydraGame, HydraInstall};
use pc_sentinel::core::hydra_cleanup::CleanupReport;
use pc_sentinel::core::protection::ProtectionSnapshot;
use pc_sentinel::core::scanners::{Finding, ScanReport, Severity, Verdict};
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

/// Mescla um patch parcial de `scan_options` com o valor salvo em `config.json`.
///
/// A interface pode enviar so o interruptor alterado; o que ja estava salvo
/// continua valendo. Somente os quatro ids conhecidos sao mantidos.
pub fn merge_scan_options(
    current: &serde_json::Value,
    patch: &std::collections::BTreeMap<String, bool>,
) -> serde_json::Value {
    let mut merged = serde_json::Map::new();
    for id in ["vt", "defender", "deps", "authenticode"] {
        let value = patch
            .get(id)
            .copied()
            .or_else(|| current.get(id).and_then(|v| v.as_bool()));
        if let Some(on) = value {
            merged.insert(id.to_string(), serde_json::json!(on));
        }
    }
    serde_json::Value::Object(merged)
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

/// Tom do veredito tipado do core.
pub fn verdict_tone_of(verdict: &Verdict) -> Tone {
    match verdict {
        Verdict::Limpo => Tone::Ok,
        Verdict::Suspeito => Tone::Warn,
        Verdict::Ameaca => Tone::Error,
        Verdict::Inconclusivo => Tone::Neutral,
    }
}

/// Chave usada para aceitar um achado como falso positivo.
///
/// Mesma regra do app egui e de `scanners::apply_accepted`: hash > `rule:caminho`
/// > caminho (tudo em minusculas para comparacao).
pub fn fp_key(f: &Finding) -> Option<String> {
    if let Some(h) = f.hash.as_deref() {
        let h = h.trim();
        if !h.is_empty() {
            return Some(h.to_lowercase());
        }
    }
    let p = f.path.as_deref()?.trim().to_lowercase();
    if p.is_empty() {
        return None;
    }
    let rule = f.rule.trim();
    if rule.is_empty() {
        Some(p)
    } else {
        Some(format!("rule:{rule}:{p}"))
    }
}

/// Aplica os falsos positivos aceitos em memoria e recomputa o veredito.
pub fn apply_acceptance(
    report: &ScanReport,
    accepted_keys: &HashSet<String>,
) -> (ScanReport, Verdict, String) {
    let mut adjusted = report.clone();
    adjusted.findings =
        pc_sentinel::core::scanners::apply_accepted(&report.findings, accepted_keys);
    let (verdict, reason) = pc_sentinel::core::scanners::recompute_verdict(&adjusted);
    (adjusted, verdict, reason)
}

fn severity_key(sev: &Severity) -> &'static str {
    match sev {
        Severity::Info => "info",
        Severity::Low => "low",
        Severity::Medium => "medium",
        Severity::High => "high",
        Severity::Critical => "critical",
    }
}

/// Monta o relatorio completo de um scan no contrato da interface.
///
/// O campo `raw` gigante do VirusTotal fica de fora; os achados sao devolvidos
/// com o estado de aceite efetivo (recalculado a partir do banco).
pub fn scan_report_detail(
    report: &ScanReport,
    accepted_keys: &HashSet<String>,
    json_path: Option<String>,
    md_path: Option<String>,
) -> GameScanReportDetail {
    let (adjusted, verdict, reason) = apply_acceptance(report, accepted_keys);

    let findings = adjusted
        .findings
        .iter()
        .map(|f| ScanFindingDetail {
            category: f.category.clone(),
            severity: severity_key(&f.severity).to_string(),
            severity_label: f.severity.label().to_string(),
            title: f.title.clone(),
            detail: f.detail.clone(),
            path: f.path.clone(),
            hash: f.hash.clone(),
            rule: f.rule.clone(),
            accepted: f.accepted,
            fp_key: fp_key(f),
        })
        .collect();

    let inv = &report.inventory;
    let inventory = ScanInventoryDetail {
        total_files: inv.total_files,
        total_bytes: inv.total_bytes,
        hashed_files: inv.hashed_files,
        skipped_large: inv.skipped_large,
        pe_files: inv.pe_files,
        risk_files: inv.risk_files,
        vt_queue_files: inv.vt_queue_files,
        scripts: inv.scripts,
        archives: inv.archives,
        signed_valid: inv.signed_valid,
        signed_invalid: inv.signed_invalid,
        unsigned: inv.unsigned,
    };

    let vt = ScanVtDetail {
        enabled: report.vt_enabled,
        key_present: report.vt_key_present,
        checked: report.vt_checked,
        queue: report.vt_queue,
        pending_quota: report.vt_pending_quota,
        errors: report.vt_errors.clone(),
        results: report
            .vt_results
            .iter()
            .map(|r| ScanVtResult {
                id: r.id.clone(),
                status: r.status.clone(),
                malicious: r.malicious,
                suspicious: r.suspicious,
                undetected: r.undetected,
                harmless: r.harmless,
                engines: r.engines,
                fetched_at: r.fetched_at.clone(),
                from_cache: r.from_cache,
            })
            .collect(),
    };

    let defender = report.defender.as_ref().map(|d| ScanDefenderDetail {
        ran: d.ran,
        detect_only: d.detect_only,
        exit_code: d.exit_code,
        detections: d.detections.clone(),
        canceled: d.canceled,
        notes: d.notes.clone(),
    });

    let dependencies = report.dependencies.as_ref().map(|dep| ScanDepsDetail {
        generated_at: dep.generated_at.clone(),
        scanned_pe: dep.scanned_pe,
        parse_errors: dep.parse_errors,
        imports_summary: ScanImportsSummary {
            executables: dep.imports_summary.executables,
            imports_total: dep.imports_summary.imports_total,
            system: dep.imports_summary.system,
            local: dep.imports_summary.local,
            absent: dep.imports_summary.absent,
        },
        executables: dep
            .executables
            .iter()
            .map(|exe| ScanExeDeps {
                rel_path: exe.rel_path.clone(),
                arch: exe.arch.clone(),
                imports: exe
                    .imports
                    .iter()
                    .map(|imp| ScanDllImport {
                        name: imp.name.clone(),
                        kind: imp.kind.clone(),
                        found_path: imp.found_path.clone(),
                    })
                    .collect(),
                error: exe.error.clone(),
            })
            .collect(),
        script_files_scanned: dep.script_files_scanned,
        installers: dep.installers.clone(),
        activators: dep.activators.clone(),
        urls: dep.indicators.urls.clone(),
        ips: dep.indicators.ips.clone(),
        notes: dep.notes.clone(),
    });

    let network = report.network.as_ref().map(|net| ScanNetworkDetail {
        mode: net.mode.clone(),
        duration_secs: net.duration_secs,
        suspicious_count: net.suspicious_count,
        events: net
            .events
            .iter()
            .map(|ev| ScanNetworkEvent {
                pid: ev.pid,
                process: ev.process.clone(),
                remote_ip: ev.remote_ip.clone(),
                remote_port: ev.remote_port,
                protocol: ev.protocol.clone(),
                state: ev.state.clone(),
                hostname: ev.hostname.clone(),
                first_seen: ev.first_seen.clone(),
                last_seen: ev.last_seen.clone(),
                suspicious: ev.suspicious,
                reasons: ev.reasons.clone(),
            })
            .collect(),
        notes: net.notes.clone(),
    });

    GameScanReportDetail {
        id: report.id.clone(),
        title: report.target_name.clone(),
        target_path: report.target_path.clone(),
        kind: report.kind.clone(),
        started_at: report.started_at.clone(),
        finished_at: report.finished_at.clone(),
        duration_ms: u64::try_from(report.duration_ms).unwrap_or(u64::MAX),
        verdict: verdict.label().to_string(),
        tone: verdict_tone_of(&verdict),
        verdict_reason: reason,
        inventory,
        findings,
        vt,
        defender,
        dependencies,
        network,
        notes: report.notes.clone(),
        report_json_path: json_path,
        report_markdown_path: md_path,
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
        // O crate raiz (`pc-sentinel`) mantem a propria versao (1.3.0-beta.3);
        // quem carrega a versao do shell desktop e este crate. A comparacao
        // com o release remoto precisa usar a versao do shell, nao a do core.
        let app_cmp = if item.id == "pc_sentinel" && !item.disponivel.is_empty() {
            pc_sentinel::core::selfupdate::parse_semver(&item.disponivel)
                .zip(pc_sentinel::core::selfupdate::parse_semver(app_current))
                .map(|(latest, current)| {
                    pc_sentinel::core::selfupdate::compare_semver(&latest, &current)
                })
        } else {
            None
        };
        let app_has_update = app_cmp == Some(std::cmp::Ordering::Greater);
        let app_up_to_date = matches!(
            app_cmp,
            Some(std::cmp::Ordering::Equal | std::cmp::Ordering::Less)
        );
        let tone = if app_up_to_date {
            Tone::Ok
        } else {
            update_tone(&item.status)
        };
        let current = if item.id == "pc_sentinel" {
            app_current.to_string()
        } else {
            item.instalado.clone()
        };
        let status = if app_up_to_date {
            "Em dia".to_string()
        } else {
            item.badge().to_string()
        };
        let app_detail = if item.id == "pc_sentinel"
            && !item.instalado.is_empty()
            && item.instalado != app_current
        {
            // O detalhe vem do core citando a versao do crate raiz; troca pela
            // versao real do executavel desktop para nao mostrar dois numeros.
            item.detalhe.replace(&item.instalado, app_current)
        } else {
            item.detalhe.clone()
        };
        let tron_missing = item.id == "tron"
            && (item.status == "nao_configurado"
                || item.instalado.trim().is_empty()
                || item.instalado.trim() == "?");
        let note = if item.id.starts_with("hydra") {
            Some("Atualize pelo proprio launcher.".to_string())
        } else if item.id == "pc_sentinel" && tone != Tone::Warn {
            Some("Sem atualizacao aplicavel no canal selecionado.".to_string())
        } else if item.id == "pc_sentinel" {
            Some(
                "O executavel oficial sera validado por SHA-256 antes da substituicao.".to_string(),
            )
        } else if item.id == "tron" && tron_missing {
            Some(
                "Não detectado. Use \"Instalar Tron\" para baixar da fonte oficial com validação SHA-256 (requer administrador)."
                    .to_string(),
            )
        } else if item.id == "tron" && tone == Tone::Warn {
            Some(
                "Instalação oficial com verificação SHA-256 e backup da versão gerenciada."
                    .to_string(),
            )
        } else if item.id == "defender" && item.status == "desatualizado" {
            Some("Assinaturas desatualizadas: use o botão para atualizar pelo app (requer administrador).".to_string())
        } else if item.status == "atualizacao_disponivel" || item.status == "desatualizado" {
            Some("Este componente nao tem aplicacao automatica segura pelo app.".to_string())
        } else {
            None
        };
        let (action, action_id, action_label) = match item.id.as_str() {
            "tron" if tron_missing || tone == Tone::Warn => (
                Some("aplicação disponível".to_string()),
                Some("tron_update_install".to_string()),
                Some(
                    if tron_missing {
                        "Instalar Tron"
                    } else {
                        "Atualizar Tron"
                    }
                    .to_string(),
                ),
            ),
            "pc_sentinel" if app_has_update => (
                Some("aplicação disponível".to_string()),
                Some("app_update_apply".to_string()),
                Some("Atualizar app".to_string()),
            ),
            "defender" => (
                Some("aplicação disponível".to_string()),
                Some("defender_update".to_string()),
                Some("Atualizar assinaturas".to_string()),
            ),
            _ => (None, None, None),
        };
        components.push(UpdateComponent {
            id: item.id.clone(),
            name: item.nome.clone(),
            current: current.clone(),
            latest: item.disponivel.clone(),
            status,
            tone,
            action,
            action_id,
            action_label,
            url: None,
            note,
        });
        details.push(UpdateDetail {
            id: item.id.clone(),
            name: item.nome.clone(),
            detail: if item.id == "pc_sentinel" {
                app_detail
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
