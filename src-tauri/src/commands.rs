//! Comandos Tauri: a ponte entre a interface React e o core Rust.
//!
//! Regras desta camada:
//! - **nenhum comando inventa dado**: tudo vem de `pc_sentinel::core`;
//! - **nenhum segredo atravessa**: chaves do VirusTotal saem como mascara + estado;
//! - **nada destrutivo sem confirmacao**: as acoes que apagam/alteram o Windows
//!   sao as mesmas do app egui (recibo, validacao e exigencia de admin do core);
//! - comandos pesados rodam em `spawn_blocking` para nunca travar a janela.
use std::collections::{BTreeMap, HashSet};
use std::path::PathBuf;
use std::sync::Mutex;

use tauri::{AppHandle, Manager, State};

use pc_sentinel::core::config::Config;
use pc_sentinel::core::{
    booster, health_snapshots, hydra, hydra_cleanup, paths, proc, protection, safety, scanners,
    selfupdate, startup, tron, tron_update, uninstaller, updates, virustotal, windows_tools,
};

use crate::dto::*;
use crate::mapping;

/// Estado compartilhado do app: a configuracao viva (o `config.json` real).
pub struct AppState {
    pub config: Mutex<Config>,
    /// Confirmacao de fechamento ja enviada pelo usuario.
    pub close_confirmed: std::sync::atomic::AtomicBool,
    /// Scans de jogos rodando em segundo plano (no maximo 4, um por jogo).
    pub running_scans: Mutex<Vec<RunningScan>>,
    /// Falhas recentes de scans em segundo plano (visiveis ate dispensar).
    pub scan_errors: Mutex<Vec<ScanFailure>>,
}

/// Limite de scans de jogos simultaneos (mesmo limite do app egui).
const MAX_RUNNING_SCANS: usize = 4;
/// Quantas falhas recentes de scan ficam visiveis na tela.
const MAX_SCAN_ERRORS: usize = 8;

type CmdResult<T> = Result<T, String>;

fn lock_config(state: &AppState) -> std::sync::MutexGuard<'_, Config> {
    state.config.lock().unwrap_or_else(|e| e.into_inner())
}

/// Copia da configuracao atual (para usar dentro de `spawn_blocking`).
fn config_copy(app: &AppHandle) -> Config {
    lock_config(&app.state::<AppState>()).clone()
}

/// Executa `f` com a configuracao viva travada.
fn with_config<T>(app: &AppHandle, f: impl FnOnce(&mut Config) -> CmdResult<T>) -> CmdResult<T> {
    let state = app.state::<AppState>();
    let mut guard = lock_config(&state);
    f(&mut guard)
}

/// Roda `f` em uma thread de bloqueio (nunca no thread da interface).
async fn blocking<T, F>(f: F) -> CmdResult<T>
where
    F: FnOnce() -> CmdResult<T> + Send + 'static,
    T: Send + 'static,
{
    tauri::async_runtime::spawn_blocking(f)
        .await
        .map_err(|e| format!("falha interna do backend: {e}"))?
}

/// Monta o snapshot de configuracao (le disco; chamado em thread de bloqueio).
fn build_settings(cfg: &Config) -> SettingsSnapshot {
    let tron_info = tron::discover(Some(cfg));
    let hydras = hydra::detect_all(Some(cfg));
    mapping::settings_snapshot(cfg, tron_info.as_ref(), &hydras, &paths::vt_usage_path())
}

/// Reinicio pendente (chaves de registro do Windows). Leitura somente.
fn pending_reboot() -> Option<bool> {
    use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ};
    use winreg::RegKey;
    const KEYS: [&str; 2] = [
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending",
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired",
    ];
    let root = RegKey::predef(HKEY_LOCAL_MACHINE);
    let mut found = false;
    for key in KEYS {
        if root.open_subkey_with_flags(key, KEY_READ).is_ok() {
            found = true;
        }
    }
    Some(found)
}

// ------------------------------- app_info -------------------------------

#[tauri::command]
pub fn app_info() -> AppInfo {
    AppInfo {
        version: env!("CARGO_PKG_VERSION").to_string(),
        admin: proc::is_admin(),
        data_dir: paths::data_dir().to_string_lossy().to_string(),
        config_path: paths::config_path().to_string_lossy().to_string(),
        migration_status: paths::migration_status().to_string(),
        // No runtime Tauri a interface e real: nunca ha dados de demonstracao.
        is_demo: false,
    }
}

// ----------------------------- protecao --------------------------------

#[tauri::command]
pub async fn protection_snapshot(state: State<'_, AppState>) -> CmdResult<Vec<ProtectionItem>> {
    let _cfg = lock_config(&state).clone();
    blocking(move || {
        let mut snap = protection::collect_snapshot();
        match updates::load_last(&paths::updates_last_path()) {
            Some(report) => {
                snap.atualizacoes_verificadas = true;
                snap.atualizacoes_disponiveis = Some(report.available_count());
            }
            None => {
                snap.atualizacoes_verificadas = false;
                snap.atualizacoes_disponiveis = Some(0);
            }
        }
        snap.reinicio_pendente = pending_reboot();
        Ok(mapping::protection_items(&snap))
    })
    .await
}

// --------------------------- configuracao -------------------------------

#[tauri::command]
pub async fn settings_get(state: State<'_, AppState>) -> CmdResult<SettingsSnapshot> {
    let cfg = lock_config(&state).clone();
    blocking(move || Ok(build_settings(&cfg))).await
}

#[tauri::command]
pub async fn settings_save(app: AppHandle, settings: SettingsPatch) -> CmdResult<SettingsSnapshot> {
    let cfg = with_config(&app, |cfg| {
        apply_settings_patch(&mut *cfg, &settings);
        cfg.save()?;
        Ok(cfg.clone())
    })?;
    blocking(move || Ok(build_settings(&cfg))).await
}

/// Aplica o patch parcial na configuracao viva.
///
/// As chaves do VirusTotal **nao** entram aqui: elas tem comandos proprios
/// (`vt_add_key`, `vt_remove_key`, ...) que cuidam do DPAPI.
fn apply_settings_patch(cfg: &mut Config, patch: &SettingsPatch) {
    use serde_json::json;
    if let Some(v) = patch.tron_auto_detect {
        cfg.set("tron_auto_detect", json!(v));
    }
    if let Some(v) = &patch.tron_path {
        cfg.set("tron_path", json!(v));
    }
    if let Some(v) = patch.hydra_auto_detect {
        cfg.set("hydra_auto_detect", json!(v));
    }
    if let Some(v) = &patch.hydra_dirs {
        cfg.set("hydra_games_dirs", json!(v));
    }
    if let Some(v) = patch.vt_daily_budget {
        cfg.set("vt_daily_budget", json!(v.max(1)));
    }
    if let Some(v) = patch.vt_scan_cap {
        cfg.set("vt_scan_cap", json!(v.max(1)));
    }
    if let Some(v) = patch.vt_allow_upload {
        cfg.set("vt_allow_upload", json!(v));
    }
    if let Some(v) = patch.sound_enabled {
        cfg.set("sound_enabled", json!(v));
    }
    if let Some(v) = &patch.sound_success {
        cfg.set("sound_success", json!(v));
    }
    if let Some(v) = &patch.sound_error {
        cfg.set("sound_error", json!(v));
    }
    if let Some(v) = &patch.sound_wav {
        cfg.set("sound_wav", json!(v));
    }
    if let Some(v) = patch.auto_check_updates {
        cfg.set("auto_check_updates", json!(v));
    }
    if let Some(v) = patch.auto_update_app {
        // A auto-atualizacao so vale com o consentimento explicito registrado
        // (mesma regra do app egui: `auto_update_app_confirmed`).
        cfg.set("auto_update_app", json!(v));
        cfg.set("auto_update_app_confirmed", json!(v));
    }
    if let Some(v) = patch.beta_channel {
        cfg.set("update_beta_channel", json!(v));
    }
    if let Some(v) = &patch.theme {
        let theme = match v.as_str() {
            "dark" => "dark",
            "light" => "light",
            _ => "system",
        };
        cfg.set("theme", json!(theme));
    }
    if let Some(options) = &patch.scan_options {
        // O patch pode ser parcial: mescla com o que ja estava salvo e mantem
        // somente os quatro interruptores conhecidos.
        let merged = mapping::merge_scan_options(&cfg.get("scan_options"), options);
        cfg.set("scan_options", merged);
    }
}

/// Monta as opcoes reais do scan a partir da configuracao e/ou da selecao
/// enviada pela interface. `defender_detect_only` nunca e alterado: o scan de
/// jogos do app **so detecta**, sem remediar.
fn scan_options_from(
    cfg: &Config,
    selection: Option<&BTreeMap<String, bool>>,
) -> scanners::GameScanOptions {
    let saved = cfg.get("scan_options");
    let chosen = |id: &str, fallback: bool| {
        selection
            .and_then(|map| map.get(id).copied())
            .or_else(|| saved.get(id).and_then(|v| v.as_bool()))
            .unwrap_or(fallback)
    };
    scanners::GameScanOptions {
        run_defender: chosen("defender", true),
        defender_detect_only: true,
        run_vt: chosen("vt", true),
        run_deps: chosen("deps", true),
        verify_authenticode: chosen("authenticode", true),
    }
}

// ----------------------------- virustotal -------------------------------

#[tauri::command]
pub async fn vt_replace_key(app: AppHandle, id: String, secret: String) -> CmdResult<bool> {
    blocking(move || {
        with_config(&app, |cfg| {
            cfg.vt_replace_key_secret(&id, &secret)?;
            cfg.save()
        })?;
        Ok(true)
    })
    .await
}

#[tauri::command]
pub async fn vt_add_key(app: AppHandle, label: String, secret: String) -> CmdResult<String> {
    blocking(move || {
        with_config(&app, |cfg| {
            let id = cfg.vt_add_key(&label, &secret)?;
            cfg.save()?;
            Ok(id)
        })
    })
    .await
}

#[tauri::command]
pub async fn vt_remove_key(app: AppHandle, id: String) -> CmdResult<bool> {
    blocking(move || {
        with_config(&app, |cfg| {
            cfg.vt_remove_key(&id);
            cfg.save()
        })?;
        Ok(true)
    })
    .await
}

#[tauri::command]
pub async fn vt_set_key_enabled(app: AppHandle, id: String, enabled: bool) -> CmdResult<bool> {
    blocking(move || {
        with_config(&app, |cfg| {
            cfg.vt_set_key_enabled(&id, enabled);
            cfg.save()
        })?;
        Ok(true)
    })
    .await
}

/// Testa uma chave contra a API do VirusTotal (`/users/current`).
///
/// O segredo sai do processo apenas para o header `x-apikey`; a resposta volta
/// so com o veredito (nunca com a chave).
#[tauri::command]
pub async fn vt_test_key(app: AppHandle, id: String) -> CmdResult<KeyTest> {
    let cfg = config_copy(&app);
    blocking(move || {
        let meta = cfg
            .vt_keys()
            .into_iter()
            .find(|m| m.id == id)
            .ok_or_else(|| "Chave do VirusTotal não encontrada.".to_string())?;
        let secret = cfg.vt_key_secret(&id);
        if secret.trim().is_empty() {
            return Err("Esta chave está sem valor: digite-a novamente antes de testar.".into());
        }
        let budget = cfg.get_i64("vt_daily_budget").max(0) as u32;
        let limiter = virustotal::RateLimiter::for_key(
            virustotal::VT_RPM,
            budget,
            paths::vt_usage_path(),
            &meta.id,
        );
        let pool = virustotal::KeyPool::new(vec![virustotal::KeySlot {
            id: meta.id.clone(),
            label: meta.label.clone(),
            secret,
            limiter,
        }]);
        let checks = pool.verify_all(virustotal::VT_API_BASE);
        let check = checks
            .into_iter()
            .next()
            .ok_or_else(|| "O VirusTotal não respondeu.".to_string())?;
        if check.ok {
            Ok(KeyTest {
                ok: true,
                detail: format!(
                    "Conta válida ({}) · cota diária configurada: {}",
                    check.label, budget
                ),
            })
        } else {
            Err(format!("{}: {}", check.label, check.detail))
        }
    })
    .await
}

// -------------------------------- backup ---------------------------------

/// Pasta de backups exportados da configuracao.
fn exports_dir() -> PathBuf {
    paths::data_dir().join("exports")
}

#[tauri::command]
pub async fn backup_export(app: AppHandle, include_secrets: bool) -> CmdResult<BackupResult> {
    let cfg = config_copy(&app);
    blocking(move || {
        let dir = exports_dir();
        std::fs::create_dir_all(&dir).map_err(|e| format!("criar pasta de exports: {e}"))?;
        let stamp = chrono::Local::now().format("%Y%m%d-%H%M%S").to_string();
        let mut path = dir.join(format!("config-backup-{stamp}.json"));
        let mut n = 1;
        // O core usa `create_new`: nunca sobrescreve um backup existente.
        while path.exists() {
            path = dir.join(format!("config-backup-{stamp}-{n}.json"));
            n += 1;
        }
        cfg.export_backup_to(&path, include_secrets)?;
        Ok(BackupResult {
            path: path.to_string_lossy().to_string(),
        })
    })
    .await
}

/// Importa o backup mais recente da pasta `data/exports`.
#[tauri::command]
pub async fn backup_import(app: AppHandle) -> CmdResult<SettingsSnapshot> {
    blocking(move || {
        let dir = exports_dir();
        let mut newest: Option<(std::time::SystemTime, PathBuf)> = None;
        if let Ok(entries) = std::fs::read_dir(&dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                let is_backup = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .map(|n| n.starts_with("config-backup-") && n.ends_with(".json"))
                    .unwrap_or(false);
                if !is_backup {
                    continue;
                }
                let modified = entry
                    .metadata()
                    .and_then(|m| m.modified())
                    .unwrap_or(std::time::SystemTime::UNIX_EPOCH);
                if newest.as_ref().map(|(t, _)| modified > *t).unwrap_or(true) {
                    newest = Some((modified, path));
                }
            }
        }
        let Some((_, path)) = newest else {
            return Err("Nenhum backup de configuração encontrado em data/exports.".into());
        };
        let imported = with_config(&app, |cfg| {
            let new_cfg = Config::import_backup_from(&path, cfg)?;
            new_cfg.save()?;
            // A configuracao viva passa a ser a importada (o proximo snapshot ja
            // reflete o backup, sem precisar reiniciar o app).
            *cfg = new_cfg.clone();
            Ok(new_cfg)
        })?;
        Ok(build_settings(&imported))
    })
    .await
}

// ----------------------------- aplicativos -------------------------------

#[tauri::command]
pub async fn apps_inventory() -> CmdResult<Vec<InstalledApp>> {
    blocking(move || {
        let apps = uninstaller::inventory()?;
        Ok(mapping::installed_apps(&apps))
    })
    .await
}

// --------------------------------- tron ----------------------------------

fn build_tron_snapshot(cfg: &Config) -> TronSnapshot {
    let info = tron::discover(Some(cfg));
    let history = mapping::tron_history();
    let profiles = mapping::tron_profiles(cfg);
    let active = cfg
        .get_str("tron_profile")
        .or_else(|| profiles.first().map(|p| p.id.clone()))
        .unwrap_or_default();
    let last_run = history.first().map(|run| TronLastRun {
        started_at: run.started_at.clone(),
        duration: run.duration.clone(),
        result: run.result.clone(),
        log_excerpt: info
            .as_ref()
            .map(mapping::tron_log_excerpt)
            .unwrap_or_default(),
    });
    TronSnapshot {
        detected: info.is_some(),
        version: info.as_ref().map(|i| i.version.clone()).unwrap_or_default(),
        package_date: info.as_ref().map(|i| i.date.clone()).unwrap_or_default(),
        script_version: info
            .as_ref()
            .map(|i| i.script_version.clone())
            .unwrap_or_default(),
        folder: info
            .as_ref()
            .map(|i| i.root.to_string_lossy().to_string())
            .unwrap_or_default(),
        log_path: info
            .as_ref()
            .and_then(|i| i.log_path.as_ref())
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_default(),
        update_available: None,
        profiles,
        active_profile: active,
        options: info.as_ref().map(mapping::tron_options).unwrap_or_default(),
        last_run,
        history,
    }
}

#[tauri::command]
pub async fn tron_snapshot(state: State<'_, AppState>) -> CmdResult<TronSnapshot> {
    let cfg = lock_config(&state).clone();
    blocking(move || Ok(build_tron_snapshot(&cfg))).await
}

/// Alterna uma opcao `SKIP_*` do `tron_settings.bat`.
///
/// O core grava um backup unico do arquivo antes de alterar e valida nome e
/// valor da variavel. Opcoes que nao sao interruptores do arquivo de settings
/// (switches da linha de comando) sao recusadas com explicacao.
#[tauri::command]
pub async fn tron_save_option(state: State<'_, AppState>, id: String) -> CmdResult<TronSnapshot> {
    let cfg = lock_config(&state).clone();
    blocking(move || {
        let info = tron::discover(Some(&cfg))
            .ok_or_else(|| "TronScript não encontrado: informe o caminho em Configurações.".to_string())?;
        let option = info
            .option(&id)
            .ok_or_else(|| format!("Opção desconhecida do Tron: {id}"))?;
        if !option.is_skip {
            return Err(format!(
                "'{id}' é um switch da linha de comando do Tron, não um interruptor do tron_settings.bat; o app não a altera."
            ));
        }
        let current = option.default.trim().eq_ignore_ascii_case("yes");
        let mut overrides = std::collections::BTreeMap::new();
        overrides.insert(
            option.var.clone(),
            if current { "no".to_string() } else { "yes".to_string() },
        );
        let backup = tron::apply_settings_overlay(&info, &overrides)?;
        let _ = backup;
        Ok(build_tron_snapshot(&cfg))
    })
    .await
}

// ------------------------------- windows ---------------------------------

#[tauri::command]
pub async fn windows_snapshot(state: State<'_, AppState>) -> CmdResult<WindowsSnapshot> {
    let _cfg = lock_config(&state).clone();
    blocking(move || {
        let temp = mapping::temp_categories(&windows_tools::scan_temp());
        let disks = windows_tools::disk_health().unwrap_or_default();
        let events = windows_tools::recent_critical_events(14, 60).unwrap_or_default();
        let defender_raw = windows_tools::defender_status();
        let threats = windows_tools::defender_threats();
        let signatures_days = defender_raw
            .get("SignatureAgeDays")
            .and_then(|v| v.as_i64())
            .unwrap_or(0);
        let real_time = defender_raw
            .get("RealTimeProtectionEnabled")
            .and_then(|v| v.as_bool());
        let active_threats = threats
            .iter()
            .filter(|t| t.get("IsActive").and_then(|v| v.as_bool()).unwrap_or(false))
            .count() as u64;
        let status = match real_time {
            Some(true) => "Ativo e atualizado".to_string(),
            Some(false) => "Proteção em tempo real desligada".to_string(),
            None => defender_raw
                .get("error")
                .and_then(|v| v.as_str())
                .unwrap_or("Indisponível")
                .to_string(),
        };
        Ok(WindowsSnapshot {
            temp,
            disks: mapping::disk_infos(&disks),
            events: mapping::event_infos(&events),
            defender: DefenderInfo {
                signatures_days,
                active_threats,
                status,
            },
            tools: mapping::windows_tools_catalog(),
        })
    })
    .await
}

#[tauri::command]
pub async fn windows_temp_analyze() -> CmdResult<TempSnapshot> {
    blocking(move || Ok(mapping::temp_categories(&windows_tools::scan_temp()))).await
}

/// Limpa os temporarios das categorias escolhidas.
///
/// A confirmacao digitada (`APAGAR`) fica na interface; aqui o backend so
/// repete as garantias do core: apenas as categorias conhecidas do Windows
/// sao tocadas e os arquivos em uso sao preservados.
#[tauri::command]
pub async fn windows_temp_clean(
    category_ids: Vec<String>,
    confirmation: Option<String>,
) -> CmdResult<TempLastRun> {
    if category_ids.is_empty() {
        return Err("Nenhuma categoria de temporários foi escolhida.".into());
    }
    if confirmation.as_deref() != Some("APAGAR") {
        return Err(
            "Confirmação digitada inválida: digite APAGAR para limpar os temporários.".into(),
        );
    }
    let catalog = windows_tools::temp_categories();
    let admin = proc::is_admin();
    for id in &category_ids {
        let category = catalog
            .iter()
            .find(|c| c.id == id.as_str())
            .ok_or_else(|| format!("Categoria de temporários desconhecida: {id}"))?;
        if category.needs_admin && !admin {
            return Err(format!(
                "A categoria \"{}\" exige administrador. Eleve o app pelo botão no topo.",
                category.label
            ));
        }
    }
    blocking(move || {
        let result = windows_tools::clean_temp(&category_ids, false);
        Ok(TempLastRun {
            freed_mb: (result.freed_bytes as f64) / (1024.0 * 1024.0),
            deleted_files: result.deleted,
            in_use: 0,
            failures: result.failed,
        })
    })
    .await
}

// ------------------------------- booster ---------------------------------

#[tauri::command]
pub async fn booster_snapshot() -> CmdResult<BoosterSnapshot> {
    blocking(move || {
        let health_raw = booster::health();
        let receipts = safety::list_receipts();
        let tweaks = mapping::tweak_infos(&receipts);
        let startup_items = startup::list();
        let reference_path = paths::reports_dir().join("booster-reference.json");
        let reference_at = health_snapshots::load_reference(&reference_path)
            .map(|s| s.captured_at)
            .unwrap_or_default();
        let startup_warning = if startup_items.is_empty() {
            Some(
                "Nenhum item de inicialização foi lido nas fontes acessíveis: o Windows pode \
                 ter negado o acesso. Uma lista vazia não confirma que o PC não tem programas \
                 de inicialização."
                    .to_string(),
            )
        } else {
            None
        };
        Ok(BoosterSnapshot {
            health: mapping::booster_health(&health_raw),
            reference_at,
            tweaks,
            startup: mapping::startup_infos(&startup_items),
            startup_warning,
        })
    })
    .await
}

#[tauri::command]
pub async fn booster_apply(id: String) -> CmdResult<ActionResult> {
    blocking(move || {
        let catalog = booster::catalog();
        let tweak = booster::find(&catalog, &id)
            .ok_or_else(|| format!("Tweak desconhecido: {id}"))?;
        let receipt = booster::apply_tweak(tweak)?;
        Ok(ActionResult {
            ok: true,
            title: "Tweak registrado".to_string(),
            description: format!(
                "Recibo reversível criado em data/backups: {}. Desligar o tweak restaura o estado anterior.",
                receipt
            ),
        })
    })
    .await
}

#[tauri::command]
pub async fn booster_revert(id: String) -> CmdResult<ActionResult> {
    blocking(move || {
        let receipts = safety::list_receipts();
        let receipt = receipts
            .iter()
            .find(|r| r.tweak_id == id && r.status == "aplicado")
            .ok_or_else(|| {
                format!(
                    "Sem recibo ativo para '{id}': este ajuste não pode ser revertido automaticamente."
                )
            })?;
        let receipt_id = receipt.id.clone();
        let result = safety::revert(&receipt_id)?;
        Ok(ActionResult {
            ok: true,
            title: "Tweak revertido".to_string(),
            description: result,
        })
    })
    .await
}

// --------------------------------- jogos ---------------------------------

/// Conjunto normalizado de chaves de falso positivo aceitas no banco.
fn accepted_key_set(db: &std::path::Path) -> HashSet<String> {
    scanners::list_accepted_fps(db)
        .into_iter()
        .map(|(key, _, _)| key.to_lowercase())
        .collect()
}

/// Registra uma falha de scan em segundo plano (visivel na tela de jogos).
fn push_scan_error(state: &AppState, id: &str, game_id: &str, title: &str, message: String) {
    let mut errors = state.scan_errors.lock().unwrap_or_else(|e| e.into_inner());
    errors.retain(|e| e.id != id);
    errors.insert(
        0,
        ScanFailure {
            id: id.to_string(),
            game_id: game_id.to_string(),
            title: title.to_string(),
            message,
            at: chrono::Local::now().to_rfc3339(),
        },
    );
    errors.truncate(MAX_SCAN_ERRORS);
}

/// Monta o snapshot da tela de jogos (relatorios reais do banco, sem inventar dados).
fn build_games_snapshot(
    cfg: &Config,
    running_scans: Vec<RunningScan>,
    scan_errors: Vec<ScanFailure>,
) -> GamesSnapshot {
    let installs = hydra::detect_all(Some(cfg));
    let games = hydra::read_library_all(&installs, cfg);
    let installed: Vec<Game> = games
        .iter()
        .filter(|g| g.installed)
        .map(mapping::game_info)
        .collect();
    let not_installed = games.iter().filter(|g| !g.installed).count();

    let db = paths::state_db_path();
    let accepted_keys = accepted_key_set(&db);
    let rows = scanners::list_scans(&db, 30);
    let mut results = Vec::new();
    let mut history = Vec::new();
    for row in &rows {
        let report = scanners::get_scan_report(&db, &row.id)
            .and_then(|json| serde_json::from_str::<scanners::ScanReport>(&json).ok());
        let (
            verdict,
            tone,
            files,
            hashes,
            vt_covered,
            defender_ran,
            findings,
            accepted_findings,
            mut summary,
        ) = match &report {
            Some(rep) => {
                let (adjusted, verdict, reason) = mapping::apply_acceptance(rep, &accepted_keys);
                let effective = adjusted.findings.iter().filter(|f| !f.accepted).count() as u64;
                let accepted = adjusted.findings.iter().filter(|f| f.accepted).count() as u64;
                let mut summary: Vec<String> = Vec::new();
                if !reason.trim().is_empty() {
                    summary.push(reason);
                }
                for note in rep.notes.iter().take(6) {
                    summary.push(note.clone());
                }
                (
                    verdict.label().to_string(),
                    mapping::verdict_tone_of(&verdict),
                    rep.inventory.total_files as u64,
                    rep.inventory.hashed_files as u64,
                    rep.vt_checked as u64,
                    rep.defender.as_ref().map(|d| d.ran).unwrap_or(false),
                    effective,
                    accepted,
                    summary,
                )
            }
            None => (
                row.verdict.clone(),
                mapping::verdict_tone(&row.verdict),
                0,
                0,
                0,
                false,
                0,
                0,
                Vec::new(),
            ),
        };
        if summary.is_empty() {
            summary.push(row.summary.clone());
        }
        results.push(GameScanResult {
            id: row.id.clone(),
            title: row.target_name.clone(),
            verdict: verdict.clone(),
            tone,
            finished_at: row.finished_at.clone(),
            files,
            hashes,
            vt_covered,
            defender_ran,
            findings,
            accepted_findings,
            summary,
        });
        history.push(ScanHistoryItem {
            id: row.id.clone(),
            game: row.target_name.clone(),
            started_at: row.started_at.clone(),
            verdict,
            tone,
        });
    }

    let false_positives = scanners::list_accepted_fps(&db)
        .into_iter()
        .map(|(key, note, created_at)| FalsePositive {
            id: key.clone(),
            game: note.clone(),
            rule: key,
            accepted_at: created_at,
        })
        .collect();

    // Mesma varredura somente leitura que o app egui faz ao abrir a aba de
    // jogos. Sem Hydra instalado, a lista fica vazia (nada e inventado).
    let orphans = installs
        .first()
        .map(|hydra_install| {
            let extra = cfg.get_string_list("hydra_games_dirs");
            let report = hydra_cleanup::scan_cleanup(hydra_install, &games, &extra);
            mapping::game_orphans(&report)
        })
        .unwrap_or_default();

    GamesSnapshot {
        library: GameLibrary {
            installed,
            orphans,
            not_installed,
        },
        scan_options: mapping::game_scan_options(cfg),
        results,
        history,
        false_positives,
        running_scans,
        scan_errors,
    }
}

#[tauri::command]
pub async fn games_snapshot(state: State<'_, AppState>) -> CmdResult<GamesSnapshot> {
    let cfg = lock_config(&state).clone();
    let running_scans = state
        .running_scans
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let scan_errors = state
        .scan_errors
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    blocking(move || Ok(build_games_snapshot(&cfg, running_scans, scan_errors))).await
}

/// Estado leve dos scans (somente o que muda enquanto um scan roda).
///
/// A interface consulta este comando a cada segundo enquanto ha scan ativo e
/// so recarrega o snapshot completo (`games_snapshot`, que le a biblioteca
/// Hydra, os relatorios do banco e os restos) quando um scan termina.
#[tauri::command]
pub fn games_scan_status(state: State<'_, AppState>) -> CmdResult<GamesScanStatus> {
    let running_scans = state
        .running_scans
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let scan_errors = state
        .scan_errors
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    Ok(GamesScanStatus {
        running_scans,
        scan_errors,
    })
}

/// Sequencia para evitar ids de tarefa repetidos no mesmo segundo.
static SCAN_TASK_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Inicia um scan real de jogo em segundo plano.
///
/// O scan usa o mesmo nucleo do app egui (`scanners::run_game_scan`): inventario,
/// Authenticode, heuristicas, VirusTotal (respeitando a cota) e Defender somente
/// detectar. O progresso e as falhas ficam visiveis no `AppState` ate o scan
/// terminar; o resultado fica gravado no banco e aparece no proximo snapshot.
#[tauri::command]
pub async fn games_scan_start(
    app: AppHandle,
    game_id: String,
    options: Option<BTreeMap<String, bool>>,
) -> CmdResult<ScanTask> {
    let cfg = config_copy(&app);
    let scan_opts = scan_options_from(&cfg, options.as_ref());
    let (title, root, resolved_id) = {
        let installs = hydra::detect_all(Some(&cfg));
        let games = hydra::read_library_all(&installs, &cfg);
        let game = games
            .iter()
            .find(|g| g.key == game_id || g.folder_name == game_id)
            .ok_or_else(|| format!("Jogo não encontrado na biblioteca do Hydra: {game_id}"))?;
        let root = game
            .install_dir
            .clone()
            .filter(|p| p.is_dir())
            .ok_or_else(|| format!("'{}' não está instalado nesta máquina.", game.title))?;
        let resolved_id = if game.key.trim().is_empty() {
            game.folder_name.clone()
        } else {
            game.key.clone()
        };
        (game.title.clone(), root, resolved_id)
    };
    let seq = SCAN_TASK_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let task_id = format!(
        "scan-{}-{seq}",
        chrono::Local::now().format("%Y%m%d-%H%M%S")
    );
    let label = format!("Verificando {title}...");
    let started_at = chrono::Local::now().to_rfc3339();
    {
        let state = app.state::<AppState>();
        let mut running = state
            .running_scans
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if running.iter().any(|scan| scan.game_id == resolved_id) {
            return Err(format!(
                "Já existe um scan em andamento para '{title}'. Aguarde ele terminar."
            ));
        }
        if running.len() >= MAX_RUNNING_SCANS {
            return Err(format!(
                "Limite de {MAX_RUNNING_SCANS} scans simultâneos atingido. Aguarde um scan terminar."
            ));
        }
        running.push(RunningScan {
            id: task_id.clone(),
            game_id: resolved_id.clone(),
            title: title.clone(),
            started_at,
            label: label.clone(),
            stage: 0,
            total_stages: scanners::SCAN_STAGES,
            progress_message: "Aguardando início...".to_string(),
        });
        // Uma nova tentativa limpa a falha anterior do mesmo jogo.
        let mut errors = state.scan_errors.lock().unwrap_or_else(|e| e.into_inner());
        errors.retain(|error| error.game_id != resolved_id);
    }

    let scan_cfg = cfg.clone();
    let task_id_bg = task_id.clone();
    let game_id_bg = resolved_id;
    let title_bg = title;
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<AppState>();
        let mut progress = |stage: usize, total: usize, msg: &str| {
            let mut running = state
                .running_scans
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(entry) = running.iter_mut().find(|scan| scan.id == task_id_bg) {
                entry.stage = stage;
                entry.total_stages = if total == 0 {
                    scanners::SCAN_STAGES
                } else {
                    total
                };
                entry.progress_message = msg.to_string();
            }
        };
        let mut log = |line: &str| {
            pc_sentinel::core::log::log_line("INFO", &format!("[scan] {line}"));
        };
        let outcome = scanners::run_game_scan(
            &scan_cfg,
            &title_bg,
            &root,
            &scan_opts,
            None,
            &mut progress,
            &mut log,
        );
        match outcome {
            Ok(done) => {
                if let Some(err) = &done.persist_error {
                    let message = format!(
                        "O scan de '{title_bg}' terminou, mas o relatório não foi salvo: {err}"
                    );
                    pc_sentinel::core::log::log_line(
                        "ERROR",
                        &format!("[scan] {message} (relatório {})", done.report.id),
                    );
                    push_scan_error(&state, &task_id_bg, &game_id_bg, &title_bg, message);
                } else {
                    pc_sentinel::core::log::log_line(
                        "INFO",
                        &format!(
                            "[scan] '{title_bg}' concluído: {} ({} achado(s)), relatório {}",
                            done.report.verdict.label(),
                            done.report.findings.len(),
                            done.report.id
                        ),
                    );
                }
            }
            Err(err) => {
                pc_sentinel::core::log::log_line(
                    "ERROR",
                    &format!("[scan] '{title_bg}' falhou: {err}"),
                );
                push_scan_error(&state, &task_id_bg, &game_id_bg, &title_bg, err);
            }
        }
        let mut running = state
            .running_scans
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        running.retain(|scan| scan.id != task_id_bg);
    });
    Ok(ScanTask { task_id, label })
}

/// Carrega o relatorio completo de um scan (sem o `raw` do VirusTotal),
/// aplicando os falsos positivos aceitos e recalculando o veredito.
fn load_scan_report_detail(id: &str) -> CmdResult<GameScanReportDetail> {
    let db = paths::state_db_path();
    let json = scanners::get_scan_report(&db, id)
        .ok_or_else(|| format!("Relatório '{id}' não encontrado no banco de scans."))?;
    let report: scanners::ScanReport = serde_json::from_str(&json)
        .map_err(|e| format!("Relatório '{id}' inválido no banco: {e}"))?;
    let accepted = accepted_key_set(&db);
    let reports = paths::reports_dir();
    let json_path = reports.join(format!("{id}.json"));
    let md_path = reports.join(format!("{id}.md"));
    Ok(mapping::scan_report_detail(
        &report,
        &accepted,
        json_path
            .is_file()
            .then(|| json_path.to_string_lossy().to_string()),
        md_path
            .is_file()
            .then(|| md_path.to_string_lossy().to_string()),
    ))
}

#[tauri::command]
pub async fn games_scan_report(id: String) -> CmdResult<GameScanReportDetail> {
    blocking(move || load_scan_report_detail(&id)).await
}

/// Aceita um achado do relatorio como falso positivo (nada e removido do disco).
///
/// A chave vem do proprio relatorio (`fpKey`) e e validada contra os achados
/// reais do scan; depois o relatorio e devolvido com o veredito recalculado.
#[tauri::command]
pub async fn games_accept_fp(scan_id: String, fp_key: String) -> CmdResult<GameScanReportDetail> {
    let key = fp_key.trim().to_lowercase();
    if key.is_empty() {
        return Err("Chave de falso positivo vazia.".into());
    }
    blocking(move || {
        let db = paths::state_db_path();
        let json = scanners::get_scan_report(&db, &scan_id)
            .ok_or_else(|| format!("Relatório '{scan_id}' não encontrado no banco de scans."))?;
        let report: scanners::ScanReport = serde_json::from_str(&json)
            .map_err(|e| format!("Relatório '{scan_id}' inválido no banco: {e}"))?;
        let matched = report
            .findings
            .iter()
            .any(|f| mapping::fp_key(f).map(|k| k.to_lowercase()).as_deref() == Some(key.as_str()));
        if !matched {
            return Err(
                "Achado não encontrado neste relatório; nenhum falso positivo foi aceito.".into(),
            );
        }
        let note = format!("aceito pela UI — {}", report.target_name);
        scanners::accept_fp(&db, &key, &note)?;
        pc_sentinel::core::log::log_line(
            "INFO",
            &format!("[scan] falso positivo aceito: {key} ({scan_id})"),
        );
        load_scan_report_detail(&scan_id)
    })
    .await
}

/// Remove um falso positivo aceito: o achado volta a contar no veredito.
#[tauri::command]
pub async fn games_remove_fp(fp_key: String) -> CmdResult<bool> {
    let key = fp_key.trim().to_lowercase();
    if key.is_empty() {
        return Err("Chave de falso positivo vazia.".into());
    }
    blocking(move || {
        let db = paths::state_db_path();
        scanners::remove_accepted_fp(&db, &key)?;
        Ok(true)
    })
    .await
}

/// Dispensa uma falha de scan (ou todas, quando `error_id` e nulo/vazio).
#[tauri::command]
pub fn games_dismiss_error(
    state: State<'_, AppState>,
    error_id: Option<String>,
) -> CmdResult<bool> {
    let mut errors = state.scan_errors.lock().unwrap_or_else(|e| e.into_inner());
    match error_id.filter(|id| !id.trim().is_empty()) {
        Some(id) => errors.retain(|error| error.id != id),
        None => errors.clear(),
    }
    Ok(true)
}

// ---------------------------- atualizacoes --------------------------------

#[tauri::command]
pub async fn updates_snapshot() -> CmdResult<UpdatesSnapshot> {
    blocking(move || {
        let report = updates::load_last(&paths::updates_last_path());
        Ok(mapping::updates_snapshot(report.as_ref()))
    })
    .await
}

#[tauri::command]
pub async fn updates_check(state: State<'_, AppState>) -> CmdResult<UpdatesSnapshot> {
    let cfg = lock_config(&state).clone();
    blocking(move || {
        let report = updates::check_all(&cfg);
        let last = paths::updates_last_path();
        let _changed = updates::finalize_report(report, &last);
        let saved = updates::load_last(&last);
        Ok(mapping::updates_snapshot(saved.as_ref()))
    })
    .await
}

/// Instala a versao oficial mais recente do Tron apos confirmacao digitada.
///
/// Alem de baixar/validar (SHA-256) e extrair para a pasta gerenciada, grava
/// `tron_managed_path`/`tron_path` no `config.json` para o core passar a usar a
/// instalacao gerenciada (mesmo comportamento do app egui).
#[tauri::command]
pub async fn tron_update_install(app: AppHandle, confirmation: String) -> CmdResult<ActionResult> {
    if confirmation != "CONFIRMAR" {
        return Err("Confirmação inválida: digite CONFIRMAR para atualizar o Tron.".into());
    }
    if !proc::is_admin() {
        return Err(
            "A atualização do Tron exige administrador. Eleve o app pelo botão no topo.".into(),
        );
    }
    let installed = blocking(move || {
        let release = tron_update::fetch_latest_tron()?;
        let mut progress = |_done: u64, _total: u64, _detail: &str| {};
        let mut log = |line: &str| {
            pc_sentinel::core::log::log_line("INFO", &format!("[tron-update] {line}"));
        };
        tron_update::install_latest_tron(&release, None, &mut progress, &mut log)
    })
    .await?;
    let dest_str = installed.dest.display().to_string();
    with_config(&app, |cfg| {
        cfg.set("tron_managed_path", serde_json::json!(dest_str));
        cfg.set("tron_path", serde_json::json!(dest_str));
        cfg.save()
    })?;
    Ok(ActionResult {
        ok: true,
        title: format!("TronScript v{} instalado", installed.version),
        description: format!(
            "Pacote instalado em {} após validação SHA-256 {}.",
            installed.dest.display(),
            installed.sha256
        ),
    })
}

/// Abre no Explorador a pasta do Tron descoberta pelo core.
#[tauri::command]
pub async fn tron_open_folder(app: AppHandle) -> CmdResult<bool> {
    blocking(move || {
        let cfg = config_copy(&app);
        let info =
            tron::discover(Some(&cfg)).ok_or_else(|| "TronScript não encontrado.".to_string())?;
        let dir = info.root;
        if !dir.is_dir() {
            return Err("A pasta descoberta do Tron não existe mais.".into());
        }
        hydra::open_folder(&dir)?;
        Ok(true)
    })
    .await
}

/// Baixa e valida o PC Sentinel oficial e agenda a substituição após fechar.
#[tauri::command]
pub async fn app_update_apply(app: AppHandle, confirmation: String) -> CmdResult<ActionResult> {
    if confirmation != "CONFIRMAR" {
        return Err("Confirmação inválida: digite CONFIRMAR para atualizar o PC Sentinel.".into());
    }
    let beta = lock_config(&app.state::<AppState>()).get_bool("update_beta_channel");
    let result =
        blocking(move || selfupdate::apply_latest(beta, env!("CARGO_PKG_VERSION"))).await?;
    app.state::<AppState>()
        .close_confirmed
        .store(true, std::sync::atomic::Ordering::Relaxed);
    proc::kill_all_children();
    if let Some(window) = app.get_webview_window("main") {
        window.destroy().map_err(|e| {
            format!("atualização baixada e verificada, mas não foi possível fechar a janela: {e}")
        })?;
    }
    Ok(ActionResult {
        ok: true,
        title: format!("Atualização {} validada", result.0),
        description: format!("SHA-256 {}. O app será substituído e reaberto.", result.1),
    })
}

/// Resultado do teste de uma chave do VirusTotal.
#[derive(Debug, Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct KeyTest {
    pub ok: bool,
    pub detail: String,
}

/// Execucao do Tron iniciada pelo app.
#[derive(Debug, Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TronStartResult {
    pub pid: u32,
    pub profile: String,
    pub dry_run: bool,
    pub log_path: String,
}

/// Inicia o TronScript (ou a simulacao `-d`).
///
/// O core aplica todas as garantias: exige administrador, recusa uma segunda
/// execucao simultanea, valida os switches e abre o console proprio do Tron.
#[tauri::command]
pub async fn tron_start(
    state: State<'_, AppState>,
    profile: String,
    dry_run: bool,
) -> CmdResult<TronStartResult> {
    let cfg = lock_config(&state).clone();
    blocking(move || {
        let info = tron::discover(Some(&cfg)).ok_or_else(|| {
            "TronScript não encontrado: informe o caminho em Configurações.".to_string()
        })?;
        // Selecao = valor atual das opcoes SKIP_* do `tron_settings.bat`.
        let mut selection: tron::Selection = std::collections::BTreeMap::new();
        for opt in &info.options {
            if !opt.is_skip {
                continue;
            }
            let on = opt.default.trim().eq_ignore_ascii_case("yes");
            selection.insert(opt.var.clone(), on);
        }
        let mut args = tron::build_args(&info, &selection);
        if dry_run {
            args = tron::with_dry_run(&args);
        }
        let handle = tron::start_run(&info, &args, &profile)?;
        Ok(TronStartResult {
            pid: handle.pid,
            profile: handle.profile,
            dry_run,
            log_path: handle.log_path.to_string_lossy().to_string(),
        })
    })
    .await
}

/// Le as linhas novas do log do Tron (somente leitura) a partir de um cursor
/// de byte. Linhas parciais ficam para a proxima chamada: nada e inventado.
#[tauri::command]
pub async fn tron_log_tail(state: State<'_, AppState>, offset: u64) -> CmdResult<TronLogTail> {
    let cfg = lock_config(&state).clone();
    blocking(move || {
        let info = tron::discover(Some(&cfg)).ok_or_else(|| {
            "TronScript não encontrado: informe o caminho em Configurações.".to_string()
        })?;
        let log_path = info
            .log_path
            .ok_or_else(|| "O TronScript não informou um caminho de log.".to_string())?;
        let mut cursor = offset;
        let mut lines = Vec::new();
        tron::tail_log(&log_path, &mut cursor, None, |line| {
            lines.push(line.to_string())
        });
        let running = tron::run_history()
            .first()
            .and_then(|entry| entry.get("pid").and_then(|pid| pid.as_u64()))
            .map(|pid| tron::is_running(pid as u32))
            .unwrap_or(false);
        Ok(TronLogTail {
            lines,
            offset: cursor,
            running,
        })
    })
    .await
}

/// Grava um perfil **customizado** do Tron com as opcoes escolhidas na tela.
/// Perfis embutidos sao autoritativos e nunca sao sobrescritos.
#[tauri::command]
pub async fn tron_save_profile(
    app: AppHandle,
    profile: String,
    selection: BTreeMap<String, bool>,
) -> CmdResult<TronSnapshot> {
    let cfg = config_copy(&app);
    let checked_profile = profile.clone();
    blocking(move || {
        let info = tron::discover(Some(&cfg)).ok_or_else(|| {
            "TronScript não encontrado: informe o caminho em Configurações.".to_string()
        })?;
        for key in selection.keys() {
            if !info.options.iter().any(|opt| &opt.var == key) {
                return Err(format!("Opção desconhecida do Tron: {key}"));
            }
        }
        if tron::presets()
            .iter()
            .any(|(name, _)| *name == checked_profile)
        {
            return Err(format!(
                "Perfil embutido \"{checked_profile}\" não pode ser sobrescrito."
            ));
        }
        let mut profiles = tron::profiles_load();
        if let Some((_, current)) = profiles
            .iter_mut()
            .find(|(name, _)| name == &checked_profile)
        {
            *current = selection.clone();
        } else {
            profiles.push((checked_profile, selection));
        }
        tron::profiles_save(&profiles)
    })
    .await?;
    // O mesmo Config vivo do AppState precisa refletir a mudanca; gravar so em
    // um clone deixaria `settings_get` devolvendo o perfil antigo ate reiniciar.
    with_config(&app, |cfg| {
        cfg.set("tron_profile", serde_json::json!(profile));
        cfg.save()
    })?;
    Ok(build_tron_snapshot(&config_copy(&app)))
}

/// Salva a referencia local de saude do sistema.
#[tauri::command]
pub async fn booster_save_reference() -> CmdResult<ActionResult> {
    blocking(move || {
        let raw = booster::health();
        let snapshot = health_snapshots::from_health_json(&raw, chrono::Local::now().to_rfc3339())?;
        let path = paths::reports_dir().join("booster-reference.json");
        health_snapshots::save_reference(&path, &snapshot)?;
        Ok(ActionResult {
            ok: true,
            title: "Referência atualizada".into(),
            description: "Snapshot somente leitura salvo em data/reports/booster-reference.json."
                .into(),
        })
    })
    .await
}

/// Compara a saude atual com a referencia salva e grava o relatorio.
#[tauri::command]
pub async fn booster_compare_reference() -> CmdResult<ActionResult> {
    blocking(move || {
        let path = paths::reports_dir().join("booster-reference.json");
        let before = health_snapshots::load_reference(&path).map_err(|_| {
            "Nenhuma referência salva ainda: use \"Atualizar referência\" primeiro.".to_string()
        })?;
        let raw = booster::health();
        let after = health_snapshots::from_health_json(&raw, chrono::Local::now().to_rfc3339())?;
        let report =
            health_snapshots::write_comparison_report(&paths::reports_dir(), &before, &after)?;
        Ok(ActionResult {
            ok: true,
            title: "Comparação concluída".into(),
            description: format!(
                "Relatório Markdown salvo em {}.",
                report
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("data/reports")
            ),
        })
    })
    .await
}

/// Abre a pasta de dados local no Explorador.
#[tauri::command]
pub fn app_open_data_dir() -> CmdResult<bool> {
    hydra::open_folder(&paths::data_dir())?;
    Ok(true)
}

/// Abre a pasta de relatorios (data/reports) no Explorador.
#[tauri::command]
pub fn app_open_reports_dir() -> CmdResult<bool> {
    let dir = paths::reports_dir();
    std::fs::create_dir_all(&dir).map_err(|e| format!("criar pasta de relatorios: {e}"))?;
    hydra::open_folder(&dir)?;
    Ok(true)
}

/// Abre a pasta de instalacao de um jogo da biblioteca Hydra.
///
/// O caminho nunca vem do frontend: e resolvido pela propria biblioteca Hydra
/// e validado como diretorio existente antes de abrir o Explorador.
#[tauri::command]
pub async fn games_open_folder(app: AppHandle, game_id: String) -> CmdResult<bool> {
    blocking(move || {
        let cfg = config_copy(&app);
        let installs = hydra::detect_all(Some(&cfg));
        let games = hydra::read_library_all(&installs, &cfg);
        let game = games
            .iter()
            .find(|g| g.key == game_id || g.folder_name == game_id)
            .ok_or_else(|| format!("Jogo não encontrado na biblioteca do Hydra: {game_id}"))?;
        let dir = game
            .install_dir
            .clone()
            .ok_or_else(|| "Este jogo não tem pasta de instalação registrada.".to_string())?;
        if !dir.is_dir() {
            return Err(format!(
                "A pasta do jogo não existe mais: {}",
                dir.display()
            ));
        }
        hydra::open_folder(&dir)?;
        Ok(true)
    })
    .await
}

/// Toca o som de conclusao configurado pelo usuario.
#[tauri::command]
pub fn app_play_sound(state: State<'_, AppState>) -> CmdResult<bool> {
    let cfg = lock_config(&state).clone();
    pc_sentinel::core::sound::play_from_config(&cfg, false);
    Ok(true)
}

// ------------------------- ferramentas do Windows -------------------------

/// Executa uma ferramenta nativa do Windows.
///
/// A confirmacao digitada (`CONFIRMAR`) fica na interface. O backend exige
/// administrador quando a acao precisa dele (o proprio core recusa).
#[tauri::command]
pub async fn windows_run_tool(id: String, confirmation: Option<String>) -> CmdResult<ActionResult> {
    if !proc::is_admin() {
        return Err("Esta ferramenta exige administrador. Eleve o app pelo botão no topo.".into());
    }
    let destructive = matches!(id.as_str(), "dism" | "sfc" | "winsock");
    if destructive && confirmation.as_deref() != Some("CONFIRMAR") {
        return Err(
            "Confirmação digitada inválida: digite CONFIRMAR para executar esta ferramenta.".into(),
        );
    }
    blocking(move || {
        let mut log = |_line: &str| {};
        match id.as_str() {
            "sig" => {
                windows_tools::defender_update_signatures(None, &mut log)?;
                Ok(ActionResult {
                    ok: true,
                    title: "Assinaturas atualizadas".into(),
                    description: "O Defender recebeu as definicoes mais recentes.".into(),
                })
            }
            "quick" | "full" => {
                let kind = if id == "full" { "Full" } else { "Quick" };
                let outcome = windows_tools::defender_scan(kind, None, false, None, &mut log)?;
                if !outcome.scan_completed() {
                    return Err(outcome
                        .described_failure()
                        .unwrap_or_else(|| "O scan do Defender não foi concluído.".into()));
                }
                let detections = outcome.detections.len();
                Ok(ActionResult {
                    ok: true,
                    title: if detections == 0 {
                        "Scan do Defender concluído".into()
                    } else {
                        format!("Scan concluído: {detections} detecção(ões)")
                    },
                    description: format!(
                        "O Defender terminou o scan {}. O log completo fica em data/logs.",
                        if kind == "Full" {
                            "completo"
                        } else {
                            "rápido"
                        }
                    ),
                })
            }
            "dism" => {
                let r = windows_tools::dism_component_cleanup(None, &mut log);
                if !r.ok() {
                    return Err(format!(
                        "DISM falhou: {}",
                        proc::first_useful_line(&r.stderr)
                            .unwrap_or_else(|| "erro desconhecido".into())
                    ));
                }
                Ok(ActionResult {
                    ok: true,
                    title: "Imagem do Windows reparada".into(),
                    description: "O DISM concluiu a limpeza de componentes.".into(),
                })
            }
            "sfc" => {
                let r = windows_tools::sfc_scan(None, &mut log);
                if !r.ok() {
                    return Err(format!(
                        "SFC falhou: {}",
                        proc::first_useful_line(&r.stderr)
                            .unwrap_or_else(|| "erro desconhecido".into())
                    ));
                }
                Ok(ActionResult {
                    ok: true,
                    title: "Arquivos do sistema verificados".into(),
                    description: "O SFC terminou a verificação.".into(),
                })
            }
            "winsock" => {
                let r = windows_tools::reset_winsock(None, &mut log);
                if !r.ok() {
                    return Err(format!(
                        "Reset do Winsock falhou: {}",
                        proc::first_useful_line(&r.stderr)
                            .unwrap_or_else(|| "erro desconhecido".into())
                    ));
                }
                Ok(ActionResult {
                    ok: true,
                    title: "Winsock reiniciado".into(),
                    description: "A pilha de rede foi redefinida; o Windows pode pedir reinício."
                        .into(),
                })
            }
            other => Err(format!("Ferramenta desconhecida: {other}")),
        }
    })
    .await
}

// ------------------------- inicializacao do PC ---------------------------

/// Liga/desliga um programa de inicializacao.
///
/// Grava apenas `StartupApproved` (nunca apaga o valor `Run`) e cria recibo
/// reversivel - exatamente o que o core faz no app egui.
#[tauri::command]
pub async fn startup_set_enabled(id: String, enabled: bool) -> CmdResult<StartupToggle> {
    blocking(move || {
        let items = startup::list();
        let item = items
            .iter()
            .find(|i| i.id == id)
            .ok_or_else(|| format!("Item de inicialização não encontrado: {id}"))?;
        let result = startup::set_enabled(item, enabled)?;
        Ok(StartupToggle {
            enabled: result.enabled,
            receipt_id: result.receipt_id,
        })
    })
    .await
}

/// Reabre o app elevado via UAC.
#[tauri::command]
pub fn app_elevate() -> CmdResult<bool> {
    if proc::is_admin() {
        return Ok(true);
    }
    if proc::elevate() {
        Ok(true)
    } else {
        Err("O Windows não aceitou a elevação (UAC).".into())
    }
}

/// Encerra a janela depois de matar apenas os filhos auxiliares.
///
/// O TronScript **nunca** e morto por aqui: ele roda em uma janela propria.
#[tauri::command]
pub fn app_close(app: AppHandle) -> CmdResult<bool> {
    app.state::<AppState>()
        .close_confirmed
        .store(true, std::sync::atomic::Ordering::Relaxed);
    proc::kill_all_children();
    if let Some(window) = app.get_webview_window("main") {
        window.destroy().map_err(|e| e.to_string())?;
    }
    Ok(true)
}

/// Resultado da alteracao de um item de inicializacao.
#[derive(Debug, Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StartupToggle {
    pub enabled: bool,
    pub receipt_id: String,
}
