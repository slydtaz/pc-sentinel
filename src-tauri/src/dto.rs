//! Contrato de dados entre o backend Rust (Tauri) e a interface React.
//!
//! Cada estrutura espelha exatamente um tipo de `apps/desktop/web/src/lib/ipc.ts`.
//! Os campos sao serializados em `camelCase` (mesma convencao do TypeScript) e
//! nenhuma delas carrega segredo: chaves do VirusTotal trafegam apenas como
//! mascara + estado.
use serde::{Deserialize, Serialize};

/// Estado semantico exibido pela interface (espelha o `Tone` do frontend).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Tone {
    Ok,
    Warn,
    Error,
    Info,
    Neutral,
}

impl Tone {
    /// Converte o `Status` do core (`core::protection::Status`) no tom da UI.
    pub fn from_core_status(status: pc_sentinel::core::protection::Status) -> Self {
        use pc_sentinel::core::protection::Status;
        match status {
            Status::Ok => Tone::Ok,
            Status::Warn => Tone::Warn,
            Status::Err => Tone::Error,
            Status::Unknown => Tone::Neutral,
        }
    }
}

// ------------------------------- app_info -------------------------------

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppInfo {
    pub version: String,
    pub admin: bool,
    pub data_dir: String,
    pub config_path: String,
    pub migration_status: String,
    /// `false` sempre no runtime Tauri: a interface real nunca usa dados de demo.
    pub is_demo: bool,
}

// ------------------------------ protecao -------------------------------

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProtectionItem {
    pub id: String,
    pub label: String,
    pub detail: String,
    pub status: Tone,
}

// ------------------------------ virustotal ------------------------------

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VtKey {
    pub id: String,
    pub label: String,
    pub enabled: bool,
    /// `readable` | `unreadable` | `missing`
    pub state: String,
    pub masked: String,
    pub usage_today: u32,
    pub daily_budget: u32,
}

// ------------------------------ configuracao ----------------------------

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SettingsSnapshot {
    pub tron_auto_detect: bool,
    pub tron_path: String,
    pub tron_detected: bool,
    pub tron_detected_version: String,
    pub hydra_auto_detect: bool,
    pub hydra_neo: String,
    pub hydra_electron: String,
    pub hydra_dirs: Vec<String>,
    pub vt_daily_budget: i64,
    pub vt_scan_cap: i64,
    pub vt_allow_upload: bool,
    pub vt_keys: Vec<VtKey>,
    pub sound_enabled: bool,
    pub sound_success: String,
    pub sound_error: String,
    pub sound_wav: String,
    pub auto_check_updates: bool,
    pub auto_update_app: bool,
    pub beta_channel: bool,
    pub theme: String,
}

/// Patch parcial de configuracao (o que `settings_save` recebe do frontend).
///
/// `vtKeys` **nao** entra aqui: a lista de chaves e gerenciada pelos comandos
/// dedicados (`vt_add_key`, `vt_remove_key`, ...), que cuidam do DPAPI.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SettingsPatch {
    pub tron_auto_detect: Option<bool>,
    pub tron_path: Option<String>,
    pub hydra_auto_detect: Option<bool>,
    pub hydra_dirs: Option<Vec<String>>,
    pub vt_daily_budget: Option<i64>,
    pub vt_scan_cap: Option<i64>,
    pub vt_allow_upload: Option<bool>,
    pub sound_enabled: Option<bool>,
    pub sound_success: Option<String>,
    pub sound_error: Option<String>,
    pub sound_wav: Option<String>,
    pub auto_check_updates: Option<bool>,
    pub auto_update_app: Option<bool>,
    pub beta_channel: Option<bool>,
    pub theme: Option<String>,
    /// Interruptores do scan de jogos (`id` -> ligado/desligado).
    pub scan_options: Option<std::collections::BTreeMap<String, bool>>,
}

// --------------------------------- tron ---------------------------------

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TronOption {
    pub id: String,
    pub label: String,
    pub flag: String,
    pub description: String,
    pub default_on: bool,
    pub value: bool,
    pub loses: String,
    pub warning: bool,
    pub group: String,
    /// `true` quando a opcao nao pode ser alternada pelo app (so faz parte da
    /// linha de comando do Tron e nao e um interruptor do `tron_settings.bat`).
    pub read_only: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TronProfile {
    pub id: String,
    pub name: String,
    pub builtin: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TronRun {
    pub id: String,
    pub started_at: String,
    pub profile: String,
    pub duration: String,
    pub result: String,
    pub tone: Tone,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TronLastRun {
    pub started_at: String,
    pub duration: String,
    pub result: String,
    pub log_excerpt: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TronSnapshot {
    pub detected: bool,
    pub version: String,
    pub package_date: String,
    pub script_version: String,
    pub folder: String,
    pub log_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub update_available: Option<String>,
    pub profiles: Vec<TronProfile>,
    pub active_profile: String,
    pub options: Vec<TronOption>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_run: Option<TronLastRun>,
    pub history: Vec<TronRun>,
}

// ------------------------------- windows -------------------------------

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TempCategory {
    pub id: String,
    pub label: String,
    pub size_mb: f64,
    pub files: u64,
    /// Vem sempre `false`: nada e marcado para apagar sem o usuario escolher.
    pub selected: bool,
    pub needs_admin: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TempSnapshot {
    pub categories: Vec<TempCategory>,
    pub total_mb: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_run: Option<TempLastRun>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TempLastRun {
    pub freed_mb: f64,
    pub deleted_files: u64,
    pub in_use: u64,
    pub failures: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DiskInfo {
    pub id: String,
    pub model: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub health: String,
    pub temperature: i64,
    pub wear: u8,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemEventInfo {
    pub time: String,
    pub source: String,
    pub id: u32,
    /// `critical` | `error`
    pub level: String,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DefenderInfo {
    pub signatures_days: i64,
    pub active_threats: u64,
    pub status: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WindowsTool {
    pub id: String,
    pub name: String,
    pub description: String,
    pub requires_admin: bool,
    pub danger: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WindowsSnapshot {
    pub temp: TempSnapshot,
    pub disks: Vec<DiskInfo>,
    pub events: Vec<SystemEventInfo>,
    pub defender: DefenderInfo,
    pub tools: Vec<WindowsTool>,
}

// ------------------------------- booster -------------------------------

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BoosterHealth {
    pub ram_free_mb: u64,
    pub disk_free_gb: f64,
    pub startup_items: u64,
    pub defender: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TweakInfo {
    pub id: String,
    pub category: String,
    pub title: String,
    pub short: String,
    pub purpose: String,
    pub loses: String,
    pub risk: String,
    pub requires_admin: bool,
    pub applied: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub receipt: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StartupItemInfo {
    pub id: String,
    pub name: String,
    pub command: String,
    pub source: String,
    pub enabled: bool,
    pub can_toggle: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BoosterSnapshot {
    pub health: BoosterHealth,
    pub reference_at: String,
    pub tweaks: Vec<TweakInfo>,
    pub startup: Vec<StartupItemInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub startup_warning: Option<String>,
}

// -------------------------------- jogos ---------------------------------

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Game {
    pub id: String,
    pub title: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size_gb: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    pub installed: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GameOrphan {
    pub id: String,
    pub title: String,
    pub size_gb: f64,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GameLibrary {
    pub installed: Vec<Game>,
    pub orphans: Vec<GameOrphan>,
    /// Quantos jogos da biblioteca do Hydra **nao** estao instalados.
    pub not_installed: usize,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanOption {
    pub id: String,
    pub label: String,
    pub short: String,
    pub description: String,
    pub loses: String,
    pub default_on: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GameScanResult {
    pub id: String,
    pub title: String,
    pub verdict: String,
    pub tone: Tone,
    pub finished_at: String,
    pub files: u64,
    pub hashes: u64,
    pub vt_covered: u64,
    pub defender_ran: bool,
    /// Achados ainda efetivos (os aceitos como falso positivo nao contam).
    pub findings: u64,
    /// Total de achados marcados como falso positivo aceito neste relatorio.
    pub accepted_findings: u64,
    pub summary: Vec<String>,
}

/// Scan em andamento (o mesmo nucleo roda em segundo plano).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RunningScan {
    pub id: String,
    pub game_id: String,
    pub title: String,
    pub started_at: String,
    pub label: String,
    pub stage: usize,
    pub total_stages: usize,
    pub progress_message: String,
}

/// Falha ao rodar ou salvar um scan em segundo plano (visivel na interface).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanFailure {
    pub id: String,
    pub game_id: String,
    pub title: String,
    pub message: String,
    pub at: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanFindingDetail {
    pub category: String,
    pub severity: String,
    pub severity_label: String,
    pub title: String,
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hash: Option<String>,
    pub rule: String,
    pub accepted: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fp_key: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanInventoryDetail {
    pub total_files: usize,
    pub total_bytes: u64,
    pub hashed_files: usize,
    pub skipped_large: usize,
    pub pe_files: usize,
    pub risk_files: usize,
    pub vt_queue_files: usize,
    pub scripts: usize,
    pub archives: usize,
    pub signed_valid: usize,
    pub signed_invalid: usize,
    pub unsigned: usize,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanVtResult {
    pub id: String,
    pub status: String,
    pub malicious: i64,
    pub suspicious: i64,
    pub undetected: i64,
    pub harmless: i64,
    pub engines: i64,
    pub fetched_at: String,
    pub from_cache: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanVtDetail {
    pub enabled: bool,
    pub key_present: bool,
    pub checked: usize,
    pub queue: usize,
    pub pending_quota: usize,
    pub errors: Vec<String>,
    pub results: Vec<ScanVtResult>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanDefenderDetail {
    pub ran: bool,
    pub detect_only: bool,
    pub exit_code: i32,
    pub detections: Vec<String>,
    pub canceled: bool,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanDllImport {
    pub name: String,
    pub kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub found_path: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanExeDeps {
    pub rel_path: String,
    pub arch: String,
    pub imports: Vec<ScanDllImport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanImportsSummary {
    pub executables: usize,
    pub imports_total: usize,
    pub system: usize,
    pub local: usize,
    pub absent: usize,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanDepsDetail {
    pub generated_at: String,
    pub scanned_pe: usize,
    pub parse_errors: usize,
    pub imports_summary: ScanImportsSummary,
    pub executables: Vec<ScanExeDeps>,
    pub script_files_scanned: usize,
    pub installers: Vec<String>,
    pub activators: Vec<String>,
    pub urls: Vec<String>,
    pub ips: Vec<String>,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanNetworkEvent {
    pub pid: u32,
    pub process: String,
    pub remote_ip: String,
    pub remote_port: u16,
    pub protocol: String,
    pub state: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    pub first_seen: String,
    pub last_seen: String,
    pub suspicious: bool,
    pub reasons: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanNetworkDetail {
    pub mode: String,
    pub duration_secs: u64,
    pub suspicious_count: usize,
    pub events: Vec<ScanNetworkEvent>,
    pub notes: Vec<String>,
}

/// Relatorio completo de um scan (sem o `raw` gigante do VirusTotal).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GameScanReportDetail {
    pub id: String,
    pub title: String,
    pub target_path: String,
    pub kind: String,
    pub started_at: String,
    pub finished_at: String,
    pub duration_ms: u64,
    pub verdict: String,
    pub tone: Tone,
    pub verdict_reason: String,
    pub inventory: ScanInventoryDetail,
    pub findings: Vec<ScanFindingDetail>,
    pub vt: ScanVtDetail,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub defender: Option<ScanDefenderDetail>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dependencies: Option<ScanDepsDetail>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub network: Option<ScanNetworkDetail>,
    pub notes: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub report_json_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub report_markdown_path: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanHistoryItem {
    pub id: String,
    pub game: String,
    pub started_at: String,
    pub verdict: String,
    pub tone: Tone,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FalsePositive {
    pub id: String,
    pub game: String,
    pub rule: String,
    pub accepted_at: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GamesSnapshot {
    pub library: GameLibrary,
    pub scan_options: Vec<ScanOption>,
    pub results: Vec<GameScanResult>,
    pub history: Vec<ScanHistoryItem>,
    pub false_positives: Vec<FalsePositive>,
    pub running_scans: Vec<RunningScan>,
    pub scan_errors: Vec<ScanFailure>,
}

/// Estado leve dos scans em andamento (para polling frequente sem reconsultar
/// biblioteca Hydra, relatorios do banco ou limpeza de restos).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GamesScanStatus {
    pub running_scans: Vec<RunningScan>,
    pub scan_errors: Vec<ScanFailure>,
}

/// Resultado de `games_scan_start`: a tarefa real roda em background.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanTask {
    pub task_id: String,
    pub label: String,
}

/// Linhas novas do log do Tron (somente leitura, com cursor de byte).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TronLogTail {
    pub lines: Vec<String>,
    pub offset: u64,
    pub running: bool,
}

// ---------------------------- atualizacoes ------------------------------

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateComponent {
    pub id: String,
    pub name: String,
    pub current: String,
    pub latest: String,
    pub status: String,
    pub tone: Tone,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action_label: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateDetail {
    pub id: String,
    pub name: String,
    pub detail: String,
    pub status: Tone,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdatesSnapshot {
    pub last_check: String,
    pub components: Vec<UpdateComponent>,
    pub details: Vec<UpdateDetail>,
}

// ----------------------------- aplicativos ------------------------------

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InstalledApp {
    pub id: String,
    pub name: String,
    pub publisher: String,
    pub version: String,
    /// `Usuário` | `Máquina`
    pub scope: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size_mb: Option<f64>,
}

// -------------------------------- backup --------------------------------

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BackupResult {
    pub path: String,
}

// ------------------------------- acoes ---------------------------------

/// Resultado de uma acao do booster (aplicar/reverter tweak).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ActionResult {
    pub ok: bool,
    pub title: String,
    pub description: String,
}
