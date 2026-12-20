//! Cliente VirusTotal API v3: orcamento diario **por chave**, rate limit, cache SQLite
//! e consulta de hash/URL com fallback automatico entre varias chaves.
use crate::core::tasks::TaskCtx;
use base64::Engine;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fmt;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::Duration;

/// Janela deslizante do rate limit (segundos).
const RPM_WINDOW_SECS: u64 = 60;
/// Espera maxima pelo cooldown de `Retry-After` dentro de `wait_slot`.
/// Acima disso devolvemos "sem cota agora" em vez de travar o scan.
const MAX_COOLDOWN_WAIT_SECS: u64 = 30;
/// Requisicoes por minuto aceitas pelo VirusTotal (por chave).
pub const VT_RPM: u32 = 4;
/// Tempo que uma chave fica marcada como invalida depois de um 401/403.
const AUTH_INVALID_SECS: u64 = 24 * 3600;
/// `Retry-After` assumido quando o 429 nao traz o header.
const DEFAULT_RETRY_AFTER_SECS: u64 = 60;
/// Base da API do VirusTotal (usada pela UI para testar as chaves).
pub const VT_API_BASE: &str = "https://www.virustotal.com/api/v3";

#[derive(Debug, Clone)]
pub enum VTError {
    Auth(String),
    RateLimited(String),
    /// Orcamento diario esgotado (a mensagem explica quantas chaves falharam).
    Quota(String),
    Network(String),
    Parse(String),
    /// O arquivo mudou entre a consulta e o envio (sha256 divergente).
    Changed(String),
}

impl fmt::Display for VTError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            VTError::Auth(s) => write!(f, "chave do VirusTotal invalida ({s})"),
            VTError::RateLimited(s) => write!(f, "limite do VirusTotal atingido ({s})"),
            VTError::Quota(s) => write!(f, "orcamento diario do VirusTotal esgotado ({s})"),
            VTError::Network(s) => write!(f, "falha de rede: {s}"),
            VTError::Parse(s) => write!(f, "resposta invalida do VirusTotal: {s}"),
            VTError::Changed(s) => write!(f, "arquivo alterado: {s}"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VTResult {
    pub id: String,
    pub status: String, // limpo | suspeito | malicioso | desconhecido | nao_encontrado | enviado
    pub malicious: i64,
    pub suspicious: i64,
    pub undetected: i64,
    pub harmless: i64,
    pub engines: i64,
    pub fetched_at: String,
    pub raw: Value,
    #[serde(default)]
    pub from_cache: bool,
}

impl VTResult {
    pub fn from_stats(id: &str, stats: &Value, raw: Value) -> Self {
        let malicious = stats["malicious"].as_i64().unwrap_or(0);
        let suspicious = stats["suspicious"].as_i64().unwrap_or(0);
        let undetected = stats["undetected"].as_i64().unwrap_or(0);
        let harmless = stats["harmless"].as_i64().unwrap_or(0);
        let engines = malicious + suspicious + undetected + harmless;
        let status = if malicious > 0 {
            "malicioso"
        } else if suspicious > 0 {
            "suspeito"
        } else {
            "limpo"
        };
        Self {
            id: id.to_string(),
            status: status.into(),
            malicious,
            suspicious,
            undetected,
            harmless,
            engines,
            fetched_at: Utc::now().to_rfc3339(),
            raw,
            from_cache: false,
        }
    }
}

// ------------------------- Estado de uso (schema 2) -------------------------

/// Estado de uso de **uma** chave (a cota do VirusTotal e por chave).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct KeyUsage {
    /// Dia de referencia do contador (ex.: "2026-12-19").
    #[serde(default)]
    day: String,
    /// Requisicoes consumidas no dia.
    #[serde(default)]
    used: u32,
    /// Epoch das requisicoes dentro da janela de 60s (rate limit de 4/min).
    #[serde(default)]
    recent: VecDeque<u64>,
    /// Epoch ate o qual o servidor mandou esperar (`Retry-After` de um 429).
    #[serde(default)]
    cooldown_until: u64,
    /// Epoch ate o qual a chave esta marcada como invalida (401/403).
    #[serde(default)]
    auth_invalid_until: u64,
}

/// Arquivo de uso (schema 2): uma entrada por chave.
///
/// `{ "schema": 2, "keys": { "<id>": { day, used, recent, cooldown_until, auth_invalid_until } } }`
#[derive(Debug, Clone, Serialize, Deserialize)]
struct UsageFile {
    #[serde(default = "usage_schema")]
    schema: u32,
    #[serde(default)]
    keys: BTreeMap<String, KeyUsage>,
}

fn usage_schema() -> u32 {
    2
}

/// Formato antigo (schema 1): estado unico da chave unica.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct UsageFileV1 {
    day: String,
    #[serde(default)]
    used: u32,
    #[serde(default)]
    recent: Vec<u64>,
    #[serde(default)]
    cooldown_until: u64,
}

/// Resultado da leitura do arquivo de uso (compatibilidade v1/v2).
#[derive(Debug, Clone)]
enum ParsedUsage {
    V2(UsageFile),
    V1(UsageFileV1),
    Invalid,
}

/// Le o arquivo de uso aceitando o schema 2 (novo) e o schema 1 (antigo).
fn parse_usage(text: &str) -> ParsedUsage {
    let Ok(v) = serde_json::from_str::<Value>(text) else {
        return ParsedUsage::Invalid;
    };
    let looks_v2 = v
        .get("schema")
        .and_then(|s| s.as_u64())
        .map(|s| s >= 2)
        .unwrap_or(false)
        || v.get("keys").is_some();
    if looks_v2 {
        return match serde_json::from_str::<UsageFile>(text) {
            Ok(f) => ParsedUsage::V2(f),
            Err(_) => ParsedUsage::Invalid,
        };
    }
    match serde_json::from_str::<UsageFileV1>(text) {
        Ok(v1) => ParsedUsage::V1(v1),
        Err(_) => ParsedUsage::Invalid,
    }
}

fn day_string(epoch_secs: u64) -> String {
    DateTime::from_timestamp(epoch_secs as i64, 0)
        .map(|d| d.format("%Y-%m-%d").to_string())
        .unwrap_or_else(|| "1970-01-01".into())
}

/// Estado interno do arquivo de uso (protegido por Mutex e compartilhado por processo).
///
/// O arquivo guarda o estado de **todas** as chaves; cada `RateLimiter` trabalha
/// apenas com a sua entrada (`key_id`), dentro deste estado compartilhado.
#[derive(Debug, Clone, Default)]
struct LimiterInner {
    /// Uso por chave (id -> estado).
    keys: BTreeMap<String, KeyUsage>,
    /// Estado do schema 1 ainda nao atribuido a nenhuma chave (migracao).
    legacy: Option<UsageFileV1>,
    /// Dia do arquivo (usado na virada de dia e no arquivo corrompido).
    day: String,
    /// `day_known`: o dia acima e confiavel.
    day_known: bool,
    /// Arquivo existe mas esta ilegivel: dia bloqueado (orcamento = 0).
    blocked: bool,
    /// Backup valido (`.bak`) usado para tentar recuperar um arquivo corrompido.
    recovered: Option<ParsedUsage>,
}

impl LimiterInner {
    fn empty() -> Self {
        LimiterInner::default()
    }

    /// Le o arquivo de uso. Arquivo corrompido -> dia bloqueado (nunca zera em silencio).
    fn from_file(path: &Path) -> Self {
        let mut inner = LimiterInner::empty();
        match std::fs::read_to_string(path) {
            Ok(text) => match parse_usage(&text) {
                ParsedUsage::V2(f) => {
                    let day = f
                        .keys
                        .values()
                        .find(|e| !e.day.is_empty())
                        .map(|e| e.day.clone());
                    inner.keys = f.keys;
                    inner.day_known = day.is_some();
                    inner.day = day.unwrap_or_default();
                }
                ParsedUsage::V1(v1) => {
                    // Schema 1: o estado pertence a primeira chave que tocar o arquivo.
                    inner.day_known = !v1.day.is_empty();
                    inner.day = v1.day.clone();
                    inner.legacy = Some(v1);
                }
                ParsedUsage::Invalid => {
                    // Arquivo existe mas esta corrompido: guarda o backup (mesmo dia) e bloqueia.
                    inner.recovered = read_backup(path);
                    inner.blocked = true;
                }
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                // Primeiro uso: sem arquivo, contador legitimamente zerado.
            }
            Err(_) => {
                // Existe mas nao da para ler (permissao, etc): conservador -> dia bloqueado.
                inner.blocked = true;
            }
        }
        inner
    }
}

/// Estado compartilhado entre todos os limitadores que apontam para o mesmo `usage_path`.
struct LimiterState {
    /// Caminho absoluto do arquivo de uso.
    path: PathBuf,
    inner: Mutex<LimiterInner>,
}

impl LimiterState {
    fn lock(&self) -> MutexGuard<'_, LimiterInner> {
        // Mutex envenenado (panic em outra thread) nao pode zerar o orcamento: seguimos com o estado.
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Persiste o estado (checagem + incremento sob o mesmo lock -> sem lost update).
    fn save(&self, inner: &LimiterInner) {
        let u = UsageFile {
            schema: 2,
            keys: inner.keys.clone(),
        };
        if let Ok(content) = serde_json::to_string(&u) {
            write_usage_atomic(&self.path, &content);
        }
    }
}

/// Registro global de estado por caminho de arquivo de uso (um estado por processo e arquivo).
///
/// O estado e compartilhado entre as chaves; o que distingue uma chave da outra e
/// a entrada `key_id` dentro do arquivo (cota, janela RPM, cooldown e marca de
/// chave invalida sao **por chave**).
fn limiter_registry() -> &'static Mutex<HashMap<String, Arc<LimiterState>>> {
    static REG: OnceLock<Mutex<HashMap<String, Arc<LimiterState>>>> = OnceLock::new();
    REG.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Caminho absoluto do arquivo de uso (usado para I/O).
fn usage_abs(path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map(|c| c.join(path))
            .unwrap_or_else(|_| path.to_path_buf())
    }
}

/// Chave normalizada do registro (Windows: sistema de arquivos case-insensitive).
fn usage_key(path: &Path) -> String {
    usage_abs(path).to_string_lossy().to_lowercase()
}

/// Estado compartilhado do arquivo de uso (criado uma vez por processo).
fn state_for(path: &Path) -> Arc<LimiterState> {
    let key = usage_key(path);
    let abs = usage_abs(path);
    let mut reg = limiter_registry().lock().unwrap_or_else(|e| e.into_inner());
    if let Some(st) = reg.get(&key) {
        return st.clone();
    }
    let st = Arc::new(LimiterState {
        path: abs.clone(),
        inner: Mutex::new(LimiterInner::from_file(&abs)),
    });
    reg.insert(key, st.clone());
    st
}

/// Caminho do backup do arquivo de uso (`vt_usage.json.bak`).
fn backup_path(path: &Path) -> PathBuf {
    let name = path
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "usage.json".into());
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    dir.join(format!("{name}.bak"))
}

/// Le o backup do arquivo de uso (usado quando o arquivo principal esta corrompido).
fn read_backup(path: &Path) -> Option<ParsedUsage> {
    let text = std::fs::read_to_string(backup_path(path)).ok()?;
    match parse_usage(&text) {
        ParsedUsage::Invalid => None,
        other => Some(other),
    }
}

/// Grava o arquivo de uso de forma atomica (tmp unico -> rename) guardando backup do conteudo anterior valido.
fn write_usage_atomic(path: &Path, content: &str) {
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(old) = std::fs::read_to_string(path) {
        if !matches!(parse_usage(&old), ParsedUsage::Invalid) {
            let _ = atomic_write(&backup_path(path), &old);
        }
    }
    let _ = atomic_write(path, content);
}

/// Escrita atomica: grava em temporario unico e renomeia por cima do destino.
fn atomic_write(path: &Path, content: &str) -> std::io::Result<()> {
    let tmp = tmp_path(path);
    std::fs::write(&tmp, content)?;
    match std::fs::rename(&tmp, path) {
        Ok(()) => Ok(()),
        Err(e) => {
            let _ = std::fs::remove_file(&tmp);
            Err(e)
        }
    }
}

/// Temporario unico (pid + sequencia) para evitar colisao entre threads/processos.
fn tmp_path(path: &Path) -> PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let name = path
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "usage.json".into());
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    dir.join(format!(".{name}.tmp-{}-{}", std::process::id(), n))
}

/// Remove da janela os requests antigos (mais de 60s).
fn prune_timestamps(ts: &mut VecDeque<u64>, now: u64) {
    while let Some(&t) = ts.front() {
        if now.saturating_sub(t) >= RPM_WINDOW_SECS {
            ts.pop_front();
        } else {
            break;
        }
    }
}

/// Ajusta o estado do ARQUIVO ao dia atual (virada de dia zera tudo).
fn refresh_store_day(inner: &mut LimiterInner, today: &str) -> bool {
    let mut changed = false;
    if inner.day_known && inner.day != today {
        // Virada de dia: contador, janela RPM e cooldown zeram; o bloqueio por arquivo
        // corrompido tambem e liberado (o dia novo comeca limpo).
        inner.day = today.to_string();
        for e in inner.keys.values_mut() {
            e.day = today.to_string();
            e.used = 0;
            e.recent.clear();
            e.cooldown_until = 0;
        }
        inner.legacy = None;
        inner.blocked = false;
        inner.recovered = None;
        changed = true;
    } else if !inner.day_known {
        // Primeiro uso: ancora o dia sem mexer no contador.
        inner.day = today.to_string();
        inner.day_known = true;
    }
    if inner.blocked {
        // Arquivo de uso ilegivel: so liberamos se o backup valido for do mesmo dia.
        if try_recover(inner, today) {
            changed = true;
        }
    }
    changed
}

/// Tenta recuperar o dia a partir do backup (mesmo dia). Nunca zera em silencio.
fn try_recover(inner: &mut LimiterInner, today: &str) -> bool {
    let Some(rec) = inner.recovered.take() else {
        return false;
    };
    match rec {
        ParsedUsage::V2(f) => {
            let mut restored = false;
            for (k, e) in f.keys {
                if e.day == today {
                    inner.keys.insert(k, e);
                    restored = true;
                }
            }
            if restored {
                inner.blocked = false;
            }
            restored
        }
        ParsedUsage::V1(v1) => {
            if v1.day == today {
                inner.legacy = Some(v1);
                inner.blocked = false;
                true
            } else {
                // Backup de outro dia: o consumo de hoje e desconhecido ->
                // mantemos o dia bloqueado (nunca resetar para 0 em silencio).
                false
            }
        }
        ParsedUsage::Invalid => false,
    }
}

/// Atribui o estado legado (schema 1) a primeira chave que tocar o arquivo.
fn claim_legacy(inner: &mut LimiterInner, key_id: &str) {
    if let Some(v1) = inner.legacy.take() {
        inner.keys.entry(key_id.to_string()).or_insert(KeyUsage {
            day: v1.day,
            used: v1.used,
            recent: v1.recent.into_iter().collect(),
            cooldown_until: v1.cooldown_until,
            auth_invalid_until: 0,
        });
    }
}

/// Ajusta o estado de UMA chave ao dia atual. Retorna true quando houve mudanca a persistir.
fn refresh_key_day(entry: &mut KeyUsage, today: &str) -> bool {
    if entry.day.is_empty() {
        // Primeiro uso da chave: ancora o dia sem mexer no contador.
        entry.day = today.to_string();
        false
    } else if entry.day != today {
        entry.day = today.to_string();
        entry.used = 0;
        entry.recent.clear();
        entry.cooldown_until = 0;
        true
    } else {
        false
    }
}

/// Limite de 4 req/min + orcamento diario persistido em JSON. Clock injetavel para testes.
///
/// O estado (janela de rate limit + contador diario) e compartilhado por processo entre
/// todos os limitadores que usam o mesmo `usage_path`: mesmo que cada chamada crie o seu
/// proprio limitador, o teto de 4/min e o orcamento diario valem para todos.
///
/// A cota e **por chave**: cada `RateLimiter` tem um `key_id` e so enxerga a sua entrada
/// dentro do arquivo de uso (`vt_usage.json`, schema 2).
#[derive(Clone)]
pub struct RateLimiter {
    pub rpm: u32,
    pub daily_budget: u32,
    /// Chave a que este limitador pertence (a cota e por chave).
    key_id: String,
    clock: Arc<dyn Fn() -> u64 + Send + Sync>,
    state: Arc<LimiterState>,
    /// Espelho do estado compartilhado (mantido em dia a cada acesso).
    used_today: u32,
    day: String,
}

impl RateLimiter {
    /// Limitador de uma unica chave (id legado "default").
    pub fn new(rpm: u32, daily_budget: u32, usage_path: PathBuf) -> Self {
        Self::with_clock(
            rpm,
            daily_budget,
            usage_path,
            Box::new(|| Utc::now().timestamp().max(0) as u64),
        )
    }

    /// Limitador de uma unica chave (id legado "default") com relogio injetado.
    pub fn with_clock(
        rpm: u32,
        daily_budget: u32,
        usage_path: PathBuf,
        clock: Box<dyn Fn() -> u64 + Send + Sync>,
    ) -> Self {
        Self::with_clock_for_key(rpm, daily_budget, usage_path, "default", clock)
    }

    /// Limitador de uma chave especifica (cota por chave).
    pub fn for_key(rpm: u32, daily_budget: u32, usage_path: PathBuf, key_id: &str) -> Self {
        Self::with_clock_for_key(
            rpm,
            daily_budget,
            usage_path,
            key_id,
            Box::new(|| Utc::now().timestamp().max(0) as u64),
        )
    }

    /// Limitador de uma chave especifica com relogio injetado (testes).
    pub fn with_clock_for_key(
        rpm: u32,
        daily_budget: u32,
        usage_path: PathBuf,
        key_id: &str,
        clock: Box<dyn Fn() -> u64 + Send + Sync>,
    ) -> Self {
        let state = state_for(&usage_path);
        let mut rl = Self {
            rpm,
            daily_budget,
            key_id: key_id.to_string(),
            clock: Arc::from(clock),
            state,
            used_today: 0,
            day: String::new(),
        };
        rl.refresh_day();
        rl
    }

    /// Id da chave deste limitador.
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    fn now(&self) -> u64 {
        (self.clock)()
    }

    /// Executa `f` sob o lock do estado compartilhado (virada de dia + espelho local em dia).
    fn with_state<R>(
        &mut self,
        f: impl FnOnce(&mut LimiterInner, &str, u64, &LimiterState) -> R,
    ) -> R {
        let now = self.now();
        let today = day_string(now);
        let state = Arc::clone(&self.state);
        let key_id = self.key_id.clone();
        let mut inner = state.lock();
        let mut changed = refresh_store_day(&mut inner, &today);
        claim_legacy(&mut inner, &key_id);
        {
            let entry = inner.keys.entry(key_id.clone()).or_default();
            changed |= refresh_key_day(entry, &today);
        }
        if changed {
            state.save(&inner);
        }
        let out = f(&mut inner, &key_id, now, &state);
        if let Some(e) = inner.keys.get(&key_id) {
            self.used_today = e.used;
            self.day = e.day.clone();
        }
        out
    }

    /// Garante que o estado compartilhado esteja no dia atual (virada zera contador/janela).
    fn refresh_day(&mut self) {
        let now = self.now();
        let today = day_string(now);
        let state = Arc::clone(&self.state);
        let key_id = self.key_id.clone();
        let mut inner = state.lock();
        let mut changed = refresh_store_day(&mut inner, &today);
        claim_legacy(&mut inner, &key_id);
        {
            let entry = inner.keys.entry(key_id.clone()).or_default();
            changed |= refresh_key_day(entry, &today);
        }
        if changed {
            state.save(&inner);
        }
        self.used_today = inner.keys.get(&key_id).map(|e| e.used).unwrap_or(0);
        self.day = inner
            .keys
            .get(&key_id)
            .map(|e| e.day.clone())
            .unwrap_or_default();
    }

    /// Requisicoes ainda disponiveis hoje para ESTA chave (0 = orcamento esgotado ou dia bloqueado).
    pub fn remaining_today(&mut self) -> u32 {
        self.refresh_day();
        let state = Arc::clone(&self.state);
        let key_id = self.key_id.clone();
        let inner = state.lock();
        if inner.blocked {
            return 0;
        }
        let used = inner.keys.get(&key_id).map(|e| e.used).unwrap_or(0);
        self.daily_budget.saturating_sub(used)
    }

    /// Ha cota (janela de 4/min + orcamento diario + cooldown de 429) para consumir agora?
    pub fn can_consume(&mut self) -> bool {
        let rpm = self.rpm;
        let budget = self.daily_budget;
        self.with_state(|inner, key_id, now, _state| {
            let blocked = inner.blocked;
            let entry = inner.keys.entry(key_id.to_string()).or_default();
            prune_timestamps(&mut entry.recent, now);
            if blocked {
                return false;
            }
            entry.used < budget
                && (entry.recent.len() as u32) < rpm
                && entry.cooldown_until <= now
                && entry.auth_invalid_until <= now
        })
    }

    /// Ha espaco na janela de rate limit (4/min) desta chave agora?
    pub fn can_use_window(&mut self) -> bool {
        let rpm = self.rpm;
        self.with_state(|inner, key_id, now, _state| {
            let blocked = inner.blocked;
            let entry = inner.keys.entry(key_id.to_string()).or_default();
            prune_timestamps(&mut entry.recent, now);
            !blocked && (entry.recent.len() as u32) < rpm
        })
    }

    /// Consome 1 requisicao (contador diario + janela RPM) e persiste.
    pub fn consume(&mut self) {
        self.with_state(|inner, key_id, now, state| {
            if inner.blocked {
                // Dia bloqueado por arquivo ilegivel: nao consome cota (nada e enviado).
                return;
            }
            {
                let entry = inner.keys.entry(key_id.to_string()).or_default();
                entry.recent.push_back(now);
                entry.used += 1;
            }
            state.save(inner);
        });
    }

    /// Registra a requisicao apenas na janela de rate limit (sem gastar o orcamento diario).
    /// Usado pelo teste manual de chaves.
    pub fn consume_window_only(&mut self) {
        self.with_state(|inner, key_id, now, state| {
            if inner.blocked {
                return;
            }
            {
                let entry = inner.keys.entry(key_id.to_string()).or_default();
                entry.recent.push_back(now);
            }
            state.save(inner);
        });
    }

    /// Registra o `Retry-After` de um 429 no estado da chave: nenhuma requisicao antes do prazo.
    pub fn note_retry_after(&mut self, seconds: u64) {
        self.with_state(|inner, key_id, now, state| {
            let until = now.saturating_add(seconds);
            let changed = {
                let entry = inner.keys.entry(key_id.to_string()).or_default();
                if until > entry.cooldown_until {
                    entry.cooldown_until = until;
                    true
                } else {
                    false
                }
            };
            if changed {
                state.save(inner);
            }
        });
    }

    /// Marca a chave como invalida (401/403) por `seconds` (padrao: 24h).
    pub fn note_auth_invalid(&mut self, seconds: u64) {
        self.with_state(|inner, key_id, now, state| {
            let until = now.saturating_add(seconds);
            let changed = {
                let entry = inner.keys.entry(key_id.to_string()).or_default();
                if until > entry.auth_invalid_until {
                    entry.auth_invalid_until = until;
                    true
                } else {
                    false
                }
            };
            if changed {
                state.save(inner);
            }
        });
    }

    /// Limpa a marca de chave invalida (usado depois de um "Testar" manual bem-sucedido).
    pub fn clear_auth_invalid(&mut self) {
        self.with_state(|inner, key_id, _now, state| {
            let changed = {
                let entry = inner.keys.entry(key_id.to_string()).or_default();
                if entry.auth_invalid_until > 0 {
                    entry.auth_invalid_until = 0;
                    true
                } else {
                    false
                }
            };
            if changed {
                state.save(inner);
            }
        });
    }

    /// Segundos restantes de bloqueio (`Retry-After`). 0 se pode enviar agora.
    pub fn cooldown_remaining(&self) -> u64 {
        let now = self.now();
        let state = Arc::clone(&self.state);
        let inner = state.lock();
        inner
            .keys
            .get(&self.key_id)
            .map(|e| e.cooldown_until.saturating_sub(now))
            .unwrap_or(0)
    }

    /// Segundos restantes de bloqueio por 401/403. 0 se a chave pode ser usada.
    pub fn auth_invalid_remaining(&self) -> u64 {
        let now = self.now();
        let state = Arc::clone(&self.state);
        let inner = state.lock();
        inner
            .keys
            .get(&self.key_id)
            .map(|e| e.auth_invalid_until.saturating_sub(now))
            .unwrap_or(0)
    }

    /// Espera ate haver slot de rate limit (respeitando cancelamento). Retorna false se cancelado
    /// ou se nao ha cota agora (orcamento esgotado, dia bloqueado ou cooldown de 429 longo).
    pub fn wait_slot(&mut self, task: Option<&TaskCtx>) -> bool {
        let rpm = self.rpm;
        let budget = self.daily_budget;
        loop {
            let (ok, sem_cota) = self.with_state(|inner, key_id, now, _state| {
                let blocked = inner.blocked;
                let entry = inner.keys.entry(key_id.to_string()).or_default();
                prune_timestamps(&mut entry.recent, now);
                if blocked || entry.used >= budget {
                    // Sem cota: orcamento diario esgotado ou arquivo de uso bloqueado.
                    return (false, true);
                }
                let cooldown = entry.cooldown_until.saturating_sub(now);
                if cooldown > 0 {
                    // 429 do servidor: respeitamos o Retry-After, mas nao travamos o scan.
                    return (false, cooldown > MAX_COOLDOWN_WAIT_SECS);
                }
                ((entry.recent.len() as u32) < rpm, false)
            });
            if ok {
                return true;
            }
            if sem_cota {
                return false;
            }
            if let Some(t) = task {
                if t.cancelled() {
                    return false;
                }
            }
            std::thread::sleep(Duration::from_millis(500));
        }
    }

    /// Segundos ate o proximo slot livre desta chave.
    ///
    /// `Some(0)` = pode consumir agora. `Some(n)` = a janela de 4/min libera em
    /// `n` segundos. `None` = **nao vale esperar** (orcamento do dia esgotado,
    /// chave marcada como invalida, cooldown de 429 longo ou arquivo bloqueado).
    pub fn next_slot_secs(&mut self) -> Option<u64> {
        let rpm = self.rpm;
        let budget = self.daily_budget;
        let now = self.now();
        let state = Arc::clone(&self.state);
        let key_id = self.key_id.clone();
        let inner = state.lock();
        if inner.blocked {
            return None;
        }
        let entry = inner.keys.get(&key_id)?;
        if entry.used >= budget {
            return None;
        }
        if entry.auth_invalid_until > now {
            return None;
        }
        let cd = entry.cooldown_until.saturating_sub(now);
        if cd > MAX_COOLDOWN_WAIT_SECS {
            return None;
        }
        let mut recent: Vec<u64> = entry.recent.iter().copied().collect();
        recent.sort_unstable();
        if (recent.len() as u32) < rpm {
            // Ja cabe na janela (o cooldown, se houver, e curto e cabe na espera).
            return Some(cd);
        }
        // A janela libera quando o request mais antigo sai dela.
        let oldest = recent.first().copied().unwrap_or(now);
        let frees = oldest.saturating_add(RPM_WINDOW_SECS).saturating_sub(now);
        Some(frees.max(cd))
    }
}

fn open_db(db_path: &Path) -> Result<Connection, VTError> {
    if let Some(parent) = db_path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let conn = Connection::open(db_path).map_err(|e| VTError::Network(format!("sqlite: {e}")))?;
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS vt_cache (
            sha256 TEXT PRIMARY KEY, status TEXT, malicious INTEGER, suspicious INTEGER, undetected INTEGER,
            harmless INTEGER, engines INTEGER, raw_json TEXT, fetched_at TEXT
        );
        CREATE TABLE IF NOT EXISTS vt_url_cache (
            url_id TEXT PRIMARY KEY, status TEXT, malicious INTEGER, suspicious INTEGER, undetected INTEGER,
            harmless INTEGER, engines INTEGER, raw_json TEXT, fetched_at TEXT, url TEXT
        );",
    ).map_err(|e| VTError::Network(format!("sqlite schema: {e}")))?;
    Ok(conn)
}

fn cache_get(conn: &Connection, table: &str, key_col: &str, id: &str) -> Option<VTResult> {
    let sql = format!("SELECT status, malicious, suspicious, undetected, harmless, engines, raw_json, fetched_at FROM {table} WHERE {key_col} = ?1");
    let row: Option<(String, i64, i64, i64, i64, i64, String, String)> = conn
        .query_row(&sql, params![id], |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
                r.get(6)?,
                r.get(7)?,
            ))
        })
        .optional()
        .ok()
        .flatten();
    let (status, malicious, suspicious, undetected, harmless, engines, raw_json, fetched_at) = row?;
    let fetched = DateTime::parse_from_rfc3339(&fetched_at)
        .ok()?
        .with_timezone(&Utc);
    let age = Utc::now().signed_duration_since(fetched);
    let ttl = if status == "nao_encontrado" || status == "enviado" {
        ChronoDuration::hours(24)
    } else {
        ChronoDuration::days(7)
    };
    if age > ttl {
        return None;
    }
    Some(VTResult {
        id: id.to_string(),
        status,
        malicious,
        suspicious,
        undetected,
        harmless,
        engines,
        fetched_at,
        raw: serde_json::from_str(&raw_json).unwrap_or(Value::Null),
        from_cache: true,
    })
}

/// Grava no cache usando `key` como chave primaria (sha256 ou url_id), **independente** de `r.id`.
///
/// Antes o upload gravava com `r.id` (analysis id da VT) e o `lookup_hash(sha)` nunca encontrava
/// o registro; agora a PK e sempre o sha256 consultado.
fn cache_put(conn: &Connection, table: &str, key: &str, r: &VTResult, extra_url: Option<&str>) {
    let raw = serde_json::to_string(&r.raw).unwrap_or_else(|_| "null".into());
    if table == "vt_url_cache" {
        let _ = conn.execute(
            "INSERT INTO vt_url_cache (url_id, status, malicious, suspicious, undetected, harmless, engines, raw_json, fetched_at, url) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)
             ON CONFLICT(url_id) DO UPDATE SET status=?2, malicious=?3, suspicious=?4, undetected=?5, harmless=?6, engines=?7, raw_json=?8, fetched_at=?9, url=?10",
            params![key, r.status, r.malicious, r.suspicious, r.undetected, r.harmless, r.engines, raw, r.fetched_at, extra_url.unwrap_or("")],
        );
    } else {
        let _ = conn.execute(
            "INSERT INTO vt_cache (sha256, status, malicious, suspicious, undetected, harmless, engines, raw_json, fetched_at) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)
             ON CONFLICT(sha256) DO UPDATE SET status=?2, malicious=?3, suspicious=?4, undetected=?5, harmless=?6, engines=?7, raw_json=?8, fetched_at=?9",
            params![key, r.status, r.malicious, r.suspicious, r.undetected, r.harmless, r.engines, raw, r.fetched_at],
        );
    }
}

/// SHA-256 do arquivo em streaming (revalida o arquivo antes de enviar).
fn sha256_of_file(path: &Path) -> Result<String, VTError> {
    let mut f = std::fs::File::open(path)
        .map_err(|e| VTError::Network(format!("{}: {e}", path.display())))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 1024 * 1024];
    loop {
        let n = f
            .read(&mut buf)
            .map_err(|e| VTError::Network(e.to_string()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

/// Segundos do header `Retry-After` (delta-seconds). Datas HTTP sao ignoradas.
fn retry_after_secs(resp: &ureq::Response) -> Option<u64> {
    resp.header("retry-after")
        .and_then(|v| v.trim().parse::<u64>().ok())
}

fn build_agent() -> ureq::Agent {
    ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(20))
        .build()
}

// ------------------------- Pool de chaves -------------------------

/// Uma chave do VirusTotal dentro do pool.
#[derive(Clone)]
pub struct KeySlot {
    /// Id estavel da chave (usado como chave do estado de cota).
    pub id: String,
    /// Rotulo mostrado na interface (nunca o segredo).
    pub label: String,
    /// Segredo da chave (nunca aparece em log/relatorio).
    pub secret: String,
    /// Limitador (cota) desta chave.
    pub limiter: RateLimiter,
}

/// Pool de chaves com fallback automatico.
#[derive(Clone)]
pub struct KeyPool {
    pub slots: Vec<KeySlot>,
    /// Indice da ultima chave que respondeu bem (preferida na proxima chamada).
    last_good: Arc<Mutex<usize>>,
}

/// Resultado do teste de uma chave.
#[derive(Debug, Clone)]
pub struct KeyCheck {
    pub id: String,
    pub label: String,
    /// ok | invalida | sem_chave | erro
    pub status: String,
    pub detail: String,
    pub ok: bool,
}

impl KeyPool {
    pub fn new(slots: Vec<KeySlot>) -> Self {
        Self {
            slots,
            last_good: Arc::new(Mutex::new(0)),
        }
    }

    /// Monta o pool com as chaves **habilitadas** da configuracao (as sem valor sao ignoradas).
    pub fn from_config(
        cfg: &crate::core::config::Config,
        usage_path: PathBuf,
    ) -> Result<Self, String> {
        let budget = cfg.get_i64("vt_daily_budget").max(0) as u32;
        let mut slots = Vec::new();
        for meta in cfg.vt_keys() {
            if !meta.enabled {
                continue;
            }
            let secret = cfg.vt_key_secret(&meta.id);
            if secret.trim().is_empty() {
                continue;
            }
            let limiter = RateLimiter::for_key(VT_RPM, budget, usage_path.clone(), &meta.id);
            slots.push(KeySlot {
                id: meta.id.clone(),
                label: meta.label.clone(),
                secret,
                limiter,
            });
        }
        if slots.is_empty() {
            return Err("Nenhuma chave do VirusTotal habilitada.".into());
        }
        Ok(Self::new(slots))
    }

    pub fn len(&self) -> usize {
        self.slots.len()
    }

    pub fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }

    pub fn slot(&self, id: &str) -> Option<&KeySlot> {
        self.slots.iter().find(|s| s.id == id)
    }

    /// Ordem de tentativa: a ultima que funcionou primeiro, depois round-robin.
    fn candidate_order(&self) -> Vec<usize> {
        let n = self.slots.len();
        if n == 0 {
            return Vec::new();
        }
        let start = {
            let g = self.last_good.lock().unwrap_or_else(|e| e.into_inner());
            if *g >= n {
                0
            } else {
                *g
            }
        };
        (0..n).map(|i| (start + i) % n).collect()
    }

    /// Chave que libera o proximo slot (e em quantos segundos).
    ///
    /// `None` = nenhuma chave tem cota para esperar (orcamento esgotado, chave
    /// invalida, cooldown longo): nesse caso o scan nao pode continuar.
    pub fn earliest_slot(&self) -> Option<(usize, u64)> {
        let mut best: Option<(usize, u64)> = None;
        for (i, s) in self.slots.iter().enumerate() {
            let mut lim = s.limiter.clone();
            let Some(secs) = lim.next_slot_secs() else {
                continue;
            };
            if best.map(|(_, b)| secs < b).unwrap_or(true) {
                best = Some((i, secs));
            }
        }
        best
    }

    fn mark_good(&self, idx: usize) {
        let mut g = self.last_good.lock().unwrap_or_else(|e| e.into_inner());
        // Rodizio: a proxima chamada comeca pela chave seguinte, para que as
        // janelas de 4/min de cada chave sejam usadas por igual (o throughput
        // multiplica pelo numero de chaves).
        let n = self.slots.len();
        *g = if n == 0 { 0 } else { (idx + 1) % n };
    }

    /// Testa cada chave uma vez em `/users/current`.
    ///
    /// `persist = true` grava a marcacao de chave invalida (e limpa a marca quando o
    /// teste passa) — usado pelo "Testar" manual da interface.
    pub fn verify_all(&self, base_url: &str) -> Vec<KeyCheck> {
        let agent = build_agent();
        self.slots
            .iter()
            .map(|s| verify_slot(&agent, base_url, s, true))
            .collect()
    }

    /// Igual a `verify_all`, mas sem alterar o estado persistido (checagem automatica).
    pub fn probe_all(&self, base_url: &str) -> Vec<KeyCheck> {
        let agent = build_agent();
        self.slots
            .iter()
            .map(|s| verify_slot(&agent, base_url, s, false))
            .collect()
    }
}

/// Testa uma chave em `/users/current` (sem imprimir/mascarar o segredo).
fn verify_slot(agent: &ureq::Agent, base_url: &str, slot: &KeySlot, persist: bool) -> KeyCheck {
    let secret = slot.secret.trim();
    if secret.is_empty() {
        return KeyCheck {
            id: slot.id.clone(),
            label: slot.label.clone(),
            status: "sem_chave".into(),
            detail: "Nenhum valor configurado.".into(),
            ok: false,
        };
    }
    let url = format!("{}/users/current", base_url.trim_end_matches('/'));
    let mut lim = slot.limiter.clone();
    match agent.get(&url).set("x-apikey", secret).call() {
        Ok(_) => {
            if persist {
                // "Testar" manual bem-sucedido: a chave volta a ser usada.
                lim.clear_auth_invalid();
                lim.consume_window_only();
            }
            KeyCheck {
                id: slot.id.clone(),
                label: slot.label.clone(),
                status: "ok".into(),
                detail: "Chave válida.".into(),
                ok: true,
            }
        }
        Err(ureq::Error::Status(code, _)) if code == 401 || code == 403 => {
            if persist {
                lim.note_auth_invalid(AUTH_INVALID_SECS);
            }
            KeyCheck {
                id: slot.id.clone(),
                label: slot.label.clone(),
                status: "invalida".into(),
                detail: format!("Rejeitada pelo VirusTotal (HTTP {code})."),
                ok: false,
            }
        }
        Err(ureq::Error::Status(429, _)) => KeyCheck {
            id: slot.id.clone(),
            label: slot.label.clone(),
            status: "erro".into(),
            detail: "Limite de requisições do VirusTotal (HTTP 429).".into(),
            ok: false,
        },
        Err(ureq::Error::Status(code, _)) => KeyCheck {
            id: slot.id.clone(),
            label: slot.label.clone(),
            status: "erro".into(),
            detail: format!("HTTP {code}"),
            ok: false,
        },
        Err(e) => KeyCheck {
            id: slot.id.clone(),
            label: slot.label.clone(),
            status: "erro".into(),
            detail: e.to_string(),
            ok: false,
        },
    }
}

// ------------------------- Cliente -------------------------

/// Motivo de falha de uma chave (permite tentar a proxima chave do pool).
enum KeyFailure {
    /// 401/403: chave invalida (marcar e pular).
    Auth(u16),
    /// 429: limite do servidor (registrar Retry-After).
    RateLimited(Option<u64>),
    /// Erro de rede/5xx (nao invalida a chave).
    Network(String),
    /// Resposta invalida.
    Parse(String),
}

/// Motivo pelo qual a chave nao pode ser usada agora (cota local).
enum AcquireFail {
    /// Orcamento diario da chave esgotado.
    Quota,
    /// Janela de 4/min cheia.
    Busy,
    /// Cooldown de 429 ativo.
    Cooldown(u64),
    /// Chave marcada como invalida (401/403).
    AuthInvalid(u64),
}

pub struct VTClient {
    /// Primeira chave habilitada (compatibilidade com o codigo antigo).
    pub api_key: String,
    /// Limitador da primeira chave (compatibilidade).
    pub limiter: RateLimiter,
    pub db_path: PathBuf,
    pub base_url: String,
    agent: ureq::Agent,
    /// Pool com todas as chaves (fallback automatico).
    pool: KeyPool,
}

impl VTClient {
    /// Cliente de uma unica chave (compatibilidade com os testes e o codigo antigo).
    pub fn new(api_key: impl Into<String>, limiter: RateLimiter, db_path: PathBuf) -> Self {
        let api_key = api_key.into();
        let slot = KeySlot {
            id: "default".into(),
            label: "Chave 1".into(),
            secret: api_key.clone(),
            limiter: limiter.clone(),
        };
        let pool = KeyPool::new(vec![slot]);
        Self {
            api_key,
            limiter,
            db_path,
            base_url: VT_API_BASE.into(),
            agent: build_agent(),
            pool,
        }
    }

    /// Cliente com todas as chaves habilitadas da configuracao.
    /// Erro claro quando nao ha nenhuma chave habilitada.
    pub fn from_config(
        cfg: &crate::core::config::Config,
        db_path: PathBuf,
    ) -> Result<Self, String> {
        let pool = KeyPool::from_config(cfg, crate::core::paths::vt_usage_path())?;
        Ok(Self::from_pool(pool, db_path))
    }

    /// Cliente a partir de um pool ja montado.
    pub fn from_pool(pool: KeyPool, db_path: PathBuf) -> Self {
        let api_key = pool
            .slots
            .first()
            .map(|s| s.secret.clone())
            .unwrap_or_default();
        let limiter = pool
            .slots
            .first()
            .map(|s| s.limiter.clone())
            .unwrap_or_else(|| RateLimiter::new(VT_RPM, 0, PathBuf::from("vt_usage.json")));
        Self {
            api_key,
            limiter,
            db_path,
            base_url: VT_API_BASE.into(),
            agent: build_agent(),
            pool,
        }
    }

    pub fn with_base_url(mut self, base: impl Into<String>) -> Self {
        self.base_url = base.into().trim_end_matches('/').to_string();
        self
    }

    /// Pool de chaves deste cliente.
    pub fn pool(&self) -> &KeyPool {
        &self.pool
    }

    /// Quantas chaves este cliente pode usar.
    pub fn keys_count(&self) -> usize {
        self.pool.len()
    }

    /// Alguma chave ainda tem cota hoje?
    pub fn any_quota_left(&self) -> bool {
        self.pool
            .slots
            .iter()
            .any(|s| s.limiter.clone().remaining_today() > 0)
    }

    /// Testa todas as chaves do pool (uma chamada `/users/current` por chave).
    pub fn verify_all(&self) -> Vec<KeyCheck> {
        self.pool.verify_all(&self.base_url)
    }

    /// Garante cota local da chave (orcamento do dia, janela de 4/min, cooldown) e
    /// consome 1 requisicao do orcamento **dela**.
    fn acquire(&self, slot: &KeySlot, task: Option<&TaskCtx>) -> Result<(), AcquireFail> {
        let mut lim = slot.limiter.clone();
        let auth = lim.auth_invalid_remaining();
        if auth > 0 {
            return Err(AcquireFail::AuthInvalid(auth));
        }
        if lim.remaining_today() == 0 {
            return Err(AcquireFail::Quota);
        }
        let cd = lim.cooldown_remaining();
        if cd > 0 {
            // Cooldown do servidor: so espera se for a unica chave e o prazo for curto.
            if self.pool.len() == 1 && cd <= MAX_COOLDOWN_WAIT_SECS {
                if !lim.wait_slot(task) {
                    return Err(AcquireFail::Cooldown(lim.cooldown_remaining().max(1)));
                }
            } else {
                return Err(AcquireFail::Cooldown(cd));
            }
        } else if !lim.can_consume() {
            // Janela de 4/min cheia (o orcamento do dia ja foi conferido acima).
            if self.pool.len() == 1 {
                if !lim.wait_slot(task) {
                    return Err(AcquireFail::Quota);
                }
            } else {
                return Err(AcquireFail::Busy);
            }
        }
        lim.consume();
        Ok(())
    }

    /// Executa a operacao com uma chave do pool: em caso de falha recuperavel
    /// (401/403, 429, cota local, rede/5xx) tenta a **proxima** chave, uma vez cada.
    ///
    /// Se todas falharem, devolve o erro tipado com a mensagem "todas as N chaves...".
    ///
    /// Quando a unica falha de todas as chaves foi a janela de 4/min cheia
    /// (`AcquireFail::Busy`) — isto e, ainda existe cota — o metodo **espera**
    /// de forma cancelavel pelo proximo slot livre e tenta de novo. Sem isso,
    /// varias chaves nao multiplicariam a taxa: o scan pararia depois de
    /// 4 x N consultas.
    fn with_key<T>(
        &self,
        op: &mut dyn FnMut(&KeySlot) -> Result<T, KeyFailure>,
        task: Option<&TaskCtx>,
        on_wait: &mut dyn FnMut(&str),
    ) -> Result<T, VTError> {
        let mut waits = 0;
        loop {
            let (res, only_busy) = self.with_key_once(op, task);
            match res {
                Ok(v) => return Ok(v),
                Err(err) => {
                    if !only_busy || waits >= 3 {
                        return Err(err);
                    }
                    waits += 1;
                    // Espera cancelavel pelo proximo slot livre.
                    if !self.wait_for_any_slot(task, on_wait) {
                        return Err(err);
                    }
                }
            }
        }
    }

    /// Espera (em fatias de 1 s, checando o cancelamento) ate alguma chave do
    /// pool liberar um slot. Retorna false se foi cancelado ou se ninguem tem
    /// cota para esperar.
    fn wait_for_any_slot(&self, task: Option<&TaskCtx>, on_wait: &mut dyn FnMut(&str)) -> bool {
        // Teto de espera: a janela de 4/min libera em 60 s; 5 min cobrem folga.
        let deadline = std::time::Instant::now() + Duration::from_secs(300);
        let total = self.pool.len();
        loop {
            if let Some(t) = task {
                if t.cancelled() {
                    return false;
                }
            }
            let Some((_idx, secs)) = self.pool.earliest_slot() else {
                // Nenhuma chave tem cota para esperar (orcamento/cooldown/auth).
                return false;
            };
            if secs == 0 {
                // Ja ha slot livre: tenta agora.
                return true;
            }
            on_wait(&format!(
                "aguardando cota das chaves ({total} chave(s) × {VT_RPM}/min)…"
            ));
            let mut restante = secs.max(1);
            while restante > 0 {
                if let Some(t) = task {
                    if t.cancelled() {
                        return false;
                    }
                }
                std::thread::sleep(Duration::from_secs(1));
                restante -= 1;
                if std::time::Instant::now() >= deadline {
                    return false;
                }
            }
            // Volta ao inicio: recalcula quanto falta (a janela pode ter
            // recebido outra requisicao no meio da espera).
        }
    }

    /// Uma passada pelas chaves do pool.
    ///
    /// Devolve `(resultado, so_busy)`: `so_busy` = true quando a unica falha de
    /// todas as chaves foi a janela local de 4/min cheia (existe cota para esperar).
    fn with_key_once<T>(
        &self,
        op: &mut dyn FnMut(&KeySlot) -> Result<T, KeyFailure>,
        task: Option<&TaskCtx>,
    ) -> (Result<T, VTError>, bool) {
        let order = self.pool.candidate_order();
        if order.is_empty() {
            return (Err(VTError::Auth("sem chave configurada".into())), false);
        }
        let total = order.len();
        let mut notes: Vec<String> = Vec::new();
        let mut saw_auth = false;
        let mut saw_rl = false;
        let mut saw_quota = false;
        let mut saw_busy = false;
        let mut net_err: Option<String> = None;
        let mut parse_err: Option<String> = None;

        for &idx in &order {
            let slot = &self.pool.slots[idx];
            if slot.secret.trim().is_empty() {
                saw_auth = true;
                notes.push(format!("{}: sem valor configurado", slot.label));
                continue;
            }
            if let Err(reason) = self.acquire(slot, task) {
                match reason {
                    AcquireFail::Quota => {
                        saw_quota = true;
                        notes.push(format!("{}: cota do dia esgotada", slot.label));
                    }
                    AcquireFail::Busy => {
                        saw_busy = true;
                        notes.push(format!(
                            "{}: janela de {} req/min cheia",
                            slot.label, VT_RPM
                        ));
                    }
                    AcquireFail::Cooldown(cd) => {
                        saw_rl = true;
                        notes.push(format!("{}: em cooldown por {cd}s", slot.label));
                    }
                    AcquireFail::AuthInvalid(cd) => {
                        saw_auth = true;
                        notes.push(format!(
                            "{}: marcada como inválida por mais {cd}s",
                            slot.label
                        ));
                    }
                }
                continue;
            }
            match op(slot) {
                Ok(v) => {
                    self.pool.mark_good(idx);
                    return (Ok(v), false);
                }
                Err(KeyFailure::Auth(code)) => {
                    let mut lim = slot.limiter.clone();
                    lim.note_auth_invalid(AUTH_INVALID_SECS);
                    saw_auth = true;
                    notes.push(format!("{}: rejeitada (HTTP {code})", slot.label));
                }
                Err(KeyFailure::RateLimited(ra)) => {
                    let secs = ra.unwrap_or(DEFAULT_RETRY_AFTER_SECS);
                    let mut lim = slot.limiter.clone();
                    lim.note_retry_after(secs);
                    saw_rl = true;
                    notes.push(format!(
                        "{}: limite do servidor (HTTP 429, Retry-After {secs}s)",
                        slot.label
                    ));
                }
                Err(KeyFailure::Network(m)) => {
                    net_err = Some(m);
                    notes.push(format!("{}: falha de rede", slot.label));
                }
                Err(KeyFailure::Parse(m)) => {
                    parse_err = Some(m);
                    notes.push(format!("{}: resposta inválida", slot.label));
                }
            }
        }

        // Todas as chaves falharam: devolve o erro tipado mais informativo.
        let resumo = if notes.is_empty() {
            "nenhuma chave disponivel".to_string()
        } else {
            notes.join("; ")
        };
        let prefix = format!("todas as {total} chaves falharam");
        let only_busy = saw_busy
            && !saw_quota
            && !saw_rl
            && !saw_auth
            && net_err.is_none()
            && parse_err.is_none();
        let err = if saw_rl {
            VTError::RateLimited(format!("{prefix}: {resumo}"))
        } else if saw_quota {
            VTError::Quota(format!("{prefix}: {resumo}"))
        } else if saw_auth {
            VTError::Auth(format!("{prefix}: {resumo}"))
        } else if saw_busy {
            VTError::RateLimited(format!("{prefix}: {resumo}"))
        } else if let Some(m) = net_err {
            VTError::Network(format!("{prefix}: {m}"))
        } else if let Some(m) = parse_err {
            VTError::Parse(format!("{prefix}: {m}"))
        } else {
            VTError::Network(format!("{prefix}: {resumo}"))
        };
        (Err(err), only_busy)
    }

    /// Consulta hash com cache (7 dias; nao_encontrado 24h) e orcamento.
    /// O cache vem **antes** de qualquer chave/cota.
    pub fn lookup_hash(&self, sha256: &str) -> Result<Option<VTResult>, VTError> {
        self.lookup_hash_with(sha256, None, &mut |_| {})
    }

    /// Igual a [`VTClient::lookup_hash`], mas cancelavel: quando todas as chaves
    /// estao com a janela de 4/min cheia, o scan **espera** o proximo slot livre
    /// em vez de parar. `on_wait` recebe o texto de progresso da espera.
    pub fn lookup_hash_with(
        &self,
        sha256: &str,
        task: Option<&TaskCtx>,
        on_wait: &mut dyn FnMut(&str),
    ) -> Result<Option<VTResult>, VTError> {
        let conn = open_db(&self.db_path)?;
        if let Some(hit) = cache_get(&conn, "vt_cache", "sha256", sha256) {
            return Ok(Some(hit));
        }
        let url = format!("{}/files/{}", self.base_url, sha256);
        let mut op = |slot: &KeySlot| -> Result<Option<VTResult>, KeyFailure> {
            match self.agent.get(&url).set("x-apikey", &slot.secret).call() {
                Ok(resp) => {
                    let body: Value = resp
                        .into_json()
                        .map_err(|e| KeyFailure::Parse(e.to_string()))?;
                    let stats = body["data"]["attributes"]["last_analysis_stats"].clone();
                    Ok(Some(VTResult::from_stats(sha256, &stats, body)))
                }
                Err(ureq::Error::Status(404, _)) => Ok(Some(VTResult {
                    id: sha256.to_string(),
                    status: "nao_encontrado".into(),
                    malicious: 0,
                    suspicious: 0,
                    undetected: 0,
                    harmless: 0,
                    engines: 0,
                    fetched_at: Utc::now().to_rfc3339(),
                    raw: json!({}),
                    from_cache: false,
                })),
                Err(ureq::Error::Status(code, _)) if code == 401 || code == 403 => {
                    Err(KeyFailure::Auth(code))
                }
                Err(ureq::Error::Status(429, resp)) => {
                    Err(KeyFailure::RateLimited(retry_after_secs(&resp)))
                }
                Err(ureq::Error::Status(code, _)) => {
                    Err(KeyFailure::Network(format!("HTTP {code}")))
                }
                Err(e) => Err(KeyFailure::Network(e.to_string())),
            }
        };
        let res = self.with_key(&mut op, task, on_wait)?;
        if let Some(r) = &res {
            cache_put(&conn, "vt_cache", sha256, r, None);
        }
        Ok(res)
    }

    /// Envia arquivo <=32MB (somente com opt-in). Consome 1 req de orcamento da chave usada.
    pub fn upload_file(&self, path: &Path, sha256: &str) -> Result<Option<VTResult>, VTError> {
        let meta = std::fs::metadata(path).map_err(|e| VTError::Network(e.to_string()))?;
        if meta.len() > 32 * 1024 * 1024 {
            return Err(VTError::Network("arquivo maior que 32MB".into()));
        }
        // Revalida o hash antes de enviar: o arquivo pode ter mudado desde a consulta.
        let atual = sha256_of_file(path)?;
        if !atual.eq_ignore_ascii_case(sha256.trim()) {
            return Err(VTError::Changed(format!(
                "{} mudou desde a consulta (sha256 {atual})",
                path.display()
            )));
        }
        let data = std::fs::read(path).map_err(|e| VTError::Network(e.to_string()))?;
        let boundary = format!("----PCSentinel{}", std::process::id());
        let fname = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("arquivo.bin");
        let mut body: Vec<u8> = Vec::new();
        body.extend_from_slice(format!("--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{fname}\"\r\nContent-Type: application/octet-stream\r\n\r\n").as_bytes());
        body.extend_from_slice(&data);
        body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
        let url = format!("{}/files", self.base_url);
        let mut op = |slot: &KeySlot| -> Result<Option<VTResult>, KeyFailure> {
            match self
                .agent
                .post(&url)
                .set("x-apikey", &slot.secret)
                .set(
                    "content-type",
                    &format!("multipart/form-data; boundary={boundary}"),
                )
                .send_bytes(&body)
            {
                Ok(resp) => {
                    let parsed: Value = resp.into_json().unwrap_or(Value::Null);
                    // `id` = sha256 (e a chave do cache); o analysis id da VT fica em raw["data"]["id"].
                    Ok(Some(VTResult {
                        id: sha256.to_string(),
                        status: "enviado".into(),
                        malicious: 0,
                        suspicious: 0,
                        undetected: 0,
                        harmless: 0,
                        engines: 0,
                        fetched_at: Utc::now().to_rfc3339(),
                        raw: parsed,
                        from_cache: false,
                    }))
                }
                Err(ureq::Error::Status(code, _)) if code == 401 || code == 403 => {
                    Err(KeyFailure::Auth(code))
                }
                Err(ureq::Error::Status(429, resp)) => {
                    Err(KeyFailure::RateLimited(retry_after_secs(&resp)))
                }
                Err(ureq::Error::Status(code, _)) => {
                    Err(KeyFailure::Network(format!("HTTP {code}")))
                }
                Err(e) => Err(KeyFailure::Network(e.to_string())),
            }
        };
        let res = self.with_key(&mut op, None, &mut |_| {})?;
        if let Some(r) = &res {
            let conn = open_db(&self.db_path)?;
            // Chave do cache = sha256: o proximo lookup acha o registro "enviado"
            // (e substitui o "nao_encontrado" antigo do mesmo sha).
            cache_put(&conn, "vt_cache", sha256, r, None);
        }
        Ok(res)
    }

    /// Testa a primeira chave (compatibilidade com a interface antiga).
    pub fn verify_key(&self) -> (String, String) {
        let Some(slot) = self.pool.slots.first() else {
            return ("sem_chave".into(), "Nenhuma chave configurada".into());
        };
        let agent = build_agent();
        let c = verify_slot(&agent, &self.base_url, slot, true);
        (c.status, c.detail)
    }

    /// Consulta reputacao de URL (id = base64url sem padding), com cache e orcamento.
    pub fn url_report(&self, target_url: &str) -> Result<Option<VTResult>, VTError> {
        let id = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(target_url.as_bytes());
        let conn = open_db(&self.db_path)?;
        if let Some(hit) = cache_get(&conn, "vt_url_cache", "url_id", &id) {
            return Ok(Some(hit));
        }
        let url = format!("{}/urls/{}", self.base_url, id);
        let mut op = |slot: &KeySlot| -> Result<Option<VTResult>, KeyFailure> {
            match self.agent.get(&url).set("x-apikey", &slot.secret).call() {
                Ok(resp) => {
                    let body: Value = resp
                        .into_json()
                        .map_err(|e| KeyFailure::Parse(e.to_string()))?;
                    let stats = body["data"]["attributes"]["last_analysis_stats"].clone();
                    Ok(Some(VTResult::from_stats(&id, &stats, body)))
                }
                Err(ureq::Error::Status(404, _)) => Ok(Some(VTResult {
                    id: id.clone(),
                    status: "nao_encontrado".into(),
                    malicious: 0,
                    suspicious: 0,
                    undetected: 0,
                    harmless: 0,
                    engines: 0,
                    fetched_at: Utc::now().to_rfc3339(),
                    raw: json!({}),
                    from_cache: false,
                })),
                Err(ureq::Error::Status(code, _)) if code == 401 || code == 403 => {
                    Err(KeyFailure::Auth(code))
                }
                Err(ureq::Error::Status(429, resp)) => {
                    Err(KeyFailure::RateLimited(retry_after_secs(&resp)))
                }
                Err(ureq::Error::Status(code, _)) => {
                    Err(KeyFailure::Network(format!("HTTP {code}")))
                }
                Err(e) => Err(KeyFailure::Network(e.to_string())),
            }
        };
        let res = self.with_key(&mut op, None, &mut |_| {})?;
        if let Some(r) = &res {
            cache_put(&conn, "vt_url_cache", &id, r, Some(target_url));
        }
        Ok(res)
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct VTQueueReport {
    pub checked: usize,
    pub cached: usize,
    pub unknown: usize,
    pub pending_quota: usize,
    pub uploaded: usize,
    pub errors: Vec<String>,
    pub results: Vec<VTResult>,
}

/// Consulta uma fila de hashes respeitando teto do scan e orcamento (para com `pending_quota`).
///
/// Quando todas as chaves estao com a janela de 4/min cheia mas ainda existe cota,
/// o scan **espera** o proximo slot livre (de forma cancelavel) e continua — assim
/// varias chaves multiplicam de verdade a taxa de consultas.
pub fn scan_hashes(
    client: &VTClient,
    items: &[(String, Option<PathBuf>)],
    scan_cap: usize,
    allow_upload: bool,
    task: Option<&TaskCtx>,
    progress: &mut dyn FnMut(usize, usize, &str),
) -> VTQueueReport {
    let mut rep = VTQueueReport::default();
    let total = items.len().min(scan_cap);
    for (idx, (sha, path)) in items.iter().take(scan_cap).enumerate() {
        if task.map(|t| t.cancelled()).unwrap_or(false) {
            rep.pending_quota += total.saturating_sub(idx);
            break;
        }
        progress(idx + 1, total, &format!("VirusTotal {}/{}", idx + 1, total));
        // Texto de progresso durante a espera por cota (chaves com a janela cheia).
        let mut aguardando: Option<String> = None;
        let mut on_wait = |msg: &str| {
            aguardando = Some(msg.to_string());
        };
        let lookup = client.lookup_hash_with(sha, task, &mut on_wait);
        if let Some(msg) = aguardando {
            progress(idx + 1, total, &msg);
        }
        match lookup {
            Ok(Some(r)) => {
                let desconhecido = r.status == "nao_encontrado";
                // Envia mesmo quando o "nao_encontrado" veio do cache: senao o registro antigo
                // (24h) impediria o reenvio/consulta do arquivo.
                if desconhecido && allow_upload {
                    if let Some(p) = path {
                        if client.any_quota_left() {
                            match client.upload_file(p, sha) {
                                Ok(Some(up)) => {
                                    rep.uploaded += 1;
                                    let mut up = up;
                                    up.from_cache = false;
                                    rep.results.push(up);
                                    continue;
                                }
                                Ok(None) => {}
                                Err(VTError::Quota(msg)) => {
                                    rep.errors.push(msg);
                                    rep.pending_quota += total.saturating_sub(idx);
                                    break;
                                }
                                Err(VTError::Changed(msg)) => {
                                    // Arquivo mudou: erro claro, sem parar o scan inteiro.
                                    rep.errors.push(msg);
                                }
                                Err(e) => rep.errors.push(e.to_string()),
                            }
                        } else {
                            rep.pending_quota += total.saturating_sub(idx);
                            break;
                        }
                    }
                }
                if r.from_cache {
                    rep.cached += 1;
                }
                if desconhecido {
                    rep.unknown += 1;
                } else {
                    rep.checked += 1;
                }
                rep.results.push(r);
            }
            Ok(None) => {}
            Err(VTError::Quota(msg)) => {
                rep.errors.push(msg);
                rep.pending_quota += total.saturating_sub(idx);
                break;
            }
            Err(VTError::Auth(e)) => {
                rep.errors.push(format!("chave invalida: {e}"));
                rep.pending_quota += total.saturating_sub(idx);
                break;
            }
            Err(VTError::RateLimited(e)) => {
                // 429 = sem cota agora: registra o erro e para o loop (nao martela o servidor).
                rep.errors.push(format!("rate limit: {e}"));
                rep.pending_quota += total.saturating_sub(idx);
                break;
            }
            Err(e) => {
                rep.errors.push(e.to_string());
                rep.pending_quota += total.saturating_sub(idx);
                break;
            }
        }
    }
    rep
}

/// Existe ao menos uma chave do VirusTotal habilitada e com valor?
pub fn has_vt_key(cfg: &crate::core::config::Config) -> bool {
    !cfg.vt_any_key_secret().trim().is_empty()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
    use std::sync::Arc;
    use std::time::Instant;

    fn tmp(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("pcs-vt-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    struct MockResponse {
        code: u16,
        body: String,
        headers: Vec<(String, String)>,
    }

    /// Servidor HTTP de mentira: responde na ordem das respostas enfileiradas.
    fn mock_server_full(
        responses: Vec<MockResponse>,
    ) -> (String, Arc<AtomicU64>, std::thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicU64::new(0));
        let hits2 = hits.clone();
        let handle = std::thread::spawn(move || {
            listener.set_nonblocking(true).ok();
            let deadline = Instant::now() + Duration::from_secs(10);
            for resp in responses {
                // Espera a conexao (com deadline para nao travar o teste).
                let mut stream = None;
                while stream.is_none() {
                    match listener.accept() {
                        Ok((s, _)) => {
                            s.set_nonblocking(false).ok();
                            stream = Some(s);
                        }
                        Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            if Instant::now() > deadline {
                                break;
                            }
                            std::thread::sleep(Duration::from_millis(10));
                        }
                        Err(_) => break,
                    }
                }
                let Some(mut stream) = stream else {
                    break;
                };
                let mut buf = [0u8; 4096];
                let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
                let _ = stream.read(&mut buf);
                hits2.fetch_add(1, Ordering::SeqCst);
                write_mock(&mut stream, &resp);
            }
        });
        (format!("http://{}", addr), hits, handle)
    }

    fn write_mock(stream: &mut std::net::TcpStream, resp: &MockResponse) {
        let code = resp.code;
        let reason = match code {
            200 => "OK",
            401 => "Unauthorized",
            403 => "Forbidden",
            404 => "Not Found",
            429 => "Too Many Requests",
            _ => "Error",
        };
        let mut extra = String::new();
        for (k, v) in &resp.headers {
            extra.push_str(&format!("{k}: {v}\r\n"));
        }
        let out = format!("HTTP/1.1 {code} {reason}\r\nContent-Type: application/json\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{}", resp.body.len(), resp.body);
        let _ = stream.write_all(out.as_bytes());
        let _ = stream.flush();
    }

    fn mock_server(
        responses: Vec<(u16, String)>,
    ) -> (String, Arc<AtomicU64>, std::thread::JoinHandle<()>) {
        mock_server_full(
            responses
                .into_iter()
                .map(|(code, body)| MockResponse {
                    code,
                    body,
                    headers: Vec::new(),
                })
                .collect(),
        )
    }

    /// Extrai um header do pedido HTTP recebido.
    fn header_of(req: &str, name: &str) -> String {
        for line in req.lines() {
            if let Some((k, v)) = line.split_once(':') {
                if k.trim().eq_ignore_ascii_case(name) {
                    return v.trim().to_string();
                }
            }
        }
        String::new()
    }

    /// Servidor HTTP de mentira que registra a chave (`x-apikey`) usada em cada pedido.
    fn mock_server_recording(
        responses: Vec<MockResponse>,
    ) -> (String, Arc<Mutex<Vec<String>>>, std::thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let seen2 = seen.clone();
        let handle = std::thread::spawn(move || {
            listener.set_nonblocking(true).ok();
            let deadline = Instant::now() + Duration::from_secs(10);
            for resp in responses {
                let mut stream = None;
                while stream.is_none() {
                    match listener.accept() {
                        Ok((s, _)) => {
                            s.set_nonblocking(false).ok();
                            stream = Some(s);
                        }
                        Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            if Instant::now() > deadline {
                                break;
                            }
                            std::thread::sleep(Duration::from_millis(10));
                        }
                        Err(_) => break,
                    }
                }
                let Some(mut stream) = stream else {
                    break;
                };
                let mut buf = [0u8; 4096];
                let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
                let n = stream.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                seen2
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push(header_of(&req, "x-apikey"));
                write_mock(&mut stream, &resp);
            }
        });
        (format!("http://{}", addr), seen, handle)
    }

    /// Pool de teste: (id, label, segredo, orcamento diario).
    fn pool_with(usage: &Path, keys: &[(&str, &str, &str, u32)]) -> KeyPool {
        let slots = keys
            .iter()
            .map(|(id, label, secret, budget)| KeySlot {
                id: (*id).to_string(),
                label: (*label).to_string(),
                secret: (*secret).to_string(),
                limiter: RateLimiter::with_clock_for_key(
                    VT_RPM,
                    *budget,
                    usage.to_path_buf(),
                    id,
                    Box::new(|| 1_700_000_000),
                ),
            })
            .collect();
        KeyPool::new(slots)
    }

    fn usage_keys(path: &Path) -> BTreeMap<String, KeyUsage> {
        let text = std::fs::read_to_string(path).unwrap_or_default();
        match parse_usage(&text) {
            ParsedUsage::V2(f) => f.keys,
            ParsedUsage::V1(v1) => {
                let mut m = BTreeMap::new();
                m.insert(
                    "default".to_string(),
                    KeyUsage {
                        day: v1.day,
                        used: v1.used,
                        recent: v1.recent.into_iter().collect(),
                        cooldown_until: v1.cooldown_until,
                        auth_invalid_until: 0,
                    },
                );
                m
            }
            ParsedUsage::Invalid => BTreeMap::new(),
        }
    }

    #[test]
    fn rate_limiter_4_per_min_and_daily_budget() {
        let dir = tmp("rl");
        let now = Arc::new(AtomicU64::new(1_700_000_000));
        let n2 = now.clone();
        let mut rl = RateLimiter::with_clock(
            4,
            5,
            dir.join("usage.json"),
            Box::new(move || n2.load(Ordering::SeqCst)),
        );
        for _ in 0..4 {
            assert!(rl.can_consume());
            rl.consume();
        }
        assert!(!rl.can_consume(), "5a req no mesmo minuto deve bloquear");
        now.fetch_add(61, Ordering::SeqCst);
        assert!(rl.can_consume());
        rl.consume(); // 5a do dia = orcamento total
        assert_eq!(rl.remaining_today(), 0);
        assert!(!rl.can_consume());
        // persistencia em disco
        let rl2 = RateLimiter::with_clock(
            4,
            5,
            dir.join("usage.json"),
            Box::new({
                let n3 = now.clone();
                move || n3.load(Ordering::SeqCst)
            }),
        );
        assert_eq!(rl2.used_today, 5);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn limiters_distintos_compartilham_estado_do_arquivo() {
        let dir = tmp("shared");
        let usage = dir.join("usage.json");
        let mut a = RateLimiter::with_clock(4, 10, usage.clone(), Box::new(|| 1_700_000_000));
        let mut b = RateLimiter::with_clock(4, 10, usage.clone(), Box::new(|| 1_700_000_000));
        for _ in 0..4 {
            assert!(a.can_consume());
            a.consume();
        }
        // b foi criado antes do consumo, mas enxerga a janela compartilhada
        assert!(
            !b.can_consume(),
            "o 2o limiter precisa respeitar os 4/min ja usados"
        );
        assert_eq!(
            b.remaining_today(),
            6,
            "o contador diario tambem e compartilhado"
        );
        // e vice-versa: um terceiro limiter nao consegue furar o limite
        let mut c = RateLimiter::with_clock(4, 10, usage.clone(), Box::new(|| 1_700_000_000));
        assert!(!c.can_consume());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cota_e_por_chave() {
        let dir = tmp("perkey");
        let usage = dir.join("usage.json");
        let mut a =
            RateLimiter::with_clock_for_key(4, 2, usage.clone(), "k1", Box::new(|| 1_700_000_000));
        let mut b =
            RateLimiter::with_clock_for_key(4, 2, usage.clone(), "k2", Box::new(|| 1_700_000_000));
        a.consume();
        a.consume();
        assert_eq!(a.remaining_today(), 0, "a cota da k1 acabou");
        assert_eq!(b.remaining_today(), 2, "a k2 tem a cota dela");
        assert!(a.can_consume() == false);
        assert!(b.can_consume());
        // as janelas de 4/min tambem sao por chave
        let mut c =
            RateLimiter::with_clock_for_key(4, 2, usage.clone(), "k1", Box::new(|| 1_700_000_000));
        assert!(!c.can_consume(), "a k1 continua com a janela cheia");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn orcamento_diario_esgotado_zera_permitidos() {
        let dir = tmp("budget");
        let usage = dir.join("usage.json");
        let mut rl = RateLimiter::with_clock(4, 2, usage.clone(), Box::new(|| 1_700_000_000));
        assert!(rl.can_consume());
        rl.consume();
        assert!(rl.can_consume());
        rl.consume();
        assert_eq!(
            rl.remaining_today(),
            0,
            "orcamento diario esgotado => 0 permitido"
        );
        assert!(!rl.can_consume());
        // outro limiter no mesmo arquivo continua sem cota
        let mut rl2 = RateLimiter::with_clock(4, 2, usage.clone(), Box::new(|| 1_700_000_000));
        assert_eq!(rl2.remaining_today(), 0);
        assert!(!rl2.can_consume());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn arquivo_de_uso_corrompido_nao_zera_orcamento() {
        let dir = tmp("corrupt");
        let usage = dir.join("usage.json");
        std::fs::write(&usage, "{isto nao e json").unwrap();
        let mut rl = RateLimiter::with_clock(4, 10, usage.clone(), Box::new(|| 1_700_000_000));
        assert_eq!(
            rl.remaining_today(),
            0,
            "arquivo ilegivel nao pode zerar o orcamento do dia"
        );
        assert!(!rl.can_consume());
        // o arquivo corrompido nao pode ser sobrescrito silenciosamente
        let texto = std::fs::read_to_string(&usage).unwrap();
        assert!(
            texto.contains("isto nao e json"),
            "arquivo corrompido deve ser preservado"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn uso_gravado_ateomicamente_e_roundtrip() {
        let dir = tmp("atomic");
        let usage = dir.join("usage.json");
        let mut rl = RateLimiter::with_clock(4, 10, usage.clone(), Box::new(|| 1_700_000_000));
        rl.consume();
        rl.consume();
        // roundtrip: o arquivo gravado e valido e traz dia/contador/janela (schema 2)
        let texto = std::fs::read_to_string(&usage).unwrap();
        let u: UsageFile = serde_json::from_str(&texto).unwrap();
        assert_eq!(u.schema, 2);
        let e = u.keys.get("default").expect("entrada da chave");
        assert_eq!(e.day, day_string(1_700_000_000));
        assert_eq!(e.used, 2);
        assert_eq!(e.recent.len(), 2);
        // nao pode sobrar temporario na pasta
        let sobras: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().to_string())
            .filter(|n| n.contains("tmp"))
            .collect();
        assert!(sobras.is_empty(), "sobrou arquivo temporario: {sobras:?}");
        // leitura por outro limiter do mesmo arquivo
        let mut rl2 = RateLimiter::with_clock(4, 10, usage.clone(), Box::new(|| 1_700_000_000));
        assert_eq!(rl2.used_today, 2);
        assert_eq!(rl2.remaining_today(), 8);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn migra_uso_v1_para_v2_sem_zerar_o_dia() {
        let dir = tmp("usagev1");
        let usage = dir.join("usage.json");
        // Arquivo antigo (schema 1): estado unico da chave unica.
        std::fs::write(
            &usage,
            serde_json::to_string(&UsageFileV1 {
                day: day_string(1_700_000_000),
                used: 3,
                recent: vec![1_700_000_000],
                cooldown_until: 0,
            })
            .unwrap(),
        )
        .unwrap();
        let mut rl =
            RateLimiter::with_clock_for_key(4, 10, usage.clone(), "k1", Box::new(|| 1_700_000_000));
        assert_eq!(rl.used_today, 3, "o estado antigo nao pode ser zerado");
        assert_eq!(rl.remaining_today(), 7);
        rl.consume();
        // o arquivo passa a ser schema 2, com a entrada da chave
        let keys = usage_keys(&usage);
        assert!(keys.contains_key("k1"));
        assert_eq!(keys["k1"].used, 4);
        let texto = std::fs::read_to_string(&usage).unwrap();
        assert!(
            texto.contains("\"schema\":2"),
            "arquivo deve virar schema 2"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn usage_corrompido_bloqueia_todas_as_chaves() {
        let dir = tmp("usagev2corrupt");
        let usage = dir.join("usage.json");
        std::fs::write(&usage, "{quebrado").unwrap();
        let mut a =
            RateLimiter::with_clock_for_key(4, 10, usage.clone(), "k1", Box::new(|| 1_700_000_000));
        let mut b =
            RateLimiter::with_clock_for_key(4, 10, usage.clone(), "k2", Box::new(|| 1_700_000_000));
        assert_eq!(a.remaining_today(), 0);
        assert_eq!(b.remaining_today(), 0);
        assert!(!a.can_consume());
        assert!(!b.can_consume());
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn vt_json(malicious: i64, suspicious: i64) -> String {
        json!({"data":{"attributes":{"last_analysis_stats":{"malicious":malicious,"suspicious":suspicious,"undetected":60,"harmless":10}}}}).to_string()
    }

    #[test]
    fn vt_cache_hit_no_quota_and_429_auth() {
        let dir = tmp("client");
        let body = vt_json(0, 0);
        let (base, hits, handle) = mock_server(vec![
            (200, body.clone()),
            (429, "{}".into()),
            (401, "{}".into()),
        ]);
        let usage = dir.join("usage.json");
        let db = dir.join("scans.db");
        let lim = RateLimiter::with_clock(4, 10, usage.clone(), Box::new(|| 1_700_000_000));
        let client = VTClient::new("chave-teste", lim, db.clone()).with_base_url(&base);
        let r1 = client
            .lookup_hash("a".repeat(64).as_str())
            .unwrap()
            .unwrap();
        assert_eq!(r1.status, "limpo");
        assert!(!r1.from_cache);
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        // segunda consulta deve sair do cache, sem consumir cota
        let client_zero = VTClient::new(
            "chave-teste",
            RateLimiter::with_clock(4, 0, usage.clone(), Box::new(|| 1_700_000_000)),
            db.clone(),
        )
        .with_base_url(&base);
        let r2 = client_zero
            .lookup_hash("a".repeat(64).as_str())
            .unwrap()
            .unwrap();
        assert!(r2.from_cache);
        assert_eq!(
            hits.load(Ordering::SeqCst),
            1,
            "cache hit nao pode chamar HTTP"
        );
        // hash novo com 429 -> RateLimited
        let lim2 = RateLimiter::with_clock(4, 10, usage.clone(), Box::new(|| 1_700_000_100));
        let c2 = VTClient::new("chave-teste", lim2, db.clone()).with_base_url(&base);
        let e = c2.lookup_hash("b".repeat(64).as_str()).unwrap_err();
        assert!(
            matches!(e, VTError::RateLimited(_)),
            "esperado RateLimited, veio {e:?}"
        );
        // verify_key com 401 -> invalida
        let v = c2.verify_key();
        assert_eq!(v.0, "invalida");
        let _ = handle.join();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn upload_grava_cache_pelo_sha256_e_lookup_encontra() {
        let dir = tmp("upload");
        let usage = dir.join("usage.json");
        let db = dir.join("scans.db");
        let arquivo = dir.join("amostra.bin");
        std::fs::write(&arquivo, b"conteudo de teste do upload").unwrap();
        let sha = sha256_of_file(&arquivo).unwrap();
        // 1a resposta: upload OK (analysis id diferente do sha256). 2a: nao deve ser usada.
        let (base, hits, handle) = mock_server(vec![
            (200, json!({"data":{"id":"ANALYSIS-XYZ-123"}}).to_string()),
            (200, vt_json(0, 0)),
        ]);
        let lim = RateLimiter::with_clock(4, 10, usage.clone(), Box::new(|| 1_700_000_000));
        let client = VTClient::new("chave-teste", lim, db.clone()).with_base_url(&base);
        let up = client.upload_file(&arquivo, &sha).unwrap().unwrap();
        assert_eq!(up.status, "enviado");
        assert_eq!(
            up.id, sha,
            "id do resultado deve ser o sha256 (chave do cache)"
        );
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        // o proximo lookup acha o registro "enviado" pelo sha256, sem chamar HTTP
        let client_zero = VTClient::new(
            "chave-teste",
            RateLimiter::with_clock(4, 0, usage.clone(), Box::new(|| 1_700_000_000)),
            db.clone(),
        )
        .with_base_url(&base);
        let hit = client_zero.lookup_hash(&sha).unwrap().unwrap();
        assert_eq!(hit.status, "enviado");
        assert_eq!(
            hit.id, sha,
            "cache deve ser encontrado pelo sha256, nao pelo analysis id"
        );
        assert!(hit.from_cache);
        assert_eq!(
            hits.load(Ordering::SeqCst),
            1,
            "lookup apos upload nao pode chamar HTTP"
        );
        drop(handle);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn upload_recusa_arquivo_alterado() {
        let dir = tmp("changed");
        let arquivo = dir.join("muda.bin");
        std::fs::write(&arquivo, b"versao 1").unwrap();
        let sha = sha256_of_file(&arquivo).unwrap();
        std::fs::write(&arquivo, b"versao 2 bem diferente").unwrap();
        let lim =
            RateLimiter::with_clock(4, 10, dir.join("usage.json"), Box::new(|| 1_700_000_000));
        let client =
            VTClient::new("chave-teste", lim, dir.join("s.db")).with_base_url("http://127.0.0.1:1");
        let e = client.upload_file(&arquivo, &sha).unwrap_err();
        assert!(
            matches!(e, VTError::Changed(_)),
            "esperado Changed, veio {e:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn scan_para_no_429_e_registra_retry_after() {
        let dir = tmp("429");
        let usage = dir.join("usage.json");
        let db = dir.join("scans.db");
        let (base, hits, handle) = mock_server_full(vec![MockResponse {
            code: 429,
            body: "{}".into(),
            headers: vec![("Retry-After".into(), "60".into())],
        }]);
        let lim = RateLimiter::with_clock(4, 10, usage.clone(), Box::new(|| 1_700_000_000));
        let client = VTClient::new("chave-teste", lim, db.clone()).with_base_url(&base);
        let items: Vec<(String, Option<PathBuf>)> =
            (0..3).map(|i| (format!("{:064x}", i), None)).collect();
        let rep = scan_hashes(&client, &items, 250, false, None, &mut |_a, _b, _c| {});
        assert_eq!(
            rep.pending_quota, 3,
            "nenhum item foi consultado com sucesso"
        );
        assert!(
            rep.errors.iter().any(|e| e.contains("rate limit")),
            "erro deve citar rate limit: {:?}",
            rep.errors
        );
        assert!(
            rep.errors.iter().any(|e| e.contains("Retry-After")),
            "erro deve citar Retry-After: {:?}",
            rep.errors
        );
        assert_eq!(
            hits.load(Ordering::SeqCst),
            1,
            "nao pode martelar o servidor depois do 429"
        );
        // o cooldown fica registrado no estado compartilhado
        let mut chk = RateLimiter::with_clock(4, 10, usage.clone(), Box::new(|| 1_700_000_000));
        assert!(
            chk.cooldown_remaining() > 0,
            "Retry-After deve ficar registrado"
        );
        assert!(!chk.can_consume(), "durante o cooldown nao pode consumir");
        drop(handle);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn scan_pauses_on_quota() {
        let dir = tmp("quota");
        let usage = dir.join("usage.json");
        let lim = RateLimiter::with_clock(4, 0, usage, Box::new(|| 1_700_000_000));
        let client =
            VTClient::new("chave", lim, dir.join("scans.db")).with_base_url("http://127.0.0.1:1");
        let items: Vec<(String, Option<PathBuf>)> =
            (0..5).map(|i| (format!("{:064x}", i), None)).collect();
        let rep = scan_hashes(&client, &items, 250, false, None, &mut |_a, _b, _c| {});
        assert_eq!(rep.pending_quota, 5);
        assert!(rep.results.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn verify_key_without_key() {
        let dir = tmp("nokey");
        let lim = RateLimiter::with_clock(4, 0, dir.join("u.json"), Box::new(|| 1_700_000_000));
        let c = VTClient::new("", lim, dir.join("s.db"));
        assert_eq!(c.verify_key().0, "sem_chave");
        let _ = std::fs::remove_dir_all(&dir);
    }

    // -------------------- Throughput multi-chave --------------------

    /// Pool de 2 chaves com relogio injetavel.
    ///
    /// O relogio e `base + deslocamento + tempo real`: assim o tempo avanca
    /// durante a espera (como na vida real) e o teste pode "envelhecer" as
    /// janelas deslocando o relogio.
    fn pool_with_clock(
        usage: &Path,
        offset: &Arc<AtomicI64>,
        base: &Instant,
        keys: &[(&str, &str, &str, u32)],
    ) -> KeyPool {
        let slots = keys
            .iter()
            .map(|(id, label, secret, budget)| {
                let off = offset.clone();
                let b = *base;
                KeySlot {
                    id: (*id).to_string(),
                    label: (*label).to_string(),
                    secret: (*secret).to_string(),
                    limiter: RateLimiter::with_clock_for_key(
                        VT_RPM,
                        *budget,
                        usage.to_path_buf(),
                        id,
                        Box::new(move || {
                            (FAKE_NOW as i64
                                + off.load(Ordering::SeqCst)
                                + b.elapsed().as_secs() as i64)
                                .max(0) as u64
                        }),
                    ),
                }
            })
            .collect();
        KeyPool::new(slots)
    }

    /// Instante "falso" usado pelos relogios de teste (2023-11-14).
    const FAKE_NOW: u64 = 1_700_000_000;

    #[test]
    fn duas_chaves_usam_chaves_diferentes_na_mesma_janela() {
        let dir = tmp("multi-uso");
        let usage = dir.join("usage.json");
        let offset = Arc::new(AtomicI64::new(0));
        let base = Instant::now();
        let (base_url, seen, handle) = mock_server_recording(vec![
            MockResponse {
                code: 200,
                body: vt_json(0, 0),
                headers: Vec::new(),
            },
            MockResponse {
                code: 200,
                body: vt_json(0, 0),
                headers: Vec::new(),
            },
        ]);
        let pool = pool_with_clock(
            &usage,
            &offset,
            &base,
            &[
                ("k1", "Chave A", "segredo-AAA", 10),
                ("k2", "Chave B", "segredo-BBB", 10),
            ],
        );
        let client = VTClient::from_pool(pool, dir.join("scans.db")).with_base_url(&base_url);
        let items: Vec<(String, Option<PathBuf>)> =
            (0..2).map(|i| (format!("{:064x}", i), None)).collect();
        let rep = scan_hashes(&client, &items, 250, false, None, &mut |_a, _b, _c| {});
        let _ = handle.join();
        assert_eq!(
            rep.checked, 2,
            "as duas consultas deveriam ter ido: {rep:?}"
        );
        let usadas = seen.lock().unwrap_or_else(|e| e.into_inner()).clone();
        assert_eq!(usadas.len(), 2);
        assert_ne!(
            usadas[0], usadas[1],
            "as duas consultas de uma janela devem usar chaves diferentes: {usadas:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Enche a janela de 4/min de todas as chaves (com timestamps prestes a expirar).
    fn encher_janelas(pool: &KeyPool, offset: &Arc<AtomicI64>) {
        // 59 s no passado: as janelas liberam 1 s depois do relogio atual.
        offset.store(-59, Ordering::SeqCst);
        for slot in &pool.slots {
            let mut lim = slot.limiter.clone();
            for _ in 0..VT_RPM {
                lim.consume();
            }
        }
        offset.store(0, Ordering::SeqCst);
    }

    #[test]
    fn todas_ocupadas_o_scan_espera_e_continua() {
        let dir = tmp("multi-espera");
        let usage = dir.join("usage.json");
        let offset = Arc::new(AtomicI64::new(0));
        let base = Instant::now();
        let (base_url, hits, handle) = mock_server(vec![(200, vt_json(0, 0))]);
        let pool = pool_with_clock(
            &usage,
            &offset,
            &base,
            &[
                ("k1", "Chave A", "segredo-AAA", 10),
                ("k2", "Chave B", "segredo-BBB", 10),
            ],
        );
        // As duas janelas estao cheias: sem a espera o scan parava com pending_quota.
        encher_janelas(&pool, &offset);
        let client = VTClient::from_pool(pool, dir.join("scans.db")).with_base_url(&base_url);
        let items: Vec<(String, Option<PathBuf>)> =
            (0..1).map(|i| (format!("{:064x}", i), None)).collect();
        let mut esperou = false;
        let rep = scan_hashes(&client, &items, 250, false, None, &mut |_a, _b, texto| {
            if texto.contains("aguardando cota") {
                esperou = true;
            }
        });
        let _ = handle.join();
        assert!(esperou, "o progresso deve avisar que esta aguardando cota");
        assert_eq!(
            rep.pending_quota, 0,
            "o scan deve continuar depois da espera: {rep:?}"
        );
        assert_eq!(rep.checked, 1, "a consulta deveria ter sido feita: {rep:?}");
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cancelar_durante_a_espera_retorna_rapido_com_pending_quota() {
        let dir = tmp("multi-cancel");
        let usage = dir.join("usage.json");
        let offset = Arc::new(AtomicI64::new(0));
        let base = Instant::now();
        let (base_url, _hits, handle) = mock_server(vec![(200, vt_json(0, 0))]);
        let pool = pool_with_clock(
            &usage,
            &offset,
            &base,
            &[
                ("k1", "Chave A", "segredo-AAA", 10),
                ("k2", "Chave B", "segredo-BBB", 10),
            ],
        );
        encher_janelas(&pool, &offset);
        let client = VTClient::from_pool(pool, dir.join("scans.db")).with_base_url(&base_url);
        let items: Vec<(String, Option<PathBuf>)> =
            (0..3).map(|i| (format!("{:064x}", i), None)).collect();
        let ctx = TaskCtx::new();
        ctx.cancel();
        let inicio = Instant::now();
        let rep = scan_hashes(
            &client,
            &items,
            250,
            false,
            Some(&ctx),
            &mut |_a, _b, _c| {},
        );
        let decorrido = inicio.elapsed();
        let _ = handle.join();
        assert!(
            decorrido < Duration::from_secs(10),
            "o cancelamento precisa ser rapido: {decorrido:?}"
        );
        assert_eq!(
            rep.pending_quota, 3,
            "tudo que nao foi consultado fica pendente: {rep:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sem_cota_o_scan_nao_espera() {
        let dir = tmp("multi-semcota");
        let usage = dir.join("usage.json");
        let offset = Arc::new(AtomicI64::new(0));
        let base = Instant::now();
        let (base_url, _hits, handle) = mock_server(vec![(200, vt_json(0, 0))]);
        // Orcamento diario zerado: nao ha cota para esperar.
        let pool = pool_with_clock(
            &usage,
            &offset,
            &base,
            &[
                ("k1", "Chave A", "segredo-AAA", 0),
                ("k2", "Chave B", "segredo-BBB", 0),
            ],
        );
        let client = VTClient::from_pool(pool, dir.join("scans.db")).with_base_url(&base_url);
        let items: Vec<(String, Option<PathBuf>)> =
            (0..2).map(|i| (format!("{:064x}", i), None)).collect();
        let inicio = Instant::now();
        let rep = scan_hashes(&client, &items, 250, false, None, &mut |_a, _b, _c| {});
        let decorrido = inicio.elapsed();
        let _ = handle.join();
        assert!(
            decorrido < Duration::from_secs(5),
            "sem cota nao pode esperar: {decorrido:?}"
        );
        assert_eq!(rep.pending_quota, 2, "{rep:?}");
        assert!(rep.results.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn proximo_slot_calcula_a_janela_e_recusa_sem_cota() {
        let dir = tmp("proximo-slot");
        let usage = dir.join("usage.json");
        let offset = Arc::new(AtomicI64::new(0));
        let base = Instant::now();
        let pool = pool_with_clock(
            &usage,
            &offset,
            &base,
            &[("k1", "Chave A", "segredo-AAA", 10)],
        );
        let mut lim = pool.slots[0].limiter.clone();
        // Com a janela vazia: pode usar agora.
        assert_eq!(lim.next_slot_secs(), Some(0));
        // Enche a janela: 60 s ate liberar.
        for _ in 0..VT_RPM {
            lim.consume();
        }
        assert_eq!(lim.next_slot_secs(), Some(60));
        // Sem orcamento: nao vale esperar.
        let pool2 = pool_with_clock(
            &usage,
            &offset,
            &base,
            &[("k2", "Chave B", "segredo-BBB", 0)],
        );
        let mut lim2 = pool2.slots[0].limiter.clone();
        assert_eq!(lim2.next_slot_secs(), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    // -------------------- Fallback entre chaves --------------------

    #[test]
    fn chave_401_usa_a_proxima_e_marca_invalida() {
        let dir = tmp("fallback401");
        let usage = dir.join("usage.json");
        let (base, seen, handle) = mock_server_recording(vec![
            MockResponse {
                code: 401,
                body: "{}".into(),
                headers: Vec::new(),
            },
            MockResponse {
                code: 200,
                body: vt_json(0, 0),
                headers: Vec::new(),
            },
        ]);
        let pool = pool_with(
            &usage,
            &[
                ("k1", "Chave A", "segredo-AAA", 10),
                ("k2", "Chave B", "segredo-BBB", 10),
            ],
        );
        let client = VTClient::from_pool(pool, dir.join("scans.db")).with_base_url(&base);
        let r = client
            .lookup_hash("c".repeat(64).as_str())
            .unwrap()
            .unwrap();
        assert_eq!(
            r.status, "limpo",
            "a segunda chave deve concluir a consulta"
        );
        let usadas = seen.lock().unwrap().clone();
        assert_eq!(usadas, vec!["segredo-AAA", "segredo-BBB"]);
        // a chave rejeitada fica marcada como invalida (persistido, sem o segredo)
        let keys = usage_keys(&usage);
        assert!(keys["k1"].auth_invalid_until > 0, "k1 deve ficar marcada");
        assert_eq!(keys["k2"].auth_invalid_until, 0);
        let bruto = std::fs::read_to_string(&usage).unwrap();
        assert!(
            !bruto.contains("segredo-AAA"),
            "o segredo nao vai para o disco"
        );
        let _ = handle.join();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn chave_429_usa_a_proxima_e_respeita_o_cooldown() {
        let dir = tmp("fallback429");
        let usage = dir.join("usage.json");
        let (base, seen, handle) = mock_server_recording(vec![
            MockResponse {
                code: 429,
                body: "{}".into(),
                headers: vec![("Retry-After".into(), "60".into())],
            },
            MockResponse {
                code: 200,
                body: vt_json(0, 0),
                headers: Vec::new(),
            },
        ]);
        let pool = pool_with(
            &usage,
            &[
                ("k1", "Chave A", "segredo-AAA", 10),
                ("k2", "Chave B", "segredo-BBB", 10),
            ],
        );
        let client = VTClient::from_pool(pool, dir.join("scans.db")).with_base_url(&base);
        let r = client
            .lookup_hash("d".repeat(64).as_str())
            .unwrap()
            .unwrap();
        assert_eq!(r.status, "limpo");
        let usadas = seen.lock().unwrap().clone();
        assert_eq!(usadas, vec!["segredo-AAA", "segredo-BBB"]);
        // o cooldown fica registrado na chave que recebeu o 429
        let keys = usage_keys(&usage);
        assert!(keys["k1"].cooldown_until > 0, "k1 deve entrar em cooldown");
        assert_eq!(keys["k2"].cooldown_until, 0);
        // durante o cooldown a k1 nao pode ser usada
        let pool2 = pool_with(
            &usage,
            &[
                ("k1", "Chave A", "segredo-AAA", 10),
                ("k2", "Chave B", "segredo-BBB", 10),
            ],
        );
        let k1 = pool2.slot("k1").unwrap();
        assert!(k1.limiter.cooldown_remaining() > 0);
        let mut k1lim = k1.limiter.clone();
        assert!(!k1lim.can_consume(), "k1 em cooldown nao consome cota");
        let _ = handle.join();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cota_esgotada_da_primeira_chave_usa_a_segunda() {
        let dir = tmp("fallbackquota");
        let usage = dir.join("usage.json");
        let (base, seen, handle) = mock_server_recording(vec![MockResponse {
            code: 200,
            body: vt_json(0, 0),
            headers: Vec::new(),
        }]);
        let pool = pool_with(
            &usage,
            &[
                ("k1", "Chave A", "segredo-AAA", 1),
                ("k2", "Chave B", "segredo-BBB", 10),
            ],
        );
        // esgota a cota da k1
        {
            let mut k1 = pool.slot("k1").unwrap().limiter.clone();
            k1.consume();
            assert_eq!(k1.remaining_today(), 0);
        }
        let client = VTClient::from_pool(pool, dir.join("scans.db")).with_base_url(&base);
        let r = client
            .lookup_hash("e".repeat(64).as_str())
            .unwrap()
            .unwrap();
        assert_eq!(r.status, "limpo");
        let usadas = seen.lock().unwrap().clone();
        assert_eq!(
            usadas,
            vec!["segredo-BBB"],
            "a k1 sem cota nao pode ser chamada: {usadas:?}"
        );
        let _ = handle.join();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn todas_as_chaves_429_da_erro_tipado_sem_martelar() {
        let dir = tmp("all429");
        let usage = dir.join("usage.json");
        let (base, seen, handle) = mock_server_recording(vec![
            MockResponse {
                code: 429,
                body: "{}".into(),
                headers: vec![("Retry-After".into(), "60".into())],
            },
            MockResponse {
                code: 429,
                body: "{}".into(),
                headers: vec![("Retry-After".into(), "60".into())],
            },
        ]);
        let pool = pool_with(
            &usage,
            &[
                ("k1", "Chave A", "segredo-AAA", 10),
                ("k2", "Chave B", "segredo-BBB", 10),
            ],
        );
        let client = VTClient::from_pool(pool, dir.join("scans.db")).with_base_url(&base);
        let e = client.lookup_hash("f".repeat(64).as_str()).unwrap_err();
        assert!(
            matches!(e, VTError::RateLimited(_)),
            "esperado RateLimited, veio {e:?}"
        );
        let msg = e.to_string();
        assert!(msg.contains("todas as 2 chaves"), "mensagem: {msg}");
        assert!(
            !msg.contains("segredo-AAA"),
            "o segredo nao pode vazar: {msg}"
        );
        assert_eq!(
            seen.lock().unwrap().len(),
            2,
            "cada chave pode ser tentada uma vez (sem martelar)"
        );
        let _ = handle.join();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn todas_as_chaves_401_da_erro_de_autenticacao() {
        let dir = tmp("all401");
        let usage = dir.join("usage.json");
        let (base, seen, handle) = mock_server_recording(vec![
            MockResponse {
                code: 401,
                body: "{}".into(),
                headers: Vec::new(),
            },
            MockResponse {
                code: 401,
                body: "{}".into(),
                headers: Vec::new(),
            },
        ]);
        let pool = pool_with(
            &usage,
            &[
                ("k1", "Chave A", "segredo-AAA", 10),
                ("k2", "Chave B", "segredo-BBB", 10),
            ],
        );
        let client = VTClient::from_pool(pool, dir.join("scans.db")).with_base_url(&base);
        let e = client.lookup_hash("0".repeat(64).as_str()).unwrap_err();
        assert!(matches!(e, VTError::Auth(_)), "esperado Auth, veio {e:?}");
        let msg = e.to_string();
        assert!(msg.contains("todas as 2 chaves"), "mensagem: {msg}");
        assert!(!msg.contains("segredo"), "o segredo nao pode vazar: {msg}");
        assert_eq!(seen.lock().unwrap().len(), 2);
        let _ = handle.join();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cache_hit_nao_consome_nenhuma_chave() {
        let dir = tmp("cachehit");
        let usage = dir.join("usage.json");
        let db = dir.join("scans.db");
        let (base, seen, handle) = mock_server_recording(vec![MockResponse {
            code: 200,
            body: vt_json(0, 0),
            headers: Vec::new(),
        }]);
        let pool = pool_with(
            &usage,
            &[
                ("k1", "Chave A", "segredo-AAA", 10),
                ("k2", "Chave B", "segredo-BBB", 10),
            ],
        );
        let client = VTClient::from_pool(pool, db.clone()).with_base_url(&base);
        let sha = "1".repeat(64);
        client.lookup_hash(&sha).unwrap().unwrap();
        assert_eq!(seen.lock().unwrap().len(), 1);
        // agora um pool sem cota nenhuma: o cache hit nao pode nem tentar sair
        let pool_zero = pool_with(
            &usage,
            &[
                ("k1", "Chave A", "segredo-AAA", 0),
                ("k2", "Chave B", "segredo-BBB", 0),
            ],
        );
        let client_zero = VTClient::from_pool(pool_zero, db).with_base_url(&base);
        let hit = client_zero.lookup_hash(&sha).unwrap().unwrap();
        assert!(hit.from_cache, "deve vir do cache");
        assert_eq!(
            seen.lock().unwrap().len(),
            1,
            "cache hit nao pode chamar HTTP nem gastar cota"
        );
        let _ = handle.join();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn upload_faz_fallback_e_mantem_o_hash() {
        let dir = tmp("uploadfallback");
        let usage = dir.join("usage.json");
        let db = dir.join("scans.db");
        let arquivo = dir.join("amostra.bin");
        std::fs::write(&arquivo, b"conteudo de teste do upload").unwrap();
        let sha = sha256_of_file(&arquivo).unwrap();
        let (base, seen, handle) = mock_server_recording(vec![
            MockResponse {
                code: 401,
                body: "{}".into(),
                headers: Vec::new(),
            },
            MockResponse {
                code: 200,
                body: json!({"data":{"id":"ANALYSIS-XYZ-123"}}).to_string(),
                headers: Vec::new(),
            },
        ]);
        let pool = pool_with(
            &usage,
            &[
                ("k1", "Chave A", "segredo-AAA", 10),
                ("k2", "Chave B", "segredo-BBB", 10),
            ],
        );
        let client = VTClient::from_pool(pool, db).with_base_url(&base);
        let up = client.upload_file(&arquivo, &sha).unwrap().unwrap();
        assert_eq!(up.status, "enviado");
        assert_eq!(up.id, sha, "o cache continua sendo pelo sha256");
        let usadas = seen.lock().unwrap().clone();
        assert_eq!(usadas, vec!["segredo-AAA", "segredo-BBB"]);
        let _ = handle.join();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn verify_all_testa_cada_chave_sem_vazar_segredo() {
        let dir = tmp("verifyall");
        let usage = dir.join("usage.json");
        let (base, _seen, handle) = mock_server_recording(vec![
            MockResponse {
                code: 200,
                body: "{}".into(),
                headers: Vec::new(),
            },
            MockResponse {
                code: 401,
                body: "{}".into(),
                headers: Vec::new(),
            },
        ]);
        let pool = pool_with(
            &usage,
            &[
                ("k1", "Chave A", "segredo-AAA", 10),
                ("k2", "Chave B", "segredo-BBB", 10),
            ],
        );
        let checks = pool.verify_all(&base);
        assert_eq!(checks.len(), 2);
        assert_eq!(checks[0].status, "ok");
        assert!(checks[0].ok);
        assert_eq!(checks[1].status, "invalida");
        assert!(!checks[1].ok);
        for c in &checks {
            assert!(
                !c.detail.contains("segredo"),
                "detalhe nao pode ter o segredo"
            );
            assert!(!c.label.contains("segredo"));
        }
        // a chave rejeitada no teste manual fica marcada
        let keys = usage_keys(&usage);
        assert!(keys["k2"].auth_invalid_until > 0);
        let _ = handle.join();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn dois_clientes_compartilham_a_cota_da_mesma_chave() {
        let dir = tmp("compartilha");
        let usage = dir.join("usage.json");
        let (base, seen, handle) = mock_server_recording(vec![
            MockResponse {
                code: 200,
                body: vt_json(0, 0),
                headers: Vec::new(),
            },
            MockResponse {
                code: 200,
                body: vt_json(0, 0),
                headers: Vec::new(),
            },
        ]);
        let pool1 = pool_with(&usage, &[("k1", "Chave A", "segredo-AAA", 1)]);
        let pool2 = pool_with(&usage, &[("k1", "Chave A", "segredo-AAA", 1)]);
        let c1 = VTClient::from_pool(pool1, dir.join("s1.db")).with_base_url(&base);
        let c2 = VTClient::from_pool(pool2, dir.join("s2.db")).with_base_url(&base);
        c1.lookup_hash(&"a".repeat(64)).unwrap().unwrap();
        // a cota da k1 acabou: o outro cliente (mesmo arquivo de uso) nao pode mais
        let e = c2.lookup_hash(&"b".repeat(64)).unwrap_err();
        assert!(matches!(e, VTError::Quota(_)), "esperado Quota, veio {e:?}");
        assert_eq!(
            seen.lock().unwrap().len(),
            1,
            "o 2o cliente nao pode chamar o servidor sem cota"
        );
        let _ = handle.join();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn from_config_sem_chaves_da_erro() {
        let dir = tmp("noconfig");
        let cfg = crate::core::config::Config::new(None, Some(dir.join("config.json")));
        let err = VTClient::from_config(&cfg, dir.join("scans.db"))
            .err()
            .unwrap();
        assert!(err.contains("chave"), "erro deve ser claro: {err}");
        // e o pool tambem
        let err2 = KeyPool::from_config(&cfg, dir.join("usage.json"))
            .err()
            .unwrap();
        assert!(err2.contains("chave"), "erro deve ser claro: {err2}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn from_config_usa_todas_as_chaves_habilitadas() {
        let dir = tmp("configkeys");
        let mut cfg = crate::core::config::Config::new(None, Some(dir.join("config.json")));
        let id1 = cfg.vt_add_key("Chave A", "segredo-AAA").unwrap();
        let id2 = cfg.vt_add_key("Chave B", "segredo-BBB").unwrap();
        cfg.vt_set_key_enabled(&id2, false);
        let client = VTClient::from_config(&cfg, dir.join("scans.db")).unwrap();
        assert_eq!(
            client.keys_count(),
            1,
            "chave desabilitada nao entra no pool"
        );
        let pool = KeyPool::from_config(&cfg, dir.join("usage.json")).unwrap();
        assert_eq!(pool.len(), 1);
        assert_eq!(pool.slots[0].id, id1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn relatorio_do_scan_nao_contem_o_segredo() {
        let dir = tmp("nosecret");
        let usage = dir.join("usage.json");
        let (base, _seen, handle) = mock_server_recording(vec![MockResponse {
            code: 401,
            body: "{}".into(),
            headers: Vec::new(),
        }]);
        let pool = pool_with(&usage, &[("k1", "Chave A", "segredo-AAA", 10)]);
        let client = VTClient::from_pool(pool, dir.join("scans.db")).with_base_url(&base);
        let items: Vec<(String, Option<PathBuf>)> =
            (0..2).map(|i| (format!("{:064x}", i), None)).collect();
        let rep = scan_hashes(&client, &items, 250, false, None, &mut |_a, _b, _c| {});
        let blob = rep.errors.join(" | ");
        assert!(!blob.contains("segredo-AAA"), "segredo vazou: {blob}");
        assert!(!blob.contains("segredo"), "segredo vazou: {blob}");
        let _ = handle.join();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
