//! Cliente VirusTotal API v3: orcamento diario, rate limit, cache SQLite e consulta de hash/URL.
use crate::core::tasks::TaskCtx;
use base64::Engine;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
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

#[derive(Debug, Clone)]
pub enum VTError {
    Auth(String),
    RateLimited(String),
    Quota,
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
            VTError::Quota => write!(f, "orcamento diario do VirusTotal esgotado"),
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

/// Arquivo de uso persistido: dia, contador diario, janela de rate limit e cooldown de 429.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct UsageFile {
    day: String,
    used: u32,
    /// Epoch das requisicoes dentro da janela de 60s (rate limit de 4/min).
    #[serde(default)]
    recent: Vec<u64>,
    /// Epoch ate o qual o servidor mandou esperar (`Retry-After` de um 429).
    #[serde(default)]
    cooldown_until: u64,
}

fn day_string(epoch_secs: u64) -> String {
    DateTime::from_timestamp(epoch_secs as i64, 0)
        .map(|d| d.format("%Y-%m-%d").to_string())
        .unwrap_or_else(|| "1970-01-01".into())
}

/// Estado interno do limitador (protegido por Mutex e compartilhado por `usage_path`).
#[derive(Debug, Clone)]
struct LimiterInner {
    /// Dia de referencia do contador (vazio enquanto desconhecido).
    day: String,
    /// `day_known`: o dia acima e confiavel.
    day_known: bool,
    /// Requisicoes consumidas no dia.
    used_today: u32,
    /// Epoch das requisicoes dentro da janela de rate limit.
    timestamps: VecDeque<u64>,
    /// Epoch ate o qual nao devemos enviar (`Retry-After`).
    cooldown_until: u64,
    /// Arquivo de uso existe mas esta ilegivel: dia bloqueado (orcamento = 0).
    blocked: bool,
    /// Backup valido (`.bak`) usado para tentar recuperar um arquivo corrompido.
    recovered: Option<UsageFile>,
}

impl LimiterInner {
    fn empty() -> Self {
        LimiterInner {
            day: String::new(),
            day_known: false,
            used_today: 0,
            timestamps: VecDeque::new(),
            cooldown_until: 0,
            blocked: false,
            recovered: None,
        }
    }

    /// Le o arquivo de uso. Arquivo corrompido -> dia bloqueado (nunca zera em silencio).
    fn from_file(path: &Path) -> Self {
        let mut inner = LimiterInner::empty();
        match std::fs::read_to_string(path) {
            Ok(text) => match serde_json::from_str::<UsageFile>(&text) {
                Ok(u) => {
                    inner.day_known = !u.day.is_empty();
                    inner.day = u.day;
                    inner.used_today = u.used;
                    inner.timestamps = u.recent.into_iter().collect();
                    inner.cooldown_until = u.cooldown_until;
                }
                Err(_) => {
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
            day: inner.day.clone(),
            used: inner.used_today,
            recent: inner.timestamps.iter().copied().collect(),
            cooldown_until: inner.cooldown_until,
        };
        if let Ok(content) = serde_json::to_string(&u) {
            write_usage_atomic(&self.path, &content);
        }
    }
}

/// Registro global de estado por caminho de arquivo de uso (um estado por processo e arquivo).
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
fn read_backup(path: &Path) -> Option<UsageFile> {
    let text = std::fs::read_to_string(backup_path(path)).ok()?;
    serde_json::from_str::<UsageFile>(&text).ok()
}

/// Grava o arquivo de uso de forma atomica (tmp unico -> rename) guardando backup do conteudo anterior valido.
fn write_usage_atomic(path: &Path, content: &str) {
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(old) = std::fs::read_to_string(path) {
        if serde_json::from_str::<UsageFile>(&old).is_ok() {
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

/// Ajusta o estado ao dia atual. Retorna true quando houve mudanca a persistir.
fn refresh_inner_day(inner: &mut LimiterInner, today: &str) -> bool {
    let mut changed = false;
    if inner.day_known && inner.day != today {
        // Virada de dia: contador, janela RPM e cooldown zeram; o bloqueio por arquivo
        // corrompido tambem e liberado (o dia novo comeca limpo).
        inner.day = today.to_string();
        inner.used_today = 0;
        inner.timestamps.clear();
        inner.cooldown_until = 0;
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
        if let Some(b) = inner.recovered.take() {
            if b.day == today {
                inner.used_today = b.used;
                inner.timestamps = b.recent.into_iter().collect();
                inner.cooldown_until = b.cooldown_until;
                inner.blocked = false;
                changed = true;
            }
            // Backup ausente ou de outro dia: o consumo de hoje e desconhecido ->
            // mantemos o dia bloqueado (nunca resetar para 0 em silencio).
        }
    }
    changed
}

/// Limite de 4 req/min + orcamento diario persistido em JSON. Clock injetavel para testes.
///
/// O estado (janela de rate limit + contador diario) e compartilhado por processo entre
/// todos os limitadores que usam o mesmo `usage_path`: mesmo que cada chamada crie o seu
/// proprio limitador, o teto de 4/min e o orcamento diario valem para todos.
pub struct RateLimiter {
    pub rpm: u32,
    pub daily_budget: u32,
    usage_path: PathBuf,
    clock: Arc<dyn Fn() -> u64 + Send + Sync>,
    state: Arc<LimiterState>,
    /// Espelho do estado compartilhado (mantido em dia a cada acesso).
    used_today: u32,
    day: String,
}

impl RateLimiter {
    pub fn new(rpm: u32, daily_budget: u32, usage_path: PathBuf) -> Self {
        Self::with_clock(
            rpm,
            daily_budget,
            usage_path,
            Box::new(|| Utc::now().timestamp().max(0) as u64),
        )
    }

    pub fn with_clock(
        rpm: u32,
        daily_budget: u32,
        usage_path: PathBuf,
        clock: Box<dyn Fn() -> u64 + Send + Sync>,
    ) -> Self {
        let state = state_for(&usage_path);
        let mut rl = Self {
            rpm,
            daily_budget,
            usage_path: state.path.clone(),
            clock: Arc::from(clock),
            state,
            used_today: 0,
            day: String::new(),
        };
        rl.refresh_day();
        rl
    }

    /// Novo limitador que compartilha o mesmo estado (mesmo arquivo de uso) e o mesmo relogio.
    fn sibling(&self) -> RateLimiter {
        RateLimiter {
            rpm: self.rpm,
            daily_budget: self.daily_budget,
            usage_path: self.usage_path.clone(),
            clock: self.clock.clone(),
            state: Arc::clone(&self.state),
            used_today: self.used_today,
            day: self.day.clone(),
        }
    }

    fn now(&self) -> u64 {
        (self.clock)()
    }

    /// Executa `f` sob o lock do estado compartilhado (virada de dia + espelho local em dia).
    fn with_state<R>(&mut self, f: impl FnOnce(&mut LimiterInner, u64, &LimiterState) -> R) -> R {
        let now = self.now();
        let today = day_string(now);
        let state = Arc::clone(&self.state);
        let mut inner = state.lock();
        if refresh_inner_day(&mut inner, &today) {
            state.save(&inner);
        }
        let out = f(&mut inner, now, &state);
        self.used_today = inner.used_today;
        self.day = inner.day.clone();
        out
    }

    /// Garante que o estado compartilhado esteja no dia atual (virada zera contador/janela).
    fn refresh_day(&mut self) {
        let now = self.now();
        let today = day_string(now);
        let state = Arc::clone(&self.state);
        let mut inner = state.lock();
        if refresh_inner_day(&mut inner, &today) {
            state.save(&inner);
        }
        self.used_today = inner.used_today;
        self.day = inner.day.clone();
    }

    /// Requisicoes ainda disponiveis hoje (0 = orcamento esgotado ou dia bloqueado).
    pub fn remaining_today(&mut self) -> u32 {
        self.refresh_day();
        let state = Arc::clone(&self.state);
        let inner = state.lock();
        if inner.blocked {
            return 0;
        }
        self.daily_budget.saturating_sub(inner.used_today)
    }

    /// Ha cota (janela de 4/min + orcamento diario + cooldown de 429) para consumir agora?
    pub fn can_consume(&mut self) -> bool {
        let rpm = self.rpm;
        let budget = self.daily_budget;
        self.with_state(|inner, now, _state| {
            prune_timestamps(&mut inner.timestamps, now);
            if inner.blocked {
                return false;
            }
            inner.used_today < budget
                && (inner.timestamps.len() as u32) < rpm
                && inner.cooldown_until <= now
        })
    }

    /// Consome 1 requisicao (contador diario + janela RPM) e persiste.
    pub fn consume(&mut self) {
        self.with_state(|inner, now, state| {
            if inner.blocked {
                // Dia bloqueado por arquivo ilegivel: nao consome cota (nada e enviado).
                return;
            }
            inner.timestamps.push_back(now);
            inner.used_today += 1;
            state.save(inner);
        });
    }

    /// Registra o `Retry-After` de um 429 no estado compartilhado: nenhuma requisicao antes do prazo.
    pub fn note_retry_after(&mut self, seconds: u64) {
        self.with_state(|inner, now, state| {
            let until = now.saturating_add(seconds);
            if until > inner.cooldown_until {
                inner.cooldown_until = until;
                state.save(inner);
            }
        });
    }

    /// Segundos restantes de bloqueio (`Retry-After`). 0 se pode enviar agora.
    pub fn cooldown_remaining(&self) -> u64 {
        let now = self.now();
        let state = Arc::clone(&self.state);
        let inner = state.lock();
        inner.cooldown_until.saturating_sub(now)
    }

    /// Espera ate haver slot de rate limit (respeitando cancelamento). Retorna false se cancelado
    /// ou se nao ha cota agora (orcamento esgotado, dia bloqueado ou cooldown de 429 longo).
    pub fn wait_slot(&mut self, task: Option<&TaskCtx>) -> bool {
        let rpm = self.rpm;
        let budget = self.daily_budget;
        loop {
            let (ok, sem_cota) = self.with_state(|inner, now, _state| {
                prune_timestamps(&mut inner.timestamps, now);
                if inner.blocked || inner.used_today >= budget {
                    // Sem cota: orcamento diario esgotado ou arquivo de uso bloqueado.
                    return (false, true);
                }
                let cooldown = inner.cooldown_until.saturating_sub(now);
                if cooldown > 0 {
                    // 429 do servidor: respeitamos o Retry-After, mas nao travamos o scan.
                    return (false, cooldown > MAX_COOLDOWN_WAIT_SECS);
                }
                ((inner.timestamps.len() as u32) < rpm, false)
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

pub struct VTClient {
    pub api_key: String,
    pub limiter: RateLimiter,
    pub db_path: PathBuf,
    pub base_url: String,
    agent: ureq::Agent,
}

impl VTClient {
    pub fn new(api_key: impl Into<String>, limiter: RateLimiter, db_path: PathBuf) -> Self {
        let agent = ureq::AgentBuilder::new()
            .timeout(Duration::from_secs(20))
            .build();
        Self {
            api_key: api_key.into(),
            limiter,
            db_path,
            base_url: "https://www.virustotal.com/api/v3".into(),
            agent,
        }
    }

    pub fn with_base_url(mut self, base: impl Into<String>) -> Self {
        self.base_url = base.into().trim_end_matches('/').to_string();
        self
    }

    fn check_key(&self) -> Result<(), VTError> {
        if self.api_key.trim().is_empty() {
            Err(VTError::Auth("sem chave".into()))
        } else {
            Ok(())
        }
    }

    /// Consulta hash com cache (7 dias; nao_encontrado 24h) e orcamento.
    pub fn lookup_hash(&self, sha256: &str) -> Result<Option<VTResult>, VTError> {
        let conn = open_db(&self.db_path)?;
        if let Some(hit) = cache_get(&conn, "vt_cache", "sha256", sha256) {
            return Ok(Some(hit));
        }
        self.check_key()?;
        // O limitador divide o estado com o da VTClient (mesmo arquivo de uso).
        let mut limiter = self.limiter.sibling();
        if limiter.remaining_today() == 0 {
            return Err(VTError::Quota);
        }
        if !limiter.wait_slot(None) {
            let cd = limiter.cooldown_remaining();
            if cd > 0 {
                return Err(VTError::RateLimited(format!(
                    "cooldown de {cd}s (Retry-After)"
                )));
            }
            return Err(VTError::Quota);
        }
        limiter.consume();
        let url = format!("{}/files/{}", self.base_url, sha256);
        match self.agent.get(&url).set("x-apikey", &self.api_key).call() {
            Ok(resp) => {
                let body: Value = resp
                    .into_json()
                    .map_err(|e| VTError::Parse(e.to_string()))?;
                let stats = body["data"]["attributes"]["last_analysis_stats"].clone();
                let result = VTResult::from_stats(sha256, &stats, body);
                cache_put(&conn, "vt_cache", sha256, &result, None);
                Ok(Some(result))
            }
            Err(ureq::Error::Status(404, _)) => {
                let result = VTResult {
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
                };
                cache_put(&conn, "vt_cache", sha256, &result, None);
                Ok(Some(result))
            }
            Err(ureq::Error::Status(401, _)) => Err(VTError::Auth("401".into())),
            Err(ureq::Error::Status(429, resp)) => {
                // 429 = sem cota agora: registra o Retry-After e devolve o erro tipado.
                let ra = retry_after_secs(&resp);
                if let Some(secs) = ra {
                    limiter.note_retry_after(secs);
                }
                Err(VTError::RateLimited(match ra {
                    Some(secs) => format!("429 (Retry-After: {secs}s)"),
                    None => "429".into(),
                }))
            }
            Err(ureq::Error::Status(code, _)) => Err(VTError::Network(format!("HTTP {code}"))),
            Err(e) => Err(VTError::Network(e.to_string())),
        }
    }

    /// Envia arquivo <=32MB (somente com opt-in). Consome 1 req de orcamento.
    pub fn upload_file(&self, path: &Path, sha256: &str) -> Result<Option<VTResult>, VTError> {
        self.check_key()?;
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
        let mut limiter = self.limiter.sibling();
        if limiter.remaining_today() == 0 {
            return Err(VTError::Quota);
        }
        if !limiter.wait_slot(None) {
            let cd = limiter.cooldown_remaining();
            if cd > 0 {
                return Err(VTError::RateLimited(format!(
                    "cooldown de {cd}s (Retry-After)"
                )));
            }
            return Err(VTError::Quota);
        }
        limiter.consume();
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
        match self
            .agent
            .post(&url)
            .set("x-apikey", &self.api_key)
            .set(
                "content-type",
                &format!("multipart/form-data; boundary={boundary}"),
            )
            .send_bytes(&body)
        {
            Ok(resp) => {
                let parsed: Value = resp.into_json().unwrap_or(Value::Null);
                // `id` = sha256 (e a chave do cache); o analysis id da VT fica em raw["data"]["id"].
                let result = VTResult {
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
                };
                let conn = open_db(&self.db_path)?;
                // Chave do cache = sha256: o proximo lookup acha o registro "enviado"
                // (e substitui o "nao_encontrado" antigo do mesmo sha).
                cache_put(&conn, "vt_cache", sha256, &result, None);
                Ok(Some(result))
            }
            Err(ureq::Error::Status(401, _)) => Err(VTError::Auth("401".into())),
            Err(ureq::Error::Status(429, resp)) => {
                let ra = retry_after_secs(&resp);
                if let Some(secs) = ra {
                    limiter.note_retry_after(secs);
                }
                Err(VTError::RateLimited(match ra {
                    Some(secs) => format!("429 (Retry-After: {secs}s)"),
                    None => "429".into(),
                }))
            }
            Err(ureq::Error::Status(code, _)) => Err(VTError::Network(format!("HTTP {code}"))),
            Err(e) => Err(VTError::Network(e.to_string())),
        }
    }

    pub fn verify_key(&self) -> (String, String) {
        if self.api_key.trim().is_empty() {
            return ("sem_chave".into(), "Nenhuma chave configurada".into());
        }
        let url = format!("{}/users/current", self.base_url);
        match self.agent.get(&url).set("x-apikey", &self.api_key).call() {
            Ok(_) => ("ok".into(), "Chave válida".into()),
            Err(ureq::Error::Status(401, _)) => ("invalida".into(), "Chave rejeitada (401)".into()),
            Err(ureq::Error::Status(code, _)) => ("rede".into(), format!("HTTP {code}")),
            Err(e) => ("rede".into(), e.to_string()),
        }
    }

    /// Consulta reputacao de URL (id = base64url sem padding), com cache e orcamento.
    pub fn url_report(&self, target_url: &str) -> Result<Option<VTResult>, VTError> {
        let id = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(target_url.as_bytes());
        let conn = open_db(&self.db_path)?;
        if let Some(hit) = cache_get(&conn, "vt_url_cache", "url_id", &id) {
            return Ok(Some(hit));
        }
        self.check_key()?;
        let mut limiter = self.limiter.sibling();
        if limiter.remaining_today() == 0 {
            return Err(VTError::Quota);
        }
        if !limiter.wait_slot(None) {
            let cd = limiter.cooldown_remaining();
            if cd > 0 {
                return Err(VTError::RateLimited(format!(
                    "cooldown de {cd}s (Retry-After)"
                )));
            }
            return Err(VTError::Quota);
        }
        limiter.consume();
        let url = format!("{}/urls/{}", self.base_url, id);
        match self.agent.get(&url).set("x-apikey", &self.api_key).call() {
            Ok(resp) => {
                let body: Value = resp
                    .into_json()
                    .map_err(|e| VTError::Parse(e.to_string()))?;
                let stats = body["data"]["attributes"]["last_analysis_stats"].clone();
                let result = VTResult::from_stats(&id, &stats, body);
                cache_put(&conn, "vt_url_cache", &id, &result, Some(target_url));
                Ok(Some(result))
            }
            Err(ureq::Error::Status(404, _)) => Ok(Some(VTResult {
                id,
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
            Err(ureq::Error::Status(401, _)) => Err(VTError::Auth("401".into())),
            Err(ureq::Error::Status(429, resp)) => {
                let ra = retry_after_secs(&resp);
                if let Some(secs) = ra {
                    limiter.note_retry_after(secs);
                }
                Err(VTError::RateLimited(match ra {
                    Some(secs) => format!("429 (Retry-After: {secs}s)"),
                    None => "429".into(),
                }))
            }
            Err(ureq::Error::Status(code, _)) => Err(VTError::Network(format!("HTTP {code}"))),
            Err(e) => Err(VTError::Network(e.to_string())),
        }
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
    let mut limiter = client.limiter.sibling();
    for (idx, (sha, path)) in items.iter().take(scan_cap).enumerate() {
        if task.map(|t| t.cancelled()).unwrap_or(false) {
            rep.pending_quota += total.saturating_sub(idx);
            break;
        }
        progress(idx + 1, total, &format!("VirusTotal {}/{}", idx + 1, total));
        match client.lookup_hash(sha) {
            Ok(Some(r)) => {
                let desconhecido = r.status == "nao_encontrado";
                // Envia mesmo quando o "nao_encontrado" veio do cache: senao o registro antigo
                // (24h) impediria o reenvio/consulta do arquivo.
                if desconhecido && allow_upload {
                    if let Some(p) = path {
                        if limiter.remaining_today() > 0 {
                            match client.upload_file(p, sha) {
                                Ok(Some(up)) => {
                                    rep.uploaded += 1;
                                    let mut up = up;
                                    up.from_cache = false;
                                    rep.results.push(up);
                                    continue;
                                }
                                Ok(None) => {}
                                Err(VTError::Quota) => {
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
            Err(VTError::Quota) => {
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

pub fn has_vt_key(cfg: &crate::core::config::Config) -> bool {
    !cfg.get_secret("vt_api_key").trim().is_empty()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicU64, Ordering};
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
                let code = resp.code;
                let reason = match code {
                    200 => "OK",
                    401 => "Unauthorized",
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
        });
        (format!("http://{}", addr), hits, handle)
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
        // roundtrip: o arquivo gravado e valido e traz dia/contador/janela
        let texto = std::fs::read_to_string(&usage).unwrap();
        let u: UsageFile = serde_json::from_str(&texto).unwrap();
        assert_eq!(u.day, day_string(1_700_000_000));
        assert_eq!(u.used, 2);
        assert_eq!(u.recent.len(), 2);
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
}
