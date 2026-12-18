//! Cliente VirusTotal API v3: orcamento diario, rate limit, cache SQLite e consulta de hash/URL.
use crate::core::tasks::TaskCtx;
use base64::Engine;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::fmt;
use std::path::{Path, PathBuf};
use std::time::Duration;

#[derive(Debug, Clone)]
pub enum VTError {
    Auth(String),
    RateLimited(String),
    Quota,
    Network(String),
    Parse(String),
}

impl fmt::Display for VTError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            VTError::Auth(s) => write!(f, "chave do VirusTotal invalida ({s})"),
            VTError::RateLimited(s) => write!(f, "limite do VirusTotal atingido ({s})"),
            VTError::Quota => write!(f, "orcamento diario do VirusTotal esgotado"),
            VTError::Network(s) => write!(f, "falha de rede: {s}"),
            VTError::Parse(s) => write!(f, "resposta invalida do VirusTotal: {s}"),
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
        let status = if malicious > 0 { "malicioso" } else if suspicious > 0 { "suspeito" } else { "limpo" };
        Self {
            id: id.to_string(),
            status: status.into(),
            malicious, suspicious, undetected, harmless, engines,
            fetched_at: Utc::now().to_rfc3339(),
            raw,
            from_cache: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct UsageFile {
    day: String,
    used: u32,
}

fn day_string(epoch_secs: u64) -> String {
    DateTime::from_timestamp(epoch_secs as i64, 0).map(|d| d.format("%Y-%m-%d").to_string()).unwrap_or_else(|| "1970-01-01".into())
}

/// Limite de 4 req/min + orcamento diario persistido em JSON. Clock injetavel para testes.
pub struct RateLimiter {
    pub rpm: u32,
    pub daily_budget: u32,
    usage_path: PathBuf,
    clock: Box<dyn Fn() -> u64 + Send + Sync>,
    timestamps: VecDeque<u64>,
    used_today: u32,
    day: String,
}

impl RateLimiter {
    pub fn new(rpm: u32, daily_budget: u32, usage_path: PathBuf) -> Self {
        Self::with_clock(rpm, daily_budget, usage_path, Box::new(|| Utc::now().timestamp().max(0) as u64))
    }

    pub fn with_clock(rpm: u32, daily_budget: u32, usage_path: PathBuf, clock: Box<dyn Fn() -> u64 + Send + Sync>) -> Self {
        let now = clock();
        let mut rl = Self { rpm, daily_budget, usage_path, clock, timestamps: VecDeque::new(), used_today: 0, day: day_string(now) };
        rl.load_usage();
        rl
    }

    fn now(&self) -> u64 { (self.clock)() }

    fn load_usage(&mut self) {
        if let Ok(text) = std::fs::read_to_string(&self.usage_path) {
            if let Ok(u) = serde_json::from_str::<UsageFile>(&text) {
                if u.day == self.day {
                    self.used_today = u.used;
                }
            }
        }
    }

    fn save_usage(&self) {
        if let Some(parent) = self.usage_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let u = UsageFile { day: self.day.clone(), used: self.used_today };
        if let Ok(s) = serde_json::to_string(&u) {
            let _ = std::fs::write(&self.usage_path, s);
        }
    }

    pub fn refresh_day(&mut self) {
        let d = day_string(self.now());
        if d != self.day {
            self.day = d;
            self.used_today = 0;
            self.save_usage();
        }
    }

    pub fn remaining_today(&mut self) -> u32 {
        self.refresh_day();
        self.daily_budget.saturating_sub(self.used_today)
    }

    fn recent_count(&mut self) -> u32 {
        let now = self.now();
        while let Some(&t) = self.timestamps.front() {
            if now.saturating_sub(t) >= 60 {
                self.timestamps.pop_front();
            } else {
                break;
            }
        }
        self.timestamps.len() as u32
    }

    pub fn can_consume(&mut self) -> bool {
        self.refresh_day();
        self.used_today < self.daily_budget && self.recent_count() < self.rpm
    }

    pub fn consume(&mut self) {
        self.refresh_day();
        self.timestamps.push_back(self.now());
        self.used_today += 1;
        self.save_usage();
    }

    /// Espera ate haver slot de rate limit (respeitando cancelamento). Retorna false se cancelado.
    pub fn wait_slot(&mut self, task: Option<&TaskCtx>) -> bool {
        loop {
            self.refresh_day();
            if self.recent_count() < self.rpm {
                return true;
            }
            if let Some(t) = task {
                if t.cancelled() { return false; }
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
    let row: Option<(String, i64, i64, i64, i64, i64, String, String)> = conn.query_row(&sql, params![id], |r| {
        Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?))
    }).optional().ok().flatten();
    let (status, malicious, suspicious, undetected, harmless, engines, raw_json, fetched_at) = row?;
    let fetched = DateTime::parse_from_rfc3339(&fetched_at).ok()?.with_timezone(&Utc);
    let age = Utc::now().signed_duration_since(fetched);
    let ttl = if status == "nao_encontrado" || status == "enviado" { ChronoDuration::hours(24) } else { ChronoDuration::days(7) };
    if age > ttl {
        return None;
    }
    Some(VTResult {
        id: id.to_string(), status, malicious, suspicious, undetected, harmless, engines,
        fetched_at, raw: serde_json::from_str(&raw_json).unwrap_or(Value::Null), from_cache: true,
    })
}

fn cache_put(conn: &Connection, table: &str, key_col: &str, r: &VTResult, extra_url: Option<&str>) {
    let raw = serde_json::to_string(&r.raw).unwrap_or_else(|_| "null".into());
    if table == "vt_url_cache" {
        let _ = conn.execute(
            "INSERT INTO vt_url_cache (url_id, status, malicious, suspicious, undetected, harmless, engines, raw_json, fetched_at, url) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)
             ON CONFLICT(url_id) DO UPDATE SET status=?2, malicious=?3, suspicious=?4, undetected=?5, harmless=?6, engines=?7, raw_json=?8, fetched_at=?9, url=?10",
            params![r.id, r.status, r.malicious, r.suspicious, r.undetected, r.harmless, r.engines, raw, r.fetched_at, extra_url.unwrap_or("")],
        );
    } else {
        let _ = conn.execute(
            "INSERT INTO vt_cache (sha256, status, malicious, suspicious, undetected, harmless, engines, raw_json, fetched_at) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)
             ON CONFLICT(sha256) DO UPDATE SET status=?2, malicious=?3, suspicious=?4, undetected=?5, harmless=?6, engines=?7, raw_json=?8, fetched_at=?9",
            params![r.id, r.status, r.malicious, r.suspicious, r.undetected, r.harmless, r.engines, raw, r.fetched_at],
        );
    }
    let _ = key_col;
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
        let agent = ureq::AgentBuilder::new().timeout(Duration::from_secs(20)).build();
        Self { api_key: api_key.into(), limiter, db_path, base_url: "https://www.virustotal.com/api/v3".into(), agent }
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
        let mut limiter = RateLimiter::new(self.limiter.rpm, self.limiter.daily_budget, self.limiter.usage_path.clone());
        if limiter.remaining_today() == 0 {
            return Err(VTError::Quota);
        }
        if !limiter.wait_slot(None) {
            return Err(VTError::Quota);
        }
        limiter.consume();
        let url = format!("{}/files/{}", self.base_url, sha256);
        match self.agent.get(&url).set("x-apikey", &self.api_key).call() {
            Ok(resp) => {
                let body: Value = resp.into_json().map_err(|e| VTError::Parse(e.to_string()))?;
                let stats = body["data"]["attributes"]["last_analysis_stats"].clone();
                let result = VTResult::from_stats(sha256, &stats, body);
                cache_put(&conn, "vt_cache", "sha256", &result, None);
                Ok(Some(result))
            }
            Err(ureq::Error::Status(404, _)) => {
                let result = VTResult {
                    id: sha256.to_string(), status: "nao_encontrado".into(), malicious: 0, suspicious: 0, undetected: 0, harmless: 0, engines: 0,
                    fetched_at: Utc::now().to_rfc3339(), raw: json!({}), from_cache: false,
                };
                cache_put(&conn, "vt_cache", "sha256", &result, None);
                Ok(Some(result))
            }
            Err(ureq::Error::Status(401, _)) => Err(VTError::Auth("401".into())),
            Err(ureq::Error::Status(429, _)) => Err(VTError::RateLimited("429".into())),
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
        let mut limiter = RateLimiter::new(self.limiter.rpm, self.limiter.daily_budget, self.limiter.usage_path.clone());
        if limiter.remaining_today() == 0 {
            return Err(VTError::Quota);
        }
        if !limiter.wait_slot(None) {
            return Err(VTError::Quota);
        }
        limiter.consume();
        let data = std::fs::read(path).map_err(|e| VTError::Network(e.to_string()))?;
        let boundary = format!("----PCSentinel{}", std::process::id());
        let fname = path.file_name().and_then(|s| s.to_str()).unwrap_or("arquivo.bin");
        let mut body: Vec<u8> = Vec::new();
        body.extend_from_slice(format!("--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{fname}\"\r\nContent-Type: application/octet-stream\r\n\r\n").as_bytes());
        body.extend_from_slice(&data);
        body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
        let url = format!("{}/files", self.base_url);
        match self.agent.post(&url).set("x-apikey", &self.api_key).set("content-type", &format!("multipart/form-data; boundary={boundary}")).send_bytes(&body) {
            Ok(resp) => {
                let parsed: Value = resp.into_json().unwrap_or(Value::Null);
                let id = parsed["data"]["id"].as_str().unwrap_or(sha256).to_string();
                let result = VTResult {
                    id, status: "enviado".into(), malicious: 0, suspicious: 0, undetected: 0, harmless: 0, engines: 0,
                    fetched_at: Utc::now().to_rfc3339(), raw: parsed, from_cache: false,
                };
                let conn = open_db(&self.db_path)?;
                cache_put(&conn, "vt_cache", "sha256", &result, None);
                Ok(Some(result))
            }
            Err(ureq::Error::Status(401, _)) => Err(VTError::Auth("401".into())),
            Err(ureq::Error::Status(429, _)) => Err(VTError::RateLimited("429".into())),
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
        let mut limiter = RateLimiter::new(self.limiter.rpm, self.limiter.daily_budget, self.limiter.usage_path.clone());
        if limiter.remaining_today() == 0 {
            return Err(VTError::Quota);
        }
        if !limiter.wait_slot(None) { return Err(VTError::Quota); }
        limiter.consume();
        let url = format!("{}/urls/{}", self.base_url, id);
        match self.agent.get(&url).set("x-apikey", &self.api_key).call() {
            Ok(resp) => {
                let body: Value = resp.into_json().map_err(|e| VTError::Parse(e.to_string()))?;
                let stats = body["data"]["attributes"]["last_analysis_stats"].clone();
                let result = VTResult::from_stats(&id, &stats, body);
                cache_put(&conn, "vt_url_cache", "url_id", &result, Some(target_url));
                Ok(Some(result))
            }
            Err(ureq::Error::Status(404, _)) => Ok(Some(VTResult {
                id, status: "nao_encontrado".into(), malicious: 0, suspicious: 0, undetected: 0, harmless: 0, engines: 0,
                fetched_at: Utc::now().to_rfc3339(), raw: json!({}), from_cache: false,
            })),
            Err(ureq::Error::Status(401, _)) => Err(VTError::Auth("401".into())),
            Err(ureq::Error::Status(429, _)) => Err(VTError::RateLimited("429".into())),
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
    let mut limiter = RateLimiter::new(client.limiter.rpm, client.limiter.daily_budget, client.limiter.usage_path.clone());
    for (idx, (sha, path)) in items.iter().take(scan_cap).enumerate() {
        if task.map(|t| t.cancelled()).unwrap_or(false) {
            rep.pending_quota += total.saturating_sub(idx);
            break;
        }
        progress(idx + 1, total, &format!("VirusTotal {}/{}", idx + 1, total));
        match client.lookup_hash(sha) {
            Ok(Some(r)) => {
                if r.from_cache {
                    rep.cached += 1;
                } else if r.status == "nao_encontrado" && allow_upload {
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
                                Err(e) => rep.errors.push(e.to_string()),
                            }
                        } else {
                            rep.pending_quota += total.saturating_sub(idx);
                            break;
                        }
                    }
                }
                if r.status == "nao_encontrado" {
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

    fn tmp(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("pcs-vt-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    fn mock_server(responses: Vec<(u16, String)>) -> (String, Arc<AtomicU64>, std::thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicU64::new(0));
        let hits2 = hits.clone();
        let handle = std::thread::spawn(move || {
            for (code, body) in responses {
                let Ok((mut stream, _)) = listener.accept() else { break; };
                let mut buf = [0u8; 4096];
                let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
                let _ = stream.read(&mut buf);
                hits2.fetch_add(1, Ordering::SeqCst);
                let reason = match code { 200 => "OK", 401 => "Unauthorized", 404 => "Not Found", 429 => "Too Many Requests", _ => "Error" };
                let resp = format!("HTTP/1.1 {code} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            }
        });
        (format!("http://{}", addr), hits, handle)
    }

    #[test]
    fn rate_limiter_4_per_min_and_daily_budget() {
        let dir = tmp("rl");
        let now = Arc::new(AtomicU64::new(1_700_000_000));
        let n2 = now.clone();
        let mut rl = RateLimiter::with_clock(4, 5, dir.join("usage.json"), Box::new(move || n2.load(Ordering::SeqCst)));
        for _ in 0..4 { assert!(rl.can_consume()); rl.consume(); }
        assert!(!rl.can_consume(), "5a req no mesmo minuto deve bloquear");
        now.fetch_add(61, Ordering::SeqCst);
        assert!(rl.can_consume());
        rl.consume(); // 5a do dia = orcamento total
        assert_eq!(rl.remaining_today(), 0);
        assert!(!rl.can_consume());
        // persistencia em disco
        let rl2 = RateLimiter::with_clock(4, 5, dir.join("usage.json"), Box::new({
            let n3 = now.clone();
            move || n3.load(Ordering::SeqCst)
        }));
        assert_eq!(rl2.used_today, 5);
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn vt_json(malicious: i64, suspicious: i64) -> String {
        json!({"data":{"attributes":{"last_analysis_stats":{"malicious":malicious,"suspicious":suspicious,"undetected":60,"harmless":10}}}}).to_string()
    }

    #[test]
    fn vt_cache_hit_no_quota_and_429_auth() {
        let dir = tmp("client");
        let body = vt_json(0, 0);
        let (base, hits, handle) = mock_server(vec![(200, body.clone()), (429, "{}".into()), (401, "{}".into())]);
        let usage = dir.join("usage.json");
        let db = dir.join("scans.db");
        let lim = RateLimiter::with_clock(4, 10, usage.clone(), Box::new(|| 1_700_000_000));
        let client = VTClient::new("chave-teste", lim, db.clone()).with_base_url(&base);
        let r1 = client.lookup_hash("a".repeat(64).as_str()).unwrap().unwrap();
        assert_eq!(r1.status, "limpo");
        assert!(!r1.from_cache);
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        // segunda consulta deve sair do cache, sem consumir cota
        let client_zero = VTClient::new("chave-teste", RateLimiter::with_clock(4, 0, usage.clone(), Box::new(|| 1_700_000_000)), db.clone()).with_base_url(&base);
        let r2 = client_zero.lookup_hash("a".repeat(64).as_str()).unwrap().unwrap();
        assert!(r2.from_cache);
        assert_eq!(hits.load(Ordering::SeqCst), 1, "cache hit nao pode chamar HTTP");
        // hash novo com 429 -> RateLimited
        let lim2 = RateLimiter::with_clock(4, 10, usage.clone(), Box::new(|| 1_700_000_100));
        let c2 = VTClient::new("chave-teste", lim2, db.clone()).with_base_url(&base);
        let e = c2.lookup_hash("b".repeat(64).as_str()).unwrap_err();
        assert!(matches!(e, VTError::RateLimited(_)), "esperado RateLimited, veio {e:?}");
        // verify_key com 401 -> invalida
        let v = c2.verify_key();
        assert_eq!(v.0, "invalida");
        let _ = handle.join();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn scan_pauses_on_quota() {
        let dir = tmp("quota");
        let usage = dir.join("usage.json");
        let lim = RateLimiter::with_clock(4, 0, usage, Box::new(|| 1_700_000_000));
        let client = VTClient::new("chave", lim, dir.join("scans.db")).with_base_url("http://127.0.0.1:1");
        let items: Vec<(String, Option<PathBuf>)> = (0..5).map(|i| (format!("{:064x}", i), None)).collect();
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
