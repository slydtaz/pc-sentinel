//! Central de atualizacoes: checkers paralelos, comparacao de versoes e relatorio.
use crate::core::config::Config;
use crate::core::virustotal::KeyPool;
use crate::core::{hydra, paths, proc, tron, windows_tools};
use chrono::{Local, NaiveDate};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::cmp::Ordering;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

const UA: &str = "pc-sentinel/1.0 (+https://github.com/slydtaz/pc-sentinel)";
const GH_API: &str = "https://api.github.com";
const VT_API: &str = "https://www.virustotal.com/api/v3";
const EOL_RUST: &str = "https://endoflife.date/api/rust.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateItem {
    pub id: String,
    pub nome: String,
    #[serde(default)]
    pub instalado: String,
    #[serde(default)]
    pub disponivel: String,
    /// ok | atualizacao_disponivel | desatualizado | nao_configurado | erro | sem_conexao | informativo
    pub status: String,
    #[serde(default)]
    pub detalhe: String,
    #[serde(default)]
    pub url: String,
    pub verificado_em: String,
}

impl UpdateItem {
    pub fn is_problem(&self) -> bool {
        matches!(
            self.status.as_str(),
            "atualizacao_disponivel" | "desatualizado" | "erro" | "sem_conexao"
        )
    }
    pub fn badge(&self) -> &'static str {
        match self.status.as_str() {
            "ok" => "OK",
            "atualizacao_disponivel" => "Atualização disponível",
            "desatualizado" => "Desatualizado",
            "nao_configurado" => "Não configurado",
            "sem_conexao" => "Sem conexão",
            "erro" => "Erro",
            _ => "Informativo",
        }
    }
    pub fn color(&self) -> eframe::egui::Color32 {
        use eframe::egui::Color32;
        match self.status.as_str() {
            "ok" => Color32::from_rgb(80, 200, 120),
            "atualizacao_disponivel" => Color32::from_rgb(120, 180, 255),
            "desatualizado" => Color32::from_rgb(245, 190, 80),
            "nao_configurado" | "informativo" => Color32::from_rgb(150, 165, 185),
            _ => Color32::from_rgb(255, 100, 100),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UpdatesReport {
    pub checked_at: String,
    pub items: Vec<UpdateItem>,
    #[serde(default)]
    pub changed: Vec<String>,
}

impl UpdatesReport {
    pub fn available_count(&self) -> usize {
        self.items
            .iter()
            .filter(|i| i.status == "atualizacao_disponivel" || i.status == "desatualizado")
            .count()
    }
}

// ------------------------- Versoes -------------------------

/// Extrai a primeira sequencia numerica pontuada (ex.: "v13.0.0" -> [13,0,0]; "rustc 1.99.1 (...)" -> [1,99,1]).
pub fn parse_version(s: &str) -> Option<Vec<u64>> {
    let mut cur = String::new();
    let mut parts: Vec<u64> = Vec::new();
    for ch in s.chars() {
        if ch.is_ascii_digit() {
            cur.push(ch);
        } else if ch == '.' && !cur.is_empty() {
            parts.push(cur.parse().ok()?);
            cur.clear();
        } else if !cur.is_empty() {
            break;
        }
    }
    if !cur.is_empty() {
        parts.push(cur.parse().ok()?);
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts)
    }
}

pub fn compare_versions(a: &str, b: &str) -> Option<Ordering> {
    let va = parse_version(a)?;
    let vb = parse_version(b)?;
    let n = va.len().max(vb.len());
    for i in 0..n {
        let x = va.get(i).copied().unwrap_or(0);
        let y = vb.get(i).copied().unwrap_or(0);
        match x.cmp(&y) {
            Ordering::Equal => continue,
            ord => return Some(ord),
        }
    }
    Some(Ordering::Equal)
}

fn version_item(
    id: &str,
    nome: &str,
    installed: &str,
    remote: &str,
    url: &str,
    extra: &str,
) -> UpdateItem {
    let now = Local::now().to_rfc3339();
    let (status, detalhe) = match compare_versions(installed, remote) {
        Some(Ordering::Less) => (
            "atualizacao_disponivel".to_string(),
            format!("Instalado {installed}; disponível {remote}.{extra}"),
        ),
        Some(Ordering::Equal) => (
            "ok".to_string(),
            format!("Atualizado ({installed}).{extra}"),
        ),
        Some(Ordering::Greater) => (
            "ok".to_string(),
            format!("Instalado {installed} é mais novo que o release remoto {remote}.{extra}"),
        ),
        None => (
            "informativo".to_string(),
            format!("Não foi possível comparar '{installed}' com '{remote}'.{extra}"),
        ),
    };
    UpdateItem {
        id: id.into(),
        nome: nome.into(),
        instalado: installed.into(),
        disponivel: remote.into(),
        status,
        detalhe,
        url: url.into(),
        verificado_em: now,
    }
}

// ------------------------- HTTP -------------------------

fn agent() -> ureq::Agent {
    ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(6))
        .timeout(Duration::from_secs(15))
        .build()
}

fn get_json(
    agent: &ureq::Agent,
    url: &str,
    headers: &[(&str, &str)],
) -> Result<Value, (u16, String)> {
    let mut req = agent.get(url).set("User-Agent", UA);
    for (k, v) in headers {
        req = req.set(k, v);
    }
    match req.call() {
        Ok(resp) => {
            // Limite de 4 MB: resposta gigante/MITM nao pode esgotar a memoria do app.
            let reader = resp.into_reader().take(4 * 1024 * 1024);
            serde_json::from_reader::<_, Value>(reader)
                .map_err(|e| (0, format!("JSON inválido: {e}")))
        }
        Err(ureq::Error::Status(code, resp)) => {
            let mut buf = Vec::new();
            let _ = resp.into_reader().take(4096).read_to_end(&mut buf);
            let text = String::from_utf8_lossy(&buf).into_owned();
            Err((code, text.chars().take(240).collect()))
        }
        Err(e) => Err((0, e.to_string())),
    }
}

/// Primeiros 10 caracteres (data ISO) sem fatiar por byte (seguro para UTF-8).
fn date_prefix(s: &str) -> String {
    s.chars().take(10).collect()
}

/// Interpreta a resposta de `GET /repos/{owner}/{repo}/releases/latest`.
pub fn parse_github_release(v: &Value) -> Option<(String, String, String)> {
    let tag = v["tag_name"].as_str()?.trim().to_string();
    if tag.is_empty() {
        return None;
    }
    let published = v["published_at"].as_str().unwrap_or("").to_string();
    let url = v["html_url"].as_str().unwrap_or("").to_string();
    let body = v["body"].as_str().unwrap_or("").to_string();
    let _ = body;
    Some((tag, published, url))
}

/// Um release do GitHub (vindo da **lista** de releases, nao do "latest").
#[derive(Debug, Clone)]
pub struct GhRelease {
    pub tag: String,
    pub published: String,
    pub url: String,
    pub prerelease: bool,
    pub draft: bool,
}

/// Interpreta `GET /repos/{owner}/{repo}/releases` (lista).
pub fn parse_github_releases(v: &Value) -> Vec<GhRelease> {
    let Some(arr) = v.as_array() else {
        return Vec::new();
    };
    arr.iter()
        .filter_map(|it| {
            let tag = it["tag_name"].as_str()?.trim().to_string();
            if tag.is_empty() {
                return None;
            }
            Some(GhRelease {
                tag,
                published: it["published_at"].as_str().unwrap_or("").to_string(),
                url: it["html_url"].as_str().unwrap_or("").to_string(),
                prerelease: it["prerelease"].as_bool().unwrap_or(false),
                draft: it["draft"].as_bool().unwrap_or(false),
            })
        })
        .collect()
}

/// Busca a **lista** de releases (não só o "latest").
///
/// O repositorio do Hydra publica a linha 4.x (Electron) e a 5.x (Neo) no mesmo
/// lugar: `/releases/latest` devolve a 4.x mesmo havendo 5.x mais nova.
pub fn github_releases(
    agent: &ureq::Agent,
    base: &str,
    repo: &str,
) -> Result<Vec<GhRelease>, (u16, String)> {
    let url = format!(
        "{}/repos/{}/releases?per_page=30",
        base.trim_end_matches('/'),
        repo
    );
    let v = get_json(agent, &url, &[("Accept", "application/vnd.github+json")])?;
    Ok(parse_github_releases(&v))
}

/// Maior versao **estavel** de uma linhagem (`lineage` = major esperado).
///
/// `lineage = Some(5)` => maior 5.x estavel. `None` => maior estavel geral.
/// Rascunhos e pre-releases nunca entram.
pub fn pick_release(releases: &[GhRelease], lineage: Option<u64>) -> Option<&GhRelease> {
    let mut best: Option<&GhRelease> = None;
    for r in releases.iter().filter(|r| !r.draft && !r.prerelease) {
        let Some(v) = parse_version(&r.tag) else {
            continue;
        };
        if let Some(major) = lineage {
            if v.first().copied() != Some(major) {
                continue;
            }
        }
        let is_better = match best {
            None => true,
            Some(b) => {
                let bv = parse_version(&b.tag).unwrap_or_default();
                match compare_vec(&v, &bv) {
                    Some(std::cmp::Ordering::Greater) => true,
                    Some(std::cmp::Ordering::Equal) => r.published > b.published,
                    _ => false,
                }
            }
        };
        if is_better {
            best = Some(r);
        }
    }
    best
}

/// Compara dois vetores de versao (preenche com zero).
fn compare_vec(a: &[u64], b: &[u64]) -> Option<std::cmp::Ordering> {
    let n = a.len().max(b.len());
    for i in 0..n {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        match x.cmp(&y) {
            std::cmp::Ordering::Equal => continue,
            ord => return Some(ord),
        }
    }
    Some(std::cmp::Ordering::Equal)
}

/// Formata um timestamp (RFC3339) no formato local curto "AAAA-MM-DD HH:MM".
pub fn format_stamp(stamp: &str) -> String {
    let s = stamp.trim();
    if s.is_empty() {
        return "—".into();
    }
    if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(s) {
        return dt
            .with_timezone(&Local)
            .format("%Y-%m-%d %H:%M")
            .to_string();
    }
    // Sem fuso: "2026-12-19T09:31:42" -> "2026-12-19 09:31".
    let head: String = s.chars().take(16).collect();
    let head = head.replace('T', " ");
    if head.len() >= 16 {
        head
    } else {
        s.to_string()
    }
}

pub fn github_latest(
    agent: &ureq::Agent,
    base: &str,
    repo: &str,
) -> Result<(String, String, String), (u16, String)> {
    let url = format!(
        "{}/repos/{}/releases/latest",
        base.trim_end_matches('/'),
        repo
    );
    let v = get_json(agent, &url, &[("Accept", "application/vnd.github+json")])?;
    parse_github_release(&v).ok_or((0, "resposta sem tag_name".into()))
}

fn check_github_version(
    id: &str,
    nome: &str,
    repo: &str,
    installed: Option<&str>,
    missing_detail: &str,
    base: &str,
) -> UpdateItem {
    let now = Local::now().to_rfc3339();
    let html_url = format!("https://github.com/{repo}/releases/latest");
    let Some(inst) = installed.filter(|s| !s.trim().is_empty() && *s != "?") else {
        return UpdateItem {
            id: id.into(),
            nome: nome.into(),
            instalado: String::new(),
            disponivel: String::new(),
            status: "nao_configurado".into(),
            detalhe: missing_detail.into(),
            url: html_url,
            verificado_em: now,
        };
    };
    let ag = agent();
    match github_latest(&ag, base, repo) {
        Ok((tag, published, url)) => {
            let extra = if published.is_empty() { String::new() } else { format!(" Publicado em {}.", date_prefix(&published)) };
            version_item(id, nome, inst, &tag, if url.is_empty() { &html_url } else { &url }, &extra)
        }
        Err((404, _)) => UpdateItem {
            id: id.into(), nome: nome.into(), instalado: inst.into(), disponivel: String::new(),
            status: "informativo".into(),
            detalhe: format!("Instalado {inst}; nenhum release estável encontrado no GitHub (HTTP 404) — o repositório pode não ter releases ou a fonte mudou de nome."),
            url: html_url, verificado_em: now,
        },
        Err((code, msg)) => UpdateItem {
            id: id.into(), nome: nome.into(), instalado: inst.into(), disponivel: String::new(),
            status: "sem_conexao".into(), detalhe: format!("Não foi possível consultar o GitHub (HTTP {code}): {msg}"),
            url: html_url, verificado_em: now,
        },
    }
}

// ------------------------- Windows EOL (tabela por build) -------------------------

struct BuildSupport {
    build: u32,
    nome: &'static str,
    eol: &'static str,
    esu: Option<&'static str>,
}

const WINDOWS_TABLE: &[BuildSupport] = &[
    BuildSupport {
        build: 19045,
        nome: "Windows 10 22H2",
        eol: "2025-10-14",
        esu: Some("2026-10-13"),
    },
    BuildSupport {
        build: 19044,
        nome: "Windows 10 21H2",
        eol: "2023-06-13",
        esu: None,
    },
    BuildSupport {
        build: 19043,
        nome: "Windows 10 21H1",
        eol: "2022-12-13",
        esu: None,
    },
    BuildSupport {
        build: 19042,
        nome: "Windows 10 20H2",
        eol: "2022-05-10",
        esu: None,
    },
    BuildSupport {
        build: 19041,
        nome: "Windows 10 2004/20H1",
        eol: "2021-12-14",
        esu: None,
    },
    BuildSupport {
        build: 22000,
        nome: "Windows 11 21H2",
        eol: "2023-10-10",
        esu: None,
    },
    BuildSupport {
        build: 22621,
        nome: "Windows 11 22H2",
        eol: "2024-10-08",
        esu: None,
    },
    BuildSupport {
        build: 22631,
        nome: "Windows 11 23H2 (Home/Pro)",
        eol: "2025-11-11",
        esu: None,
    },
    BuildSupport {
        build: 26100,
        nome: "Windows 11 24H2 (Home/Pro)",
        eol: "2026-10-13",
        esu: Some("2027-10-12"),
    },
    BuildSupport {
        build: 26200,
        nome: "Windows 11 25H2 (Home/Pro)",
        eol: "2027-10-12",
        esu: None,
    },
];

fn parse_date(s: &str) -> Option<NaiveDate> {
    NaiveDate::parse_from_str(s, "%Y-%m-%d").ok()
}

/// Avalia o build do Windows contra a tabela embutida (puro para testes).
pub fn evaluate_windows_build(build: u32, ubr: Option<u32>, today: NaiveDate) -> (String, String) {
    let Some(info) = WINDOWS_TABLE.iter().find(|b| b.build == build) else {
        return ("informativo".into(), format!("Build {build} não está na tabela embutida de suporte; verifique o ciclo de vida oficial da Microsoft."));
    };
    let ubr_s = ubr.map(|u| format!(".{u}")).unwrap_or_default();
    let eol = parse_date(info.eol).unwrap_or(today);
    let esu = info.esu.and_then(parse_date);
    if today > eol {
        if let Some(esu_date) = esu {
            if today <= esu_date {
                return ("desatualizado".into(), format!("{} (build {build}{ubr_s}) saiu do suporte em {} — coberto apenas por ESU até {}. Planeje migração/atualização.", info.nome, info.eol, info.esu.unwrap()));
            }
            return ("desatualizado".into(), format!("{} (build {build}{ubr_s}) está SEM SUPORTE desde {} e o período de ESU terminou em {}. Sistema sem atualizações de segurança.", info.nome, info.eol, info.esu.unwrap()));
        }
        return (
            "desatualizado".into(),
            format!(
                "{} (build {build}{ubr_s}) está SEM SUPORTE desde {}.",
                info.nome, info.eol
            ),
        );
    }
    (
        "ok".into(),
        format!(
            "{} (build {build}{ubr_s}) com suporte até {}{}.",
            info.nome,
            info.eol,
            info.esu
                .map(|e| format!(" (ESU até {e})"))
                .unwrap_or_default()
        ),
    )
}

fn check_windows() -> UpdateItem {
    let now = Local::now().to_rfc3339();
    let script = "$k = Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion'; [pscustomobject]@{ build = [int]$k.CurrentBuild; ubr = [int]$k.UBR; display = [string]$k.DisplayVersion; product = [string]$k.ProductName }";
    let info = proc::run_ps_json(script, None, 20).ok();
    let build = info
        .as_ref()
        .and_then(|v| v["build"].as_u64())
        .map(|b| b as u32)
        .unwrap_or_else(paths::windows_build);
    let ubr = info
        .as_ref()
        .and_then(|v| v["ubr"].as_u64())
        .map(|u| u as u32);
    let product = info
        .as_ref()
        .and_then(|v| v["product"].as_str())
        .unwrap_or("Windows")
        .to_string();
    let display = info
        .as_ref()
        .and_then(|v| v["display"].as_str())
        .unwrap_or("")
        .to_string();
    let (status, detalhe) = evaluate_windows_build(build, ubr, Local::now().date_naive());
    UpdateItem {
        id: "windows".into(),
        nome: "Windows".into(),
        instalado: if build > 0 {
            format!(
                "{product} {display} (build {build}{})",
                ubr.map(|u| format!(".{u}")).unwrap_or_default()
            )
        } else {
            "desconhecido".into()
        },
        disponivel: String::new(),
        status,
        detalhe: detalhe.trim().to_string(),
        url: "https://learn.microsoft.com/windows/release-health/".into(),
        verificado_em: now,
    }
}

// ------------------------- Checkers -------------------------

fn check_defender() -> UpdateItem {
    let now = Local::now().to_rfc3339();
    let st = windows_tools::defender_status();
    if let Some(err) = st["error"].as_str() {
        return UpdateItem {
            id: "defender".into(),
            nome: "Microsoft Defender".into(),
            instalado: "".into(),
            disponivel: "".into(),
            status: "erro".into(),
            detalhe: format!("Falha ao consultar status: {err}"),
            url: String::new(),
            verificado_em: now,
        };
    }
    let sig = st["SignatureVersion"].as_str().unwrap_or("?").to_string();
    let age = st["SignatureAgeDays"].as_i64().unwrap_or(-1);
    let engine = st["EngineVersion"].as_str().unwrap_or("?").to_string();
    let rt = st["RealTimeProtectionEnabled"].as_bool().unwrap_or(false);
    let updated = st["SignatureLastUpdated"]
        .as_str()
        .unwrap_or("")
        .to_string();
    let (status, detalhe) = if age < 0 {
        (
            "informativo".to_string(),
            format!("Assinatura {sig}; idade desconhecida."),
        )
    } else if age > 3 {
        ("desatualizado".to_string(), format!("Assinaturas com {age} dias (limite recomendado: 3). Atualize em Ferramentas do Windows."))
    } else {
        (
            "ok".to_string(),
            format!(
                "Assinaturas atualizadas (idade {age} dia(s); proteção em tempo real: {}).",
                if rt { "ligada" } else { "desligada" }
            ),
        )
    };
    UpdateItem {
        id: "defender".into(),
        nome: "Microsoft Defender".into(),
        instalado: format!("Engine {engine} / assinatura {sig}"),
        disponivel: String::new(),
        status,
        detalhe,
        url: if updated.is_empty() {
            String::new()
        } else {
            format!("Última atualização: {updated}")
        },
        verificado_em: now,
    }
}

fn check_vt(cfg: &Config, base: &str) -> UpdateItem {
    let now = Local::now().to_rfc3339();
    let url = "https://www.virustotal.com/gui/my-apikey".to_string();
    // Pool com todas as chaves habilitadas (cada uma testada uma vez em /users/current).
    let pool = match KeyPool::from_config(cfg, paths::vt_usage_path()) {
        Ok(p) => p,
        Err(_) => {
            return UpdateItem {
                id: "virustotal".into(),
                nome: "VirusTotal API".into(),
                instalado: "sem chave".into(),
                disponivel: String::new(),
                status: "nao_configurado".into(),
                detalhe:
                    "Configure a chave em Configurações para habilitar a consulta por hash dos jogos."
                        .into(),
                url,
                verificado_em: now,
            };
        }
    };
    let checks = pool.probe_all(base);
    let total = checks.len();
    let ok = checks.iter().filter(|c| c.ok).count();
    let invalidas = checks.iter().filter(|c| c.status == "invalida").count();
    let em_cooldown = pool
        .slots
        .iter()
        .filter(|s| s.limiter.cooldown_remaining() > 0)
        .count();
    let outros = total.saturating_sub(ok + invalidas);
    let limite_429 = checks.iter().any(|c| c.detail.contains("429"));
    let (status, detalhe) = if ok > 0 {
        (
            "ok",
            format!(
                "{ok} de {total} chaves válidas; {invalidas} inválida(s), {em_cooldown} em cooldown, {outros} com erro."
            ),
        )
    } else if invalidas > 0 {
        // Detalhe sem nenhum fragmento do segredo: só rótulo e status HTTP.
        let mut dets: Vec<String> = Vec::new();
        for c in checks.iter().filter(|c| c.status == "invalida") {
            if !dets.contains(&c.detail) {
                dets.push(c.detail.clone());
            }
        }
        (
            "erro",
            format!(
                "Nenhuma das {total} chaves é válida. {invalidas} rejeitada(s) pelo VirusTotal. {}",
                dets.join(" ")
            ),
        )
    } else if limite_429 {
        (
            "desatualizado",
            format!(
                "O VirusTotal limitou as requisições (HTTP 429) em {total} chave(s); tente mais tarde."
            ),
        )
    } else {
        (
            "sem_conexao",
            format!(
                "Nenhuma das {total} chaves respondeu ao VirusTotal ({outros} erro(s) de comunicação)."
            ),
        )
    };
    UpdateItem {
        id: "virustotal".into(),
        nome: "VirusTotal API".into(),
        // Nunca gravar nem um fragmento da chave em relatorio/arquivo: o relatorio pode ser copiado e compartilhado.
        instalado: format!("{total} chave(s) habilitada(s) (protegidas por DPAPI)"),
        disponivel: String::new(),
        status: status.into(),
        detalhe,
        url,
        verificado_em: now,
    }
}

fn local_rust_version() -> Option<String> {
    // Nao busca `rustc` no PATH (app pode rodar elevado): usa o shim padrao do rustup, se existir.
    let exe = std::env::var("USERPROFILE").ok().map(|h| {
        PathBuf::from(h)
            .join(".cargo")
            .join("bin")
            .join("rustc.exe")
    })?;
    if !exe.is_file() {
        return None;
    }
    let r = proc::run_command(
        &exe.to_string_lossy(),
        &["--version".into()],
        None,
        &[],
        Some(Duration::from_secs(10)),
    );
    if !r.ok() {
        return None;
    }
    parse_version(&r.stdout).map(|v| {
        v.iter()
            .map(|x| x.to_string())
            .collect::<Vec<_>>()
            .join(".")
    })
}

fn local_ps_version() -> Option<String> {
    let r = proc::run_command(
        proc::ps_exe(),
        &[
            "-NoLogo".into(),
            "-NoProfile".into(),
            "-Command".into(),
            "$PSVersionTable.PSVersion.ToString()".into(),
        ],
        None,
        &[],
        Some(Duration::from_secs(15)),
    );
    if !r.ok() {
        return None;
    }
    parse_version(&r.stdout).map(|v| {
        v.iter()
            .map(|x| x.to_string())
            .collect::<Vec<_>>()
            .join(".")
    })
}

fn parse_rust_eol(v: &Value) -> Option<String> {
    let first = match v {
        Value::Array(a) => a.first()?.clone(),
        other => other.clone(),
    };
    first["latest"]
        .as_str()
        .map(|s| s.to_string())
        .or_else(|| first["cycle"].as_str().map(|c| format!("{c}.0")))
}

fn check_rust(eol_base: &str) -> UpdateItem {
    let now = Local::now().to_rfc3339();
    let url = "https://endoflife.date/rust".to_string();
    let Some(inst) = local_rust_version() else {
        return UpdateItem {
            id: "rust".into(),
            nome: "Rust (runtime de desenvolvimento)".into(),
            instalado: "não encontrado".into(),
            disponivel: String::new(),
            status: "nao_configurado".into(),
            detalhe: "rustc não está no PATH (não afeta o uso do executável pronto).".into(),
            url,
            verificado_em: now,
        };
    };
    let ag = agent();
    match get_json(&ag, eol_base, &[]) {
        Ok(v) => match parse_rust_eol(&v) {
            Some(remote) => version_item(
                "rust",
                "Rust (runtime de desenvolvimento)",
                &inst,
                &remote,
                &url,
                " Fonte: endoflife.date/api/rust.json.",
            ),
            None => UpdateItem {
                id: "rust".into(),
                nome: "Rust (runtime de desenvolvimento)".into(),
                instalado: inst,
                disponivel: String::new(),
                status: "informativo".into(),
                detalhe: "Resposta do endoflife.date sem campo de versão reconhecido.".into(),
                url,
                verificado_em: now,
            },
        },
        Err((code, msg)) => UpdateItem {
            id: "rust".into(),
            nome: "Rust (runtime de desenvolvimento)".into(),
            instalado: inst,
            disponivel: String::new(),
            status: "sem_conexao".into(),
            detalhe: format!("Não foi possível consultar endoflife.date (HTTP {code}): {msg}"),
            url,
            verificado_em: now,
        },
    }
}

fn check_powershell(base: &str) -> UpdateItem {
    let now = Local::now().to_rfc3339();
    let repo = "PowerShell/PowerShell";
    let html_url = format!("https://github.com/{repo}/releases/latest");
    let Some(inst) = local_ps_version() else {
        return UpdateItem {
            id: "powershell".into(),
            nome: "PowerShell".into(),
            instalado: "não encontrado".into(),
            disponivel: String::new(),
            status: "nao_configurado".into(),
            detalhe: "Não foi possível obter a versão do PowerShell.".into(),
            url: html_url,
            verificado_em: now,
        };
    };
    let ag = agent();
    match github_latest(&ag, base, repo) {
        Ok((tag, published, url)) => {
            // PowerShell no Windows pode ser 5.1 (nativo) enquanto o release é 7.x; comparacao ainda informativa.
            let mut item = version_item(
                "powershell",
                "PowerShell",
                &inst,
                &tag,
                if url.is_empty() { &html_url } else { &url },
                &if published.is_empty() {
                    String::new()
                } else {
                    format!(" Publicado em {}.", date_prefix(&published))
                },
            );
            if inst.starts_with("5.1") {
                item.detalhe
                    .push_str(" Você usa o Windows PowerShell 5.1; o PowerShell 7 é opcional.");
            }
            item
        }
        Err((404, _)) => UpdateItem {
            id: "powershell".into(),
            nome: "PowerShell".into(),
            instalado: inst,
            disponivel: String::new(),
            status: "informativo".into(),
            detalhe: "Nenhum release estável encontrado no GitHub (HTTP 404).".into(),
            url: html_url,
            verificado_em: now,
        },
        Err((code, msg)) => UpdateItem {
            id: "powershell".into(),
            nome: "PowerShell".into(),
            instalado: inst,
            disponivel: String::new(),
            status: "sem_conexao".into(),
            detalhe: format!("Não foi possível consultar o GitHub (HTTP {code}): {msg}"),
            url: html_url,
            verificado_em: now,
        },
    }
}

fn check_tron(installed: Option<&str>, base: &str) -> UpdateItem {
    check_github_version(
        "tron",
        "TronScript",
        "bmrf/tron",
        installed,
        "TronScript não detectado. Configure o caminho do Tron em Configurações.",
        base,
    )
}

/// Item do Hydra para um flavor especifico.
///
/// A versao disponivel vem da **lista** de releases do repositorio
/// `hydralauncher/hydra` (que publica a linha 4.x e a 5.x no mesmo lugar),
/// comparada com a mesma linhagem do que esta instalado.
fn check_hydra_flavor(
    id: &str,
    nome: &str,
    lineage: Option<u64>,
    installed: Option<&str>,
    base: &str,
) -> UpdateItem {
    let now = Local::now().to_rfc3339();
    let html_url = "https://github.com/hydralauncher/hydra/releases".to_string();
    let Some(inst) = installed
        .filter(|s| !s.trim().is_empty() && *s != "?")
        .map(|s| s.to_string())
    else {
        return UpdateItem {
            id: id.into(),
            nome: nome.into(),
            instalado: String::new(),
            disponivel: String::new(),
            status: "nao_configurado".into(),
            detalhe: format!("{nome} não detectado nesta máquina."),
            url: html_url,
            verificado_em: now,
        };
    };
    let ag = agent();
    let releases = match github_releases(&ag, base, "hydralauncher/hydra") {
        Ok(r) => r,
        Err((code, msg)) => {
            return UpdateItem {
                id: id.into(),
                nome: nome.into(),
                instalado: inst,
                disponivel: String::new(),
                status: "sem_conexao".into(),
                detalhe: format!(
                    "Não foi possível consultar a lista de releases do Hydra (HTTP {code}): {msg}"
                ),
                url: html_url,
                verificado_em: now,
            }
        }
    };
    let picked = pick_release(&releases, lineage);
    let Some(rel) = picked else {
        return UpdateItem {
            id: id.into(),
            nome: nome.into(),
            instalado: inst,
            disponivel: String::new(),
            status: "informativo".into(),
            detalhe: "Nenhum release estável encontrado na lista do repositório do Hydra."
                .to_string(),
            url: html_url,
            verificado_em: now,
        };
    };
    // A linha pode ter sido substituida: se a linhagem pedida nao existe mais,
    // o detalhe explica isso (sem comparar versoes de linhas diferentes).
    let mut extra = String::new();
    if let Some(major) = lineage {
        let da_linhagem = releases.iter().any(|r| {
            !r.draft
                && !r.prerelease
                && parse_version(&r.tag).and_then(|v| v.first().copied()) == Some(major)
        });
        if !da_linhagem {
            extra.push_str(&format!(
                " A linha {} pode ter sido substituída pela {} no repositório do Hydra.",
                major,
                parse_version(&rel.tag)
                    .and_then(|v| v.first().copied())
                    .unwrap_or(0)
            ));
        }
    }
    if !rel.published.is_empty() {
        extra.push_str(&format!(" Publicado em {}.", date_prefix(&rel.published)));
    }
    let url = if rel.url.is_empty() {
        html_url.clone()
    } else {
        rel.url.clone()
    };
    version_item(id, nome, &inst, &rel.tag, &url, &extra)
}

/// Verifica a versao do **proprio app** pela lista de releases do GitHub.
///
/// O `/releases/latest` ignora pre-lancamentos, entao nao serve para o canal
/// beta: aqui a lista completa e lida e a maior versao do canal e escolhida.
fn check_pc_sentinel(beta: bool, base: &str) -> UpdateItem {
    let now = Local::now().to_rfc3339();
    let html_url = "https://github.com/slydtaz/pc-sentinel/releases".to_string();
    let local = paths::app_version().to_string();
    let ag = agent();
    let url = format!(
        "{}/repos/slydtaz/pc-sentinel/releases?per_page=30",
        base.trim_end_matches('/')
    );
    let raw = match get_json(&ag, &url, &[("Accept", "application/vnd.github+json")]) {
        Ok(v) => v,
        Err((404, _)) => {
            return UpdateItem {
                id: "pc_sentinel".into(),
                nome: "PC Sentinel (este app)".into(),
                instalado: local,
                disponivel: String::new(),
                status: "informativo".into(),
                detalhe: "Nenhum release publicado ainda no repositório do app.".into(),
                url: html_url,
                verificado_em: now,
            }
        }
        Err((code, msg)) => {
            return UpdateItem {
                id: "pc_sentinel".into(),
                nome: "PC Sentinel (este app)".into(),
                instalado: local,
                disponivel: String::new(),
                status: "sem_conexao".into(),
                detalhe: format!(
                    "Não foi possível consultar os releases do app (HTTP {code}): {msg}"
                ),
                url: html_url,
                verificado_em: now,
            }
        }
    };
    let releases = crate::core::selfupdate::parse_releases(&raw);
    let releases = match releases.len() {
        0 => {
            return UpdateItem {
                id: "pc_sentinel".into(),
                nome: "PC Sentinel (este app)".into(),
                instalado: local,
                disponivel: String::new(),
                status: "informativo".into(),
                detalhe: "Nenhum release disponível no repositório do app.".into(),
                url: html_url,
                verificado_em: now,
            }
        }
        _ => releases,
    };
    let Some(rel) = crate::core::selfupdate::pick_release(&releases, beta) else {
        return UpdateItem {
            id: "pc_sentinel".into(),
            nome: "PC Sentinel (este app)".into(),
            instalado: local,
            disponivel: String::new(),
            status: "informativo".into(),
            detalhe: "Nenhum release disponível no repositório do app.".into(),
            url: html_url,
            verificado_em: now,
        };
    };
    let mut extra = format!(
        " Canal: {}. Fonte: lista de releases do GitHub.",
        if beta {
            "beta (inclui pré-lançamentos)"
        } else {
            "estável"
        }
    );
    if !rel.published.is_empty() {
        extra.push_str(&format!(" Publicado em {}.", date_prefix(&rel.published)));
    }
    version_item(
        "pc_sentinel",
        "PC Sentinel (este app)",
        &local,
        &rel.tag,
        if rel.url.is_empty() {
            &html_url
        } else {
            &rel.url
        },
        &extra,
    )
}

/// Config opcional de URLs (usado apenas em testes com servidores mock).
#[derive(Debug, Clone)]
pub struct UpdateSources {
    pub github_api: String,
    pub vt_api: String,
    pub rust_eol: String,
}

impl Default for UpdateSources {
    fn default() -> Self {
        Self {
            github_api: GH_API.into(),
            vt_api: VT_API.into(),
            rust_eol: EOL_RUST.into(),
        }
    }
}

pub fn check_all(cfg: &Config) -> UpdatesReport {
    check_all_with_sources(cfg, &UpdateSources::default())
}

/// Roda todos os checkers em paralelo com prazo (timeout curto por checker; falhas viram status, nunca panic).
/// Checkers que nao respondem dentro do prazo viram um item de erro "tempo esgotado" em vez de travar o botao.
pub fn check_all_with_sources(cfg: &Config, src: &UpdateSources) -> UpdatesReport {
    let tron_local = tron::discover(Some(cfg))
        .map(|t| t.version)
        .filter(|v| v != "?");
    // Hydra: as duas linhas podem estar instaladas ao mesmo tempo (4.x Electron e 5.x Neo).
    let hydras = hydra::detect_all(Some(cfg));
    let hydra_neo = hydras
        .iter()
        .find(|h| h.flavor == hydra::HydraFlavor::Neo)
        .map(|h| h.version.clone())
        .filter(|v| !v.is_empty() && v != "?");
    let hydra_electron = hydras
        .iter()
        .find(|h| h.flavor == hydra::HydraFlavor::Electron)
        .map(|h| h.version.clone())
        .filter(|v| !v.is_empty() && v != "?");
    let cfg2 = cfg.clone();
    let beta_channel = cfg.get_bool("update_beta_channel");
    let gh_tr = src.github_api.clone();
    let gh_hy = src.github_api.clone();
    let gh_hy_neo = gh_hy.clone();
    let gh_ps = src.github_api.clone();
    let gh_self = src.github_api.clone();
    let vt_url = src.vt_api.clone();
    let rust_url = src.rust_eol.clone();
    let checks: Vec<(
        &'static str,
        &'static str,
        Box<dyn FnOnce() -> UpdateItem + Send>,
    )> = vec![
        (
            "tron",
            "TronScript",
            Box::new(move || check_tron(tron_local.as_deref(), &gh_tr)),
        ),
        (
            "hydra_neo",
            "Hydra Neo (nativo)",
            Box::new(move || {
                check_hydra_flavor(
                    "hydra_neo",
                    "Hydra Neo (nativo)",
                    Some(5),
                    hydra_neo.as_deref(),
                    &gh_hy_neo,
                )
            }),
        ),
        (
            "hydra",
            "Hydra Launcher (Electron)",
            Box::new(move || {
                check_hydra_flavor(
                    "hydra",
                    "Hydra Launcher (Electron)",
                    Some(4),
                    hydra_electron.as_deref(),
                    &gh_hy,
                )
            }),
        ),
        ("defender", "Microsoft Defender", Box::new(check_defender)),
        ("windows", "Windows", Box::new(check_windows)),
        (
            "virustotal",
            "VirusTotal API",
            Box::new(move || check_vt(&cfg2, &vt_url)),
        ),
        (
            "rust",
            "Rust (runtime de desenvolvimento)",
            Box::new(move || check_rust(&rust_url)),
        ),
        (
            "powershell",
            "PowerShell",
            Box::new(move || check_powershell(&gh_ps)),
        ),
        (
            "pc_sentinel",
            "PC Sentinel (este app)",
            Box::new(move || check_pc_sentinel(beta_channel, &gh_self)),
        ),
    ];
    let n = checks.len();
    let meta: Vec<(&'static str, &'static str)> =
        checks.iter().map(|(id, nome, _)| (*id, *nome)).collect();
    let (tx, rx) = std::sync::mpsc::channel::<(usize, UpdateItem)>();
    for (idx, (_, _, f)) in checks.into_iter().enumerate() {
        let tx2 = tx.clone();
        std::thread::spawn(move || {
            let item = f();
            let _ = tx2.send((idx, item));
        });
    }
    drop(tx);
    let deadline = std::time::Instant::now() + Duration::from_secs(45);
    let mut results: Vec<Option<UpdateItem>> = (0..n).map(|_| None).collect();
    let mut remaining = n;
    while remaining > 0 {
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        if left.is_zero() {
            break;
        }
        match rx.recv_timeout(left) {
            Ok((idx, item)) => {
                if results.get(idx).map(|r| r.is_none()).unwrap_or(false) {
                    results[idx] = Some(item);
                    remaining -= 1;
                }
            }
            Err(_) => break,
        }
    }
    let now = Local::now().to_rfc3339();
    let mut items: Vec<UpdateItem> = Vec::with_capacity(n);
    for (i, slot) in results.into_iter().enumerate() {
        match slot {
            Some(it) => items.push(it),
            None => {
                let (id, nome) = meta[i];
                items.push(UpdateItem {
                    id: id.into(),
                    nome: nome.into(),
                    instalado: String::new(),
                    disponivel: String::new(),
                    status: "erro".into(),
                    detalhe: "Verificação excedeu o tempo limite (tempo esgotado).".into(),
                    url: String::new(),
                    verificado_em: now.clone(),
                });
            }
        }
    }
    UpdatesReport {
        checked_at: now,
        items,
        changed: Vec::new(),
    }
}

// ------------------------- Persistencia / diff / relatorio -------------------------

pub fn load_last(path: &Path) -> Option<UpdatesReport> {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str::<UpdatesReport>(&s).ok())
}

pub fn save_report(report: &UpdatesReport, path: &Path) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let text = serde_json::to_string_pretty(report).map_err(|e| e.to_string())?;
    // Escrita atomica: tmp unico + rename (leitor nunca ve arquivo truncado).
    let tmp = path.with_extension(format!("json.tmp-{}", std::process::id()));
    std::fs::write(&tmp, text).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        e.to_string()
    })
}

/// IDs cujo status/versao mudou desde a verificacao anterior.
pub fn changed_since(prev: Option<&UpdatesReport>, curr: &UpdatesReport) -> Vec<String> {
    let Some(prev) = prev else {
        return Vec::new();
    };
    let old: std::collections::HashMap<&str, &UpdateItem> =
        prev.items.iter().map(|i| (i.id.as_str(), i)).collect();
    let mut changed = Vec::new();
    for it in &curr.items {
        match old.get(it.id.as_str()) {
            Some(p) => {
                if p.status != it.status
                    || p.instalado != it.instalado
                    || p.disponivel != it.disponivel
                {
                    changed.push(it.id.clone());
                }
            }
            None => changed.push(it.id.clone()),
        }
    }
    changed
}

/// Aplica diff contra o arquivo salvo e persiste o novo resultado. Retorna a lista de mudancas.
pub fn finalize_report(mut report: UpdatesReport, last_path: &Path) -> Vec<String> {
    let prev = load_last(last_path);
    report.changed = changed_since(prev.as_ref(), &report);
    let _ = save_report(&report, last_path);
    report.changed.clone()
}

pub fn markdown_report(r: &UpdatesReport) -> String {
    let mut m = String::new();
    m.push_str("# PC Sentinel — Relatório de atualizações\n\n");
    m.push_str(&format!("Gerado em: {}\n\n", r.checked_at));
    if !r.changed.is_empty() {
        m.push_str(&format!(
            "**Mudanças desde a última verificação:** {}\n\n",
            r.changed.join(", ")
        ));
    }
    m.push_str(
        "| Integração | Status | Instalado | Disponível | Detalhe |\n|---|---|---|---|---|\n",
    );
    for it in &r.items {
        let clean = |s: &str| s.replace('|', "\\|").replace('\n', " ");
        m.push_str(&format!(
            "| {} | {} | {} | {} | {} |\n",
            clean(&it.nome),
            it.badge(),
            clean(&it.instalado),
            clean(&it.disponivel),
            clean(&it.detalhe)
        ));
    }
    m.push_str("\n## Links\n\n");
    for it in &r.items {
        if !it.url.is_empty() && it.url.starts_with("http") {
            m.push_str(&format!("- **{}**: {}\n", it.nome, it.url));
        }
    }
    m.push_str("\n> Relatório gerado pelo PC Sentinel. O app apenas verifica e avisa; nada é atualizado automaticamente.\n");
    m
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;
    use serde_json::json;

    #[test]
    fn parse_and_compare_versions() {
        assert_eq!(parse_version("v13.0.0"), Some(vec![13, 0, 0]));
        assert_eq!(
            parse_version("rustc 1.99.1 (abcdef 2026-01-01)"),
            Some(vec![1, 99, 1])
        );
        assert_eq!(parse_version("7.7"), Some(vec![7, 7]));
        assert_eq!(parse_version("sem numero"), None);
        assert_eq!(compare_versions("12.0.8", "v13.0.0"), Some(Ordering::Less));
        assert_eq!(compare_versions("v5.0.2", "4.4.3"), Some(Ordering::Greater));
        assert_eq!(compare_versions("1.0", "1.0.0"), Some(Ordering::Equal));
        assert_eq!(
            compare_versions("1.99.1", "1.99.0"),
            Some(Ordering::Greater)
        );
        assert_eq!(compare_versions("lixo", "1.0"), None);
    }

    #[test]
    fn github_release_parser() {
        let sample = json!({"tag_name":"v13.0.0","published_at":"2026-11-01T12:00:00Z","html_url":"https://github.com/bmrf/tron/releases/tag/v13.0.0","body":"notas"});
        let (tag, date, url) = parse_github_release(&sample).unwrap();
        assert_eq!(tag, "v13.0.0");
        assert!(date.starts_with("2026-11-01"));
        assert!(url.ends_with("v13.0.0"));
        assert!(parse_github_release(&json!({"name":"sem tag"})).is_none());
    }

    #[test]
    fn windows_eol_uses_build_table() {
        let d = |s| NaiveDate::parse_from_str(s, "%Y-%m-%d").unwrap();
        // Win10 22H2 build 19045: EOL 2025-10-14, ESU ate 2026-10-13
        let (st, det) = evaluate_windows_build(19045, Some(5965), d("2026-12-17"));
        assert_eq!(st, "desatualizado");
        assert!(
            det.contains("ESU terminou") && det.contains("2026-10-13"),
            "detalhe: {det}"
        );
        let (st2, det2) = evaluate_windows_build(19045, Some(1), d("2026-01-15"));
        assert_eq!(st2, "desatualizado");
        assert!(det2.contains("coberto apenas por ESU"));
        let (st3, det3) = evaluate_windows_build(19045, None, d("2025-09-01"));
        assert_eq!(st3, "ok");
        assert!(det3.contains("2025-10-14"));
        // Build futura/desconhecida nao hardcoda 19045
        assert_eq!(
            evaluate_windows_build(99999, None, d("2026-12-17")).0,
            "informativo"
        );
        assert_eq!(evaluate_windows_build(26200, None, d("2026-12-17")).0, "ok");
    }

    #[test]
    fn changed_since_detects_status_changes() {
        let mk = |id: &str, status: &str, inst: &str, disp: &str| UpdateItem {
            id: id.into(),
            nome: id.into(),
            instalado: inst.into(),
            disponivel: disp.into(),
            status: status.into(),
            detalhe: String::new(),
            url: String::new(),
            verificado_em: "x".into(),
        };
        let prev = UpdatesReport {
            checked_at: "a".into(),
            items: vec![
                mk("tron", "atualizacao_disponivel", "12.0.8", "v13.0.0"),
                mk("hydra", "ok", "4.4.3", "v4.4.3"),
            ],
            changed: vec![],
        };
        let curr = UpdatesReport {
            checked_at: "b".into(),
            items: vec![
                mk("tron", "atualizacao_disponivel", "12.0.8", "v13.0.0"),
                mk("hydra", "ok", "4.4.3", "v4.4.3"),
                mk("rust", "ok", "1.99.1", "1.99.0"),
            ],
            changed: vec![],
        };
        assert_eq!(changed_since(Some(&prev), &curr), vec!["rust".to_string()]);
        let curr2 = UpdatesReport {
            checked_at: "c".into(),
            items: vec![
                mk("tron", "ok", "13.0.0", "v13.0.0"),
                mk("hydra", "ok", "4.4.3", "v4.4.3"),
            ],
            changed: vec![],
        };
        assert_eq!(changed_since(Some(&prev), &curr2), vec!["tron".to_string()]);
        assert!(changed_since(None, &curr).is_empty());
    }

    #[test]
    fn markdown_report_lists_all_fields() {
        let r = UpdatesReport {
            checked_at: "2026-12-17T10:00:00-03:00".into(),
            changed: vec!["hydra".into()],
            items: vec![
                UpdateItem {
                    id: "tron".into(),
                    nome: "TronScript".into(),
                    instalado: "12.0.8".into(),
                    disponivel: "v13.0.0".into(),
                    status: "atualizacao_disponivel".into(),
                    detalhe: "Instalado 12.0.8; disponível v13.0.0.".into(),
                    url: "https://github.com/bmrf/tron/releases/latest".into(),
                    verificado_em: "agora".into(),
                },
                UpdateItem {
                    id: "windows".into(),
                    nome: "Windows".into(),
                    instalado: "Windows 10 (build 19045.5965)".into(),
                    disponivel: "".into(),
                    status: "desatualizado".into(),
                    detalhe: "ESU terminou | sem suporte".into(),
                    url: "https://learn.microsoft.com/windows/release-health/".into(),
                    verificado_em: "agora".into(),
                },
            ],
        };
        let md = markdown_report(&r);
        assert!(md.contains("TronScript") && md.contains("Atualização disponível"));
        assert!(md.contains("Mudanças desde a última verificação"));
        assert!(md.contains("ESU terminou \\| sem suporte"));
        assert!(md.contains("bmrf/tron/releases/latest"));
    }

    fn mock_once(body: String, code: u16) -> (String, std::thread::JoinHandle<()>) {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let h = std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 4096];
                let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
                let _ = stream.read(&mut buf);
                let reason = match code {
                    200 => "OK",
                    404 => "Not Found",
                    401 => "Unauthorized",
                    _ => "Error",
                };
                let resp = format!("HTTP/1.1 {code} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                let _ = stream.write_all(resp.as_bytes());
            }
        });
        (format!("http://{}", addr), h)
    }

    #[test]
    fn github_latest_and_vt_ping_against_mock_http() {
        let body = json!({"tag_name":"v5.0.2","published_at":"2026-10-01T00:00:00Z","html_url":"https://github.com/hydralauncher/hydra/releases/tag/v5.0.2"}).to_string();
        let (base, h) = mock_once(body, 200);
        let ag = agent();
        let (tag, _d, _u) = github_latest(&ag, &base, "hydralauncher/hydra").unwrap();
        assert_eq!(tag, "v5.0.2");
        let _ = h.join();
        // VT mock 401
        let (base2, h2) = mock_once("{}".into(), 401);
        let cfg = Config::new(None, Some(std::env::temp_dir().join("pcs-upd-cfg.json")));
        let mut cfg = cfg;
        cfg.set_secret("vt_api_key", "chave-teste").unwrap();
        let item = check_vt(&cfg, &base2);
        assert_eq!(item.status, "erro");
        assert!(item.detalhe.contains("401"));
        let _ = h2.join();
        // sem chave -> nao_configurado (sem rede)
        let cfg_empty = Config::new(None, Some(std::env::temp_dir().join("pcs-upd-cfg2.json")));
        let item2 = check_vt(&cfg_empty, "http://127.0.0.1:1");
        assert_eq!(item2.status, "nao_configurado");
        let _ = base64::engine::general_purpose::STANDARD.encode("x");
    }

    #[test]
    fn github_version_checker_handles_404_and_network_error() {
        let (base, h) = mock_once("{}".into(), 404);
        let item = check_tron(Some("12.0.8"), &base);
        // 404 nao pode parecer "tudo em dia": vira informativo (repo sem release ou fonte mudou)
        assert_eq!(item.status, "informativo");
        assert!(item.detalhe.contains("404"));
        let _ = h.join();
        // porta fechada -> sem_conexao
        let item2 = check_hydra_flavor(
            "hydra",
            "Hydra Launcher (Electron)",
            Some(4),
            Some("4.4.3"),
            "http://127.0.0.1:1",
        );
        assert_eq!(item2.status, "sem_conexao");
        let item3 = check_tron(None, "http://127.0.0.1:1");
        assert_eq!(item3.status, "nao_configurado");
        // Sem deteccao local: "nao configurado" com nome do flavor.
        let item4 = check_hydra_flavor(
            "hydra_neo",
            "Hydra Neo (nativo)",
            Some(5),
            None,
            "http://127.0.0.1:1",
        );
        assert_eq!(item4.status, "nao_configurado");
        assert!(
            item4.detalhe.contains("Hydra Neo"),
            "detalhe: {}",
            item4.detalhe
        );
    }

    // ------------------ Hydra por flavor ------------------

    fn releases_json(tags: &[(&str, bool, bool)]) -> Value {
        let arr: Vec<Value> = tags
            .iter()
            .map(|(t, pre, draft)| {
                json!({
                    "tag_name": t,
                    "published_at": "2026-12-19T10:00:00Z",
                    "html_url": format!("https://github.com/hydralauncher/hydra/releases/tag/{t}"),
                    "prerelease": pre,
                    "draft": draft
                })
            })
            .collect();
        Value::Array(arr)
    }

    #[test]
    fn lista_de_releases_do_hydra_traz_4x_e_5x() {
        let v = releases_json(&[
            ("v5.0.3", false, false),
            ("v5.0.2", false, false),
            ("v5.1.0", true, false),
            ("v6.0.0", false, true),
            ("v4.4.3", false, false),
        ]);
        let rel = parse_github_releases(&v);
        assert_eq!(rel.len(), 5);
        // Neo (linhagem 5): maior estavel = 5.0.3 (nem o 5.1.0 pre-release nem o 6.0.0 rascunho).
        let neo = pick_release(&rel, Some(5)).expect("sem 5.x");
        assert_eq!(neo.tag, "v5.0.3");
        // Electron (linhagem 4): 4.4.3.
        let el = pick_release(&rel, Some(4)).expect("sem 4.x");
        assert_eq!(el.tag, "v4.4.3");
        // Sem filtro: maior estavel geral = 5.0.3.
        let geral = pick_release(&rel, None).expect("sem release");
        assert_eq!(geral.tag, "v5.0.3");
    }

    #[test]
    fn hydra_neo_5_0_2_para_5_0_3_e_electron_em_dia() {
        // A lista tem 5.0.3 e 4.4.3; o "latest" do repo devolveria so o 4.4.3.
        let v = releases_json(&[("v5.0.3", false, false), ("v4.4.3", false, false)]);
        let rel = parse_github_releases(&v);

        // Neo instalado 5.0.2 -> 5.0.3 disponivel.
        let neo = pick_release(&rel, Some(5)).unwrap();
        assert_eq!(compare_versions("5.0.2", &neo.tag), Some(Ordering::Less));

        // Electron instalado 4.4.3 -> em dia.
        let el = pick_release(&rel, Some(4)).unwrap();
        assert_eq!(compare_versions("4.4.3", &el.tag), Some(Ordering::Equal));
    }

    #[test]
    fn hydra_sem_linhagem_explicita_avisa_que_a_linha_pode_ter_sido_trocada() {
        // Só existem 5.x: a linha 4 sumiu do repositório.
        let v = releases_json(&[("v5.0.3", false, false)]);
        let rel = parse_github_releases(&v);
        assert!(pick_release(&rel, Some(4)).is_none());
        // O item do Electron diz "não detectado" quando o Hydra 4 não está instalado.
        let item = check_hydra_flavor("hydra", "Hydra Launcher (Electron)", Some(4), None, "x");
        assert_eq!(item.status, "nao_configurado");
    }

    #[test]
    fn timestamp_formatado_localmente() {
        let s = format_stamp("2026-12-19T09:31:42.695704100-03:00");
        assert!(s.starts_with("2026-12-19"), "timestamp: {s}");
        assert!(s.len() == 16, "timestamp: {s}");
        assert_eq!(format_stamp(""), "—");
        // Sem fuso: nao quebra.
        let s2 = format_stamp("2026-12-19T09:31:42");
        assert!(s2.starts_with("2026-12-19"), "timestamp: {s2}");
    }

    #[test]
    fn rust_eol_parser_variants() {
        assert_eq!(
            parse_rust_eol(&json!([{"cycle":"1.99","latest":"1.99.1"}])).as_deref(),
            Some("1.99.1")
        );
        assert_eq!(
            parse_rust_eol(&json!([{"cycle":"1.100"}])).as_deref(),
            Some("1.100.0")
        );
        assert!(parse_rust_eol(&json!([])).is_none());
    }

    #[test]
    fn vt_report_never_contains_key_fragment() {
        let (base2, h2) = mock_once("{}".into(), 200);
        let mut cfg = Config::new(None, Some(std::env::temp_dir().join("pcs-upd-cfg3.json")));
        cfg.set_secret("vt_api_key", "ABCDEF1234567890abcdef1234567890")
            .unwrap();
        let item = check_vt(&cfg, &base2);
        let _ = h2.join();
        let blob = format!(
            "{} {} {} {}",
            item.instalado, item.detalhe, item.status, item.nome
        );
        assert!(!blob.contains("ABCD"), "fragmento da chave vazou: {blob}");
        assert!(!blob.contains("7890"), "fragmento da chave vazou: {blob}");
    }

    fn mock_many(responses: Vec<(u16, String)>) -> (String, std::thread::JoinHandle<()>) {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let h = std::thread::spawn(move || {
            for (code, body) in responses {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                let mut buf = [0u8; 4096];
                let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
                let _ = stream.read(&mut buf);
                let reason = match code {
                    200 => "OK",
                    401 => "Unauthorized",
                    403 => "Forbidden",
                    _ => "Error",
                };
                let resp = format!("HTTP/1.1 {code} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                let _ = stream.write_all(resp.as_bytes());
            }
        });
        (format!("http://{}", addr), h)
    }

    #[test]
    fn vt_relata_quantas_chaves_validas_sem_vazar_segredo() {
        // 1a chave rejeitada (401), 2a aceita (200): o item deve ficar "ok" com 1 de 2.
        let (base, h) = mock_many(vec![(401, "{}".into()), (200, "{}".into())]);
        let mut cfg = Config::new(
            None,
            Some(std::env::temp_dir().join("pcs-upd-cfg-multichave.json")),
        );
        cfg.vt_add_key("Chave 1", "segredo-AAA").unwrap();
        cfg.vt_add_key("Chave 2", "segredo-BBB").unwrap();
        let item = check_vt(&cfg, &base);
        let _ = h.join();
        assert_eq!(item.status, "ok", "detalhe: {}", item.detalhe);
        assert!(
            item.detalhe.contains("1 de 2"),
            "detalhe deve contar as chaves: {}",
            item.detalhe
        );
        let blob = format!(
            "{} {} {} {}",
            item.instalado, item.detalhe, item.status, item.nome
        );
        assert!(!blob.contains("segredo"), "segredo vazou: {blob}");
        assert!(!blob.contains("AAA"), "fragmento vazou: {blob}");
    }

    #[test]
    fn vt_sem_chaves_ou_com_todas_invalidas() {
        // Todas rejeitadas -> erro (sem trecho de chave).
        let (base, h) = mock_many(vec![(401, "{}".into()), (401, "{}".into())]);
        let mut cfg = Config::new(
            None,
            Some(std::env::temp_dir().join("pcs-upd-cfg-todasruins.json")),
        );
        cfg.vt_add_key("Chave 1", "segredo-AAA").unwrap();
        cfg.vt_add_key("Chave 2", "segredo-BBB").unwrap();
        let item = check_vt(&cfg, &base);
        let _ = h.join();
        assert_eq!(item.status, "erro");
        assert!(item.detalhe.contains("401"), "detalhe: {}", item.detalhe);
        let blob = format!(
            "{} {} {} {}",
            item.instalado, item.detalhe, item.status, item.nome
        );
        assert!(!blob.contains("segredo"), "segredo vazou: {blob}");
        // Sem nenhuma chave -> nao_configurado (sem rede).
        let cfg_empty = Config::new(
            None,
            Some(std::env::temp_dir().join("pcs-upd-cfg-vazia.json")),
        );
        let item2 = check_vt(&cfg_empty, "http://127.0.0.1:1");
        assert_eq!(item2.status, "nao_configurado");
    }

    /// Mock da lista de releases do proprio app (canal estavel x beta).
    fn mock_self_releases() -> (String, std::thread::JoinHandle<()>) {
        let body = json!([
            {"tag_name": "v1.2.0", "prerelease": false, "draft": false,
             "published_at": "2026-12-19T10:00:00Z", "html_url": "u1",
             "assets": [{"name": "pc-sentinel.exe", "browser_download_url": "https://github.com/slydtaz/pc-sentinel/releases/download/v1.2.0/pc-sentinel.exe", "size": 10}]},
            {"tag_name": "v1.3.0-beta.2", "prerelease": true, "draft": false,
             "published_at": "2026-12-20T10:00:00Z", "html_url": "u2", "assets": []},
            {"tag_name": "v2.0.0", "prerelease": false, "draft": true,
             "published_at": "2026-12-21T10:00:00Z", "html_url": "u3", "assets": []}
        ])
        .to_string();
        mock_many(vec![(200, body.clone()), (200, body)])
    }

    #[test]
    fn pc_sentinel_usa_a_lista_de_releases_e_respeita_o_canal() {
        let (base, h) = mock_self_releases();
        let estavel = check_pc_sentinel(false, &base);
        assert_eq!(estavel.disponivel, "v1.2.0", "detalhe: {}", estavel.detalhe);
        assert!(
            estavel.detalhe.contains("estável"),
            "detalhe: {}",
            estavel.detalhe
        );
        let beta = check_pc_sentinel(true, &base);
        assert_eq!(
            beta.disponivel, "v1.3.0-beta.2",
            "detalhe: {}",
            beta.detalhe
        );
        assert!(beta.detalhe.contains("beta"), "detalhe: {}", beta.detalhe);
        let _ = h.join();
    }

    #[test]
    fn pc_sentinel_sem_releases_fica_informativo() {
        let (base, h) = mock_many(vec![(404, "{}".into())]);
        let item = check_pc_sentinel(false, &base);
        assert_eq!(item.status, "informativo");
        assert!(
            item.detalhe.contains("Nenhum release"),
            "detalhe: {}",
            item.detalhe
        );
        let _ = h.join();
    }

    #[test]
    fn date_prefix_is_utf8_safe() {
        assert_eq!(date_prefix("2026-11-01T12:00:00Z"), "2026-11-01");
        assert_eq!(date_prefix("çãéóíúçãéóí"), "çãéóíúçãéó");
        assert_eq!(date_prefix(""), "");
    }
}
