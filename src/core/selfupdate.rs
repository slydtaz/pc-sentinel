//! Auto-atualizacao do PC Sentinel a partir dos releases do GitHub.
//!
//! Fluxo seguro (sempre com confirmacao do usuario):
//! 1. le a **lista** de releases do repo `slydtaz/pc-sentinel` (o `/releases/latest`
//!    ignora pre-lancamentos, entao nao serve para o canal beta);
//! 2. escolhe a maior versao semver do canal pedido (estavel ou beta);
//! 3. localiza os assets `pc-sentinel.exe` e `SHA256SUMS.txt` e **so** aceita URL
//!    oficial `https://github.com/slydtaz/pc-sentinel/releases/download/...`;
//! 4. baixa para `data/updates` (temporario), confere o **SHA-256** obrigatoriamente;
//! 5. grava um script de aplicacao que espera o processo atual sair, faz backup do
//!    exe atual, substitui, relanca o app e (em falha) restaura o backup;
//! 6. dispara o helper **desacoplado** (nao entra na lista de filhos do app, para
//!    que o fechamento do app nao mate o prprio atualizador) e pede o fechamento
//!    seguro do app.
//!
//! Nada e aplicado sem clique + confirmacao. Nenhum binario baixado e executado
//! nesta etapa.
use crate::core::paths;
use crate::core::proc;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

/// Repositorio oficial (unico origem aceita).
pub const OFFICIAL_REPO: &str = "slydtaz/pc-sentinel";
/// Limite do download (100 MB).
pub const MAX_DOWNLOAD_BYTES: u64 = 100 * 1024 * 1024;

/// Um release do GitHub (com os assets).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SelfRelease {
    pub tag: String,
    pub url: String,
    pub prerelease: bool,
    pub draft: bool,
    pub published: String,
    pub assets: Vec<ReleaseAsset>,
}

/// Um asset de um release.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReleaseAsset {
    pub name: String,
    pub url: String,
    pub size: u64,
}

/// Versao semver (com pre-release).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemVer {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    /// Identificadores do pre-release ("beta", "2" -> [beta, 2]).
    pub pre: Vec<String>,
}

/// Interpreta uma tag (`v1.2.0`, `1.2.0-beta.2`, `1.2.0-rc.1`).
pub fn parse_semver(tag: &str) -> Option<SemVer> {
    let t = tag.trim();
    let t = t.strip_prefix('v').unwrap_or(t);
    let (base, pre) = match t.split_once('-') {
        Some((b, p)) => (b, p.split('.').map(|s| s.to_string()).collect()),
        None => (t, Vec::new()),
    };
    // `+build` e ignorado (nao afeta a precedencia).
    let base = base.split('+').next().unwrap_or(base);
    let mut it = base.split('.');
    let major = it.next()?.parse::<u64>().ok()?;
    let minor = it.next()?.parse::<u64>().ok()?;
    let patch = it.next().unwrap_or("0").parse::<u64>().ok()?;
    Some(SemVer {
        major,
        minor,
        patch,
        pre,
    })
}

/// Compara duas versoes semver (ordem de precedencia correta).
///
/// `1.2.0` > `1.2.0-beta.2` > `1.2.0-beta.1` > `1.1.0`.
pub fn compare_semver(a: &SemVer, b: &SemVer) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    match (a.major, a.minor, a.patch).cmp(&(b.major, b.minor, b.patch)) {
        Ordering::Equal => {}
        other => return other,
    }
    match (a.pre.is_empty(), b.pre.is_empty()) {
        (true, true) => return Ordering::Equal,
        // Versao sem pre-release e maior.
        (true, false) => return Ordering::Greater,
        (false, true) => return Ordering::Less,
        (false, false) => {}
    }
    for (x, y) in a.pre.iter().zip(b.pre.iter()) {
        let ord = match (x.parse::<u64>(), y.parse::<u64>()) {
            (Ok(nx), Ok(ny)) => nx.cmp(&ny),
            (Ok(_), Err(_)) => Ordering::Greater,
            (Err(_), Ok(_)) => Ordering::Less,
            (Err(_), Err(_)) => x.cmp(y),
        };
        if ord != Ordering::Equal {
            return ord;
        }
    }
    a.pre.len().cmp(&b.pre.len())
}

/// Interpreta a lista de releases do GitHub.
pub fn parse_releases(v: &serde_json::Value) -> Vec<SelfRelease> {
    let Some(arr) = v.as_array() else {
        return Vec::new();
    };
    arr.iter()
        .filter_map(|it| {
            let tag = it["tag_name"].as_str()?.trim().to_string();
            if tag.is_empty() {
                return None;
            }
            let assets = it["assets"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|x| {
                            let name = x["name"].as_str()?.trim().to_string();
                            let url = x["browser_download_url"].as_str()?.trim().to_string();
                            if name.is_empty() || url.is_empty() {
                                return None;
                            }
                            Some(ReleaseAsset {
                                name,
                                url,
                                size: x["size"].as_u64().unwrap_or(0),
                            })
                        })
                        .collect()
                })
                .unwrap_or_default();
            Some(SelfRelease {
                tag,
                url: it["html_url"].as_str().unwrap_or("").to_string(),
                prerelease: it["prerelease"].as_bool().unwrap_or(false),
                draft: it["draft"].as_bool().unwrap_or(false),
                published: it["published_at"].as_str().unwrap_or("").to_string(),
                assets,
            })
        })
        .collect()
}

/// Escolhe a maior versao do canal pedido.
///
/// - `beta = false`: maior versao **estavel** (sem pre-release).
/// - `beta = true`: maior versao no geral (inclui pre-release); se so houver
///   estaveis, escolhe a maior estavel.
pub fn pick_release(releases: &[SelfRelease], beta: bool) -> Option<&SelfRelease> {
    let mut best: Option<&SelfRelease> = None;
    for r in releases.iter().filter(|r| !r.draft) {
        if r.prerelease && !beta {
            continue;
        }
        let Some(v) = parse_semver(&r.tag) else {
            continue;
        };
        let is_better = match best {
            None => true,
            Some(b) => {
                let bv = parse_semver(&b.tag).unwrap_or(SemVer {
                    major: 0,
                    minor: 0,
                    patch: 0,
                    pre: vec![],
                });
                match compare_semver(&v, &bv) {
                    std::cmp::Ordering::Greater => true,
                    std::cmp::Ordering::Equal => r.published > b.published,
                    std::cmp::Ordering::Less => false,
                }
            }
        };
        if is_better {
            best = Some(r);
        }
    }
    best
}

/// Procura o asset pelo nome (aceita variations de checksum).
pub fn find_asset<'a>(
    release: &'a SelfRelease,
    matcher: &dyn Fn(&str) -> bool,
) -> Option<&'a ReleaseAsset> {
    release.assets.iter().find(|a| matcher(&a.name))
}

/// Procura o checksum (`SHA256SUMS.txt`, `*.sha256`, `checksums.txt`).
pub fn find_checksum_asset(release: &SelfRelease) -> Option<&ReleaseAsset> {
    find_asset(release, &|n| {
        let n = n.to_ascii_lowercase();
        n.starts_with("sha256sums") || n.ends_with(".sha256") || n == "checksums.txt"
    })
}

/// Procura o executavel do app no release.
pub fn find_exe_asset(release: &SelfRelease) -> Option<&ReleaseAsset> {
    find_asset(release, &|n| {
        let n = n.to_ascii_lowercase();
        n == "pc-sentinel.exe" || n == "pcsentinel.exe"
    })
}

/// A URL do asset e do repositorio oficial (https)?
pub fn validate_asset_url(url: &str) -> Result<(), String> {
    let u = url.trim();
    if !u.starts_with("https://github.com/") {
        return Err("URL do asset não é HTTPS do GitHub".into());
    }
    let prefix = format!("https://github.com/{OFFICIAL_REPO}/releases/download/");
    if !u.starts_with(&prefix) {
        return Err("asset não vem do repositório oficial".into());
    }
    Ok(())
}

/// Extrai o SHA-256 do arquivo `pc-sentinel.exe` de um `SHA256SUMS.txt`.
///
/// Formato aceito: `<hash>  <arquivo>` (com 1 ou 2 espacos, `*` opcional).
pub fn parse_checksum(text: &str, file_name: &str) -> Option<String> {
    for line in text.lines() {
        let l = line.trim();
        if l.is_empty() {
            continue;
        }
        let mut parts = l.split_whitespace();
        let hash = parts.next()?.to_ascii_lowercase();
        let Some(file) = parts.next() else {
            continue;
        };
        let file = file.trim_start_matches('*');
        if file.eq_ignore_ascii_case(file_name)
            && hash.len() == 64
            && hash.chars().all(|c| c.is_ascii_hexdigit())
        {
            return Some(hash);
        }
    }
    None
}

/// SHA-256 de um arquivo (streaming).
pub fn sha256_file(path: &Path) -> Result<String, String> {
    let mut hasher = Sha256::new();
    let mut f = std::fs::File::open(path).map_err(|e| e.to_string())?;
    let mut buf = vec![0u8; 1024 * 1024];
    use std::io::Read;
    loop {
        let n = f.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

/// Resultado de um download verificado.
#[derive(Debug, Clone)]
pub struct DownloadOutcome {
    /// Caminho do arquivo baixado (ja verificado).
    pub path: PathBuf,
    /// SHA-256 conferido.
    pub sha256: String,
    /// Bytes baixados.
    pub bytes: u64,
}

/// Pasta de staging das atualizacoes (`data/updates`).
pub fn updates_dir() -> PathBuf {
    paths::data_dir().join("updates")
}

/// Baixa o asset e confere o SHA-256 (sem executar nada).
///
/// O checksum vem do asset `SHA256SUMS.txt` do mesmo release — obrigatorio:
/// sem checksum o download e recusado.
pub fn download_verified(
    exe_asset: &ReleaseAsset,
    checksum_asset: &ReleaseAsset,
    dest_dir: &Path,
) -> Result<DownloadOutcome, String> {
    validate_asset_url(&exe_asset.url)?;
    validate_asset_url(&checksum_asset.url)?;
    if exe_asset.size > MAX_DOWNLOAD_BYTES {
        return Err("asset maior que o limite permitido (100 MB)".into());
    }
    std::fs::create_dir_all(dest_dir).map_err(|e| format!("criar pasta de updates: {e}"))?;

    let tmp = dest_dir.join(format!("{}.tmp", exe_asset.name));
    let agent = ureq::AgentBuilder::new()
        .timeout(std::time::Duration::from_secs(60))
        .build();
    let resp = agent
        .get(&exe_asset.url)
        .set("User-Agent", "pc-sentinel/1.1")
        .call()
        .map_err(|e| format!("falha ao baixar o executável: {e}"))?;
    let mut reader = resp.into_reader().take(MAX_DOWNLOAD_BYTES + 1);
    let mut data = Vec::new();
    use std::io::Read;
    reader
        .read_to_end(&mut data)
        .map_err(|e| format!("falha ao gravar o download: {e}"))?;
    if data.len() as u64 > MAX_DOWNLOAD_BYTES {
        let _ = std::fs::remove_file(&tmp);
        return Err("download maior que o limite permitido (100 MB)".into());
    }
    std::fs::write(&tmp, &data).map_err(|e| format!("gravar temporário: {e}"))?;

    // Checksum (mesmo release, mesmo repo oficial).
    let resp = agent
        .get(&checksum_asset.url)
        .set("User-Agent", "pc-sentinel/1.1")
        .call()
        .map_err(|e| format!("falha ao baixar o checksum: {e}"))?;
    let mut sum_text = String::new();
    resp.into_reader()
        .read_to_string(&mut sum_text)
        .map_err(|e| format!("checksum ilegível: {e}"))?;
    let esperado = parse_checksum(&sum_text, &exe_asset.name).ok_or_else(|| {
        let _ = std::fs::remove_file(&tmp);
        format!(
            "o arquivo {} não está listado no SHA256SUMS.txt",
            exe_asset.name
        )
    })?;
    let obtido = sha256_file(&tmp)?;
    if obtido != esperado {
        let _ = std::fs::remove_file(&tmp);
        return Err("SHA-256 divergente — download descartado".into());
    }

    let destino = dest_dir.join(&exe_asset.name);
    let _ = std::fs::remove_file(&destino);
    std::fs::rename(&tmp, &destino).map_err(|e| format!("renomear download: {e}"))?;
    Ok(DownloadOutcome {
        path: destino,
        sha256: obtido,
        bytes: data.len() as u64,
    })
}

/// Grava o script de aplicacao (PowerShell) na pasta de updates.
///
/// O script: espera o PID atual sair, faz backup do exe atual, copia o novo por
/// cima, relanca o app e — em falha — restaura o backup.
pub fn stage_apply_script(
    new_exe: &Path,
    current_exe: &Path,
    current_pid: u32,
    dest_dir: &Path,
) -> Result<PathBuf, String> {
    stage_apply_script_for_version(
        new_exe,
        current_exe,
        current_pid,
        dest_dir,
        &crate::core::paths::app_version(),
    )
}

/// Variante que permite ao shell passar a versao do pacote desktop.
pub fn stage_apply_script_for_version(
    new_exe: &Path,
    current_exe: &Path,
    current_pid: u32,
    dest_dir: &Path,
    current_version: &str,
) -> Result<PathBuf, String> {
    std::fs::create_dir_all(dest_dir).map_err(|e| format!("criar pasta de updates: {e}"))?;
    let script_path = dest_dir.join("aplicar-atualizacao.ps1");
    let log_path = dest_dir.join("update.log");
    let backup = dest_dir.join(format!("backup-pc-sentinel-{current_version}.exe"));
    let script = format!(
        r#"$ErrorActionPreference = 'Stop'
$log = '{log}'
function Log($m) {{ Add-Content -LiteralPath $log -Value ("[" + (Get-Date -Format s) + "] " + $m) }}
$novo = '{novo}'
$atual = '{atual}'
$backup = '{backup}'
$pidAtual = {pid}
Log "iniciando aplicacao da atualizacao"
try {{
  $t = 0
  while ($t -lt 120 -and (Get-Process -Id $pidAtual -ErrorAction SilentlyContinue)) {{
    Start-Sleep -Seconds 1
    $t++
  }}
  if (Get-Process -Id $pidAtual -ErrorAction SilentlyContinue) {{ throw "o app nao saiu a tempo" }}
  Copy-Item -LiteralPath $atual -Destination $backup -Force
  Log "backup do executavel atual gravado"
  Copy-Item -LiteralPath $novo -Destination $atual -Force
  Log "novo executavel copiado"
  Start-Process -FilePath $atual
  Log "app relancado"
}} catch {{
  Log ("falha: " + $_.Exception.Message)
  if (Test-Path -LiteralPath $backup) {{
    Copy-Item -LiteralPath $backup -Destination $atual -Force
    Log "backup restaurado"
    Start-Process -FilePath $atual
  }}
  exit 1
}}
"#,
        log = log_path.to_string_lossy().replace('\'', "''"),
        novo = new_exe.to_string_lossy().replace('\'', "''"),
        atual = current_exe.to_string_lossy().replace('\'', "''"),
        backup = backup.to_string_lossy().replace('\'', "''"),
        pid = current_pid,
    );
    std::fs::write(&script_path, script.as_bytes())
        .map_err(|e| format!("gravar script de atualização: {e}"))?;
    Ok(script_path)
}

/// Dispara o helper de aplicacao **desacoplado** do app.
///
/// Ele nao entra no registro de filhos do PC Sentinel: assim o fechamento do
/// app (que mata os filhos) nao mata o prprio atualizador.
pub fn launch_apply_script(script_path: &Path) -> Result<(), String> {
    let ps = proc::winps_exe();
    let mut cmd = std::process::Command::new(ps);
    cmd.args([
        "-NoLogo",
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-File",
    ]);
    cmd.arg(script_path);
    cmd.stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW.
        // NAO usar DETACHED_PROCESS: no Windows PowerShell 5.1 ele inicia e sai
        // com codigo 0 sem executar o script (testado nesta build do Windows),
        // deixando o app fechar sem aplicar a atualizacao.
        cmd.creation_flags(0x00000200 | 0x08000000);
    }
    cmd.spawn()
        .map(|_| ())
        .map_err(|e| format!("não foi possível iniciar a atualização: {e}"))
}

/// Baixa, valida e agenda a aplicacao da maior versao do canal escolhido.
/// A chamada apenas e feita apos a confirmacao digitada na camada de UI.
pub fn apply_latest(beta: bool, installed_version: &str) -> Result<(String, String), String> {
    let agent = ureq::AgentBuilder::new()
        .timeout(std::time::Duration::from_secs(60))
        .build();
    let url = format!("https://api.github.com/repos/{OFFICIAL_REPO}/releases?per_page=30");
    let response = agent
        .get(&url)
        .set("User-Agent", "pc-sentinel/1.4")
        .set("Accept", "application/vnd.github+json")
        .call()
        .map_err(|e| format!("falha ao consultar releases oficiais: {e}"))?;
    let releases_json: serde_json::Value = response
        .into_json()
        .map_err(|e| format!("resposta de releases ilegivel: {e}"))?;
    let releases = parse_releases(&releases_json);
    let release = pick_release(&releases, beta)
        .ok_or_else(|| "nenhum release válido encontrado para o canal selecionado".to_string())?;
    let current =
        std::env::current_exe().map_err(|e| format!("localizar executável atual: {e}"))?;
    let current_name = current
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or("não foi possível identificar o nome do executável atual")?;
    let exe = release
        .assets
        .iter()
        .find(|asset| asset.name.eq_ignore_ascii_case(current_name))
        .ok_or_else(|| format!("o release não contém o executável compatível {current_name}"))?;
    let installed = parse_semver(installed_version).ok_or("versão instalada inválida")?;
    let offered = parse_semver(&release.tag).ok_or("versão do release inválida")?;
    if compare_semver(&offered, &installed) != std::cmp::Ordering::Greater {
        return Err(format!(
            "nenhum release mais novo que {installed_version} está disponível"
        ));
    }
    let checksum = find_checksum_asset(release).ok_or("o release não contém SHA256SUMS.txt")?;
    validate_asset_url(&exe.url)?;
    validate_asset_url(&checksum.url)?;
    let outcome = download_verified(exe, checksum, &updates_dir())?;
    let script = stage_apply_script_for_version(
        &outcome.path,
        &current,
        std::process::id(),
        &updates_dir(),
        installed_version,
    )?;
    launch_apply_script(&script)?;
    Ok((release.tag.clone(), outcome.sha256))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn json_releases() -> serde_json::Value {
        serde_json::json!([
            {"tag_name": "v1.2.0", "html_url": "u", "prerelease": false, "draft": false,
             "published_at": "2026-12-19T10:00:00Z",
             "assets": [{"name": "pc-sentinel.exe", "browser_download_url": "https://github.com/slydtaz/pc-sentinel/releases/download/v1.2.0/pc-sentinel.exe", "size": 100}]},
            {"tag_name": "v1.3.0-beta.2", "html_url": "u", "prerelease": true, "draft": false,
             "published_at": "2026-12-20T10:00:00Z",
             "assets": [{"name": "pc-sentinel.exe", "browser_download_url": "https://github.com/slydtaz/pc-sentinel/releases/download/v1.3.0-beta.2/pc-sentinel.exe", "size": 100}]},
            {"tag_name": "v1.3.0-beta.1", "html_url": "u", "prerelease": true, "draft": false,
             "published_at": "2026-12-19T10:00:00Z", "assets": []},
            {"tag_name": "v2.0.0", "html_url": "u", "prerelease": false, "draft": true,
             "published_at": "2026-12-21T10:00:00Z", "assets": []},
            {"tag_name": "v1.1.0", "html_url": "u", "prerelease": false, "draft": false,
             "published_at": "2026-12-18T10:00:00Z", "assets": []}
        ])
    }

    #[test]
    fn semver_ordena_pre_release_corretamente() {
        let a = parse_semver("1.2.0").unwrap();
        let b = parse_semver("1.2.0-beta.2").unwrap();
        let c = parse_semver("1.2.0-beta.1").unwrap();
        let d = parse_semver("1.1.0").unwrap();
        assert_eq!(compare_semver(&a, &b), std::cmp::Ordering::Greater);
        assert_eq!(compare_semver(&b, &c), std::cmp::Ordering::Greater);
        assert_eq!(compare_semver(&a, &d), std::cmp::Ordering::Greater);
        assert_eq!(compare_semver(&c, &d), std::cmp::Ordering::Greater);
        // Tag com ou sem "v".
        assert_eq!(
            parse_semver("v1.2.0").unwrap(),
            parse_semver("1.2.0").unwrap()
        );
    }

    #[test]
    fn canal_estavel_ignora_beta_e_draft() {
        let rel = parse_releases(&json_releases());
        assert_eq!(rel.len(), 5);
        let estavel = pick_release(&rel, false).unwrap();
        assert_eq!(estavel.tag, "v1.2.0");
        let beta = pick_release(&rel, true).unwrap();
        assert_eq!(beta.tag, "v1.3.0-beta.2");
    }

    #[test]
    fn canal_beta_sem_beta_usa_a_maior_estavel() {
        let rel = parse_releases(&serde_json::json!([
            {"tag_name": "v1.0.0", "prerelease": false, "draft": false, "assets": []},
            {"tag_name": "v1.1.0", "prerelease": false, "draft": false, "assets": []}
        ]));
        assert_eq!(pick_release(&rel, true).unwrap().tag, "v1.1.0");
        assert_eq!(pick_release(&rel, false).unwrap().tag, "v1.1.0");
    }

    #[test]
    fn url_do_asset_tem_de_ser_do_repo_oficial() {
        let ok = "https://github.com/slydtaz/pc-sentinel/releases/download/v1.2.0/pc-sentinel.exe";
        assert!(validate_asset_url(ok).is_ok());
        assert!(validate_asset_url("http://github.com/slydtaz/pc-sentinel/x").is_err());
        assert!(validate_asset_url("https://github.com/outro/repo/x").is_err());
        assert!(validate_asset_url("https://exemplo.com/x.exe").is_err());
    }

    #[test]
    fn le_o_checksum_do_arquivo_correto() {
        let h1 = "a".repeat(64);
        let h2 = "b".repeat(64);
        let h3 = "c".repeat(64);
        let txt = format!("{h1}  outro.txt\n{h2}  pc-sentinel.exe\n{h3} *pc-sentinel.exe\n");
        assert_eq!(
            parse_checksum(&txt, "pc-sentinel.exe").as_deref(),
            Some(h2.as_str())
        );
        assert!(parse_checksum(&txt, "nao-existe.exe").is_none());
        assert!(parse_checksum("", "pc-sentinel.exe").is_none());
        // Hash invalido (nao hex) e recusado.
        let ruim = "zzz  pc-sentinel.exe\n".to_string();
        assert!(parse_checksum(&ruim, "pc-sentinel.exe").is_none());
    }

    #[test]
    fn script_de_aplicacao_e_gravado_sem_executar() {
        let dir = std::env::temp_dir().join(format!("pcs-upd-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let novo = dir.join("novo.exe");
        let atual = dir.join("atual.exe");
        std::fs::write(&novo, b"novo").unwrap();
        std::fs::write(&atual, b"atual").unwrap();
        let p = stage_apply_script(&novo, &atual, 4242, &dir).unwrap();
        assert!(p.exists());
        let txt = std::fs::read_to_string(&p).unwrap();
        assert!(txt.contains("4242"), "pid ausente: {txt}");
        assert!(txt.contains("backup"), "backup ausente: {txt}");
        assert!(txt.contains("Copy-Item"), "copia ausente: {txt}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Regressao: o helper de aplicacao precisa realmente EXECUTAR o script.
    /// Com DETACHED_PROCESS o PowerShell 5.1 saia com codigo 0 sem rodar nada.
    #[cfg(windows)]
    #[test]
    fn launch_apply_script_executa_o_helper() {
        let dir = std::env::temp_dir().join(format!("pcs-upd-launch-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let marker = dir.join("executou.txt");
        let script = dir.join("marcar.ps1");
        let conteudo = format!(
            "Set-Content -LiteralPath '{}' -Value 'ok'\n",
            marker.to_string_lossy().replace('\'', "''")
        );
        std::fs::write(&script, conteudo).unwrap();
        launch_apply_script(&script).unwrap();
        let mut ok = false;
        for _ in 0..80 {
            if marker.exists() {
                ok = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        let _ = std::fs::remove_dir_all(&dir);
        assert!(ok, "o helper do PowerShell nao executou o script");
    }
}
