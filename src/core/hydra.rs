//! Integracao com o Hydra Launcher: deteccao, snapshot do LevelDB e biblioteca de jogos.
use crate::core::{paths, proc};
use regex::bytes::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use walkdir::WalkDir;

/// Variante do Hydra instalado.
///
/// O repositório `hydralauncher/hydra` publica duas linhas: a **4.x** (Electron)
/// e a **5.x** "Neo" (nativo). As duas podem estar instaladas ao mesmo tempo na
/// mesma máquina, cada uma com o seu banco LevelDB.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum HydraFlavor {
    /// Hydra 5 "Neo" (nativo, `Hydra Neo.exe`).
    Neo,
    /// Hydra 4 (Electron, `Hydra.exe`).
    Electron,
    /// Hydra portátil (caminho configurado pelo usuário).
    Portable,
}

impl HydraFlavor {
    /// Nome curto em pt-BR (usado na interface).
    pub fn label(&self) -> &'static str {
        match self {
            HydraFlavor::Neo => "Neo (nativo)",
            HydraFlavor::Electron => "Electron (4.x)",
            HydraFlavor::Portable => "Portátil",
        }
    }

    /// Id estavel (usado nos relatorios e nas chaves de configuracao).
    pub fn id(&self) -> &'static str {
        match self {
            HydraFlavor::Neo => "hydra_neo",
            HydraFlavor::Electron => "hydra",
            HydraFlavor::Portable => "hydra_portatil",
        }
    }

    /// A pasta de dados (`%APPDATA%\hydralauncher*`) preferida por este flavor.
    pub fn preferred_user_data(&self) -> &'static str {
        match self {
            HydraFlavor::Neo => "hydralauncher-native",
            // Portátil usa o mesmo esquema do Electron (o usuário escolhe a pasta).
            HydraFlavor::Electron | HydraFlavor::Portable => "hydralauncher",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HydraInstall {
    pub root: PathBuf,
    pub exe: PathBuf,
    pub version: String,
    pub user_data: PathBuf,
    pub db_dir: PathBuf,
    pub default_games_dir: PathBuf,
    pub assets_dir: PathBuf,
    /// Qual variante do Hydra esta instalada.
    pub flavor: HydraFlavor,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HydraGame {
    pub key: String,
    pub shop: String,
    pub object_id: String,
    pub title: String,
    pub folder_name: String,
    pub download_path: String,
    pub executable_path: Option<PathBuf>,
    pub installed: bool,
    pub install_dir: Option<PathBuf>,
    pub size_bytes: u64,
    pub exe_candidates: Vec<PathBuf>,
    pub icon: Option<PathBuf>,
}

fn strip_quotes_unescape(raw: &str) -> String {
    let quoted = format!("\"{raw}\"");
    serde_json::from_str::<String>(&quoted)
        .unwrap_or_else(|_| raw.replace("\\\\", "\\").replace("\\\"", "\""))
}

static RE_MARKER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"!games!([a-z0-9_]+):([A-Za-z0-9_:\-]+)").unwrap());
static RE_FOLDER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#""folderName":"((?:[^"\\]|\\.)+)""#).unwrap());
static RE_TITLE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#""title"\s*:\s*"((?:[^"\\]|\\.)*)""#).unwrap());
static RE_EXE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#""executablePath"\s*:\s*"((?:[^"\\]|\\.)*)""#).unwrap());
static RE_DLPATH: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#""downloadPath"\s*:\s*"((?:[^"\\]|\\.)*)""#).unwrap());
static RE_SIZE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#""installedSizeInBytes"\s*:\s*([0-9]+)"#).unwrap());
static RE_OBJ: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#""objectId"\s*:\s*"([^"]*)""#).unwrap());
static RE_SHOP: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#""shop"\s*:\s*"([^"]*)""#).unwrap());

pub fn game_size(path: &Path) -> u64 {
    WalkDir::new(path)
        .follow_links(false)
        .into_iter()
        .filter_map(Result::ok)
        .filter(|e| e.file_type().is_file())
        .filter_map(|e| e.metadata().ok())
        .map(|m| m.len())
        .sum()
}

fn is_excluded_exe(name: &str) -> bool {
    let n = name.to_lowercase();
    [
        "unins",
        "redist",
        "vcredist",
        "dxsetup",
        "dxwebsetup",
        "oalinst",
        "physx",
        "dotnet",
        "install",
    ]
    .iter()
    .any(|k| n.contains(k))
}

pub fn exe_candidates(dir: &Path) -> Vec<PathBuf> {
    let mut root_exes = Vec::new();
    let mut sub_exes = Vec::new();
    for entry in WalkDir::new(dir)
        .max_depth(5)
        .follow_links(false)
        .into_iter()
        .filter_map(Result::ok)
    {
        if !entry.file_type().is_file() {
            continue;
        }
        let p = entry.path();
        let is_exe = p
            .extension()
            .and_then(|s| s.to_str())
            .map(|s| s.eq_ignore_ascii_case("exe"))
            .unwrap_or(false);
        if !is_exe {
            continue;
        }
        let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if is_excluded_exe(name) {
            continue;
        }
        if p.parent() == Some(dir) {
            root_exes.push(p.to_path_buf());
        } else {
            sub_exes.push(p.to_path_buf());
        }
    }
    root_exes.sort();
    sub_exes.sort();
    root_exes.extend(sub_exes);
    root_exes
}

/// Resolve as pastas de dados considerando Hydra 4 (Electron) e Hydra 5 (nativo).
/// O Hydra 5 guarda o banco em `%APPDATA%\hydralauncher-native\hydra-db` e importa o
/// banco legado (`%APPDATA%\hydralauncher\hydra-db`) na primeira execucao. Preferimos
/// sempre o banco nativo quando existe; o legado fica como fallback (Hydra 4).
/// Retorna `(user_data, db_dir, assets_dir)`.
pub fn resolve_data_dirs(appdata: &Path) -> (PathBuf, PathBuf, PathBuf) {
    let native = appdata.join("hydralauncher-native");
    let legacy = appdata.join("hydralauncher");
    let native_db = native.join("hydra-db");
    let legacy_db = legacy.join("hydra-db");
    let (user_data, db_dir) = if native_db.is_dir() {
        (native.clone(), native_db)
    } else if legacy_db.is_dir() || legacy.is_dir() {
        (legacy.clone(), legacy_db)
    } else {
        (native.clone(), native_db)
    };
    let assets_dir = if native.join("Assets").is_dir() {
        native.join("Assets")
    } else {
        legacy.join("Assets")
    };
    (user_data, db_dir, assets_dir)
}

/// Resolve as pastas de dados de um flavor especifico.
///
/// O banco preferido do flavor vem primeiro; se ele nao existir, o app cai para
/// o banco do outro flavor (o Hydra 5 importa o legado e vice-versa) e so entao
/// para a pasta preferida (ainda inexistente).
pub fn resolve_data_dirs_for_flavor(
    appdata: &Path,
    flavor: HydraFlavor,
) -> (PathBuf, PathBuf, PathBuf) {
    let native = appdata.join("hydralauncher-native");
    let legacy = appdata.join("hydralauncher");
    let native_db = native.join("hydra-db");
    let legacy_db = legacy.join("hydra-db");

    let (preferred, preferred_db, fallback, fallback_db) = match flavor {
        HydraFlavor::Neo => (&native, &native_db, &legacy, &legacy_db),
        HydraFlavor::Electron | HydraFlavor::Portable => (&legacy, &legacy_db, &native, &native_db),
    };

    let (user_data, db_dir) = if preferred_db.is_dir() {
        (preferred.to_path_buf(), preferred_db.to_path_buf())
    } else if fallback_db.is_dir() {
        (fallback.to_path_buf(), fallback_db.to_path_buf())
    } else {
        (preferred.to_path_buf(), preferred_db.to_path_buf())
    };

    let assets_dir = if preferred.join("Assets").is_dir() {
        preferred.join("Assets")
    } else if fallback.join("Assets").is_dir() {
        fallback.join("Assets")
    } else {
        preferred.join("Assets")
    };
    (user_data, db_dir, assets_dir)
}

/// Raizes usadas na deteccao (permite testes com pastas temporarias).
#[derive(Debug, Clone, Default)]
pub struct HydraRoots {
    /// `%LOCALAPPDATA%`
    pub local_appdata: PathBuf,
    /// `%ProgramFiles%`
    pub program_files: PathBuf,
    /// `%APPDATA%`
    pub appdata: PathBuf,
    /// `%USERPROFILE%`
    pub userprofile: PathBuf,
}

impl HydraRoots {
    /// Raizes reais desta maquina.
    pub fn from_env() -> Self {
        Self {
            local_appdata: std::env::var("LOCALAPPDATA")
                .map(PathBuf::from)
                .unwrap_or_default(),
            program_files: std::env::var("ProgramFiles")
                .map(PathBuf::from)
                .unwrap_or_else(|_| r"C:\Program Files".into()),
            appdata: std::env::var("APPDATA")
                .map(PathBuf::from)
                .unwrap_or_default(),
            userprofile: std::env::var("USERPROFILE")
                .map(PathBuf::from)
                .unwrap_or_default(),
        }
    }
}

/// Candidatos de instalacao por flavor: `(pasta, nome do exe)`.
fn candidate_dirs(roots: &HydraRoots) -> Vec<(HydraFlavor, PathBuf, &'static [&'static str])> {
    let mut out: Vec<(HydraFlavor, PathBuf, &'static [&'static str])> = Vec::new();
    let neo_exes: &[&str] = &["Hydra Neo.exe"];
    let el_exes: &[&str] = &["Hydra.exe", "hydra.exe"];
    if !roots.local_appdata.as_os_str().is_empty() {
        out.push((
            HydraFlavor::Neo,
            roots.local_appdata.join("Programs").join("Hydra Neo"),
            neo_exes,
        ));
        out.push((
            HydraFlavor::Neo,
            roots.local_appdata.join("Hydra Neo"),
            neo_exes,
        ));
        out.push((
            HydraFlavor::Electron,
            roots.local_appdata.join("Programs").join("Hydra"),
            el_exes,
        ));
        out.push((
            HydraFlavor::Electron,
            roots.local_appdata.join("Hydra"),
            el_exes,
        ));
    }
    if !roots.program_files.as_os_str().is_empty() {
        out.push((
            HydraFlavor::Neo,
            roots.program_files.join("Hydra Neo"),
            neo_exes,
        ));
        out.push((
            HydraFlavor::Electron,
            roots.program_files.join("Hydra"),
            el_exes,
        ));
    }
    out
}

/// Instalações do Hydra registradas como desinstaláveis no Windows.
///
/// Le apenas `HKLM/HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\*`
/// (64 e 32 bits) e devolve os `DisplayIcon`/`InstallLocation` que mencionam
/// "Hydra". Somente leitura.
fn registry_candidates() -> Vec<(HydraFlavor, PathBuf)> {
    use winreg::enums::*;
    let mut out: Vec<(HydraFlavor, PathBuf)> = Vec::new();
    for (hive, key_path) in [
        (
            HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
        ),
        (
            HKEY_CURRENT_USER,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
        ),
    ] {
        for view in [KEY_WOW64_64KEY, KEY_WOW64_32KEY] {
            let Ok(key) =
                winreg::RegKey::predef(hive).open_subkey_with_flags(key_path, KEY_READ | view)
            else {
                continue;
            };
            for name in key.enum_keys().flatten() {
                let Ok(sub) = key.open_subkey_with_flags(&name, KEY_READ | view) else {
                    continue;
                };
                let display = sub
                    .get_value::<String, _>("DisplayName")
                    .unwrap_or_default();
                if !display.to_lowercase().contains("hydra") {
                    continue;
                }
                let location = sub
                    .get_value::<String, _>("InstallLocation")
                    .unwrap_or_default();
                let icon = sub
                    .get_value::<String, _>("DisplayIcon")
                    .unwrap_or_default();
                let icon_path = icon.split(',').next().unwrap_or("").trim().to_string();
                let flavor = if display.to_lowercase().contains("neo") {
                    HydraFlavor::Neo
                } else {
                    HydraFlavor::Electron
                };
                for candidate in [location.trim().to_string(), icon_path] {
                    if candidate.is_empty() {
                        continue;
                    }
                    let p = PathBuf::from(&candidate);
                    let dir = if p.is_dir() {
                        p
                    } else {
                        p.parent().map(|x| x.to_path_buf()).unwrap_or(p)
                    };
                    if dir.as_os_str().is_empty() {
                        continue;
                    }
                    if !out.iter().any(|(_, d)| d == &dir) {
                        out.push((flavor, dir));
                    }
                }
            }
        }
    }
    out
}

/// Localiza o executavel de um diretorio candidato, se existir.
fn exe_in_dir(dir: &Path, names: &[&str]) -> Option<PathBuf> {
    for name in names {
        let exe = dir.join(name);
        if exe.is_file() {
            return Some(exe);
        }
    }
    None
}

/// Executavel de um diretorio generico (portatil): procura `Hydra*.exe`.
fn exe_generic(dir: &Path) -> Option<PathBuf> {
    let exe = exe_in_dir(dir, &["Hydra Neo.exe", "Hydra.exe", "hydra.exe"])?;
    Some(exe)
}

/// Detecta **todas** as instalacoes do Hydra desta maquina.
///
/// Nao para no primeiro achado: as linhas 4.x (Electron) e 5.x (Neo) podem estar
/// instaladas ao mesmo tempo, cada uma com o seu banco.
pub fn detect_all(cfg: Option<&crate::core::config::Config>) -> Vec<HydraInstall> {
    detect_all_with(&HydraRoots::from_env(), cfg)
}

/// [`detect_all`] com raizes injetaveis (testes com pastas temporarias).
pub fn detect_all_with(
    roots: &HydraRoots,
    cfg: Option<&crate::core::config::Config>,
) -> Vec<HydraInstall> {
    let mut found: Vec<(HydraFlavor, PathBuf, PathBuf)> = Vec::new();

    // Com a deteccao automatica DESLIGADA, valem so as pastas padrao/registro
    // quando o usuario NAO pediu o contrario: o caminho manual e o unico que
    // conta (o resto nao "vaza" do PC).
    let auto = cfg.map(|c| c.get_bool("hydra_auto_detect")).unwrap_or(true);

    // 1) Caminhos padrao (por flavor).
    if auto {
        for (flavor, dir, names) in candidate_dirs(roots) {
            if let Some(exe) = exe_in_dir(&dir, names) {
                push_candidate(&mut found, flavor, dir, exe);
            }
        }

        // 2) Registro do Windows (desinstaladores).
        for (flavor, dir) in registry_candidates() {
            if let Some(exe) = exe_generic(&dir) {
                push_candidate(&mut found, flavor, dir, exe);
            }
        }
    }

    // 3) Instalacao portatil configurada pelo usuario.
    if let Some(c) = cfg {
        if let Some(p) = c.get_str("hydra_manual_path") {
            let raw = PathBuf::from(p.trim());
            if !raw.as_os_str().is_empty() {
                let (dir, exe) = if raw.is_file() {
                    let d = raw.parent().map(|x| x.to_path_buf()).unwrap_or_default();
                    (d, raw.clone())
                } else if raw.is_dir() {
                    match exe_generic(&raw) {
                        Some(e) => (raw.clone(), e),
                        None => (raw.clone(), raw.join("Hydra.exe")),
                    }
                } else {
                    (PathBuf::new(), PathBuf::new())
                };
                if !dir.as_os_str().is_empty() {
                    push_candidate(&mut found, HydraFlavor::Portable, dir, exe);
                }
            }
        }
    }

    let appdata = if roots.appdata.as_os_str().is_empty() {
        std::env::var("APPDATA")
            .map(PathBuf::from)
            .unwrap_or_default()
    } else {
        roots.appdata.clone()
    };
    let home = if roots.userprofile.as_os_str().is_empty() {
        std::env::var("USERPROFILE")
            .map(PathBuf::from)
            .unwrap_or_default()
    } else {
        roots.userprofile.clone()
    };
    let default_games_dir = home.join("Downloads").join("hydra games");

    found
        .into_iter()
        .map(|(flavor, root, exe)| {
            let (user_data, db_dir, assets_dir) = resolve_data_dirs_for_flavor(&appdata, flavor);
            let version = version_from_powershell(&exe);
            HydraInstall {
                root,
                exe,
                version: if version.trim().is_empty() {
                    "?".into()
                } else {
                    version
                },
                user_data,
                db_dir,
                default_games_dir: default_games_dir.clone(),
                assets_dir,
                flavor,
            }
        })
        .collect()
}

/// Acrescenta um candidato sem duplicar (dedup pelo executavel canonico).
fn push_candidate(
    found: &mut Vec<(HydraFlavor, PathBuf, PathBuf)>,
    flavor: HydraFlavor,
    root: PathBuf,
    exe: PathBuf,
) {
    let key = std::fs::canonicalize(&exe).unwrap_or_else(|_| exe.clone());
    if found
        .iter()
        .any(|(_, _, e)| std::fs::canonicalize(e).unwrap_or_else(|_| e.clone()) == key)
    {
        return;
    }
    found.push((flavor, root, exe));
}

/// A primeira instalacao detectada (compatibilidade com a v1.0).
pub fn detect() -> Option<HydraInstall> {
    detect_all(None).into_iter().next()
}

/// A primeira instalacao de um flavor especifico.
pub fn detect_flavor(
    flavor: HydraFlavor,
    cfg: Option<&crate::core::config::Config>,
) -> Option<HydraInstall> {
    detect_all(cfg).into_iter().find(|h| h.flavor == flavor)
}

/// Copia o LevelDB para um snapshot no cache (Hydra aberto trava os arquivos originais).
pub fn snapshot_db(db_dir: &Path, cache_dir: &Path) -> Vec<PathBuf> {
    let _ = std::fs::create_dir_all(cache_dir);
    let mut out = Vec::new();
    let Ok(rd) = std::fs::read_dir(db_dir) else {
        return out;
    };
    for e in rd.flatten() {
        let p = e.path();
        if !p.is_file() {
            continue;
        }
        let ext = p
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_lowercase();
        if !(ext == "ldb" || ext == "log" || ext == "sst") {
            continue;
        }
        let name = p
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned();
        let dest = cache_dir.join(&name);
        let mut ok = false;
        for _ in 0..3 {
            if std::fs::copy(&p, &dest).is_ok() {
                ok = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(60));
        }
        if ok {
            out.push(dest);
        } else if dest.exists() {
            // usa snapshot anterior se nao conseguir copiar agora
            out.push(dest);
        }
    }
    out
}

/// Pastas de jogos varridas pelo app.
///
/// Com `hydra_games_auto_dirs` **desligado**, a pasta padrao (Downloads\hydra
/// games) deixa de ser incluida: valem so as pastas informadas pelo usuario.
pub fn default_games_dirs_with(
    hydra: Option<&HydraInstall>,
    extra: &[String],
    auto_dirs: bool,
) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if auto_dirs {
        if let Some(h) = hydra {
            dirs.push(h.default_games_dir.clone());
        } else {
            let home = std::env::var("USERPROFILE").unwrap_or_default();
            dirs.push(PathBuf::from(home).join("Downloads").join("hydra games"));
        }
    }
    for e in extra {
        let p = PathBuf::from(e);
        if !p.as_os_str().is_empty() && !dirs.contains(&p) {
            dirs.push(p);
        }
    }
    dirs
}

/// [`default_games_dirs`] com a deteccao automatica ligada (comportamento antigo).
pub fn default_games_dirs(hydra: Option<&HydraInstall>, extra: &[String]) -> Vec<PathBuf> {
    default_games_dirs_with(hydra, extra, true)
}

/// Interpreta o blob de bytes (LevelDB .ldb/.log) e cruza com o disco.
fn norm_name(s: &str) -> String {
    s.chars()
        .flat_map(|c| c.to_lowercase())
        .filter(|c| c.is_alphanumeric())
        .collect()
}

fn folder_matches_game(folder_name: &str, g: &HydraGame) -> bool {
    let nf = norm_name(folder_name);
    if nf.is_empty() {
        return false;
    }
    let ng = norm_name(&g.folder_name);
    if !ng.is_empty() && nf == ng {
        return true;
    }
    let nt = norm_name(&g.title);
    let contains =
        |a: &str, b: &str| a.len() >= 4 && b.len() >= 4 && (a.contains(b) || b.contains(a));
    !nt.is_empty() && contains(&nf, &nt)
}

/// Reconcilia `installed`/`install_dir`/`executable_path` com o que existe de fato nas pastas de jogos.
/// O LevelDB do Hydra 5 fragmenta registros e o regex de `executablePath` pode associar o jogo errado;
/// a pasta em disco com nome compativel com o titulo e a fonte de verdade.
fn reconcile_installed_from_disk(games: &mut [HydraGame], games_dirs: &[PathBuf]) {
    let mut dirs: Vec<PathBuf> = Vec::new();
    for gd in games_dirs {
        let Ok(rd) = std::fs::read_dir(gd) else {
            continue;
        };
        let mut ds: Vec<PathBuf> = rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_dir())
            .collect();
        ds.sort();
        dirs.extend(ds);
    }
    let mut claimed: std::collections::HashSet<PathBuf> = std::collections::HashSet::new();
    // 1) valida pastas ja atribuidas (inclusive as derivadas dos downloads) pelo nome da pasta.
    for g in games.iter_mut() {
        let Some(dir) = g.install_dir.clone() else {
            g.installed = false;
            g.executable_path = None;
            continue;
        };
        let fname = dir
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_string();
        let under = games_dirs.iter().any(|gd| dir.starts_with(gd));
        let exes =
            if under && dir.is_dir() && folder_matches_game(&fname, g) && !claimed.contains(&dir) {
                exe_candidates(&dir)
            } else {
                Vec::new()
            };
        if !exes.is_empty() {
            claimed.insert(dir.clone());
            g.folder_name = fname;
            g.executable_path = exes.into_iter().next();
            g.installed = true;
        } else {
            g.install_dir = None;
            g.executable_path = None;
            g.installed = false;
        }
    }
    // 2) jogos sem pasta: procura pasta compativel ainda nao reivindicada que tenha executavel.
    for g in games.iter_mut() {
        if g.install_dir.is_some() {
            continue;
        }
        for d in &dirs {
            if claimed.contains(d) {
                continue;
            }
            let fname = d.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if folder_matches_game(fname, g) {
                let exes = exe_candidates(d);
                if exes.is_empty() {
                    continue;
                }
                claimed.insert(d.clone());
                g.install_dir = Some(d.clone());
                g.installed = true;
                g.folder_name = fname.to_string();
                g.executable_path = exes.into_iter().next();
                break;
            }
        }
    }
}

pub fn parse_library_blob(
    bytes: &[u8],
    games_dirs: &[PathBuf],
    assets_dir: Option<&Path>,
    original_size: Option<u64>,
) -> Vec<HydraGame> {
    let mut downloads: Vec<(String, String)> = Vec::new(); // (folderName, downloadPath)
    for c in RE_FOLDER.captures_iter(bytes) {
        let folder = strip_quotes_unescape(&String::from_utf8_lossy(&c[1]));
        let start = c.get(0).map(|m| m.start()).unwrap_or(0);
        let win_start = start.saturating_sub(1500);
        let win_end = (start + 2500).min(bytes.len());
        let window = &bytes[win_start..win_end];
        let dl = RE_DLPATH
            .captures(window)
            .map(|m| strip_quotes_unescape(&String::from_utf8_lossy(&m[1])))
            .unwrap_or_default();
        if !folder.is_empty() {
            downloads.push((folder, dl));
        }
    }

    let mut by_key: HashMap<String, HydraGame> = HashMap::new();
    let mut order: Vec<String> = Vec::new();
    for c in RE_MARKER.captures_iter(bytes) {
        let shop = String::from_utf8_lossy(&c[1]).to_string();
        let marker_obj = String::from_utf8_lossy(&c[2]).to_string();
        let start = c.get(0).unwrap().end();
        let end = (start + 7000).min(bytes.len());
        let window_bytes = &bytes[start..end];
        let window = String::from_utf8_lossy(window_bytes);
        let Some(title_c) = RE_TITLE.captures(window.as_bytes()) else {
            continue;
        };
        let title = strip_quotes_unescape(&String::from_utf8_lossy(&title_c[1]));
        if title.is_empty() {
            continue;
        }
        let exe_raw = RE_EXE
            .captures(window.as_bytes())
            .map(|m| strip_quotes_unescape(&String::from_utf8_lossy(&m[1])))
            .unwrap_or_default();
        let object_id = RE_OBJ
            .captures(window.as_bytes())
            .map(|m| String::from_utf8_lossy(&m[1]).to_string())
            .unwrap_or_else(|| {
                marker_obj
                    .rsplit(':')
                    .next()
                    .unwrap_or(&marker_obj)
                    .to_string()
            });
        let shop = RE_SHOP
            .captures(window.as_bytes())
            .map(|m| String::from_utf8_lossy(&m[1]).to_string())
            .unwrap_or(shop);
        let size_hint = RE_SIZE
            .captures(window.as_bytes())
            .and_then(|m| String::from_utf8_lossy(&m[1]).parse::<u64>().ok())
            .unwrap_or(0);
        let exe_path = if exe_raw.is_empty() {
            None
        } else {
            Some(PathBuf::from(&exe_raw))
        };
        let key = format!("{shop}:{object_id}");
        // ignora registros de assets (que tem titulo de jogo mas sem objectId real de biblioteca? mantemos os que tem executablePath ou size)
        let valid_record =
            exe_path.is_some() || size_hint > 0 || RE_OBJ.captures(window.as_bytes()).is_some();
        if !valid_record {
            continue;
        }
        // O LevelDB fragmentado pode parear `executablePath` de outro registro; o estado
        // "instalado" e reconciliado pelo disco em `reconcile_installed_from_disk` abaixo.
        let _ = &exe_path;
        let install_dir: Option<PathBuf> = None;
        let folder_name = String::new();
        let game = HydraGame {
            key: key.clone(),
            shop,
            object_id,
            title,
            folder_name,
            download_path: String::new(),
            executable_path: None,
            installed: false,
            install_dir,
            size_bytes: size_hint,
            exe_candidates: Vec::new(),
            icon: None,
        };
        if !by_key.contains_key(&key) {
            order.push(key.clone());
        }
        by_key.insert(key, game);
    }

    let mut games: Vec<HydraGame> = order
        .into_iter()
        .filter_map(|k| by_key.remove(&k))
        .collect();
    // aplica downloads (folderName/downloadPath) a jogos sem pasta identificada
    for g in &mut games {
        if g.executable_path.is_some() || g.installed {
            continue;
        }
        // heuristica: pasta de download cujo nome contenha o titulo normalizado
        let norm = |s: &str| {
            s.to_lowercase()
                .chars()
                .filter(|c| c.is_ascii_alphanumeric())
                .collect::<String>()
        };
        let nt = norm(&g.title);
        for (folder, dlpath) in &downloads {
            let nf = norm(folder);
            if !nt.is_empty() && (nf.contains(&nt) || nt.contains(&nf)) {
                g.folder_name = folder.clone();
                g.download_path = dlpath.clone();
                let base = if dlpath.is_empty() {
                    games_dirs.first().cloned().unwrap_or_default()
                } else {
                    PathBuf::from(dlpath)
                };
                let cand = base.join(folder);
                if cand.is_dir() {
                    g.install_dir = Some(cand);
                    g.installed = true;
                }
                break;
            }
        }
    }

    reconcile_installed_from_disk(&mut games, games_dirs);

    // fallback: pastas no disco que nao viraram jogo
    for gd in games_dirs {
        let Ok(rd) = std::fs::read_dir(gd) else {
            continue;
        };
        let mut dirs: Vec<PathBuf> = rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_dir())
            .collect();
        dirs.sort();
        for d in dirs {
            let already = games
                .iter()
                .any(|g| g.install_dir.as_deref() == Some(d.as_path()));
            if already {
                continue;
            }
            let folder = d
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_string();
            if folder.is_empty() {
                continue;
            }
            let exes = exe_candidates(&d);
            games.push(HydraGame {
                key: format!("folder:{folder}"),
                shop: "local".into(),
                object_id: String::new(),
                title: folder.clone(),
                folder_name: folder,
                download_path: gd.to_string_lossy().into_owned(),
                executable_path: exes.first().cloned(),
                installed: !exes.is_empty(),
                install_dir: Some(d),
                size_bytes: 0,
                exe_candidates: Vec::new(),
                icon: None,
            });
        }
    }

    // completa dados de disco
    for g in &mut games {
        if let Some(dir) = &g.install_dir {
            g.size_bytes = game_size(dir);
            g.exe_candidates = exe_candidates(dir);
            if g.executable_path.is_none() {
                g.executable_path = g.exe_candidates.first().cloned();
            }
        } else if let Some(orig) = original_size {
            if g.size_bytes == 0 {
                g.size_bytes = orig;
            }
        }
        if let Some(assets) = assets_dir {
            let icon = assets
                .join(format!("{}-{}", g.shop, g.object_id))
                .join("icon.ico");
            if icon.exists() {
                g.icon = Some(icon);
            }
        }
    }
    games.sort_by(|a, b| {
        b.installed
            .cmp(&a.installed)
            .then_with(|| a.title.to_lowercase().cmp(&b.title.to_lowercase()))
    });
    games
}

pub fn read_library_snapshot(
    files: &[PathBuf],
    games_dirs: &[PathBuf],
    assets_dir: Option<&Path>,
) -> Vec<HydraGame> {
    // ordena por nome (ldb antes de log) e concatena com separador binario
    let mut sorted = files.to_vec();
    sorted.sort();
    let mut blob: Vec<u8> = Vec::new();
    for f in sorted {
        if let Ok(mut b) = std::fs::read(&f) {
            blob.append(&mut b);
            blob.extend_from_slice(b"\x00\xff\x00");
        }
    }
    parse_library_blob(&blob, games_dirs, assets_dir, None)
}

pub fn read_library(hydra: &HydraInstall, cfg: &crate::core::config::Config) -> Vec<HydraGame> {
    let cache = paths::cache_dir().join("hydra-snapshot");
    let files = snapshot_db(&hydra.db_dir, &cache);
    let extra = cfg.get_string_list("hydra_games_dirs");
    let mut dirs = vec![hydra.default_games_dir.clone()];
    for e in extra {
        let p = PathBuf::from(e);
        if !p.as_os_str().is_empty() && !dirs.contains(&p) {
            dirs.push(p);
        }
    }
    read_library_snapshot(&files, &dirs, Some(&hydra.assets_dir))
}

/// Le a biblioteca de **todos** os Hydra instalados e mescla sem duplicar.
///
/// A chave de deduplicacao e `shop:object_id` (o mesmo jogo nas linhas 4.x e
/// 5.x tem a mesma chave). Quando o mesmo jogo aparece em dois bancos, vence a
/// entrada mais rica (instalada, com tamanho e executavel).
///
/// Nenhum banco e escrito: a leitura e sempre por snapshot em cache.
pub fn read_library_all(
    installs: &[HydraInstall],
    cfg: &crate::core::config::Config,
) -> Vec<HydraGame> {
    let cache = paths::cache_dir().join("hydra-snapshot");
    let extra = cfg.get_string_list("hydra_games_dirs");

    // Pastas de jogos de todas as instalacoes (a reconciliacao usa todas).
    let mut dirs: Vec<PathBuf> = Vec::new();
    for h in installs {
        if !dirs.contains(&h.default_games_dir) {
            dirs.push(h.default_games_dir.clone());
        }
    }
    for e in &extra {
        let p = PathBuf::from(e);
        if !p.as_os_str().is_empty() && !dirs.contains(&p) {
            dirs.push(p);
        }
    }

    let mut by_key: HashMap<String, HydraGame> = HashMap::new();
    let mut order: Vec<String> = Vec::new();
    for h in installs {
        let files = snapshot_db(&h.db_dir, &cache.join(h.flavor.id()));
        if files.is_empty() {
            continue;
        }
        let games = read_library_snapshot(&files, &dirs, Some(&h.assets_dir));
        for g in games {
            let key = g.key.clone();
            match by_key.get(&key) {
                Some(prev) => {
                    if richer_than(&g, prev) {
                        by_key.insert(key, g);
                    }
                }
                None => {
                    order.push(key.clone());
                    by_key.insert(key, g);
                }
            }
        }
    }
    let mut out: Vec<HydraGame> = order
        .into_iter()
        .filter_map(|k| by_key.remove(&k))
        .collect();
    out.sort_by(|a, b| {
        b.installed
            .cmp(&a.installed)
            .then_with(|| a.title.to_lowercase().cmp(&b.title.to_lowercase()))
    });
    out
}

/// A entrada `a` tem mais informacao que a entrada `b`?
fn richer_than(a: &HydraGame, b: &HydraGame) -> bool {
    let score = |g: &HydraGame| -> u32 {
        let mut s = 0;
        if g.installed {
            s += 8;
        }
        if g.install_dir.is_some() {
            s += 4;
        }
        if g.executable_path.is_some() {
            s += 2;
        }
        if g.size_bytes > 0 {
            s += 1;
        }
        s
    };
    score(a) > score(b)
}

pub fn open_folder(path: &Path) -> Result<(), String> {
    if !path.exists() {
        return Err(format!("pasta nao encontrada: {}", path.display()));
    }
    // Caminho absoluto do explorer (evita executar um explorer.exe plantado ao lado do app elevado).
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    let exe = PathBuf::from(root).join("explorer.exe");
    let program = if exe.is_file() {
        exe.to_string_lossy().into_owned()
    } else {
        "explorer.exe".to_string()
    };
    std::process::Command::new(program)
        .arg(path)
        .spawn()
        .map(|_| ())
        .map_err(|e| e.to_string())
}

/// Le a versao instalada do Hydra para a central de atualizacoes.
pub fn local_version() -> Option<String> {
    detect().map(|h| h.version)
}

pub fn version_from_powershell(exe: &Path) -> String {
    let v = proc::run_ps(
        "(Get-Item -LiteralPath $exe).VersionInfo.FileVersion",
        Some(&serde_json::json!({"exe": exe.to_string_lossy()})),
        20,
    );
    match v {
        (true, out) => out.trim().lines().last().unwrap_or("").trim().to_string(),
        _ => String::new(),
    }
}

#[allow(dead_code)]
pub fn json_window(bytes: &[u8], pos: usize, before: usize, after: usize) -> Value {
    let start = pos.saturating_sub(before);
    let end = (pos + after).min(bytes.len());
    serde_json::json!({"bytes": bytes[start..end].len()})
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("pcs-hydra-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn parse_fragmented_fixture() {
        let root = tmp("fixture");
        let games_dir = root.join("hydra games");
        let g1 = games_dir.join("Game-One-SteamRIP");
        let g2 = games_dir.join("Game Two");
        std::fs::create_dir_all(g1.join("Bin")).unwrap();
        std::fs::create_dir_all(&g2).unwrap();
        let exe1 = g1.join("Bin").join("one.exe");
        let exe2 = g2.join("two.exe");
        std::fs::write(&exe1, b"MZ").unwrap();
        std::fs::write(&exe2, b"MZ").unwrap();
        std::fs::write(g1.join("unins000.exe"), b"MZ").unwrap();
        let j1 = serde_json::json!({"title":"Game One","objectId":"100","shop":"steam","installedSizeInBytes":1234,"executablePath":exe1.to_string_lossy()});
        let j2 = serde_json::json!({"title":"Game Two","objectId":"200","shop":"steam","installedSizeInBytes":50,"executablePath":exe2.to_string_lossy()});
        let dl = serde_json::json!({"shop":"steam","objectId":"200","folderName":"Game Two","downloadPath":games_dir.to_string_lossy(),"uri":"https://exemplo"});
        let mut blob: Vec<u8> = Vec::new();
        blob.extend_from_slice(b"\x00\x01binario\xff!games!steam:100\x00\x02");
        blob.extend_from_slice(j1.to_string().as_bytes());
        blob.extend_from_slice(b"\xff\xfe lixo binario !games!steam:200 xxx");
        blob.extend_from_slice(j2.to_string().as_bytes());
        blob.extend_from_slice(b"\x00\x00!downloads!x");
        blob.extend_from_slice(dl.to_string().as_bytes());
        blob.extend_from_slice(b"\x00!games!steam:300\x00");
        let j3 = serde_json::json!({"title":"Game Three","objectId":"300","shop":"steam","executablePath":""});
        blob.extend_from_slice(j3.to_string().as_bytes());
        let games = parse_library_blob(&blob, &[games_dir.clone()], None, None);
        let t1 = games
            .iter()
            .find(|g| g.title == "Game One")
            .expect("Game One");
        assert_eq!(t1.object_id, "100");
        assert_eq!(t1.folder_name, "Game-One-SteamRIP");
        assert!(t1.installed);
        assert_eq!(
            t1.exe_candidates
                .iter()
                .filter(|p| p.ends_with("one.exe"))
                .count(),
            1
        );
        assert!(t1
            .exe_candidates
            .iter()
            .all(|p| !p.to_string_lossy().to_lowercase().contains("unins")));
        assert_eq!(t1.size_bytes, 4); // 2 arquivos MZ = 4 bytes
        let t2 = games
            .iter()
            .find(|g| g.title == "Game Two")
            .expect("Game Two");
        assert!(t2.installed);
        let t3 = games
            .iter()
            .find(|g| g.title == "Game Three")
            .expect("Game Three");
        assert!(!t3.installed);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn empty_db_returns_empty_list() {
        let root = tmp("empty");
        let games_dir = root.join("vazio");
        std::fs::create_dir_all(&games_dir).unwrap();
        let games = parse_library_blob(b"", &[games_dir.clone()], None, None);
        assert!(games.is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn missing_games_dir_marks_not_installed() {
        let root = tmp("missing");
        let games_dir = root.join("nao-existe");
        let j = serde_json::json!({"title":"Fantasma","objectId":"999","shop":"steam","executablePath":"Z:\\nao\\existe\\f.exe"});
        let mut blob = b"!games!steam:999".to_vec();
        blob.extend_from_slice(j.to_string().as_bytes());
        let games = parse_library_blob(&blob, &[games_dir.clone()], None, None);
        let g = games.iter().find(|g| g.title == "Fantasma").unwrap();
        assert!(!g.installed);
        assert!(g.install_dir.is_none());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn snapshot_hydra_fixture_is_readonly_and_uses_cache_temporario() {
        let root = tmp("snapshot");
        let db_dir = root.join("hydra-db");
        let cache_dir = root.join("cache");
        let games_dir = root.join("games");
        std::fs::create_dir_all(&db_dir).unwrap();
        std::fs::create_dir_all(games_dir.join("Jogo")).unwrap();
        let exe = games_dir.join("Jogo").join("jogo.exe");
        std::fs::write(&exe, b"MZ").unwrap();

        let game = serde_json::json!({
            "title": "Jogo de teste",
            "objectId": "123",
            "shop": "steam",
            "executablePath": exe.to_string_lossy()
        });
        let mut data = b"!games!steam:123".to_vec();
        data.extend_from_slice(game.to_string().as_bytes());
        let source = db_dir.join("000003.ldb");
        std::fs::write(&source, &data).unwrap();

        let snapshots = snapshot_db(&db_dir, &cache_dir);
        assert_eq!(snapshots.len(), 1);
        assert_eq!(std::fs::read(&source).unwrap(), data);
        assert_eq!(std::fs::read(&snapshots[0]).unwrap(), data);
        let games = read_library_snapshot(&snapshots, &[games_dir], None);
        assert_eq!(games.len(), 1);
        assert_eq!(games[0].title, "Jogo de teste");
        assert!(games[0].installed);
        let _ = std::fs::remove_dir_all(&root);
    }
}

#[cfg(test)]
mod hydra5_paths_tests {
    use super::*;

    #[test]
    fn resolve_data_dirs_prefers_native_hydra5_db() {
        let base = std::env::temp_dir().join(format!("pcs-hydra5-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let appdata = base.join("AppData");
        let legacy = appdata.join("hydralauncher");
        let native = appdata.join("hydralauncher-native");
        std::fs::create_dir_all(legacy.join("hydra-db")).unwrap();
        // Só o legado (Hydra 4): usa o legado.
        let (ud, db, assets) = resolve_data_dirs(&appdata);
        assert_eq!(db, legacy.join("hydra-db"));
        assert_eq!(ud, legacy);
        assert_eq!(assets, legacy.join("Assets"));
        // Hydra 5 importa/cria o banco nativo: passa a preferir o nativo.
        std::fs::create_dir_all(native.join("hydra-db")).unwrap();
        let (ud2, db2, assets2) = resolve_data_dirs(&appdata);
        assert_eq!(db2, native.join("hydra-db"));
        assert_eq!(ud2, native);
        assert_eq!(assets2, legacy.join("Assets"));
        std::fs::create_dir_all(native.join("Assets")).unwrap();
        let (_, _, assets3) = resolve_data_dirs(&appdata);
        assert_eq!(assets3, native.join("Assets"));
        let _ = std::fs::remove_dir_all(&base);
    }

    // ------------------ Multi-flavor ------------------

    fn fake_exe(dir: &Path, name: &str) {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join(name), b"MZ").unwrap();
    }

    #[test]
    fn deteccao_automatica_desligada_so_usa_o_caminho_manual() {
        let base = std::env::temp_dir().join(format!("pcs-hydra-auto-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let local = base.join("Local");
        let pf = base.join("ProgramFiles");
        let appdata = base.join("AppData");
        fake_exe(&local.join("Programs").join("Hydra Neo"), "Hydra Neo.exe");
        std::fs::create_dir_all(appdata.join("hydralauncher-native").join("hydra-db")).unwrap();

        let roots = HydraRoots {
            local_appdata: local.clone(),
            program_files: pf.clone(),
            appdata: appdata.clone(),
            userprofile: base.join("Home"),
        };
        let mut cfg = crate::core::config::Config::new(None, Some(base.join("cfg.json")));

        // Automatico LIGADO: a pasta padrao e detectada.
        cfg.set("hydra_auto_detect", serde_json::json!(true));
        let found = detect_all_with(&roots, Some(&cfg));
        assert!(
            found.iter().any(|h| h.flavor == HydraFlavor::Neo),
            "com deteccao automatica o Hydra deve ser achado: {found:?}"
        );

        // Automatico DESLIGADO e sem caminho manual: nada e detectado.
        cfg.set("hydra_auto_detect", serde_json::json!(false));
        let found = detect_all_with(&roots, Some(&cfg));
        assert!(
            found.is_empty(),
            "sem deteccao e sem manual nao deve achar: {found:?}"
        );

        // Desligado, mas com o caminho manual configurado: e detectado.
        let manual = base.join("Portable");
        fake_exe(&manual, "Hydra.exe");
        cfg.set(
            "hydra_manual_path",
            serde_json::json!(manual.to_string_lossy().to_string()),
        );
        let found = detect_all_with(&roots, Some(&cfg));
        assert!(
            found.iter().any(|h| h.flavor == HydraFlavor::Portable),
            "o caminho manual deve valer: {found:?}"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn pastas_de_jogos_automaticas_desligadas() {
        let h = HydraInstall {
            root: std::path::PathBuf::from("C:\\jogo"),
            exe: std::path::PathBuf::from("C:\\jogo\\Hydra.exe"),
            version: "5.0.2".into(),
            user_data: std::path::PathBuf::from("C:\\dados"),
            db_dir: std::path::PathBuf::from("C:\\dados\\hydra-db"),
            default_games_dir: std::path::PathBuf::from("C:\\jogos"),
            assets_dir: std::path::PathBuf::from("C:\\dados\\Assets"),
            flavor: HydraFlavor::Neo,
        };
        let extras = vec!["C:\\extras".to_string()];
        // Com deteccao automatica: entra a pasta padrao e a extra.
        let com_auto = default_games_dirs_with(Some(&h), &extras, true);
        assert_eq!(com_auto.len(), 2, "{com_auto:?}");
        // Sem deteccao automatica: vale so a pasta extra informada.
        let sem_auto = default_games_dirs_with(Some(&h), &extras, false);
        assert_eq!(sem_auto.len(), 1, "{sem_auto:?}");
        assert!(sem_auto[0].to_string_lossy().contains("extras"));
    }

    #[test]
    fn detecta_neo_e_electron_ao_mesmo_tempo() {
        let base = std::env::temp_dir().join(format!("pcs-hydra-flavor-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let local = base.join("Local");
        let pf = base.join("ProgramFiles");
        let appdata = base.join("AppData");
        let home = base.join("Home");
        // Neo (nativo) em %LOCALAPPDATA%\Programs\Hydra Neo
        fake_exe(&local.join("Programs").join("Hydra Neo"), "Hydra Neo.exe");
        // Electron em %ProgramFiles%\Hydra
        fake_exe(&pf.join("Hydra"), "Hydra.exe");
        std::fs::create_dir_all(appdata.join("hydralauncher-native").join("hydra-db")).unwrap();
        std::fs::create_dir_all(appdata.join("hydralauncher").join("hydra-db")).unwrap();

        let roots = HydraRoots {
            local_appdata: local.clone(),
            program_files: pf.clone(),
            appdata: appdata.clone(),
            userprofile: home.clone(),
        };
        let found = detect_all_with(&roots, None);
        assert!(found.len() >= 2, "installs: {found:?}");
        assert!(found.iter().any(|h| h.flavor == HydraFlavor::Neo));
        assert!(found.iter().any(|h| h.flavor == HydraFlavor::Electron));

        // Cada flavor usa o seu banco preferido.
        let neo = found.iter().find(|h| h.flavor == HydraFlavor::Neo).unwrap();
        assert_eq!(
            neo.db_dir,
            appdata.join("hydralauncher-native").join("hydra-db")
        );
        let el = found
            .iter()
            .find(|h| h.flavor == HydraFlavor::Electron)
            .unwrap();
        assert_eq!(el.db_dir, appdata.join("hydralauncher").join("hydra-db"));
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn banco_do_flavor_cai_para_o_outro_quando_o_preferido_nao_existe() {
        let base = std::env::temp_dir().join(format!("pcs-hydra-fallback-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let appdata = base.join("AppData");
        // So existe o banco nativo (Hydra 5).
        std::fs::create_dir_all(appdata.join("hydralauncher-native").join("hydra-db")).unwrap();
        let (ud, db, _) = resolve_data_dirs_for_flavor(&appdata, HydraFlavor::Electron);
        assert_eq!(
            db,
            appdata.join("hydralauncher-native").join("hydra-db"),
            "o Electron deve cair para o banco nativo"
        );
        assert_eq!(ud, appdata.join("hydralauncher-native"));

        // So existe o banco legado (Hydra 4).
        let appdata2 = base.join("AppData2");
        std::fs::create_dir_all(appdata2.join("hydralauncher").join("hydra-db")).unwrap();
        let (_, db2, _) = resolve_data_dirs_for_flavor(&appdata2, HydraFlavor::Neo);
        assert_eq!(db2, appdata2.join("hydralauncher").join("hydra-db"));
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn hydra_portatil_vem_do_caminho_configurado() {
        let base = std::env::temp_dir().join(format!("pcs-hydra-portatil-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let portatil = base.join("Portable");
        fake_exe(&portatil, "Hydra.exe");
        let cfg_path = base.join("cfg.json");
        let mut cfg = crate::core::config::Config::new(None, Some(cfg_path));
        cfg.set(
            "hydra_manual_path",
            serde_json::json!(portatil.to_string_lossy()),
        );

        let roots = HydraRoots {
            local_appdata: base.join("Local"),
            program_files: base.join("ProgramFiles"),
            appdata: base.join("AppData"),
            userprofile: base.join("Home"),
        };
        let found = detect_all_with(&roots, Some(&cfg));
        let p = found
            .iter()
            .find(|h| h.flavor == HydraFlavor::Portable)
            .expect("portátil não detectado");
        assert_eq!(p.exe, portatil.join("Hydra.exe"));
        assert_eq!(p.root, portatil);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn biblioteca_mesclada_sem_duplicatas_entre_bancos() {
        // Duas entradas iguais (mesma chave `shop:object_id`) em bancos diferentes
        // viram UM jogo na biblioteca final.
        let j = serde_json::json!({
            "title": "Jogo Compartilhado",
            "objectId": "777",
            "shop": "steam",
            "installedSizeInBytes": 42,
            "executablePath": "C:\\jogos\\Jogo\\game.exe"
        });
        let blob = {
            let mut b = b"!games!steam:777".to_vec();
            b.extend_from_slice(j.to_string().as_bytes());
            b
        };
        let games_a = parse_library_blob(&blob, &[], None, None);
        let games_b = parse_library_blob(&blob, &[], None, None);
        assert_eq!(games_a.len(), 1);
        assert_eq!(games_b.len(), 1);

        // A entrada "mais rica" (instalada) vence a outra.
        let mut rica = games_a[0].clone();
        rica.installed = true;
        rica.install_dir = Some(PathBuf::from("C:\\jogos\\Jogo"));
        let pobre = games_b[0].clone();
        assert!(richer_than(&rica, &pobre));
        assert!(!richer_than(&pobre, &rica));
        let _ = std::fs::remove_dir_all(
            std::env::temp_dir().join(format!("pcs-hydra-merge-{}", std::process::id())),
        );
    }
}
