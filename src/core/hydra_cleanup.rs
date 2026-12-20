//! Restos do Hydra Launcher: reclassificacao das entradas da biblioteca pelo disco,
//! deteccao de restos (pastas de jogos, caches do Hydra, AppData/LocalAppData/Temp)
//! e remocao segura (whitelist + confirmacao "APAGAR" na UI).
//!
//! Regras de seguranca aplicadas aqui:
//! * a analise (`scan_cleanup`) e SOMENTE LEITURA;
//! * nada e removido sem passar por `validate_deletable`/`delete_items`, que
//!   revalidam a whitelist no momento da remocao (a UI nao e confiavel);
//! * `hydra-db`, `Assets`, `CommonRedist`, `epic-sessions-db`, `updater` e afins
//!   nunca podem ser removidos;
//! * saves/configs de jogos INSTALADOS (AppData/Documents/Saved Games) nunca
//!   entram na lista de restos (sao apenas anotados como preservados);
//! * reparse points (symlink/junction) sao recusados no alvo e nos descendentes.
use crate::core::hydra::{self, HydraGame, HydraInstall};
use crate::core::proc;
use serde_json::Value;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

/// Subpastas de cache do Hydraconsidered seguras para remocao.
pub const SAFE_CACHE_DIRS: &[&str] = &[
    "Cache",
    "GPUCache",
    "Code Cache",
    "DawnGraphiteCache",
    "DawnWebGPUCache",
    "Crashpad",
];

/// Nomes de pasta/arquivo que nunca podem ser removidos (comparacao case-insensitive).
pub const PROTECTED_NAMES: &[&str] = &[
    "hydra-db",
    "assets",
    "commonredist",
    "epic-sessions-db",
    "updater",
    "current",
    "lock",
    "logs",
    "analytics",
    "cloud-save-rules",
    "ludusavi",
    "shortcut-assets",
    "shared_proto_db",
    "themes",
    "local storage",
    "session storage",
    "webstorage",
    "blob_storage",
    "network",
    "downloadranges",
    "videodecodestats",
    "shared dictionary",
    "sharedstorage",
    "documents",
    "saved games",
];

/// Prefixos conhecidos de resto do Hydra em AppData/LocalAppData/Temp.
/// O nome precisa COMECAR com um destes (evita falsos positivos).
const HYDRA_LEFTOVER_MARKERS: &[&str] = &["hydra", "hydralauncher", "hydraneo", "gg.hydra"];

/// Estado reclassificado de uma entrada da biblioteca (pelo disco, nao pelo banco).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryState {
    /// Pasta do jogo existe e contem executavel valido.
    Installed,
    /// Pasta existe com arquivos, mas sem executavel (download incompleto).
    Incomplete,
    /// Pasta existe e esta vazia (orfã).
    LeftoverDir,
    /// Nada no disco: so existe o registro no banco do Hydra.
    Ghost,
}

impl EntryState {
    /// Rotulo curto em pt-BR (usado como badge na UI).
    pub fn label(&self) -> &'static str {
        match self {
            EntryState::Installed => "instalado",
            EntryState::Incomplete => "incompleto",
            EntryState::LeftoverDir => "pasta orfa",
            EntryState::Ghost => "so no registro do Hydra",
        }
    }

    /// Rotulo longo (tooltip).
    pub fn description(&self) -> &'static str {
        match self {
            EntryState::Installed => "Pasta do jogo encontrada com executavel valido.",
            EntryState::Incomplete => {
                "Pasta do download existe com arquivos, mas sem executavel: download incompleto."
            }
            EntryState::LeftoverDir => "Pasta do jogo existe mas esta vazia (orfã).",
            EntryState::Ghost => "So existe o registro no banco do Hydra; nada no disco.",
        }
    }

    /// `true` quando a entrada nao esta instalada (candidata a limpeza).
    pub fn is_not_installed(&self) -> bool {
        !matches!(self, EntryState::Installed)
    }
}

/// Tipo do item encontrado na varredura.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ItemKind {
    /// Pasta do jogo (vazia ou sem utilidade) dentro de uma raiz de jogos.
    GameDir,
    /// Pasta de download incompleto (arquivos, sem executavel).
    PartialDir,
    /// Cache do Hydra (pasta aprovada para remocao).
    CacheDir,
    /// Resto em AppData/LocalAppData.
    AppDataDir,
    /// Resto temporario do Hydra em %TEMP%.
    TempDir,
}

impl ItemKind {
    pub fn label(&self) -> &'static str {
        match self {
            ItemKind::GameDir => "pasta do jogo",
            ItemKind::PartialDir => "download incompleto",
            ItemKind::CacheDir => "cache do Hydra",
            ItemKind::AppDataDir => "dados em AppData",
            ItemKind::TempDir => "temporario do Hydra",
        }
    }
}

/// Item encontrado pela varredura (pasta/arquivo candidato a remocao).
#[derive(Debug, Clone)]
pub struct CleanupItem {
    pub path: PathBuf,
    pub bytes: u64,
    pub kind: ItemKind,
    /// `true` = considered seguro pelo app (cache aprovada/temporario).
    /// `false` = exige revisao manual do usuario.
    pub safe: bool,
    /// Motivo (ex.: "cache do Hydra", "nome coincide com jogo nao instalado").
    pub reason: String,
    /// Entrada da biblioteca relacionada (quando houver).
    pub entry_key: Option<String>,
}

/// Relatorio por entrada da biblioteca do Hydra.
#[derive(Debug, Clone)]
pub struct EntryReport {
    pub key: String,
    pub title: String,
    pub shop: String,
    pub state: EntryState,
    pub install_dir: Option<PathBuf>,
    pub size_bytes: u64,
    /// Itens de resto pertencentes a esta entrada.
    pub items: Vec<CleanupItem>,
    /// `true` quando outro jogo instalado aponta para a mesma pasta.
    pub shared_install: bool,
    /// Observacao curta (ex.: "saves preservados em ...").
    pub note: Option<String>,
}

/// Relatorio completo da varredura de restos (somente leitura).
#[derive(Debug, Clone, Default)]
pub struct CleanupReport {
    pub entries: Vec<EntryReport>,
    /// Todos os itens (dos jogos e de fora dos jogos).
    pub items: Vec<CleanupItem>,
    pub total_leftover_bytes: u64,
    pub total_cache_bytes: u64,
    pub installed_bytes: u64,
    pub hydra_running: bool,
    pub notes: Vec<String>,
    /// Whitelist usada na validacao da remocao (revalidada no delete).
    pub whitelist: CleanupWhitelist,
}

/// Whitelist de remocao derivada da varredura.
#[derive(Debug, Clone, Default)]
pub struct CleanupWhitelist {
    /// Raizes de jogos conhecidas (canonicalizadas).
    pub games_roots: Vec<PathBuf>,
    /// Subpastas de cache do Hydra aprovadas.
    pub safe_cache_dirs: Vec<PathBuf>,
    /// Raiz temporaria do usuario.
    pub temp_root: Option<PathBuf>,
    /// Raizes de AppData/LocalAppData inspecionadas.
    pub appdata_roots: Vec<PathBuf>,
    /// Caminhos exatos aprovados para remocao (canonicalizados).
    pub approved: Vec<PathBuf>,
    /// Caminhos que nunca podem ser removidos.
    pub protected: Vec<PathBuf>,
}

/// Relatorio da remocao de restos.
#[derive(Debug, Clone, Default)]
pub struct DeleteReport {
    pub removed: usize,
    pub failed: usize,
    pub freed_bytes: u64,
    pub details: Vec<String>,
}

/// Relatorio da desinstalacao de um jogo instalado.
#[derive(Debug, Clone, Default)]
pub struct UninstallReport {
    pub freed_bytes: u64,
    /// Caminhos removidos.
    pub removed: Vec<PathBuf>,
    /// Caminhos preservados (saves/configs do jogo).
    pub preserved: Vec<PathBuf>,
    pub notes: Vec<String>,
}

/// Raizes usadas na varredura (permite override para testes).
#[derive(Debug, Clone, Default)]
pub struct CleanupRoots {
    pub games_roots: Vec<PathBuf>,
    pub appdata: Option<PathBuf>,
    pub local_appdata: Option<PathBuf>,
    pub temp: Option<PathBuf>,
    pub home: Option<PathBuf>,
    pub user_data: PathBuf,
    pub legacy_user_data: Option<PathBuf>,
    pub assets_dir: PathBuf,
    pub db_dir: PathBuf,
}

impl CleanupRoots {
    /// Raizes derivadas do ambiente + do Hydra detectado.
    pub fn from_env(hydra: &HydraInstall, extra_games_dirs: &[String]) -> Self {
        let mut games_roots: Vec<PathBuf> = Vec::new();
        let push_root = |p: PathBuf, roots: &mut Vec<PathBuf>| {
            if p.as_os_str().is_empty() {
                return;
            }
            let c = std::fs::canonicalize(&p).unwrap_or(p.clone());
            if !roots.contains(&c) {
                roots.push(c);
            }
        };
        push_root(hydra.default_games_dir.clone(), &mut games_roots);
        for e in extra_games_dirs {
            if e.trim().is_empty() {
                continue;
            }
            push_root(PathBuf::from(e), &mut games_roots);
        }
        let appdata = std::env::var("APPDATA")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from);
        let local_appdata = std::env::var("LOCALAPPDATA")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from);
        let temp = std::env::var("TEMP")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .or_else(|| local_appdata.as_ref().map(|l| l.join("Temp")));
        let home = std::env::var("USERPROFILE")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from);
        let legacy = appdata
            .as_ref()
            .map(|a| a.join("hydralauncher"))
            .filter(|p| p.is_dir());
        CleanupRoots {
            games_roots,
            appdata,
            local_appdata,
            temp,
            home,
            user_data: hydra.user_data.clone(),
            legacy_user_data: legacy,
            assets_dir: hydra.assets_dir.clone(),
            db_dir: hydra.db_dir.clone(),
        }
    }
}

// --------------------------------------------------------------------- helpers

/// Normaliza um nome para comparacao (minusculas, sem espacos/underscores/hifens).
pub fn normalize_name(s: &str) -> String {
    s.to_lowercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect()
}

/// Caminho legivel (remove o prefixo verbatim `\\?\` do Windows).
pub fn pretty_path(p: &Path) -> String {
    let s = p.display().to_string();
    if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        return format!(r"\\{rest}");
    }
    s.strip_prefix(r"\\?\").unwrap_or(&s).to_string()
}

fn dir_is_empty(p: &Path) -> bool {
    match std::fs::read_dir(p) {
        Ok(mut rd) => rd.next().is_none(),
        Err(_) => false,
    }
}

/// Soma dos tamanhos dos arquivos (sem seguir links).
pub fn tree_size(p: &Path) -> u64 {
    if p.is_file() {
        return p.metadata().map(|m| m.len()).unwrap_or(0);
    }
    WalkDir::new(p)
        .follow_links(false)
        .into_iter()
        .filter_map(Result::ok)
        .filter(|e| e.file_type().is_file())
        .filter_map(|e| e.metadata().ok())
        .map(|m| m.len())
        .sum()
}

/// `true` quando o path e um reparse point (symlink ou junction no Windows).
pub fn is_reparse_point(path: &Path) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        match std::fs::symlink_metadata(path) {
            Ok(m) => {
                const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
                m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
            }
            Err(_) => false,
        }
    }
    #[cfg(not(windows))]
    {
        std::fs::symlink_metadata(path)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false)
    }
}

/// `true` quando o path (ou algum descendente) e reparse point.
fn contains_reparse_point(path: &Path) -> bool {
    if is_reparse_point(path) {
        return true;
    }
    for entry in WalkDir::new(path)
        .follow_links(false)
        .into_iter()
        .filter_map(Result::ok)
    {
        if entry.file_type().is_symlink() {
            return true;
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
            if entry.path() != path
                && entry.metadata().map(|m| m.file_attributes()).unwrap_or(0)
                    & FILE_ATTRIBUTE_REPARSE_POINT
                    != 0
            {
                return true;
            }
        }
    }
    false
}

fn is_drive_root(p: &Path) -> bool {
    p.parent().is_none()
}

fn has_protected_component(p: &Path) -> bool {
    p.components().any(|c| {
        let s = c.as_os_str().to_string_lossy().to_lowercase();
        PROTECTED_NAMES.iter().any(|p| *p == s)
    })
}

fn is_under(child: &Path, root: &Path) -> bool {
    child == root || child.starts_with(root)
}

fn is_direct_child(child: &Path, root: &Path) -> bool {
    match child.parent() {
        Some(p) => p == root,
        None => false,
    }
}

/// Casa nome de pasta com o titulo normalizado do jogo (contem/igual).
fn title_matches(n_title: &str, n_folder: &str) -> bool {
    if n_title.len() < 4 || n_folder.len() < 4 {
        return false;
    }
    n_title == n_folder
        || n_folder.starts_with(n_title)
        || n_folder.contains(n_title)
        || (n_title.contains(n_folder) && n_folder.len() >= 4)
}

/// Casa nomes exatos (folder_name/object_id).
fn exact_match(a: &str, b: &str) -> bool {
    !a.is_empty() && a == b
}

/// `true` quando o nome parece um resto conhecido do Hydra.
/// Regra propositalmente estrita: o nome precisa COMECAR com "hydra"/"gg.hydra"
/// (evita capturar pastas de terceiros que apenas contenham "hydra" no meio).
fn is_hydra_branded(name: &str) -> bool {
    let n = name.to_lowercase();
    let n = n.trim_start_matches('.').to_string();
    HYDRA_LEFTOVER_MARKERS.iter().any(|m| n.starts_with(m))
}

/// Uma pasta encontrada na raiz de jogos.
#[derive(Debug, Clone)]
struct RootFolder {
    path: PathBuf,
    norm: String,
}

/// `true` quando o processo do Hydra esta em execucao (checagem read-only).
///
/// Lista EXATA de nomes de processo do launcher (evita falsos positivos com
/// programas de terceiros que apenas contenham "hydra" no nome) + fallback pelo
/// caminho do executavel (instalacao "Hydra Neo" / "hydralauncher").
pub fn hydra_running() -> bool {
    let script = r#"
$names = @()
Get-Process -ErrorAction SilentlyContinue | ForEach-Object {
  $p = $_.ProcessName
  if ($p -notmatch '(?i)^hydra') { return }
  $path = ''
  try { $path = $_.Path } catch { $path = '' }
  $known = $p -match '(?i)^(hydra|hydra neo|hydra neo helper|hydra launcher|hydralauncher|hydra updater|hydralauncher-updater)$'
  $byPath = ($path -ne '') -and (($path -match '(?i)hydra neo') -or ($path -match '(?i)hydralauncher'))
  if ($known -or $byPath) { $names += $p }
}
$names
"#;
    match proc::run_ps_json(script, None, 25) {
        Ok(v) => match v {
            Value::Array(a) => !a.is_empty(),
            Value::String(s) => !s.trim().is_empty(),
            Value::Null => false,
            _ => true,
        },
        Err(_) => false,
    }
}

/// Processos em execucao cujo executavel esta dentro de `dir` (CIM, read-only).
fn processes_under(dir: &Path) -> Vec<String> {
    let script = r#"
Get-CimInstance -ClassName Win32_Process -ErrorAction SilentlyContinue |
  Where-Object { $_.ExecutablePath } |
  Select-Object ProcessId, Name, ExecutablePath
"#;
    let Ok(v) = proc::run_ps_json(script, None, 40) else {
        return Vec::new();
    };
    let dir_l = dir.to_string_lossy().to_lowercase();
    let mut out = Vec::new();
    let mut push = |obj: &Value| {
        let path = obj
            .get("ExecutablePath")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_lowercase();
        if !path.is_empty() && path.starts_with(&dir_l) {
            let pid = obj.get("ProcessId").and_then(|x| x.as_i64()).unwrap_or(0);
            let name = obj.get("Name").and_then(|x| x.as_str()).unwrap_or("?");
            out.push(format!("{name} (PID {pid})"));
        }
    };
    match v {
        Value::Array(a) => {
            for o in a {
                push(&o);
            }
        }
        Value::Object(_) => push(&v),
        _ => {}
    }
    out
}

// ---------------------------------------------------------------------- varredura

/// Varre o PC em busca de restos do Hydra. SOMENTE LEITURA.
pub fn scan_cleanup(
    hydra: &HydraInstall,
    games: &[HydraGame],
    extra_games_dirs: &[String],
) -> CleanupReport {
    let roots = CleanupRoots::from_env(hydra, extra_games_dirs);
    let running = hydra_running();
    scan_cleanup_with_roots(hydra, games, &roots, running)
}

/// Igual a [`scan_cleanup`], mas com raizes e estado do Hydra injetados (testes).
pub fn scan_cleanup_with_roots(
    hydra: &HydraInstall,
    games: &[HydraGame],
    roots: &CleanupRoots,
    hydra_running: bool,
) -> CleanupReport {
    let mut report = CleanupReport {
        hydra_running,
        ..Default::default()
    };

    // 1) Pastas diretamente abaixo das raizes de jogos.
    let folders = collect_root_folders(roots);

    // 2) Casamento jogo -> pasta.
    let matches = match_folders(games, &folders, roots);

    // 3) Classificacao por disco.
    let mut claims: HashMap<usize, Vec<usize>> = HashMap::new(); // pasta -> jogos
    let mut entries: Vec<EntryReport> = Vec::new();
    let mut folder_owner: HashMap<usize, usize> = HashMap::new(); // pasta -> jogo instalado

    for (gi, g) in games.iter().enumerate() {
        let m = matches[gi];
        let (state, install_dir, size_bytes) = match m {
            Some(fi) => {
                let folder = &folders[fi].path;
                claims.entry(fi).or_default().push(gi);
                if !hydra::exe_candidates(folder).is_empty() {
                    folder_owner.entry(fi).or_insert(gi);
                    (
                        EntryState::Installed,
                        Some(folder.clone()),
                        tree_size(folder),
                    )
                } else if dir_is_empty(folder) {
                    (EntryState::LeftoverDir, Some(folder.clone()), 0)
                } else {
                    (
                        EntryState::Incomplete,
                        Some(folder.clone()),
                        tree_size(folder),
                    )
                }
            }
            None => (EntryState::Ghost, None, 0),
        };
        entries.push(EntryReport {
            key: g.key.clone(),
            title: g.title.clone(),
            shop: g.shop.clone(),
            state,
            install_dir,
            size_bytes,
            items: Vec::new(),
            shared_install: false,
            note: None,
        });
    }

    // 3b) Pastas compartilhadas por mais de um jogo instalado.
    for (fi, owners) in &claims {
        if owners.len() > 1 {
            for gi in owners {
                if entries[*gi].state == EntryState::Installed {
                    entries[*gi].shared_install = true;
                }
            }
        }
        let _ = fi;
    }

    // 4) Restos de jogos nao instalados: pastas nao reivindicadas por jogo instalado.
    let mut used_folders: Vec<usize> = Vec::new();
    for (gi, g) in games.iter().enumerate() {
        if entries[gi].state == EntryState::Installed {
            continue;
        }
        let mut candidates: Vec<usize> = Vec::new();
        if let Some(fi) = matches[gi] {
            candidates.push(fi);
        }
        // pasta cujo nome casa com o titulo/folder_name/objectId e NAO esta busy.
        for (fi, f) in folders.iter().enumerate() {
            if candidates.contains(&fi) {
                continue;
            }
            if folder_owner.contains_key(&fi) {
                continue;
            }
            if matches_name_of(g, &f.norm) {
                candidates.push(fi);
            }
        }
        for fi in candidates {
            if used_folders.contains(&fi) {
                continue;
            }
            used_folders.push(fi);
            let folder = &folders[fi].path;
            let bytes = tree_size(folder);
            let empty = dir_is_empty(folder);
            let kind = if empty {
                ItemKind::GameDir
            } else {
                ItemKind::PartialDir
            };
            let reason = if empty {
                format!("Pasta vazia de \"{}\" (jogo nao instalado).", g.title)
            } else {
                format!(
                    "Resto de \"{}\" (jogo nao instalado, sem executavel).",
                    g.title
                )
            };
            let item = CleanupItem {
                path: folder.clone(),
                bytes,
                kind,
                safe: false,
                reason,
                entry_key: Some(g.key.clone()),
            };
            entries[gi].items.push(item.clone());
            report.items.push(item);
        }
    }

    // 5) Caches seguros do Hydra (user_data atual e legado).
    let mut safe_cache_dirs: Vec<PathBuf> = Vec::new();
    let mut hydra_roots: Vec<PathBuf> = Vec::new();
    for root in [
        Some(roots.user_data.clone()),
        roots.legacy_user_data.clone(),
    ]
    .into_iter()
    .flatten()
    {
        hydra_roots.push(root.clone());
        for name in SAFE_CACHE_DIRS {
            let p = root.join(name);
            if p.is_dir() {
                let bytes = tree_size(&p);
                safe_cache_dirs.push(p.clone());
                report.items.push(CleanupItem {
                    path: p,
                    bytes,
                    kind: ItemKind::CacheDir,
                    safe: true,
                    reason: format!("Cache do Hydra ({name}) — pode ser recriado pelo aplicativo."),
                    entry_key: None,
                });
            }
        }
    }

    // 6) AppData/LocalAppData: restos de jogos nao instalados + restos conhecidos do Hydra.
    let mut appdata_roots: Vec<PathBuf> = Vec::new();
    let installed_titles: Vec<String> = entries
        .iter()
        .filter(|e| e.state == EntryState::Installed)
        .map(|e| normalize_name(&e.title))
        .collect();
    for root in [roots.appdata.clone(), roots.local_appdata.clone()]
        .into_iter()
        .flatten()
    {
        appdata_roots.push(root.clone());
        let Ok(rd) = std::fs::read_dir(&root) else {
            continue;
        };
        let mut children: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
        children.sort();
        for child in children {
            let Some(name) = child.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if child == roots.user_data
                || child == roots.legacy_user_data.clone().unwrap_or_default()
                || hydra_roots.iter().any(|r| is_under(&child, r))
            {
                continue; // dados do proprio Hydra (hydra-db, Assets, updater, logs...)
            }
            if PROTECTED_NAMES.iter().any(|p| *p == name.to_lowercase()) {
                continue;
            }
            let n = normalize_name(name);
            // (a) nome coincide com jogo NAO instalado -> resto probable.
            let mut hit: Option<usize> = None;
            for (ei, e) in entries.iter().enumerate() {
                if e.state == EntryState::Installed {
                    continue;
                }
                let g = &games[ei];
                if name_matches_game(name, g) {
                    hit = Some(ei);
                    break;
                }
            }
            if let Some(ei) = hit {
                // nunca marcar AppData de jogo INSTALADO (saves/configs).
                if installed_titles
                    .iter()
                    .any(|t| !t.is_empty() && n.contains(t))
                {
                    continue;
                }
                let e = &entries[ei];
                let bytes = tree_size(&child);
                let item = CleanupItem {
                    path: child.clone(),
                    bytes,
                    kind: ItemKind::AppDataDir,
                    safe: false,
                    reason: format!(
                        "Nome coincide com \"{}\", que nao esta instalado (pode conter saves/configs antigos).",
                        e.title
                    ),
                    entry_key: Some(e.key.clone()),
                };
                report.items.push(item);
                continue;
            }
            // (b) prefixo conhecido do Hydra -> resto do launcher.
            if is_hydra_branded(name) {
                let bytes = tree_size(&child);
                let item = CleanupItem {
                    path: child.clone(),
                    bytes,
                    kind: ItemKind::AppDataDir,
                    safe: false,
                    reason: "Pasta conhecida do Hydra Launcher (revise antes de apagar)."
                        .to_string(),
                    entry_key: None,
                };
                report.items.push(item);
            }
        }
    }

    // 7) Temporarios do Hydra em %TEMP%.
    if let Some(temp) = roots.temp.clone() {
        if temp.is_dir() {
            if let Ok(rd) = std::fs::read_dir(&temp) {
                let mut children: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
                children.sort();
                for child in children {
                    let Some(name) = child.file_name().and_then(|s| s.to_str()) else {
                        continue;
                    };
                    if !is_hydra_branded(name) {
                        continue;
                    }
                    let bytes = tree_size(&child);
                    report.items.push(CleanupItem {
                        path: child.clone(),
                        bytes,
                        kind: ItemKind::TempDir,
                        safe: true,
                        reason: "Arquivo/pasta temporaria do Hydra em %TEMP%.".to_string(),
                        entry_key: None,
                    });
                }
            }
        }
    }

    report.entries = entries;
    finish_report(report, hydra, roots, &safe_cache_dirs, &appdata_roots)
}

fn finish_report(
    mut report: CleanupReport,
    hydra: &HydraInstall,
    roots: &CleanupRoots,
    safe_cache_dirs: &[PathBuf],
    appdata_roots: &[PathBuf],
) -> CleanupReport {
    // 8) Totais.
    let mut installed_dirs: Vec<PathBuf> = Vec::new();
    for e in &report.entries {
        if e.state == EntryState::Installed {
            if let Some(d) = &e.install_dir {
                if !installed_dirs.contains(d) {
                    installed_dirs.push(d.clone());
                    report.installed_bytes += e.size_bytes;
                }
            }
        }
    }
    for it in &report.items {
        match it.kind {
            ItemKind::CacheDir => report.total_cache_bytes += it.bytes,
            _ => report.total_leftover_bytes += it.bytes,
        }
    }

    // 9) Saves/configs de jogos instalados -> apenas anotados (nunca removidos).
    let mut preserved: Vec<(String, String, PathBuf)> = Vec::new();
    for e in &report.entries {
        if e.state != EntryState::Installed {
            continue;
        }
        for (label, p) in find_save_dirs(e, roots) {
            preserved.push((e.key.clone(), label, p));
        }
    }
    for (key, label, p) in &preserved {
        report.notes.push(format!(
            "Preservado (nao e resto): {label} de \"{}\" em {}",
            entries_title(&report, key),
            p.display()
        ));
    }
    if let Some((key, _label, p)) = preserved.first() {
        if let Some(er) = report.entries.iter_mut().find(|x| &x.key == key) {
            er.note = Some(format!("Saves/configs preservados em {}", p.display()));
        }
    }

    if report.hydra_running {
        report.notes.push(
            "O Hydra esta em execucao: fechar o Hydra antes de apagar restos ou desinstalar."
                .to_string(),
        );
    }
    let ghost = report
        .entries
        .iter()
        .filter(|e| e.state == EntryState::Ghost)
        .count();
    if ghost > 0 {
        report.notes.push(format!(
            "{ghost} entrada(s) so existem no registro do Hydra (nada no disco): a entrada continua no Hydra e pode ser removida por la."
        ));
    }
    if !hydra.assets_dir.as_os_str().is_empty() {
        report.notes.push(format!(
            "Assets do Hydra preservados (nao sao resto): {}",
            hydra.assets_dir.display()
        ));
    }

    // 10) Whitelist para a remocao.
    let mut approved: Vec<PathBuf> = Vec::new();
    for it in &report.items {
        if let Ok(c) = std::fs::canonicalize(&it.path) {
            if !approved.contains(&c) {
                approved.push(c);
            }
        }
    }
    let mut protected: Vec<PathBuf> = Vec::new();
    for p in [
        Some(roots.user_data.clone()),
        roots.legacy_user_data.clone(),
        Some(roots.assets_dir.clone()),
        Some(roots.db_dir.clone()),
        roots.home.clone(),
        roots.temp.clone(),
    ]
    .into_iter()
    .flatten()
    {
        let c = std::fs::canonicalize(&p).unwrap_or(p.clone());
        if !protected.contains(&c) {
            protected.push(c);
        }
    }
    report.whitelist = CleanupWhitelist {
        games_roots: roots
            .games_roots
            .iter()
            .map(|p| std::fs::canonicalize(p).unwrap_or(p.clone()))
            .collect(),
        safe_cache_dirs: safe_cache_dirs
            .iter()
            .map(|p| std::fs::canonicalize(p).unwrap_or(p.clone()))
            .collect(),
        temp_root: roots
            .temp
            .as_ref()
            .map(|p| std::fs::canonicalize(p).unwrap_or(p.clone())),
        // canonicalizado: a validacao compara com o caminho canonico do item
        appdata_roots: appdata_roots
            .iter()
            .map(|p| std::fs::canonicalize(p).unwrap_or(p.clone()))
            .collect(),
        approved,
        protected,
    };
    report
}

/// Pastas diretamente abaixo das raizes de jogos.
fn collect_root_folders(roots: &CleanupRoots) -> Vec<RootFolder> {
    let mut out = Vec::new();
    for root in &roots.games_roots {
        let Ok(rd) = std::fs::read_dir(root) else {
            continue;
        };
        for e in rd.flatten() {
            let p = e.path();
            if !p.is_dir() {
                continue;
            }
            let name = p
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_string();
            if name.is_empty() {
                continue;
            }
            out.push(RootFolder {
                path: p,
                norm: normalize_name(&name),
            });
        }
    }
    out
}

/// Casa cada jogo com a pasta correspondente (titulo > folder_name/object_id > install_dir).
fn match_folders(
    games: &[HydraGame],
    folders: &[RootFolder],
    roots: &CleanupRoots,
) -> Vec<Option<usize>> {
    let mut out: Vec<Option<usize>> = vec![None; games.len()];
    let mut claimed: Vec<usize> = Vec::new(); // pastas reivindicadas pelo titulo

    // Passagem A: pelo titulo.
    for (gi, g) in games.iter().enumerate() {
        let nt = normalize_name(&g.title);
        let mut best: Option<(usize, usize)> = None; // (score, folder)
        for (fi, f) in folders.iter().enumerate() {
            if let Some(score) = title_score(&nt, &f.norm) {
                let better = match best {
                    None => true,
                    Some((bs, _)) => score > bs,
                };
                if better {
                    best = Some((score, fi));
                }
            }
        }
        if let Some((_, fi)) = best {
            out[gi] = Some(fi);
            claimed.push(fi);
        }
    }

    // Passagem B: folder_name / object_id (apenas pastas nao reivindicadas pelo titulo).
    for (gi, g) in games.iter().enumerate() {
        if out[gi].is_some() {
            continue;
        }
        let nf = normalize_name(&g.folder_name);
        let no = normalize_name(&g.object_id);
        let mut found: Option<usize> = None;
        for (fi, f) in folders.iter().enumerate() {
            if claimed.contains(&fi) {
                continue;
            }
            if (exact_match(&nf, &f.norm) && nf.len() >= 3)
                || (exact_match(&no, &f.norm) && no.len() >= 3)
            {
                found = Some(fi);
                break;
            }
        }
        if let Some(fi) = found {
            out[gi] = Some(fi);
        }
    }

    // Passagem C: install_dir (apenas se a pasta nao foi reivindicada por outro jogo).
    for (gi, g) in games.iter().enumerate() {
        if out[gi].is_some() {
            continue;
        }
        let Some(dir) = &g.install_dir else { continue };
        let Some(canon) = std::fs::canonicalize(dir).ok() else {
            continue;
        };
        let Some(fi) = folders.iter().position(|f| f.path == canon) else {
            continue;
        };
        let owner = out
            .iter()
            .enumerate()
            .find(|(_, v)| **v == Some(fi))
            .map(|(i, _)| i);
        if let Some(o) = owner {
            if o != gi {
                continue; // outra entrada ja aponta para esta pasta
            }
        }
        // a pasta precisa estar dentro de uma raiz conhecida
        if !roots.games_roots.iter().any(|r| is_direct_child(&canon, r)) {
            continue;
        }
        out[gi] = Some(fi);
    }
    out
}

fn title_score(n_title: &str, n_folder: &str) -> Option<usize> {
    if n_title.len() < 4 || n_folder.len() < 4 {
        return None;
    }
    if n_title == n_folder {
        return Some(100);
    }
    if n_folder.starts_with(n_title) {
        return Some(80);
    }
    if n_folder.contains(n_title) {
        return Some(60);
    }
    if n_title.contains(n_folder) {
        return Some(50);
    }
    None
}

fn matches_name_of(g: &HydraGame, n_folder: &str) -> bool {
    let nt = normalize_name(&g.title);
    let nf = normalize_name(&g.folder_name);
    let no = normalize_name(&g.object_id);
    title_matches(&nt, n_folder)
        || (exact_match(&nf, n_folder) && nf.len() >= 3)
        || (exact_match(&no, n_folder) && no.len() >= 3)
}

/// Pasta de AppData casa com a entrada (titulo/folder_name/objectId)?
///
/// Regra ESTRITA (igualdade exata do nome normalizado): "Subnautica2" NAO e
/// resto de "Subnautica" (sao jogos diferentes e o "2" guarda os saves do
/// Subnautica 2). Errar para o lado de nao detectar e o seguro.
fn name_matches_game(name: &str, g: &HydraGame) -> bool {
    let n = normalize_name(name);
    if n.len() < 3 {
        return false;
    }
    let nt = normalize_name(&g.title);
    let nf = normalize_name(&g.folder_name);
    let no = normalize_name(&g.object_id);
    (nt.len() >= 3 && n == nt) || (nf.len() >= 3 && n == nf) || (no.len() >= 3 && n == no)
}

/// Titulo da entrada com a chave informada.
fn entries_title(report: &CleanupReport, key: &str) -> String {
    report
        .entries
        .iter()
        .find(|e| e.key == key)
        .map(|e| e.title.clone())
        .unwrap_or_default()
}

/// Pastas provaveis de saves/configs de um jogo instalado (apenas para nota).
fn find_save_dirs(e: &EntryReport, roots: &CleanupRoots) -> Vec<(String, PathBuf)> {
    let mut out = Vec::new();
    let nt = normalize_name(&e.title);
    if nt.len() < 3 {
        return out;
    }
    let mut bases: Vec<(String, PathBuf)> = Vec::new();
    if let Some(a) = &roots.appdata {
        bases.push(("AppData (Roaming)".to_string(), a.clone()));
    }
    if let Some(l) = &roots.local_appdata {
        bases.push(("AppData (Local)".to_string(), l.clone()));
    }
    if let Some(h) = &roots.home {
        bases.push(("Saved Games".to_string(), h.join("Saved Games")));
        bases.push(("Documents".to_string(), h.join("Documents")));
    }
    for (label, base) in bases {
        let Ok(rd) = std::fs::read_dir(&base) else {
            continue;
        };
        for entry in rd.flatten() {
            let p = entry.path();
            if !p.is_dir() {
                continue;
            }
            let Some(name) = p.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            let n = normalize_name(name);
            if n == nt || (n.contains(&nt) && nt.len() >= 4) {
                out.push((label.clone(), p));
            }
        }
    }
    out
}

// ------------------------------------------------------------------- validacao

/// Whitelist estrutural (sem depender da lista detectada): jogos, caches e temporarios.
fn structural_whitelist(hydra: &HydraInstall, extra_games_dirs: &[String]) -> CleanupWhitelist {
    let roots = CleanupRoots::from_env(hydra, extra_games_dirs);
    let mut safe_cache_dirs = Vec::new();
    let mut hydra_roots = Vec::new();
    for root in [
        Some(roots.user_data.clone()),
        roots.legacy_user_data.clone(),
    ]
    .into_iter()
    .flatten()
    {
        hydra_roots.push(root.clone());
        for name in SAFE_CACHE_DIRS {
            let p = root.join(name);
            if p.is_dir() {
                safe_cache_dirs.push(p);
            }
        }
    }
    let mut approved: Vec<PathBuf> = Vec::new();
    for root in &roots.games_roots {
        let Ok(rd) = std::fs::read_dir(root) else {
            continue;
        };
        for e in rd.flatten() {
            let p = e.path();
            if !p.is_dir() {
                continue;
            }
            // nunca considerar instalado (tem executavel) como resto.
            if !hydra::exe_candidates(&p).is_empty() {
                continue;
            }
            approved.push(p);
        }
    }
    for c in &safe_cache_dirs {
        approved.push(c.clone());
    }
    if let Some(t) = &roots.temp {
        if let Ok(rd) = std::fs::read_dir(t) {
            for e in rd.flatten() {
                let p = e.path();
                let Some(name) = p.file_name().and_then(|s| s.to_str()) else {
                    continue;
                };
                if is_hydra_branded(name) {
                    approved.push(p);
                }
            }
        }
    }
    for root in [roots.appdata.clone(), roots.local_appdata.clone()]
        .into_iter()
        .flatten()
    {
        if hydra_roots.iter().any(|r| is_under(&root, r)) {
            continue;
        }
        if let Ok(rd) = std::fs::read_dir(&root) {
            for e in rd.flatten() {
                let p = e.path();
                let Some(name) = p.file_name().and_then(|s| s.to_str()) else {
                    continue;
                };
                if is_hydra_branded(name) {
                    approved.push(p);
                }
            }
        }
    }
    let mut protected = Vec::new();
    for p in [
        Some(roots.user_data.clone()),
        roots.legacy_user_data.clone(),
        Some(roots.assets_dir.clone()),
        Some(roots.db_dir.clone()),
        roots.home.clone(),
        roots.temp.clone(),
    ]
    .into_iter()
    .flatten()
    {
        protected.push(p);
    }
    fn canon(p: &PathBuf) -> PathBuf {
        std::fs::canonicalize(p).unwrap_or(p.clone())
    }
    CleanupWhitelist {
        games_roots: roots.games_roots.iter().map(|p| canon(p)).collect(),
        safe_cache_dirs: safe_cache_dirs.iter().map(|p| canon(p)).collect(),
        temp_root: roots.temp.as_ref().map(|p| canon(p)),
        appdata_roots: vec![roots.appdata.clone(), roots.local_appdata.clone()]
            .into_iter()
            .flatten()
            .map(|p| canon(&p))
            .collect(),
        approved,
        protected,
    }
}

/// Valida se um caminho pode ser removido (whitelist estrutural).
///
/// Canonicaliza o caminho e exige que ele esteja sob uma raiz de jogos conhecida
/// (sem ser a raiz em si), sob uma subpasta de cache aprovada do Hydra
/// (`user_data`/legado) ou dentro do diretorio temporario do usuario.
/// Rejeita raiz de unidade, home, `user_data`, `hydra-db`, `Assets`,
/// `CommonRedist`, `epic-sessions-db` e qualquer reparse point.
pub fn validate_deletable(
    path: &Path,
    hydra: &HydraInstall,
    extra_games_dirs: &[String],
) -> Result<PathBuf, String> {
    let wl = structural_whitelist(hydra, extra_games_dirs);
    validate_with(&wl, path)
}

/// Validacao usando a whitelist exata gerada pela varredura.
pub fn validate_with(wl: &CleanupWhitelist, path: &Path) -> Result<PathBuf, String> {
    let canon = std::fs::canonicalize(path).map_err(|e| {
        format!(
            "caminho inexistente ou inacessivel: {} ({e})",
            path.display()
        )
    })?;
    if canon.as_os_str().is_empty() {
        return Err("caminho vazio".to_string());
    }
    if is_drive_root(&canon) {
        return Err("raiz de unidade nao pode ser removida".to_string());
    }
    if wl.protected.iter().any(|p| *p == canon) {
        return Err(format!(
            "caminho protegido (dados do Hydra/home/temp): {}",
            canon.display()
        ));
    }
    if wl.games_roots.iter().any(|r| *r == canon) {
        return Err("a pasta raiz de jogos nao pode ser removida".to_string());
    }
    if has_protected_component(&canon) {
        return Err(format!(
            "caminho contem pasta protegida (hydra-db/Assets/CommonRedist/epic-sessions-db/updater): {}",
            canon.display()
        ));
    }
    if contains_reparse_point(&canon) {
        return Err(format!(
            "caminho contem symlink/junction (reparse point): {}",
            canon.display()
        ));
    }
    // precisa estar na lista exata de itens aprovados
    if !wl.approved.iter().any(|a| *a == canon) {
        return Err(format!(
            "caminho nao esta na lista de itens detectados pela analise: {}",
            canon.display()
        ));
    }
    // precisa estar sob uma area permitida
    let under_games = wl.games_roots.iter().any(|r| is_under(&canon, r));
    let under_cache = wl.safe_cache_dirs.iter().any(|c| is_under(&canon, c));
    let under_temp = wl
        .temp_root
        .as_ref()
        .map(|t| is_under(&canon, t) && *t != canon)
        .unwrap_or(false);
    let under_appdata = wl
        .appdata_roots
        .iter()
        .any(|r| is_under(&canon, r) && *r != canon);
    if !(under_games || under_cache || under_temp || under_appdata) {
        return Err(format!(
            "caminho fora das areas permitidas (raiz de jogos, cache do Hydra, temporarios ou AppData): {}",
            canon.display()
        ));
    }
    // pasta de jogo com executavel = jogo instalado: nunca remover aqui.
    if under_games && canon.is_dir() && !hydra::exe_candidates(&canon).is_empty() {
        return Err(format!(
            "a pasta contem executavel (jogo instalado): {}",
            canon.display()
        ));
    }
    Ok(canon)
}

/// Remove os itens listados (revalidando a whitelist). Nada e apagado se o Hydra estiver aberto.
pub fn delete_items(
    hydra: &HydraInstall,
    extra_games_dirs: &[String],
    paths: &[PathBuf],
) -> DeleteReport {
    let wl = structural_whitelist(hydra, extra_games_dirs);
    delete_items_with(&wl, paths)
}

/// Remove os itens listados usando a whitelist exata da varredura.
pub fn delete_items_with(wl: &CleanupWhitelist, paths: &[PathBuf]) -> DeleteReport {
    delete_items_with_running(wl, paths, hydra_running())
}

fn delete_items_with_running(
    wl: &CleanupWhitelist,
    paths: &[PathBuf],
    running: bool,
) -> DeleteReport {
    let mut rep = DeleteReport::default();
    if running {
        rep.failed = paths.len();
        rep.details.push(
            "Feche o Hydra antes de apagar restos (o Hydra aberto segura arquivos e o banco)."
                .to_string(),
        );
        return rep;
    }
    for p in paths {
        match validate_with(wl, p) {
            Err(e) => {
                rep.failed += 1;
                rep.details.push(format!("{} — recusado: {e}", p.display()));
            }
            Ok(canon) => {
                let bytes = tree_size(&canon);
                let res = if canon.is_dir() {
                    std::fs::remove_dir_all(&canon)
                } else {
                    std::fs::remove_file(&canon)
                };
                match res {
                    Ok(()) => {
                        rep.removed += 1;
                        rep.freed_bytes += bytes;
                        rep.details.push(format!(
                            "Removido: {} ({} bytes)",
                            canon.display(),
                            bytes
                        ));
                    }
                    Err(e) => {
                        rep.failed += 1;
                        rep.details
                            .push(format!("{} — falha ao remover: {e}", canon.display()));
                    }
                }
            }
        }
    }
    rep
}

/// Desinstala um jogo instalado: apaga a pasta do jogo, preservando saves/configs.
pub fn uninstall_game(
    hydra: &HydraInstall,
    extra_games_dirs: &[String],
    game: &HydraGame,
) -> Result<UninstallReport, String> {
    let roots = CleanupRoots::from_env(hydra, extra_games_dirs);
    uninstall_game_with_roots(hydra, &roots, game, hydra_running(), true)
}

/// Igual a [`uninstall_game`], mas com raizes injetadas (testes).
///
/// `check_processes` controla a checagem read-only de processos em execucao
/// (CIM `Win32_Process`): em testes ela e desligada para nao depender do WMI.
pub fn uninstall_game_with_roots(
    _hydra: &HydraInstall,
    roots: &CleanupRoots,
    game: &HydraGame,
    running: bool,
    check_processes: bool,
) -> Result<UninstallReport, String> {
    let mut rep = UninstallReport::default();
    if !game.installed {
        return Err("o jogo nao consta como instalado no Hydra".to_string());
    }
    if running {
        return Err(
            "Feche o Hydra antes de desinstalar (o Hydra aberto usa esses arquivos)".to_string(),
        );
    }
    let Some(dir) = game.install_dir.clone() else {
        return Err("o jogo nao tem pasta de instalacao identificada".to_string());
    };
    let canon = std::fs::canonicalize(&dir)
        .map_err(|e| format!("pasta do jogo inacessivel: {} ({e})", dir.display()))?;
    if is_drive_root(&canon) {
        return Err("a pasta do jogo nao pode ser a raiz de uma unidade".to_string());
    }
    let under_root = roots
        .games_roots
        .iter()
        .find(|r| is_direct_child(&canon, r));
    let Some(root) = under_root else {
        return Err(format!(
            "a pasta do jogo esta fora das pastas de jogos configuradas: {}",
            canon.display()
        ));
    };
    if *root == canon {
        return Err("a pasta do jogo nao pode ser a raiz de jogos".to_string());
    }
    if has_protected_component(&canon) {
        return Err(format!(
            "a pasta do jogo contem componente protegido: {}",
            canon.display()
        ));
    }
    if contains_reparse_point(&canon) {
        return Err(format!(
            "a pasta do jogo contem symlink/junction: {}",
            canon.display()
        ));
    }
    if hydra::exe_candidates(&canon).is_empty() {
        return Err(
            "a pasta nao tem executavel (nao parece um jogo instalado): use \"Apagar restos\""
                .to_string(),
        );
    }
    let running_procs = if check_processes {
        processes_under(&canon)
    } else {
        Vec::new()
    };
    if !running_procs.is_empty() {
        return Err(format!(
            "o jogo esta em execucao ({}): feche-o antes de desinstalar",
            running_procs.join(", ")
        ));
    }
    let bytes = tree_size(&canon);
    std::fs::remove_dir_all(&canon)
        .map_err(|e| format!("falha ao remover {}: {e}", canon.display()))?;
    rep.freed_bytes = bytes;
    rep.removed.push(canon.clone());
    rep.notes.push(format!(
        "A entrada continua no banco do Hydra (v1 nao escreve no LevelDB): ela passa a constar como resto e pode ser removida pelo proprio Hydra."
    ));
    // Saves/configs do jogo sao preservados.
    let entry = EntryReport {
        key: game.key.clone(),
        title: game.title.clone(),
        shop: game.shop.clone(),
        state: EntryState::Installed,
        install_dir: Some(canon),
        size_bytes: bytes,
        items: Vec::new(),
        shared_install: false,
        note: None,
    };
    for (label, p) in find_save_dirs(&entry, roots) {
        rep.notes
            .push(format!("Preservado: {label} em {}", p.display()));
        rep.preserved.push(p);
    }
    Ok(rep)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    fn tmp(tag: &str) -> PathBuf {
        let p =
            std::env::temp_dir().join(format!("pcs-hydra-cleanup-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    fn touch(p: &Path, size: usize) {
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(p, vec![0u8; size]).unwrap();
    }

    fn game(key: &str, title: &str, folder_name: &str, install_dir: Option<PathBuf>) -> HydraGame {
        HydraGame {
            key: key.into(),
            shop: "steam".into(),
            object_id: key.split(':').nth(1).unwrap_or("0").into(),
            title: title.into(),
            folder_name: folder_name.into(),
            download_path: String::new(),
            executable_path: None,
            installed: install_dir.is_some(),
            install_dir,
            size_bytes: 0,
            exe_candidates: Vec::new(),
            icon: None,
        }
    }

    fn fake_install(root: &Path, games_root: &Path, user_data: &Path) -> HydraInstall {
        std::fs::create_dir_all(games_root).unwrap();
        std::fs::create_dir_all(user_data).unwrap();
        HydraInstall {
            root: root.to_path_buf(),
            exe: root.join("Hydra Neo.exe"),
            version: "5.0.2".into(),
            user_data: user_data.to_path_buf(),
            db_dir: user_data.join("hydra-db"),
            default_games_dir: games_root.to_path_buf(),
            assets_dir: user_data.join("Assets"),
            flavor: crate::core::hydra::HydraFlavor::Neo,
        }
    }

    fn roots_for(
        games_root: &Path,
        appdata: &Path,
        local: &Path,
        temp: &Path,
        home: &Path,
        user_data: &Path,
    ) -> CleanupRoots {
        CleanupRoots {
            games_roots: vec![games_root
                .canonicalize()
                .unwrap_or(games_root.to_path_buf())],
            appdata: Some(appdata.to_path_buf()),
            local_appdata: Some(local.to_path_buf()),
            temp: Some(temp.to_path_buf()),
            home: Some(home.to_path_buf()),
            user_data: user_data.to_path_buf(),
            legacy_user_data: Some(appdata.join("hydralauncher")),
            assets_dir: user_data.join("Assets"),
            db_dir: user_data.join("hydra-db"),
        }
    }

    /// Monta um cenario: 1 instalado, 1 incompleto, 1 pasta orfa, 1 fantasma.
    fn scenario(tag: &str) -> (PathBuf, HydraInstall, CleanupRoots, Vec<HydraGame>) {
        let root = tmp(tag);
        let games_root = root.join("hydra games");
        let appdata = root.join("AppData").join("Roaming");
        let local = root.join("AppData").join("Local");
        let temp = local.join("Temp");
        let home = root.join("Home");
        let user_data = appdata.join("hydralauncher-native");
        std::fs::create_dir_all(&temp).unwrap();
        std::fs::create_dir_all(&home).unwrap();
        let hydra = fake_install(&root, &games_root, &user_data);

        // instalado: pasta com exe
        let g1 = games_root.join("Game One-SteamRIP.com");
        touch(&g1.join("Game").join("game.exe"), 10);
        // incompleto: pasta com arquivos, sem exe
        let g2 = games_root.join("Game Two-SteamRIP.com");
        touch(&g2.join("data.bin"), 20);
        // orfa: pasta vazia
        let g3 = games_root.join("Game Three-SteamRIP.com");
        std::fs::create_dir_all(&g3).unwrap();
        // fantasma: nada no disco

        let games = vec![
            game(
                "steam:1",
                "Game One",
                "Game One-SteamRIP.com",
                Some(g1.clone()),
            ),
            game(
                "steam:2",
                "Game Two",
                "Game Two-SteamRIP.com",
                Some(g2.clone()),
            ),
            game(
                "steam:3",
                "Game Three",
                "Game Three-SteamRIP.com",
                Some(g3.clone()),
            ),
            game("steam:4", "Game Four", "", None),
        ];
        let roots = roots_for(&games_root, &appdata, &local, &temp, &home, &user_data);
        (root, hydra, roots, games)
    }

    #[test]
    fn classifica_os_quatro_estados() {
        let (root, _h, roots, games) = scenario("states");
        let rep = scan_cleanup_with_roots(&_h, &games, &roots, false);
        let state_of = |title: &str| {
            rep.entries
                .iter()
                .find(|e| e.title == title)
                .map(|e| e.state)
                .unwrap()
        };
        assert_eq!(state_of("Game One"), EntryState::Installed);
        assert_eq!(state_of("Game Two"), EntryState::Incomplete);
        assert_eq!(state_of("Game Three"), EntryState::LeftoverDir);
        assert_eq!(state_of("Game Four"), EntryState::Ghost);
        assert_eq!(rep.entries.len(), 4);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn fantasma_e_incompleto_nao_geram_itens_de_caches() {
        let (root, h, roots, games) = scenario("ghost");
        let rep = scan_cleanup_with_roots(&h, &games, &roots, false);
        // "Game Four" (fantasma) nao tem nada a apagar
        let four = rep.entries.iter().find(|e| e.title == "Game Four").unwrap();
        assert!(four.items.is_empty());
        // "Game Two" (incompleto) tem 1 item de resto
        let two = rep.entries.iter().find(|e| e.title == "Game Two").unwrap();
        assert_eq!(two.items.len(), 1);
        assert_eq!(two.items[0].kind, ItemKind::PartialDir);
        assert_eq!(two.items[0].bytes, 20);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn detecta_cache_do_hydra_e_appdata_apenas_de_nao_instalado() {
        let (root, h, roots, games) = scenario("cache");
        // cache aprovado do Hydra
        std::fs::create_dir_all(roots.user_data.join("Cache")).unwrap();
        touch(&roots.user_data.join("Cache").join("a.bin"), 100);
        // cache legado
        let legacy = roots.legacy_user_data.clone().unwrap();
        std::fs::create_dir_all(legacy.join("Code Cache")).unwrap();
        touch(&legacy.join("Code Cache").join("b.bin"), 50);
        // pastas protegidas nao podem aparecer
        std::fs::create_dir_all(roots.user_data.join("hydra-db")).unwrap();
        std::fs::create_dir_all(roots.assets_dir.clone()).unwrap();
        // AppData de jogo NAO instalado
        let appdata = roots.appdata.clone().unwrap();
        std::fs::create_dir_all(appdata.join("Game Four")).unwrap();
        touch(&appdata.join("Game Four").join("save.dat"), 7);
        // AppData de jogo INSTALADO -> preservado, nunca item
        std::fs::create_dir_all(appdata.join("Game One")).unwrap();
        touch(&appdata.join("Game One").join("save.dat"), 9);

        let rep = scan_cleanup_with_roots(&h, &games, &roots, false);
        let paths: Vec<String> = rep
            .items
            .iter()
            .map(|i| i.path.display().to_string())
            .collect();
        assert!(paths.iter().any(|p| p.ends_with("Cache")));
        assert!(paths.iter().any(|p| p.ends_with("Code Cache")));
        assert!(!paths.iter().any(|p| p.contains("hydra-db")));
        assert!(!paths.iter().any(|p| p.contains("Assets")));
        // AppData do jogo nao instalado aparece
        let four_app = rep
            .items
            .iter()
            .find(|i| i.path.ends_with("Game Four"))
            .expect("AppData do jogo nao instalado");
        assert_eq!(four_app.kind, ItemKind::AppDataDir);
        assert!(!four_app.safe);
        // AppData do jogo instalado NUNCA aparece
        assert!(!paths.iter().any(|p| p.ends_with("Game One")));
        // e aparece como preservado nas notas
        assert!(rep
            .notes
            .iter()
            .any(|n| n.contains("Preservado") && n.contains("Game One")));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn temporario_do_hydra_e_detectado() {
        let (root, h, roots, games) = scenario("temp");
        let temp = roots.temp.clone().unwrap();
        touch(&temp.join("hydra-temp-123-hydra-installer.exe"), 11);
        touch(&temp.join("outro-arquivo.txt"), 22);
        let rep = scan_cleanup_with_roots(&h, &games, &roots, false);
        let temp_items: Vec<&CleanupItem> = rep
            .items
            .iter()
            .filter(|i| i.kind == ItemKind::TempDir)
            .collect();
        assert_eq!(temp_items.len(), 1);
        assert!(temp_items[0]
            .path
            .ends_with("hydra-temp-123-hydra-installer.exe"));
        assert!(temp_items[0].safe);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn validate_recusa_fora_raiz_e_protegidos() {
        let (root, h, roots, games) = scenario("validate");
        let _ = &games;
        let games_root = roots.games_roots[0].clone();
        let wl = scan_cleanup_with_roots(&h, &[], &roots, false).whitelist;

        // fora de tudo
        let fora = root.join("fora.txt");
        touch(&fora, 1);
        assert!(validate_with(&wl, &fora).is_err());

        // raiz de jogos
        assert!(validate_with(&wl, &games_root).is_err());

        // hydra-db / Assets
        std::fs::create_dir_all(roots.user_data.join("hydra-db")).unwrap();
        std::fs::create_dir_all(roots.assets_dir.clone()).unwrap();
        assert!(validate_with(&wl, &roots.user_data.join("hydra-db")).is_err());
        assert!(validate_with(&wl, &roots.assets_dir).is_err());

        // user_data em si
        assert!(validate_with(&wl, &roots.user_data).is_err());

        // home
        assert!(validate_with(&wl, &roots.home.clone().unwrap()).is_err());

        // subpasta de cache aprovada -> ok
        std::fs::create_dir_all(roots.user_data.join("Cache")).unwrap();
        touch(&roots.user_data.join("Cache").join("x.bin"), 3);
        let wl2 = scan_cleanup_with_roots(&h, &[], &roots, false).whitelist;
        assert!(validate_with(&wl2, &roots.user_data.join("Cache")).is_ok());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn validate_recusa_symlink_quando_permitido_criar() {
        let (root, h, roots, _g) = scenario("symlink");
        let games_root = roots.games_roots[0].clone();
        let alvo = games_root.join("Alvo");
        std::fs::create_dir_all(&alvo).unwrap();
        let link = games_root.join("Link");
        let ok = std::os::windows::fs::symlink_dir(&alvo, &link);
        if ok.is_err() {
            // sem privilegio: subcaso ignorado
            let _ = std::fs::remove_dir_all(&root);
            return;
        }
        let wl = scan_cleanup_with_roots(&h, &[], &roots, false).whitelist;
        assert!(validate_with(&wl, &link).is_err());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn delete_items_remove_somente_os_listados() {
        let (root, h, roots, games) = scenario("delete");
        let rep = scan_cleanup_with_roots(&h, &games, &roots, false);
        let alvo = rep
            .items
            .iter()
            .find(|i| i.kind == ItemKind::PartialDir)
            .cloned()
            .expect("item de download incompleto");
        let instalavel = games_root_of(&games);
        let manter = instalavel.join("Game One-SteamRIP.com");
        let out = delete_items_with_running(&rep.whitelist, &[alvo.path.clone()], false);
        assert_eq!(out.removed, 1);
        assert_eq!(out.failed, 0);
        assert_eq!(out.freed_bytes, 20);
        assert!(!alvo.path.exists());
        assert!(manter.exists(), "jogo instalado nao pode ser apagado");
        // caminho fora da whitelist e recusado
        let fora = root.join("fora.txt");
        touch(&fora, 1);
        let out2 = delete_items_with_running(&rep.whitelist, &[fora], false);
        assert_eq!(out2.removed, 0);
        assert_eq!(out2.failed, 1);
        let _ = std::fs::remove_dir_all(&root);
    }

    fn games_root_of(games: &[HydraGame]) -> PathBuf {
        games
            .iter()
            .find_map(|g| g.install_dir.clone())
            .and_then(|d| d.parent().map(|p| p.to_path_buf()))
            .unwrap()
    }

    #[test]
    fn delete_recusa_quando_hydra_esta_aberto() {
        let (root, h, roots, games) = scenario("running");
        let rep = scan_cleanup_with_roots(&h, &games, &roots, false);
        let item = rep.items[0].path.clone();
        let out = delete_items_with_running(&rep.whitelist, &[item], true);
        assert_eq!(out.removed, 0);
        assert_eq!(out.failed, 1);
        assert!(out.details[0].contains("Feche o Hydra"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn uninstall_apaga_o_jogo_e_preserva_saves() {
        let (root, h, roots, games) = scenario("uninstall");
        let appdata = roots.appdata.clone().unwrap();
        std::fs::create_dir_all(appdata.join("Game One")).unwrap();
        touch(&appdata.join("Game One").join("save.dat"), 5);
        let g = games[0].clone();
        let rep = uninstall_game_with_roots(&h, &roots, &g, false, false).expect("desinstalar");
        assert!(!g.install_dir.clone().unwrap().exists());
        assert!(rep.freed_bytes >= 10);
        assert!(rep.preserved.iter().any(|p| p.ends_with("Game One")));
        assert!(appdata.join("Game One").join("save.dat").exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn uninstall_recusa_fantasma_e_hydra_aberto() {
        let (root, h, roots, games) = scenario("uninstall-err");
        let fantasma = games[3].clone();
        assert!(uninstall_game_with_roots(&h, &roots, &fantasma, false, false).is_err());
        let g = games[0].clone();
        assert!(uninstall_game_with_roots(&h, &roots, &g, true, false).is_err());
        assert!(g.install_dir.clone().unwrap().exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn normalizacao_compara_nomes() {
        assert_eq!(
            normalize_name("Plague-Inc-Evolved-SteamRIP.com"),
            "plagueincevolvedsteamripcom"
        );
        assert!(title_matches(
            &normalize_name("Plague Inc: Evolved"),
            &normalize_name("Plague-Inc-Evolved-SteamRIP.com")
        ));
        assert!(!title_matches(
            &normalize_name("Detroit: Become Human"),
            &normalize_name("ULTRAKILL-SteamRIP.com")
        ));
    }

    #[test]
    fn relatorio_tem_totais_coerentes() {
        let (root, h, roots, games) = scenario("totais");
        let rep = scan_cleanup_with_roots(&h, &games, &roots, false);
        let sum: u64 = rep.items.iter().map(|i| i.bytes).sum();
        assert_eq!(rep.total_leftover_bytes + rep.total_cache_bytes, sum);
        assert!(rep.installed_bytes > 0);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn nomes_de_itens_sao_unicos() {
        let (root, h, roots, games) = scenario("unicos");
        let rep = scan_cleanup_with_roots(&h, &games, &roots, false);
        let set: HashSet<String> = rep
            .items
            .iter()
            .map(|i| i.path.display().to_string())
            .collect();
        assert_eq!(set.len(), rep.items.len());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn regra_estrita_nao_casa_jogo_diferente_nem_pasta_de_terceiros() {
        // "Subnautica2" e o save de OUTRO jogo: nao pode virar resto de "Subnautica".
        let g = game("steam:9", "Subnautica", "", None);
        assert!(!name_matches_game("Subnautica2", &g));
        assert!(name_matches_game("Subnautica", &g));
        // pasta de terceiros que apenas contem "hydra" no meio nao e resto do Hydra
        assert!(!is_hydra_branded("pcs-hydra-cleanup-123"));
        assert!(!is_hydra_branded("minha-pasta-hydra"));
        assert!(is_hydra_branded("hydra-neo"));
        assert!(is_hydra_branded("hydralauncher-updater"));
        assert!(is_hydra_branded("gg.hydralauncher.installer"));
        assert!(is_hydra_branded("hydra-temp-1-hydra-installer.exe"));
    }

    #[test]
    fn caminho_verbatim_e_mostrado_sem_prefixo() {
        let p = PathBuf::from(r"\\?\C:\Users\TESTE\Downloads\hydra games\X");
        assert_eq!(pretty_path(&p), r"C:\Users\TESTE\Downloads\hydra games\X");
        let normal = PathBuf::from(r"C:\Users\TESTE");
        assert_eq!(pretty_path(&normal), r"C:\Users\TESTE");
    }

    #[test]
    fn item_aprovado_passa_na_validacao_e_jogo_instalado_nao() {
        // Regressao: as raizes da whitelist precisam estar canonicas, senao o
        // item detectado (canonicalizado) nunca casa com a raiz (bruta).
        let (root, h, roots, games) = scenario("validacao");
        let appdata = roots.appdata.clone().unwrap();
        std::fs::create_dir_all(appdata.join("Game Four")).unwrap();
        touch(&appdata.join("Game Four").join("save.dat"), 4);
        let rep = scan_cleanup_with_roots(&h, &games, &roots, false);
        let item = rep
            .items
            .iter()
            .find(|i| i.path.ends_with("Game Four"))
            .expect("item de AppData detectado");
        assert!(
            validate_with(&rep.whitelist, &item.path).is_ok(),
            "item detectado deveria passar na validacao: {:?}",
            validate_with(&rep.whitelist, &item.path)
        );
        // jogo instalado nunca passa
        let instalado = games[0].install_dir.clone().unwrap();
        assert!(validate_with(&rep.whitelist, &instalado).is_err());
        let _ = std::fs::remove_dir_all(&root);
    }
}
