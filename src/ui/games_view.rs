//! View de verificacao de jogos do Hydra: inventario + SHA-256, Authenticode em lote,
//! heuristicas locais, VirusTotal por hash, dependencias PE/scripts/ativadores,
//! monitoramento de rede, historico de scans e falsos positivos aceitos.
use super::widgets::{
    self, ConfirmAnswer, ConfirmState, LogView, TaskSlot, Toasts, ACCENT, ERR, MUTED, OK, TEXT,
    WARN,
};
use crate::core::config::Config;
use crate::core::dangerous::{self, DangerousFile};
use crate::core::game_deps::{self, DependencyReport, NetworkMode, NetworkReport};
use crate::core::hydra::{self, HydraGame, HydraInstall};
use crate::core::hydra_cleanup::{
    self, CleanupItem, CleanupReport, CleanupWhitelist, DeleteReport, EntryState, ItemKind,
    UninstallReport,
};
use crate::core::paths;
use crate::core::scan_pages::{Page, Pages};
use crate::core::scanners::{
    self, DefenderSummary, Finding, GameScanOptions, GameScanOutcome, InventorySummary, ScanReport,
    ScanSummaryRow, Severity, Verdict,
};
use crate::core::virustotal::{self, VTResult};
use eframe::egui::{self, Color32, RichText};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;

/// Mensagem amigavel mostrada quando o usuario cancela uma tarefa (nao e erro).
const CANCELLED_TOAST: &str = "Tarefa cancelada — nada foi salvo nem alterado.";

/// O texto do erro indica cancelamento (e nao uma falha real)?
fn is_cancel_message(e: &str) -> bool {
    let low = e.to_lowercase();
    low.contains("cancelado") || low.contains("cancelada")
}

/// Resultado que volta da thread de trabalho.
enum GameTask {
    Load {
        hydras: Vec<HydraInstall>,
        library: Vec<HydraGame>,
        history: Vec<ScanSummaryRow>,
        accepted: Vec<(String, String, String)>,
        cleanup: Option<CleanupReport>,
    },
    Scan(GameScanOutcome),
    Network(NetworkReport),
    /// Relatorio aberto do historico (None = nao encontrado no banco).
    Report(Option<ScanReport>),
    /// Mensagem curta de operacao rapida.
    Msg(String),
    /// Nova varredura de restos (somente leitura).
    Rescan(CleanupReport),
    /// Resultado da remocao de restos.
    DeleteRestos(DeleteReport),
    /// Resultado da desinstalacao de um jogo.
    Uninstall(UninstallReport),
    /// Resultado da quarentena dos arquivos perigosos.
    Quarantine(dangerous::QuarantineReport),
}

/// Quantos scans de jogos podem rodar ao mesmo tempo.
pub const MAX_CONCURRENT_SCANS: usize = 4;

/// Opcoes do cartao de scan (agrupadas para nao estourar os argumentos).
struct ScanUi {
    vt_budget: i64,
    vt_cap: i64,
    vt_key: bool,
    main_busy: bool,
    scans_running: usize,
}

/// Um scan de jogo em andamento (varios em paralelo).
struct ScanSlot {
    /// Identificador unico (usado pelo pop-up global para cancelar).
    id: u64,
    /// Nome do jogo verificado.
    title: String,
    /// Pasta alvo.
    root: PathBuf,
    /// A tarefa em background do scan.
    slot: TaskSlot<GameTask>,
    /// Log proprio do scan.
    logs: LogView,
}

/// Acao pendente de confirmacao.
enum GameAction {
    Scan {
        title: String,
        root: PathBuf,
        opts: GameScanOptions,
    },
    Network {
        dir: PathBuf,
        launch: Option<PathBuf>,
        seconds: u64,
    },
    AcceptFp {
        key: String,
        note: String,
    },
    /// Apagar restos do Hydra (caminhos ja validados na varredura).
    DeleteRestos {
        paths: Vec<PathBuf>,
        whitelist: CleanupWhitelist,
        label: String,
    },
    /// Desinstalar um jogo instalado (apaga a pasta do jogo).
    Uninstall {
        game: HydraGame,
    },
    /// Quarentena dos arquivos perigosos apontados pelo scan (mantem o jogo).
    QuarantineDangerous {
        files: Vec<DangerousFile>,
        roots: Vec<PathBuf>,
        label: String,
    },
    /// Remover o jogo inteiro **e** os arquivos perigosos de fora da pasta.
    UninstallWithDangerous {
        game: HydraGame,
        extras: Vec<DangerousFile>,
        roots: Vec<PathBuf>,
    },
}

pub struct GamesView {
    loaded: bool,
    /// Todos os Hydra detectados (Neo, Electron e portatil).
    hydras: Vec<HydraInstall>,
    library: Vec<HydraGame>,
    selected_key: Option<String>,
    history: Vec<ScanSummaryRow>,
    opts: GameScanOptions,
    task: Option<TaskSlot<GameTask>>,
    /// Scans de jogos rodando ao mesmo tempo.
    scans: Vec<ScanSlot>,
    /// Contador de ids de scan.
    next_scan_id: u64,
    logs: LogView,
    confirm: Option<ConfirmState>,
    pending: Option<GameAction>,
    outcome: Option<GameScanOutcome>,
    report: Option<ScanReport>,
    report_paths: Option<(Option<String>, Option<String>)>,
    /// Paginas de resultado (uma por verificacao concluida).
    pages: Pages<GameScanOutcome>,
    network: Option<NetworkReport>,
    accepted: Vec<(String, String, String)>,
    net_seconds: String,
    net_launch: bool,
    /// Relatorio da varredura de restos do Hydra (somente leitura).
    cleanup: Option<CleanupReport>,
    /// Itens de resto dentro das pastas de jogos marcados pelo usuario.
    cleanup_sel: HashSet<String>,
    /// Itens de resto fora das pastas de jogos (AppData/caches) marcados.
    cleanup_out_sel: HashSet<String>,
    /// Resultado da ultima remocao (bytes liberados/falhas).
    last_cleanup_result: Option<DeleteReport>,
    /// Assinatura do banco do Hydra + scans.db na ultima carga (para revalidar ao abrir a aba).
    last_fingerprint: String,
    /// Ultimo relatorio de scan por jogo (carregado sob demanda, em cache).
    reports_cache: HashMap<String, Option<(String, ScanReport)>>,
}

impl GamesView {
    pub fn new() -> Self {
        Self {
            loaded: false,
            hydras: Vec::new(),
            library: Vec::new(),
            selected_key: None,
            history: Vec::new(),
            opts: GameScanOptions::default(),
            task: None,
            scans: Vec::new(),
            next_scan_id: 0,
            logs: LogView::default(),
            confirm: None,
            pending: None,
            outcome: None,
            report: None,
            report_paths: None,
            pages: Pages::new(),
            network: None,
            accepted: Vec::new(),
            net_seconds: "60".to_string(),
            net_launch: false,
            cleanup: None,
            cleanup_sel: HashSet::new(),
            cleanup_out_sel: HashSet::new(),
            last_cleanup_result: None,
            last_fingerprint: String::new(),
            reports_cache: HashMap::new(),
        }
    }

    /// Ha alguma tarefa (principal ou scan) em andamento?
    pub fn busy(&self) -> bool {
        self.task.as_ref().map(|s| s.running()).unwrap_or(false)
            || self.scans.iter().any(|s| s.slot.running())
    }

    /// A tarefa principal (carga/cleanup/rede) esta rodando?
    fn main_busy(&self) -> bool {
        self.task.as_ref().map(|s| s.running()).unwrap_or(false)
    }

    /// Scans de jogos em andamento (para o pop-up global de tarefas).
    pub fn task_summaries(&self) -> Vec<widgets::TaskSummary> {
        let mut out: Vec<widgets::TaskSummary> = Vec::new();
        if let Some(slot) = self.task.as_ref().filter(|s| s.running()) {
            out.push(widgets::TaskSummary {
                id: "games-main".into(),
                view: "Jogos",
                label: slot.label.clone(),
                elapsed_secs: slot.elapsed_secs(),
                progress: slot.progress(),
                cancellable: true,
            });
        }
        for s in self.scans.iter().filter(|s| s.slot.running()) {
            out.push(widgets::TaskSummary {
                id: format!("game-scan-{}", s.id),
                view: "Jogos",
                label: format!("Verificando {}", s.title),
                elapsed_secs: s.slot.elapsed_secs(),
                progress: s.slot.progress(),
                cancellable: true,
            });
        }
        out
    }

    /// Cancela a tarefa com o id informado (pop-up global).
    pub fn cancel_task(&mut self, id: &str) -> bool {
        if id == "games-main" {
            if let Some(slot) = &self.task {
                slot.cancel();
            }
            return true;
        }
        if let Some(s) = self
            .scans
            .iter_mut()
            .find(|s| format!("game-scan-{}", s.id) == id)
        {
            s.slot.cancel();
            return true;
        }
        false
    }

    /// Auto-carregamento na abertura do app: busca biblioteca + restos em background.
    pub fn preload(&mut self, cfg: &Config) {
        if !self.loaded && self.task.is_none() && self.scans.is_empty() {
            self.start_load(cfg);
        }
    }

    // -------------------------- Paginas de resultado --------------------------

    /// Adiciona uma pagina de resultado e passa a exibi-la.
    fn push_page(&mut self, outcome: GameScanOutcome) {
        // Se a pagina ja existe, preserva os caminhos de arquivo que a nova
        // versao nao trouxe (ex.: relatorio aberto do historico).
        let outcome = match self
            .pages
            .items()
            .iter()
            .find(|p| p.id == outcome.report.id)
        {
            Some(existing) if outcome.json_path.is_none() && outcome.md_path.is_none() => {
                let mut o = outcome;
                o.json_path = existing.payload.json_path.clone();
                o.md_path = existing.payload.md_path.clone();
                o
            }
            _ => outcome,
        };
        let rep = &outcome.report;
        let when = rep
            .finished_at
            .split('T')
            .nth(1)
            .map(|s| s.chars().take(5).collect::<String>())
            .unwrap_or_default();
        let page = Page {
            id: rep.id.clone(),
            title: rep.target_name.clone(),
            verdict: rep.verdict.label().to_string(),
            when,
            payload: outcome,
        };
        self.pages.push(page);
        self.sync_page_to_display();
    }

    /// Seleciona uma pagina e restaura o relatorio exibido.
    fn select_page(&mut self, idx: usize) {
        if self.pages.select(idx) {
            self.sync_page_to_display();
        }
    }

    /// Fecha uma pagina (e limpa o resultado se era a exibida).
    fn close_page(&mut self, idx: usize) {
        if self.pages.close(idx) {
            self.sync_page_to_display();
        }
    }

    /// Passa o conteudo da pagina selecionada para o que a UI exibe.
    fn sync_page_to_display(&mut self) {
        match self.pages.current() {
            Some(p) => {
                self.outcome = Some(p.payload.clone());
                self.report = Some(p.payload.report.clone());
                self.report_paths = Some((p.payload.json_path.clone(), p.payload.md_path.clone()));
            }
            None => {
                self.outcome = None;
                self.report = None;
                self.report_paths = None;
            }
        }
    }

    fn stamp(p: &std::path::Path) -> String {
        match std::fs::metadata(p) {
            Ok(m) => {
                let mt = m
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                format!("{mt}:{}", m.len())
            }
            Err(_) => "-".to_string(),
        }
    }

    /// Assinatura barata (sem PowerShell) do banco Hydra (nativo e legado) + scans.db.
    fn data_fingerprint() -> String {
        let mut out = String::new();
        let appdata = std::env::var("APPDATA").unwrap_or_default();
        for sub in ["hydralauncher-native", "hydralauncher"] {
            let db = std::path::Path::new(&appdata).join(sub).join("hydra-db");
            if db.is_dir() {
                if let Ok(rd) = std::fs::read_dir(&db) {
                    let mut entries: Vec<_> = rd.flatten().collect();
                    entries.sort_by_key(|e| e.file_name());
                    for e in entries {
                        let name = e.file_name().to_string_lossy().to_string();
                        if name.ends_with(".ldb") || name.ends_with(".log") {
                            out.push_str(&format!("{}/{}:{};", sub, name, Self::stamp(&e.path())));
                        }
                    }
                }
            }
        }
        out.push_str(&format!("|scans:{}", Self::stamp(&paths::state_db_path())));
        out
    }

    /// Ao abrir a aba: se o banco do Hydra ou o historico de scans mudou, recarrega biblioteca/restos.
    pub fn refresh_if_changed(&mut self, cfg: &mut Config) {
        if !self.loaded {
            if self.task.is_none() && self.scans.is_empty() {
                self.start_load(cfg);
            }
            return;
        }
        // Nao recarrega no meio de um scan (o scan deve terminar undisturbed).
        if self.task.is_some() || !self.scans.is_empty() {
            return;
        }
        let fp = Self::data_fingerprint();
        if fp != self.last_fingerprint {
            self.start_load(cfg);
        }
    }

    pub fn ui(
        &mut self,
        ui: &mut egui::Ui,
        ctx: &egui::Context,
        cfg: &mut Config,
        toasts: &mut Toasts,
    ) {
        // 1) Coleta o resultado da tarefa em background (se houver).
        let mut finished: Option<Result<GameTask, String>> = None;
        let mut was_cancelled = false;
        if let Some(slot) = &mut self.task {
            self.logs.extend(slot.drain_logs());
            if let Some(r) = slot.poll() {
                finished = Some(r);
                was_cancelled = slot.ctx.cancelled();
            }
        }
        if let Some(res) = finished {
            if let Some(slot) = self.task.take() {
                self.logs.extend(slot.drain_logs());
            }
            self.apply_task_result(res, was_cancelled, toasts, cfg);
        }

        // 1b) Scans de jogos em paralelo: cada um tem o seu resultado e log.
        self.poll_scans(toasts);

        // 2) Confirmacao ANTES do ScrollArea (janela modal).
        match widgets::confirm(ctx, &mut self.confirm) {
            ConfirmAnswer::Confirmed => {
                if let Some(action) = self.pending.take() {
                    self.run_action(action, cfg);
                }
            }
            ConfirmAnswer::Cancelled => {
                self.pending = None;
            }
            ConfirmAnswer::Pending => {}
        }

        // 3) Carga inicial da biblioteca/historico.
        if !self.loaded && self.task.is_none() {
            self.start_load(cfg);
        }

        let busy = self.busy();
        let main_busy = self.main_busy();
        let scans_running = self.scans.len();
        let vt_budget = cfg.get_i64("vt_daily_budget");
        let vt_cap = cfg.get_i64("vt_scan_cap");
        let vt_key = virustotal::has_vt_key(cfg);
        let mut reload = false;

        // Painel da tarefa principal SEMPRE visivel (fora da rolagem).
        if let Some(slot) = &self.task {
            widgets::task_panel(ui, slot);
            ui.add_space(4.0);
            widgets::hint(
                ui,
                "Cancelar interrompe a tarefa na próxima checagem (o PowerShell em andamento é encerrado). \
                 Nada é salvo nem alterado e os relatórios anteriores continuam intactos.",
            );
            ui.add_space(8.0);
        }

        // Scans de jogos simultaneos: painel compacto acima da rolagem.
        if scans_running > 0 {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(format!("{scans_running} scan(s) em andamento"))
                        .strong()
                        .size(13.0),
                );
                if scans_running >= MAX_CONCURRENT_SCANS {
                    widgets::badge(ui, "limite de scans simultâneos", WARN);
                }
            });
            ui.add_space(4.0);
            for s in self.scans.iter() {
                egui::Frame::new()
                    .fill(Color32::from_rgb(23, 29, 37))
                    .stroke(egui::Stroke::new(1.0_f32, widgets::BORDER))
                    .corner_radius(egui::CornerRadius::same(8))
                    .inner_margin(egui::Margin::same(8))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.spinner();
                            ui.label(RichText::new(&s.title).strong().size(13.0));
                            ui.label(
                                RichText::new(format!("{:.0}s", s.slot.elapsed_secs()))
                                    .color(MUTED)
                                    .size(11.5),
                            );
                            if ui
                                .button("Cancelar")
                                .on_hover_text(
                                    "Cancela apenas este scan. Os outros scans continuam. \
                                     Nada é salvo pela metade.",
                                )
                                .clicked()
                            {
                                s.slot.cancel();
                            }
                        });
                        let resp = ui.label(
                            RichText::new(s.root.display().to_string())
                                .monospace()
                                .size(11.0)
                                .color(MUTED),
                        );
                        resp.on_hover_text(s.root.display().to_string());
                        let p = s.slot.progress();
                        if p.total > 0 {
                            let frac = (p.done as f32 / p.total as f32).clamp(0.0, 1.0);
                            let text = if p.text.is_empty() {
                                format!("{}/{}", p.done, p.total)
                            } else {
                                format!("{} — {}/{}", p.text, p.done, p.total)
                            };
                            ui.add(
                                egui::ProgressBar::new(frac)
                                    .desired_width(ui.available_width())
                                    .text(text),
                            );
                        } else if !p.text.is_empty() {
                            ui.label(RichText::new(&p.text).color(MUTED).size(11.5));
                        }
                    });
                ui.add_space(4.0);
            }
            ui.add_space(6.0);
        }

        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
            ui.heading("Verificação de jogos");
            widgets::hint(
                ui,
                "Inventário com SHA-256, assinaturas Authenticode, heurísticas locais, VirusTotal por hash \
                 (respeitando cota e cache), dependências PE/scripts/ativadores e indicadores. \
                 Nada é executado nem removido sem clique e confirmação.",
            );
            ui.add_space(8.0);

            reload = self.card_hydra(ui, busy);
            ui.add_space(10.0);
            self.card_library(ui, busy, toasts, cfg);
            ui.add_space(10.0);
            self.card_cleanup_outside(ui, busy, cfg);
            ui.add_space(10.0);
            self.card_scan_options(
                ui,
                ScanUi {
                    vt_budget,
                    vt_cap,
                    vt_key,
                    main_busy,
                    scans_running,
                },
            );
            ui.add_space(10.0);
            self.card_result(ui, busy, toasts);
            ui.add_space(10.0);
            self.card_network(ui, busy);
            ui.add_space(10.0);
            self.card_history(ui, busy);
            ui.add_space(10.0);
            self.card_accepted(ui, toasts);
            ui.add_space(10.0);

            if !self.logs.lines.is_empty() {
                let mut clear_log = false;
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Registro da execução").strong().size(13.5));
                    if ui.button("Limpar log").clicked() {
                        clear_log = true;
                    }
                });
                if clear_log {
                    self.logs.clear();
                }
                self.logs.ui(ui, 160.0);
                ui.add_space(8.0);
            }
        });

        if reload {
            self.start_load(cfg);
        }
    }

    // ------------------------------------------------------------------ cartoes

    /// Cartao do Hydra. Retorna `true` quando o usuario pediu recarregar a biblioteca.
    fn card_hydra(&mut self, ui: &mut egui::Ui, busy: bool) -> bool {
        let hydras = self.hydras.clone();
        let mut reload = false;
        widgets::card(ui, "Hydra Launcher", |ui| {
            if hydras.is_empty() {
                widgets::badge(ui, "Hydra não encontrado", WARN);
                ui.add_space(4.0);
                widgets::hint(
                    ui,
                    "O PC Sentinel não baixa nem instala o Hydra Launcher. Se os jogos estiverem em outra \
                     pasta, informe as pastas extras em Configurações > Jogos e Hydra.",
                );
            } else {
                widgets::badge(ui, &format!("{} instalação(ões)", hydras.len()), OK);
                ui.add_space(4.0);
                for h in hydras.iter() {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(h.flavor.label()).strong().size(13.0));
                        widgets::badge(ui, &format!("v{}", h.version), MUTED);
                    });
                    widgets::kv(ui, "Instalação:", &h.root.display().to_string());
                    widgets::kv(ui, "Executável:", &h.exe.display().to_string());
                    widgets::kv(ui, "Banco interno:", &h.db_dir.display().to_string());
                    widgets::kv(ui, "Assets:", &h.assets_dir.display().to_string());
                }
                widgets::kv(
                    ui,
                    "Pasta de jogos:",
                    &hydras[0].default_games_dir.display().to_string(),
                );
            }
            ui.add_space(6.0);
            if ui
                .add_enabled(!busy, egui::Button::new("Atualizar biblioteca"))
                .on_hover_text(
                    "Relê o banco de todos os Hydra instalados (Neo, Electron e portátil) e \
                     mescla a biblioteca sem duplicatas.",
                )
                .clicked()
            {
                reload = true;
            }
            widgets::hint(
                ui,
                "A leitura da biblioteca é somente leitura: copia o LevelDB do Hydra para um cache e cruza com o disco.",
            );
        });
        reload
    }

    fn card_library(&mut self, ui: &mut egui::Ui, busy: bool, toasts: &mut Toasts, cfg: &Config) {
        // Acoes pedidas nas linhas (aplicadas depois do card, para nao prender o
        // `&mut self` dentro do closure).
        let mut act_select: Option<String> = None;
        let mut act_open: Option<PathBuf> = None;
        let mut act_uninstall: Option<HydraGame> = None;
        let mut act_quarantine: Option<(Vec<DangerousFile>, Vec<PathBuf>, String)> = None;
        let mut act_uninstall_dangerous: Option<(HydraGame, Vec<DangerousFile>, Vec<PathBuf>)> =
            None;
        let mut act_view_report: Option<String> = None;
        let mut act_scan: Option<(String, PathBuf)> = None;
        let mut act_delete_restos: Option<(Vec<PathBuf>, String, u64)> = None;
        let mut rescan = false;

        // Carrega o ultimo relatorio dos jogos abertos (para listar os arquivos
        // perigosos) — o cache evita releitura a cada frame.
        self.ensure_reports_for_open_rows(ui);

        // Dados calculados antes do card (imutaveis dentro do closure).
        let dangerous_map = self.dangerous_map();
        let roots_map = self.danger_roots_map();
        let verdict_map = self.last_verdict_map();
        let com_relatorio: HashSet<String> = self
            .reports_cache
            .iter()
            .filter(|(_, v)| v.is_some())
            .map(|(k, _)| k.clone())
            .collect();

        {
            let library = &self.library;
            let cleanup = self.cleanup.clone();
            let mut sel: HashSet<String> = self.cleanup_sel.clone();
            let hydra_running = cleanup.as_ref().map(|c| c.hydra_running).unwrap_or(false);
            let scanning_titles: HashSet<String> =
                self.scans.iter().map(|s| s.title.clone()).collect();
            // Separa a biblioteca: instalados (linha expansivel) e nao instalados
            // (um unico grupo expansivel, para a lista nao ficar gigante).
            let mut jogos_instalados: Vec<HydraGame> = Vec::new();
            let mut jogos_nao_instalados: Vec<HydraGame> = Vec::new();
            for g in library.iter() {
                let entry = cleanup
                    .as_ref()
                    .and_then(|c| c.entries.iter().find(|e| e.key == g.key));
                let is_installed = match entry.map(|e| e.state) {
                    Some(EntryState::Installed) => true,
                    Some(_) => false,
                    None => g.installed,
                };
                if is_installed {
                    jogos_instalados.push(g.clone());
                } else {
                    jogos_nao_instalados.push(g.clone());
                }
            }
            widgets::card(ui, "Biblioteca e restos", |ui| {
                let total = library.len();
                let installed = cleanup
                    .as_ref()
                    .map(|c| {
                        c.entries
                            .iter()
                            .filter(|e| e.state == EntryState::Installed)
                            .count()
                    })
                    .unwrap_or_else(|| library.iter().filter(|g| g.installed).count());
                widgets::kv(ui, "Total na biblioteca:", &total.to_string());
                widgets::kv(
                    ui,
                    "Instalados (pasta + executável):",
                    &installed.to_string(),
                );
                if let Some(c) = &cleanup {
                    let sem_instal = c
                        .entries
                        .iter()
                        .filter(|e| e.state != EntryState::Installed)
                        .count();
                    let ghosts = c
                        .entries
                        .iter()
                        .filter(|e| e.state == EntryState::Ghost)
                        .count();
                    let inbox = c
                        .entries
                        .iter()
                        .filter(|e| e.state == EntryState::Incomplete)
                        .count();
                    let orfas = c
                        .entries
                        .iter()
                        .filter(|e| e.state == EntryState::LeftoverDir)
                        .count();
                    widgets::kv(ui, "Sem instalação:", &sem_instal.to_string());
                    widgets::kv(ui, "Só no registro do Hydra:", &ghosts.to_string());
                    widgets::kv(ui, "Downloads incompletos:", &inbox.to_string());
                    widgets::kv(ui, "Pastas órfãs:", &orfas.to_string());
                    widgets::kv(
                        ui,
                        "Espaço em restos:",
                        &scanners::fmt_bytes(c.total_leftover_bytes),
                    );
                    widgets::kv(
                        ui,
                        "Espaço em caches do Hydra:",
                        &scanners::fmt_bytes(c.total_cache_bytes),
                    );
                    widgets::kv(
                        ui,
                        "Espaço instalado:",
                        &scanners::fmt_bytes(c.installed_bytes),
                    );
                }
                if hydra_running {
                    widgets::badge(ui, "Feche o Hydra para apagar/desinstalar", WARN);
                }
                ui.add_space(4.0);
                if ui
                    .add_enabled(!busy, egui::Button::new("Reanalisar restos"))
                    .on_hover_text(
                        "Relê a pasta de jogos, o AppData e os caches do Hydra para classificar \
                         novamente cada entrada (instalado / incompleto / pasta órfã / só no registro). \
                         Somente leitura: nada é apagado.",
                    )
                    .clicked()
                {
                    rescan = true;
                }
                ui.add_space(4.0);
                if library.is_empty() {
                    widgets::hint(
                        ui,
                        "Nenhum jogo encontrado. Verifique se o Hydra está instalado e se as pastas de jogos \
                         estão corretas em Configurações > Jogos e Hydra.",
                    );
                    return;
                }

                // ------------- Jogos instalados (caixa de lista) -------------
                ui.label(
                    RichText::new("Jogos instalados")
                        .strong()
                        .size(13.5)
                        .color(TEXT),
                );
                ui.add_space(4.0);
                if jogos_instalados.is_empty() {
                    widgets::hint(
                        ui,
                        "Nenhum jogo instalado encontrado nas pastas de jogos do Hydra.",
                    );
                } else {
                    widgets::list_box(ui, "", None, |ui| {
                        // ---------------- Linha por jogo (acordeao) ----------------
                        // A linha inteira (titulo + selos) e clicavel: abre/fecha.
                        for (i, g) in jogos_instalados.iter().enumerate() {
                            if i > 0 {
                                widgets::list_separator(ui);
                            }
                            let entry = cleanup
                                .as_ref()
                                .and_then(|c| c.entries.iter().find(|e| e.key == g.key));
                            let em_analise = scanning_titles.contains(&g.title);
                            let gid = egui::Id::new(("games-game-row", g.key.clone()));

                            widgets::collapsible_row(
                                ui,
                                gid,
                                false,
                                |ui| {
                                    ui.label(RichText::new(&g.title).strong().size(13.5));
                                    match entry.map(|e| e.state) {
                                        Some(EntryState::Installed) => {
                                            widgets::badge(ui, "instalado", OK)
                                        }
                                        Some(EntryState::Incomplete) => {
                                            widgets::badge(ui, "incompleto", WARN)
                                        }
                                        Some(EntryState::LeftoverDir) => {
                                            widgets::badge(ui, "pasta órfã", WARN)
                                        }
                                        Some(EntryState::Ghost) => {
                                            widgets::badge(ui, "só no registro", MUTED)
                                        }
                                        None => widgets::badge(ui, "não analisado", MUTED),
                                    }
                                    let size = entry.map(|e| e.size_bytes).unwrap_or(g.size_bytes);
                                    if size > 0 {
                                        widgets::badge(ui, &scanners::fmt_bytes(size), MUTED);
                                    }
                                    if em_analise {
                                        widgets::badge(ui, "verificando…", ACCENT);
                                    }
                                    if let Some(v) = verdict_map.get(&g.key) {
                                        let (label, color) = verdict_text_color(v);
                                        widgets::badge(ui, label, color);
                                    }
                                },
                                |ui| {
                                    if let Some(e) = entry {
                                        if let Some(dir) = &e.install_dir {
                                            widgets::mono(ui, &hydra_cleanup::pretty_path(dir));
                                        }
                                        if let Some(note) = &e.note {
                                            widgets::hint(ui, note);
                                        }
                                        if e.state == EntryState::Ghost {
                                            widgets::hint(
                                        ui,
                                        "Só existe o registro no banco do Hydra; não há arquivos no disco. \
                                         A entrada continua no Hydra e pode ser removida por lá.",
                                    );
                                        }
                                        if e.shared_install {
                                            widgets::hint(
                                        ui,
                                        "Esta pasta é compartilhada com outra entrada da biblioteca: \
                                         desinstalar aqui pode apagar o jogo de outra entrada.",
                                    );
                                        }
                                    }
                                    if !g.folder_name.is_empty() {
                                        widgets::kv(ui, "Pasta:", &g.folder_name);
                                    }
                                    if let Some(v) = verdict_map.get(&g.key) {
                                        widgets::kv(ui, "Último scan:", v);
                                    }

                                    // Acoes do jogo (linha expandida).
                                    ui.add_space(4.0);
                                    ui.horizontal_wrapped(|ui| {
                                if ui
                                    .add_enabled(!busy, egui::Button::new("Selecionar"))
                                    .on_hover_text("Seleciona este jogo para as acoes de scan da aba.")
                                    .clicked()
                                {
                                    act_select = Some(g.key.clone());
                                }
                                if let Some(d) = &g.install_dir {
                                    if ui
                                        .add_enabled(d.is_dir(), egui::Button::new("Abrir pasta"))
                                        .on_hover_text("Abre a pasta do jogo no Explorador.")
                                        .clicked()
                                    {
                                        act_open = Some(d.clone());
                                    }
                                }
                                if ui
                                    .add_enabled(
                                        g.install_dir.as_ref().map(|d| d.is_dir()).unwrap_or(false),
                                        egui::Button::new("Escanear de novo"),
                                    )
                                    .on_hover_text(
                                        "Roda um novo scan deste jogo (varios podem rodar ao mesmo tempo).",
                                    )
                                    .clicked()
                                {
                                    if let Some(d) = g.install_dir.clone() {
                                        act_scan = Some((g.title.clone(), d));
                                    }
                                }
                                if com_relatorio.contains(&g.key)
                                    && ui
                                        .add_enabled(!busy, egui::Button::new("Ver último relatório"))
                                        .on_hover_text("Abre o relatorio do ultimo scan deste jogo.")
                                        .clicked()
                                {
                                    act_view_report = Some(g.key.clone());
                                }
                            });

                                    // Restos deste jogo (somente leitura + remocao via confirmacao).
                                    if let Some(e) = entry {
                                        if !e.items.is_empty() {
                                            let bytes: u64 = e.items.iter().map(|i| i.bytes).sum();
                                            let paths: Vec<PathBuf> =
                                                e.items.iter().map(|i| i.path.clone()).collect();
                                            ui.label(
                                                RichText::new(format!(
                                                    "Restos encontrados: {} item(ns) — {}",
                                                    e.items.len(),
                                                    scanners::fmt_bytes(bytes)
                                                ))
                                                .size(12.0)
                                                .color(MUTED),
                                            );
                                            for item in e.items.iter().take(8) {
                                                let key = hydra_cleanup::pretty_path(&item.path);
                                                let mut marcado = sel.contains(&key);
                                                ui.horizontal(|ui| {
                                                    let r = ui.checkbox(&mut marcado, "");
                                                    r.on_hover_text(format!(
                                                        "Selecionar {} ({}). {}",
                                                        key,
                                                        scanners::fmt_bytes(item.bytes),
                                                        item.reason
                                                    ));
                                                    ui.label(
                                                        RichText::new(ellipsis_txt(&key, 90))
                                                            .monospace()
                                                            .size(10.5)
                                                            .color(MUTED),
                                                    )
                                                    .on_hover_text(format!(
                                                        "{} — {}",
                                                        key, item.reason
                                                    ));
                                                    widgets::badge(ui, item.kind.label(), MUTED);
                                                });
                                                if marcado {
                                                    sel.insert(key);
                                                } else {
                                                    sel.remove(&key);
                                                }
                                            }
                                            let resp = ui.add_enabled(
                                                !busy && !hydra_running,
                                                widgets::danger_button("Apagar restos deste jogo"),
                                            );
                                            let resp = resp.on_hover_text(
                                        "Apaga os restos listados acima (definitivo, sem lixeira). \
                                         Exige digitar APAGAR. Saves de jogos instalados não são tocados.",
                                    );
                                            if resp.clicked() {
                                                act_delete_restos = Some((
                                                    paths,
                                                    format!("restos de \"{}\"", g.title),
                                                    bytes,
                                                ));
                                            }
                                            // Itens marcados neste jogo.
                                            let marcados: Vec<PathBuf> = e
                                                .items
                                                .iter()
                                                .filter(|i| {
                                                    sel.contains(&hydra_cleanup::pretty_path(
                                                        &i.path,
                                                    ))
                                                })
                                                .map(|i| i.path.clone())
                                                .collect();
                                            if !marcados.is_empty() {
                                                let resp2 = ui.add_enabled(
                                                    !busy && !hydra_running,
                                                    widgets::danger_button("Apagar selecionados"),
                                                );
                                                let resp2 = resp2.on_hover_text(
                                            "Apaga apenas os restos marcados deste jogo. Exige digitar APAGAR.",
                                        );
                                                if resp2.clicked() {
                                                    let b: u64 = e
                                                        .items
                                                        .iter()
                                                        .filter(|i| {
                                                            sel.contains(
                                                                &hydra_cleanup::pretty_path(
                                                                    &i.path,
                                                                ),
                                                            )
                                                        })
                                                        .map(|i| i.bytes)
                                                        .sum();
                                                    act_delete_restos = Some((
                                                        marcados,
                                                        format!(
                                                            "restos selecionados de \"{}\"",
                                                            g.title
                                                        ),
                                                        b,
                                                    ));
                                                }
                                            }
                                        }
                                    }

                                    // Mais opcoes (dentro da area expandida).
                                    let (dentro, fora) =
                                        dangerous_map.get(&g.key).cloned().unwrap_or_default();
                                    let roots = roots_map.get(&g.key).cloned().unwrap_or_default();
                                    let gid2 =
                                        ui.make_persistent_id(("games-game-more", g.key.clone()));
                                    let more =
                                egui::collapsing_header::CollapsingState::load_with_default_open(
                                    ui.ctx(),
                                    gid2,
                                    false,
                                );
                                    let _ = more
                                .show_header(ui, |ui| {
                                    ui.label(
                                        RichText::new("Mais opções").size(12.5).color(ACCENT),
                                    );
                                })
                                .body(|ui| {
                                    if dentro.is_empty() && fora.is_empty() {
                                        widgets::hint(
                                            ui,
                                            "Nenhum arquivo perigoso encontrado no último scan.",
                                        );
                                    } else {
                                        widgets::hint(
                                            ui,
                                            &format!(
                                                "{} arquivo(s) perigoso(s) apontado(s) pelo scan ({} dentro da pasta do jogo, {} fora).",
                                                dentro.len() + fora.len(),
                                                dentro.len(),
                                                fora.len()
                                            ),
                                        );
                                    }
                                    let pode_quarentena =
                                        !dentro.is_empty() && !busy && !hydra_running;
                                    let pode_remover_tudo =
                                        !fora.is_empty() && !busy && !hydra_running;
                                    if ui
                                        .add_enabled(
                                            pode_quarentena,
                                            widgets::danger_button("Remover arquivos perigosos"),
                                        )
                                        .on_hover_text(
                                            "Move os arquivos perigosos apontados pelo scan (High/Critical, \
                                             nao aceitos) para a quarentena do app. O jogo continua instalado \
                                             e a remocao e reversivel pelo manifesto. Exige digitar APAGAR.",
                                        )
                                        .clicked()
                                    {
                                        act_quarantine =
                                            Some((dentro.clone(), roots.clone(), g.title.clone()));
                                    }
                                    if ui
                                        .add_enabled(
                                            pode_remover_tudo,
                                            widgets::danger_button(
                                                "Remover jogo + arquivos perigosos",
                                            ),
                                        )
                                        .on_hover_text(
                                            "Desinstala o jogo (apaga a pasta) E move para a quarentena os \
                                             arquivos perigosos que estavam fora da pasta do jogo. \
                                             Exige digitar APAGAR.",
                                        )
                                        .clicked()
                                    {
                                        act_uninstall_dangerous =
                                            Some((g.clone(), fora.clone(), roots.clone()));
                                    }
                                    if let Some(e) = entry {
                                        if e.state == EntryState::Installed {
                                            let can_uninstall = !busy
                                                && !hydra_running
                                                && !e.shared_install
                                                && e.items.is_empty();
                                            let resp = ui.add_enabled(
                                                can_uninstall,
                                                widgets::danger_button("Desinstalar jogo"),
                                            );
                                            let resp = resp.on_hover_text(
                                                "Apaga a pasta do jogo do disco (definitivo, sem lixeira). \
                                                 Exige digitar APAGAR. Saves e configuracoes em \
                                                 AppData/Documents NAO sao apagados.",
                                            );
                                            if resp.clicked() {
                                                let mut game = g.clone();
                                                game.installed = true;
                                                if let Some(d) = &e.install_dir {
                                                    game.install_dir = Some(d.clone());
                                                }
                                                if e.size_bytes > 0 {
                                                    game.size_bytes = e.size_bytes;
                                                }
                                                act_uninstall = Some(game);
                                            }
                                        }
                                    }
                                });
                                },
                            );
                        }
                    });
                }
                ui.add_space(8.0);

                // ------- Jogos da biblioteca NAO instalados (grupo) -------
                if !jogos_nao_instalados.is_empty() {
                    widgets::collapsible_row(
                        ui,
                        egui::Id::new("games-nao-instalados"),
                        false,
                        |ui| {
                            ui.label(
                                RichText::new("Jogos da biblioteca não instalados")
                                    .strong()
                                    .size(13.5),
                            );
                            widgets::badge(ui, &jogos_nao_instalados.len().to_string(), MUTED);
                        },
                        |ui| {
                            widgets::list_box_scrolled(ui, "", None, 260.0, |ui| {
                                for (i, g) in jogos_nao_instalados.iter().enumerate() {
                                    if i > 0 {
                                        widgets::list_separator(ui);
                                    }
                                    let entry = cleanup
                                        .as_ref()
                                        .and_then(|c| c.entries.iter().find(|e| e.key == g.key));
                                    ui.horizontal(|ui| {
                                        ui.label(RichText::new(&g.title).strong().size(12.5));
                                        match entry.map(|e| e.state) {
                                            Some(EntryState::Ghost) => {
                                                widgets::badge(ui, "só no registro", MUTED)
                                            }
                                            Some(EntryState::Incomplete) => {
                                                widgets::badge(ui, "incompleto", WARN)
                                            }
                                            Some(EntryState::LeftoverDir) => {
                                                widgets::badge(ui, "pasta órfã", WARN)
                                            }
                                            Some(EntryState::Installed) => {
                                                widgets::badge(ui, "instalado", OK)
                                            }
                                            None => widgets::badge(ui, "não analisado", MUTED),
                                        }
                                        let size =
                                            entry.map(|e| e.size_bytes).unwrap_or(g.size_bytes);
                                        if size > 0 {
                                            widgets::badge(ui, &scanners::fmt_bytes(size), MUTED);
                                        }
                                        if let Some(v) = verdict_map.get(&g.key) {
                                            let (label, color) = verdict_text_color(v);
                                            widgets::badge(ui, label, color);
                                        }
                                    });
                                    // Acoes uteis para quem NAO esta instalado.
                                    ui.horizontal(|ui| {
                                        if let Some(d) = &g.install_dir {
                                            if d.is_dir()
                                                && ui
                                                    .small_button("Abrir pasta")
                                                    .on_hover_text(
                                                        "Abre a pasta do jogo no Explorador.",
                                                    )
                                                    .clicked()
                                            {
                                                act_open = Some(d.clone());
                                            }
                                        }
                                        if com_relatorio.contains(&g.key)
                                            && ui
                                                .small_button("Ver último relatório")
                                                .on_hover_text(
                                                    "Abre o relatório do ultimo scan deste jogo.",
                                                )
                                                .clicked()
                                        {
                                            act_view_report = Some(g.key.clone());
                                        }
                                    });
                                }
                            });
                            widgets::hint(
                                ui,
                                "Itens que o Hydra ainda tem no banco, mas que não estão \
                                 instalados nesta máquina (ficam em cache/carnes do launcher).",
                            );
                        },
                    );
                }
            });
            self.cleanup_sel = sel;
        }
        if let Some(k) = act_select {
            self.selected_key = Some(k);
        }
        if let Some(d) = act_open {
            if let Err(e) = hydra::open_folder(&d) {
                toasts.err(format!("Não foi possível abrir {}: {e}", d.display()));
            }
        }
        if rescan {
            self.start_rescan(cfg);
        }
        if let Some(game) = act_uninstall {
            self.confirm_uninstall(game);
        }
        if let Some((files, roots, label)) = act_quarantine {
            self.confirm_quarantine(files, roots, label);
        }
        if let Some((game, extras, roots)) = act_uninstall_dangerous {
            self.confirm_uninstall_dangerous(game, extras, roots);
        }
        if let Some(key) = act_view_report {
            if let Some(Some((id, _))) = self.reports_cache.get(&key) {
                self.start_report_load(id.clone());
            }
        }
        if let Some((paths, title, bytes)) = act_delete_restos {
            self.confirm_delete_restos(paths, title, bytes);
        }
        if let Some((title, dir)) = act_scan {
            let opts = self.opts.clone();
            let may_remediate = opts.run_defender && !opts.defender_detect_only;
            let mut c = ConfirmState::new(
                "Escanear jogo",
                scan_confirm_body(&title, &dir, &opts),
                "Escanear",
                may_remediate,
            );
            if may_remediate {
                c = c.typed("CONFIRMAR");
            }
            self.confirm = Some(c);
            self.pending = Some(GameAction::Scan {
                title,
                root: dir,
                opts,
            });
        }
    }

    /// Cartão com os restos fora das pastas de jogos (AppData, LocalAppData, %TEMP% e caches).
    fn card_cleanup_outside(&mut self, ui: &mut egui::Ui, busy: bool, cfg: &Config) {
        let mut want_delete: Option<(Vec<PathBuf>, String, u64)> = None;
        let mut rescan = false;
        {
            let cleanup = self.cleanup.clone();
            let mut sel: HashSet<String> = self.cleanup_out_sel.clone();
            let hydra_running = cleanup.as_ref().map(|c| c.hydra_running).unwrap_or(false);
            widgets::card(ui, "Restos fora dos jogos (AppData e caches)", |ui| {
                let Some(c) = &cleanup else {
                    widgets::hint(ui, "A análise de restos ainda não rodou.");
                    return;
                };
                let externos: Vec<CleanupItem> = c
                    .items
                    .iter()
                    .filter(|i| i.kind != ItemKind::GameDir && i.kind != ItemKind::PartialDir)
                    .cloned()
                    .collect();
                if externos.is_empty() {
                    widgets::hint(
                        ui,
                        "Nenhum resto encontrado fora das pastas de jogos (AppData, %LOCALAPPDATA% e %TEMP%).",
                    );
                    return;
                }
                widgets::hint(
                    ui,
                    "Nada vem marcado por padrão. Marque apenas o que você quer apagar e confirme digitando \
                     APAGAR. Saves e configurações de jogos instalados nunca entram nesta lista.",
                );
                ui.add_space(4.0);
                for item in externos.iter() {
                    let key = hydra_cleanup::pretty_path(&item.path);
                    let mut marcado = sel.contains(&key);
                    ui.horizontal(|ui| {
                        let resp = ui.checkbox(&mut marcado, "");
                        resp.on_hover_text(format!(
                            "Selecionar {} ({}). {}",
                            key,
                            scanners::fmt_bytes(item.bytes),
                            item.reason
                        ));
                        ui.label(RichText::new(item.kind.label()).color(MUTED).size(11.5));
                        widgets::badge(
                            ui,
                            if item.safe { "seguro" } else { "manual" },
                            if item.safe { OK } else { WARN },
                        );
                        ui.label(
                            RichText::new(scanners::fmt_bytes(item.bytes))
                                .color(MUTED)
                                .size(11.5),
                        );
                    });
                    widgets::mono(ui, &key);
                    widgets::hint(ui, &item.reason);
                    if marcado {
                        sel.insert(key);
                    } else {
                        sel.remove(&key);
                    }
                }
                let marcados: Vec<CleanupItem> = externos
                    .iter()
                    .filter(|i| sel.contains(&hydra_cleanup::pretty_path(&i.path)))
                    .cloned()
                    .collect();
                ui.add_space(6.0);
                if !marcados.is_empty() {
                    let bytes: u64 = marcados.iter().map(|i| i.bytes).sum();
                    ui.label(
                        RichText::new(format!(
                            "{} item(ns) selecionado(s) — {}",
                            marcados.len(),
                            scanners::fmt_bytes(bytes)
                        ))
                        .strong()
                        .size(12.5),
                    );
                    let btn = widgets::danger_button("Apagar selecionados");
                    let resp = ui.add_enabled(!busy && !hydra_running, btn);
                    let clicked = resp.clicked();
                    resp.on_hover_text(
                        "Apaga definitivamente (sem lixeira) os itens marcados. Exige digitar APAGAR. \
                         Itens marcados como \"manual\" devem ser revisados: podem conter dados do jogo.",
                    );
                    if clicked {
                        let paths: Vec<PathBuf> = marcados.iter().map(|i| i.path.clone()).collect();
                        want_delete = Some((paths, "restos selecionados".to_string(), bytes));
                    }
                    if ui.button("Limpar seleção").clicked() {
                        sel.clear();
                    }
                }
                ui.add_space(4.0);
                if ui
                    .add_enabled(!busy, egui::Button::new("Reanalisar restos"))
                    .on_hover_text(
                        "Relê AppData, %LOCALAPPDATA%, %TEMP% e as pastas de jogos para atualizar a lista \
                         de restos. Somente leitura: nada é apagado.",
                    )
                    .clicked()
                {
                    rescan = true;
                }
                if hydra_running {
                    widgets::badge(ui, "Feche o Hydra para apagar/desinstalar", WARN);
                }
                if let Some(last) = &self.last_cleanup_result {
                    ui.add_space(6.0);
                    ui.label(RichText::new("Última remoção").strong().size(13.0));
                    widgets::kv(ui, "Removidos:", &last.removed.to_string());
                    widgets::kv(ui, "Falhas:", &last.failed.to_string());
                    widgets::kv(
                        ui,
                        "Espaço liberado:",
                        &scanners::fmt_bytes(last.freed_bytes),
                    );
                    for d in last.details.iter().take(12) {
                        ui.label(RichText::new(format!("• {d}")).color(MUTED).size(11.5));
                    }
                }
            });
            self.cleanup_out_sel = sel;
        }
        if rescan {
            self.start_rescan(cfg);
        }
        if let Some((paths, title, bytes)) = want_delete {
            self.confirm_delete_restos(paths, title, bytes);
        }
    }

    // -------------------------------------------------- relatorios e perigos

    /// Carrega (uma vez) o ultimo relatorio de scan dos jogos abertos.
    ///
    /// So le o banco quando a linha do jogo esta expandida — assim a lista
    /// grande nao fica lenta.
    fn ensure_reports_for_open_rows(&mut self, ui: &egui::Ui) {
        let abertas: Vec<String> = self
            .library
            .iter()
            .filter(|g| {
                egui::collapsing_header::CollapsingState::load(
                    ui.ctx(),
                    egui::Id::new(("games-game-row", g.key.clone())),
                )
                .map(|s| s.openness(ui.ctx()) > 0.5)
                .unwrap_or(false)
            })
            .map(|g| g.key.clone())
            .collect();
        for key in abertas {
            if self.reports_cache.contains_key(&key) {
                continue;
            }
            let Some(game) = self.library.iter().find(|g| g.key == key) else {
                continue;
            };
            let Some(dir) = game.install_dir.clone() else {
                self.reports_cache.insert(key, None);
                continue;
            };
            let db = paths::state_db_path();
            let alvo = dir.to_string_lossy().into_owned();
            let row = scanners::latest_scan_for(&db, &alvo);
            let carregado = match row {
                Some(r) => scanners::get_scan_report(&db, &r.id)
                    .and_then(|j| serde_json::from_str::<ScanReport>(&j).ok())
                    .map(|rep| (r.id, rep)),
                None => None,
            };
            self.reports_cache.insert(key, carregado);
        }
    }

    /// Arquivos perigosos de cada jogo: `(dentro da pasta, fora da pasta)`.
    fn dangerous_map(&self) -> HashMap<String, (Vec<DangerousFile>, Vec<DangerousFile>)> {
        let mut out: HashMap<String, (Vec<DangerousFile>, Vec<DangerousFile>)> = HashMap::new();
        for g in &self.library {
            let Some(Some((_, rep))) = self.reports_cache.get(&g.key) else {
                continue;
            };
            let roots = self.danger_roots_of(g);
            let todos = dangerous::dangerous_from_findings(&rep.findings, &roots);
            let dentro_pasta = g
                .install_dir
                .as_ref()
                .map(|d| {
                    todos
                        .iter()
                        .filter(|f| f.path.starts_with(d))
                        .cloned()
                        .collect()
                })
                .unwrap_or_default();
            let fora: Vec<DangerousFile> = todos
                .iter()
                .filter(|f| {
                    g.install_dir
                        .as_ref()
                        .map(|d| !f.path.starts_with(d))
                        .unwrap_or(true)
                })
                .cloned()
                .collect();
            out.insert(g.key.clone(), (dentro_pasta, fora));
        }
        out
    }

    /// Pastas permitidas para a remocao dos arquivos perigosos de um jogo.
    fn danger_roots_of(&self, g: &HydraGame) -> Vec<PathBuf> {
        let mut roots: Vec<PathBuf> = Vec::new();
        if let Some(d) = &g.install_dir {
            roots.push(d.clone());
        }
        if let Some(h) = self.hydras.first() {
            roots.push(h.default_games_dir.clone());
        }
        roots
    }

    fn danger_roots_map(&self) -> HashMap<String, Vec<PathBuf>> {
        self.library
            .iter()
            .map(|g| (g.key.clone(), self.danger_roots_of(g)))
            .collect()
    }

    /// Ultimo veredito de scan por jogo (texto curto).
    fn last_verdict_map(&self) -> HashMap<String, String> {
        let mut out: HashMap<String, String> = HashMap::new();
        for g in &self.library {
            if let Some(Some((_, rep))) = self.reports_cache.get(&g.key) {
                out.insert(g.key.clone(), rep.verdict.label().to_string());
            }
        }
        out
    }

    // ------------------------------------------------------ confirmacoes novas

    /// Confirmacao para mover os arquivos perigosos do jogo (mantem o jogo).
    fn confirm_quarantine(
        &mut self,
        files: Vec<DangerousFile>,
        roots: Vec<PathBuf>,
        label: String,
    ) {
        if files.is_empty() {
            return;
        }
        let total: u64 = files.iter().map(|f| f.bytes).sum();
        let mut body = format!(
            "Vai mover {} arquivo(s) perigoso(s) de \"{}\" para a QUARENTENA do app \
             ({}).\n\nO jogo continua instalado: nada é apagado definitivamente, e cada arquivo \
             pode ser restaurado pelo manifesto.\n\nArquivos envolvidos:\n",
            files.len(),
            label,
            scanners::fmt_bytes(total)
        );
        for f in files.iter().take(30) {
            body.push_str(&format!(
                "• {} ({} — {})\n",
                f.path.display(),
                scanners::fmt_bytes(f.bytes),
                f.title
            ));
        }
        if files.len() > 30 {
            body.push_str(&format!("… e mais {} arquivo(s).\n", files.len() - 30));
        }
        body.push_str("\nPara liberar o botão, digite APAGAR abaixo.\n");
        self.confirm = Some(
            ConfirmState::new("Remover arquivos perigosos", body, "Remover", true).typed("APAGAR"),
        );
        self.pending = Some(GameAction::QuarantineDangerous {
            files,
            roots,
            label,
        });
    }

    /// Confirmacao para desinstalar o jogo E remover os arquivos perigoso de fora.
    fn confirm_uninstall_dangerous(
        &mut self,
        game: HydraGame,
        extras: Vec<DangerousFile>,
        roots: Vec<PathBuf>,
    ) {
        let Some(dir) = game.install_dir.clone() else {
            return;
        };
        let mut body = format!(
            "Vai DESINSTALAR \"{}\", apagando DEFINITIVAMENTE (sem lixeira) a pasta:\n\n{}\n\n\
             E mover para a QUARENTENA os {} arquivo(s) perigoso(s) que estavam FORA da pasta do jogo:\n",
            game.title,
            hydra_cleanup::pretty_path(&dir),
            extras.len()
        );
        for f in extras.iter().take(30) {
            body.push_str(&format!("• {} (— {})\n", f.path.display(), f.title));
        }
        if extras.len() > 30 {
            body.push_str(&format!("… e mais {} arquivo(s).\n", extras.len() - 30));
        }
        body.push_str(
            "\nOs arquivos dentro da pasta do jogo somem com a desinstalação (não vão para a \
             quarentena).\n\n\
             ATENÇÃO:\n\
             • saves e configurações em AppData/Documents NÃO são apagados;\n\
             • a entrada continua no banco do Hydra (esta versão não escreve no LevelDB);\n\
             • a remoção é permanente: reinstalar significa baixar o jogo de novo.\n\n\
             Para liberar o botão, digite APAGAR abaixo.\n",
        );
        self.confirm = Some(
            ConfirmState::new(
                "Remover jogo + arquivos perigosos",
                body,
                "Remover tudo",
                true,
            )
            .typed("APAGAR"),
        );
        self.pending = Some(GameAction::UninstallWithDangerous {
            game,
            extras,
            roots,
        });
    }

    /// Monta o diálogo de confirmação para apagar restos.
    fn confirm_delete_restos(&mut self, paths: Vec<PathBuf>, title: String, bytes: u64) {
        if paths.is_empty() {
            return;
        }
        let mut body = format!(
            "Vai APAGAR DEFINITIVAMENTE (sem lixeira) {} item(ns) de {}.\n\n",
            paths.len(),
            scanners::fmt_bytes(bytes)
        );
        for p in paths.iter() {
            body.push_str(&format!("• {}\n", hydra_cleanup::pretty_path(p)));
        }
        body.push_str(
            "\nA remoção é permanente e não passa pela Lixeira. Saves e configurações de jogos instalados \
             NÃO são apagados. Para liberar o botão, digite APAGAR abaixo.\n",
        );
        self.confirm =
            Some(ConfirmState::new("Apagar restos do Hydra", body, "Apagar", true).typed("APAGAR"));
        let whitelist = self
            .cleanup
            .as_ref()
            .map(|c| c.whitelist.clone())
            .unwrap_or_default();
        self.pending = Some(GameAction::DeleteRestos {
            paths,
            whitelist,
            label: title,
        });
    }

    /// Monta o diálogo de confirmação para desinstalar um jogo.
    fn confirm_uninstall(&mut self, game: HydraGame) {
        let Some(dir) = game.install_dir.clone() else {
            return;
        };
        let body = format!(
            "Vai desinstalar \"{}\", apagando DEFINITIVAMENTE (sem lixeira) a pasta:\n\n{}\n\n\
             Tamanho em disco: {}\n\n\
             ATENÇÃO:\n\
             • os saves e configurações em AppData/Documents NÃO são apagados (continuam no PC);\n\
             • a entrada continua no banco do Hydra (esta versão não escreve no LevelDB): depois \
             desta ação o jogo passa a constar como resto e pode ser removido pelo próprio Hydra;\n\
             • a remoção é permanente: reinstalar significa baixar o jogo de novo.\n\n\
             Para liberar o botão, digite APAGAR abaixo.\n",
            game.title,
            hydra_cleanup::pretty_path(&dir),
            scanners::fmt_bytes(game.size_bytes),
        );
        self.confirm =
            Some(ConfirmState::new("Desinstalar jogo", body, "Desinstalar", true).typed("APAGAR"));
        self.pending = Some(GameAction::Uninstall { game });
    }

    fn card_scan_options(&mut self, ui: &mut egui::Ui, opt: ScanUi) {
        let ScanUi {
            vt_budget,
            vt_cap,
            vt_key,
            main_busy,
            scans_running,
        } = opt;
        let selected = self
            .selected_key
            .as_ref()
            .and_then(|k| self.library.iter().find(|g| &g.key == k))
            .cloned();
        let install_dir = selected.as_ref().and_then(|g| g.install_dir.clone());
        let can_scan = install_dir.as_ref().map(|d| d.is_dir()).unwrap_or(false);

        let mut opts = self.opts.clone();
        let mut want_scan: Option<(String, PathBuf, GameScanOptions)> = None;
        widgets::card(ui, "Opções do scan", |ui| {
            widgets::switch_row(
                ui,
                "Microsoft Defender (MpCmdRun)",
                "Varre a pasta do jogo com o Defender",
                &mut opts.run_defender,
                "Roda o MpCmdRun.exe -Scan -ScanType 3 na pasta do jogo. É a etapa mais longa \
                 (pode levar vários minutos em pastas grandes). Não precisa de rede.\n\
                 Se desligar: você perde a varredura local do Defender na pasta do jogo (malware \
                 conhecido pelo Defender só será visto se o VT/heurísticas apontarem).",
            );
            widgets::switch_row(
                ui,
                "Somente detectar (-DisableRemediation)",
                "Recomendado: não remove nem põe em quarentena",
                &mut opts.defender_detect_only,
                "Mantém o Defender em modo somente detectar (não apaga nem põe em quarentena). \
                 Se desligar: o Defender roda sem -DisableRemediation e PODE remover/colocar em \
                 quarentena arquivos do jogo; por isso a confirmação exige digitar CONFIRMAR.",
            );
            widgets::switch_row(
                ui,
                "Verificar arquivos no VirusTotal (Sim/Não)",
                "Sim = consulta os hashes; Não = pula o VirusTotal",
                &mut opts.run_vt,
                "SIM: consulta no VirusTotal o SHA-256 de cada arquivo de risco (só o HASH sai \
                 do PC — o conteúdo do jogo nunca é enviado; o upload é opcional e vem \
                 desligado). Consome cota do VirusTotal e usa internet.\n\
                 NÃO: a etapa do VirusTotal é ignorada (nenhuma requisição, nenhuma cota) - \
                 o scan continua com heurísticas, Defender e dependências. Se desligar (NÃO), \
                 você perde a reputação na nuvem e detecções de antivírus que o Defender local \
                 não conhece.",
            );
            widgets::switch_row(
                ui,
                "Dependências e ativação",
                "Imports de DLL, scripts, URLs e IPs",
                &mut opts.run_deps,
                "Analisa localmente os imports PE, DLLs ausentes, scripts/ativadores e \
                 indicadores (URLs/IPs). Nada é executado e nada sai do PC.\n\
                 Se desligar: você perde a detecção de dependências faltando, ativadores/cracks, \
                 scripts suspeitos e URLs/IPs embutidos (o jogo pode falhar ao abrir sem aviso).",
            );
            widgets::switch_row(
                ui,
                "Validar assinaturas Authenticode",
                "Confere o certificado de cada executável",
                &mut opts.verify_authenticode,
                "Consulta o certificado Authenticode dos .exe/.dll em lotes de 25, via \
                 PowerShell (somente leitura). Pode demorar em pastas com muitos executáveis, \
                 mas o progresso e o cancelamento funcionam durante a etapa.\n\
                 Se desligar: você perde a validação de assinatura; executáveis modificados, \
                 não assinados ou com certificado inválido deixam de ser sinalizados.",
            );
            ui.add_space(4.0);
            widgets::kv(
                ui,
                "Orçamento diário do VirusTotal:",
                &vt_budget.to_string(),
            );
            widgets::kv(ui, "Teto de consultas por scan:", &vt_cap.to_string());
            if !vt_key {
                widgets::badge(ui, "Chave VirusTotal ausente — consultas VT puladas", WARN);
                widgets::hint(ui, "O scan continua (heurísticas, Defender e dependências); configure a chave em Configurações.");
            }
            if opts.run_defender && !opts.defender_detect_only {
                widgets::badge(
                    ui,
                    "Atenção: o Defender poderá remediar (remover/quartarenar)",
                    WARN,
                );
                widgets::hint(
                    ui,
                    "Com \"somente detectar\" desmarcado o Defender roda sem -DisableRemediation e pode agir nos arquivos do jogo.",
                );
            }
            ui.add_space(6.0);
            if let Some(d) = &install_dir {
                widgets::kv(ui, "Alvo:", &d.display().to_string());
            }
            // Varios scans podem rodar ao mesmo tempo (limite explicito).
            let can_start = can_scan && !main_busy && scans_running < MAX_CONCURRENT_SCANS;
            if ui
                .add_enabled(
                    can_start,
                    egui::Button::new(RichText::new("Escanear jogo").strong()),
                )
                .on_hover_text(
                    "Inicia a verificação do jogo selecionado. Vários scans podem rodar ao mesmo \
                     tempo (até 4). Operações destrutivas ficam bloqueadas enquanto houver scan.",
                )
                .clicked()
            {
                if let (Some(d), Some(g)) = (install_dir.clone(), selected.as_ref()) {
                    want_scan = Some((g.title.clone(), d, opts.clone()));
                }
            }
            if scans_running >= MAX_CONCURRENT_SCANS {
                widgets::badge(
                    ui,
                    &format!("limite de {MAX_CONCURRENT_SCANS} scans simultâneos"),
                    WARN,
                );
                widgets::hint(
                    ui,
                    "Já há scans em andamento. Aguarde um terminar para iniciar outro.",
                );
            } else if scans_running > 0 {
                widgets::badge(
                    ui,
                    &format!("{scans_running} scan(s) rodando em paralelo"),
                    ACCENT,
                );
            }
            if !can_scan {
                widgets::hint(ui, "Selecione um jogo instalado para habilitar o scan.");
            }
        });
        self.opts = opts;
        if let Some((title, root, o)) = want_scan {
            let may_remediate = o.run_defender && !o.defender_detect_only;
            // Anti-burrice: se o Defender puder remediar/remover arquivos do jogo, exige digitar CONFIRMAR.
            let mut c = ConfirmState::new(
                "Escanear jogo",
                scan_confirm_body(&title, &root, &o),
                "Escanear",
                may_remediate,
            );
            if may_remediate {
                c = c.typed("CONFIRMAR");
            }
            self.confirm = Some(c);
            self.pending = Some(GameAction::Scan {
                title,
                root,
                opts: o,
            });
        }
    }

    fn card_result(&mut self, ui: &mut egui::Ui, busy: bool, toasts: &mut Toasts) {
        let report_paths = self.report_paths.clone();
        let persist_error = self.outcome.as_ref().and_then(|o| o.persist_error.clone());
        let mut fp_click: Option<(String, String)> = None;
        let mut open_reports = false;
        let mut clear_result = false;
        let mut select_page: Option<usize> = None;
        {
            let report = self.report.as_ref();
            widgets::card(ui, "Resultado do scan", |ui| {
                // ---- Abas: uma pagina por verificacao concluida ----
                if !self.pages.is_empty() {
                    ui.label(
                        RichText::new("Resultados das verificações")
                            .strong()
                            .size(13.5),
                    );
                    ui.horizontal_wrapped(|ui| {
                        for (i, p) in self.pages.items().iter().enumerate() {
                            let sel = i == self.pages.index();
                            let (lbl, color) = verdict_text_color(&p.verdict);
                            ui.colored_label(color, "●");
                            let resp =
                                ui.selectable_label(sel, format!("{} · {}", p.title, p.when));
                            resp.clone()
                                .on_hover_text(format!("{} — {}\n{}", p.title, lbl, p.id));
                            if resp.clicked() {
                                select_page = Some(i);
                            }
                        }
                    });
                    ui.separator();
                }
                let Some(rep) = report else {
                    widgets::hint(
                        ui,
                        "Nenhum relatório carregado. Rode um scan ou abra um item do histórico.",
                    );
                    return;
                };
                ui.horizontal(|ui| {
                    ui.label(RichText::new(&rep.target_name).strong().size(15.0));
                    ui.label(
                        RichText::new(rep.verdict.label())
                            .strong()
                            .size(17.0)
                            .color(rep.verdict.color()),
                    );
                });
                ui.label(RichText::new(&rep.verdict_reason).color(TEXT).size(13.0));
                ui.horizontal_wrapped(|ui| {
                    widgets::badge(
                        ui,
                        &format!("{} arquivos", rep.inventory.total_files),
                        MUTED,
                    );
                    widgets::badge(
                        ui,
                        &format!("{} hashes", rep.inventory.hashed_files),
                        ACCENT,
                    );
                    let vt_coverage = if !rep.vt_enabled {
                        ("VirusTotal desativado".to_string(), MUTED)
                    } else if !rep.vt_key_present {
                        ("VirusTotal sem chave".to_string(), WARN)
                    } else {
                        (
                            format!("VirusTotal: {}/{}", rep.vt_checked, rep.vt_queue),
                            if rep.vt_checked >= rep.vt_queue && rep.vt_pending_quota == 0 {
                                OK
                            } else {
                                WARN
                            },
                        )
                    };
                    widgets::badge(ui, &vt_coverage.0, vt_coverage.1);
                    if let Some(defender) = &rep.defender {
                        widgets::badge(
                            ui,
                            if defender.ran {
                                "Defender executado"
                            } else {
                                "Defender não executado"
                            },
                            if defender.ran { OK } else { MUTED },
                        );
                    }
                    widgets::badge(
                        ui,
                        format!("{} achados", rep.findings.len()).as_str(),
                        if rep.findings.is_empty() { OK } else { WARN },
                    );
                });
                if rep.verdict == Verdict::Inconclusivo {
                    widgets::hint(
                        ui,
                        "Veredito inconclusivo: faltou cobertura (sem chave do VirusTotal, Defender não executado \
                         ou consultas pendentes por cota). O veredito não significa \"limpo\".",
                    );
                }
                for n in &rep.notes {
                    widgets::hint(ui, n);
                }
                ui.add_space(6.0);

                egui::CollapsingHeader::new("Detalhes do scan")
                    .id_salt(("scan-metadata", &rep.id))
                    .default_open(false)
                    .show(ui, |ui| {
                        widgets::kv(ui, "ID:", &rep.id);
                        widgets::kv(ui, "Alvo:", &rep.target_path);
                        widgets::kv(ui, "Tipo:", &rep.kind);
                        widgets::kv(ui, "Início:", &rep.started_at);
                        widgets::kv(ui, "Fim:", &rep.finished_at);
                        widgets::kv(
                            ui,
                            "Duração:",
                            &format!("{:.1} s", rep.duration_ms as f64 / 1000.0),
                        );
                        ui.label(RichText::new("Inventário").strong().size(13.5));
                        render_inventory(ui, &rep.inventory);
                    });

                egui::CollapsingHeader::new("VirusTotal e cobertura")
                    .id_salt(("scan-vt", &rep.id))
                    .default_open(false)
                    .show(ui, |ui| {
                        if rep.vt_key_present {
                            widgets::badge(ui, "chave configurada", OK);
                        } else {
                            widgets::badge(ui, "chave ausente", WARN);
                        }
                        widgets::kv(ui, "Consultados:", &rep.vt_checked.to_string());
                        widgets::kv(ui, "Fila do scan:", &rep.vt_queue.to_string());
                        if rep.vt_pending_quota > 0 {
                            widgets::badge(
                                ui,
                                &format!("{} consultas pendentes por cota", rep.vt_pending_quota),
                                WARN,
                            );
                        }
                        if !rep.vt_errors.is_empty() {
                            widgets::badge(
                                ui,
                                &format!("{} erro(s) do VirusTotal", rep.vt_errors.len()),
                                WARN,
                            );
                            for e in rep.vt_errors.iter().take(5) {
                                ui.label(RichText::new(format!("• {e}")).color(WARN).size(11.5));
                            }
                        }
                        render_vt_results(ui, &rep.vt_results);
                    });

                if let Some(d) = &rep.defender {
                    egui::CollapsingHeader::new("Microsoft Defender")
                        .id_salt(("scan-defender", &rep.id))
                        .default_open(false)
                        .show(ui, |ui| render_defender(ui, d));
                }

                ui.label(
                    RichText::new(format!("Achados ({})", rep.findings.len()))
                        .strong()
                        .size(13.5),
                );
                fp_click = render_findings(ui, &rep.findings, busy);
                ui.add_space(6.0);

                if let Some(dep) = &rep.dependencies {
                    egui::CollapsingHeader::new("Dependências e ativação")
                        .id_salt(("scan-dependencies", &rep.id))
                        .default_open(false)
                        .show(ui, |ui| render_dependencies(ui, dep));
                }

                if let Some(net) = &rep.network {
                    egui::CollapsingHeader::new("Rede observada durante o scan")
                        .id_salt(("scan-network", &rep.id))
                        .default_open(false)
                        .show(ui, |ui| render_network(ui, net, "games-net-grid-scan"));
                }

                egui::CollapsingHeader::new("Arquivos e ações do relatório")
                    .id_salt(("scan-report-files", &rep.id))
                    .default_open(false)
                    .show(ui, |ui| {
                        let mut has_files = false;
                        if let Some((json, md)) = &report_paths {
                            if let Some(j) = json { widgets::mono(ui, j); has_files = true; }
                            if let Some(m) = md { widgets::mono(ui, m); has_files = true; }
                        }
                        if !has_files {
                            widgets::hint(ui, "O relatório veio do histórico. Os arquivos JSON e Markdown ficam na pasta de relatórios.");
                        }
                        if let Some(err) = &persist_error {
                            widgets::badge(ui, &format!("Falha ao salvar o relatório: {err}"), ERR);
                        }
                        ui.horizontal(|ui| {
                            if ui.button("Abrir pasta de relatórios").clicked() { open_reports = true; }
                            if ui.button("Limpar resultado").clicked() { clear_result = true; }
                        });
                    });
            });
        }
        if let Some((key, title)) = fp_click {
            self.confirm = Some(ConfirmState::new(
                "Aceitar falso positivo",
                format!(
                    "O achado \"{title}\" deixa de contar no veredito deste e de futuros scans.\n\nChave: {key}\n\n\
                     Nada é removido do disco. Você pode revogar o aceite em \"Falsos positivos aceitos\"."
                ),
                "Aceitar",
                false,
            ));
            self.pending = Some(GameAction::AcceptFp {
                key,
                note: "aceito pela UI".to_string(),
            });
        }
        if open_reports {
            if let Err(e) = hydra::open_folder(&paths::reports_dir()) {
                toasts.err(format!("Não foi possível abrir a pasta de relatórios: {e}"));
            }
        }
        if let Some(i) = select_page {
            self.select_page(i);
        }
        if clear_result {
            // "Limpar resultado" fecha a pagina ativa (as outras continuam).
            let at = self.pages.index();
            if self.pages.len() > 0 {
                self.close_page(at);
            } else {
                self.report = None;
                self.report_paths = None;
                self.outcome = None;
            }
        }
    }

    fn card_network(&mut self, ui: &mut egui::Ui, busy: bool) {
        let selected = self
            .selected_key
            .as_ref()
            .and_then(|k| self.library.iter().find(|g| &g.key == k))
            .cloned();
        let install_dir = selected.as_ref().and_then(|g| g.install_dir.clone());
        let exes = selected
            .as_ref()
            .map(|g| g.exe_candidates.clone())
            .unwrap_or_default();
        let can_net = install_dir.as_ref().map(|d| d.is_dir()).unwrap_or(false);

        let mut net_launch = self.net_launch;
        let mut net_seconds = self.net_seconds.clone();
        let mut want_net: Option<(PathBuf, Option<PathBuf>, u64)> = None;
        widgets::card(ui, "Monitorar rede", |ui| {
            ui.horizontal(|ui| {
                ui.label("Segundos:");
                ui.add(egui::TextEdit::singleline(&mut net_seconds).desired_width(64.0));
                ui.label(RichText::new("(5 a 600)").color(MUTED).size(11.5));
            });
            ui.radio_value(
                &mut net_launch,
                false,
                "Anexar ao jogo que já estiver rodando",
            );
            let launch_ok = !exes.is_empty();
            ui.add_enabled(
                launch_ok,
                egui::RadioButton::new(net_launch, "Iniciar o jogo e observar"),
            );
            if !launch_ok {
                widgets::hint(
                    ui,
                    "Sem executável identificado: a opção de iniciar o jogo fica indisponível.",
                );
            }
            ui.add_space(4.0);
            widgets::hint(
                ui,
                "Leitura de conexões TCP (Get-NetTCPConnection + CIM) e DNS reverso de IPs públicos via PowerShell. \
                 Não bloqueia tráfego, não altera a rede e não executa nada — a não ser que você marque \"Iniciar o jogo\". \
                 Em \"anexar\" só é possível observar o que já estiver rodando.",
            );
            if let Some(d) = &install_dir {
                widgets::kv(ui, "Pasta monitorada:", &d.display().to_string());
            }
            ui.add_space(4.0);
            if ui
                .add_enabled(can_net && !busy, egui::Button::new("Iniciar monitoramento"))
                .clicked()
            {
                let secs = net_seconds
                    .trim()
                    .parse::<u64>()
                    .unwrap_or(60)
                    .clamp(5, 600);
                net_seconds = secs.to_string();
                let launch = if net_launch {
                    exes.first().cloned()
                } else {
                    None
                };
                if let Some(d) = install_dir.clone() {
                    want_net = Some((d, launch, secs));
                }
            }
            if !can_net {
                widgets::hint(
                    ui,
                    "Selecione um jogo instalado para habilitar o monitoramento.",
                );
            }
            if let Some(net) = &self.network {
                ui.add_space(6.0);
                ui.label(RichText::new("Último monitoramento").strong().size(13.5));
                render_network(ui, net, "games-net-grid-live");
            }
        });
        self.net_launch = net_launch;
        self.net_seconds = net_seconds;
        if let Some((dir, launch, secs)) = want_net {
            let danger = launch.is_some();
            let mut body = match &launch {
                Some(exe) => format!(
                    "Isso vai INICIAR o executável do jogo selecionado:\n\n{}\n\ne observar as conexões por {secs} s.\n\n\
                     O jogo pode executar código e abrir janelas; o PC Sentinel NÃO o encerra ao fim do monitoramento.\n\n\
                     A observação é somente leitura (Get-NetTCPConnection + CIM) e DNS reverso de IPs públicos.",
                    exe.display()
                ),
                None => format!(
                    "Vai observar por {secs} s as conexões TCP dos processos do jogo que já estiverem rodando em:\n\n{}\n\n\
                     Somente leitura (Get-NetTCPConnection + CIM) e DNS reverso de IPs públicos. Nada é executado, \
                     nada é bloqueado e a rede não é alterada. Se o jogo não estiver aberto, nada será observado.",
                    dir.display()
                ),
            };
            if launch.is_some() {
                body.push_str("\n\nO jogo será aberto pelo shell do usuário, SEM privilégios de administrador (o PC Sentinel não repassa a elevação ao jogo).");
            }
            self.confirm = Some(ConfirmState::new("Monitorar rede", body, "Iniciar", danger));
            self.pending = Some(GameAction::Network {
                dir,
                launch,
                seconds: secs,
            });
        }
    }

    fn card_history(&mut self, ui: &mut egui::Ui, busy: bool) {
        let mut view_id: Option<String> = None;
        {
            let history = &self.history;
            widgets::card(ui, "Histórico de scans", |ui| {
                if history.is_empty() {
                    widgets::hint(ui, "Nenhum scan registrado ainda.");
                    return;
                }
                egui::Grid::new("games-history-grid")
                    .num_columns(5)
                    .spacing([12.0, 4.0])
                    .striped(true)
                    .show(ui, |ui| {
                        ui.strong("Data");
                        ui.strong("Alvo");
                        ui.strong("Veredito");
                        ui.strong("Resumo");
                        ui.strong("");
                        ui.end_row();
                        for row in history.iter() {
                            ui.label(RichText::new(&row.started_at).size(11.5));
                            ui.label(RichText::new(&row.target_name).size(12.0));
                            let (label, color) = verdict_text_color(&row.verdict);
                            ui.label(RichText::new(label).color(color).strong().size(12.0));
                            ui.label(RichText::new(truncate(&row.summary, 70)).size(11.5));
                            if ui.add_enabled(!busy, egui::Button::new("Ver")).clicked() {
                                view_id = Some(row.id.clone());
                            }
                            ui.end_row();
                        }
                    });
            });
        }
        if let Some(id) = view_id {
            self.start_report_load(id);
        }
    }

    fn card_accepted(&mut self, ui: &mut egui::Ui, toasts: &mut Toasts) {
        let mut remove_key: Option<String> = None;
        {
            let accepted = &self.accepted;
            widgets::card(ui, "Falsos positivos aceitos", |ui| {
                if accepted.is_empty() {
                    widgets::hint(
                        ui,
                        "Nenhum falso positivo aceito. Ao aceitar um achado, ele deixa de contar no veredito.",
                    );
                    return;
                }
                for (key, note, created) in accepted.iter() {
                    ui.horizontal(|ui| {
                        widgets::mono(ui, &truncate(key, 70));
                        ui.label(RichText::new(note).color(MUTED).size(11.5));
                        ui.label(RichText::new(created).color(MUTED).size(11.0));
                        if ui.button("Remover").clicked() {
                            remove_key = Some(key.clone());
                        }
                    });
                }
            });
        }
        if let Some(key) = remove_key {
            let db = paths::state_db_path();
            match scanners::remove_accepted_fp(&db, &key) {
                Ok(()) => {
                    self.accepted = scanners::list_accepted_fps(&db);
                    self.recompute_current();
                    toasts.ok("Falso positivo removido: o achado volta a contar no veredito");
                }
                Err(e) => toasts.err(format!("Falha ao remover o falso positivo: {e}")),
            }
        }
    }

    // ----------------------------------------------------------------- acoes

    fn run_action(&mut self, action: GameAction, cfg: &Config) {
        match action {
            GameAction::Scan { title, root, opts } => self.start_scan(cfg, title, root, opts),
            GameAction::Network {
                dir,
                launch,
                seconds,
            } => self.start_network(dir, launch, seconds),
            GameAction::AcceptFp { key, note } => self.start_accept_fp(key, note),
            GameAction::DeleteRestos {
                paths,
                whitelist,
                label,
            } => self.start_delete_restos(paths, whitelist, label),
            GameAction::Uninstall { game } => self.start_uninstall(cfg, game),
            GameAction::QuarantineDangerous {
                files,
                roots,
                label,
            } => self.start_quarantine(files, roots, label),
            GameAction::UninstallWithDangerous {
                game,
                extras,
                roots,
            } => self.start_uninstall_dangerous(cfg, game, extras, roots),
        }
    }

    /// Move os arquivos perigosos para a quarentena (em thread: mexe no disco).
    fn start_quarantine(&mut self, files: Vec<DangerousFile>, roots: Vec<PathBuf>, label: String) {
        if self.task.is_some() {
            return;
        }
        self.task = Some(TaskSlot::spawn(
            "Remover arquivos perigosos",
            move |tctx, _p| {
                tctx.log(format!(
                    "Movendo arquivos perigosos de \"{label}\" para a quarentena…"
                ));
                let qroot = dangerous::quarantine_root();
                let rep = dangerous::quarantine_files(&files, &roots, &qroot)?;
                for d in rep.moved.iter() {
                    tctx.log(format!("Removido (quarentena): {}", d.display()));
                }
                for (p, m) in rep.failed.iter() {
                    tctx.log(format!("Falhou: {} — {m}", p.display()));
                }
                Ok(GameTask::Quarantine(rep))
            },
        ));
    }

    /// Desinstala o jogo E move para a quarentena os arquivos perigosos de fora.
    fn start_uninstall_dangerous(
        &mut self,
        cfg: &Config,
        game: HydraGame,
        extras: Vec<DangerousFile>,
        roots: Vec<PathBuf>,
    ) {
        if self.task.is_some() {
            return;
        }
        let Some(h) = self.hydras.first().cloned() else {
            return;
        };
        let extra = cfg.get_string_list("hydra_games_dirs");
        let title = game.title.clone();
        self.task = Some(TaskSlot::spawn(
            "Remover jogo + arquivos perigosos",
            move |tctx, _p| {
                tctx.log(format!(
                    "Movendo {} arquivo(s) perigoso(s) para a quarentena…",
                    extras.len()
                ));
                let qroot = dangerous::quarantine_root();
                let rep = dangerous::quarantine_files(&extras, &roots, &qroot)?;
                tctx.log(format!(
                    "Quarentena: {} movido(s), {} falha(s)",
                    rep.moved.len(),
                    rep.failed.len()
                ));
                tctx.log(format!("Desinstalando {title}…"));
                let un = hydra_cleanup::uninstall_game(&h, &extra, &game)
                    .map_err(|e| format!("Falha ao desinstalar: {e}"))?;
                for n in un.notes.iter() {
                    tctx.log(n);
                }
                Ok(GameTask::Uninstall(un))
            },
        ));
    }

    fn start_load(&mut self, cfg: &Config) {
        if self.task.is_some() {
            return;
        }
        let cfg2 = cfg.clone();
        self.task = Some(TaskSlot::spawn(
            "Carregar biblioteca do Hydra",
            move |tctx, _p| {
                tctx.log("Procurando o Hydra Launcher…");
                // Detecta **todos** os flavors (Neo, Electron e portatil).
                let hydras = hydra::detect_all(Some(&cfg2));
                let library = if hydras.is_empty() {
                    tctx.log("Hydra Launcher não encontrado neste PC.");
                    Vec::new()
                } else {
                    for h in hydras.iter() {
                        tctx.log(format!(
                            "Hydra {} {} em {}",
                            h.flavor.label(),
                            h.version,
                            h.root.display()
                        ));
                    }
                    let lib = hydra::read_library_all(&hydras, &cfg2);
                    tctx.log(format!("{} jogo(s) na biblioteca", lib.len()));
                    lib
                };
                let cleanup = match hydras.first() {
                    Some(h) => {
                        tctx.log("Analisando restos do Hydra (somente leitura)…");
                        let extra = cfg2.get_string_list("hydra_games_dirs");
                        let rep = hydra_cleanup::scan_cleanup(h, &library, &extra);
                        tctx.log(format!(
                            "Restos: {} item(ns) — {} em restos, {} em caches",
                            rep.items.len(),
                            scanners::fmt_bytes(rep.total_leftover_bytes),
                            scanners::fmt_bytes(rep.total_cache_bytes),
                        ));
                        Some(rep)
                    }
                    None => None,
                };
                let db = paths::state_db_path();
                let history = scanners::list_scans(&db, 30);
                let accepted = scanners::list_accepted_fps(&db);
                Ok(GameTask::Load {
                    hydras,
                    library,
                    history,
                    accepted,
                    cleanup,
                })
            },
        ));
    }

    /// Reaplica apenas a varredura de restos (sem reler a biblioteca).
    fn start_rescan(&mut self, cfg: &Config) {
        if self.task.is_some() {
            return;
        }
        let Some(h) = self.hydras.first().cloned() else {
            return;
        };
        let library = self.library.clone();
        let extra = cfg.get_string_list("hydra_games_dirs");
        self.task = Some(TaskSlot::spawn(
            "Analisar restos do Hydra",
            move |tctx, _p| {
                tctx.log("Analisando restos do Hydra (somente leitura)…");
                let rep = hydra_cleanup::scan_cleanup(&h, &library, &extra);
                Ok(GameTask::Rescan(rep))
            },
        ));
    }

    /// Remove os restos confirmados (em thread: mexe no disco).
    fn start_delete_restos(
        &mut self,
        paths: Vec<PathBuf>,
        whitelist: CleanupWhitelist,
        label: String,
    ) {
        if self.task.is_some() {
            return;
        }
        self.task = Some(TaskSlot::spawn(
            "Apagar restos do Hydra",
            move |tctx, _p| {
                tctx.log(format!("Apagando {label}…"));
                let rep = hydra_cleanup::delete_items_with(&whitelist, &paths);
                for d in rep.details.iter() {
                    tctx.log(d);
                }
                Ok(GameTask::DeleteRestos(rep))
            },
        ));
    }

    /// Desinstala o jogo confirmado (em thread: mexe no disco).
    fn start_uninstall(&mut self, cfg: &Config, game: HydraGame) {
        if self.task.is_some() {
            return;
        }
        let Some(h) = self.hydras.first().cloned() else {
            return;
        };
        let extra = cfg.get_string_list("hydra_games_dirs");
        self.task = Some(TaskSlot::spawn(
            "Desinstalar jogo do Hydra",
            move |tctx, _p| {
                tctx.log(format!("Desinstalando {}…", game.title));
                let rep = hydra_cleanup::uninstall_game(&h, &extra, &game)
                    .map_err(|e| format!("Falha ao desinstalar: {e}"))?;
                for n in rep.notes.iter() {
                    tctx.log(n);
                }
                Ok(GameTask::Uninstall(rep))
            },
        ));
    }

    fn start_scan(&mut self, cfg: &Config, title: String, root: PathBuf, opts: GameScanOptions) {
        // Varios scans podem rodar ao mesmo tempo (limite explicito).
        if self.scans.len() >= MAX_CONCURRENT_SCANS {
            return;
        }
        // O resultado anterior NAO fica na tela como se fosse deste scan:
        // as paginas antigas continuam acessaveis nas abas de resultado.
        self.outcome = None;
        self.report = None;
        self.report_paths = None;
        let cfg2 = cfg.clone();
        self.next_scan_id += 1;
        let id = self.next_scan_id;
        // Rotulo descritivo: o painel mostra o jogo que esta sendo verificado.
        let label = format!("Verificando {title}");
        let title_task = title.clone();
        let root_task = root.clone();
        let slot = TaskSlot::spawn(label, move |tctx, p| {
            tctx.log(format!("Iniciando scan de {title_task}…"));
            let mut log = |l: &str| tctx.log(l);
            // O texto dinamico do painel vem daqui (etapa atual + contadores reais).
            let mut prog =
                |d: usize, t: usize, txt: &str| widgets::set_progress(&p, d, t, txt.to_string());
            let out = scanners::run_game_scan(
                &cfg2,
                &title_task,
                &root_task,
                &opts,
                Some(&tctx),
                &mut prog,
                &mut log,
            )?;
            Ok(GameTask::Scan(out))
        });
        self.scans.push(ScanSlot {
            id,
            title: title.clone(),
            root,
            slot,
            logs: LogView::default(),
        });
    }

    /// Coleta o resultado de cada scan em andamento (e aplica o que terminou).
    fn poll_scans(&mut self, toasts: &mut Toasts) {
        let mut finished: Vec<(u64, Result<GameTask, String>, bool)> = Vec::new();
        for s in self.scans.iter_mut() {
            s.logs.extend(s.slot.drain_logs());
            if let Some(r) = s.slot.poll() {
                let cancelled = s.slot.ctx.cancelled();
                finished.push((s.id, r, cancelled));
            }
        }
        for (id, res, cancelled) in finished {
            // Remove o scan da lista (o log dele vai para o registro geral).
            let Some(pos) = self.scans.iter().position(|s| s.id == id) else {
                continue;
            };
            let scan = self.scans.remove(pos);
            self.logs.extend(scan.logs.lines.iter().cloned());
            crate::core::sound::play_completion(res.is_err());
            match res {
                Ok(GameTask::Scan(outcome)) => {
                    let verdict = outcome.report.verdict;
                    let findings = outcome.report.findings.len();
                    let persist_error = outcome.persist_error.clone();
                    // Nova pagina de resultado (uma por verificacao concluida).
                    self.push_page(outcome);
                    let db = paths::state_db_path();
                    self.history = scanners::list_scans(&db, 30);
                    self.accepted = scanners::list_accepted_fps(&db);
                    if let Some(e) = persist_error {
                        toasts.err(format!("Relatório não persistido em disco: {e}"));
                    }
                    toasts.ok(format!(
                        "Scan de \"{}\" concluído: {} ({findings} achado(s))",
                        scan.title,
                        verdict.label()
                    ));
                }
                Err(e) => {
                    if cancelled || is_cancel_message(&e) {
                        toasts.ok(format!(
                            "Scan de \"{}\" cancelado — nada foi salvo nem alterado.",
                            scan.title
                        ));
                    } else {
                        toasts.err(format!("Falha no scan de \"{}\": {e}", scan.title));
                    }
                }
                Ok(_) => {
                    toasts.err("O scan devolveu um resultado inesperado.");
                }
            }
        }
    }

    fn start_network(&mut self, dir: PathBuf, launch: Option<PathBuf>, seconds: u64) {
        if self.task.is_some() {
            return;
        }
        self.task = Some(TaskSlot::spawn("Monitorar rede", move |tctx, _p| {
            let mode = match launch {
                Some(exe) => NetworkMode::Launch(exe),
                None => NetworkMode::Attach,
            };
            let mut prog = |m: &str| tctx.log(m);
            let rep = game_deps::monitor_network(&dir, &mode, seconds, Some(&tctx), &mut prog)?;
            Ok(GameTask::Network(rep))
        }));
    }

    fn start_accept_fp(&mut self, key: String, note: String) {
        if self.task.is_some() {
            return;
        }
        self.task = Some(TaskSlot::spawn(
            "Aceitar falso positivo",
            move |tctx, _p| {
                tctx.log(format!("Aceitando falso positivo: {key}"));
                scanners::accept_fp(&paths::state_db_path(), &key, &note)?;
                Ok(GameTask::Msg(
                    "Falso positivo aceito: o achado não conta mais no veredito".to_string(),
                ))
            },
        ));
    }

    fn start_report_load(&mut self, id: String) {
        if self.task.is_some() {
            return;
        }
        self.task = Some(TaskSlot::spawn(
            "Abrir relatório do histórico",
            move |tctx, _p| {
                tctx.log(format!("Carregando relatório {id}…"));
                let Some(json) = scanners::get_scan_report(&paths::state_db_path(), &id) else {
                    return Ok(GameTask::Report(None));
                };
                let rep: ScanReport = serde_json::from_str(&json)
                    .map_err(|e| format!("Relatório inválido no banco: {e}"))?;
                Ok(GameTask::Report(Some(rep)))
            },
        ));
    }

    fn apply_task_result(
        &mut self,
        res: Result<GameTask, String>,
        was_cancelled: bool,
        toasts: &mut Toasts,
        cfg: &Config,
    ) {
        match res {
            Ok(GameTask::Load {
                hydras,
                library,
                history,
                accepted,
                cleanup,
            }) => {
                self.hydras = hydras;
                self.library = library;
                self.history = history;
                self.accepted = accepted;
                self.cleanup = cleanup;
                self.cleanup_sel.clear();
                self.cleanup_out_sel.clear();
                self.loaded = true;
                self.last_fingerprint = Self::data_fingerprint();
                let still_valid = self
                    .selected_key
                    .as_ref()
                    .map(|k| self.library.iter().any(|g| &g.key == k))
                    .unwrap_or(false);
                if !still_valid {
                    let first_installed = self
                        .library
                        .iter()
                        .find(|g| g.installed)
                        .map(|g| g.key.clone())
                        .or_else(|| self.library.first().map(|g| g.key.clone()));
                    self.selected_key = first_installed;
                }
                toasts.ok(format!(
                    "Biblioteca carregada: {} jogo(s)",
                    self.library.len()
                ));
            }
            Ok(GameTask::Scan(outcome)) => {
                let verdict = outcome.report.verdict;
                let findings = outcome.report.findings.len();
                self.report_paths = Some((outcome.json_path.clone(), outcome.md_path.clone()));
                let persist_error = outcome.persist_error.clone();
                self.report = Some(outcome.report.clone());
                self.outcome = Some(outcome);
                let db = paths::state_db_path();
                self.history = scanners::list_scans(&db, 30);
                self.accepted = scanners::list_accepted_fps(&db);
                if let Some(e) = persist_error {
                    toasts.err(format!("Relatório não persistido em disco: {e}"));
                }
                toasts.ok(format!(
                    "Scan concluído: {} ({findings} achado(s))",
                    verdict.label()
                ));
            }
            Ok(GameTask::Network(rep)) => {
                let suspicious = rep.suspicious_count;
                let events = rep.events.len();
                self.network = Some(rep);
                if was_cancelled {
                    toasts.ok(format!(
                        "Monitoramento cancelado — {events} conexão(ões) observada(s) até o cancelamento. Nada foi bloqueado."
                    ));
                } else if suspicious > 0 {
                    toasts.err(format!(
                        "Monitoramento concluído: {events} conexão(ões), {suspicious} suspeita(s)"
                    ));
                } else {
                    toasts.ok(format!(
                        "Monitoramento concluído: {events} conexão(ões), nenhuma suspeita"
                    ));
                }
            }
            Ok(GameTask::Report(Some(rep))) => {
                let verdict = rep.verdict;
                // Abre (ou seleciona) a pagina correspondente — sem duplicar.
                self.push_page(GameScanOutcome {
                    report: rep,
                    json_path: None,
                    md_path: None,
                    persist_error: None,
                });
                toasts.ok(format!(
                    "Relatório aberto do histórico: {}",
                    verdict.label()
                ));
            }
            Ok(GameTask::Report(None)) => {
                toasts.err("Relatório não encontrado no banco de scans");
            }
            Ok(GameTask::Msg(m)) => {
                let db = paths::state_db_path();
                self.accepted = scanners::list_accepted_fps(&db);
                self.recompute_current();
                toasts.ok(m);
            }
            Ok(GameTask::Rescan(rep)) => {
                let n = rep.items.len();
                self.cleanup_sel.clear();
                self.cleanup_out_sel.clear();
                self.cleanup = Some(rep);
                toasts.ok(format!("Restos reanalisados: {n} item(ns) encontrado(s)"));
            }
            Ok(GameTask::DeleteRestos(rep)) => {
                self.last_cleanup_result = Some(rep.clone());
                self.cleanup_sel.clear();
                self.cleanup_out_sel.clear();
                if rep.failed > 0 {
                    toasts.err(format!(
                        "Restos: {} removido(s), {} falha(s) — {} liberados",
                        rep.removed,
                        rep.failed,
                        scanners::fmt_bytes(rep.freed_bytes)
                    ));
                } else {
                    toasts.ok(format!(
                        "Restos: {} item(ns) removido(s) — {} liberados",
                        rep.removed,
                        scanners::fmt_bytes(rep.freed_bytes)
                    ));
                }
                self.reload_after_cleanup(cfg);
            }
            Ok(GameTask::Uninstall(rep)) => {
                toasts.ok(format!(
                    "Jogo desinstalado: {} liberados (saves em AppData/Documents foram preservados)",
                    scanners::fmt_bytes(rep.freed_bytes)
                ));
                for p in rep.preserved.iter() {
                    toasts.ok(format!("Preservado: {}", p.display()));
                }
                self.reload_after_cleanup(cfg);
            }
            Ok(GameTask::Quarantine(rep)) => {
                if rep.failed.is_empty() {
                    toasts.ok(format!(
                        "Arquivos perigosos removidos (quarentena): {}",
                        rep.summary()
                    ));
                } else {
                    toasts.err(format!("Arquivos perigosos: {}", rep.summary()));
                }
                toasts.ok(format!(
                    "Quarentena: {} (os arquivos podem ser restaurados pelo manifesto)",
                    rep.quarantine_dir.display()
                ));
                self.reload_after_cleanup(cfg);
            }
            Err(e) => {
                // Cancelamento nao e falha: mostra aviso amigavel, sem alarme.
                if was_cancelled || is_cancel_message(&e) {
                    toasts.ok(CANCELLED_TOAST);
                } else {
                    toasts.err(format!("Falha: {e}"));
                }
            }
        }
    }

    /// Recarrega a biblioteca e a varredura de restos (apos apagar/desinstalar).
    fn reload_after_cleanup(&mut self, cfg: &Config) {
        self.start_load(cfg);
    }

    /// Reaplica os falsos positivos aceitos e recalcula o veredito do relatório em exibicao.
    fn recompute_current(&mut self) {
        let Some(rep) = self.report.clone() else {
            return;
        };
        let keys: HashSet<String> = self
            .accepted
            .iter()
            .map(|(k, _, _)| k.to_lowercase())
            .collect();
        let mut r = rep;
        r.findings = scanners::apply_accepted(&r.findings, &keys);
        let (v, reason) = scanners::recompute_verdict(&r);
        r.verdict = v;
        r.verdict_reason = reason;
        self.report = Some(r);
        // A pagina exibida tambem passa a refletir o novo veredito.
        if let Some(atual) = self.report.clone() {
            if let Some(page) = self.pages.current_mut() {
                page.verdict = atual.verdict.label().to_string();
                page.payload.report = atual;
            }
        }
    }
}

// --------------------------------------------------------------- renderizacao

fn render_inventory(ui: &mut egui::Ui, inv: &InventorySummary) {
    let rows: Vec<(&str, String)> = vec![
        ("Arquivos", inv.total_files.to_string()),
        ("Tamanho total", scanners::fmt_bytes(inv.total_bytes)),
        ("Com hash", inv.hashed_files.to_string()),
        ("Pulados por tamanho", inv.skipped_large.to_string()),
        ("Executáveis (PE)", inv.pe_files.to_string()),
        ("Arquivos de risco", inv.risk_files.to_string()),
        ("Fila do VirusTotal", inv.vt_queue_files.to_string()),
        ("Scripts", inv.scripts.to_string()),
        ("Compactados", inv.archives.to_string()),
        ("Assinatura válida", inv.signed_valid.to_string()),
        ("Assinatura inválida", inv.signed_invalid.to_string()),
        ("Sem assinatura", inv.unsigned.to_string()),
    ];
    egui::Grid::new("games-inventory-grid")
        .num_columns(4)
        .spacing([14.0, 3.0])
        .show(ui, |ui| {
            for chunk in rows.chunks(2) {
                for (k, v) in chunk {
                    ui.label(RichText::new(*k).color(MUTED).size(11.5));
                    ui.label(RichText::new(v.clone()).size(12.5));
                }
                if chunk.len() == 1 {
                    ui.label(RichText::new("").size(11.5));
                    ui.label(RichText::new("").size(12.5));
                }
                ui.end_row();
            }
        });
}

fn render_vt_results(ui: &mut egui::Ui, results: &[VTResult]) {
    if results.is_empty() {
        widgets::hint(ui, "Nenhuma consulta ao VirusTotal neste relatório.");
        return;
    }
    egui::ScrollArea::vertical()
        .max_height(160.0)
        .auto_shrink([false, false])
        .show(ui, |ui| {
            egui::Grid::new("games-vt-grid")
                .num_columns(6)
                .spacing([12.0, 3.0])
                .striped(true)
                .show(ui, |ui| {
                    ui.strong("SHA-256");
                    ui.strong("Status");
                    ui.strong("Mal.");
                    ui.strong("Sus.");
                    ui.strong("Engines");
                    ui.strong("Origem");
                    ui.end_row();
                    for r in results.iter().take(30) {
                        ui.label(RichText::new(truncate(&r.id, 12)).monospace().size(11.0));
                        let (label, color) = vt_status_badge(&r.status);
                        widgets::badge(ui, label, color);
                        ui.label(RichText::new(r.malicious.to_string()).size(11.5));
                        ui.label(RichText::new(r.suspicious.to_string()).size(11.5));
                        ui.label(
                            RichText::new(format!("{}/{}", r.undetected, r.engines)).size(11.5),
                        );
                        ui.label(
                            RichText::new(if r.from_cache { "cache" } else { "api" }).size(11.0),
                        );
                        ui.end_row();
                    }
                });
        });
}

fn render_defender(ui: &mut egui::Ui, d: &DefenderSummary) {
    if !d.ran {
        widgets::hint(ui, "O Microsoft Defender não foi executado neste scan.");
        return;
    }
    if d.detect_only {
        widgets::badge(ui, "somente detectar (-DisableRemediation)", OK);
    } else {
        widgets::badge(ui, "executado com possível remedição", WARN);
    }
    widgets::kv(ui, "Código de saída:", &d.exit_code.to_string());
    widgets::kv(ui, "Cancelado:", if d.canceled { "sim" } else { "não" });
    if d.detections.is_empty() {
        widgets::hint(ui, "Nenhuma detecção.");
    } else {
        for det in &d.detections {
            ui.label(RichText::new(format!("• {det}")).color(ERR).size(12.0));
        }
    }
    for n in &d.notes {
        widgets::hint(ui, n);
    }
}

fn render_findings(
    ui: &mut egui::Ui,
    findings: &[Finding],
    busy: bool,
) -> Option<(String, String)> {
    if findings.is_empty() {
        widgets::hint(ui, "Nenhum achado registrado.");
        return None;
    }
    let mut accepted: Option<(String, String)> = None;
    let mut sorted: Vec<&Finding> = findings.iter().collect();
    sorted.sort_by(|a, b| b.severity.cmp(&a.severity));
    for f in sorted {
        let (sev_label, sev_color) = severity_badge(&f.severity);
        egui::Frame::new()
            .fill(Color32::from_rgb(23, 29, 37))
            .stroke(egui::Stroke::new(1.0_f32, widgets::BORDER))
            .corner_radius(egui::CornerRadius::same(8))
            .inner_margin(egui::Margin::same(8))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    widgets::badge(ui, sev_label, sev_color);
                    ui.label(RichText::new(&f.title).strong().size(13.0));
                    if f.accepted {
                        widgets::badge(ui, "FP aceito", MUTED);
                    }
                });
                ui.label(
                    RichText::new(format!("Categoria: {} | Regra: {}", f.category, f.rule))
                        .color(MUTED)
                        .size(11.5),
                );
                if !f.detail.is_empty() {
                    ui.add(egui::Label::new(RichText::new(&f.detail).size(12.0)).wrap());
                }
                if let Some(p) = &f.path {
                    ui.label(
                        RichText::new(truncate(p, 130))
                            .monospace()
                            .size(11.0)
                            .color(Color32::from_rgb(170, 185, 200)),
                    );
                }
                if let Some(h) = &f.hash {
                    ui.label(
                        RichText::new(truncate(h, 80))
                            .monospace()
                            .size(11.0)
                            .color(Color32::from_rgb(170, 185, 200)),
                    );
                }
                if !f.accepted {
                    match fp_key(f) {
                        Some(key) => {
                            if ui
                                .add_enabled(!busy, egui::Button::new("Aceitar como falso positivo"))
                                .clicked()
                            {
                                accepted = Some((key, f.title.clone()));
                            }
                        }
                        None => {
                            widgets::hint(ui, "Achado sem hash e sem caminho: não é possível aceitá-lo automaticamente.");
                        }
                    }
                }
            });
        ui.add_space(4.0);
    }
    accepted
}

fn render_dependencies(ui: &mut egui::Ui, dep: &DependencyReport) {
    widgets::kv(ui, "PEs analisados:", &dep.scanned_pe.to_string());
    widgets::kv(ui, "Erros de parse:", &dep.parse_errors.to_string());
    widgets::kv(
        ui,
        "Scripts/ativadores lidos:",
        &dep.script_files_scanned.to_string(),
    );
    widgets::kv(
        ui,
        "Imports:",
        &format!(
            "{} de sistema, {} locais, {} ausentes ({} no total)",
            dep.imports_summary.system,
            dep.imports_summary.local,
            dep.imports_summary.absent,
            dep.imports_summary.imports_total
        ),
    );
    if dep.imports_summary.absent > 0 {
        widgets::badge(
            ui,
            &format!("{} import(s) ausente(s)", dep.imports_summary.absent),
            WARN,
        );
    }
    if !dep.installers.is_empty() {
        ui.label(RichText::new(format!("Instaladores ({}):", dep.installers.len())).size(12.0));
        for i in dep.installers.iter().take(10) {
            widgets::mono(ui, i);
        }
    }
    if !dep.activators.is_empty() {
        ui.horizontal(|ui| {
            ui.label(
                RichText::new(format!("Ativadores/cracks ({}):", dep.activators.len())).size(12.0),
            );
            widgets::badge(ui, "revisar manualmente", WARN);
        });
        for a in dep.activators.iter().take(10) {
            widgets::mono(ui, a);
        }
    }
    if !dep.indicators.urls.is_empty() {
        ui.label(
            RichText::new(format!("URLs encontradas ({}):", dep.indicators.urls.len())).size(12.0),
        );
        for u in dep.indicators.urls.iter().take(20) {
            widgets::mono(ui, u);
        }
    }
    if !dep.indicators.ips.is_empty() {
        ui.label(
            RichText::new(format!("IPs encontrados ({}):", dep.indicators.ips.len())).size(12.0),
        );
        for ip in dep.indicators.ips.iter().take(20) {
            widgets::mono(ui, ip);
        }
    }
    if !dep.executables.is_empty() {
        ui.label(RichText::new("Imports por executável:").strong().size(12.5));
        egui::ScrollArea::vertical()
            .max_height(200.0)
            .auto_shrink([false, false])
            .show(ui, |ui| {
                for exe in dep.executables.iter().take(20) {
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(truncate(&exe.rel_path, 90))
                                .monospace()
                                .size(11.5),
                        );
                        widgets::badge(ui, &exe.arch, MUTED);
                    });
                    if let Some(err) = &exe.error {
                        ui.label(
                            RichText::new(format!("Erro de leitura: {err}"))
                                .color(ERR)
                                .size(11.5),
                        );
                    }
                    let absent: Vec<&str> = exe
                        .imports
                        .iter()
                        .filter(|i| i.kind == "ausente")
                        .map(|i| i.name.as_str())
                        .collect();
                    let local: Vec<&str> = exe
                        .imports
                        .iter()
                        .filter(|i| i.kind == "local")
                        .map(|i| i.name.as_str())
                        .collect();
                    let system = exe.imports.iter().filter(|i| i.kind == "sistema").count();
                    if !absent.is_empty() {
                        ui.horizontal(|ui| {
                            widgets::badge(ui, &format!("{} ausente(s)", absent.len()), ERR);
                            ui.label(
                                RichText::new(truncate(&absent.join(", "), 110))
                                    .color(WARN)
                                    .size(11.0),
                            );
                        });
                    }
                    if !local.is_empty() {
                        ui.horizontal(|ui| {
                            widgets::badge(ui, &format!("{} local(is)", local.len()), ACCENT);
                            ui.label(
                                RichText::new(truncate(&local.join(", "), 110))
                                    .color(MUTED)
                                    .size(11.0),
                            );
                        });
                    }
                    ui.label(
                        RichText::new(format!("{system} import(s) de sistema"))
                            .color(MUTED)
                            .size(11.0),
                    );
                }
            });
    }
    for n in &dep.notes {
        widgets::hint(ui, n);
    }
}

fn render_network(ui: &mut egui::Ui, rep: &NetworkReport, grid_id: &'static str) {
    widgets::kv(ui, "Alvo:", &rep.target_path);
    widgets::kv(ui, "Modo:", &rep.mode);
    widgets::kv(ui, "Início:", &rep.started_at);
    widgets::kv(ui, "Duração:", &format!("{} s", rep.duration_secs));
    if rep.suspicious_count > 0 {
        widgets::badge(
            ui,
            &format!("{} conexão(ões) suspeita(s)", rep.suspicious_count),
            ERR,
        );
    } else {
        widgets::badge(ui, "nenhuma conexão marcada como suspeita", OK);
    }
    if rep.events.is_empty() {
        widgets::hint(ui, "Nenhuma conexão observada.");
    } else {
        egui::ScrollArea::vertical()
            .max_height(220.0)
            .auto_shrink([false, false])
            .show(ui, |ui| {
                egui::Grid::new(grid_id)
                    .num_columns(7)
                    .spacing([12.0, 3.0])
                    .striped(true)
                    .show(ui, |ui| {
                        ui.strong("Processo");
                        ui.strong("PID");
                        ui.strong("Destino");
                        ui.strong("Estado");
                        ui.strong("Host");
                        ui.strong("Situação");
                        ui.strong("Motivo");
                        ui.end_row();
                        for e in &rep.events {
                            ui.label(RichText::new(&e.process).size(12.0));
                            ui.label(RichText::new(e.pid.to_string()).size(11.5));
                            ui.label(
                                RichText::new(format!("{}:{}", e.remote_ip, e.remote_port))
                                    .monospace()
                                    .size(11.0),
                            );
                            ui.label(RichText::new(&e.state).size(11.5));
                            ui.label(
                                RichText::new(
                                    e.hostname.clone().unwrap_or_else(|| "—".to_string()),
                                )
                                .size(11.5),
                            );
                            if e.suspicious {
                                widgets::badge(ui, "suspeito", ERR);
                            } else {
                                ui.label(RichText::new("—").color(MUTED).size(11.5));
                            }
                            if e.suspicious {
                                ui.label(
                                    RichText::new(truncate(&e.reasons.join("; "), 110))
                                        .color(ERR)
                                        .size(11.0),
                                );
                            } else {
                                ui.label(RichText::new("—").color(MUTED).size(11.5));
                            }
                            ui.end_row();
                        }
                    });
            });
    }
    for n in &rep.notes {
        widgets::hint(ui, n);
    }
}

// ------------------------------------------------------------------- helpers

/// Corta um texto longo (mantem o original no tooltip).
fn ellipsis_txt(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_string();
    }
    let mut out: String = text.chars().take(max.saturating_sub(1)).collect();
    out.push('…');
    out
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    let head: String = s.chars().take(max).collect();
    format!("{head}…")
}

fn severity_badge(sev: &Severity) -> (&'static str, Color32) {
    let label = match sev {
        Severity::Info => "Informativo",
        Severity::Low => "Baixo",
        Severity::Medium => "Médio",
        Severity::High => "Alto",
        Severity::Critical => "Crítico",
    };
    (label, sev.color())
}

fn vt_status_badge(status: &str) -> (&'static str, Color32) {
    match status {
        "limpo" => ("limpo", OK),
        "suspeito" => ("suspeito", WARN),
        "malicioso" => ("malicioso", ERR),
        "nao_encontrado" => ("não encontrado", MUTED),
        "enviado" => ("enviado", MUTED),
        _ => ("desconhecido", MUTED),
    }
}

fn verdict_text_color(v: &str) -> (&'static str, Color32) {
    let low = v.to_lowercase();
    if low.contains("amea") {
        ("Ameaça", ERR)
    } else if low.contains("suspe") {
        ("Suspeito", WARN)
    } else if low.contains("limpo") {
        ("Limpo", OK)
    } else {
        ("Inconclusivo", MUTED)
    }
}

/// Chave usada para aceitar um achado como falso positivo (hash > regra+caminho > caminho).
fn fp_key(f: &Finding) -> Option<String> {
    if let Some(h) = f.hash.as_deref() {
        let h = h.trim();
        if !h.is_empty() {
            return Some(h.to_lowercase());
        }
    }
    if let Some(p) = f.path.as_deref() {
        let low = p.trim().to_lowercase();
        if low.is_empty() {
            return None;
        }
        let rule = f.rule.trim();
        if rule.is_empty() {
            return Some(low);
        }
        return Some(format!("rule:{rule}:{low}"));
    }
    None
}

fn scan_confirm_body(title: &str, root: &std::path::Path, opts: &GameScanOptions) -> String {
    let mut b = String::new();
    b.push_str(&format!("O scan vai analisar \"{title}\":\n\n"));
    b.push_str(&format!("Pasta: {}\n\n", root.display()));
    b.push_str("• Inventariar os arquivos e calcular o SHA-256 de cada um.\n");
    b.push_str(
        "• Validar as assinaturas Authenticode dos executáveis/DLLs (em lote, via PowerShell).\n",
    );
    b.push_str(
        "• Rodar heurísticas locais (dupla extensão, PE disfarçado, atalhos, nomes conhecidos).\n",
    );
    if opts.run_vt {
        b.push_str("• Consultar o VirusTotal por hash — o app não envia o conteúdo do jogo; apenas o hash é consultado (se houver chave e cota).\n");
        b.push_str("  VirusTotal: SIM (consulta hashes, consome cota)\n");
    } else {
        b.push_str("• O VirusTotal ficará desativado neste scan.\n");
        b.push_str("  VirusTotal: NÃO (etapa desativada — nenhuma requisição, nenhuma cota)\n");
    }
    if opts.run_deps {
        b.push_str("• Analisar dependências PE, imports de DLLs, scripts, ativadores e indicadores (URLs/IPs).\n");
    } else {
        b.push_str("• A análise de dependências ficará desativada neste scan.\n");
    }
    if opts.run_defender {
        if opts.defender_detect_only {
            b.push_str(
                "• Executar o Microsoft Defender em modo SOMENTE DETECTAR (-DisableRemediation).\n",
            );
        } else {
            b.push_str("• Executar o Microsoft Defender SEM -DisableRemediation: o Defender poderá REMEDIAR (remover/quartarenar) arquivos do jogo.\n");
        }
    } else {
        b.push_str("• O Microsoft Defender não será executado neste scan.\n");
    }
    b.push('\n');
    b.push_str("O jogo NÃO é executado e nada é removido do disco. O scan apenas lê arquivos e consulta fontes; \
               ele pode levar vários minutos em pastas grandes e consome cota do VirusTotal.\n");
    if opts.run_defender && !opts.defender_detect_only {
        b.push_str("\nATENÇÃO: como \"somente detectar\" está desmarcado, o Defender pode agir nos arquivos do jogo.");
    }
    b
}

