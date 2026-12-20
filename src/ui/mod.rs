//! Shell egui do PC Sentinel: sidebar de navegacao, barra de status e toasts.
pub mod booster_view;
pub mod games_view;
pub mod settings_view;
pub mod tron_view;
pub mod uninstaller_view;
pub mod updates_view;
pub mod widgets;
pub mod windows_view;

use crate::core::config::Config;
use crate::core::protection::Status;
use crate::core::{paths, proc, protection as prot, protection};
use eframe::egui::{self, Color32, RichText};
use std::time::{Duration, Instant};
use widgets::{
    ConfirmAnswer, ConfirmState, Icon, Toasts, ACCENT, BG, ERR, MUTED, OK, PANEL, TEXT, TEXT_SEC,
    WARN,
};

/// Estado do pop-up flutuante de tarefas (global, entre abas).
#[derive(Clone, Copy, PartialEq, Eq, Default)]
struct TasksPopup {
    /// O pop-up esta aberto?
    open: bool,
    /// Fixado: continua visivel mesmo sem tarefas.
    pinned: bool,
    /// Recolhido (so o cabecalho).
    minimized: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Tron,
    Windows,
    Booster,
    Jogos,
    Atualizacoes,
    Config,
    Desinstalador,
}

pub struct App {
    tab: Tab,
    last_tab: Tab,
    cfg: Config,
    admin: bool,
    toasts: Toasts,
    logo: Option<egui::TextureHandle>,
    close_confirm: Option<ConfirmState>,
    allow_close: bool,
    tron: tron_view::TronView,
    windows: windows_view::WindowsView,
    booster: booster_view::BoosterView,
    games: games_view::GamesView,
    updates: updates_view::UpdatesView,
    settings: settings_view::SettingsView,
    uninstaller: uninstaller_view::UninstallerView,
    /// Estado do pop-up flutuante de tarefas.
    tasks_popup: TasksPopup,
    /// Ultima leitura do painel de protecao (cooldown de 60 s).
    protection: Vec<protection::ProtectionItem>,
    /// Ultimo estado pesado coletado (Defender/Tron/scans) em background.
    protection_heavy: Option<protection::ProtectionSnapshot>,
    /// Ultima vez que o painel foi atualizado (cooldown de 60 s).
    protection_at: Option<Instant>,
    /// Coleta do painel em background (nunca roda no thread da UI).
    protection_task: Option<widgets::TaskSlot<protection::ProtectionSnapshot>>,
    /// Ha uma coleta em andamento?
    protection_loading: bool,
    /// Quantidade de tarefas vista no ultimo frame (para abrir o pop-up sozinho).
    last_task_count: usize,
    /// Estado da tela cheia (F11 alterna; o app abre em tela cheia).
    fullscreen: bool,
}

impl App {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        widgets::install_theme(&cc.egui_ctx);
        paths::ensure_dirs();
        let logo = {
            let bytes: &[u8] = include_bytes!("../../assets/logo_64.rgba");
            if bytes.len() == 64 * 64 * 4 {
                let color = egui::ColorImage::from_rgba_unmultiplied([64, 64], bytes);
                Some(
                    cc.egui_ctx
                        .load_texture("pcs-logo", color, egui::TextureOptions::LINEAR),
                )
            } else {
                None
            }
        };
        let cfg = Config::load(None);
        let admin = proc::is_admin();
        let mut tron = tron_view::TronView::new();
        let mut windows = windows_view::WindowsView::new();
        let mut booster = booster_view::BoosterView::new();
        let mut games = games_view::GamesView::new();
        let mut updates = updates_view::UpdatesView::new();
        // Auto-carregamento: todas as views comecam a buscar seus dados em background ja na abertura.
        tron.preload(&cfg);
        windows.preload(&cfg);
        booster.preload(&cfg);
        games.preload(&cfg);
        updates.preload(&cfg);
        let mut settings = settings_view::SettingsView::new(&cfg);
        let mut uninstaller = uninstaller_view::UninstallerView::default();
        // Deteccao de caminhos (Tron/Hydra/pastas) ja na abertura, em background.
        settings.preload(&cfg);
        uninstaller.preload();
        let mut app = Self {
            tab: Tab::Tron,
            last_tab: Tab::Tron,
            cfg,
            admin,
            toasts: Toasts::default(),
            logo,
            close_confirm: None,
            allow_close: false,
            tron,
            windows,
            booster,
            games,
            updates,
            settings,
            uninstaller,
            tasks_popup: TasksPopup::default(),
            protection: Vec::new(),
            protection_heavy: None,
            protection_at: None,
            protection_task: None,
            protection_loading: false,
            last_task_count: 0,
            fullscreen: true,
        };
        // As tarefas de preload ja contam como "tarefas em andamento": o pop-up
        // nao abre sozinho na abertura do app (evita cobrir a tela).
        app.last_task_count = app.task_summaries().len();
        // Auto-elevacao (UAC) opcional; PCSENTINEL_NO_ELEVATE=1 desliga (util em testes manuais).
        if !app.admin
            && app.cfg.get_bool("auto_elevate")
            && std::env::var("PCSENTINEL_NO_ELEVATE").is_err()
        {
            if proc::elevate() {
                std::process::exit(0);
            }
        }
        // A janela abre maximizada e em primeiro plano (thread curta; nao
        // trava a UI nem impede o fechamento seguro).
        crate::core::focus::bring_to_front();
        app
    }

    /// Todas as tarefas ativas de todas as abas (resumo barato).
    fn task_summaries(&self) -> Vec<widgets::TaskSummary> {
        let mut out = Vec::new();
        out.extend(self.tron.task_summaries());
        out.extend(self.windows.task_summaries());
        out.extend(self.booster.task_summaries());
        out.extend(self.games.task_summaries());
        out.extend(self.updates.task_summaries());
        out.extend(self.settings.task_summaries());
        out.extend(self.uninstaller.task_summaries());
        out
    }

    /// Cancela a tarefa pelo id (usado pelo pop-up global).
    fn cancel_task(&mut self, id: &str) -> bool {
        let _ = self.tron.cancel_task(id);
        let _ = self.windows.cancel_task(id);
        let _ = self.booster.cancel_task(id);
        let _ = self.games.cancel_task(id);
        let _ = self.updates.cancel_task(id);
        let _ = self.settings.cancel_task(id);
        let _ = self.uninstaller.cancel_task(id);
        true
    }

    fn any_busy(&self) -> bool {
        self.tron.busy()
            || self.windows.busy()
            || self.booster.busy()
            || self.games.busy()
            || self.updates.busy()
            || self.settings.busy()
            || self.uninstaller.busy()
    }

    fn busy_views(&self) -> Vec<&'static str> {
        let mut v = Vec::new();
        if self.tron.busy() {
            v.push("Tron");
        }
        if self.windows.busy() {
            v.push("Windows");
        }
        if self.booster.busy() {
            v.push("Booster");
        }
        if self.games.busy() {
            v.push("Jogos");
        }
        if self.updates.busy() {
            v.push("Atualizações");
        }
        if self.settings.busy() {
            v.push("Configurações");
        }
        if self.uninstaller.busy() {
            v.push("Desinstalador");
        }
        v
    }

    /// Ao abrir uma aba diferente, revalida os dados dela; se algo mudou, a view recarrega.
    fn refresh_active_tab(&mut self) {
        match self.tab {
            Tab::Tron => self.tron.refresh_if_changed(&mut self.cfg),
            Tab::Windows => self.windows.refresh_if_changed(&mut self.cfg),
            Tab::Booster => self.booster.refresh_if_changed(&mut self.cfg),
            Tab::Jogos => self.games.refresh_if_changed(&mut self.cfg),
            Tab::Atualizacoes => self.updates.refresh_if_changed(&mut self.cfg),
            Tab::Config => self.settings.refresh_if_changed(&mut self.cfg),
            Tab::Desinstalador => self.uninstaller.preload(),
        }
    }
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        // F11 alterna tela cheia (borderless fullscreen) x janela.
        if ctx.input(|i| i.key_pressed(egui::Key::F11)) {
            self.fullscreen = !self.fullscreen;
            ctx.send_viewport_cmd(egui::ViewportCommand::Fullscreen(self.fullscreen));
        }
        // A Central de Atualizacoes roda em background mesmo fora da aba:
        // verifica o resultado, aplica auto-atualizacao e componentes.
        self.updates.poll_background(&self.cfg, &mut self.toasts);
        // Tarefas ativas: se uma tarefa nova comecou, o pop-up abre sozinho
        // (as tarefas de preload ja estavam contando, entao a abertura do app
        // nao cobre a tela).
        let n_tasks = self.task_summaries().len();
        if n_tasks > self.last_task_count && n_tasks > 0 {
            self.tasks_popup.open = true;
            self.tasks_popup.minimized = false;
        }
        self.last_task_count = n_tasks;

        // Auto-atualizacao: o helper ja foi disparado — fecha o app sem perguntar
        // (o app foi substituido pelo executavel novo).
        if self.updates.take_close_request() {
            self.allow_close = true;
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
        // Fechamento seguro: intercepta o X da janela, confirma e so entao encerra os processos filhos.
        if ctx.input(|i| i.viewport().close_requested()) && !self.allow_close {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            if self.close_confirm.is_none() {
                let ativas = self.busy_views();
                let body = if ativas.is_empty() {
                    "Nenhuma tarefa em andamento.\n\nProcessos auxiliares em segundo plano (PowerShell, comandos auxiliares) serão encerrados e o app vai fechar.\n\nO TronScript, se estiver rodando em uma janela própria, NÃO é fechado: só o acompanhamento do app termina.\n\nFechar o PC Sentinel?".to_string()
                } else {
                    format!(
                        "Há tarefa(s) em andamento: {}.\n\nAo fechar, elas serão interrompidas e os processos auxiliares (PowerShell, comandos em segundo plano) serão encerrados. Nada é apagado ou alterado pelos auxiliares ao encerrar.\n\nO TronScript, se estiver rodando em uma janela própria, NÃO é fechado: só o acompanhamento do app termina.\n\nFechar mesmo assim?",
                        ativas.join(", ")
                    )
                };
                self.close_confirm = Some(ConfirmState::new(
                    "Fechar o PC Sentinel?",
                    body,
                    "Fechar",
                    !ativas.is_empty(),
                ));
            }
        }
        if self.close_confirm.is_some() {
            match widgets::confirm_with_id(
                ctx,
                &mut self.close_confirm,
                "pc-sentinel-close-confirm",
            ) {
                ConfirmAnswer::Confirmed => {
                    proc::kill_all_children();
                    self.allow_close = true;
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
                ConfirmAnswer::Cancelled => {
                    self.close_confirm = None;
                }
                ConfirmAnswer::Pending => {}
            }
        }

        egui::TopBottomPanel::top("pcs-top")
            .frame(
                egui::Frame::new()
                    .fill(PANEL)
                    .inner_margin(egui::Margin::symmetric(16, 9)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    if let Some(tex) = &self.logo {
                        ui.image((tex.id(), egui::vec2(24.0, 24.0)));
                        ui.add_space(2.0);
                    }
                    ui.label(RichText::new("PC Sentinel").size(20.0).strong().color(TEXT));
                    ui.label(
                        RichText::new(format!("v{}", env!("CARGO_PKG_VERSION")))
                            .size(12.0)
                            .color(MUTED),
                    );
                    ui.label(RichText::new("· cockpit local pt-BR").size(12.0).color(TEXT_SEC));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let n = n_tasks;
                        let label = format!("Tarefas ({n})");
                        if ui
                            .add_enabled(n > 0 || self.tasks_popup.pinned, widgets::primary_button(&label))
                            .on_hover_text(
                                "Mostra as tarefas em andamento de todas as abas (o pop-up fica                                  visivel mesmo ao trocar de aba).",
                            )
                            .clicked()
                        {
                            self.tasks_popup.open = !self.tasks_popup.open;
                            if !self.tasks_popup.open {
                                self.tasks_popup.minimized = false;
                            }
                        }
                        if self.admin {
                            widgets::badge(ui, "Administrador", OK);
                        } else {
                            widgets::badge(ui, "Sem elevação", WARN);
                            ui.add_space(4.0);
                            if ui
                                .add(widgets::primary_button("Elevar agora"))
                                .on_hover_text(
                                    "Reabre o PC Sentinel pedindo permissão de administrador (UAC). Necessário para Tron, dism/SFC, otimizar volume, resetar Winsock, atualizar assinaturas e tweaks que exigem admin.",
                                )
                                .clicked()
                            {
                                if proc::elevate() {
                                    std::process::exit(0);
                                } else {
                                    self.toasts.err("Elevação cancelada ou indisponível");
                                }
                            }
                        }
                    });
                });
            });

        egui::SidePanel::left("pcs-nav")
            .resizable(false)
            .exact_width(204.0)
            .frame(
                egui::Frame::new()
                    .fill(PANEL)
                    .inner_margin(egui::Margin::same(12)),
            )
            .show(ctx, |ui| {
                ui.add_space(4.0);
                ui.label(RichText::new("NAVEGAÇÃO").size(11.5).color(MUTED));
                ui.add_space(6.0);
                nav(
                    ui,
                    &mut self.tab,
                    Tab::Tron,
                    Icon::Chip,
                    "Tron",
                    self.tron.busy(),
                );
                nav(
                    ui,
                    &mut self.tab,
                    Tab::Windows,
                    Icon::Shield,
                    "Windows",
                    self.windows.busy(),
                );
                nav(
                    ui,
                    &mut self.tab,
                    Tab::Booster,
                    Icon::Bolt,
                    "Booster",
                    self.booster.busy(),
                );
                nav(
                    ui,
                    &mut self.tab,
                    Tab::Jogos,
                    Icon::Gamepad,
                    "Jogos",
                    self.games.busy(),
                );
                nav(
                    ui,
                    &mut self.tab,
                    Tab::Atualizacoes,
                    Icon::Refresh,
                    "Atualizações",
                    self.updates.busy(),
                );
                nav(
                    ui,
                    &mut self.tab,
                    Tab::Desinstalador,
                    Icon::Gear,
                    "Desinstalador",
                    self.uninstaller.busy(),
                );
                nav(
                    ui,
                    &mut self.tab,
                    Tab::Config,
                    Icon::Gear,
                    "Configurações",
                    self.settings.busy(),
                );

                ui.with_layout(egui::Layout::bottom_up(egui::Align::LEFT), |ui| {
                    widgets::hint(ui, "Ações destrutivas pedem confirmação.");
                });
            });

        // Troca de aba: verifica se os dados daquela pagina mudaram desde a ultima carga.
        if self.last_tab != self.tab {
            self.last_tab = self.tab;
            self.refresh_active_tab();
        }

        egui::TopBottomPanel::bottom("pcs-status")
            .frame(
                egui::Frame::new()
                    .fill(PANEL)
                    .inner_margin(egui::Margin::symmetric(16, 5)),
            )
            .show(ctx, |ui| {
                let busy = self.any_busy();
                let data = paths::data_dir().display().to_string();
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(short_path(&data, 72))
                            .size(11.5)
                            .color(MUTED)
                            .monospace(),
                    )
                    .on_hover_text(&data);
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if busy {
                            ui.label(
                                RichText::new("tarefa em andamento…")
                                    .size(11.5)
                                    .color(ACCENT),
                            );
                        } else {
                            ui.label(RichText::new("ocioso").size(11.5).color(TEXT_SEC));
                        }
                        widgets::led(ui, if busy { ACCENT } else { OK }, 7.0);
                    });
                });
            });

        // ------------------ painel de protecao (compacto) ------------------
        // A coleta (Defender/PowerShell) roda em background: o frame NUNCA bloqueia.
        self.refresh_protection();
        // A Central de Atualizacoes terminou de verificar: o painel de protecao
        // nao pode ficar "não verificado" ate o cooldown de 60 s.
        if self.updates.take_report_fresh() {
            self.invalidate_protection();
        }
        match prot::panel_state(&self.protection, self.protection_loading) {
            prot::PanelState::Verificando => {
                egui::TopBottomPanel::top("pcs-protecao")
                    .frame(
                        egui::Frame::new()
                            .fill(PANEL)
                            .inner_margin(egui::Margin::symmetric(16, 5)),
                    )
                    .show(ctx, |ui| {
                        ui.horizontal_wrapped(|ui| {
                            ui.label(RichText::new("Proteção:").strong().size(12.0).color(MUTED));
                            ui.spinner();
                            widgets::badge(ui, "verificando…", MUTED);
                        });
                    });
            }
            prot::PanelState::Pronto(itens) => {
                if !itens.is_empty() {
                    egui::TopBottomPanel::top("pcs-protecao")
                        .frame(
                            egui::Frame::new()
                                .fill(PANEL)
                                .inner_margin(egui::Margin::symmetric(16, 5)),
                        )
                        .show(ctx, |ui| {
                            ui.horizontal_wrapped(|ui| {
                                ui.label(
                                    RichText::new("Proteção:").strong().size(12.0).color(MUTED),
                                );
                                for it in &itens {
                                    let color = match it.status {
                                        Status::Ok => OK,
                                        Status::Warn => WARN,
                                        Status::Err => ERR,
                                        Status::Unknown => MUTED,
                                    };
                                    widgets::badge(
                                        ui,
                                        &format!("{}: {}", it.label, it.valor),
                                        color,
                                    );
                                }
                            });
                        });
                }
            }
        }

        // ------------------- pop-up flutuante de tarefas -------------------
        self.draw_tasks_popup(ctx);

        egui::CentralPanel::default()
            .frame(
                egui::Frame::new()
                    .fill(BG)
                    .inner_margin(egui::Margin::symmetric(18, 14)),
            )
            .show(ctx, |ui| match self.tab {
                Tab::Tron => self.tron.ui(ui, ctx, &mut self.cfg, &mut self.toasts),
                Tab::Windows => self.windows.ui(ui, ctx, &mut self.cfg, &mut self.toasts),
                Tab::Booster => self.booster.ui(ui, ctx, &mut self.cfg, &mut self.toasts),
                Tab::Jogos => self.games.ui(ui, ctx, &mut self.cfg, &mut self.toasts),
                Tab::Atualizacoes => self.updates.ui(ui, ctx, &mut self.cfg, &mut self.toasts),
                Tab::Config => self.settings.ui(ui, ctx, &mut self.cfg, &mut self.toasts),
                Tab::Desinstalador => self.uninstaller.ui(ui, &mut self.toasts),
            });

        self.toasts.ui(ctx);
        if self.any_busy() || self.protection_task.is_some() {
            ctx.request_repaint_after(Duration::from_millis(250));
        }
    }
}

impl App {
    /// Recalcula o painel de protecao (cooldown de 60 s — nunca trava o frame).
    ///
    /// A parte pesada (Defender/Tron via PowerShell) roda numa thread de
    /// background; aqui so se consome o resultado e se decide quando dispara
    /// a proxima coleta.
    fn refresh_protection(&mut self) {
        // 1) Consome o resultado da coleta em background (se houver).
        let mut finished = None;
        if let Some(slot) = &mut self.protection_task {
            finished = slot.poll();
        }
        if let Some(res) = finished {
            self.protection_task = None;
            self.protection_loading = false;
            match res {
                Ok(snap) => {
                    self.protection_heavy = Some(snap);
                    self.protection_at = Some(Instant::now());
                    self.build_protection_panel();
                }
                Err(e) => {
                    // Falhou: mantem o ultimo estado conhecido e tenta de novo
                    // no proximo ciclo (sem travar a UI).
                    crate::core::log::log_info(&format!("painel de protecao: {e}"));
                    self.protection_at = None;
                }
            }
        }

        // 2) Dispara uma nova coleta quando o cooldown de 60 s expirou.
        if self.protection_task.is_none() {
            let cooldown_ok = self
                .protection_at
                .map(|t| t.elapsed() >= Duration::from_secs(60))
                .unwrap_or(true);
            if cooldown_ok {
                self.protection_task = Some(widgets::TaskSlot::spawn(
                    "Verificando proteção",
                    |_ctx, _p| Ok(prot::collect_snapshot()),
                ));
                self.protection_loading = true;
            }
        }
    }

    /// Monta o painel juntando o estado pesado (cache) com a parte barata
    /// (arquivo local das atualizacoes). Leitura de arquivo: nao bloqueia.
    fn build_protection_panel(&mut self) {
        let (verificadas, disponiveis) =
            match crate::core::updates::load_last(&paths::updates_last_path()) {
                Some(rep) => (true, rep.available_count()),
                None => (false, 0),
            };
        let mut snap = self.protection_heavy.clone().unwrap_or_default();
        snap.atualizacoes_verificadas = verificadas;
        snap.atualizacoes_disponiveis = Some(disponiveis);
        self.protection = prot::aggregate(&snap.inputs());
    }

    /// Invalida o painel de protecao (ex.: a Central de Atualizacoes terminou).
    fn invalidate_protection(&mut self) {
        self.protection_at = None;
        self.build_protection_panel();
    }

    /// Pop-up flutuante com as tarefas de todas as abas.
    ///
    /// Nao e modal e nao bloqueia os cliques no app: e uma `egui::Window`
    /// arrastavel, que continua visivel ao trocar de aba.
    fn draw_tasks_popup(&mut self, ctx: &egui::Context) {
        let tarefas = self.task_summaries();
        let n = tarefas.len();
        // Sem tarefas e sem fixar: o pop-up some sozinho.
        if n == 0 && !self.tasks_popup.pinned {
            self.tasks_popup.open = false;
            self.tasks_popup.minimized = false;
            return;
        }
        if !self.tasks_popup.open {
            return;
        }
        let mut fechar = false;
        let mut cancelar: Option<String> = None;
        let mut fixado = self.tasks_popup.pinned;
        let mut minimizado = self.tasks_popup.minimized;
        // Altura calculada pelo numero de tarefas: a lista cabe sem corte.
        let conteudo_h = (n as f32 * 92.0).clamp(120.0, 420.0);
        let altura = conteudo_h + 78.0;

        egui::Window::new("Tarefas")
            .id(egui::Id::new("pc-sentinel-tarefas"))
            .title_bar(true)
            .resizable(true)
            .collapsible(false)
            .default_width(340.0)
            .default_height(altura)
            .anchor(egui::Align2::RIGHT_BOTTOM, egui::vec2(-24.0, -44.0))
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(format!("{n} tarefa(s) em andamento"))
                            .strong()
                            .size(12.5),
                    );
                    // Minimizar/expandir: sempre possivel (antes so funcionava
                    // quando nao havia tarefas, o que era o inverso do esperado).
                    let botao = if minimizado { "Expandir" } else { "Minimizar" };
                    if ui
                        .button(botao)
                        .on_hover_text(
                            "Recolhe o pop-up (o botão Tarefas continua no topo). \
                             Clicar de novo expande a lista.",
                        )
                        .clicked()
                    {
                        minimizado = !minimizado;
                    }
                    let resp = ui.checkbox(&mut fixado, "manter na tela");
                    resp.on_hover_text(
                        "Mantém o pop-up visível mesmo quando não há tarefas em andamento.",
                    );
                    if ui
                        .button("Fechar")
                        .on_hover_text("Esconde o pop-up.")
                        .clicked()
                    {
                        fechar = true;
                    }
                });
                ui.add_space(4.0);
                if minimizado {
                    ui.label(
                        RichText::new("Tarefas em andamento (recolhido)")
                            .color(MUTED)
                            .size(11.5),
                    );
                    return;
                }
                if tarefas.is_empty() {
                    widgets::hint(ui, "Nenhuma análise em andamento.");
                    return;
                }
                egui::ScrollArea::vertical()
                    .max_height(conteudo_h)
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        for t in tarefas.iter() {
                            egui::Frame::new()
                                .fill(Color32::from_rgb(23, 29, 37))
                                .stroke(egui::Stroke::new(1.0_f32, widgets::BORDER))
                                .corner_radius(egui::CornerRadius::same(8))
                                .inner_margin(egui::Margin::same(8))
                                .show(ui, |ui| {
                                    ui.horizontal(|ui| {
                                        ui.label(RichText::new(&t.label).strong().size(12.5));
                                        ui.label(
                                            RichText::new(t.elapsed_text()).color(MUTED).size(11.5),
                                        );
                                        ui.label(
                                            RichText::new(format!("· {}", t.view))
                                                .color(MUTED)
                                                .size(11.0),
                                        );
                                        if t.cancellable
                                            && ui
                                                .small_button("Cancelar")
                                                .on_hover_text("Cancela apenas esta tarefa.")
                                                .clicked()
                                        {
                                            cancelar = Some(t.id.clone());
                                        }
                                    });
                                    if t.progress.total > 0 {
                                        let frac = (t.progress.done as f32
                                            / t.progress.total as f32)
                                            .clamp(0.0, 1.0);
                                        ui.add(
                                            egui::ProgressBar::new(frac)
                                                .desired_width(ui.available_width())
                                                .text(format!(
                                                    "{} — {}/{}",
                                                    t.progress.text,
                                                    t.progress.done,
                                                    t.progress.total
                                                )),
                                        );
                                    } else if !t.progress.text.is_empty() {
                                        ui.label(
                                            RichText::new(&t.progress.text).color(MUTED).size(11.0),
                                        );
                                    }
                                });
                            ui.add_space(4.0);
                        }
                    });
            });

        if let Some(id) = cancelar {
            self.cancel_task(&id);
        }
        self.tasks_popup.pinned = fixado;
        self.tasks_popup.minimized = minimizado;
        if fechar {
            self.tasks_popup.open = false;
            self.tasks_popup.minimized = false;
        }
    }
}

fn nav(ui: &mut egui::Ui, tab: &mut Tab, this: Tab, icon: Icon, label: &str, busy: bool) {
    let selected = *tab == this;
    let tip = match this {
        Tab::Tron => "TronScript: escolha switches, confira o plano e execute o Tron instalado (com log ao vivo).",
        Tab::Windows => "Ferramentas do Windows: temporários, disco, Defender, reparo e rede.",
        Tab::Booster => "Booster reversível: tweaks reais com recibo e opção de reverter.",
        Tab::Jogos => "Jogos do Hydra: biblioteca, restos, verificação profunda e monitoramento de rede.",
        Tab::Atualizacoes => "Central de atualizações: verifica ferramentas e integrações e gera relatório.",
        Tab::Config => "Configurações: chaves do VirusTotal, caminhos, cota e privacidade.",
        Tab::Desinstalador => "Aplicativos Win32 instalados e detalhes; inventário somente de leitura nesta etapa.",
    };
    if widgets::nav_item(ui, icon, label, selected, busy)
        .on_hover_text(tip)
        .clicked()
    {
        *tab = this;
    }
}

fn short_path(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let tail: String = s
            .chars()
            .rev()
            .take(max.saturating_sub(1))
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();
        format!("…{tail}")
    }
}
