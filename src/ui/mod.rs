//! Shell egui do PC Sentinel: sidebar de navegacao, barra de status e toasts.
pub mod booster_view;
pub mod games_view;
pub mod settings_view;
pub mod tron_view;
pub mod updates_view;
pub mod widgets;
pub mod windows_view;

use crate::core::config::Config;
use crate::core::{paths, proc};
use eframe::egui::{self, RichText};
use std::time::Duration;
use widgets::{
    ConfirmAnswer, ConfirmState, Icon, Toasts, ACCENT, BG, MUTED, OK, PANEL, TEXT, TEXT_SEC, WARN,
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Tron,
    Windows,
    Booster,
    Jogos,
    Atualizacoes,
    Config,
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
        let settings = settings_view::SettingsView::new(&cfg);
        let app = Self {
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
        };
        // Auto-elevacao (UAC) opcional; PCSENTINEL_NO_ELEVATE=1 desliga (util em testes manuais).
        if !app.admin
            && app.cfg.get_bool("auto_elevate")
            && std::env::var("PCSENTINEL_NO_ELEVATE").is_err()
        {
            if proc::elevate() {
                std::process::exit(0);
            }
        }
        app
    }

    fn any_busy(&self) -> bool {
        self.tron.busy()
            || self.windows.busy()
            || self.booster.busy()
            || self.games.busy()
            || self.updates.busy()
            || self.settings.busy()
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
        }
    }
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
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
            });

        self.toasts.ui(ctx);
        if self.any_busy() {
            ctx.request_repaint_after(Duration::from_millis(250));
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
