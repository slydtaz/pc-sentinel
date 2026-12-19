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
use widgets::{Icon, Toasts, ACCENT, BG, MUTED, OK, PANEL, TEXT, TEXT_SEC, WARN};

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
    cfg: Config,
    admin: bool,
    toasts: Toasts,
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
        let cfg = Config::load(None);
        let admin = proc::is_admin();
        let settings = settings_view::SettingsView::new(&cfg);
        let app = Self {
            tab: Tab::Tron,
            cfg,
            admin,
            toasts: Toasts::default(),
            tron: tron_view::TronView::new(),
            windows: windows_view::WindowsView::new(),
            booster: booster_view::BoosterView::new(),
            games: games_view::GamesView::new(),
            updates: updates_view::UpdatesView::new(),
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
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        egui::TopBottomPanel::top("pcs-top")
            .frame(
                egui::Frame::new()
                    .fill(PANEL)
                    .inner_margin(egui::Margin::symmetric(16, 9)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("PC Sentinel").size(20.0).strong().color(TEXT));
                    ui.label(
                        RichText::new(format!("v{}", env!("CARGO_PKG_VERSION")))
                            .size(12.0)
                            .color(MUTED),
                    );
                    ui.label(
                        RichText::new("· cockpit local pt-BR")
                            .size(12.0)
                            .color(TEXT_SEC),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if self.admin {
                            widgets::badge(ui, "Administrador", OK);
                        } else {
                            widgets::badge(ui, "Sem elevação", WARN);
                            ui.add_space(4.0);
                            if ui.add(widgets::primary_button("Elevar agora")).clicked() {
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
    if widgets::nav_item(ui, icon, label, selected, busy).clicked() {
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
