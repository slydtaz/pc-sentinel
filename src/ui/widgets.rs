//! Componentes visuais compartilhados e infraestrutura de tarefas da UI.
use crate::core::tasks::{self, TaskCtx};
use eframe::egui::{self, Color32, Context, RichText, Stroke, Ui};
use std::collections::VecDeque;
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

pub const BG: Color32 = Color32::from_rgb(13, 16, 21);
pub const PANEL: Color32 = Color32::from_rgb(20, 25, 32);
pub const CARD: Color32 = Color32::from_rgb(26, 32, 41);
pub const BORDER: Color32 = Color32::from_rgb(42, 51, 64);
pub const TEXT: Color32 = Color32::from_rgb(222, 229, 238);
pub const MUTED: Color32 = Color32::from_rgb(140, 152, 168);
pub const ACCENT: Color32 = Color32::from_rgb(86, 148, 255);
pub const OK: Color32 = Color32::from_rgb(79, 201, 138);
pub const WARN: Color32 = Color32::from_rgb(240, 190, 80);
pub const ERR: Color32 = Color32::from_rgb(255, 95, 95);

pub fn tint(c: Color32, a: u8) -> Color32 {
    Color32::from_rgba_unmultiplied(c.r(), c.g(), c.b(), a)
}

pub fn install_theme(ctx: &Context) {
    let mut style = (*ctx.style()).clone();
    let mut v = egui::Visuals::dark();
    v.panel_fill = PANEL;
    v.window_fill = CARD;
    v.extreme_bg_color = Color32::from_rgb(10, 12, 16);
    v.faint_bg_color = Color32::from_rgb(31, 38, 48);
    v.override_text_color = Some(TEXT);
    v.hyperlink_color = ACCENT;
    v.window_stroke = Stroke::new(1.0_f32, BORDER);
    v.selection.bg_fill = Color32::from_rgb(38, 66, 112);
    v.selection.stroke = Stroke::new(1.0_f32, ACCENT);
    v.widgets.inactive.bg_fill = Color32::from_rgb(34, 41, 51);
    v.widgets.inactive.weak_bg_fill = Color32::from_rgb(34, 41, 51);
    v.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, BORDER);
    v.widgets.hovered.bg_fill = Color32::from_rgb(44, 54, 68);
    v.widgets.hovered.weak_bg_fill = Color32::from_rgb(44, 54, 68);
    v.widgets.active.bg_fill = Color32::from_rgb(52, 66, 86);
    style.visuals = v;
    style.spacing.item_spacing = egui::vec2(8.0, 6.0);
    style.spacing.button_padding = egui::vec2(10.0, 5.0);
    style
        .text_styles
        .insert(egui::TextStyle::Heading, egui::FontId::proportional(20.0));
    style
        .text_styles
        .insert(egui::TextStyle::Body, egui::FontId::proportional(14.0));
    style
        .text_styles
        .insert(egui::TextStyle::Button, egui::FontId::proportional(14.0));
    style
        .text_styles
        .insert(egui::TextStyle::Small, egui::FontId::proportional(11.0));
    ctx.set_style(style);
}

/// Cartao com titulo e conteudo.
pub fn card<R>(ui: &mut Ui, title: &str, add: impl FnOnce(&mut Ui) -> R) -> R {
    egui::Frame::new()
        .fill(CARD)
        .stroke(Stroke::new(1.0_f32, BORDER))
        .corner_radius(egui::CornerRadius::same(10))
        .inner_margin(egui::Margin::same(12))
        .show(ui, |ui| {
            ui.label(RichText::new(title).strong().size(15.0).color(TEXT));
            ui.add_space(4.0);
            add(ui)
        })
        .inner
}

pub fn badge(ui: &mut Ui, text: &str, color: Color32) {
    egui::Frame::new()
        .fill(tint(color, 36))
        .stroke(Stroke::new(1.0_f32, tint(color, 90)))
        .corner_radius(egui::CornerRadius::same(6))
        .inner_margin(egui::Margin::same(6))
        .show(ui, |ui| {
            ui.label(RichText::new(text).color(color).size(12.0).strong());
        });
}

pub fn hint(ui: &mut Ui, text: &str) {
    ui.label(RichText::new(text).color(MUTED).size(12.0));
}

pub fn kv(ui: &mut Ui, key: &str, value: &str) {
    ui.horizontal(|ui| {
        ui.label(RichText::new(key).color(MUTED).size(12.5));
        ui.label(RichText::new(value).size(12.5));
    });
}

pub fn mono(ui: &mut Ui, text: &str) {
    ui.label(
        RichText::new(text)
            .monospace()
            .size(12.0)
            .color(Color32::from_rgb(170, 185, 200)),
    );
}

pub fn danger_button(text: &str) -> egui::Button<'static> {
    egui::Button::new(RichText::new(text.to_string()).strong()).fill(Color32::from_rgb(120, 40, 44))
}

// ------------------------------- Tarefas -----------------------------------

#[derive(Clone, Default)]
pub struct Progress {
    pub done: usize,
    pub total: usize,
    pub text: String,
}

/// Tarefa em background ligada a uma view. O resultado tipado volta pelo canal.
pub struct TaskSlot<T> {
    pub label: String,
    pub ctx: TaskCtx,
    rx: mpsc::Receiver<Result<T, String>>,
    pub started: Instant,
    pub progress: Arc<Mutex<Progress>>,
}

impl<T: Send + 'static> TaskSlot<T> {
    pub fn spawn<F>(label: impl Into<String>, f: F) -> Self
    where
        F: FnOnce(TaskCtx, Arc<Mutex<Progress>>) -> Result<T, String> + Send + 'static,
    {
        let progress = Arc::new(Mutex::new(Progress::default()));
        let p2 = progress.clone();
        let (ctx, rx) = tasks::spawn_task("ui", move |c| f(c, p2));
        Self {
            label: label.into(),
            ctx,
            rx,
            started: Instant::now(),
            progress,
        }
    }

    pub fn poll(&mut self) -> Option<Result<T, String>> {
        match self.rx.try_recv() {
            Ok(r) => Some(r),
            Err(mpsc::TryRecvError::Empty) => None,
            Err(mpsc::TryRecvError::Disconnected) => Some(Err(
                "a tarefa terminou sem devolver resultado (falha inesperada)".into(),
            )),
        }
    }

    pub fn cancel(&self) {
        self.ctx.cancel();
    }

    pub fn drain_logs(&self) -> Vec<String> {
        self.ctx.drain_logs()
    }

    pub fn elapsed_secs(&self) -> f32 {
        self.started.elapsed().as_secs_f32()
    }

    pub fn progress(&self) -> Progress {
        self.progress.lock().map(|p| p.clone()).unwrap_or_default()
    }
}

pub fn set_progress(p: &Arc<Mutex<Progress>>, done: usize, total: usize, text: impl Into<String>) {
    if let Ok(mut g) = p.lock() {
        g.done = done;
        g.total = total;
        g.text = text.into();
    }
}

/// Painel com spinner, tempo, progresso e botao cancelar.
pub fn task_panel<T: Send + 'static>(ui: &mut Ui, slot: &TaskSlot<T>) {
    egui::Frame::new()
        .fill(Color32::from_rgb(23, 29, 37))
        .stroke(Stroke::new(1.0_f32, BORDER))
        .corner_radius(egui::CornerRadius::same(8))
        .inner_margin(egui::Margin::same(10))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(RichText::new(&slot.label).strong().size(13.5));
                ui.label(
                    RichText::new(format!("{:.0}s", slot.elapsed_secs()))
                        .color(MUTED)
                        .size(12.0),
                );
                if ui.button("Cancelar").clicked() {
                    slot.cancel();
                }
            });
            let p = slot.progress();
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
                ui.label(RichText::new(&p.text).color(MUTED).size(12.0));
            }
        });
}

// -------------------------------- Logs -------------------------------------

#[derive(Default)]
pub struct LogView {
    pub lines: VecDeque<String>,
}

impl LogView {
    pub fn push(&mut self, line: impl Into<String>) {
        if self.lines.len() >= 600 {
            self.lines.pop_front();
        }
        self.lines.push_back(line.into());
    }

    pub fn extend(&mut self, it: impl IntoIterator<Item = String>) {
        for l in it {
            self.push(l);
        }
    }

    pub fn clear(&mut self) {
        self.lines.clear();
    }

    pub fn text(&self) -> String {
        self.lines.iter().cloned().collect::<Vec<_>>().join("\n")
    }

    pub fn ui(&self, ui: &mut Ui, height: f32) {
        egui::Frame::new()
            .fill(Color32::from_rgb(11, 14, 18))
            .stroke(Stroke::new(1.0_f32, BORDER))
            .corner_radius(egui::CornerRadius::same(6))
            .inner_margin(egui::Margin::same(8))
            .show(ui, |ui| {
                if self.lines.is_empty() {
                    ui.label(
                        RichText::new("sem saída ainda")
                            .color(MUTED)
                            .size(11.5)
                            .monospace(),
                    );
                    return;
                }
                egui::ScrollArea::vertical()
                    .stick_to_bottom(true)
                    .max_height(height)
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        for l in &self.lines {
                            ui.label(
                                RichText::new(l)
                                    .monospace()
                                    .size(11.5)
                                    .color(Color32::from_rgb(170, 185, 200)),
                            );
                        }
                    });
            });
    }
}

// ----------------------------- Confirmacao ---------------------------------

#[derive(Clone)]
pub struct ConfirmState {
    pub title: String,
    pub body: String,
    pub ok: String,
    pub danger: bool,
}

impl ConfirmState {
    pub fn new(
        title: impl Into<String>,
        body: impl Into<String>,
        ok: impl Into<String>,
        danger: bool,
    ) -> Self {
        Self {
            title: title.into(),
            body: body.into(),
            ok: ok.into(),
            danger,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ConfirmAnswer {
    Pending,
    Confirmed,
    Cancelled,
}

pub fn confirm(ctx: &Context, state: &mut Option<ConfirmState>) -> ConfirmAnswer {
    let Some(s) = state.as_mut() else {
        return ConfirmAnswer::Pending;
    };
    let mut answer = ConfirmAnswer::Pending;
    egui::Window::new(RichText::new(&s.title).size(16.0).strong())
        .id(egui::Id::new("pc-sentinel-confirm"))
        .collapsible(false)
        .resizable(false)
        .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
        .show(ctx, |ui| {
            ui.set_max_width(480.0);
            ui.label(RichText::new(&s.body).size(13.5));
            ui.add_space(12.0);
            ui.horizontal(|ui| {
                let btn = if s.danger {
                    egui::Button::new(RichText::new(&s.ok).strong())
                        .fill(Color32::from_rgb(150, 45, 50))
                } else {
                    egui::Button::new(RichText::new(&s.ok).strong())
                        .fill(Color32::from_rgb(40, 90, 170))
                };
                if ui.add(btn).clicked() {
                    answer = ConfirmAnswer::Confirmed;
                }
                if ui.button("Cancelar").clicked() {
                    answer = ConfirmAnswer::Cancelled;
                }
            });
        });
    if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
        answer = ConfirmAnswer::Cancelled;
    }
    if !matches!(answer, ConfirmAnswer::Pending) {
        *state = None;
    }
    answer
}

// -------------------------------- Toasts -----------------------------------

pub struct Toast {
    pub text: String,
    pub error: bool,
    pub until: Instant,
}

#[derive(Default)]
pub struct Toasts {
    pub items: Vec<Toast>,
}

impl Toasts {
    pub fn ok(&mut self, text: impl Into<String>) {
        self.push(text.into(), false);
    }

    pub fn err(&mut self, text: impl Into<String>) {
        self.push(text.into(), true);
    }

    fn push(&mut self, text: String, error: bool) {
        let until = Instant::now()
            + if error {
                Duration::from_secs(9)
            } else {
                Duration::from_secs(5)
            };
        self.items.push(Toast { text, error, until });
        if self.items.len() > 4 {
            self.items.remove(0);
        }
    }

    pub fn ui(&mut self, ctx: &Context) {
        let now = Instant::now();
        self.items.retain(|t| t.until > now);
        if self.items.is_empty() {
            return;
        }
        egui::Area::new(egui::Id::new("pc-sentinel-toasts"))
            .order(egui::Order::Foreground)
            .anchor(egui::Align2::RIGHT_BOTTOM, egui::vec2(-18.0, -18.0))
            .show(ctx, |ui| {
                for t in &self.items {
                    let color = if t.error { ERR } else { OK };
                    egui::Frame::new()
                        .fill(Color32::from_rgb(24, 29, 37))
                        .stroke(Stroke::new(1.0_f32, color))
                        .corner_radius(egui::CornerRadius::same(8))
                        .inner_margin(egui::Margin::same(10))
                        .show(ui, |ui| {
                            ui.set_max_width(420.0);
                            ui.label(RichText::new(&t.text).color(color).size(13.0));
                        });
                    ui.add_space(6.0);
                }
            });
        ctx.request_repaint_after(Duration::from_millis(400));
    }
}
