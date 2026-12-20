//! Componentes visuais compartilhados e infraestrutura de tarefas da UI.
use crate::core::tasks::{self, TaskCtx};
use eframe::egui::{self, Color32, Context, RichText, Stroke, Ui};
use std::collections::VecDeque;
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

pub const BG: Color32 = Color32::from_rgb(13, 16, 21);
pub const PANEL: Color32 = Color32::from_rgb(20, 25, 32);
pub const CARD: Color32 = Color32::from_rgb(26, 32, 41);
pub const CARD_HI: Color32 = Color32::from_rgb(32, 40, 50);
pub const BORDER: Color32 = Color32::from_rgb(38, 46, 58);
pub const BORDER_HI: Color32 = Color32::from_rgb(52, 63, 78);
pub const TEXT: Color32 = Color32::from_rgb(230, 236, 244);
pub const TEXT_SEC: Color32 = Color32::from_rgb(172, 184, 200);
pub const MUTED: Color32 = Color32::from_rgb(140, 152, 168);
pub const ACCENT: Color32 = Color32::from_rgb(91, 156, 255);
pub const ACCENT_DIM: Color32 = Color32::from_rgb(38, 66, 112);
pub const ACCENT_BTN: Color32 = Color32::from_rgb(44, 98, 190);
pub const OK: Color32 = Color32::from_rgb(88, 201, 140);
pub const WARN: Color32 = Color32::from_rgb(242, 192, 99);
pub const ERR: Color32 = Color32::from_rgb(255, 107, 107);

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
    style.interaction.selectable_labels = false;
    style.spacing.item_spacing = egui::vec2(8.0, 8.0);
    style.spacing.button_padding = egui::vec2(12.0, 7.0);
    style.spacing.interact_size.y = 30.0;
    style
        .text_styles
        .insert(egui::TextStyle::Heading, egui::FontId::proportional(20.0));
    style
        .text_styles
        .insert(egui::TextStyle::Body, egui::FontId::proportional(13.5));
    style
        .text_styles
        .insert(egui::TextStyle::Button, egui::FontId::proportional(13.5));
    style
        .text_styles
        .insert(egui::TextStyle::Small, egui::FontId::proportional(11.5));
    style
        .text_styles
        .insert(egui::TextStyle::Monospace, egui::FontId::monospace(12.0));
    ctx.set_style(style);
}

/// Cartao com titulo e conteudo; ocupa sempre a largura disponivel.
/// Cabecalho com barra de acento e divisor para demarcar claramente cada bloco na rolagem.
pub fn card<R>(ui: &mut Ui, title: &str, add: impl FnOnce(&mut Ui) -> R) -> R {
    egui::Frame::new()
        .fill(CARD)
        .stroke(Stroke::new(1.0_f32, BORDER))
        .corner_radius(egui::CornerRadius::same(10))
        .inner_margin(egui::Margin::same(14))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                let (bar, _) = ui.allocate_exact_size(egui::vec2(3.0, 15.0), egui::Sense::hover());
                ui.painter()
                    .rect_filled(bar, egui::CornerRadius::same(2), ACCENT);
                ui.add_space(2.0);
                ui.label(RichText::new(title).strong().size(15.0).color(TEXT));
            });
            ui.add_space(4.0);
            let (line, _) =
                ui.allocate_exact_size(egui::vec2(ui.available_width(), 1.0), egui::Sense::hover());
            ui.painter()
                .rect_filled(line, egui::CornerRadius::ZERO, BORDER);
            ui.add_space(8.0);
            add(ui)
        })
        .inner
}

fn lerp_color(a: Color32, b: Color32, t: f32) -> Color32 {
    let t = t.clamp(0.0, 1.0);
    let mix = |x: u8, y: u8| (x as f32 + (y as f32 - x as f32) * t).round() as u8;
    Color32::from_rgb(mix(a.r(), b.r()), mix(a.g(), b.g()), mix(a.b(), b.b()))
}

// ------------------------------ Caixas de lista ------------------------------

/// Caixa de lista: fundo distinto, borda, cabecalho (titulo + contagem),
/// divisor e separadores entre as linhas.
///
/// Deixa obvio onde a lista comeca e termina (o "quadro" da lista).
pub fn list_box<R>(
    ui: &mut Ui,
    title: &str,
    count: Option<usize>,
    add: impl FnOnce(&mut Ui) -> R,
) -> R {
    list_box_inner(ui, title, count, None, add)
}

/// Igual a [`list_box`], mas com rolagem (para listas longas).
pub fn list_box_scrolled<R>(
    ui: &mut Ui,
    title: &str,
    count: Option<usize>,
    max_height: f32,
    add: impl FnOnce(&mut Ui) -> R,
) -> R {
    list_box_inner(ui, title, count, Some(max_height), add)
}

fn list_box_inner<R>(
    ui: &mut Ui,
    title: &str,
    count: Option<usize>,
    max_height: Option<f32>,
    add: impl FnOnce(&mut Ui) -> R,
) -> R {
    egui::Frame::new()
        .fill(Color32::from_rgb(22, 28, 36))
        .stroke(Stroke::new(1.0_f32, BORDER))
        .corner_radius(egui::CornerRadius::same(8))
        .inner_margin(egui::Margin::symmetric(10, 8))
        .show(ui, |ui| {
            if !title.is_empty() {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(title).strong().size(12.5).color(TEXT_SEC));
                    if let Some(n) = count {
                        badge(ui, &n.to_string(), MUTED);
                    }
                });
                let (line, _) = ui.allocate_exact_size(
                    egui::vec2(ui.available_width(), 1.0),
                    egui::Sense::hover(),
                );
                ui.painter()
                    .rect_filled(line, egui::CornerRadius::ZERO, BORDER);
                ui.add_space(4.0);
            }
            match max_height {
                Some(h) => {
                    egui::ScrollArea::vertical()
                        .max_height(h)
                        .auto_shrink([false, false])
                        .show(ui, add)
                        .inner
                }
                None => add(ui),
            }
        })
        .inner
}

/// Separador fino entre duas linhas de uma [`list_box`].
pub fn list_separator(ui: &mut Ui) {
    let (line, _) =
        ui.allocate_exact_size(egui::vec2(ui.available_width(), 1.0), egui::Sense::hover());
    ui.painter()
        .rect_filled(line, egui::CornerRadius::ZERO, BORDER);
    ui.add_space(4.0);
}

// ------------------------- Linha recolhida clicavel -------------------------

/// Desenha o triangulo de expansao (aberto/fechado).
fn draw_expand_arrow(ui: &mut Ui, rect: egui::Rect, open: bool, color: Color32) {
    let c = rect.center();
    let s = (rect.width().min(rect.height()) * 0.28).max(2.0);
    let pts = if open {
        vec![
            egui::pos2(c.x, c.y + s),
            egui::pos2(c.x - s, c.y - s * 0.8),
            egui::pos2(c.x + s, c.y - s * 0.8),
        ]
    } else {
        vec![
            egui::pos2(c.x - s, c.y),
            egui::pos2(c.x, c.y - s),
            egui::pos2(c.x, c.y + s),
        ]
    };
    ui.painter()
        .add(egui::Shape::convex_polygon(pts, color, Stroke::NONE));
}

/// Linha recolhida cujo **cabeçalho inteiro** e clicavel (abre/fecha).
///
/// Diferente do `CollapsingHeader` do egui (so a setinha responde ao clique),
/// aqui qualquer ponto da linha (titulo, selos) abre/fecha. O conteudo
/// expandido continua igual.
pub fn collapsible_row(
    ui: &mut Ui,
    id: impl Into<egui::Id>,
    default_open: bool,
    add_header: impl FnOnce(&mut Ui),
    add_body: impl FnOnce(&mut Ui),
) {
    let id = id.into();
    let mut state = egui::collapsing_header::CollapsingState::load_with_default_open(
        ui.ctx(),
        id,
        default_open,
    );

    let header = ui.horizontal(|ui| {
        let (rect, _resp) = ui.allocate_exact_size(
            egui::vec2(ui.spacing().icon_width, ui.spacing().icon_width),
            egui::Sense::hover(),
        );
        draw_expand_arrow(ui, rect, state.is_open(), TEXT_SEC);
        add_header(ui);
    });

    // A linha inteira responde ao clique (a setinha tambem, via esta mesma area).
    let header_rect = header.response.rect;
    let row = ui.interact(header_rect, id.with("linha"), egui::Sense::click());
    if row.clicked() {
        state.toggle(ui);
    }
    if row.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
        // Barra de acento a esquerda (nao cobre o texto da linha).
        let bar = egui::Rect::from_min_size(
            header_rect.left_top(),
            egui::vec2(2.5, header_rect.height()),
        );
        ui.painter()
            .rect_filled(bar, egui::CornerRadius::same(2), ACCENT);
    }
    let _ = state.show_body_indented(&row, ui, add_body);
}

/// Estado de sincronizacao dos interruptores de uma tela.
///
/// Enquanto uma opcao aplica/reverte algo, **o** interruptor dela mostra o
/// progresso (`sincronizando…`) e os **outros** ficam bloqueados com o simbolo
/// de cadeado — o usuario entende que eles estao desabilitados de proposito.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SyncState {
    /// Id da opcao que esta sincronizando (vazio = nada em andamento).
    pub syncing: Option<String>,
}

impl SyncState {
    /// Cria o estado para uma operacao em andamento.
    pub fn syncing(id: impl Into<String>) -> Self {
        Self {
            syncing: Some(id.into()),
        }
    }

    /// Esta opcao especifica e a que esta sincronizando?
    pub fn is_syncing(&self, id: &str) -> bool {
        self.syncing.as_deref() == Some(id)
    }

    /// Esta opcao esta bloqueada por outra estar sincronizando?
    pub fn is_locked(&self, id: &str) -> bool {
        self.syncing.is_some() && !self.is_syncing(id)
    }

    /// Ha alguma operacao em andamento?
    pub fn is_busy(&self) -> bool {
        self.syncing.is_some()
    }
}

/// Interruptor com estado de sincronizacao.
///
/// - `syncing`: esta opcao esta aplicando algo agora (spinner + "sincronizando…",
///   clique desabilitado).
/// - `locked`: outra opcao esta aplicando (cadeado + tooltip de bloqueio).
pub fn switch_with_sync(
    ui: &mut egui::Ui,
    on: &mut bool,
    syncing: bool,
    locked: bool,
) -> egui::Response {
    let enabled = !syncing && !locked;
    let mut row_resp: Option<egui::Response> = None;
    ui.horizontal(|ui| {
        if syncing {
            ui.spinner();
        } else if locked {
            let (r, _) = ui.allocate_exact_size(egui::vec2(12.0, 12.0), egui::Sense::hover());
            paint_icon(ui.painter(), r, Icon::Lock, MUTED);
            ui.label(RichText::new("bloqueado").size(10.5).color(MUTED));
        }
        let resp = switch_enabled(ui, on, enabled);
        row_resp = Some(resp);
    });
    let resp = row_resp.unwrap_or_else(|| {
        ui.allocate_exact_size(egui::vec2(40.0, 22.0), egui::Sense::hover())
            .1
    });
    if syncing {
        resp.clone().on_hover_text(
            "Sincronizando… aguarde a operação terminar (o interruptor volta sozinho).",
        );
    } else if locked {
        resp.clone()
            .on_hover_text("Bloqueado enquanto outra opção está sendo sincronizada.");
    }
    resp
}

/// Interruptor (switch) animado no estilo de apps de seguranca modernos.
/// Clique alterna o valor. Texto ao redor NAO e clicavel; apenas o switch e o controle.
pub fn switch(ui: &mut egui::Ui, on: &mut bool) -> egui::Response {
    switch_enabled(ui, on, true)
}

/// Interruptor que aceita estar desabilitado (usado pelo modo de sincronizacao).
pub fn switch_enabled(ui: &mut egui::Ui, on: &mut bool, enabled: bool) -> egui::Response {
    let (rect, mut resp) = ui.allocate_exact_size(egui::vec2(40.0, 22.0), egui::Sense::click());
    resp.widget_info(|| {
        egui::WidgetInfo::selected(
            egui::WidgetType::Checkbox,
            true,
            *on,
            if *on { "ligado" } else { "desligado" },
        )
    });
    if ui.is_rect_visible(rect) {
        let anim_id = resp.id.with("pcs-switch-anim");
        let t = ui.ctx().animate_bool_with_time(anim_id, *on, 0.12);
        let track = lerp_color(Color32::from_rgb(58, 69, 86), ACCENT_BTN, t);
        let p = ui.painter();
        p.rect_filled(rect, egui::CornerRadius::same(11), track);
        if resp.hovered() {
            p.rect_stroke(
                rect,
                egui::CornerRadius::same(11),
                Stroke::new(1.0_f32, tint(TEXT, 140)),
                egui::StrokeKind::Inside,
            );
        }
        if resp.has_focus() {
            p.rect_stroke(
                rect.expand(2.0),
                egui::CornerRadius::same(13),
                Stroke::new(1.5_f32, ACCENT),
                egui::StrokeKind::Outside,
            );
        }
        let knob_x = rect.left() + 11.0 + (rect.width() - 22.0) * t;
        p.circle_filled(egui::pos2(knob_x, rect.center().y), 8.5, Color32::WHITE);
        if *on {
            p.circle_filled(egui::pos2(knob_x, rect.center().y), 2.2, ACCENT_BTN);
        }
    }
    if enabled && resp.clicked() {
        *on = !*on;
        resp.mark_changed();
    }
    if resp.hovered() && enabled {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    if !enabled {
        resp = resp.clone().interact(egui::Sense::hover());
    }
    resp
}

/// Linha de opcao booleana: interruptor a esquerda + titulo e descricao curta (texto nao-interativo).
/// `tip` vira tooltip no interruptor e na linha. Retorna a Response do switch (use `.changed()`).
pub fn switch_row(
    ui: &mut egui::Ui,
    title: &str,
    desc: &str,
    on: &mut bool,
    tip: &str,
) -> egui::Response {
    let row = ui.horizontal(|ui| {
        let r = switch(ui, on);
        ui.add_space(4.0);
        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = 2.0;
            ui.label(RichText::new(title).size(13.0).color(TEXT));
            if !desc.is_empty() {
                ui.label(RichText::new(desc).size(11.5).color(TEXT_SEC));
            }
        });
        r
    });
    let resp = row.inner;
    if tip.is_empty() {
        resp
    } else {
        let resp = resp.on_hover_text(tip);
        row.response.on_hover_text(tip);
        resp
    }
}

pub fn badge(ui: &mut Ui, text: &str, color: Color32) {
    egui::Frame::new()
        .fill(tint(color, 34))
        .stroke(Stroke::new(1.0_f32, tint(color, 95)))
        .corner_radius(egui::CornerRadius::same(6))
        .inner_margin(egui::Margin::symmetric(8, 3))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                let (dot, _) = ui.allocate_exact_size(egui::vec2(6.0, 14.0), egui::Sense::hover());
                ui.painter().circle_filled(dot.center(), 3.0, color);
                ui.label(RichText::new(text).color(color).size(12.0).strong());
            });
        });
}

/// Selo com tooltip (o texto bruto do log, por exemplo).
pub fn badge_tip(ui: &mut Ui, text: &str, color: Color32, tip: &str) {
    egui::Frame::new()
        .fill(tint(color, 34))
        .stroke(Stroke::new(1.0_f32, tint(color, 95)))
        .corner_radius(egui::CornerRadius::same(6))
        .inner_margin(egui::Margin::symmetric(8, 3))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                let (dot, _) = ui.allocate_exact_size(egui::vec2(6.0, 14.0), egui::Sense::hover());
                ui.painter().circle_filled(dot.center(), 3.0, color);
                ui.label(RichText::new(text).color(color).size(12.0).strong())
                    .on_hover_text(tip);
            });
        });
}

/// Selo (badge) com **largura fixa** — usado em tabelas que nao podem estourar
/// a largura da janela (o texto e truncado; o valor completo vai no tooltip).
pub fn badge_sized(ui: &mut Ui, text: &str, color: Color32, width: f32) -> egui::Response {
    egui::Frame::new()
        .fill(tint(color, 34))
        .stroke(Stroke::new(1.0_f32, tint(color, 95)))
        .corner_radius(egui::CornerRadius::same(6))
        .inner_margin(egui::Margin::symmetric(8, 3))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                let (dot, _) = ui.allocate_exact_size(egui::vec2(6.0, 14.0), egui::Sense::hover());
                ui.painter().circle_filled(dot.center(), 3.0, color);
                ui.add_sized(
                    [width, 16.0],
                    egui::Label::new(RichText::new(text).color(color).size(12.0).strong())
                        .truncate(),
                )
            })
        })
        .inner
        .inner
}

/// Ponto/LED circular com cor semantica (assinatura visual de estado do app).
pub fn led(ui: &mut Ui, color: Color32, diameter: f32) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(diameter, diameter), egui::Sense::hover());
    ui.painter()
        .circle_filled(rect.center(), diameter * 0.5, color);
}

pub fn hint(ui: &mut Ui, text: &str) {
    ui.label(RichText::new(text).color(TEXT_SEC).size(12.0));
}

pub fn kv(ui: &mut Ui, key: &str, value: &str) {
    ui.horizontal(|ui| {
        ui.label(RichText::new(key).color(MUTED).size(12.5));
        ui.add(egui::Label::new(RichText::new(value).size(12.5)).wrap());
    });
}

pub fn mono(ui: &mut Ui, text: &str) {
    ui.add(
        egui::Label::new(
            RichText::new(text)
                .monospace()
                .size(12.0)
                .color(Color32::from_rgb(176, 190, 205)),
        )
        .wrap(),
    )
    .on_hover_text(text);
}

pub fn primary_button(text: &str) -> egui::Button<'static> {
    egui::Button::new(
        RichText::new(text.to_string())
            .strong()
            .color(Color32::WHITE),
    )
    .fill(ACCENT_BTN)
}

pub fn danger_button(text: &str) -> egui::Button<'static> {
    egui::Button::new(RichText::new(text.to_string()).strong()).fill(Color32::from_rgb(140, 42, 48))
}

// ------------------------------- Icones ------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Icon {
    Chip,
    Shield,
    Bolt,
    Gamepad,
    Refresh,
    Gear,
    Apps,
    Lock,
}

/// Icones vetoriais simples desenhados com o Painter (sem fontes/emojis/dependencias).
pub fn paint_icon(p: &egui::Painter, rect: egui::Rect, icon: Icon, color: Color32) {
    use egui::{pos2, CornerRadius, Pos2, Rect, Shape, Stroke, StrokeKind};
    let s = |x: f32| rect.left() + x * rect.width();
    let t = |y: f32| rect.top() + y * rect.height();
    let pt = |x: f32, y: f32| Pos2::new(s(x), t(y));
    let st = Stroke::new(1.5_f32, color);
    match icon {
        Icon::Chip => {
            p.rect_stroke(
                Rect::from_two_pos(pt(0.28, 0.28), pt(0.72, 0.72)),
                CornerRadius::same(2),
                st,
                StrokeKind::Inside,
            );
            p.rect_filled(
                Rect::from_two_pos(pt(0.42, 0.42), pt(0.58, 0.58)),
                CornerRadius::same(1),
                color,
            );
            for f in [0.38_f32, 0.62] {
                p.line_segment([pt(0.14, f), pt(0.28, f)], st);
                p.line_segment([pt(0.72, f), pt(0.86, f)], st);
                p.line_segment([pt(f, 0.14), pt(f, 0.28)], st);
                p.line_segment([pt(f, 0.72), pt(f, 0.86)], st);
            }
        }
        Icon::Shield => {
            let pts = vec![
                pt(0.5, 0.08),
                pt(0.86, 0.22),
                pt(0.84, 0.55),
                pt(0.5, 0.92),
                pt(0.16, 0.55),
                pt(0.14, 0.22),
            ];
            p.add(Shape::convex_polygon(pts, tint(color, 36), st));
            p.line_segment([pt(0.34, 0.5), pt(0.46, 0.63)], Stroke::new(1.8_f32, color));
            p.line_segment(
                [pt(0.46, 0.63), pt(0.68, 0.38)],
                Stroke::new(1.8_f32, color),
            );
        }
        Icon::Bolt => {
            let pts = vec![
                pt(0.58, 0.06),
                pt(0.24, 0.56),
                pt(0.45, 0.56),
                pt(0.40, 0.94),
                pt(0.76, 0.42),
                pt(0.54, 0.42),
            ];
            p.add(Shape::convex_polygon(pts, color, Stroke::NONE));
        }
        Icon::Gamepad => {
            p.rect_stroke(
                Rect::from_two_pos(pt(0.06, 0.30), pt(0.94, 0.70)),
                CornerRadius::same(7),
                st,
                StrokeKind::Inside,
            );
            p.line_segment([pt(0.22, 0.5), pt(0.36, 0.5)], st);
            p.line_segment([pt(0.29, 0.43), pt(0.29, 0.57)], st);
            p.circle_filled(pt(0.68, 0.44), 1.6, color);
            p.circle_filled(pt(0.76, 0.55), 1.6, color);
        }
        Icon::Refresh => {
            p.line_segment([pt(0.34, 0.20), pt(0.34, 0.80)], st);
            p.add(Shape::convex_polygon(
                vec![pt(0.34, 0.08), pt(0.46, 0.26), pt(0.22, 0.26)],
                color,
                Stroke::NONE,
            ));
            p.line_segment([pt(0.66, 0.20), pt(0.66, 0.80)], st);
            p.add(Shape::convex_polygon(
                vec![pt(0.66, 0.92), pt(0.78, 0.74), pt(0.54, 0.74)],
                color,
                Stroke::NONE,
            ));
        }
        Icon::Lock => {
            // Corrente (meia lua) + corpo.
            let w = rect.width();
            p.add(Shape::convex_polygon(
                vec![pt(0.26, 0.5), pt(0.74, 0.5), pt(0.74, 0.88), pt(0.26, 0.88)],
                tint(color, 40),
                st,
            ));
            p.line_segment([pt(0.34, 0.5), pt(0.34, 0.34)], st);
            p.line_segment([pt(0.66, 0.5), pt(0.66, 0.34)], st);
            // Corrente: meia lua desenhada com segmentos.
            let r = w * 0.16;
            let cy = 0.34;
            for i in 0..6 {
                let a0 = std::f32::consts::PI * (i as f32 / 6.0);
                let a1 = std::f32::consts::PI * ((i + 1) as f32 / 6.0);
                p.line_segment(
                    [
                        egui::pos2(pt(0.5, cy).x + r * a0.cos(), pt(0.5, cy).y - r * a0.sin()),
                        egui::pos2(pt(0.5, cy).x + r * a1.cos(), pt(0.5, cy).y - r * a1.sin()),
                    ],
                    st,
                );
            }
        }
        Icon::Gear => {
            let c = pt(0.5, 0.5);
            p.circle_stroke(c, rect.width() * 0.24, st);
            p.circle_filled(c, rect.width() * 0.07, color);
            for i in 0..8 {
                let a = i as f32 * std::f32::consts::TAU / 8.0;
                let (dx, dy) = (a.sin(), a.cos());
                p.line_segment(
                    [
                        pos2(
                            c.x + dx * rect.width() * 0.28,
                            c.y + dy * rect.width() * 0.28,
                        ),
                        pos2(
                            c.x + dx * rect.width() * 0.40,
                            c.y + dy * rect.width() * 0.40,
                        ),
                    ],
                    st,
                );
            }
        }
        Icon::Apps => {
            for (x, y) in [(0.18, 0.18), (0.57, 0.18), (0.18, 0.57), (0.57, 0.57)] {
                p.rect_stroke(
                    Rect::from_two_pos(pt(x, y), pt(x + 0.25, y + 0.25)),
                    CornerRadius::same(2),
                    st,
                    StrokeKind::Inside,
                );
            }
        }
    }
}

/// Item de navegacao da sidebar: icone + label a esquerda, barra de acento se selecionado e LED se ocupado.
pub fn nav_item(
    ui: &mut Ui,
    icon: Icon,
    label: &str,
    selected: bool,
    busy: bool,
) -> egui::Response {
    let (rect, resp) =
        ui.allocate_exact_size(egui::vec2(ui.available_width(), 36.0), egui::Sense::click());
    if ui.is_rect_visible(rect) {
        let p = ui.painter();
        if selected {
            p.rect_filled(rect, egui::CornerRadius::same(8), ACCENT_DIM);
            let bar = egui::Rect::from_min_size(
                egui::pos2(rect.left(), rect.top() + 8.0),
                egui::vec2(3.0, rect.height() - 16.0),
            );
            p.rect_filled(bar, egui::CornerRadius::same(2), ACCENT);
        } else if resp.hovered() {
            p.rect_filled(rect, egui::CornerRadius::same(8), CARD_HI);
        }
        let icon_color = if selected {
            ACCENT
        } else if resp.hovered() {
            TEXT
        } else {
            TEXT_SEC
        };
        let icon_rect = egui::Rect::from_min_size(
            egui::pos2(rect.left() + 16.0, rect.center().y - 8.0),
            egui::vec2(16.0, 16.0),
        );
        paint_icon(p, icon_rect, icon, icon_color);
        let text_color = if selected || resp.hovered() {
            TEXT
        } else {
            TEXT_SEC
        };
        p.text(
            egui::pos2(rect.left() + 44.0, rect.center().y),
            egui::Align2::LEFT_CENTER,
            label,
            egui::FontId::proportional(14.0),
            text_color,
        );
        if busy {
            p.circle_filled(
                egui::pos2(rect.right() - 14.0, rect.center().y),
                4.0,
                ACCENT,
            );
        }
        if resp.has_focus() {
            p.rect_stroke(
                rect,
                egui::CornerRadius::same(8),
                Stroke::new(1.0_f32, ACCENT),
                egui::StrokeKind::Inside,
            );
        }
    }
    if resp.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    resp
}

// ------------------------------- Tarefas -----------------------------------

#[derive(Clone, Default, Debug)]
pub struct Progress {
    pub done: usize,
    pub total: usize,
    pub text: String,
}

/// Resumo barato de uma tarefa em andamento (usado pelo pop-up global).
///
/// As views expõem `task_summaries()` para que o shell mostre o que esta
/// rodando em **todas** as abas, sem travar o frame: e so um clone de
/// label/tempo/progresso.
#[derive(Clone, Debug, Default)]
pub struct TaskSummary {
    /// Identificador unico da tarefa (usado para cancelar).
    pub id: String,
    /// Nome da aba de origem ("Tron", "Jogos", ...).
    pub view: &'static str,
    /// Rotulo curto ("Verificando Fulano").
    pub label: String,
    /// Tempo decorrido em segundos.
    pub elapsed_secs: f32,
    /// Progresso (barra/etapa).
    pub progress: Progress,
    /// A tarefa pode ser cancelada?
    pub cancellable: bool,
}

impl TaskSummary {
    /// Duracao formatada ("1m 20s" / "12 s").
    pub fn elapsed_text(&self) -> String {
        let s = self.elapsed_secs.max(0.0) as u32;
        if s >= 60 {
            format!("{}m {:02}s", s / 60, s % 60)
        } else {
            format!("{s} s")
        }
    }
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

    /// A thread da tarefa ainda esta rodando? (false = terminou mas a view ainda
    /// nao chamou `poll`; nao deve contar como tarefa ativa no pop-up/nav).
    pub fn running(&self) -> bool {
        !self.ctx.is_done()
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
                if ui
                    .button("Cancelar")
                    .on_hover_text("Cancela a tarefa em andamento e encerra o processo auxiliar; nada é salvo pela metade.")
                    .clicked()
                {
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

#[cfg(test)]
mod sync_tests {
    use super::*;

    #[test]
    fn estado_de_sync_bloqueia_os_demais() {
        let vazio = SyncState::default();
        assert!(!vazio.is_busy());
        assert!(!vazio.is_syncing("a"));
        assert!(!vazio.is_locked("a"));

        let s = SyncState::syncing("a");
        assert!(s.is_busy());
        assert!(
            s.is_syncing("a"),
            "a opcao que sincroniza nao esta bloqueada"
        );
        assert!(!s.is_locked("a"));
        assert!(s.is_locked("b"), "as demais opcoes ficam bloqueadas");
        assert!(s.is_locked("c"));
    }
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
    /// Quando definido (ex.: "CONFIRMAR"), o usuario precisa digitar exatamente esta palavra
    /// para liberar o botao de confirmar. Usado em acoes criticas/dificeis de desfazer (anti-burrice).
    pub require_typed: Option<String>,
    pub typed: String,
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
            require_typed: None,
            typed: String::new(),
        }
    }

    /// Marca a confirmacao como critica: exige digitar a palavra indicada.
    pub fn typed(mut self, word: &str) -> Self {
        self.require_typed = Some(word.to_string());
        self
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ConfirmAnswer {
    Pending,
    Confirmed,
    Cancelled,
}

pub fn confirm(ctx: &Context, state: &mut Option<ConfirmState>) -> ConfirmAnswer {
    confirm_with_id(ctx, state, "pc-sentinel-confirm")
}

/// Igual a `confirm`, mas com id de janela proprio (permite dois dialogos independentes,
/// ex.: o de fechamento do app sem colidir com o confirm da view ativa).
pub fn confirm_with_id(
    ctx: &Context,
    state: &mut Option<ConfirmState>,
    window_id: &'static str,
) -> ConfirmAnswer {
    let Some(s) = state.as_mut() else {
        return ConfirmAnswer::Pending;
    };
    let mut answer = ConfirmAnswer::Pending;
    egui::Window::new(RichText::new(&s.title).size(16.0).strong())
        .id(egui::Id::new(window_id))
        .collapsible(false)
        .resizable(false)
        .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
        .show(ctx, |ui| {
            ui.set_max_width(500.0);
            ui.label(RichText::new(&s.body).size(13.5));
            if let Some(word) = s.require_typed.clone() {
                ui.add_space(10.0);
                egui::Frame::new()
                    .fill(tint(ERR, 22))
                    .stroke(Stroke::new(1.0_f32, tint(ERR, 95)))
                    .corner_radius(egui::CornerRadius::same(8))
                    .inner_margin(egui::Margin::same(10))
                    .show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.label(RichText::new("Ação crítica e difícil de desfazer").color(ERR).strong().size(13.0));
                        ui.label(
                            RichText::new(format!(
                                "Para liberar o botão \"{}\", digite {word} abaixo. Isso vale como confirmação de que você leu o aviso.",
                                s.ok
                            ))
                            .size(12.5),
                        );
                        ui.add_space(4.0);
                        ui.add(
                            egui::TextEdit::singleline(&mut s.typed)
                                .hint_text(word.as_str())
                                .desired_width(260.0),
                        );
                        let ok = s.typed.trim().eq_ignore_ascii_case(&word);
                        if !s.typed.trim().is_empty() && !ok {
                            ui.label(RichText::new(format!("Digite exatamente: {word}")).color(WARN).size(11.5));
                        }
                    });
            }
            ui.add_space(12.0);
            let typed_ok = match &s.require_typed {
                Some(w) => s.typed.trim().eq_ignore_ascii_case(w),
                None => true,
            };
            ui.horizontal(|ui| {
                let btn = if s.danger {
                    danger_button(&s.ok)
                } else {
                    primary_button(&s.ok)
                };
                if ui.add_enabled(typed_ok, btn).clicked() {
                    answer = ConfirmAnswer::Confirmed;
                }
                if ui.button("Cancelar").clicked() {
                    answer = ConfirmAnswer::Cancelled;
                }
                ui.label(
                    RichText::new("Ctrl+Enter confirma · Enter/Esc cancela")
                        .color(MUTED)
                        .size(11.0),
                );
            });
        });
    let typed_ok = match &s.require_typed {
        Some(w) => s.typed.trim().eq_ignore_ascii_case(w),
        None => true,
    };
    if matches!(answer, ConfirmAnswer::Pending) {
        let (enter, ctrl) = ctx.input(|i| (i.key_pressed(egui::Key::Enter), i.modifiers.ctrl));
        if ctx.input(|i| i.key_pressed(egui::Key::Escape)) || (enter && !ctrl) {
            answer = ConfirmAnswer::Cancelled;
        } else if enter && ctrl && typed_ok {
            answer = ConfirmAnswer::Confirmed;
        }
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
                        .fill(CARD)
                        .stroke(Stroke::new(1.0_f32, color))
                        .corner_radius(egui::CornerRadius::same(8))
                        .inner_margin(egui::Margin::same(10))
                        .show(ui, |ui| {
                            ui.set_max_width(420.0);
                            ui.horizontal(|ui| {
                                ui.spacing_mut().item_spacing.x = 8.0;
                                let (dot, _) = ui.allocate_exact_size(
                                    egui::vec2(8.0, 16.0),
                                    egui::Sense::hover(),
                                );
                                ui.painter().circle_filled(dot.center(), 4.0, color);
                                ui.label(RichText::new(&t.text).color(TEXT).size(13.0));
                            });
                        });
                    ui.add_space(6.0);
                }
            });
        ctx.request_repaint_after(Duration::from_millis(400));
    }
}

