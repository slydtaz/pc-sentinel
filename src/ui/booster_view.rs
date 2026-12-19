//! View do booster reversivel: catalogo de tweaks, deteccao ao vivo, aplicacao com recibo e reversao.
use super::widgets::{
    self, ConfirmAnswer, ConfirmState, LogView, TaskSlot, Toasts, ACCENT, ERR, MUTED, OK, WARN,
};
use crate::core::config::Config;
use crate::core::safety::Receipt;
use crate::core::{booster, paths, proc, safety};
use eframe::egui::{self, RichText};
use serde_json::Value;
use std::collections::HashMap;
use std::time::{Duration, Instant};

/// Resultado de uma tarefa em background da view.
enum BoosterTask {
    Refresh {
        detect: Vec<(String, String)>,
        health: Value,
        receipts: Vec<Receipt>,
        /// Refresh silencioso (disparado depois de aplicar/reverter) nao mostra toast.
        quiet: bool,
    },
    Applied {
        title: String,
        result: Result<String, String>,
    },
    Reverted {
        title: String,
        id: String,
        result: Result<String, String>,
    },
}

/// Acao pedida pelo usuario (ainda sujeita a confirmacao).
enum BoosterAction {
    Apply(String),
    Revert(String, String),
}

/// Intencoes coletadas pela UI durante o frame (evita capturar `&mut self` dentro do ScrollArea).
#[derive(Default)]
struct Intent {
    action: Option<BoosterAction>,
    refresh: bool,
    reload_receipts: bool,
}

/// Copia editavel de um tweak, usada para montar o texto de confirmacao sem manter borrow de `self`.
struct TweakInfo {
    title: String,
    desc: String,
    risk: String,
    needs_admin: bool,
    needs_reboot: bool,
    uwp: bool,
}

pub struct BoosterView {
    catalog: Vec<booster::Tweak>,
    detect_map: HashMap<String, String>,
    health: Option<Value>,
    receipts: Vec<Receipt>,
    task: Option<TaskSlot<BoosterTask>>,
    logs: LogView,
    confirm: Option<ConfirmState>,
    pending: Option<BoosterAction>,
    admin: bool,
    loaded: bool,
    last_refresh: Option<Instant>,
}

impl BoosterView {
    pub fn new() -> Self {
        Self {
            catalog: booster::catalog(),
            detect_map: HashMap::new(),
            health: None,
            receipts: Vec::new(),
            task: None,
            logs: LogView::default(),
            confirm: None,
            pending: None,
            admin: proc::is_admin(),
            loaded: false,
            last_refresh: None,
        }
    }

    pub fn busy(&self) -> bool {
        self.task.is_some()
    }

    /// Auto-load na abertura do app: comeca a detectar tweaks + saude + recibos em background.
    pub fn preload(&mut self, _cfg: &Config) {
        if !self.loaded {
            self.loaded = true;
            self.start_refresh(false);
        }
    }

    /// Ao abrir a aba: se passou do cooldown (45 s), re-detecta tudo em background (silencioso).
    pub fn refresh_if_changed(&mut self, _cfg: &mut Config) {
        if !self.loaded {
            self.loaded = true;
            self.start_refresh(false);
            return;
        }
        if self.task.is_some() {
            return;
        }
        let stale = self
            .last_refresh
            .map(|t| t.elapsed() >= Duration::from_secs(45))
            .unwrap_or(true);
        if stale {
            self.start_refresh(true);
        }
    }

    pub fn ui(
        &mut self,
        ui: &mut egui::Ui,
        ctx: &egui::Context,
        _cfg: &mut Config,
        toasts: &mut Toasts,
    ) {
        // Primeira carga: detecta tudo em background (nunca no thread da UI).
        if !self.loaded {
            self.loaded = true;
            self.start_refresh(false);
        }

        self.poll_task(toasts);

        // Confirmacao SEMPRE antes do ScrollArea (a janela modal precisa existir antes do clique).
        match widgets::confirm(ctx, &mut self.confirm) {
            ConfirmAnswer::Confirmed => {
                if let Some(action) = self.pending.take() {
                    if self.busy() {
                        toasts.err("Aguarde a tarefa atual terminar antes de aplicar ou reverter");
                    } else {
                        self.start_action(action);
                    }
                }
            }
            ConfirmAnswer::Cancelled => {
                self.pending = None;
            }
            ConfirmAnswer::Pending => {}
        }

        // Snapshot imutavel: o ScrollArea nao pode segurar borrow de `self` enquanto o controller
        // precisa de `&mut self` para abrir confirmacoes e spawnar tarefas.
        let catalog = self.catalog.clone();
        let detect_map = self.detect_map.clone();
        let receipts = self.receipts.clone();
        let health = self.health.clone();
        let admin = self.admin;
        let busy = self.busy();

        let intent = egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| -> Intent {
                let mut intent = Intent::default();

                ui.heading("Booster reversível");
                widgets::hint(
                    ui,
                    "Tweak é um ajuste real no Windows — nada aqui é simulação. Tweaks reversíveis gravam \
                     recibo (journal) com o estado anterior em data/backups e podem ser desfeitos por ele. \
                     Remoções de pacotes UWP NÃO são reversíveis por recibo: o pacote removido não volta \
                     pelo recibo (reinstale pela Microsoft Store).",
                );
                ui.add_space(6.0);
                if admin {
                    widgets::badge(ui, "Administrador — tweaks com admin liberados", OK);
                } else {
                    widgets::badge(ui, "Sem administrador — tweaks que exigem admin ficam bloqueados", WARN);
                    widgets::hint(ui, "Use \"Elevar agora\" na barra superior para liberar os ajustes que exigem administrador.");
                }
                ui.add_space(8.0);

                // ------------------------- barra de acoes -------------------------
                ui.horizontal(|ui| {
                    if ui
                        .add_enabled(!busy, egui::Button::new(RichText::new("Atualizar tudo").strong()))
                        .clicked()
                    {
                        intent.refresh = true;
                    }
                    ui.label(
                        RichText::new(format!("{} tweaks no catálogo", catalog.len()))
                            .color(MUTED)
                            .size(12.0),
                    );
                });
                ui.add_space(8.0);

                if let Some(slot) = &self.task {
                    widgets::task_panel(ui, slot);
                    ui.add_space(8.0);
                }
                if !self.logs.lines.is_empty() {
                    self.logs.ui(ui, 120.0);
                    ui.add_space(8.0);
                }

                // ---------------------- saude do sistema ----------------------
                widgets::card(ui, "Saúde do sistema", |ui| {
                    health_card(ui, health.as_ref());
                });
                ui.add_space(10.0);

                // --------------------------- tweaks ----------------------------
                widgets::card(ui, "Tweaks do catálogo", |ui| {
                    widgets::hint(
                        ui,
                        "Cada linha mostra o estado real detectado agora no Windows. \"Aplicar\" abre uma \
                         confirmação com o risco e o que será gravado no recibo.",
                    );
                    ui.add_space(6.0);
                    let groups = group_by_category(&catalog);
                    for (cat, items) in &groups {
                        ui.add_space(6.0);
                        ui.label(RichText::new(cat.as_str()).strong().size(13.0).color(ACCENT));
                        if let Some(a) = tweak_list_ui(ui, items, &detect_map, busy, admin) {
                            intent.action = Some(a);
                        }
                    }
                });
                ui.add_space(10.0);

                // --------------------- recibos e reversao ----------------------
                widgets::card(ui, "Recibos e reversão", |ui| {
                    widgets::hint(
                        ui,
                        "Cada aplicação guardada tem um recibo em data/backups. Reverter desfaz as ações \
                         gravadas nele (valor anterior do registro, serviço, plano de energia etc.).",
                    );
                    ui.add_space(6.0);
                    if receipts.is_empty() {
                        widgets::hint(ui, "nenhum recibo — nada foi aplicado ainda");
                    } else {
                        for r in &receipts {
                            if let Some(a) = receipt_row(ui, r, busy) {
                                intent.action = Some(a);
                            }
                        }
                    }
                    ui.add_space(8.0);
                    if ui.button("Atualizar recibos").on_hover_text("Relê os recibos (journal) salvos em data/backups.").clicked() {
                        intent.reload_receipts = true;
                    }
                    widgets::hint(
                        ui,
                        "Atenção: pacotes UWP removidos não voltam pelo recibo — só pela Microsoft Store.",
                    );
                });
                ui.add_space(12.0);

                // ---------------------------- rodape ---------------------------
                ui.separator();
                ui.horizontal(|ui| {
                    if busy {
                        ui.label(RichText::new("tarefa em andamento…").color(ACCENT).size(11.5));
                    } else {
                        ui.label(RichText::new("ocioso").color(MUTED).size(11.5));
                    }
                    ui.label(
                        RichText::new(format!("· {} recibos registrados", receipts.len()))
                            .color(MUTED)
                            .size(11.5),
                    );
                });

                intent
            })
            .inner;

        if intent.reload_receipts {
            self.receipts = safety::list_receipts();
        }
        if intent.refresh {
            self.start_refresh(false);
        }
        if let Some(action) = intent.action {
            self.prepare_action(action, toasts);
        }
    }

    // --------------------------- tarefas em background ---------------------------

    /// Le o resultado da tarefa atual (se houver) e atualiza o estado da view.
    fn poll_task(&mut self, toasts: &mut Toasts) {
        let mut finished: Option<Result<BoosterTask, String>> = None;
        if let Some(slot) = &mut self.task {
            self.logs.extend(slot.drain_logs());
            if let Some(r) = slot.poll() {
                finished = Some(r);
            }
        }
        let Some(res) = finished else { return };
        if let Some(slot) = self.task.take() {
            self.logs.extend(slot.drain_logs());
        }
        match res {
            Ok(BoosterTask::Refresh {
                detect,
                health,
                receipts,
                quiet,
            }) => {
                self.detect_map = detect.into_iter().collect();
                self.health = Some(health);
                self.receipts = receipts;
                if !quiet {
                    toasts.ok(format!(
                        "Verificação concluída: {} tweaks analisados",
                        self.detect_map.len()
                    ));
                }
            }
            Ok(BoosterTask::Applied { title, result }) => {
                match result {
                    Ok(receipt_id) => toasts.ok(format!("Aplicado: {title} — recibo {receipt_id}")),
                    Err(e) => toasts.err(format!("Falha ao aplicar {title}: {e}")),
                }
                self.receipts = safety::list_receipts();
                self.start_refresh(true);
            }
            Ok(BoosterTask::Reverted { title, id, result }) => {
                match result {
                    Ok(msg) => toasts.ok(format!("Revertido: {title} — {msg}")),
                    Err(e) => toasts.err(format!("Falha ao reverter {title} ({id}): {e}")),
                }
                self.receipts = safety::list_receipts();
                self.start_refresh(true);
            }
            Err(e) => toasts.err(format!("Falha na tarefa do booster: {e}")),
        }
    }

    /// Detecta todos os tweaks + saude do sistema + recibos em background.
    fn start_refresh(&mut self, quiet: bool) {
        self.last_refresh = Some(Instant::now());
        let cat = self.catalog.clone();
        self.task = Some(TaskSlot::spawn("Verificar booster", move |tctx, p| {
            let total = cat.len().max(1);
            let mut detect: Vec<(String, String)> = Vec::with_capacity(cat.len());
            for (i, t) in cat.iter().enumerate() {
                widgets::set_progress(&p, i + 1, total, t.title);
                tctx.log(format!("Detectando: {}", t.title));
                let d = booster::detect(t);
                tctx.log(format!("  {} -> {}", t.id, d));
                detect.push((t.id.to_string(), d));
            }
            widgets::set_progress(&p, total, total, "saúde do sistema");
            tctx.log("Coletando saúde do sistema…");
            let health = booster::health();
            tctx.log("Lendo recibos…");
            let receipts = safety::list_receipts();
            Ok(BoosterTask::Refresh {
                detect,
                health,
                receipts,
                quiet,
            })
        }));
    }

    /// Aplica um tweak confirmado (gera recibo).
    fn start_apply(&mut self, id: String) {
        let title = self
            .catalog
            .iter()
            .find(|t| t.id == id)
            .map(|t| t.title.to_string())
            .unwrap_or_else(|| id.clone());
        self.task = Some(TaskSlot::spawn("Aplicar tweak", move |tctx, _p| {
            tctx.log(format!("Aplicando {title}"));
            let cat = booster::catalog();
            let Some(t) = booster::find(&cat, &id) else {
                return Err("tweak não encontrado no catálogo".to_string());
            };
            let result = booster::apply_tweak(t);
            match &result {
                Ok(rid) => tctx.log(format!("Recibo criado: {rid}")),
                Err(e) => tctx.log(format!("Falha: {e}")),
            }
            Ok(BoosterTask::Applied { title, result })
        }));
    }

    /// Reverte um recibo confirmado.
    fn start_revert(&mut self, id: String, title: String) {
        self.task = Some(TaskSlot::spawn("Reverter tweak", move |tctx, _p| {
            tctx.log(format!("Revertendo {title} ({id})"));
            let base = paths::backups_dir();
            let result = booster::revert_tweak_in(&base, &id);
            match &result {
                Ok(msg) => tctx.log(format!("Reversão concluída: {msg}")),
                Err(e) => tctx.log(format!("Falha na reversão: {e}")),
            }
            Ok(BoosterTask::Reverted { title, id, result })
        }));
    }

    fn start_action(&mut self, action: BoosterAction) {
        match action {
            BoosterAction::Apply(id) => self.start_apply(id),
            BoosterAction::Revert(id, title) => self.start_revert(id, title),
        }
    }

    /// Monta a confirmacao (nada e executado antes do clique em "Aplicar"/"Reverter").
    fn prepare_action(&mut self, action: BoosterAction, toasts: &mut Toasts) {
        match action {
            BoosterAction::Apply(id) => {
                let Some(info) = self.catalog.iter().find(|t| t.id == id).map(|t| TweakInfo {
                    title: t.title.to_string(),
                    desc: t.desc.to_string(),
                    risk: t.risk.to_string(),
                    needs_admin: t.needs_admin,
                    needs_reboot: t.needs_reboot,
                    uwp: matches!(t.action, booster::TweakAction::Uwp { .. }),
                }) else {
                    toasts.err("Tweak não encontrado no catálogo");
                    return;
                };

                let mut body = format!("{}\n\nRisco: {}", info.desc, risk_label(&info.risk));
                if info.needs_admin {
                    body.push_str("\nExige execução como administrador.");
                }
                if info.needs_reboot {
                    body.push_str("\nExige reinicialização para concluir.");
                }
                body.push_str("\n\nUm recibo será criado em data/backups e poderá ser revertido.");
                if info.uwp {
                    body.push_str(
                        "\n\nATENÇÃO: NÃO é reversível por recibo — o pacote removido não volta pelo recibo.",
                    );
                }

                let danger = info.risk != "baixo";
                self.pending = Some(BoosterAction::Apply(id));
                self.confirm = Some(ConfirmState::new(
                    format!("Aplicar: {}", info.title),
                    body,
                    "Aplicar",
                    danger,
                ));
                // Anti-burrice: remoção UWP (irreversível) e tweaks de risco alto exigem digitar CONFIRMAR.
                if info.uwp || info.risk == "alto" {
                    if let Some(c) = self.confirm.as_mut() {
                        c.require_typed = Some("CONFIRMAR".into());
                    }
                }
            }
            BoosterAction::Revert(id, title) => {
                let body = format!(
                    "Esta ação desfaz as ações gravadas no recibo usando os backups em data/backups.\n\n\
                     Recibo: {id}\n\n\
                     Se alguma ação falhar, o recibo fica com estado de erro e o que já foi revertido \
                     não volta automaticamente.",
                );
                self.pending = Some(BoosterAction::Revert(id, title.clone()));
                self.confirm = Some(ConfirmState::new(
                    format!("Reverter: {title}"),
                    body,
                    "Reverter",
                    true,
                ));
            }
        }
    }
}

// ------------------------------- helpers de UI -------------------------------

/// Agrupa o catalogo por categoria preservando a ordem de aparição.
fn group_by_category(catalog: &[booster::Tweak]) -> Vec<(String, Vec<booster::Tweak>)> {
    let mut groups: Vec<(String, Vec<booster::Tweak>)> = Vec::new();
    for t in catalog {
        match groups.iter_mut().find(|(c, _)| c.as_str() == t.category) {
            Some((_, items)) => items.push(t.clone()),
            None => groups.push((t.category.to_string(), vec![t.clone()])),
        }
    }
    groups
}

/// Desenha a lista de tweaks de uma categoria. Devolve a acao clicada (se houver).
fn tweak_list_ui(
    ui: &mut egui::Ui,
    items: &[booster::Tweak],
    detect: &HashMap<String, String>,
    busy: bool,
    admin: bool,
) -> Option<BoosterAction> {
    let mut picked: Option<BoosterAction> = None;
    for t in items {
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            ui.label(RichText::new(t.title).strong().size(13.5));
            risk_badge(ui, t.risk);
            if t.needs_admin {
                widgets::badge(ui, "admin", WARN);
            }
            if t.needs_admin && !admin {
                widgets::badge(ui, "requer admin", ERR);
            }
            if t.needs_reboot {
                widgets::badge(ui, "reinício", ACCENT);
            }
            if matches!(t.action, booster::TweakAction::Uwp { .. }) {
                widgets::badge(ui, "UWP — não reversível", ERR);
            }
        });
        widgets::hint(ui, t.desc);
        ui.horizontal(|ui| {
            ui.label(RichText::new("estado:").color(MUTED).size(12.0));
            let (txt, color) = detect_state(detect.get(t.id));
            widgets::badge(ui, txt.as_str(), color);
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let blocked = t.needs_admin && !admin;
                if ui
                    .add_enabled(!busy && !blocked, egui::Button::new("Aplicar"))
                    .clicked()
                {
                    picked = Some(BoosterAction::Apply(t.id.to_string()));
                }
                if blocked {
                    ui.label(RichText::new("requer administrador").color(ERR).size(11.5));
                }
            });
        });
        ui.separator();
    }
    picked
}

/// Uma linha de recibo. Devolve a acao de reverter (se clicada).
fn receipt_row(ui: &mut egui::Ui, r: &Receipt, busy: bool) -> Option<BoosterAction> {
    let mut picked: Option<BoosterAction> = None;
    ui.add_space(4.0);
    ui.horizontal(|ui| {
        ui.label(RichText::new(r.title.as_str()).strong().size(13.0));
        let (txt, color) = receipt_status_badge(r.status.as_str());
        widgets::badge(ui, txt, color);
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            let reversible = (r.status == "aplicado" || r.status == "erro")
                && !r.actions.is_empty()
                && !r.irreversible;
            if ui
                .add_enabled(reversible && !busy, egui::Button::new("Reverter"))
                .clicked()
            {
                picked = Some(BoosterAction::Revert(r.id.clone(), r.title.clone()));
            }
        });
    });
    widgets::mono(ui, r.id.as_str());
    let finished = r.finished_at.as_deref().unwrap_or("—");
    widgets::hint(ui, &format!("início: {} · fim: {}", r.started_at, finished));
    if r.irreversible || (r.status == "aplicado" && r.actions.is_empty()) {
        ui.label(
            RichText::new("Nenhuma ação reversível foi gravada (ex.: remoção UWP, limpeza ou flush de DNS) — o recibo não desfaz nada.")
                .color(MUTED)
                .size(11.5),
        );
    }
    if r.status == "erro" {
        if r.actions.is_empty() {
            ui.label(
                RichText::new("O recibo ficou com erro e não há ações reversíveis registradas.")
                    .color(ERR)
                    .size(11.5),
            );
        } else {
            ui.label(
                RichText::new("O recibo ficou com erro — algumas ações podem ter sido aplicadas; \"Reverter\" desfaz apenas as ações registradas.")
                    .color(ERR)
                    .size(11.5),
            );
        }
    }
    for e in &r.revert_errors {
        ui.label(
            RichText::new(format!("Falha ao reverter: {e}"))
                .color(ERR)
                .size(11.5),
        );
    }
    picked
}

/// Cartao de saude do sistema (campos do JSON produzido por `booster::health`).
fn health_card(ui: &mut egui::Ui, health: Option<&Value>) {
    let Some(v) = health else {
        widgets::hint(ui, "carregando…");
        return;
    };
    if let Some(err) = v.get("error").and_then(|x| x.as_str()) {
        ui.label(
            RichText::new(format!("Falha ao coletar dados: {err}"))
                .color(ERR)
                .size(12.5),
        );
        return;
    }

    let ram_total = v.get("ram_total_mb").and_then(|x| x.as_u64()).unwrap_or(0);
    let ram_free = v.get("ram_free_mb").and_then(|x| x.as_u64()).unwrap_or(0);
    let disk_free = v
        .get("disk_free_gb")
        .and_then(|x| x.as_f64())
        .unwrap_or(0.0);
    let disk_used = v
        .get("disk_used_gb")
        .and_then(|x| x.as_f64())
        .unwrap_or(0.0);
    let startup = v.get("startup_count").and_then(|x| x.as_u64()).unwrap_or(0);
    let defender = v
        .get("defender_on")
        .and_then(|x| x.as_bool())
        .unwrap_or(false);
    let pending = v
        .get("pending_reboot")
        .and_then(|x| x.as_bool())
        .unwrap_or(false);
    let uptime = v
        .get("uptime_seconds")
        .and_then(|x| x.as_i64())
        .unwrap_or(0);

    if ram_total > 0 {
        let pct = ((ram_free as f64 / ram_total as f64) * 100.0).clamp(0.0, 100.0);
        widgets::kv(ui, "RAM total:", &format!("{ram_total} MB"));
        widgets::kv(ui, "RAM livre:", &format!("{ram_free} MB ({pct:.0}%)"));
    }
    if disk_free > 0.0 || disk_used > 0.0 {
        widgets::kv(ui, "Disco livre:", &format!("{disk_free:.1} GB"));
        widgets::kv(ui, "Disco usado:", &format!("{disk_used:.1} GB"));
    }
    widgets::kv(ui, "Itens de inicialização:", &startup.to_string());
    widgets::kv(ui, "Ligado há:", &format_uptime(uptime));

    ui.horizontal(|ui| {
        if defender {
            widgets::badge(ui, "Defender: proteção em tempo real ativa", OK);
        } else {
            widgets::badge(ui, "Defender: proteção em tempo real inativa", ERR);
        }
        if pending {
            widgets::badge(ui, "Reinício pendente", WARN);
        } else {
            widgets::badge(ui, "Sem reinício pendente", MUTED);
        }
    });
}

fn format_uptime(secs: i64) -> String {
    if secs <= 0 {
        return "—".to_string();
    }
    let h = secs / 3600;
    let m = (secs % 3600) / 60;
    if h > 0 {
        format!("{h}h {m}min")
    } else {
        format!("{m}min")
    }
}

/// Rotulo de risco legivel (o catalogo usa "baixo" | "medio" | "alto").
fn risk_label(risk: &str) -> &'static str {
    match risk {
        "baixo" => "baixo",
        "medio" | "médio" => "médio",
        "alto" => "alto",
        _ => "desconhecido",
    }
}

fn risk_badge(ui: &mut egui::Ui, risk: &str) {
    let (label, color) = match risk {
        "baixo" => ("risco baixo", OK),
        "medio" | "médio" => ("risco médio", WARN),
        "alto" => ("risco alto", ERR),
        _ => ("risco desconhecido", MUTED),
    };
    widgets::badge(ui, label, color);
}

/// Cor do badge conforme o texto devolvido por `booster::detect`.
fn detect_state(v: Option<&String>) -> (String, egui::Color32) {
    let Some(s) = v else {
        return ("verificando…".to_string(), MUTED);
    };
    let low = s.to_lowercase();
    let color = if low.contains("erro") {
        ERR
    } else if low.contains("não encontrado") || low.contains("nao encontrado") {
        WARN
    } else if low.contains("desconhecido") {
        WARN
    } else if low.contains("não aplicado") || low.contains("nao aplicado") {
        MUTED
    } else if low.contains("aplicado") {
        OK
    } else {
        MUTED
    };
    (s.clone(), color)
}

/// Badge de status do recibo.
fn receipt_status_badge(status: &str) -> (&'static str, egui::Color32) {
    match status {
        "aplicado" => ("aplicado", OK),
        "revertido" => ("revertido", MUTED),
        "em_andamento" => ("em andamento", WARN),
        "erro" => ("erro", ERR),
        _ => ("desconhecido", MUTED),
    }
}
