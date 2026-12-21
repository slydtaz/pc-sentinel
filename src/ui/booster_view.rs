//! View do booster reversivel: catalogo de tweaks, deteccao ao vivo, aplicacao com recibo e reversao.
//!
//! Tweaks reversiveis (registro, servico, plano de energia, hibernacao, CompactOS) usam um
//! interruptor que representa o estado JA detectado no Windows:
//!   - ligar   -> aplica o tweak (mesmo fluxo de confirmacao de antes) e grava um recibo;
//!   - desligar-> reverte ao estado ANTERIOR usando o recibo mais recente do tweak.
//! Acoes sob demanda (limpeza, flush de DNS) continuam com botao "Executar agora" e a remocao
//! de pacote UWP (irreversivel) continua com botao vermelho "Remover".
use super::widgets::{
    self, ConfirmAnswer, ConfirmState, LogView, TaskSlot, Toasts, ACCENT, BORDER, CARD_HI, ERR,
    MUTED, OK, TEXT, TEXT_SEC, WARN,
};
use crate::core::config::Config;
use crate::core::safety::Receipt;
use crate::core::startup;
use crate::core::{booster, health_snapshots, paths, proc, safety};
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
    HealthReferenceSaved {
        snapshot: health_snapshots::HealthSnapshot,
    },
    HealthCompared {
        report_name: String,
    },
}

/// Acao pedida pelo usuario (ainda sujeita a confirmacao).
enum BoosterAction {
    /// Liga um tweak (switch OFF -> ON): aplica e grava um recibo.
    Apply(String),
    /// Reverte um recibo pedido explicitamente no cartao de recibos.
    Revert(String, String),
    /// Desliga um tweak ja aplicado (switch ON -> OFF): reverte o recibo mais recente dele.
    TurnOff {
        receipt_id: String,
        tweak_title: String,
    },
    /// Liga/desliga um programa de inicializacao (grava o `StartupApproved`).
    ToggleStartup {
        id: String,
        nome: String,
        comando: String,
        escopo: startup::StartupScope,
        enabled: bool,
    },
}

/// Intencoes coletadas pela UI durante o frame (evita capturar `&mut self` dentro do ScrollArea).
#[derive(Default)]
struct Intent {
    action: Option<BoosterAction>,
    refresh: bool,
    reload_receipts: bool,
    reload_startup: bool,
    capture_health_reference: bool,
    compare_health_now: bool,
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
    health_reference: Option<health_snapshots::HealthSnapshot>,
    health_reference_error: Option<String>,
    last_health_report: Option<String>,
    receipts: Vec<Receipt>,
    task: Option<TaskSlot<BoosterTask>>,
    logs: LogView,
    confirm: Option<ConfirmState>,
    pending: Option<BoosterAction>,
    admin: bool,
    loaded: bool,
    last_refresh: Option<Instant>,
    /// Id do tweak que esta aplicando/revertendo (spinner no switch dele).
    syncing: Option<String>,
    /// Programas de inicializacao (leitura do registro/pastas).
    startup_items: Vec<startup::StartupItem>,
    startup_query: String,
    startup_status_filter: Option<bool>,
}

impl BoosterView {
    pub fn new() -> Self {
        Self {
            catalog: booster::catalog(),
            detect_map: HashMap::new(),
            health: None,
            health_reference: {
                let path = paths::reports_dir().join("booster-reference.json");
                health_snapshots::load_reference(&path).ok()
            },
            health_reference_error: {
                let path = paths::reports_dir().join("booster-reference.json");
                if path.exists() {
                    health_snapshots::load_reference(&path).err()
                } else {
                    None
                }
            },
            last_health_report: None,
            receipts: Vec::new(),
            task: None,
            logs: LogView::default(),
            confirm: None,
            pending: None,
            admin: proc::is_admin(),
            loaded: false,
            last_refresh: None,
            syncing: None,
            startup_items: Vec::new(),
            startup_query: String::new(),
            startup_status_filter: None,
        }
    }

    pub fn busy(&self) -> bool {
        self.task.as_ref().map(|s| s.running()).unwrap_or(false)
    }

    /// Tarefas desta view para o pop-up global (resumo barato, sem I/O).
    pub fn task_summaries(&self) -> Vec<widgets::TaskSummary> {
        let Some(slot) = self.task.as_ref().filter(|s| s.running()) else {
            return Vec::new();
        };
        vec![widgets::TaskSummary {
            id: "booster-main".into(),
            view: "Booster",
            label: slot.label.clone(),
            elapsed_secs: slot.elapsed_secs(),
            progress: slot.progress(),
            cancellable: true,
        }]
    }

    /// Cancela a tarefa com o id informado (pop-up global).
    pub fn cancel_task(&mut self, id: &str) -> bool {
        if id == "booster-main" {
            if let Some(slot) = &self.task {
                slot.cancel();
            }
            return true;
        }
        false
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
            self.startup_items = startup::list();
        }

        self.poll_task(toasts);

        // Confirmacao SEMPRE antes do ScrollArea (a janela modal precisa existir antes do clique).
        match widgets::confirm(ctx, &mut self.confirm) {
            ConfirmAnswer::Confirmed => {
                if let Some(action) = self.pending.take() {
                    if self.busy() {
                        toasts.err("Aguarde a tarefa atual terminar antes de aplicar ou reverter");
                    } else {
                        self.start_action(action, toasts);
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
        let health_reference = self.health_reference.clone();
        let health_reference_error = self.health_reference_error.clone();
        let last_health_report = self.last_health_report.clone();
        let startup_items = self.startup_items.clone();
        let mut startup_query = self.startup_query.clone();
        let mut startup_status_filter = self.startup_status_filter;
        let admin = self.admin;
        let busy = self.busy();
        // Estado de sincronizacao: o tweak em Applying mostra spinner; os
        // demais ficam bloqueados com o cadeado.
        let sync = match &self.syncing {
            Some(id) => widgets::SyncState::syncing(id.clone()),
            None => widgets::SyncState::default(),
        };
        // Ha confirmacao aberta: os controles ficam travados para nao empilhar acoes.
        let locked = self.confirm.is_some();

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
                    ui.add_space(8.0);
                    ui.separator();
                    if let Some(reference) = &health_reference {
                        widgets::hint(
                            ui,
                            &format!("Referência salva em {}", reference.captured_at),
                        );
                    } else if let Some(error) = &health_reference_error {
                        ui.label(
                            RichText::new(format!("A referência anterior não pôde ser lida: {error}. Registre uma nova para substituí-la."))
                                .color(WARN)
                                .size(11.5),
                        );
                    } else {
                        widgets::hint(ui, "Registre uma referência antes de aplicar mudanças para comparar as métricas depois.");
                    }
                    ui.horizontal_wrapped(|ui| {
                        let label = if health_reference.is_some() || health_reference_error.is_some() {
                            "Atualizar referência"
                        } else {
                            "Registrar referência"
                        };
                        if ui
                            .add_enabled(!busy, egui::Button::new(label))
                            .on_hover_text("Salva a coleta atual em data/reports/booster-reference.json. Uma referência existente só é substituída após este clique.")
                            .clicked()
                        {
                            intent.capture_health_reference = true;
                        }
                        if ui
                            .add_enabled(!busy && health_reference.is_some(), egui::Button::new("Comparar com agora"))
                            .on_hover_text("Faz uma nova coleta e gera um relatório Markdown local. A comparação não prova causalidade.")
                            .clicked()
                        {
                            intent.compare_health_now = true;
                        }
                    });
                    if let Some(name) = &last_health_report {
                        widgets::hint(ui, &format!("Último relatório: {name} (data/reports)"));
                    }
                });
                ui.add_space(10.0);

                // --------------------------- tweaks ----------------------------
                widgets::card(ui, "Tweaks do catálogo", |ui| {
                    widgets::hint(
                        ui,
                        "Cada linha mostra o estado real detectado agora no Windows. O interruptor liga e \
                         desliga o tweak: desligar volta ao estado anterior usando o recibo gravado em \
                         data/backups. Remoções de pacotes UWP e ações sob demanda não têm interruptor.",
                    );
                    ui.add_space(6.0);
                    let groups = group_by_category(&catalog);
                    for (cat, items) in &groups {
                        ui.add_space(6.0);
                        ui.label(RichText::new(cat.as_str()).strong().size(13.0).color(ACCENT));
                        if let Some(a) =
                            tweak_list_ui(
                                ui,
                                &TweakRows {
                                    items,
                                    detect: &detect_map,
                                    receipts: &receipts,
                                    busy,
                                    admin,
                                    locked,
                                    sync: &sync,
                                },
                            )
                        {
                            intent.action = Some(a);
                        }
                    }
                });
                ui.add_space(10.0);

                // ------------------- programas de inicializacao ---------------
                widgets::card(ui, "Programas de inicialização", |ui| {
                    if startup_items.is_empty() {
                        ui.label(
                            RichText::new(
                                "Nenhum item foi lido nas fontes Run e pastas de Inicialização acessíveis. A lista não inclui tarefas agendadas ou serviços, e o acesso negado pode deixar o resultado incompleto.",
                            )
                            .color(WARN)
                            .size(12.5),
                        );
                    } else {
                        widgets::hint(
                            ui,
                            "Programas que o Windows executa ao iniciar. Desligar um item grava apenas o \
                             estado \"desabilitado\" do Windows (nada é desinstalado) e cria um recibo \
                             reversível em data/backups.",
                        );
                        ui.add_space(6.0);
                        let total = startup_items.len();
                        let ativos = startup_items.iter().filter(|i| i.enabled).count();
                        let desativados = total.saturating_sub(ativos);
                        widgets::badge(ui, &format!("{ativos} de {total} habilitados"), OK);
                        widgets::hint(
                            ui,
                            &format!("{desativados} desabilitados · busca local por nome, comando, escopo ou pasta"),
                        );
                        ui.add_space(4.0);

                        ui.horizontal_wrapped(|ui| {
                            let width = ui.available_width().min(360.0);
                            ui.add_sized(
                                [width, 30.0],
                                egui::TextEdit::singleline(&mut startup_query)
                                    .hint_text("Buscar por nome, comando ou local"),
                            );
                        });
                        ui.horizontal_wrapped(|ui| {
                            ui.label("Estado:");
                            ui.selectable_value(&mut startup_status_filter, None, "Todos");
                            ui.selectable_value(
                                &mut startup_status_filter,
                                Some(true),
                                format!("Habilitados ({ativos})"),
                            );
                            ui.selectable_value(
                                &mut startup_status_filter,
                                Some(false),
                                format!("Desabilitados ({desativados})"),
                            );
                            if !startup_query.is_empty() || startup_status_filter.is_some() {
                                if ui.small_button("Limpar filtros").clicked() {
                                    startup_query.clear();
                                    startup_status_filter = None;
                                }
                            }
                        });

                        let filtered: Vec<_> = startup_items
                            .iter()
                            .filter(|item| {
                                startup::matches_filter(
                                    item,
                                    &startup_query,
                                    startup_status_filter,
                                )
                            })
                            .collect();
                        ui.label(
                            RichText::new(format!("Exibindo {} de {total} itens", filtered.len()))
                                .color(MUTED)
                                .size(11.5),
                        );
                        ui.add_space(4.0);
                        if filtered.is_empty() {
                            widgets::hint(
                                ui,
                                "Nenhum item corresponde aos filtros. Ajuste a busca ou limpe os filtros.",
                            );
                        } else {
                            for item in filtered {
                                startup_row(ui, item, busy, admin, &mut intent);
                            }
                        }
                    }
                    ui.add_space(6.0);
                    if ui
                        .button("Atualizar inicialização")
                        .on_hover_text("Relê as chaves Run e StartupApproved do Windows (somente leitura).")
                        .clicked()
                    {
                        intent.reload_startup = true;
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

        self.startup_query = startup_query;
        self.startup_status_filter = startup_status_filter;

        if intent.capture_health_reference {
            self.start_health_reference();
        }
        if intent.compare_health_now {
            self.start_health_comparison();
        }
        if intent.reload_receipts {
            self.receipts = safety::list_receipts();
        }
        if intent.refresh {
            self.start_refresh(false);
        }
        if intent.reload_startup {
            self.startup_items = startup::list();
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
        self.syncing = None;
        crate::core::sound::play_completion(res.is_err());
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
            Ok(BoosterTask::HealthReferenceSaved { snapshot }) => {
                self.health_reference = Some(snapshot);
                self.health_reference_error = None;
                toasts.ok("Referência da saúde do sistema salva em data/reports.");
            }
            Ok(BoosterTask::HealthCompared { report_name }) => {
                self.last_health_report = Some(report_name.clone());
                toasts.ok(format!("Comparação salva: {report_name}"));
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

    fn start_health_reference(&mut self) {
        if self.task.is_some() {
            return;
        }
        let path = paths::reports_dir().join("booster-reference.json");
        self.task = Some(TaskSlot::spawn(
            "Registrar referência da saúde",
            move |tctx, _p| {
                tctx.log("Coletando a saúde atual do sistema…");
                let raw = booster::health();
                let snapshot =
                    health_snapshots::from_health_json(&raw, chrono::Local::now().to_rfc3339())?;
                health_snapshots::save_reference(&path, &snapshot)?;
                tctx.log("Referência local salva.");
                Ok(BoosterTask::HealthReferenceSaved { snapshot })
            },
        ));
    }

    fn start_health_comparison(&mut self) {
        if self.task.is_some() {
            return;
        }
        let Some(before) = self.health_reference.clone() else {
            return;
        };
        self.task = Some(TaskSlot::spawn(
            "Comparar saúde do sistema",
            move |tctx, _p| {
                tctx.log("Coletando uma nova amostra de saúde…");
                let raw = booster::health();
                let after =
                    health_snapshots::from_health_json(&raw, chrono::Local::now().to_rfc3339())?;
                let path = health_snapshots::write_comparison_report(
                    &paths::reports_dir(),
                    &before,
                    &after,
                )?;
                let report_name = path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .ok_or_else(|| "Nome do relatório inválido".to_string())?
                    .to_string();
                tctx.log(format!("Relatório salvo: {report_name}"));
                Ok(BoosterTask::HealthCompared { report_name })
            },
        ));
    }

    /// Detecta todos os tweaks + saude do sistema + recibos em background.
    fn start_refresh(&mut self, quiet: bool) {
        self.last_refresh = Some(Instant::now());
        let cat = self.catalog.clone();
        self.task = Some(TaskSlot::spawn("Verificar booster", move |tctx, p| {
            let total = cat.len().max(1);
            // Uma unica consulta para os pacotes UWP (em vez de uma por tweak).
            let tem_uwp = cat
                .iter()
                .any(|t| matches!(t.action, booster::TweakAction::Uwp { .. }));
            let uwp = if tem_uwp {
                tctx.log("Consultando os pacotes UWP instalados (1 consulta)…");
                Some(booster::UwpIndex::load())
            } else {
                None
            };
            let mut detect: Vec<(String, String)> = Vec::with_capacity(cat.len());
            for (i, t) in cat.iter().enumerate() {
                widgets::set_progress(&p, i + 1, total, t.title);
                tctx.log(format!("Detectando: {}", t.title));
                let d = match (&t.action, &uwp) {
                    (booster::TweakAction::Uwp { pattern }, Some(idx)) => {
                        booster::detect_uwp(pattern, idx)
                    }
                    _ => booster::detect(t),
                };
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
        self.syncing = Some(id.clone());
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
        self.syncing = Some(id.clone());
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

    fn start_action(&mut self, action: BoosterAction, toasts: &mut Toasts) {
        match action {
            BoosterAction::Apply(id) => self.start_apply(id),
            BoosterAction::Revert(id, title) => self.start_revert(id, title),
            BoosterAction::TurnOff {
                receipt_id,
                tweak_title,
            } => self.start_revert(receipt_id, tweak_title),
            BoosterAction::ToggleStartup {
                id,
                nome,
                comando,
                escopo,
                enabled,
            } => self.start_toggle_startup(&id, &nome, &comando, escopo, enabled, toasts),
        }
    }

    /// Liga/desliga um programa de inicializacao (grava o `StartupApproved`).
    fn start_toggle_startup(
        &mut self,
        id: &str,
        nome: &str,
        comando: &str,
        escopo: startup::StartupScope,
        enabled: bool,
        toasts: &mut Toasts,
    ) {
        let Some(item) = self.startup_items.iter().find(|i| i.id == id) else {
            return;
        };
        let item = item.clone();
        match startup::set_enabled(&item, enabled) {
            Ok(r) => {
                self.startup_items = startup::list();
                let _ = (nome, comando);
                if enabled {
                    toasts.ok(format!("Inicializacao habilitada: {nome}"));
                } else {
                    toasts.ok(format!("Inicializacao desabilitada: {nome}"));
                }
                let _ = r;
            }
            Err(e) => {
                toasts.err(format!("Falha ao alterar a inicializacao: {e}"));
            }
        }
        let _ = escopo;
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

                // Remocao de UWP e tweaks reversiveis tem textos proprios (o botao virou interruptor).
                let (title, ok) = if info.uwp {
                    (format!("Remover: {}", info.title), "Remover")
                } else {
                    (format!("Ativar: {}", info.title), "Ativar")
                };
                let danger = info.uwp || info.risk != "baixo";
                self.pending = Some(BoosterAction::Apply(id));
                self.confirm = Some(ConfirmState::new(title, body, ok, danger));
                // Anti-burrice: remoção UWP (irreversível) e tweaks de risco alto exigem digitar CONFIRMAR.
                if info.uwp || info.risk == "alto" {
                    if let Some(c) = self.confirm.as_mut() {
                        c.require_typed = Some("CONFIRMAR".into());
                    }
                }
            }
            BoosterAction::ToggleStartup {
                id,
                nome,
                comando,
                escopo,
                enabled,
            } => {
                let acao_txt = if enabled { "Habilitar" } else { "Desabilitar" };
                let mut body = format!(
                    "Vai {acao_txt} a inicializacao de \"{nome}\" no Windows.\n\n\
                     Comando: {comando}\n\n\
                     O app grava apenas o estado \"habilitado/desabilitado\" do Windows (o valor Run \
                     NUNCA e apagado, e o programa nao e desinstalado). Um recibo reversivel sera \
                     criado em data/backups.",
                );
                if escopo == startup::StartupScope::Maquina {
                    body.push_str(
                        "\n\nEste item vale para TODOS os usuarios do PC: exige execucao como \
                         administrador.",
                    );
                }
                self.pending = Some(BoosterAction::ToggleStartup {
                    id,
                    nome,
                    comando,
                    escopo,
                    enabled,
                });
                let mut c = ConfirmState::new(
                    format!("{acao_txt} inicializacao"),
                    body,
                    if enabled { "Habilitar" } else { "Desabilitar" },
                    !enabled,
                );
                if escopo == startup::StartupScope::Maquina {
                    c.require_typed = Some("CONFIRMAR".into());
                }
                self.confirm = Some(c);
            }
            BoosterAction::TurnOff {
                receipt_id,
                tweak_title,
            } => {
                let body = format!(
                    "Desligar este tweak restaura o estado anterior usando o recibo {receipt_id} \
                     (backups em data/backups); o que já foi revertido não volta.\n\n\
                     Recibo: {receipt_id}\n\n\
                     Se alguma ação falhar, o recibo fica com estado de erro e o que já foi revertido \
                     não volta automaticamente.",
                );
                self.pending = Some(BoosterAction::TurnOff {
                    receipt_id,
                    tweak_title: tweak_title.clone(),
                });
                self.confirm = Some(ConfirmState::new(
                    format!("Desligar: {tweak_title}"),
                    body,
                    "Desligar",
                    true,
                ));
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
/// Contexto das linhas de tweak (evita listas longas de argumentos).
struct TweakRows<'a> {
    items: &'a [booster::Tweak],
    detect: &'a HashMap<String, String>,
    receipts: &'a [Receipt],
    busy: bool,
    admin: bool,
    locked: bool,
    sync: &'a widgets::SyncState,
}

fn tweak_list_ui(ui: &mut egui::Ui, ctx: &TweakRows<'_>) -> Option<BoosterAction> {
    let mut picked: Option<BoosterAction> = None;
    for t in ctx.items {
        ui.add_space(6.0);
        if let Some(a) = tweak_row(ui, t, ctx.detect.get(t.id), ctx) {
            picked = Some(a);
        }
    }
    picked
}

/// Tooltip completo do tweak: o que faz, para que serve, o que se perde ao desligar/desfazer,
/// recomendação, risco e reversibilidade.
fn tweak_full_tip(t: &booster::Tweak) -> String {
    let (purpose, loss, rec) = booster::tweak_help(t.id);
    let uwp = matches!(t.action, booster::TweakAction::Uwp { .. });
    let on_demand = matches!(
        t.action,
        booster::TweakAction::TempClean | booster::TweakAction::DnsFlush
    );
    let reversivel = if uwp {
        "Não (UWP: reinstale pela Microsoft Store)"
    } else if on_demand {
        "Ação sob demanda: não há estado para desfazer"
    } else {
        "Sim, pelo recibo em data/backups"
    };
    format!(
        "{}\n\nPara que serve: {}\nO que você perde ao desligar/desfazer: {}\nRecomendação: {}\nRisco: {}\nPrecisa de administrador: {}\nPrecisa reiniciar: {}\nRecuperável: {}",
        t.desc,
        purpose,
        loss,
        rec,
        t.risk,
        if t.needs_admin { "sim" } else { "não" },
        if t.needs_reboot { "sim" } else { "não" },
        reversivel
    )
}

/// Mini-cartao de um tweak: titulo + badges a esquerda, controle a direita e estado detectado
/// em selo compacto (o texto bruto do `detect` fica no tooltip do selo).
fn tweak_row(
    ui: &mut egui::Ui,
    t: &booster::Tweak,
    detected: Option<&String>,
    ctx: &TweakRows<'_>,
) -> Option<BoosterAction> {
    let TweakRows {
        receipts,
        busy,
        admin,
        locked,
        sync,
        ..
    } = *ctx;
    let uwp = matches!(t.action, booster::TweakAction::Uwp { .. });
    let on_demand = matches!(
        t.action,
        booster::TweakAction::TempClean | booster::TweakAction::DnsFlush
    );
    let blocked_admin = t.needs_admin && !admin;
    let state = detect_applied_state(t, detected.map(|s| s.as_str()));
    // Sem recibo nao ha como desfazer: o interruptor fica travado e o motivo vai no tooltip.
    let receipt = if uwp || on_demand {
        None
    } else {
        active_receipt(receipts, t.id)
    };

    let full_tip = tweak_full_tip(t);
    let action = egui::Frame::new()
        .fill(CARD_HI)
        .stroke(egui::Stroke::new(1.0_f32, BORDER))
        .corner_radius(egui::CornerRadius::same(8))
        .inner_margin(egui::Margin::symmetric(10, 8))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            let mut acao: Option<BoosterAction> = None;

            // ------------------------- titulo + controle -------------------------
            ui.horizontal(|ui| {
                ui.label(RichText::new(t.title).strong().size(13.5).color(TEXT))
                    .on_hover_text(&full_tip);
                risk_badge(ui, t.risk);
                if t.needs_admin {
                    widgets::badge(ui, "admin", WARN);
                }
                if blocked_admin {
                    widgets::badge(ui, "requer admin", ERR);
                }
                if t.needs_reboot {
                    widgets::badge(ui, "reinício", ACCENT);
                }
                if uwp {
                    widgets::badge(ui, "UWP — não reversível", ERR);
                }
                acao = ui
                    .with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        tweak_control(
                            ui,
                            t,
                            detected,
                            state,
                            receipt,
                            busy,
                            locked,
                            blocked_admin,
                            sync,
                        )
                    })
                    .inner;
            });
            ui.add_space(2.0);

            // ------------------------ descricao + estado -------------------------
            ui.horizontal(|ui| {
                let curto = short_desc(t.desc, 92);
                ui.label(RichText::new(&curto).size(11.5).color(TEXT_SEC))
                    .on_hover_text(&full_tip);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if state == Some(true) && receipt.is_none() && !uwp && !on_demand {
                        badge_tip(
                            ui,
                            "sem recibo",
                            WARN,
                            "Ativo fora do PC Sentinel — sem recibo para desfazer automaticamente.",
                        );
                    }
                    state_badge(ui, t, detected, state);
                })
                .inner
            });
            acao
        })
        .inner;
    action
}

/// Controle da direita da linha: interruptor (tweak reversivel), botao "Remover" (UWP) ou
/// botao "Executar agora" (acao sob demanda).
fn tweak_control(
    ui: &mut egui::Ui,
    t: &booster::Tweak,
    detected: Option<&String>,
    state: Option<bool>,
    receipt: Option<&Receipt>,
    busy: bool,
    locked: bool,
    blocked_admin: bool,
    sync: &widgets::SyncState,
) -> Option<BoosterAction> {
    #[allow(clippy::too_many_arguments)]
    let mut picked: Option<BoosterAction> = None;
    let uwp = matches!(t.action, booster::TweakAction::Uwp { .. });
    let on_demand = matches!(
        t.action,
        booster::TweakAction::TempClean | booster::TweakAction::DnsFlush
    );

    // ------------------------------ remocao UWP ------------------------------
    if uwp {
        let removed = detect_removed(detected);
        let tip = if removed {
            "Pacote já removido — a remoção não é reversível por recibo.".to_string()
        } else if detected.is_none() {
            "Verificando o estado no Windows…".to_string()
        } else {
            "Remove o pacote UWP do usuário. Irreversível: o recibo não reinstala o pacote \
             (reinstale pela Microsoft Store)."
                .to_string()
        };
        let enabled = !busy && !locked && !removed && detected.is_some();
        if ui
            .add_enabled(enabled, widgets::danger_button("Remover"))
            .on_hover_text(format!("{tip}\n\n{}", tweak_full_tip(t)))
            .clicked()
        {
            picked = Some(BoosterAction::Apply(t.id.to_string()));
        }
        return picked;
    }

    // --------------------------- acao sob demanda ----------------------------
    if on_demand {
        let enabled = !busy && !locked;
        if ui
            .add_enabled(enabled, egui::Button::new("Executar agora"))
            .on_hover_text(
                "Executa agora. Não é um estado liga/desliga: o recibo registra o \
                            resultado, mas não há o que desfazer.",
            )
            .clicked()
        {
            picked = Some(BoosterAction::Apply(t.id.to_string()));
        }
        return picked;
    }

    // ------------------------- tweak reversivel -----------------------------
    match state {
        // Estado desconhecido: o interruptor fica apagado e desabilitado.
        None => {
            let tip = match detected {
                None => "Verificando o estado no Windows…".to_string(),
                Some(raw) => format!("Não foi possível detectar o estado: {raw}"),
            };
            switch_readonly_with(ui, false, &tip, sync.is_syncing(t.id), sync.is_locked(t.id));
        }
        // Desligado: ligar aplica o tweak (com confirmacao).
        Some(false) => {
            let tip = if blocked_admin {
                "Requer execução como administrador — use \"Elevar agora\" na barra superior."
                    .to_string()
            } else if busy {
                "Aguarde a tarefa atual terminar.".to_string()
            } else if locked {
                "Há uma confirmação aberta — conclua ou cancele antes de continuar.".to_string()
            } else {
                format!(
                    "Ligar {}. Grava um recibo em data/backups e pede confirmação antes de aplicar.",
                    t.title
                )
            };
            if blocked_admin || busy || locked {
                switch_readonly_with(ui, false, &tip, sync.is_syncing(t.id), sync.is_locked(t.id));
            } else {
                let mut on = false;
                let resp = widgets::switch_with_sync(
                    ui,
                    &mut on,
                    sync.is_syncing(t.id),
                    sync.is_locked(t.id),
                )
                .on_hover_text(format!("{tip}\n\n{}", tweak_full_tip(t)));
                if resp.changed() && on {
                    picked = Some(BoosterAction::Apply(t.id.to_string()));
                }
            }
        }
        // Ligado: desligar volta ao estado anterior usando o recibo mais recente.
        Some(true) => {
            let Some(r) = receipt else {
                switch_readonly(
                    ui,
                    true,
                    "Ativo fora do PC Sentinel — sem recibo para desfazer automaticamente",
                );
                return picked;
            };
            let tip = if busy {
                "Aguarde a tarefa atual terminar.".to_string()
            } else if locked {
                "Há uma confirmação aberta — conclua ou cancele antes de continuar.".to_string()
            } else {
                format!(
                    "Desligar {}. Volta ao estado anterior usando o recibo {} (data/backups).",
                    t.title, r.id
                )
            };
            if busy || locked {
                switch_readonly_with(ui, true, &tip, sync.is_syncing(t.id), sync.is_locked(t.id));
            } else {
                let mut on = true;
                let resp = widgets::switch_with_sync(
                    ui,
                    &mut on,
                    sync.is_syncing(t.id),
                    sync.is_locked(t.id),
                )
                .on_hover_text(format!("{tip}\n\n{}", tweak_full_tip(t)));
                if resp.changed() && !on {
                    picked = Some(BoosterAction::TurnOff {
                        receipt_id: r.id.clone(),
                        tweak_title: t.title.to_string(),
                    });
                }
            }
        }
    }
    picked
}

/// Selo compacto do estado detectado. O texto bruto devolvido por `booster::detect` fica no hover.
fn state_badge(
    ui: &mut egui::Ui,
    t: &booster::Tweak,
    detected: Option<&String>,
    state: Option<bool>,
) {
    let uwp = matches!(t.action, booster::TweakAction::Uwp { .. });
    let on_demand = matches!(
        t.action,
        booster::TweakAction::TempClean | booster::TweakAction::DnsFlush
    );
    let raw = detected.map(|s| s.as_str()).unwrap_or("");
    let erro = raw.to_lowercase().starts_with("erro");

    let (txt, color) = if uwp {
        if detect_removed(detected) {
            ("Removido (não reversível)", MUTED)
        } else if detected.is_none() {
            ("verificando…", MUTED)
        } else if erro {
            ("erro ao detectar", ERR)
        } else {
            ("instalado", ACCENT)
        }
    } else if on_demand {
        ("sob demanda", MUTED)
    } else {
        match state {
            Some(true) => ("aplicado", OK),
            Some(false) => ("não aplicado", MUTED),
            None => {
                if detected.is_none() {
                    ("verificando…", MUTED)
                } else {
                    ("indisponível", WARN)
                }
            }
        }
    };
    badge_tip(ui, txt, color, raw);
}

/// Selo visual com tooltip (o `widgets::badge` nao devolve Response, entao o selo do estado
/// detectado e desenhado aqui para exibir o texto bruto no hover).
fn badge_tip(ui: &mut egui::Ui, text: &str, color: egui::Color32, tip: &str) -> egui::Response {
    let r = egui::Frame::new()
        .fill(widgets::tint(color, 34))
        .stroke(egui::Stroke::new(1.0_f32, widgets::tint(color, 95)))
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
    if tip.is_empty() {
        r.response
    } else {
        r.response.on_hover_text(tip)
    }
}

/// Interruptor visual sem interacao (estado bloqueado): mostra a posicao em tons apagados.
fn switch_readonly(ui: &mut egui::Ui, on: bool, tip: &str) {
    switch_readonly_with(ui, on, tip, false, false)
}

/// Interruptor desabilitado, com marcador de sincronizacao/bloqueio.
fn switch_readonly_with(ui: &mut egui::Ui, on: bool, tip: &str, syncing: bool, locked: bool) {
    if syncing {
        ui.spinner();
    } else if locked {
        let (r, _) = ui.allocate_exact_size(egui::vec2(12.0, 12.0), egui::Sense::hover());
        widgets::paint_icon(ui.painter(), r, widgets::Icon::Lock, widgets::MUTED);
        ui.label(RichText::new("bloqueado").size(10.5).color(widgets::MUTED));
    }
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(40.0, 22.0), egui::Sense::hover());
    if ui.is_rect_visible(rect) {
        let p = ui.painter();
        let track = if on {
            widgets::tint(OK, 110)
        } else {
            widgets::tint(MUTED, 70)
        };
        p.rect_filled(rect, egui::CornerRadius::same(11), track);
        let knob_x = rect.left() + 11.0 + (rect.width() - 22.0) * if on { 1.0 } else { 0.0 };
        p.circle_filled(
            egui::pos2(knob_x, rect.center().y),
            8.5,
            widgets::tint(TEXT, 130),
        );
    }
    resp.on_hover_text(tip);
}

/// Recibo ativo mais recente do tweak (permite desfazer a aplicacao).
/// `list_receipts` ordena do mais novo para o mais antigo: o primeiro achado e o mais recente.
fn active_receipt<'a>(receipts: &'a [Receipt], tweak_id: &str) -> Option<&'a Receipt> {
    receipts.iter().find(|r| {
        r.tweak_id == tweak_id
            && (r.status == "aplicado" || r.status == "erro")
            && !r.actions.is_empty()
    })
}

/// Estado do tweak segundo o texto devolvido por `booster::detect`.
/// `Some(true)` = tweak aplicado, `Some(false)` = inativo, `None` = desconhecido/indisponivel.
fn detect_applied_state(t: &booster::Tweak, detected: Option<&str>) -> Option<bool> {
    let raw = detected?;
    let low = raw.to_lowercase();
    match &t.action {
        // Servico: aplicado = serviço desabilitado ("Disabled / Stopped").
        booster::TweakAction::Service { .. } => {
            if low.contains("não encontrado")
                || low.contains("nao encontrado")
                || low.starts_with("erro")
            {
                None
            } else if low.contains("disabled") {
                Some(true)
            } else {
                Some(false)
            }
        }
        // UWP e acoes sob demanda nao usam interruptor.
        booster::TweakAction::Uwp { .. }
        | booster::TweakAction::TempClean
        | booster::TweakAction::DnsFlush => None,
        // Plano de energia: aplicado = "Alto Desempenho ativo".
        booster::TweakAction::PowerHigh => {
            if low.starts_with("erro") || low.contains("desconhecido") {
                None
            } else if low.contains("alto desempenho ativo") {
                Some(true)
            } else {
                Some(false)
            }
        }
        // Hibernacao: o tweak desliga a hibernacao, entao aplicado = "Hibernacao desligada".
        booster::TweakAction::HibernateOff => {
            if low.starts_with("erro") || low.contains("desconhecido") {
                None
            } else if low.contains("desligada") {
                Some(true)
            } else {
                Some(false)
            }
        }
        // Registro e CompactOS: "Aplicado" / "Nao aplicado".
        booster::TweakAction::Reg { .. } | booster::TweakAction::CompactOs => {
            if low.starts_with("erro") {
                None
            } else if low.contains("não aplicado") || low.contains("nao aplicado") {
                Some(false)
            } else if low.contains("aplicado") {
                Some(true)
            } else {
                None
            }
        }
    }
}

/// O pacote UWP ja foi removido? (o `detect` responde "Nao instalado").
fn detect_removed(detected: Option<&String>) -> bool {
    let Some(s) = detected else { return false };
    let low = s.to_lowercase();
    low.contains("não instalado") || low.contains("nao instalado")
}

/// Descricao curta (uma linha) para o mini-cartao; o texto completo fica no tooltip.
fn short_desc(desc: &str, max: usize) -> String {
    let flat = desc.replace(['\n', '\r'], " ");
    let flat = flat.split_whitespace().collect::<Vec<_>>().join(" ");
    if flat.chars().count() <= max {
        flat
    } else {
        let cut: String = flat.chars().take(max).collect();
        format!("{cut}…")
    }
}

/// Uma linha de recibo. Devolve a acao de reverter (se clicada).
fn receipt_row(ui: &mut egui::Ui, r: &Receipt, busy: bool) -> Option<BoosterAction> {
    let mut picked: Option<BoosterAction> = None;
    egui::Frame::new()
        .fill(CARD_HI)
        .stroke(egui::Stroke::new(1.0_f32, BORDER))
        .corner_radius(egui::CornerRadius::same(8))
        .inner_margin(egui::Margin::symmetric(10, 8))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(RichText::new(r.title.as_str()).strong().size(13.0).color(TEXT));
                let (txt, color) = receipt_status_badge(r.status.as_str());
                widgets::badge(ui, txt, color);
                widgets::badge(ui, r.tweak_id.as_str(), MUTED);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let reversible = (r.status == "aplicado" || r.status == "erro")
                        && !r.actions.is_empty()
                        && !r.irreversible;
                    if ui
                        .add_enabled(reversible && !busy, egui::Button::new("Reverter"))
                        .on_hover_text(
                            "Desfaz as ações gravadas neste recibo usando os backups em data/backups.",
                        )
                        .clicked()
                    {
                        picked = Some(BoosterAction::Revert(r.id.clone(), r.title.clone()));
                    }
                });
            });
            ui.add_space(2.0);
            let finished = r.finished_at.as_deref().unwrap_or("—");
            ui.label(
                RichText::new(format!("{} · início: {} · fim: {}", r.id, r.started_at, finished))
                    .monospace()
                    .size(11.0)
                    .color(MUTED),
            );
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
        });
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

    let ram_total = v.get("ram_total_mb").and_then(|x| x.as_u64());
    let ram_free = v.get("ram_free_mb").and_then(|x| x.as_u64());
    let disk_free = v.get("disk_free_gb").and_then(|x| x.as_f64());
    let disk_used = v.get("disk_used_gb").and_then(|x| x.as_f64());
    let startup = v.get("startup_count").and_then(|x| x.as_u64());
    let defender = v.get("defender_on").and_then(|x| x.as_bool());
    let pending = v.get("pending_reboot").and_then(|x| x.as_bool());
    let uptime = v.get("uptime_seconds").and_then(|x| x.as_i64());

    let ram_free_text = match (ram_total, ram_free) {
        (Some(total), Some(free)) if total > 0 => {
            let pct = ((free as f64 / total as f64) * 100.0).clamp(0.0, 100.0);
            format!("{free} MB ({pct:.0}%)")
        }
        (_, value) => display_u64_metric(value, " MB"),
    };
    widgets::kv(ui, "RAM total:", &display_u64_metric(ram_total, " MB"));
    widgets::kv(ui, "RAM livre:", &ram_free_text);
    widgets::kv(ui, "Disco livre:", &display_f64_metric(disk_free, " GB"));
    widgets::kv(ui, "Disco usado:", &display_f64_metric(disk_used, " GB"));
    widgets::kv(
        ui,
        "Itens de inicialização:",
        &startup
            .map(|value| value.to_string())
            .unwrap_or_else(|| "Não disponível".to_string()),
    );
    widgets::kv(
        ui,
        "Ligado há:",
        &uptime
            .map(format_uptime)
            .unwrap_or_else(|| "Não disponível".to_string()),
    );

    ui.horizontal_wrapped(|ui| {
        match defender {
            Some(true) => widgets::badge(ui, "Defender: proteção em tempo real ativa", OK),
            Some(false) => widgets::badge(ui, "Defender: proteção em tempo real inativa", ERR),
            None => widgets::badge(ui, "Defender: estado indisponível", WARN),
        }
        match pending {
            Some(true) => widgets::badge(ui, "Reinício pendente", WARN),
            Some(false) => widgets::badge(ui, "Sem reinício pendente", MUTED),
            None => widgets::badge(ui, "Reinício: estado indisponível", WARN),
        }
    });
}

fn display_u64_metric(value: Option<u64>, unit: &str) -> String {
    value
        .map(|number| format!("{number}{unit}"))
        .unwrap_or_else(|| "Não disponível".to_string())
}

fn display_f64_metric(value: Option<f64>, unit: &str) -> String {
    value
        .map(|number| format!("{number:.1}{unit}"))
        .unwrap_or_else(|| "Não disponível".to_string())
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

/// Linha de um programa de inicializacao (switch + comando truncado).
fn startup_row(
    ui: &mut egui::Ui,
    item: &startup::StartupItem,
    busy: bool,
    admin: bool,
    intent: &mut Intent,
) {
    let mut ligado = item.enabled;
    ui.horizontal(|ui| {
        let (exe, args) = startup::parse_command_line(&item.command);
        let resp = widgets::switch(ui, &mut ligado);
        resp.on_hover_text(format!(
            "Comando: {}\nChave: {}\n\nDesligar grava apenas o estado \"desabilitado\" do Windows \
             (o valor Run nunca é apagado) e cria um recibo reversível.",
            item.command, item.source
        ));
        ui.add_space(4.0);
        ui.label(RichText::new(&item.name).strong().size(13.0));
        widgets::badge(ui, item.scope.label(), MUTED);
        if !item.can_toggle {
            widgets::badge(ui, "somente leitura", MUTED);
        }
        if !exe.is_empty() {
            ui.label(
                RichText::new(ellipsis(&exe, 46))
                    .monospace()
                    .size(11.0)
                    .color(MUTED),
            )
            .on_hover_text(format!(
                "{}{}",
                exe,
                if args.is_empty() {
                    String::new()
                } else {
                    format!(" {args}")
                }
            ));
        }
        let pode =
            !busy && item.can_toggle && (item.scope != startup::StartupScope::Maquina || admin);
        let resp = ui.add_enabled(
            pode,
            egui::Button::new(if ligado { "Desligar" } else { "Ligar" }),
        );
        let resp = resp.on_hover_text(
            "Grava o estado de inicialização do Windows e cria um recibo reversível. \
             Itens da máquina exigem administrador (digite CONFIRMAR).",
        );
        if resp.clicked() && ligado != item.enabled {
            intent.action = Some(BoosterAction::ToggleStartup {
                id: item.id.clone(),
                nome: item.name.clone(),
                comando: item.command.clone(),
                escopo: item.scope,
                enabled: ligado,
            });
        }
    });
    ui.add_space(2.0);
}

/// Corta textos longos mantendo o original no tooltip.
fn ellipsis(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_string();
    }
    let mut out: String = text.chars().take(max.saturating_sub(1)).collect();
    out.push('…');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// Tweak real do catalogo (garante que os ids usados nos testes existem).
    fn tweak(id: &str) -> booster::Tweak {
        booster::catalog()
            .into_iter()
            .find(|t| t.id == id)
            .unwrap_or_else(|| panic!("tweak {id} ausente do catalogo"))
    }

    fn recibo(id: &str, tweak_id: &str, status: &str, com_acoes: bool) -> Receipt {
        Receipt {
            id: id.to_string(),
            tweak_id: tweak_id.to_string(),
            title: tweak_id.to_string(),
            status: status.to_string(),
            started_at: "2026-12-19T10:00:00+00:00".to_string(),
            finished_at: Some("2026-12-19T10:00:05+00:00".to_string()),
            actions: if com_acoes {
                vec![json!({"action": "reg_set", "key": "HKCU\\X", "name": "Y"})]
            } else {
                Vec::new()
            },
            irreversible: false,
            revert_errors: Vec::new(),
        }
    }

    #[test]
    fn detect_mapeia_registro_para_o_estado_do_interruptor() {
        let t = tweak("menu_delay");
        assert_eq!(detect_applied_state(&t, Some("Aplicado")), Some(true));
        assert_eq!(
            detect_applied_state(&t, Some("Não aplicado (atual: 120)")),
            Some(false)
        );
        assert_eq!(detect_applied_state(&t, Some("Não aplicado")), Some(false));
        // Erro real (sem permissao, etc.): estado desconhecido -> interruptor desabilitado.
        assert_eq!(detect_applied_state(&t, Some("Erro: acesso negado")), None);
        // Ainda nao detectado.
        assert_eq!(detect_applied_state(&t, None), None);
    }

    #[test]
    fn detect_mapeia_servico_desabilitado_para_aplicado() {
        let t = tweak("svc_diagtrack");
        assert_eq!(
            detect_applied_state(&t, Some("Disabled / Stopped")),
            Some(true)
        );
        assert_eq!(
            detect_applied_state(&t, Some("Manual / Running")),
            Some(false)
        );
        assert_eq!(
            detect_applied_state(&t, Some("Serviço não encontrado")),
            None
        );
    }

    #[test]
    fn detect_mapeia_energia_hibernacao_e_compactos() {
        let power = tweak("power_high");
        assert_eq!(
            detect_applied_state(&power, Some("Alto Desempenho ativo")),
            Some(true)
        );
        assert_eq!(
            detect_applied_state(&power, Some("Outro plano ativo (692d8a11)")),
            Some(false)
        );
        assert_eq!(detect_applied_state(&power, Some("Desconhecido")), None);

        let hib = tweak("hibernate_off");
        assert_eq!(
            detect_applied_state(&hib, Some("Hibernação desligada")),
            Some(true)
        );
        assert_eq!(
            detect_applied_state(&hib, Some("Hibernação ativa")),
            Some(false)
        );
        assert_eq!(detect_applied_state(&hib, Some("Desconhecido")), None);

        let compact = tweak("compactos");
        assert_eq!(detect_applied_state(&compact, Some("Aplicado")), Some(true));
        assert_eq!(
            detect_applied_state(&compact, Some("Não aplicado")),
            Some(false)
        );
        assert_eq!(detect_applied_state(&compact, Some("Desconhecido")), None);
    }

    #[test]
    fn uwp_e_acoes_sob_demanda_nao_usam_interruptor() {
        let uwp = tweak("uwp_weather");
        assert_eq!(detect_applied_state(&uwp, Some("Instalado")), None);
        assert_eq!(detect_applied_state(&uwp, Some("Não instalado")), None);
        assert!(detect_removed(Some(&"Não instalado".to_string())));
        assert!(!detect_removed(Some(&"Instalado".to_string())));

        let temp = tweak("temp_clean");
        assert_eq!(detect_applied_state(&temp, Some("Sob demanda")), None);
        let dns = tweak("dns_flush");
        assert_eq!(detect_applied_state(&dns, Some("Sob demanda")), None);
    }

    #[test]
    fn recibo_ativo_escolhe_o_mais_recente_com_acoes() {
        let r1 = recibo("antigo", "menu_delay", "aplicado", true);
        let r2 = recibo("novo", "menu_delay", "aplicado", true);
        let lista = vec![r2, r1];
        let achado = active_receipt(&lista, "menu_delay").expect("recibo ativo");
        assert_eq!(achado.id, "novo");
    }

    #[test]
    fn recibo_ativo_ignora_revertido_sem_acoes_e_outros_tweaks() {
        // Revertido: nao da mais para desligar.
        let revertido = recibo("r1", "menu_delay", "revertido", true);
        // Sem acoes gravadas: nada a desfazer.
        let sem_acoes = recibo("r2", "menu_delay", "aplicado", false);
        // Outro tweak.
        let outro = recibo("r3", "game_mode", "aplicado", true);
        // Em andamento: aplicacao ainda nao terminou.
        let em_andamento = recibo("r4", "menu_delay", "em_andamento", true);
        let lista = vec![revertido, sem_acoes, outro, em_andamento];
        assert!(active_receipt(&lista, "menu_delay").is_none());

        // Com erro e acoes: ainda da para tentar desfazer.
        let com_erro = vec![recibo("r5", "menu_delay", "erro", true)];
        let achado = active_receipt(&com_erro, "menu_delay").expect("recibo com erro");
        assert_eq!(achado.id, "r5");
    }

    #[test]
    fn descricao_curta_corta_sem_quebrar_o_texto() {
        assert_eq!(short_desc("abc   def", 20), "abc def");
        let longo = "x".repeat(120);
        let corto = short_desc(&longo, 10);
        assert_eq!(corto.chars().count(), 11); // 10 + reticencias
        assert!(corto.ends_with('…'));
    }
}
