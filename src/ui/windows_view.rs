//! View das ferramentas do Windows: limpeza de temporários, disco, Defender, reparo e rede.
//! Todas as ações que tocam o sistema passam por confirmação e rodam em thread de fundo.
use super::widgets::{
    self, ConfirmAnswer, ConfirmState, LogView, TaskSlot, Toasts, ERR, MUTED, OK, WARN,
};
use crate::core::config::Config;
use crate::core::proc::{self, ProcResult};
use crate::core::scanners::fmt_bytes;
use crate::core::windows_tools::{self, CleanResult, DiskReport, DnsProbe, ScanOutcome, TempScan};
use eframe::egui::{self, RichText};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::time::{Duration, Instant};

/// Tooltip padrão dos controles que só funcionam com o app elevado.
const ADMIN_HINT: &str = "Requer administrador — use 'Elevar agora' no topo da janela.";
/// Linha curta mostrada nos cartões que têm ações travadas sem elevação.
const ADMIN_NOTE: &str = "Algumas ações exigem administrador — use 'Elevar agora'.";

/// Falha "esperada" ao limpar temporários: arquivo em uso por outro programa ou
/// protegido pelo sistema (acesso negado). Não é defeito do app nem do Windows.
fn clean_failure_benign(detail: &str) -> bool {
    let l = detail.to_lowercase();
    l.contains("acesso negado")
        || l.contains("access is denied")
        || l.contains("sendo usado")
        || l.contains("being used")
        || l.contains("os error 5")
        || l.contains("os error 32")
        || l.contains("(5)")
        || l.contains("(32)")
}

/// Resultado tipado das tarefas de fundo desta view.
enum WinTask {
    Temp(Vec<TempScan>),
    Clean(CleanResult),
    Disk(DiskReport),
    Defender { status: Value, threats: Vec<Value> },
    Signatures(Result<String, String>),
    Scan { label: String, outcome: ScanOutcome },
    RemoveThreats(Result<String, String>),
    RestorePoint(Result<String, String>),
    Proc(&'static str, ProcResult),
    DnsFlush(Result<String, String>),
    Dns(Vec<DnsProbe>),
    Net(Value),
}

/// Acao pendente de confirmação (o usuário ja confirmou, falta executar).
enum WinAction {
    CleanTemp {
        ids: Vec<String>,
    },
    DefenderScan {
        kind: String,
        detect_only: bool,
        path: Option<PathBuf>,
        label: String,
    },
    UpdateSignatures,
    RemoveThreats {
        ids: Vec<i64>,
    },
    RestorePoint,
    Dism,
    Sfc,
    Chkdsk {
        drive: String,
    },
    OptimizeVolume {
        drive: String,
    },
    Winsock,
}

/// Atualizacao automática disparada depois de uma tarefa terminar.
enum Refresh {
    Defender,
    Temp,
}

pub struct WindowsView {
    task: Option<TaskSlot<WinTask>>,
    logs: LogView,
    confirm: Option<ConfirmState>,
    pending: Option<WinAction>,
    pending_refresh: Option<Refresh>,
    loaded: bool,
    admin: bool,
    cfg_loaded: bool,

    // limpeza de temporários
    temp: Option<Vec<TempScan>>,
    temp_sel: HashSet<String>,
    last_clean: Option<CleanResult>,

    // disco
    disk_path: String,
    disk_report: Option<DiskReport>,

    // defender
    def_status: Option<Value>,
    threats: Vec<Value>,
    threat_sel: HashMap<i64, bool>,
    last_scan: Option<(String, ScanOutcome)>,
    custom_detect_only: bool,
    custom_path: String,

    // diagnostico (SMART + eventos criticos)
    disk_health: Vec<crate::core::windows_tools::DiskHealth>,
    critical_events: Vec<crate::core::windows_tools::SystemEvent>,
    diag_loading: bool,
    diag_rx: Option<
        std::sync::mpsc::Receiver<(
            Vec<crate::core::windows_tools::DiskHealth>,
            Vec<crate::core::windows_tools::SystemEvent>,
        )>,
    >,

    // reparo / sistema
    drive: String,
    last_proc: Option<(&'static str, ProcResult)>,
    pending_reboot: Vec<String>,

    // rede
    dns: Option<Vec<DnsProbe>>,
    net: Option<Value>,
    def_refreshed_at: Option<Instant>,
    temp_scanned_at: Option<Instant>,
}

impl WindowsView {
    pub fn new() -> Self {
        Self {
            task: None,
            logs: LogView::default(),
            confirm: None,
            pending: None,
            pending_refresh: None,
            disk_health: Vec::new(),
            critical_events: Vec::new(),
            diag_loading: false,
            diag_rx: None,
            loaded: false,
            admin: proc::is_admin(),
            cfg_loaded: false,
            temp: None,
            temp_sel: HashSet::new(),
            last_clean: None,
            disk_path: "C:\\".to_string(),
            disk_report: None,
            def_status: None,
            threats: Vec::new(),
            threat_sel: HashMap::new(),
            last_scan: None,
            custom_detect_only: true,
            custom_path: String::new(),
            drive: "C:".to_string(),
            last_proc: None,
            pending_reboot: windows_tools::pending_reboot_reasons(),
            def_refreshed_at: None,
            temp_scanned_at: None,
            dns: None,
            net: None,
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
            id: "windows-main".into(),
            view: "Windows",
            label: slot.label.clone(),
            elapsed_secs: slot.elapsed_secs(),
            progress: slot.progress(),
            cancellable: true,
        }]
    }

    /// Cancela a tarefa com o id informado (pop-up global).
    pub fn cancel_task(&mut self, id: &str) -> bool {
        if id == "windows-main" {
            if let Some(slot) = &self.task {
                slot.cancel();
            }
            return true;
        }
        false
    }

    /// Auto-load na abertura do app: reinício pendente (rápido) + Defender/ameaças em background.
    /// Carrega SMART + eventos criticos em background (nunca no frame).
    fn start_diag(&mut self) {
        if self.diag_loading {
            return;
        }
        self.diag_loading = true;
        let (tx, rx) = std::sync::mpsc::channel::<(
            Vec<crate::core::windows_tools::DiskHealth>,
            Vec<crate::core::windows_tools::SystemEvent>,
        )>();
        self.diag_rx = Some(rx);
        let _ = std::thread::Builder::new()
            .name("task-win-diag".into())
            .spawn(move || {
                let discos = crate::core::windows_tools::disk_health().unwrap_or_default();
                let eventos =
                    crate::core::windows_tools::recent_critical_events(14, 60).unwrap_or_default();
                let _ = tx.send((discos, eventos));
            });
    }

    pub fn preload(&mut self, _cfg: &Config) {
        self.pending_reboot = windows_tools::pending_reboot_reasons();
        self.loaded = true;
        self.start_diag();
        self.spawn_defender_refresh();
    }

    /// Ao abrir a aba Windows: revalida reinício pendente e, com cooldown, Defender e temporários.
    pub fn refresh_if_changed(&mut self, _cfg: &mut Config) {
        if !self.loaded {
            self.loaded = true;
            self.pending_reboot = windows_tools::pending_reboot_reasons();
            self.spawn_defender_refresh();
            return;
        }
        self.pending_reboot = windows_tools::pending_reboot_reasons();
        let need_def = self
            .def_refreshed_at
            .map(|t| t.elapsed() >= Duration::from_secs(30))
            .unwrap_or(true);
        let need_temp = self
            .temp_scanned_at
            .map(|t| t.elapsed() >= Duration::from_secs(120))
            .unwrap_or(true);
        if need_temp && self.pending_refresh.is_none() {
            self.pending_refresh = Some(Refresh::Temp);
        }
        if need_def && self.task.is_none() {
            self.spawn_defender_refresh();
        }
        if self.task.is_none() {
            if let Some(r) = self.pending_refresh.take() {
                match r {
                    Refresh::Temp => self.spawn_temp_scan(),
                    Refresh::Defender => self.spawn_defender_refresh(),
                }
            }
        }
    }

    pub fn ui(
        &mut self,
        ui: &mut egui::Ui,
        ctx: &egui::Context,
        cfg: &mut Config,
        toasts: &mut Toasts,
    ) {
        let mut reload_diag = false;
        // Resultado do diagnostico em background (SMART + eventos).
        if let Some(rx) = &self.diag_rx {
            if let Ok((discos, eventos)) = rx.try_recv() {
                self.disk_health = discos;
                self.critical_events = eventos;
                self.diag_loading = false;
                self.diag_rx = None;
            }
        }
        // Preferencias persistidas (lidas uma vez).
        if !self.cfg_loaded {
            self.cfg_loaded = true;
            if let Some(p) = cfg.get_str("win_disk_path") {
                self.disk_path = p;
            }
            if let Some(d) = cfg.get_str("win_drive") {
                self.drive = d;
            }
        }

        // Confirmação ANTES do ScrollArea (janela modal).
        match widgets::confirm(ctx, &mut self.confirm) {
            ConfirmAnswer::Confirmed => {
                if let Some(action) = self.pending.take() {
                    self.run_action(action);
                }
            }
            ConfirmAnswer::Cancelled => {
                self.pending = None;
            }
            ConfirmAnswer::Pending => {}
        }

        // Primeira abertura da view: status do Defender + ameaças.
        if !self.loaded {
            self.loaded = true;
            self.pending_reboot = windows_tools::pending_reboot_reasons();
            self.spawn_defender_refresh();
        }

        // Resultado da tarefa em andamento.
        let mut finished: Option<Result<WinTask, String>> = None;
        if let Some(slot) = &mut self.task {
            self.logs.extend(slot.drain_logs());
            if let Some(r) = slot.poll() {
                finished = Some(r);
            }
        }
        if let Some(res) = finished {
            if let Some(slot) = self.task.take() {
                self.logs.extend(slot.drain_logs());
            }
            crate::core::sound::play_completion(res.is_err());
            self.handle_result(res, toasts);
        }

        // Refresh pedido pela tarefa anterior (só roda com o slot livre).
        if let Some(r) = self.pending_refresh.take() {
            if self.task.is_none() {
                match r {
                    Refresh::Temp => self.spawn_temp_scan(),
                    Refresh::Defender => self.spawn_defender_refresh(),
                }
            } else {
                self.pending_refresh = Some(r);
            }
        }

        let mut persist: Option<(String, String)> = None;

        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
            ui.heading("Ferramentas do Windows");
            widgets::hint(ui, "Ações reais pedem confirmação e executam comandos nativos do Windows (PowerShell, MpCmdRun, DISM, SFC, netsh). Nada roda em segundo plano sem você pedir.");
            if !self.admin {
                ui.add_space(4.0);
                widgets::badge(ui, "Sem administrador - algumas ações exigem elevação", WARN);
                widgets::hint(ui, "Use o botão \"Elevar agora\" no topo da janela para rodar como administrador.");
            }
            ui.add_space(8.0);

            if let Some(slot) = &self.task {
                widgets::task_panel(ui, slot);
                ui.add_space(8.0);
            }

            // ------------------------- Temporários -------------------------
            widgets::card(ui, "Limpeza de temporários", |ui| {
                ui.horizontal(|ui| {
                    if ui
                        .add_enabled(self.task.is_none(), egui::Button::new(RichText::new("Analisar temporários").strong()))
                        .clicked()
                    {
                        self.spawn_temp_scan();
                    }
                    let can_clean = !self.temp_sel.is_empty() && self.task.is_none();
                    if ui.add_enabled(can_clean, widgets::danger_button("Limpar selecionados")).clicked() {
                        let mut ids: Vec<String> = self.temp_sel.iter().cloned().collect();
                        ids.sort();
                        let labels: Vec<String> = self
                            .temp
                            .as_ref()
                            .map(|cats| {
                                cats.iter()
                                    .filter(|c| ids.iter().any(|i| i == &c.category_id))
                                    .map(|c| c.label.clone())
                                    .collect()
                            })
                            .unwrap_or_default();
                        let body = format!(
                            "Categorias selecionadas: {}.\n\nOs arquivos temporários serao apagados direto do disco (não vao para a Lixeira), exceto a categoria \"Lixeira\", que usa o mecanismo do Windows (Clear-RecycleBin). Arquivos em uso serao ignorados e contados como falha.",
                            if labels.is_empty() { "(nenhuma)".to_string() } else { labels.join(", ") }
                        );
                        self.confirm = Some(ConfirmState::new("Limpar temporários", body, "Limpar", true));
                        self.pending = Some(WinAction::CleanTemp { ids });
                    }
                });
                widgets::hint(ui, "A análise varre as pastas de temporario e mede cada categoria. A limpeza apaga os arquivos listados (não vai para a Lixeira, exceto a categoria Lixeira).");

                if let Some(cats) = &self.temp {
                    let total: u64 = cats.iter().map(|c| c.bytes).sum();
                    ui.add_space(4.0);
                    widgets::kv(ui, "Total encontrado:", &fmt_bytes(total));
                    ui.add_space(4.0);
                    egui::Grid::new("win-temp-grid").num_columns(5).spacing([14.0, 6.0]).striped(true).show(ui, |ui| {
                        ui.strong("");
                        ui.strong("Categoria");
                        ui.strong("Tamanho");
                        ui.strong("Arquivos");
                        ui.strong("Permissao");
                        ui.end_row();
                        for c in cats {
                            let mut checked = self.temp_sel.contains(&c.category_id);
                            if ui.checkbox(&mut checked, "").changed() {
                                if checked {
                                    self.temp_sel.insert(c.category_id.clone());
                                } else {
                                    self.temp_sel.remove(&c.category_id);
                                }
                            }
                            ui.label(&c.label);
                            ui.label(fmt_bytes(c.bytes));
                            ui.label(c.files.to_string());
                            if c.needs_admin {
                                widgets::badge(ui, "requer admin", WARN);
                            } else {
                                ui.label(RichText::new("usuário").color(MUTED).size(12.0));
                            }
                            ui.end_row();
                        }
                    });
                } else {
                    widgets::hint(ui, "Nenhuma análise ainda. Clique em \"Analisar temporários\".");
                }

                if let Some(res) = &self.last_clean {
                    ui.add_space(6.0);
                    let benign = res.details.iter().filter(|d| clean_failure_benign(d)).count();
                    let real: Vec<&String> = res
                        .details
                        .iter()
                        .filter(|d| !clean_failure_benign(d))
                        .collect();
                    ui.horizontal(|ui| {
                        widgets::badge(ui, &format!("Liberados: {}", fmt_bytes(res.freed_bytes)), OK);
                        widgets::badge(ui, &format!("Arquivos apagados: {}", res.deleted), MUTED);
                        if benign > 0 {
                            widgets::badge(ui, &format!("Em uso/protegidos (normal): {benign}"), MUTED);
                        }
                        if !real.is_empty() {
                            widgets::badge(ui, &format!("Falhas reais: {}", real.len()), WARN);
                        }
                    });
                    if benign > 0 {
                        widgets::hint(ui, "Arquivos abertos por outros programas ou protegidos pelo sistema não foram apagados — isso é normal. Feche programas abertos e tente de novo se quiser.");
                    }
                    for d in real.iter().take(6) {
                        widgets::hint(ui, &format!("falhou: {d}"));
                    }
                }
            });
            ui.add_space(10.0);

            // ------------------------- Disco -------------------------
            widgets::card(ui, "Análise de disco", |ui| {
                ui.horizontal(|ui| {
                    ui.label("Caminho:");
                    ui.add(egui::TextEdit::singleline(&mut self.disk_path).desired_width(300.0).hint_text("C:\\"));
                    if ui.add_enabled(self.task.is_none(), egui::Button::new("Analisar disco")).on_hover_text("Percorre o caminho informado e lista as maiores pastas/arquivos (somente leitura; pode demorar em C:).").clicked() {
                        let path = self.disk_path.trim().to_string();
                        if path.is_empty() {
                            toasts.err("Informe um caminho para analisar");
                        } else {
                            persist = Some((path.clone(), self.drive.clone()));
                            self.spawn_disk_scan(path);
                        }
                    }
                });
                widgets::hint(ui, "Leitura somente: percorre o caminho e lista as pastas e os arquivos maiores. Pode demorar bastante em disco grande.");
                if let Some(rep) = &self.disk_report {
                    ui.add_space(4.0);
                    match &rep.error {
                        Some(err) => {
                            ui.label(RichText::new(format!("Erro: {err}")).color(ERR).size(12.5));
                        }
                        None => {
                            widgets::kv(ui, "Total:", &fmt_bytes(rep.total_bytes));
                            ui.add_space(4.0);
                            ui.label(RichText::new("Maiores pastas").strong().size(13.0));
                            egui::Grid::new("win-disk-dirs").num_columns(2).spacing([14.0, 4.0]).show(ui, |ui| {
                                for (name, size) in &rep.top_dirs {
                                    ui.label(RichText::new(name).size(12.0));
                                    ui.label(fmt_bytes(*size));
                                    ui.end_row();
                                }
                            });
                            ui.add_space(4.0);
                            ui.label(RichText::new("Maiores arquivos").strong().size(13.0));
                            egui::Grid::new("win-disk-files").num_columns(2).spacing([14.0, 4.0]).show(ui, |ui| {
                                for (name, size) in &rep.top_files {
                                    ui.label(RichText::new(name).size(12.0).monospace());
                                    ui.label(fmt_bytes(*size));
                                    ui.end_row();
                                }
                            });
                        }
                    }
                }
            });
            ui.add_space(10.0);

            // ------------------------- Defender: status -------------------------
            widgets::card(ui, "Microsoft Defender - status", |ui| {
                match &self.def_status {
                    Some(v) => {
                        if let Some(err) = v.get("error").and_then(|x| x.as_str()) {
                            let full = format!("Erro ao consultar o Defender: {err}");
                            ui.label(RichText::new(truncate(&full, 110)).color(ERR).size(12.5))
                                .on_hover_text(full);
                        } else {
                            let av = v.get("AntivirusEnabled").and_then(|x| x.as_bool()).unwrap_or(false);
                            let rtp = v.get("RealTimeProtectionEnabled").and_then(|x| x.as_bool()).unwrap_or(false);
                            let tamper = v.get("TamperProtected").and_then(|x| x.as_bool()).unwrap_or(false);
                            ui.horizontal(|ui| {
                                widgets::badge(ui, if av { "Antivirus: ativo" } else { "Antivirus: inativo" }, if av { OK } else { ERR });
                                widgets::badge(ui, if rtp { "Tempo real: ativo" } else { "Tempo real: inativo" }, if rtp { OK } else { ERR });
                                widgets::badge(ui, if tamper { "Anti-adulteração: ativa" } else { "Anti-adulteração: inativa" }, if tamper { OK } else { WARN });
                            });
                            ui.add_space(4.0);
                            let sig = field_str(v, "SignatureVersion");
                            let age = v.get("SignatureAgeDays").and_then(|x| x.as_i64()).unwrap_or(-1);
                            let updated = field_str(v, "SignatureLastUpdated");
                            let engine = field_str(v, "EngineVersion");
                            let mode = am_mode_label(&field_str(v, "AMRunningMode"));
                            widgets::kv(ui, "Assinaturas:", if sig.is_empty() { "-" } else { sig.as_str() });
                            widgets::kv(ui, "Última atualização:", if updated.is_empty() { "-" } else { updated.as_str() });
                            widgets::kv(ui, "Versão do motor:", if engine.is_empty() { "-" } else { engine.as_str() });
                            widgets::kv(ui, "Modo de execução:", &mode);
                            if age >= 0 {
                                let txt = if age == 1 {
                                    "1 dia".to_string()
                                } else {
                                    format!("{age} dias")
                                };
                                widgets::kv(ui, "Dias desde a atualização:", &txt);
                                // Mesmo limiar da Central de Atualizacoes (3 dias).
                                if age > 3 {
                                    widgets::badge(
                                        ui,
                                        &format!("assinaturas desatualizadas há {txt}"),
                                        WARN,
                                    );
                                } else {
                                    widgets::badge(ui, "assinaturas em dia", OK);
                                }
                            }
                        }
                    }
                    None => widgets::hint(ui, "Carregando status do Defender..."),
                }
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    if ui.add_enabled(self.task.is_none(), egui::Button::new("Atualizar status e ameaças")).on_hover_text("Consulta o Microsoft Defender agora (status e histórico de detecções). Leitura, não precisa de administrador.").clicked() {
                        self.spawn_defender_refresh();
                    }
                    let can_update = self.task.is_none() && self.admin;
                    if ui
                        .add_enabled(can_update, egui::Button::new("Atualizar assinaturas"))
                        .on_hover_text(if self.admin { "Executa Update-MpSignature (usa Windows Update; requer internet)" } else { ADMIN_HINT })
                        .clicked()
                    {
                        self.confirm = Some(ConfirmState::new(
                            "Atualizar assinaturas do Defender",
                            "Executa Update-MpSignature: o Defender baixa as definições mais recentes pelo Windows Update. Requer internet e pode levar alguns minutos.",
                            "Atualizar",
                            false,
                        ));
                        self.pending = Some(WinAction::UpdateSignatures);
                    }
                });
            });
            ui.add_space(10.0);

            // --------------------------- discos (SMART) -------------------------
            {
                let discos = self.disk_health.clone();
                let carregando = self.diag_loading;
                widgets::card(ui, "Discos físicos (SMART)", |ui| {
                    if carregando && discos.is_empty() {
                        ui.horizontal(|ui| {
                            ui.spinner();
                            widgets::hint(ui, "Consultando a saúde dos discos…");
                        });
                    }
                    if discos.is_empty() {
                        widgets::hint(
                            ui,
                            "Nenhuma informação SMART disponível (discos virtuais, RAID ou o                              PowerShell não expôs os contadores).",
                        );
                    } else {
                        for d in discos.iter() {
                            ui.horizontal(|ui| {
                                let color = match d.status_label() {
                                    "OK" => OK,
                                    "Atenção" => WARN,
                                    "Erro" => ERR,
                                    _ => MUTED,
                                };
                                widgets::badge(ui, d.status_label(), color);
                                ui.label(RichText::new(&d.nome).strong().size(13.0));
                                if !d.tipo.is_empty() {
                                    widgets::badge(ui, &d.tipo, MUTED);
                                }
                                if !d.barramento.is_empty() {
                                    widgets::badge(ui, &d.barramento, MUTED);
                                }
                            });
                            let mut info: Vec<String> = Vec::new();
                            if d.tamanho_bytes > 0 {
                                info.push(format!(
                                    "Tamanho: {}",
                                    crate::core::scanners::fmt_bytes(d.tamanho_bytes)
                                ));
                            }
                            if let Some(t) = d.temperatura {
                                info.push(format!("Temperatura: {t} °C"));
                            }
                            if let Some(w) = d.desgaste {
                                info.push(format!("Desgaste: {w}%"));
                            }
                            if !d.operacao.is_empty() {
                                info.push(format!("Operação: {}", d.operacao));
                            }
                            if !info.is_empty() {
                                widgets::hint(ui, &info.join(" · "));
                            }
                        }
                    }
                    ui.add_space(4.0);
                    if ui
                        .add_enabled(!carregando, egui::Button::new("Atualizar discos e eventos"))
                        .on_hover_text(
                            "Relê a saúde dos discos (Get-PhysicalDisk) e os eventos críticos                              recentes do log de sistema. Somente leitura, em segundo plano.",
                        )
                        .clicked()
                    {
                        reload_diag = true;
                    }
                });
                ui.add_space(10.0);
            }

            // ------------------------ eventos criticos --------------------------
            {
                let eventos = self.critical_events.clone();
                let carregando = self.diag_loading;
                widgets::card(ui, "Eventos críticos recentes (14 dias)", |ui| {
                    if carregando && eventos.is_empty() {
                        ui.horizontal(|ui| {
                            ui.spinner();
                            widgets::hint(ui, "Lendo o log de eventos do Windows…");
                        });
                    }
                    if eventos.is_empty() {
                        widgets::hint(
                            ui,
                            "Nenhum evento crítico ou de erro no log de sistema nos últimos 14 dias.",
                        );
                    } else {
                        egui::ScrollArea::vertical()
                            .max_height(220.0)
                            .auto_shrink([false, false])
                            .show(ui, |ui| {
                                egui::Grid::new("win-eventos-grid")
                                    .num_columns(4)
                                    .spacing([10.0, 3.0])
                                    .striped(true)
                                    .show(ui, |ui| {
                                        ui.strong("Quando");
                                        ui.strong("ID");
                                        ui.strong("Origem");
                                        ui.strong("Mensagem");
                                        ui.end_row();
                                        for e in eventos.iter() {
                                            ui.label(RichText::new(&e.quando).size(11.5));
                                            ui.label(RichText::new(e.id.to_string()).size(11.5));
                                            ui.label(RichText::new(&e.origem).size(11.5));
                                            let msg = truncate(&e.mensagem, 80);
                                            let color = if e.nivel_label() == "Crítico" {
                                                ERR
                                            } else {
                                                WARN
                                            };
                                            ui.add(
                                                egui::Label::new(
                                                    RichText::new(msg).size(11.5).color(color),
                                                )
                                                .wrap(),
                                            )
                                            .on_hover_text(&e.mensagem);
                                            ui.end_row();
                                        }
                                    });
                            });
                    }
                });
                ui.add_space(10.0);
            }

            // ------------------------- Defender: scans -------------------------
            widgets::card(ui, "Scans do Defender", |ui| {
                let admin = self.admin;
                let idle = self.task.is_none();
                widgets::hint(ui, "Os scans podem remediar (quarentena/remoção) automaticamente.");
                ui.add_space(4.0);
                widgets::switch_row(
                    ui,
                    "Scan de pasta: só detectar",
                    "Usa -DisableRemediation (só no scan de pasta)",
                    &mut self.custom_detect_only,
                    "No scan de pasta o Defender pode rodar com -DisableRemediation: detecta e não remove nada. Nos scans rápido e completo o MpCmdRun não aceita esse flag.",
                );
                ui.horizontal(|ui| {
                    ui.label("Pasta:");
                    ui.add(egui::TextEdit::singleline(&mut self.custom_path).desired_width(300.0).hint_text("C:\\pasta\\alvo"));
                });
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    let custom_only = self.custom_detect_only;
                    if ui.add_enabled(idle && admin, egui::Button::new("Scan rápido"))
                        .on_hover_text(if admin { "Scan rápido do Defender: pode REMEDIAR (quarentena/remover). Requer confirmação." } else { ADMIN_HINT })
                        .clicked() {
                        self.ask_scan("Scan rápido", "Quick", false, None);
                    }
                    if ui.add_enabled(idle && admin, egui::Button::new("Scan completo"))
                        .on_hover_text(if admin { "Scan completo (pode levar horas) e pode REMEDIAR arquivos. Roda em background cancelável; requer confirmação." } else { ADMIN_HINT })
                        .clicked() {
                        self.ask_scan("Scan completo", "Full", false, None);
                    }
                    if ui.add_enabled(idle && admin, egui::Button::new("Scan de pasta"))
                        .on_hover_text(if admin { "Scan do Defender na pasta informada; use 'só detectar' para evitar remoção automática." } else { ADMIN_HINT })
                        .clicked() {
                        let p = self.custom_path.trim().to_string();
                        if p.is_empty() {
                            toasts.err("Informe a pasta do scan");
                        } else {
                            self.ask_scan("Scan de pasta", "Custom", custom_only, Some(PathBuf::from(p)));
                        }
                    }
                });
                if !admin {
                    ui.add_space(4.0);
                    ui.label(RichText::new(ADMIN_NOTE).color(WARN).size(12.0));
                }
                widgets::hint(ui, "O scan completo pode levar horas; dá para cancelar pelo painel da tarefa.");

                if let Some((label, outcome)) = &self.last_scan {
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        if outcome.canceled {
                            widgets::badge(ui, &format!("{label}: cancelado"), WARN);
                        } else if outcome.timed_out {
                            widgets::badge(ui, &format!("{label}: tempo esgotado (sem cobertura)"), ERR);
                        } else if outcome.spawn_failed {
                            widgets::badge(ui, &format!("{label}: não foi possível iniciar"), ERR);
                        } else if outcome.exit_code == 0 {
                            widgets::badge(ui, &format!("{label}: concluído, nenhuma ameaça"), OK);
                        } else if outcome.exit_code == 2 {
                            widgets::badge(ui, &format!("{label}: ameaça encontrada (código 2)"), ERR);
                        } else {
                            widgets::badge(ui, &format!("{label}: falhou (código {})", outcome.exit_code), ERR);
                        }
                    });
                    if !outcome.detections.is_empty() {
                        ui.add_space(4.0);
                        ui.label(RichText::new(format!("{} detecção(ões) na saída:", outcome.detections.len())).color(ERR).strong().size(12.5));
                        for d in outcome.detections.iter().take(20) {
                            ui.label(RichText::new(format!("- {d}")).color(ERR).size(12.0));
                        }
                    }
                    if outcome.canceled {
                        ui.add_space(2.0);
                        widgets::hint(ui, "Scan cancelado: a ameaça pode não ter sido verificada por completo.");
                    }
                }
            });
            ui.add_space(10.0);

            // ------------------------- Defender: ameaças -------------------------
            widgets::card(ui, "Ameaças detectadas", |ui| {
                let admin = self.admin;
                let idle = self.task.is_none();
                if self.threats.is_empty() {
                    widgets::hint(ui, "Nenhuma ameaça ativa registrada pelo Defender.");
                } else {
                    egui::ScrollArea::vertical().max_height(200.0).auto_shrink([false, false]).show(ui, |ui| {
                        egui::Grid::new("win-threat-grid").num_columns(7).spacing([14.0, 6.0]).striped(true).show(ui, |ui| {
                            ui.strong("");
                            ui.strong("Ameaça");
                            ui.strong("Severidade");
                            ui.strong("Recursos");
                            ui.strong("Ativa");
                            ui.strong("Ação");
                            ui.strong("Detectada em");
                            ui.end_row();
                            for t in &self.threats {
                                let id = threat_id(t);
                                let mut checked = id.map(|i| self.threat_sel.get(&i).copied().unwrap_or(false)).unwrap_or(false);
                                if ui.checkbox(&mut checked, "").changed() {
                                    if let Some(i) = id {
                                        self.threat_sel.insert(i, checked);
                                    }
                                }
                                let name = field_str(t, "ThreatName");
                                ui.label(if name.is_empty() { "desconhecida" } else { name.as_str() });
                                let (sev_label, sev_color) = severity_label(field_num(t, "SeverityID"));
                                widgets::badge(ui, &sev_label, sev_color);
                                let res = field_str(t, "Resources");
                                let res_short = truncate(&res, 40);
                                if res.is_empty() {
                                    ui.label(RichText::new("-").color(MUTED).size(12.0));
                                } else {
                                    ui.label(RichText::new(res_short).size(12.0)).on_hover_text(res.clone());
                                }
                                let active = t.get("IsActive").and_then(|x| x.as_bool()).unwrap_or(false);
                                if active {
                                    widgets::badge(ui, "ativa", ERR);
                                } else {
                                    widgets::badge(ui, "inativa", MUTED);
                                }
                                let done = t.get("ActionSuccess").and_then(|x| x.as_bool());
                                match done {
                                    Some(true) => widgets::badge(ui, "removida", OK),
                                    Some(false) => widgets::badge(ui, "pendente", WARN),
                                    None => {
                                        ui.label(RichText::new("-").color(MUTED).size(12.0));
                                    }
                                }
                                let det = field_str(t, "InitialDetectionTime");
                                ui.label(if det.is_empty() { "-" } else { det.as_str() });
                                ui.end_row();
                            }
                        });
                    });
                    let selected: Vec<i64> = self
                        .threats
                        .iter()
                        .filter_map(threat_id)
                        .filter(|i| self.threat_sel.get(i).copied().unwrap_or(false))
                        .collect();
                    ui.add_space(6.0);
                    if ui.add_enabled(!selected.is_empty() && idle && admin, widgets::danger_button("Remover selecionadas"))
                        .on_hover_text(if admin { "Executa Remove-MpThreat nas detecções selecionadas. Irreversível: exige digitar CONFIRMAR." } else { ADMIN_HINT })
                        .clicked() {
                        let body = format!(
                            "O comando Remove-MpThreat será executado para {} ameaça(s) selecionada(s). A remoção é IRREVERSÍVEL: o Defender apaga as detecções e pode remover os arquivos em quarentena.",
                            selected.len()
                        );
                        self.confirm = Some(ConfirmState::new("Remover ameaças", body, "Remover", true).typed("CONFIRMAR"));
                        self.pending = Some(WinAction::RemoveThreats { ids: selected });
                    }
                }
                if !admin {
                    ui.add_space(4.0);
                    ui.label(RichText::new(ADMIN_NOTE).color(WARN).size(12.0));
                }
            });
            ui.add_space(10.0);

            // ------------------------- Reparo e sistema -------------------------
            widgets::card(ui, "Reparo e sistema", |ui| {
                let admin = self.admin;
                let idle = self.task.is_none();
                ui.horizontal(|ui| {
                    ui.label("Unidade:");
                    ui.add(egui::TextEdit::singleline(&mut self.drive).desired_width(70.0).hint_text("C:"));
                    widgets::hint(ui, "usada por CHKDSK e Otimizar volume");
                });
                ui.add_space(4.0);
                ui.horizontal_wrapped(|ui| {
                    if ui.add_enabled(idle && admin, egui::Button::new("Criar ponto de restauração"))
                        .on_hover_text(if admin { "Cria um ponto de restauração do Windows (limite de 1 a cada 24h)." } else { ADMIN_HINT })
                        .clicked() {
                        let body = "Um ponto de restauração do Windows será criado com a descrição \"PC Sentinel\". Se a Proteção do Sistema estiver desativada, o PC Sentinel tenta habilitá-la; sem permissão de administrador a criação pode falhar. Criar o ponto não altera arquivos existentes.";
                        self.confirm = Some(ConfirmState::new("Criar ponto de restauração", body, "Criar", false));
                        self.pending = Some(WinAction::RestorePoint);
                    }
                    if ui.add_enabled(idle && admin, widgets::danger_button("DISM Cleanup-Image"))
                        .on_hover_text(if admin { "DISM /Online /Cleanup-Image /StartComponentCleanup: remove componentes antigos do WinSxS." } else { ADMIN_HINT })
                        .clicked() {
                        let body = "O DISM /Online /Cleanup-Image /StartComponentCleanup vai remover componentes antigos do WinSxS. A operação é irreversível e pode levar vários minutos; arquivos que dependem de versões antigas de componentes podem ser afetados.";
                        self.confirm = Some(ConfirmState::new("DISM Cleanup-Image", body, "Executar", true).typed("CONFIRMAR"));
                        self.pending = Some(WinAction::Dism);
                    }
                    if ui.add_enabled(idle && admin, widgets::danger_button("SFC /scannow"))
                        .on_hover_text(if admin { "Verifica a integridade dos arquivos do Windows e substitui os corrompidos." } else { ADMIN_HINT })
                        .clicked() {
                        let body = "O SFC /scannow verifica a integridade dos arquivos do Windows e SUBSTITUI os corrompidos pela cópia boa do repositório. A operação altera o sistema e pode levar vários minutos.";
                        self.confirm = Some(ConfirmState::new("SFC /scannow", body, "Executar", true).typed("CONFIRMAR"));
                        self.pending = Some(WinAction::Sfc);
                    }
                    if ui.add_enabled(idle, egui::Button::new("CHKDSK (/scan)")).on_hover_text("Verifica a unidade em modo somente leitura (/scan), sem agendar reparo.").clicked() {
                        let drive = self.drive.trim().to_string();
                        let body = format!(
                            "O CHKDSK /scan vai varrer o volume {} em modo somente leitura (sem agendar reparo). A verificação pode ser demorada e usa bastante disco, mas não altera os dados.",
                            if drive.is_empty() { "C:".to_string() } else { drive.clone() }
                        );
                        self.confirm = Some(ConfirmState::new("CHKDSK (leitura)", body, "Executar", false));
                        self.pending = Some(WinAction::Chkdsk { drive });
                    }
                    if ui.add_enabled(idle && admin, widgets::danger_button("Otimizar volume"))
                        .on_hover_text(if admin { "Aplica TRIM e desfragmentação no volume escolhido." } else { ADMIN_HINT })
                        .clicked() {
                        let drive = self.drive.trim().to_string();
                        let body = format!(
                            "Otimizar-Volume vai aplicar TRIM e desfragmentação no volume {}. A operação altera o disco, pode levar vários minutos e deixa o sistema lento enquanto roda.",
                            if drive.is_empty() { "C:".to_string() } else { drive.clone() }
                        );
                        self.confirm = Some(ConfirmState::new("Otimizar volume", body, "Executar", true).typed("CONFIRMAR"));
                        self.pending = Some(WinAction::OptimizeVolume { drive });
                    }
                });
                widgets::hint(ui, "As ações de reparo exigem administrador; a saída de cada comando fica no log abaixo.");
                if !admin {
                    ui.add_space(2.0);
                    ui.label(RichText::new(ADMIN_NOTE).color(WARN).size(12.0));
                }
                if !self.pending_reboot.is_empty() {
                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        widgets::badge(ui, "Reinício pendente do Windows", WARN);
                        widgets::hint(ui, "Algumas alterações só terminam depois de reiniciar.");
                    })
                    .response
                    .on_hover_text(self.pending_reboot.join("\n"));
                    for r in &self.pending_reboot {
                        widgets::hint(ui, &format!("• {r}"));
                    }
                }

                if let Some((label, r)) = &self.last_proc {
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        if r.ok() {
                            widgets::badge(ui, &format!("{label}: concluído"), OK);
                        } else if r.canceled {
                            widgets::badge(ui, &format!("{label}: cancelado"), WARN);
                        } else if r.timed_out {
                            widgets::badge(ui, &format!("{label}: tempo esgotado"), ERR);
                        } else {
                            widgets::badge(ui, &format!("{label}: falhou (código {})", r.code), ERR);
                        }
                    });
                }
            });
            ui.add_space(10.0);

            // ------------------------- Rede -------------------------
            widgets::card(ui, "Rede", |ui| {
                ui.horizontal_wrapped(|ui| {
                    if ui.add_enabled(self.task.is_none(), egui::Button::new("Limpar cache DNS")).on_hover_text("Executa ipconfig /flushdns (rápido, não reinicia nem altera configurações).").clicked() {
                        self.task = Some(TaskSlot::spawn("Limpando cache DNS", |_ctx, _p| {
                            Ok(WinTask::DnsFlush(windows_tools::dns_flush()))
                        }));
                    }
                    if ui.add_enabled(self.task.is_none(), egui::Button::new("Benchmark DNS")).on_hover_text("Mede a latência de 4 resolvers públicos (consultas DNS reais, sem alterar configuração).").clicked() {
                        self.task = Some(TaskSlot::spawn("Benchmark DNS", |_ctx, _p| {
                            Ok(WinTask::Dns(windows_tools::dns_benchmark()))
                        }));
                    }
                    if ui.add_enabled(self.task.is_none(), egui::Button::new("Ver adaptadores")).on_hover_text("Lista adaptadores físicos ativos, IP e DNS (somente leitura).").clicked() {
                        self.task = Some(TaskSlot::spawn("Lendo adaptadores de rede", |_ctx, _p| {
                            Ok(WinTask::Net(windows_tools::net_config()))
                        }));
                    }
                    if ui.add_enabled(self.task.is_none() && self.admin, widgets::danger_button("Resetar Winsock"))
                        .on_hover_text(if self.admin { "netsh winsock reset: reinicia a pilha de sockets do Windows. Exige reiniciar o Windows depois." } else { ADMIN_HINT })
                        .clicked() {
                        let body = "O netsh winsock reset vai REINICIAR a pilha de sockets do Windows e alterar a configuração de rede. Exige REINICIAR o Windows para concluir. O PC Sentinel não reinicia sozinho: você precisa reiniciar manualmente.";
                        self.confirm = Some(ConfirmState::new("Resetar Winsock", body, "Resetar", true).typed("CONFIRMAR"));
                        self.pending = Some(WinAction::Winsock);
                    }
                });

                if let Some(probes) = &self.dns {
                    ui.add_space(4.0);
                    if probes.is_empty() {
                        widgets::hint(ui, "O benchmark não retornou resultados (sem rede ou DNS bloqueado).");
                    } else {
                        let best = probes.iter().filter(|p| p.ok).map(|p| p.ms).fold(f64::INFINITY, f64::min);
                        egui::Grid::new("win-dns-grid").num_columns(4).spacing([14.0, 6.0]).striped(true).show(ui, |ui| {
                            ui.strong("Servidor");
                            ui.strong("Provedor");
                            ui.strong("Tempo (ms)");
                            ui.strong("Resultado");
                            ui.end_row();
                            for p in probes {
                                ui.label(&p.server);
                                ui.label(&p.label);
                                ui.label(format!("{:.1}", p.ms));
                                if !p.ok {
                                    widgets::badge(ui, "falhou", ERR);
                                } else if p.ms <= best + 0.05 {
                                    widgets::badge(ui, "mais rápido", OK);
                                } else {
                                    ui.label(RichText::new("ok").color(MUTED).size(12.0));
                                }
                                ui.end_row();
                            }
                        });
                    }
                }

                if let Some(v) = &self.net {
                    ui.add_space(4.0);
                    if let Some(err) = v.get("error").and_then(|x| x.as_str()) {
                        ui.label(RichText::new(format!("Erro ao ler os adaptadores: {err}")).color(ERR).size(12.5));
                    } else {
                        let items: Vec<&Value> = match v {
                            Value::Array(a) => a.iter().collect(),
                            Value::Object(_) => vec![v],
                            _ => Vec::new(),
                        };
                        if items.is_empty() {
                            widgets::hint(ui, "Nenhum adaptador fisico ativo encontrado.");
                        } else {
                            egui::Grid::new("win-net-grid").num_columns(6).spacing([14.0, 6.0]).striped(true).show(ui, |ui| {
                                ui.strong("Nome");
                                ui.strong("Descricao");
                                ui.strong("Status");
                                ui.strong("Velocidade");
                                ui.strong("IPv4");
                                ui.strong("DNS");
                                ui.end_row();
                                for it in items {
                                    ui.label(&field_str(it, "name"));
                                    ui.label(&field_str(it, "description"));
                                    let st = field_str(it, "status");
                                    let st_col = if st.eq_ignore_ascii_case("up") { OK } else { MUTED };
                                    ui.label(RichText::new(if st.is_empty() { "-" } else { st.as_str() }).color(st_col).size(12.5));
                                    ui.label(&field_str(it, "speed"));
                                    ui.label(&field_str(it, "ipv4"));
                                    ui.label(&field_str(it, "dns"));
                                    ui.end_row();
                                }
                            });
                        }
                    }
                }
            });
            ui.add_space(10.0);

            // ------------------------- Saída -------------------------
            if !self.logs.lines.is_empty() || self.task.is_some() {
                widgets::card(ui, "Saída", |ui| {
                    self.logs.ui(ui, 180.0);
                    ui.add_space(4.0);
                    if ui.add_enabled(!self.logs.lines.is_empty(), egui::Button::new("Limpar saída")).on_hover_text("Limpa o log de saída mostrado na tela.").clicked() {
                        self.logs.clear();
                    }
                });
            }
            ui.add_space(12.0);
        });

        if let Some((p, d)) = persist {
            cfg.set("win_disk_path", json!(p));
            cfg.set("win_drive", json!(d));
            let _ = cfg.save();
        }
    }

    // ------------------------- Tarefas -------------------------

    fn spawn_temp_scan(&mut self) {
        if self.task.is_some() {
            return;
        }
        self.temp_scanned_at = Some(Instant::now());
        self.task = Some(TaskSlot::spawn("Analisando temporários", |ctx, _p| {
            ctx.log("Varrendo pastas de temporários...");
            let cats = windows_tools::scan_temp();
            let total: u64 = cats.iter().map(|c| c.bytes).sum();
            ctx.log(format!(
                "Análise concluída: {} categorias, {}",
                cats.len(),
                fmt_bytes(total)
            ));
            Ok(WinTask::Temp(cats))
        }));
    }

    fn spawn_defender_refresh(&mut self) {
        if self.task.is_some() {
            return;
        }
        self.def_refreshed_at = Some(Instant::now());
        self.task = Some(TaskSlot::spawn(
            "Consultando Microsoft Defender",
            |ctx, _p| {
                ctx.log("Lendo Get-MpComputerStatus...");
                let status = windows_tools::defender_status();
                ctx.log("Lendo histórico de detecções...");
                let threats = windows_tools::defender_threats();
                Ok(WinTask::Defender { status, threats })
            },
        ));
    }

    fn spawn_disk_scan(&mut self, path: String) {
        if self.task.is_some() {
            return;
        }
        let pb = PathBuf::from(path);
        self.task = Some(TaskSlot::spawn("Analisando disco", move |ctx, _p| {
            ctx.log(format!("Percorrendo {}...", pb.display()));
            let rep = windows_tools::analyze_disk(&pb, 15);
            ctx.log(format!("Análise concluída: {}", fmt_bytes(rep.total_bytes)));
            Ok(WinTask::Disk(rep))
        }));
    }

    fn run_action(&mut self, action: WinAction) {
        match action {
            WinAction::CleanTemp { ids } => {
                let ids2 = ids.clone();
                self.task = Some(TaskSlot::spawn("Limpando temporários", move |ctx, _p| {
                    ctx.log(format!("Apagando {} categoria(s)...", ids2.len()));
                    let r = windows_tools::clean_temp(&ids2, false);
                    let benign =
                        r.details.iter().filter(|d| clean_failure_benign(d)).count() as u64;
                    let reais = r.failed.saturating_sub(benign);
                    ctx.log(format!(
                        "Liberados: {} | apagados: {} | em uso/protegidos: {} | falhas reais: {}",
                        fmt_bytes(r.freed_bytes),
                        r.deleted,
                        benign,
                        reais
                    ));
                    Ok(WinTask::Clean(r))
                }));
            }
            WinAction::DefenderScan {
                kind,
                detect_only,
                path,
                label,
            } => {
                let kind2 = kind.clone();
                let path2 = path.clone();
                let label2 = label.clone();
                self.task = Some(TaskSlot::spawn(label.clone(), move |tctx, _p| {
                    let mut log = |l: &str| tctx.log(l);
                    let out = windows_tools::defender_scan(
                        &kind2,
                        path2.as_deref(),
                        detect_only,
                        Some(&tctx),
                        &mut log,
                    )?;
                    Ok(WinTask::Scan {
                        label: label2,
                        outcome: out,
                    })
                }));
            }
            WinAction::UpdateSignatures => {
                self.task = Some(TaskSlot::spawn(
                    "Atualizar assinaturas do Defender",
                    |tctx, _p| {
                        tctx.log("Executando Update-MpSignature...");
                        let mut log = |l: &str| tctx.log(l);
                        let r = windows_tools::defender_update_signatures(Some(&tctx), &mut log);
                        Ok(WinTask::Signatures(r))
                    },
                ));
            }
            WinAction::RemoveThreats { ids } => {
                let ids2 = ids.clone();
                self.task = Some(TaskSlot::spawn("Removendo ameaças", move |ctx, _p| {
                    ctx.log(format!("Remove-MpThreat para {} id(s)...", ids2.len()));
                    let r = windows_tools::defender_remove_threat(&ids2);
                    Ok(WinTask::RemoveThreats(r))
                }));
            }
            WinAction::RestorePoint => {
                self.task = Some(TaskSlot::spawn("Ponto de restauração", |tctx, _p| {
                    let mut log = |l: &str| tctx.log(l);
                    let r =
                        windows_tools::create_restore_point("PC Sentinel", Some(&tctx), &mut log);
                    Ok(WinTask::RestorePoint(r))
                }));
            }
            WinAction::Dism => {
                self.task = Some(TaskSlot::spawn("DISM Cleanup-Image", |tctx, _p| {
                    let mut log = |l: &str| tctx.log(l);
                    let r = windows_tools::dism_component_cleanup(Some(&tctx), &mut log);
                    Ok(WinTask::Proc("DISM Cleanup-Image", r))
                }));
            }
            WinAction::Sfc => {
                self.task = Some(TaskSlot::spawn("SFC /scannow", |tctx, _p| {
                    let mut log = |l: &str| tctx.log(l);
                    let r = windows_tools::sfc_scan(Some(&tctx), &mut log);
                    Ok(WinTask::Proc("SFC /scannow", r))
                }));
            }
            WinAction::Chkdsk { drive } => {
                let d = drive.clone();
                self.task = Some(TaskSlot::spawn("CHKDSK (leitura)", move |tctx, _p| {
                    let mut log = |l: &str| tctx.log(l);
                    let r = windows_tools::chkdsk_readonly(&d, Some(&tctx), &mut log);
                    Ok(WinTask::Proc("CHKDSK /scan", r))
                }));
            }
            WinAction::OptimizeVolume { drive } => {
                let d = drive.clone();
                self.task = Some(TaskSlot::spawn("Otimizar volume", move |tctx, _p| {
                    let mut log = |l: &str| tctx.log(l);
                    let r = windows_tools::optimize_volume(&d, Some(&tctx), &mut log);
                    Ok(WinTask::Proc("Otimizar volume", r))
                }));
            }
            WinAction::Winsock => {
                self.task = Some(TaskSlot::spawn("Reset Winsock", |tctx, _p| {
                    let mut log = |l: &str| tctx.log(l);
                    let r = windows_tools::reset_winsock(Some(&tctx), &mut log);
                    Ok(WinTask::Proc("Reset Winsock", r))
                }));
            }
        }
    }

    fn handle_result(&mut self, res: Result<WinTask, String>, toasts: &mut Toasts) {
        match res {
            Err(e) => {
                toasts.err(truncate(&format!("Falha na tarefa: {e}"), 110));
            }
            Ok(WinTask::Temp(cats)) => {
                let total: u64 = cats.iter().map(|c| c.bytes).sum();
                let n = cats.len();
                // Anti-burrice: por padrão só categorias seguras do usuário; Lixeira e pastas que exigem admin ficam desmarcadas.
                self.temp_sel = cats
                    .iter()
                    .filter(|c| !c.needs_admin && c.category_id != "recycle_bin")
                    .map(|c| c.category_id.clone())
                    .collect();
                self.temp = Some(cats);
                toasts.ok(format!(
                    "Análise de temporários: {n} categorias, {}",
                    fmt_bytes(total)
                ));
            }
            Ok(WinTask::Clean(r)) => {
                let freed = fmt_bytes(r.freed_bytes);
                let deleted = r.deleted;
                let benign = r.details.iter().filter(|d| clean_failure_benign(d)).count() as u64;
                let real_failed = r.failed.saturating_sub(benign);
                for d in &r.details {
                    if !clean_failure_benign(d) {
                        self.logs.push(format!("falhou: {d}"));
                    }
                }
                self.last_clean = Some(r);
                if real_failed == 0 {
                    if benign > 0 {
                        toasts.ok(format!(
                            "Limpeza concluída: {freed} liberados, {deleted} apagados ({benign} em uso/protegidos ignorados)"
                        ));
                    } else {
                        toasts.ok(format!(
                            "Limpeza concluída: {freed} liberados, {deleted} arquivo(s) apagado(s)"
                        ));
                    }
                } else {
                    toasts.err(format!("Limpeza concluída com {real_failed} falha(s) real(is): {freed} liberados, {deleted} apagado(s)"));
                }
                self.pending_refresh = Some(Refresh::Temp);
            }
            Ok(WinTask::Disk(rep)) => {
                let has_err = rep.error.is_some();
                self.disk_report = Some(rep);
                if has_err {
                    toasts.err("Falha na análise de disco");
                } else {
                    toasts.ok("Análise de disco concluída");
                }
            }
            Ok(WinTask::Defender { status, threats }) => {
                self.sync_threat_sel(&threats);
                self.def_status = Some(status);
                self.threats = threats;
            }
            Ok(WinTask::Signatures(r)) => {
                match r {
                    Ok(m) => toasts.ok(m),
                    Err(e) => toasts.err(truncate(
                        &format!("Falha ao atualizar assinaturas: {e}"),
                        110,
                    )),
                }
                self.pending_refresh = Some(Refresh::Defender);
            }
            Ok(WinTask::Scan { label, outcome }) => {
                let det = outcome.detections.len();
                for line in &outcome.output_tail {
                    self.logs.push(line.clone());
                }
                self.last_scan = Some((label.clone(), outcome.clone()));
                if outcome.canceled {
                    toasts.err(format!("{label}: cancelado"));
                } else if outcome.timed_out {
                    toasts.err(format!(
                        "{label}: tempo esgotado; o Defender não concluiu o scan"
                    ));
                } else if outcome.spawn_failed {
                    toasts.err(format!("{label}: não foi possível iniciar o MpCmdRun"));
                } else if outcome.exit_code == 0 {
                    toasts.ok(format!("{label}: concluído"));
                } else if outcome.exit_code == 2 {
                    toasts.err(format!("{label}: ameaça encontrada (código 2)"));
                } else {
                    toasts.err(format!(
                        "{label}: terminou com código {}",
                        outcome.exit_code
                    ));
                }
                if det > 0 {
                    toasts.err(format!("{label}: {det} detecção(ões) na saída"));
                }
                if !outcome.canceled {
                    self.pending_refresh = Some(Refresh::Defender);
                }
            }
            Ok(WinTask::RemoveThreats(r)) => {
                match r {
                    Ok(m) => toasts.ok(m),
                    Err(e) => toasts.err(truncate(&format!("Falha ao remover ameaças: {e}"), 110)),
                }
                self.pending_refresh = Some(Refresh::Defender);
            }
            Ok(WinTask::RestorePoint(r)) => match r {
                Ok(m) => toasts.ok(m),
                Err(e) => toasts.err(truncate(
                    &format!("Falha ao criar ponto de restauração: {e}"),
                    110,
                )),
            },
            Ok(WinTask::Proc(label, r)) => {
                self.pending_reboot = windows_tools::pending_reboot_reasons();
                self.last_proc = Some((label, r.clone()));
                if r.ok() {
                    toasts.ok(format!("{label}: concluído"));
                } else if r.canceled {
                    toasts.err(format!("{label}: cancelado"));
                } else if r.timed_out {
                    toasts.err(format!("{label}: tempo esgotado"));
                } else {
                    toasts.err(format!("{label}: falhou (código {})", r.code));
                }
            }
            Ok(WinTask::DnsFlush(r)) => match r {
                Ok(m) => toasts.ok(m),
                Err(e) => toasts.err(format!("Falha ao limpar o cache DNS: {e}")),
            },
            Ok(WinTask::Dns(probes)) => {
                let n = probes.len();
                self.dns = Some(probes);
                toasts.ok(format!("Benchmark DNS: {n} servidor(es) testado(s)"));
            }
            Ok(WinTask::Net(v)) => {
                let has_err = v.get("error").and_then(|x| x.as_str()).is_some();
                self.net = Some(v);
                if has_err {
                    toasts.err("Falha ao ler os adaptadores de rede");
                } else {
                    toasts.ok("Adaptadores de rede atualizados");
                }
            }
        }
    }

    fn sync_threat_sel(&mut self, threats: &[Value]) {
        let ids: Vec<i64> = threats.iter().filter_map(threat_id).collect();
        self.threat_sel.retain(|k, _| ids.contains(k));
        for id in ids {
            self.threat_sel.entry(id).or_insert(false);
        }
    }

    fn ask_scan(&mut self, label: &str, kind: &str, detect_only: bool, path: Option<PathBuf>) {
        let (title, body, danger) = if detect_only {
            (
                format!("{label} (somente detectar)"),
                "O Microsoft Defender vai varrer com MpCmdRun em modo SOMENTE DETECTAR (-DisableRemediation). Nada é removido automaticamente: o resultado aparece na tela e no log.".to_string(),
                false,
            )
        } else {
            (
                format!("{label} (com remediação)"),
                "O Microsoft Defender pode REMEDIAR automaticamente: arquivos detectados podem ser colocados em QUARANTENA ou REMOVIDOS, sem nova confirmação. Programas em uso podem ser interrompidos.".to_string(),
                true,
            )
        };
        self.confirm = Some(ConfirmState::new(title, body, "Executar", danger));
        self.pending = Some(WinAction::DefenderScan {
            kind: kind.to_string(),
            detect_only,
            path,
            label: label.to_string(),
        });
    }
}

// ------------------------------- Utilitarios -------------------------------

fn field_str(v: &Value, key: &str) -> String {
    v.get(key)
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string()
}

fn field_num(v: &Value, key: &str) -> Option<f64> {
    v.get(key).and_then(|x| x.as_f64())
}

fn threat_id(v: &Value) -> Option<i64> {
    v.get("ThreatID")
        .and_then(|x| x.as_i64())
        .or_else(|| field_num(v, "ThreatID").map(|n| n as i64))
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    let mut out: String = s.chars().take(max.saturating_sub(1)).collect();
    out.push('\u{2026}');
    out
}

/// Rotulo legivel da severidade do Defender (SeverityID) com a cor do badge.
fn severity_label(sev: Option<f64>) -> (String, eframe::egui::Color32) {
    match sev.map(|n| n as i64) {
        Some(0) => ("Desconhecida".to_string(), MUTED),
        Some(1) => ("Baixa".to_string(), MUTED),
        Some(2) => ("Média".to_string(), WARN),
        Some(3) => ("Alta".to_string(), ERR),
        Some(4) => ("Grave".to_string(), ERR),
        Some(5) => ("Crítica".to_string(), ERR),
        _ => ("—".to_string(), MUTED),
    }
}

fn am_mode_label(mode: &str) -> String {
    match mode.trim() {
        "0" => "Normal (0)".to_string(),
        "1" => "Passivo (1)".to_string(),
        "2" => "Desativado (2)".to_string(),
        "" => "-".to_string(),
        other => other.to_string(),
    }
}
