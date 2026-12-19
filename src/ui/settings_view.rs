//! View de configuracoes: chave VirusTotal (DPAPI), cota, pastas e privacidade.
use super::widgets::{self, TaskSlot, Toasts, MUTED, WARN};
use crate::core::config::{self, Config};
use crate::core::{
    hydra, paths,
    virustotal::{RateLimiter, VTClient},
};
use eframe::egui::{self, RichText};
use serde_json::json;

pub struct SettingsView {
    key_input: String,
    key_task: Option<TaskSlot<(String, String)>>,
    budget: String,
    cap: String,
    tron_path: String,
    hydra_dirs: String,
    allow_upload: bool,
    include_all: bool,
    auto_remediate: bool,
    auto_elevate: bool,
}

impl SettingsView {
    pub fn new(cfg: &Config) -> Self {
        Self {
            key_input: String::new(),
            key_task: None,
            budget: cfg.get_i64("vt_daily_budget").to_string(),
            cap: cfg.get_i64("vt_scan_cap").to_string(),
            tron_path: cfg.get_str("tron_path").unwrap_or_default(),
            hydra_dirs: cfg.get_string_list("hydra_games_dirs").join("\n"),
            allow_upload: cfg.get_bool("vt_allow_upload"),
            include_all: cfg.get_bool("vt_include_all_files"),
            auto_remediate: cfg.get_bool("auto_remediate_games"),
            auto_elevate: cfg.get_bool("auto_elevate"),
        }
    }

    pub fn busy(&self) -> bool {
        self.key_task.is_some()
    }

    pub fn ui(
        &mut self,
        ui: &mut egui::Ui,
        _ctx: &egui::Context,
        cfg: &mut Config,
        toasts: &mut Toasts,
    ) {
        let mut finished = None;
        if let Some(slot) = &mut self.key_task {
            if let Some(r) = slot.poll() {
                finished = Some(r);
            }
        }
        if let Some(r) = finished {
            self.key_task = None;
            match r {
                Ok((status, detail)) => {
                    if status == "ok" {
                        toasts.ok(format!("Chave válida: {detail}"));
                    } else {
                        toasts.err(format!("Falha ao testar a chave ({status}): {detail}"));
                    }
                }
                Err(e) => toasts.err(format!("Falha ao testar a chave: {e}")),
            }
        }

        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
            ui.heading("Configurações");
            widgets::hint(ui, "Tudo fica nesta máquina. Segredos são protegidos com DPAPI (usuário atual do Windows). Nada é enviado sem ação explícita.");
            ui.add_space(8.0);

            if let Some(slot) = &self.key_task {
                widgets::task_panel(ui, slot);
                ui.add_space(8.0);
            }

            widgets::card(ui, "VirusTotal", |ui| {
                let current = cfg.get_secret("vt_api_key");
                if current.is_empty() {
                    ui.label(RichText::new("Nenhuma chave configurada — consultas por hash e upload ficam desativados.").color(WARN).size(12.5));
                } else {
                    ui.label(RichText::new(format!("Chave atual: {}", config::mask_secret(&current))).color(MUTED).size(12.5));
                }
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.key_input)
                            .password(true)
                            .hint_text("cole aqui a chave da API gratuita")
                            .desired_width(340.0),
                    );
                    if ui.button("Salvar").clicked() {
                        let val = self.key_input.trim().to_string();
                        match cfg.set_secret("vt_api_key", &val) {
                            Ok(()) => match cfg.save() {
                                Ok(()) => {
                                    self.key_input.clear();
                                    toasts.ok("Chave salva com proteção DPAPI");
                                }
                                Err(e) => toasts.err(format!("Falha ao salvar configuração: {e}")),
                            },
                            Err(e) => toasts.err(format!("Falha ao proteger a chave: {e}")),
                        }
                    }
                    if ui.add_enabled(!current.is_empty() && self.key_task.is_none(), egui::Button::new("Testar")).clicked() {
                        let key = current.clone();
                        let budget = cfg.get_i64("vt_daily_budget").clamp(1, 5000) as u32;
                        self.key_task = Some(TaskSlot::spawn("Testar chave VirusTotal", move |ctx, _p| {
                            ctx.log("GET https://www.virustotal.com/api/v3/users/current");
                            let limiter = RateLimiter::new(4, budget, paths::vt_usage_path());
                            let client = VTClient::new(key, limiter, paths::state_db_path());
                            Ok(client.verify_key())
                        }));
                    }
                    if ui.add_enabled(!current.is_empty(), egui::Button::new("Remover")).clicked() {
                        match cfg.set_secret("vt_api_key", "").and_then(|_| cfg.save()) {
                            Ok(()) => toasts.ok("Chave removida"),
                            Err(e) => toasts.err(format!("Falha ao remover a chave: {e}")),
                        }
                    }
                });
                widgets::hint(ui, "A chave é gravada cifrada com DPAPI e não aparece em logs nem relatórios. O teste faz uma única chamada autenticada /users/current.");
            });
            ui.add_space(10.0);

            widgets::card(ui, "Cota e privacidade do VirusTotal", |ui| {
                ui.horizontal(|ui| {
                    ui.label("Orçamento diário:");
                    ui.add(egui::TextEdit::singleline(&mut self.budget).desired_width(64.0));
                    ui.label(RichText::new("consultas/dia (padrão 450)").color(MUTED).size(12.0));
                });
                ui.horizontal(|ui| {
                    ui.label("Teto por scan de jogo:");
                    ui.add(egui::TextEdit::singleline(&mut self.cap).desired_width(64.0));
                    ui.label(RichText::new("consultas (padrão 250)").color(MUTED).size(12.0));
                });
                ui.checkbox(&mut self.allow_upload, "Permitir upload de arquivos até 32 MB (opt-in)");
                ui.checkbox(&mut self.include_all, "Incluir todos os arquivos na fila do VT (padrão: só PEs e extensões de risco)");
                widgets::hint(ui, "Upload envia o conteúdo do arquivo ao VirusTotal — só acontece se marcado aqui e confirmado no scan. Padrão: apenas consulta por hash SHA-256 (nenhum conteúdo sai da máquina).");
                ui.add_space(4.0);
                if ui.button("Salvar cota").clicked() {
                    let budget = self.budget.trim().parse::<i64>().unwrap_or(450).clamp(1, 5000);
                    let cap = self.cap.trim().parse::<i64>().unwrap_or(250).clamp(1, 1000);
                    self.budget = budget.to_string();
                    self.cap = cap.to_string();
                    cfg.set("vt_daily_budget", json!(budget));
                    cfg.set("vt_scan_cap", json!(cap));
                    cfg.set("vt_allow_upload", json!(self.allow_upload));
                    cfg.set("vt_include_all_files", json!(self.include_all));
                    match cfg.save() {
                        Ok(()) => toasts.ok("Cota e privacidade salvas"),
                        Err(e) => toasts.err(format!("Falha ao salvar: {e}")),
                    }
                }
            });
            ui.add_space(10.0);

            widgets::card(ui, "Jogos e Hydra", |ui| {
                ui.checkbox(&mut self.auto_remediate, "Remediar automaticamente (NÃO recomendado)");
                widgets::hint(ui, "Padrão: nunca remover nada automaticamente. Scans de jogo usam o Defender somente para detecção (-DisableRemediation) e nunca executam o jogo.");
                ui.add_space(4.0);
                ui.label("Pastas extras de jogos (uma por linha):");
                ui.add(
                    egui::TextEdit::multiline(&mut self.hydra_dirs)
                        .desired_rows(3)
                        .desired_width(520.0)
                        .hint_text("C:\\caminho\\para\\jogos"),
                );
                ui.add_space(4.0);
                if ui.button("Salvar jogos").clicked() {
                    let dirs: Vec<String> = self
                        .hydra_dirs
                        .lines()
                        .map(|l| l.trim())
                        .filter(|l| !l.is_empty())
                        .map(|l| l.to_string())
                        .collect();
                    cfg.set("hydra_games_dirs", json!(dirs));
                    cfg.set("auto_remediate_games", json!(self.auto_remediate));
                    match cfg.save() {
                        Ok(()) => toasts.ok("Preferências de jogos salvas"),
                        Err(e) => toasts.err(format!("Falha ao salvar: {e}")),
                    }
                }
            });
            ui.add_space(10.0);

            widgets::card(ui, "TronScript", |ui| {
                ui.label("Pasta do Tron (opcional — detecção automática se vazio):");
                ui.horizontal(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.tron_path)
                            .desired_width(460.0)
                            .hint_text("ex.: C:\\caminho\\para\\tron"),
                    );
                    if ui.button("Salvar pasta").clicked() {
                        let v = self.tron_path.trim().to_string();
                        cfg.set("tron_path", if v.is_empty() { serde_json::Value::Null } else { json!(v) });
                        match cfg.save() {
                            Ok(()) => toasts.ok("Caminho do Tron salvo"),
                            Err(e) => toasts.err(format!("Falha ao salvar: {e}")),
                        }
                    }
                });
                widgets::hint(ui, "O PC Sentinel não baixa nem instala o TronScript; ele só controla uma instalação local existente e mostra o plano antes de executar.");
            });
            ui.add_space(10.0);

            widgets::card(ui, "Sistema", |ui| {
                ui.checkbox(&mut self.auto_elevate, "Pedir elevação (UAC) automaticamente ao abrir, se não estiver como administrador");
                ui.add_space(4.0);
                if ui.button("Salvar sistema").clicked() {
                    cfg.set("auto_elevate", json!(self.auto_elevate));
                    match cfg.save() {
                        Ok(()) => toasts.ok("Preferência salva"),
                        Err(e) => toasts.err(format!("Falha ao salvar: {e}")),
                    }
                }
            });
            ui.add_space(10.0);

            widgets::card(ui, "Dados e relatórios", |ui| {
                widgets::kv(ui, "Dados:", &paths::data_dir().display().to_string());
                widgets::kv(ui, "Config:", &paths::config_path().display().to_string());
                ui.add_space(4.0);
                ui.horizontal_wrapped(|ui| {
                    if ui.button("Abrir dados").clicked() {
                        open(&paths::data_dir(), toasts);
                    }
                    if ui.button("Abrir relatórios").clicked() {
                        open(&paths::reports_dir(), toasts);
                    }
                    if ui.button("Abrir backups").clicked() {
                        open(&paths::backups_dir(), toasts);
                    }
                    if ui.button("Abrir logs").clicked() {
                        open(&paths::logs_dir(), toasts);
                    }
                });
            });
            ui.add_space(10.0);

            widgets::card(ui, "Sobre", |ui| {
                widgets::kv(ui, "PC Sentinel", paths::APP_VERSION);
                widgets::kv(ui, "Licença", "MIT — código aberto");
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Repositório:").color(MUTED).size(12.5));
                    ui.hyperlink_to("github.com/slydtaz/pc-sentinel", "https://github.com/slydtaz/pc-sentinel");
                });
                widgets::hint(ui, "App local em pt-BR. Sem telemetria. Ações destrutivas pedem confirmação e geram recibo reversível quando aplicável.");
            });
            ui.add_space(12.0);
        });
    }
}

fn open(path: &std::path::Path, toasts: &mut Toasts) {
    if let Err(e) = hydra::open_folder(path) {
        toasts.err(format!("Não foi possível abrir {}: {e}", path.display()));
    }
}
