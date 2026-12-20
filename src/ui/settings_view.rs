//! View de configuracoes: chaves do VirusTotal (DPAPI), cota, pastas e privacidade.
use super::widgets::{self, TaskSlot, Toasts, ERR, MUTED, OK, WARN};
use crate::core::config::{self, Config};
use crate::core::{
    hydra, paths,
    virustotal::{KeyPool, KeySlot, RateLimiter, VT_API_BASE, VT_RPM},
};
use eframe::egui::{self, RichText};
use serde_json::json;
use std::collections::HashMap;

/// Resultado do teste de uma chave: (id, status, detalhe).
type KeyTest = (String, String, String);

pub struct SettingsView {
    /// Chave nova (a digitando; nunca e gravada em log).
    key_input: String,
    /// Rotulo opcional da chave nova.
    label_input: String,
    /// Teste de chaves em andamento (todas ou uma selecionada).
    key_task: Option<TaskSlot<Vec<KeyTest>>>,
    /// Ultimo resultado por chave: id -> (status, detalhe).
    key_states: HashMap<String, (String, String)>,
    budget: String,
    cap: String,
    tron_path: String,
    hydra_dirs: String,
    allow_upload: bool,
    include_all: bool,
    auto_remediate: bool,
    auto_elevate: bool,
    /// Carimbo do config.json na ultima carga (recarrega se mudar por fora).
    cfg_stamp: Option<(u64, u64)>,
}

impl SettingsView {
    pub fn new(cfg: &Config) -> Self {
        Self {
            key_input: String::new(),
            label_input: String::new(),
            key_task: None,
            key_states: HashMap::new(),
            budget: cfg.get_i64("vt_daily_budget").to_string(),
            cap: cfg.get_i64("vt_scan_cap").to_string(),
            tron_path: cfg.get_str("tron_path").unwrap_or_default(),
            hydra_dirs: cfg.get_string_list("hydra_games_dirs").join("\n"),
            allow_upload: cfg.get_bool("vt_allow_upload"),
            include_all: cfg.get_bool("vt_include_all_files"),
            auto_remediate: cfg.get_bool("auto_remediate_games"),
            auto_elevate: cfg.get_bool("auto_elevate"),
            cfg_stamp: cfg_stamp(&cfg.path),
        }
    }

    pub fn busy(&self) -> bool {
        self.key_task.is_some()
    }

    /// Recarrega os campos quando o `config.json` muda por fora (mtime/tamanho).
    /// O texto da chave que estiver sendo digitado NAO e sobrescrito.
    pub fn refresh_if_changed(&mut self, cfg: &mut Config) {
        let stamp = cfg_stamp(&cfg.path);
        if stamp == self.cfg_stamp {
            return;
        }
        self.cfg_stamp = stamp;
        self.budget = cfg.get_i64("vt_daily_budget").to_string();
        self.cap = cfg.get_i64("vt_scan_cap").to_string();
        self.tron_path = cfg.get_str("tron_path").unwrap_or_default();
        self.hydra_dirs = cfg.get_string_list("hydra_games_dirs").join("\n");
        self.allow_upload = cfg.get_bool("vt_allow_upload");
        self.include_all = cfg.get_bool("vt_include_all_files");
        self.auto_remediate = cfg.get_bool("auto_remediate_games");
        self.auto_elevate = cfg.get_bool("auto_elevate");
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
                Ok(list) => {
                    let mut ok = 0;
                    let mut bad = 0;
                    for (id, status, detail) in list {
                        if status == "ok" {
                            ok += 1;
                        } else {
                            bad += 1;
                        }
                        self.key_states.insert(id, (status, detail));
                    }
                    if bad == 0 {
                        toasts.ok(format!("{ok} chave(s) testada(s): todas válidas"));
                    } else {
                        toasts.err(format!(
                            "{ok} chave(s) válida(s) e {bad} com problema (veja a lista)"
                        ));
                    }
                }
                Err(e) => toasts.err(format!("Falha ao testar as chaves: {e}")),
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

            self.vt_card(ui, cfg, toasts);
            ui.add_space(10.0);

            widgets::card(ui, "Cota e privacidade do VirusTotal", |ui| {
                ui.horizontal(|ui| {
                    ui.label("Orçamento diário:");
                    ui.add(egui::TextEdit::singleline(&mut self.budget).desired_width(64.0));
                    ui.label(RichText::new("consultas/dia por chave (padrão 450)").color(MUTED).size(12.0));
                });
                ui.horizontal(|ui| {
                    ui.label("Teto por scan de jogo:");
                    ui.add(egui::TextEdit::singleline(&mut self.cap).desired_width(64.0));
                    ui.label(RichText::new("consultas (padrão 250)").color(MUTED).size(12.0));
                });
                widgets::switch_row(ui, "Permitir upload de arquivos até 32 MB (opt-in)", "Envia o conteúdo do arquivo ao VirusTotal quando o hash não é conhecido. Padrão: desligado — apenas hash SHA-256.", &mut self.allow_upload, "Só acontece se ligado aqui e confirmado no scan. Desligado: nada do conteúdo sai da máquina, só o hash.");
                ui.add_space(4.0);
                widgets::switch_row(ui, "Incluir todos os arquivos na fila do VirusTotal", "Padrão: só PEs e extensões de risco.", &mut self.include_all, "Aumenta o número de consultas (respeita o teto por scan e a cota por chave).");
                ui.add_space(6.0);
                if ui.add(widgets::primary_button("Salvar cota")).on_hover_text("Salva orçamento diário, teto por scan e as opções de privacidade do VirusTotal no config.json.").clicked() {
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
                let r_auto = widgets::switch_row(ui, "Remediar automaticamente (NÃO recomendado)", "Padrão: desligado — nada é removido automaticamente; scans de jogo só detectam.", &mut self.auto_remediate, "Ligar permite remoção automática após detecção em scans de jogo. Só use se realmente quiser que arquivos sejam removidos sem confirmação.");
                if r_auto.changed() {
                    cfg.set("auto_remediate_games", json!(self.auto_remediate));
                    match cfg.save() {
                        Ok(()) => {
                            if self.auto_remediate {
                                toasts.err("Remediação automática LIGADA — arquivos detectados podem ser removidos sem confirmação");
                            } else {
                                toasts.ok("Remediação automática desligada (recomendado)");
                            }
                        }
                        Err(e) => toasts.err(format!("Falha ao salvar: {e}")),
                    }
                }
                ui.add_space(4.0);
                ui.label("Pastas extras de jogos (uma por linha):");
                ui.add(
                    egui::TextEdit::multiline(&mut self.hydra_dirs)
                        .desired_rows(3)
                        .desired_width(520.0)
                        .hint_text("C:\\caminho\\para\\jogos"),
                );
                ui.add_space(4.0);
                if ui.add(widgets::primary_button("Salvar pastas")).on_hover_text("Salva as pastas extras de jogos onde o PC Sentinel procura restos e jogos locais.").clicked() {
                    let dirs: Vec<String> = self
                        .hydra_dirs
                        .lines()
                        .map(|l| l.trim())
                        .filter(|l| !l.is_empty())
                        .map(|l| l.to_string())
                        .collect();
                    cfg.set("hydra_games_dirs", json!(dirs));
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
                    if ui.add(widgets::primary_button("Salvar pasta")).on_hover_text("Define manualmente a pasta do TronScript (vazio = detecção automática).").clicked() {
                        let v = self.tron_path.trim().to_string();
                        cfg.set("tron_path", if v.is_empty() { serde_json::Value::Null } else { json!(v) });
                        match cfg.save() {
                            Ok(()) => toasts.ok("Caminho do Tron salvo"),
                            Err(e) => toasts.err(format!("Falha ao salvar: {e}")),
                        }
                    }
                });
                widgets::hint(ui, "O app não baixa nem instala o Tron; só controla uma instalação local e mostra o plano antes de executar.");
            });
            ui.add_space(10.0);

            widgets::card(ui, "Sistema", |ui| {
                let r_elev = widgets::switch_row(ui, "Pedir elevação (UAC) ao abrir", "Se o app não estiver como administrador, pede a elevação do Windows ao iniciar.", &mut self.auto_elevate, "A elevação é feita pelo UAC do Windows; desligar mantém o app em modo leitura/sem administrador.");
                if r_elev.changed() {
                    cfg.set("auto_elevate", json!(self.auto_elevate));
                    match cfg.save() {
                        Ok(()) => toasts.ok("Preferência de elevação salva"),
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
                    if ui.button("Abrir dados").on_hover_text("Abre a pasta de dados do PC Sentinel no Explorador.").clicked() {
                        open(&paths::data_dir(), toasts);
                    }
                    if ui.button("Abrir relatórios").on_hover_text("Abre a pasta de relatórios de scan (Markdown/JSON).").clicked() {
                        open(&paths::reports_dir(), toasts);
                    }
                    if ui.button("Abrir backups").on_hover_text("Abre a pasta de recibos/backups usados para reverter tweaks.").clicked() {
                        open(&paths::backups_dir(), toasts);
                    }
                    if ui.button("Abrir logs").on_hover_text("Abre a pasta de logs da aplicação.").clicked() {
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

    /// Cartao do VirusTotal: lista de chaves, teste por chave e adicao/remoção.
    fn vt_card(&mut self, ui: &mut egui::Ui, cfg: &mut Config, toasts: &mut Toasts) {
        widgets::card(ui, "VirusTotal — chaves da API", |ui| {
            let keys = cfg.vt_keys();
            if keys.is_empty() {
                ui.label(
                    RichText::new(
                        "Nenhuma chave configurada — consultas por hash e upload ficam desativados.",
                    )
                    .color(WARN)
                    .size(12.5),
                );
            } else {
                ui.label(
                    RichText::new(format!(
                        "{} chave(s) configurada(s). A cota é POR CHAVE: quando uma acaba, é rejeitada ou entra em cooldown, o app usa a próxima automaticamente.",
                        keys.len()
                    ))
                    .color(MUTED)
                    .size(12.5),
                );
            }
            ui.add_space(6.0);

            for meta in &keys {
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new(&meta.label).strong().size(13.0));
                    let secret = cfg.vt_key_secret(&meta.id);
                    if secret.trim().is_empty() {
                        ui.label(RichText::new("sem valor").color(WARN).size(12.0));
                    } else {
                        ui.label(
                            RichText::new(config::mask_secret(&secret)).color(MUTED).size(12.0),
                        );
                    }
                    let status = self.key_states.get(&meta.id).map(|(s, _)| s.clone());
                    key_badge(ui, status.as_deref());
                    if !meta.enabled {
                        widgets::badge(ui, "desabilitada", MUTED);
                    }
                    if ui
                        .add_enabled(self.key_task.is_none(), egui::Button::new("Testar"))
                        .on_hover_text(
                            "Faz uma única chamada autenticada /users/current com ESTA chave. Não gasta a cota diária; o resultado aparece no selo ao lado.",
                        )
                        .clicked()
                    {
                        let slot = slot_for(cfg, &meta.id);
                        self.spawn_test(vec![slot], "Testar chave do VirusTotal");
                    }
                    if ui
                        .add_enabled(self.key_task.is_none(), egui::Button::new("Remover"))
                        .on_hover_text(
                            "Remove esta chave da lista (o segredo protegido é apagado do config.json). Não afeta as outras chaves.",
                        )
                        .clicked()
                    {
                        cfg.vt_remove_key(&meta.id);
                        self.key_states.remove(&meta.id);
                        match cfg.save() {
                            Ok(()) => toasts.ok(format!("Chave removida: {}", meta.label)),
                            Err(e) => toasts.err(format!("Falha ao remover a chave: {e}")),
                        }
                    }
                });
                if let Some((_, detail)) = self.key_states.get(&meta.id) {
                    ui.label(RichText::new(detail.clone()).color(MUTED).size(11.5));
                }
                ui.add_space(2.0);
            }

            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                if ui
                    .add_enabled(
                        !keys.is_empty() && self.key_task.is_none(),
                        egui::Button::new("Testar todas"),
                    )
                    .on_hover_text(
                        "Testa todas as chaves habilitadas (uma chamada /users/current por chave). Não gasta a cota diária.",
                    )
                    .clicked()
                {
                    let slots = slots_for(cfg, &keys);
                    self.spawn_test(slots, "Testar chaves do VirusTotal");
                }
                if ui
                    .add_enabled(!keys.is_empty() && self.key_task.is_none(), egui::Button::new("Remover todas"))
                    .on_hover_text("Remove todas as chaves do VirusTotal desta máquina.")
                    .clicked()
                {
                    for m in &keys {
                        cfg.vt_remove_key(&m.id);
                    }
                    self.key_states.clear();
                    match cfg.save() {
                        Ok(()) => toasts.ok("Todas as chaves foram removidas"),
                        Err(e) => toasts.err(format!("Falha ao remover as chaves: {e}")),
                    }
                }
            });
            ui.add_space(6.0);

            ui.label(RichText::new("Adicionar chave nova:").strong().size(12.5));
            ui.horizontal_wrapped(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut self.label_input)
                        .desired_width(150.0)
                        .hint_text("rótulo (opcional)"),
                );
                ui.add(
                    egui::TextEdit::singleline(&mut self.key_input)
                        .password(true)
                        .desired_width(280.0)
                        .hint_text("cole aqui a chave da API gratuita"),
                );
                if ui
                    .add_enabled(self.key_task.is_none(), egui::Button::new("Adicionar chave"))
                    .on_hover_text(
                        "Guarda a chave com proteção DPAPI e a adiciona à lista (até 8). A cota é contada por chave.",
                    )
                    .clicked()
                {
                    let val = self.key_input.trim().to_string();
                    let label = self.label_input.trim().to_string();
                    match cfg.vt_add_key(&label, &val) {
                        Ok(_) => match cfg.save() {
                            Ok(()) => {
                                self.key_input.clear();
                                self.label_input.clear();
                                toasts.ok("Chave adicionada (protegida por DPAPI)");
                            }
                            Err(e) => toasts.err(format!("Falha ao salvar configuração: {e}")),
                        },
                        Err(e) => toasts.err(format!("Não foi possível adicionar a chave: {e}")),
                    }
                }
            });
            widgets::hint(ui, "Até 8 chaves. Cada chamada autenticada usa uma chave por vez; se ela for rejeitada (401/403), receber 429 ou ficar sem cota, o app tenta a próxima automaticamente na mesma operação. As chaves são gravadas cifradas com DPAPI e nunca aparecem em logs, relatórios ou mensagens de erro (só o rótulo).");
        });
    }

    /// Inicia o teste de uma ou mais chaves em background.
    fn spawn_test(&mut self, slots: Vec<KeySlot>, label: &str) {
        if slots.is_empty() {
            return;
        }
        self.key_task = Some(TaskSlot::spawn(label.to_string(), move |ctx, _p| {
            ctx.log("GET https://www.virustotal.com/api/v3/users/current");
            let pool = KeyPool::new(slots);
            let checks = pool.verify_all(VT_API_BASE);
            let mut out: Vec<KeyTest> = Vec::new();
            for c in checks {
                let mut detail = c.detail.clone();
                if let Some(slot) = pool.slot(&c.id) {
                    let mut lim = slot.limiter.clone();
                    let cd = lim.cooldown_remaining();
                    let rem = lim.remaining_today();
                    if cd > 0 {
                        detail.push_str(&format!(" Em cooldown por {cd}s."));
                    } else if rem == 0 {
                        detail.push_str(" Cota do dia esgotada.");
                    } else {
                        detail.push_str(&format!(" Cota do dia: {rem} requisição(ões)."));
                    }
                }
                out.push((c.id, c.status, detail));
            }
            Ok(out)
        }));
    }
}

/// Selo de estado de uma chave.
fn key_badge(ui: &mut egui::Ui, status: Option<&str>) {
    match status {
        Some("ok") => widgets::badge(ui, "válida", OK),
        Some("invalida") => widgets::badge(ui, "inválida", ERR),
        Some("sem_chave") => widgets::badge(ui, "sem chave", WARN),
        Some("erro") => widgets::badge(ui, "erro", WARN),
        _ => widgets::badge(ui, "não testada", MUTED),
    }
}

/// Monta os slots (id, rótulo, segredo, limitador) de todas as chaves habilitadas.
fn slots_for(cfg: &Config, metas: &[config::VtKeyMeta]) -> Vec<KeySlot> {
    let budget = cfg.get_i64("vt_daily_budget").max(0) as u32;
    let usage = paths::vt_usage_path();
    metas
        .iter()
        .map(|m| KeySlot {
            limiter: RateLimiter::for_key(VT_RPM, budget, usage.clone(), &m.id),
            secret: cfg.vt_key_secret(&m.id),
            id: m.id.clone(),
            label: m.label.clone(),
        })
        .collect()
}

/// Monta o slot de uma chave especifica.
fn slot_for(cfg: &Config, id: &str) -> KeySlot {
    let budget = cfg.get_i64("vt_daily_budget").max(0) as u32;
    let usage = paths::vt_usage_path();
    let meta = cfg
        .vt_keys()
        .into_iter()
        .find(|m| m.id == id)
        .unwrap_or(config::VtKeyMeta {
            id: id.to_string(),
            label: "Chave".into(),
            enabled: true,
        });
    KeySlot {
        limiter: RateLimiter::for_key(VT_RPM, budget, usage, &meta.id),
        secret: cfg.vt_key_secret(&meta.id),
        id: meta.id,
        label: meta.label,
    }
}

/// Carimbo do arquivo (mtime em segundos, tamanho) para detectar mudancas externas.
fn cfg_stamp(path: &std::path::Path) -> Option<(u64, u64)> {
    let meta = std::fs::metadata(path).ok()?;
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0);
    Some((mtime, meta.len()))
}

fn open(path: &std::path::Path, toasts: &mut Toasts) {
    if let Err(e) = hydra::open_folder(path) {
        toasts.err(format!("Não foi possível abrir {}: {e}", path.display()));
    }
}
