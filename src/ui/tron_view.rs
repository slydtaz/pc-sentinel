//! View do TronScript: deteccao da instalacao local, perfis, plano, execucao confirmada
//! e acompanhamento ao vivo do log do Tron.
use super::widgets::{self, ConfirmAnswer, ConfirmState, LogView, Toasts, ACCENT, MUTED, OK, WARN};
use crate::core::config::Config;
use crate::core::{hydra, proc, tron};
use eframe::egui::{self, RichText};
use serde_json::json;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::{Duration, Instant};

/// Acao destrutiva aguardando confirmacao do usuario.
enum TronAction {
    /// Executar o Tron com os switches do plano.
    StartRun(Vec<String>),
    /// Sobrescrever `tron_settings.bat` com o overlay do perfil.
    ApplyOverlay,
    /// Restaurar `tron_settings.bat` a partir de um backup `.bak-*`.
    RestoreBackup(PathBuf),
    /// Excluir um perfil customizado.
    DeleteProfile(String),
}

pub struct TronView {
    loaded: bool,
    info: Option<tron::TronInfo>,
    profiles: Vec<(String, tron::Selection)>,
    profile_name: String,
    selected: tron::Selection,
    novo_perfil: String,
    confirm: Option<ConfirmState>,
    pending: Option<TronAction>,
    run: Option<tron::RunHandle>,
    tracking: bool,
    log_offset: u64,
    log_lines: LogView,
    log_seen_at: Option<Instant>,
    tron_alive: bool,
    last_tail: Instant,
    last_alive_check: Instant,
    history: Vec<serde_json::Value>,
    last_fingerprint: String,
}

impl TronView {
    pub fn new() -> Self {
        Self {
            loaded: false,
            info: None,
            profiles: Vec::new(),
            profile_name: String::new(),
            selected: tron::Selection::new(),
            novo_perfil: String::new(),
            confirm: None,
            pending: None,
            run: None,
            tracking: false,
            log_offset: 0,
            log_lines: LogView::default(),
            log_seen_at: None,
            tron_alive: false,
            last_tail: Instant::now(),
            last_alive_check: Instant::now(),
            history: Vec::new(),
            last_fingerprint: String::new(),
        }
    }

    pub fn busy(&self) -> bool {
        self.tron_alive
    }

    /// Carrega Tron/perfis/histórico em background na abertura do app (dados locais, leitura rápida).
    pub fn preload(&mut self, cfg: &Config) {
        if !self.loaded {
            self.initial_load(cfg);
            self.last_fingerprint = Self::signature(cfg);
        }
    }

    /// Ao abrir a aba: se os arquivos do Tron, perfis ou histórico mudaram desde a última carga, recarrega.
    pub fn refresh_if_changed(&mut self, cfg: &mut Config) {
        if !self.loaded {
            self.preload(cfg);
            return;
        }
        let sig = Self::signature(cfg);
        if sig != self.last_fingerprint {
            self.reload(cfg);
            self.profiles = tron::profiles_load();
            self.last_fingerprint = sig;
        }
    }

    fn file_stamp(p: &std::path::Path) -> String {
        match std::fs::metadata(p) {
            Ok(m) => {
                let mt = m
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                format!("{mt}:{}", m.len())
            }
            Err(_) => "-".to_string(),
        }
    }

    /// Assinatura barata (sem PowerShell): metadados do Tron detectado + perfis + histórico.
    fn signature(cfg: &Config) -> String {
        let info = tron::discover(Some(cfg));
        let base = match &info {
            Some(i) => format!(
                "{}|{}|{}|{}|{}|{}",
                i.root.display(),
                i.version,
                i.date,
                i.script_version,
                i.settings_path
                    .as_ref()
                    .map(|p| Self::file_stamp(p))
                    .unwrap_or_default(),
                i.log_path
                    .as_ref()
                    .map(|p| Self::file_stamp(p))
                    .unwrap_or_default()
            ),
            None => "none".to_string(),
        };
        format!(
            "{base}|{}|{}",
            Self::file_stamp(&crate::core::paths::tron_profiles_path()),
            Self::file_stamp(&crate::core::paths::tron_runs_path())
        )
    }

    pub fn ui(
        &mut self,
        ui: &mut egui::Ui,
        ctx: &egui::Context,
        cfg: &mut Config,
        toasts: &mut Toasts,
    ) {
        if !self.loaded {
            self.initial_load(cfg);
        }

        // O dialogo de confirmacao e desenhado antes do ScrollArea (por cima dele).
        match widgets::confirm(ctx, &mut self.confirm) {
            ConfirmAnswer::Confirmed => {
                if let Some(action) = self.pending.take() {
                    self.execute(action, cfg, toasts);
                }
            }
            ConfirmAnswer::Cancelled => {
                self.pending = None;
            }
            ConfirmAnswer::Pending => {}
        }

        self.tick(ctx);

        // Cópias locais evitam conflitos de empréstimo entre os cartões.
        let info = self.info.clone();
        let run = self.run.clone();
        let mut profiles = std::mem::take(&mut self.profiles);
        let mut profile_name = std::mem::take(&mut self.profile_name);
        let mut selected = std::mem::take(&mut self.selected);
        let mut novo_perfil = std::mem::take(&mut self.novo_perfil);
        let history = std::mem::take(&mut self.history);

        // Pedidos de acao feitos nos cartoes (resolvidos em confirmacao depois do frame).
        let mut start_requested: Option<Vec<String>> = None;
        let mut overlay_requested = false;
        let mut restore_requested: Option<PathBuf> = None;
        let mut delete_requested: Option<String> = None;
        let mut reload_requested = false;
        let mut profile_changed = false;
        let mut stop_tracking = false;
        let mut resume_tracking = false;

        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
            ui.heading("TronScript");
            widgets::hint(
                ui,
                "O TronScript limpa e otimiza o Windows. O PC Sentinel não baixa nem instala o Tron: \
                 ele apenas detecta a instalação local, mostra o plano e exige confirmação antes de agir.",
            );
            ui.add_space(8.0);

            // ---------------------------- Status ----------------------------
            widgets::card(ui, "Status da instalação", |ui| {
                match &info {
                    Some(info) => {
                        ui.horizontal(|ui| {
                            widgets::badge(ui, "TronScript detectado", OK);
                            ui.label(RichText::new(format!("versão {}", info.version)).size(12.5));
                        });
                        widgets::kv(ui, "Versão do script:", &info.version);
                        widgets::kv(ui, "Data do build:", &info.date);
                        widgets::kv(ui, "SCRIPT_VERSION:", &info.script_version);
                        widgets::kv(ui, "Pasta:", &info.root.display().to_string());
                        match &info.log_path {
                            Some(p) => widgets::kv(ui, "Log:", &p.display().to_string()),
                            None => widgets::hint(ui, "Log: não identificado no tron_settings.bat"),
                        }
                        if !info.unmapped.is_empty() {
                            widgets::hint(ui, &format!(
                                "{} opção(ões) SKIP_* sem switch correspondente: {}",
                                info.unmapped.len(),
                                info.unmapped.join(", ")
                            ));
                        }
                    }
                    None => {
                        widgets::badge(ui, "TronScript não encontrado", WARN);
                        widgets::hint(
                            ui,
                            "Nenhuma instalação local do TronScript foi encontrada. O app não baixa nem instala o Tron — \
                             ele só controla uma instalação existente.",
                        );
                        widgets::hint(
                            ui,
                            "Se o Tron estiver em outra pasta, aponte o caminho em Configurações > TronScript \
                             (campo \"Pasta do Tron\") e clique em \"Procurar novamente\".",
                        );
                    }
                }
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    if let Some(info) = &info {
                        if ui.button("Abrir pasta do Tron").on_hover_text("Abre a pasta da instalação do TronScript no Explorador (somente leitura).").clicked() {
                            if let Err(e) = hydra::open_folder(&info.root) {
                                toasts.err(format!("Não foi possível abrir a pasta do Tron: {e}"));
                            }
                        }
                    }
                    if ui.button("Procurar novamente").on_hover_text("Refaz a detecção do TronScript (arquivos e versão) e recarrega perfis e histórico.").clicked() {
                        reload_requested = true;
                    }
                });
            });
            ui.add_space(10.0);

            // ---------------------------- Perfis ----------------------------
            widgets::card(ui, "Perfis", |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Perfil:").color(crate::ui::widgets::TEXT_SEC).size(12.5));
                    let before = profile_name.clone();
                    egui::ComboBox::from_id_salt("tron-perfil")
                        .width(190.0)
                        .selected_text(profile_name.clone())
                        .show_ui(ui, |ui| {
                            for (name, _) in &profiles {
                                ui.selectable_value(&mut profile_name, name.clone(), name.as_str());
                            }
                        });
                    if profile_name != before {
                        let found = profiles.iter().find(|(n, _)| *n == profile_name).map(|(_, s)| s.clone());
                        selected = found.unwrap_or_default();
                        profile_changed = true;
                    }
                });
                widgets::hint(
                    ui,
                    "Um perfil guarda o conjunto de switches usados. \"padrão\", \"só_antivirus\" e \"só_limpeza\" \
                     são perfis embutidos do app e não podem ser excluídos.",
                );
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut novo_perfil)
                            .desired_width(230.0)
                            .hint_text("nome do novo perfil"),
                    );
                    if ui.button("Salvar como perfil").on_hover_text("Salva os switches marcados como um perfil com o nome digitado ao lado (perfis embutidos não podem ser sobrescritos).").clicked() {
                        let name = novo_perfil.trim().to_string();
                        if name.is_empty() {
                            toasts.err("Informe um nome para o perfil");
                        } else {
                            let cur = selected.clone();
                            let existing = profiles.iter().position(|(n, _)| *n == name);
                            match existing {
                                Some(idx) => profiles[idx].1 = cur,
                                None => profiles.push((name.clone(), cur)),
                            }
                            match tron::profiles_save(&profiles) {
                                Ok(()) => {
                                    toasts.ok(format!("Perfil \"{name}\" salvo"));
                                    profile_name = name;
                                    profile_changed = true;
                                }
                                Err(e) => toasts.err(format!("Falha ao salvar o perfil: {e}")),
                            }
                        }
                    }
                    let is_builtin = tron::presets().iter().any(|(n, _)| *n == profile_name.as_str());
                    if ui
                        .add_enabled(!is_builtin && !profile_name.is_empty(), egui::Button::new("Excluir perfil"))
                        .on_hover_text("Remove o perfil salvo e volta ao primeiro perfil")
                        .clicked()
                    {
                        delete_requested = Some(profile_name.clone());
                    }
                });
            });
            ui.add_space(10.0);

            // --------------------------- Opcoes ----------------------------
            widgets::card(ui, "Opções do Tron", |ui| {
                let Some(info_ref) = info.as_ref() else {
                    widgets::hint(ui, "TronScript não encontrado — sem opções para exibir.");
                    return;
                };
                if info_ref.options.is_empty() {
                    widgets::hint(ui, "Nenhuma opção reconhecida em tron.bat / tron_settings.bat.");
                    return;
                }
                widgets::hint(
                    ui,
                    "Marque um switch para incluí-lo na linha de comando do Tron. Opções em laranja (SKIP_*) \
                     pulam a etapa correspondente quando marcadas.",
                );
                ui.add_space(4.0);

                // Agrupa por stage preservando a ordem de aparição.
                let mut groups: Vec<(String, Vec<tron::TronOption>)> = Vec::new();
                for opt in &info_ref.options {
                    let key = if opt.stage.is_empty() { "geral".to_string() } else { opt.stage.clone() };
                    match groups.iter_mut().find(|(k, _)| *k == key) {
                        Some((_, list)) => list.push(opt.clone()),
                        None => groups.push((key, vec![opt.clone()])),
                    }
                }

                for (stage, opts) in &groups {
                    ui.label(RichText::new(stage_label(stage)).strong().size(13.0).color(ACCENT));
                    if let Some(tools) = info_ref.stage_tools.get(stage) {
                        if !tools.is_empty() {
                            widgets::hint(ui, &format!("Ferramentas deste estágio: {}", tools.join(", ")));
                        }
                    }
                    for opt in opts {
                        let Some(sw) = opt.switch.as_deref() else {
                            // Opção sem switch: apenas informativa.
                            ui.label(
                                RichText::new(format!("• {} — {}", opt.var, opt.desc)).color(MUTED).size(12.0),
                            );
                            continue;
                        };
                        let mut value = selected.get(&opt.var).copied().unwrap_or(false);
                        let text = format!("{}  [{}]", opt.label(), sw);
                        let resp = if opt.is_skip {
                            ui.checkbox(&mut value, RichText::new(text).color(WARN))
                        } else {
                            ui.checkbox(&mut value, RichText::new(text))
                        };
                        if resp.changed() {
                            selected.insert(opt.var.clone(), value);
                        }
                        let hover = if opt.desc.is_empty() {
                            format!("variável {}{}", opt.var, if opt.is_skip { " (SKIP_*)" } else { "" })
                        } else {
                            opt.desc.clone()
                        };
                        resp.on_hover_text(hover);
                        ui.horizontal(|ui| {
                            widgets::badge(ui, &format!("padrão: {}", opt.default), MUTED);
                            if opt.is_skip {
                                ui.label(RichText::new("pular esta etapa").color(WARN).size(11.5));
                            }
                        });
                    }
                    ui.add_space(4.0);
                }
            });
            ui.add_space(10.0);

            // ---------------------------- Plano -----------------------------
            widgets::card(ui, "Plano de execução", |ui| {
                let Some(info_ref) = info.as_ref() else {
                    widgets::hint(ui, "TronScript não encontrado — sem plano para exibir.");
                    return;
                };
                let plan = tron::preview_plan(info_ref, &selected);
                if plan.is_empty() {
                    widgets::hint(ui, "Plano vazio: nenhuma opção reconhecida do Tron foi mapeada.");
                } else {
                    egui::ScrollArea::vertical()
                        .max_height(260.0)
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            for item in &plan {
                                ui.horizontal(|ui| {
                                    if item.skipped {
                                        widgets::badge(ui, "IGNORADO", WARN);
                                    } else {
                                        widgets::badge(ui, "INCLUÍDO", OK);
                                    }
                                    ui.label(RichText::new(item.text.as_str()).size(12.5));
                                });
                                ui.horizontal(|ui| {
                                    if !item.reason.is_empty() {
                                        ui.label(RichText::new(format!("motivo: {}", item.reason)).color(MUTED).size(11.5));
                                    }
                                    ui.label(RichText::new(format!("estágio: {}", item.stage)).color(MUTED).size(11.5));
                                });
                            }
                        });
                }
                ui.add_space(6.0);
                ui.label(RichText::new("Comando gerado:").size(12.0));
                widgets::mono(ui, &tron::profile_command_preview(info_ref, &selected));
                let args = tron::build_args(info_ref, &selected);
                widgets::kv(ui, "Switches na linha de comando:", &args.len().to_string());
                if !args.is_empty() {
                    widgets::mono(ui, &args.join(" "));
                }
            });
            ui.add_space(10.0);

            // ---------------------------- Acoes -----------------------------
            widgets::card(ui, "Ações", |ui| {
                let Some(info_ref) = info.as_ref() else {
                    widgets::hint(ui, "TronScript não encontrado — nada a executar.");
                    return;
                };
                let admin = proc::is_admin();
                let live = self.tron_alive;
                ui.horizontal(|ui| {
                    let btn = egui::Button::new(RichText::new("Iniciar Tron").strong())
                        .fill(egui::Color32::from_rgb(40, 95, 190));
                    if ui
                        .add_enabled(admin && !live, btn)
                        .on_hover_text("Abre um console com cmd /k tron.bat e os switches do plano")
                        .clicked()
                    {
                        start_requested = Some(tron::build_args(info_ref, &selected));
                    }
                    if ui.button("Abrir pasta do Tron").on_hover_text("Abre a pasta da instalação do TronScript no Explorador (somente leitura).").clicked() {
                        if let Err(e) = hydra::open_folder(&info_ref.root) {
                            toasts.err(format!("Não foi possível abrir a pasta do Tron: {e}"));
                        }
                    }
                });
                if !admin {
                    widgets::hint(ui, "Requer administrador — eleve pelo topo da janela");
                }
                if live {
                    widgets::hint(ui, "Já existe um Tron em execução acompanhado por este app.");
                }
                ui.add_space(4.0);

                let has_settings = info_ref.settings_path.as_ref().map(|p| p.exists()).unwrap_or(false);
                let backup = tron::last_backup(info_ref);
                ui.horizontal(|ui| {
                    if ui
                        .add_enabled(has_settings, egui::Button::new("Aplicar overlay em tron_settings.bat"))
                        .on_hover_text("Grava os SKIP_* do perfil no arquivo de settings do Tron (com backup)")
                        .clicked()
                    {
                        overlay_requested = true;
                    }
                    if ui
                        .add_enabled(backup.is_some(), egui::Button::new("Restaurar tron_settings.bat do backup"))
                        .on_hover_text("Desfaz o overlay usando o backup .bak mais recente")
                        .clicked()
                    {
                        restore_requested = backup.clone();
                    }
                });
                if !has_settings {
                    widgets::hint(ui, "tron_settings.bat não encontrado nesta instalação — overlay indisponível.");
                }
                if let Some(path) = &backup {
                    widgets::kv(ui, "Último backup:", &path.display().to_string());
                } else {
                    widgets::hint(ui, "Nenhum backup de tron_settings.bat encontrado.");
                }
                ui.add_space(4.0);
                widgets::hint(
                    ui,
                    "O overlay só mexe nas variáveis SKIP_* do arquivo de settings; o backup fica ao lado dele.",
                );
            });
            ui.add_space(10.0);

            // ------------------------- Execucao ----------------------------
            widgets::card(ui, "Execução do Tron", |ui| {
                match &run {
                    Some(r) => {
                        ui.horizontal(|ui| {
                            if self.tron_alive {
                                widgets::badge(ui, "em execução", OK);
                            } else {
                                widgets::badge(ui, "finalizado", MUTED);
                            }
                            ui.label(RichText::new(format!("PID {}", r.pid)).size(12.5));
                        });
                        widgets::kv(ui, "Iniciado em:", r.started_at.as_str());
                        widgets::kv(ui, "Perfil:", r.profile.as_str());
                        widgets::kv(ui, "Args:", &r.args.join(" "));
                        widgets::kv(ui, "Log:", &r.log_path.display().to_string());
                        ui.horizontal(|ui| {
                            if self.tracking {
                                if ui
                                    .button("Parar acompanhamento")
                                    .on_hover_text("Só para de ler o log — o Tron continua rodando no console")
                                    .clicked()
                                {
                                    stop_tracking = true;
                                }
                            } else if ui
                                .button("Retomar acompanhamento")
                                .on_hover_text("Volta a ler o log do Tron")
                                .clicked()
                            {
                                resume_tracking = true;
                            }
                            if ui.button("Limpar log").on_hover_text("Limpa apenas o log mostrado na tela (não apaga arquivos nem o log do Tron).").clicked() {
                                self.log_lines.clear();
                            }
                        });
                        if r.log_path.as_os_str().is_empty() || !r.log_path.exists() {
                            widgets::hint(ui, "O Tron grava o log em C:\\logs\\tron\\tron.log");
                        }
                        self.log_lines.ui(ui, 220.0);
                    }
                    None => {
                        widgets::hint(ui, "Nenhuma execução em acompanhamento. Use \"Iniciar Tron\" para rodar.");
                        if !self.log_lines.lines.is_empty() {
                            if ui.button("Limpar log").on_hover_text("Limpa apenas o log mostrado na tela (não apaga arquivos nem o log do Tron).").clicked() {
                                self.log_lines.clear();
                            }
                            self.log_lines.ui(ui, 220.0);
                        }
                    }
                }
            });
            ui.add_space(10.0);

            // ------------------------- Historico ---------------------------
            widgets::card(ui, "Histórico de execuções", |ui| {
                if history.is_empty() {
                    widgets::hint(ui, "Sem execuções registradas.");
                } else {
                    egui::ScrollArea::vertical().max_height(160.0).auto_shrink([false, false]).show(ui, |ui| {
                        for h in history.iter().take(10) {
                            let started = h.get("started_at").and_then(|v| v.as_str()).unwrap_or("—");
                            let profile = h.get("profile").and_then(|v| v.as_str()).unwrap_or("—");
                            let version = h.get("version").and_then(|v| v.as_str()).unwrap_or("—");
                            let args = h
                                .get("args")
                                .and_then(|v| v.as_array())
                                .map(|a| a.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join(" "))
                                .unwrap_or_default();
                            ui.horizontal(|ui| {
                                ui.label(RichText::new(started).size(12.0));
                                ui.label(RichText::new(format!("perfil: {profile}")).size(12.0));
                                ui.label(RichText::new(format!("versão: {version}")).size(12.0));
                            });
                            if !args.is_empty() {
                                widgets::mono(ui, &args);
                            }
                        }
                    });
                }
            });
            ui.add_space(10.0);

            widgets::hint(
                ui,
                "Aviso honesto: o Tron não varre pastas específicas — ele age sobre a instalação local do \
                 Windows que está rodando. O PC Sentinel apenas prepara switches, mostra o plano e acompanha o log.",
            );
            ui.add_space(12.0);
        });

        // Devolve o estado local ao app.
        self.profiles = profiles;
        self.profile_name = profile_name;
        self.selected = selected;
        self.novo_perfil = novo_perfil;
        self.history = history;
        if stop_tracking {
            self.tracking = false;
            toasts.ok("Acompanhamento do log encerrado — o Tron continua rodando no console.");
        }
        if resume_tracking {
            self.tracking = true;
        }

        if profile_changed {
            cfg.set("tron_profile", json!(self.profile_name.clone()));
            if let Err(e) = cfg.save() {
                toasts.err(format!("Falha ao salvar o perfil na configuração: {e}"));
            }
        }
        if reload_requested {
            self.reload(cfg);
        }

        // Cada acao destrutiva vira uma confirmacao explicita.
        if let Some(args) = start_requested {
            self.confirm = Some(ConfirmState::new(
                "Iniciar TronScript",
                format!(
                    "Isso abre um console (cmd /k tron.bat) com {} switch(es) e roda o Tron de verdade no Windows.\n\n\
                     O Tron altera o sistema (serviços, registro, arquivos) e pode reiniciar a máquina.\n\n\
                     Confirme para continuar.",
                    args.len()
                ),
                "Iniciar Tron",
                true,
            ).typed("CONFIRMAR"));
            self.pending = Some(TronAction::StartRun(args));
        }
        if overlay_requested {
            self.confirm = Some(ConfirmState::new(
                "Aplicar overlay em tron_settings.bat",
                "Vai sobrescrever resources\\functions\\tron_settings.bat com os valores SKIP_* do perfil atual.\n\n\
                 Antes de gravar, o app cria um backup .bak-<timestamp> ao lado do arquivo.\n\n\
                 Confirme para continuar.",
                "Aplicar overlay",
                true,
            ));
            self.pending = Some(TronAction::ApplyOverlay);
        }
        if let Some(path) = restore_requested {
            self.confirm = Some(ConfirmState::new(
                "Restaurar tron_settings.bat",
                format!(
                    "Vai copiar o backup\n{}\n\nde volta sobre resources\\functions\\tron_settings.bat, \
                     desfazendo o overlay anterior.",
                    path.display()
                ),
                "Restaurar",
                true,
            ));
            self.pending = Some(TronAction::RestoreBackup(path));
        }
        if let Some(name) = delete_requested {
            self.confirm = Some(ConfirmState::new(
                "Excluir perfil",
                format!("Excluir o perfil \"{name}\"?\n\nOs switches salvos nele serão perdidos."),
                "Excluir",
                true,
            ));
            self.pending = Some(TronAction::DeleteProfile(name));
        }
    }

    // ------------------------------------------------------------------ Carga

    fn initial_load(&mut self, cfg: &Config) {
        self.info = tron::discover(Some(cfg));
        self.profiles = tron::profiles_load();
        let saved = cfg.get_str("tron_profile");
        let name = saved
            .filter(|n| self.profiles.iter().any(|(p, _)| p == n))
            .or_else(|| self.profiles.first().map(|(n, _)| n.clone()))
            .unwrap_or_default();
        self.profile_name = name.clone();
        let found = self
            .profiles
            .iter()
            .find(|(n, _)| *n == name)
            .map(|(_, s)| s.clone());
        self.selected = found.unwrap_or_else(|| tron::preset(&name));
        self.history = tron::run_history();
        self.loaded = true;
    }

    /// Refaz discover/profiles preservando a seleção atual quando o perfil ainda existe.
    fn reload(&mut self, cfg: &Config) {
        self.info = tron::discover(Some(cfg));
        self.profiles = tron::profiles_load();
        if !self.profiles.iter().any(|(n, _)| *n == self.profile_name) {
            let name = self
                .profiles
                .first()
                .map(|(n, _)| n.clone())
                .unwrap_or_default();
            self.profile_name = name.clone();
            let found = self
                .profiles
                .iter()
                .find(|(n, _)| *n == name)
                .map(|(_, s)| s.clone());
            self.selected = found.unwrap_or_default();
        }
        self.history = tron::run_history();
    }

    // --------------------------------------------------------------- Execução

    fn execute(&mut self, action: TronAction, cfg: &mut Config, toasts: &mut Toasts) {
        match action {
            TronAction::StartRun(args) => {
                let Some(info) = self.info.clone() else {
                    toasts.err("TronScript não encontrado — configure a pasta em Configurações > TronScript.");
                    return;
                };
                let profile = self.profile_name.clone();
                match tron::start_run(&info, &args, &profile) {
                    Ok(handle) => {
                        let pid = handle.pid;
                        self.log_offset = 0;
                        self.log_lines.clear();
                        self.log_seen_at = None;
                        self.tron_alive = true;
                        self.tracking = true;
                        self.last_tail = Instant::now();
                        self.last_alive_check = Instant::now();
                        self.run = Some(handle);
                        self.history = tron::run_history();
                        toasts.ok(format!(
                            "Tron iniciado (PID {pid}) — acompanhe o log abaixo."
                        ));
                    }
                    Err(e) => toasts.err(format!("Falha ao iniciar o Tron: {e}")),
                }
            }
            TronAction::ApplyOverlay => {
                let Some(info) = self.info.clone() else {
                    toasts.err("TronScript não encontrado — nada para sobrescrever.");
                    return;
                };
                let mut overrides: BTreeMap<String, String> = BTreeMap::new();
                for opt in &info.options {
                    if !(opt.is_skip || opt.var.starts_with("SKIP_")) {
                        continue;
                    }
                    let on = self.selected.get(&opt.var).copied().unwrap_or(false);
                    overrides.insert(
                        opt.var.clone(),
                        if on {
                            "yes".to_string()
                        } else {
                            "no".to_string()
                        },
                    );
                }
                match tron::apply_settings_overlay(&info, &overrides) {
                    Ok(backup) => {
                        toasts.ok(format!(
                            "tron_settings.bat atualizado. Backup: {}",
                            backup.display()
                        ));
                        self.reload(cfg);
                    }
                    Err(e) => toasts.err(format!("Falha ao aplicar o overlay: {e}")),
                }
            }
            TronAction::RestoreBackup(path) => match tron::restore_settings(&path) {
                Ok(()) => {
                    toasts.ok(format!(
                        "tron_settings.bat restaurado de {}",
                        path.display()
                    ));
                    self.reload(cfg);
                }
                Err(e) => toasts.err(format!("Falha ao restaurar o backup: {e}")),
            },
            TronAction::DeleteProfile(name) => {
                self.profiles.retain(|(n, _)| *n != name);
                match tron::profiles_save(&self.profiles) {
                    Ok(()) => {
                        toasts.ok(format!("Perfil \"{name}\" excluído"));
                        if !self.profiles.iter().any(|(n, _)| *n == self.profile_name) {
                            let next = self
                                .profiles
                                .first()
                                .map(|(n, _)| n.clone())
                                .unwrap_or_default();
                            self.profile_name = next.clone();
                            let found = self
                                .profiles
                                .iter()
                                .find(|(n, _)| *n == next)
                                .map(|(_, s)| s.clone());
                            self.selected = found.unwrap_or_default();
                            cfg.set("tron_profile", json!(self.profile_name.clone()));
                            if let Err(e) = cfg.save() {
                                toasts
                                    .err(format!("Falha ao salvar o perfil na configuração: {e}"));
                            }
                        }
                    }
                    Err(e) => toasts.err(format!("Falha ao excluir o perfil: {e}")),
                }
            }
        }
    }

    // -------------------------------------------------------- Acompanhamento

    /// Le o log do Tron e atualiza o estado de "em execução" (barato, sem I/O pesado).
    fn tick(&mut self, ctx: &egui::Context) {
        let Some(run) = self.run.clone() else { return };

        if self.tracking && self.last_tail.elapsed() >= Duration::from_millis(500) {
            self.last_tail = Instant::now();
            let path = run.log_path.clone();
            if !path.as_os_str().is_empty() {
                let mut offset = self.log_offset;
                let mut got_new = false;
                tron::tail_log(&path, &mut offset, None, |l| {
                    got_new = true;
                    self.log_lines.push(l.to_string());
                });
                self.log_offset = offset;
                if got_new {
                    self.log_seen_at = Some(Instant::now());
                }
            }
        }

        if self.last_alive_check.elapsed() >= Duration::from_secs(3) {
            self.last_alive_check = Instant::now();
            let process_alive = tron::is_running(run.pid);
            // O PID devolvido é o do console lançador (que encerra logo depois), então o
            // log recente também conta como sinal de atividade real do Tron.
            let log_alive = self
                .log_seen_at
                .map(|t| t.elapsed() < Duration::from_secs(30))
                .unwrap_or(false);
            self.tron_alive = process_alive || log_alive;
        }

        if self.tron_alive {
            ctx.request_repaint_after(Duration::from_millis(400));
        }
    }
}

/// Rotulo legivel para os estagios do Tron (os nomes internos do tron.bat sao em ingles).
fn stage_label(stage: &str) -> String {
    let s = stage.to_lowercase();
    let mapped = if s.is_empty() || s == "geral" || s == "general" || s == "main" {
        "Geral".to_string()
    } else if s.contains("stage_1") || s == "rnr" || s.contains("prepare") {
        "Etapa 1 — Preparação e restauração".to_string()
    } else if s.contains("stage_2") || s.contains("de-bloat") || s.contains("debloat") {
        "Etapa 2 — Debloat".to_string()
    } else if s.contains("stage_3") || s.contains("disinfect") {
        "Etapa 3 — Desinfecção".to_string()
    } else if s.contains("stage_4") || s.contains("zombie") {
        "Etapa 4 — Arquivos zumbis".to_string()
    } else if s.contains("stage_5") || s.contains("cleanup") {
        "Etapa 5 — Limpeza".to_string()
    } else if s.contains("stage_6") || s.contains("optimi") {
        "Etapa 6 — Otimização".to_string()
    } else if s.contains("stage_7") || s.contains("tracker") {
        "Etapa 7 — Rastreadores".to_string()
    } else if s.contains("stage_8") || s.contains("patch") {
        "Etapa 8 — Correções".to_string()
    } else if s.contains("stage_9") || s.contains("custom") || s.contains("manual") {
        "Etapa 9 — Personalização e scripts".to_string()
    } else {
        format!("Estágio: {stage}")
    };
    mapped
}
