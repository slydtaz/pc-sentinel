//! View do TronScript: deteccao da instalacao local, perfis, plano, execucao confirmada
//! e acompanhamento ao vivo do log do Tron.
use super::widgets::{
    self, ConfirmAnswer, ConfirmState, LogView, Toasts, ACCENT, BORDER, ERR, MUTED, OK, TEXT,
    TEXT_SEC, WARN,
};
use crate::core::config::Config;
use crate::core::{hydra, proc, tron, tron_update};
use eframe::egui::{self, RichText};
use serde_json::json;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::{Duration, Instant};

/// Acao destrutiva aguardando confirmacao do usuario.
enum TronAction {
    /// Executar o Tron com os switches do plano (`dry_run` = simulacao -d).
    StartRun { args: Vec<String>, dry_run: bool },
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
    /// Pre-voo (disco/bateria/restore point/Tron rodando) — coletado em background.
    preflight: Option<tron::Preflight>,
    preflight_loading: bool,
    preflight_rx: Option<std::sync::mpsc::Receiver<tron::Preflight>>,
    /// Resumo da ultima execucao (parse do log do Tron).
    last_summary: Option<tron::TronRunSummary>,
    last_summary_loading: bool,
    summary_rx: Option<std::sync::mpsc::Receiver<tron::TronRunSummary>>,
    /// Id do botao que iniciou a coleta do pre-voo (evita reentrada).
    preflight_token: u64,
    /// Tarefa de consulta da fonte oficial do TronScript.
    release_task: Option<widgets::TaskSlot<Result<tron_update::TronRelease, String>>>,
    /// Release oficial encontrado (pronto para baixar).
    available_release: Option<tron_update::TronRelease>,
    /// Erro da ultima consulta da fonte oficial.
    release_error: Option<String>,
    /// Confirmacao do download/instalacao.
    update_confirm: Option<ConfirmState>,
    /// Release escolhido para instalar.
    pending_release: Option<tron_update::TronRelease>,
    /// Tarefa de download + extracao + instalacao.
    update_task: Option<widgets::TaskSlot<tron_update::InstallOutcome>>,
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
            preflight: None,
            preflight_loading: false,
            preflight_rx: None,
            last_summary: None,
            last_summary_loading: false,
            summary_rx: None,
            preflight_token: 0,
            release_task: None,
            available_release: None,
            release_error: None,
            update_confirm: None,
            pending_release: None,
            update_task: None,
        }
    }

    pub fn busy(&self) -> bool {
        self.tron_alive
            || self
                .update_task
                .as_ref()
                .map(|s| s.running())
                .unwrap_or(false)
            || self
                .release_task
                .as_ref()
                .map(|s| s.running())
                .unwrap_or(false)
    }

    /// Snapshot das tarefas desta view para o pop-up global de tarefas.
    pub fn task_summaries(&self) -> Vec<widgets::TaskSummary> {
        let mut out: Vec<widgets::TaskSummary> = Vec::new();
        if let Some(slot) = self.update_task.as_ref().filter(|s| s.running()) {
            out.push(widgets::TaskSummary {
                id: "tron-update".into(),
                view: "Tron",
                label: slot.label.clone(),
                elapsed_secs: slot.elapsed_secs(),
                progress: slot.progress(),
                cancellable: true,
            });
        }
        if let Some(slot) = self.release_task.as_ref().filter(|s| s.running()) {
            out.push(widgets::TaskSummary {
                id: "tron-release".into(),
                view: "Tron",
                label: slot.label.clone(),
                elapsed_secs: slot.elapsed_secs(),
                progress: slot.progress(),
                cancellable: false,
            });
        }
        if !self.tron_alive {
            return out;
        }
        let elapsed = self
            .run
            .as_ref()
            .and_then(|r| r.started_at.parse::<chrono::DateTime<chrono::Local>>().ok())
            .map(|d| (chrono::Local::now() - d).num_seconds().max(0) as f32)
            .unwrap_or(0.0);
        out.push(widgets::TaskSummary {
            id: "tron-run".into(),
            view: "Tron",
            label: self
                .run
                .as_ref()
                .map(|r| format!("TronScript em execução (PID {})", r.pid))
                .unwrap_or_else(|| "TronScript em execução".into()),
            elapsed_secs: elapsed,
            progress: widgets::Progress {
                done: 0,
                total: 0,
                text: "acompanhando o log do Tron".into(),
            },
            cancellable: false,
        });
        out
    }

    /// Cancela a tarefa com o id informado (o pop-up global chama isto).
    pub fn cancel_task(&mut self, id: &str) -> bool {
        // O Tron roda em uma janela propria: o app so para de acompanhar.
        if id == "tron-run" {
            self.tracking = false;
            return true;
        }
        if id == "tron-update" {
            if let Some(slot) = &self.update_task {
                slot.cancel();
            }
            return true;
        }
        false
    }

    // --------------------- Baixar / instalar o TronScript ---------------------

    /// Consulta a fonte oficial (bmrf.org) e guarda a maior versao.
    fn start_release_check(&mut self) {
        if self.release_task.is_some() {
            return;
        }
        self.release_task = Some(widgets::TaskSlot::spawn(
            "Consultar a versão oficial do Tron",
            |_ctx, _p| Ok(tron_update::fetch_latest_tron()),
        ));
    }

    /// Baixa, confere, extrai e instala o TronScript (em background).
    fn start_install(&mut self, rel: tron_update::TronRelease) {
        if self.update_task.is_some() {
            return;
        }
        let label = format!("Instalando o Tron v{}", rel.version);
        self.update_task = Some(widgets::TaskSlot::spawn(label, move |ctx, p| {
            let mut log = |l: &str| ctx.log(l);
            let mut prog = |done: u64, total: u64, txt: &str| {
                let total_mb = (total / 1024 / 1024).max(1);
                let done_mb = done / 1024 / 1024;
                widgets::set_progress(
                    &p,
                    done_mb as usize,
                    total_mb as usize,
                    format!("{txt} ({done_mb}/{total_mb} MB)"),
                );
            };
            tron_update::install_latest_tron(&rel, Some(&ctx), &mut prog, &mut log)
        }));
    }

    /// Corpo do modal de confirmacao do download/instalacao.
    fn install_confirm_body(rel: &tron_update::TronRelease) -> String {
        format!(
            "Vai BAIXAR e INSTALAR o TronScript v{} ({}) da fonte oficial:\n\n{}\n\n\
             • Tamanho do pacote: {:.0} MB\n\
             • SHA-256 (oficial, conferido na baixa): {}\n\
             • O arquivo é um pacote auto-extraível (SFX do 7-Zip): ele é EXTRAÍDO, nunca executado.\n\
             • Precisa do 7-Zip instalado para extrair.\n\
             • A instalação vai para a pasta gerenciada do PC Sentinel (data\\tron); a sua \
             instalação atual do Tron (em Downloads, etc.) NÃO é apagada.\n\
             • A versão gerenciada anterior (se houver) fica guardada como \"tron.old\".\n\n\
             O download usa a internet e ocupa ~{:.0} MB em disco.\n\nConfirmar?",
            rel.version,
            rel.date,
            rel.url,
            rel.size as f64 / 1024.0 / 1024.0,
            rel.sha256,
            rel.size as f64 / 1024.0 / 1024.0,
        )
    }

    /// Carrega Tron/perfis/histórico em background na abertura do app (dados locais, leitura rápida).
    pub fn preload(&mut self, cfg: &Config) {
        if !self.loaded {
            self.initial_load(cfg);
            self.last_fingerprint = Self::signature(cfg);
            self.start_preflight();
            self.start_last_summary();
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
            // `reload` ja recarrega perfis e historico (nao repetir aqui).
            self.reload(cfg);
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
    ///
    /// O **log do Tron nao entra** na assinatura: ele muda a cada linha durante a
    /// execução e faria a aba recarregar sem parar (bug M4). O acompanhamento usa
    /// `tail_log`, que lê o log por conta própria.
    fn signature(cfg: &Config) -> String {
        let info = tron::discover(Some(cfg));
        let base = match &info {
            Some(i) => format!(
                "{}|{}|{}|{}|{}",
                i.root.display(),
                i.version,
                i.date,
                i.script_version,
                i.settings_path
                    .as_ref()
                    .map(|p| Self::file_stamp(p))
                    .unwrap_or_default(),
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

        // ---- Tarefas de download/instalacao do TronScript ----
        let mut finished_release: Option<Result<Result<tron_update::TronRelease, String>, String>> =
            None;
        if let Some(slot) = &mut self.release_task {
            if let Some(r) = slot.poll() {
                finished_release = Some(r);
            }
        }
        if let Some(r) = finished_release {
            self.release_task = None;
            match r {
                Ok(Ok(rel)) => {
                    self.release_error = None;
                    self.available_release = Some(rel);
                }
                Ok(Err(e)) => {
                    self.release_error = Some(e);
                    self.available_release = None;
                }
                Err(e) => {
                    self.release_error = Some(e);
                    self.available_release = None;
                }
            }
        }
        let mut finished_install: Option<Result<tron_update::InstallOutcome, String>> = None;
        if let Some(slot) = &mut self.update_task {
            if let Some(r) = slot.poll() {
                finished_install = Some(r);
            }
        }
        if let Some(r) = finished_install {
            self.update_task = None;
            match r {
                Ok(out) => {
                    crate::core::sound::play_completion(false);
                    // O app passa a usar a instalacao gerenciada.
                    cfg.set("tron_managed_path", json!(out.dest.display().to_string()));
                    cfg.set("tron_path", json!(out.dest.display().to_string()));
                    if let Err(e) = cfg.save() {
                        toasts.err(format!("Falha ao salvar o caminho do Tron: {e}"));
                    }
                    toasts.ok(format!(
                        "Tron v{} instalado em {}",
                        out.version,
                        out.dest.display()
                    ));
                    self.reload(cfg);
                    self.available_release = None;
                }
                Err(e) => {
                    crate::core::sound::play_completion(true);
                    if e.contains("cancelado") {
                        toasts.ok("Instalação do Tron cancelada — nada foi alterado.");
                    } else {
                        toasts.err(format!("Falha ao instalar o Tron: {e}"));
                    }
                }
            }
        }
        // Confirmacao do download/instalacao (modal).
        match widgets::confirm(ctx, &mut self.update_confirm) {
            ConfirmAnswer::Confirmed => {
                if let Some(rel) = self.pending_release.take() {
                    self.start_install(rel);
                }
            }
            ConfirmAnswer::Cancelled => {
                self.pending_release = None;
            }
            ConfirmAnswer::Pending => {}
        }

        // Painel da tarefa de download/instalacao (fora da rolagem).
        if let Some(slot) = &self.update_task {
            widgets::task_panel(ui, slot);
            ui.add_space(6.0);
            widgets::hint(
                ui,
                "Cancelar interrompe o download ou a extração (o arquivo parcial é apagado e nada \
                 é alterado). O instalador baixado nunca é executado.",
            );
            ui.add_space(8.0);
        }

        // Cópias locais evitam conflitos de empréstimo entre os cartões.
        let info = self.info.clone();
        let run = self.run.clone();
        let mut profiles = std::mem::take(&mut self.profiles);
        let mut profile_name = std::mem::take(&mut self.profile_name);
        let mut selected = std::mem::take(&mut self.selected);
        let mut novo_perfil = std::mem::take(&mut self.novo_perfil);
        let history = std::mem::take(&mut self.history);

        // Pedidos de acao feitos nos cartoes (resolvidos em confirmacao depois do frame).
        let mut start_requested: Option<(Vec<String>, bool)> = None;
        let mut overlay_requested = false;
        let mut restore_requested: Option<PathBuf> = None;
        let mut delete_requested: Option<String> = None;
        let mut reload_requested = false;
        let mut profile_changed = false;
        let mut stop_tracking = false;
        let mut resume_tracking = false;
        let mut preflight_requested = false;
        let mut open_releases = false;
        let mut summary_requested = false;
        let mut check_release_requested = false;
        let mut install_release_requested: Option<tron_update::TronRelease> = None;

        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
            ui.heading("TronScript");
            hint_tip(
                ui,
                "Detecção local, plano, execução e instalação oficial do Tron.",
                "O TronScript limpa e otimiza o Windows. O PC Sentinel detecta a instalação local, \
                 mostra o plano e exige confirmação antes de agir. Também é possível baixar a \
                 versão oficial do bmrf.org (com SHA-256 conferido) — o instalador nunca é executado.",
            );
            ui.add_space(8.0);

            // ---------------------------- Status ----------------------------
            widgets::card(ui, "Status da instalação", |ui| {
                match &info {
                    Some(info) => {
                        ui.horizontal(|ui| {
                            widgets::badge(ui, "TronScript detectado", OK);
                            ui.label(
                                RichText::new(format!("versão {}", info.version))
                                    .size(12.5)
                                    .color(TEXT_SEC),
                            );
                        });
                        ui.add_space(6.0);
                        widgets::kv(ui, "Versão:", &info.version);
                        widgets::kv(ui, "Pacote:", &info.date);
                        widgets::kv(ui, "Script:", &info.script_version);
                        widgets::kv(ui, "Pasta:", &info.root.display().to_string());
                        match &info.log_path {
                            Some(p) => widgets::kv(ui, "Log:", &p.display().to_string()),
                            None => hint_tip(
                                ui,
                                "Log: não identificado",
                                "O tron_settings.bat não define LOGPATH/LOGFILE, então o app não sabe \
                                 onde o Tron grava o log desta instalação.",
                            ),
                        }
                        if !info.unmapped.is_empty() {
                            hint_tip(
                                ui,
                                &format!("{} opção(ões) SKIP sem switch", info.unmapped.len()),
                                &format!(
                                    "{} opção(ões) SKIP_* sem switch correspondente no tron.bat: {}",
                                    info.unmapped.len(),
                                    info.unmapped.join(", ")
                                ),
                            );
                        }
                        // Versão nova do Tron (lida do ultimo relatorio local — sem rede).
                        {
                            let report = crate::core::updates::load_last(
                                &crate::core::paths::updates_last_path(),
                            );
                            let item = report.and_then(|r| {
                                r.items.into_iter().find(|i| i.id == "tron")
                            });
                            if let Some(it) = item {
                                if it.status == "atualizacao_disponivel"
                                    && !it.disponivel.is_empty()
                                {
                                    ui.horizontal(|ui| {
                                        widgets::badge(
                                            ui,
                                            &format!("versão nova disponível: {}", it.disponivel),
                                            WARN,
                                        );
                                        if ui
                                            .small_button("Ver releases")
                                            .on_hover_text(
                                                "Abre a página de releases do TronScript no navegador \
                                                 (somente leitura; nenhuma chamada extra de rede).",
                                            )
                                            .clicked()
                                        {
                                            open_releases = true;
                                        }
                                    });
                                }
                            }
                        }
                    }
                    None => {
                        widgets::badge(ui, "TronScript não encontrado", WARN);
                        hint_tip(
                            ui,
                            "Nenhuma instalação local encontrada.",
                            "Nenhuma instalação local do TronScript foi encontrada. Você pode baixar \
                             a versão oficial abaixo (o app instala numa pasta gerenciada) ou apontar \
                             o caminho em Configurações > TronScript.",
                        );
                        hint_tip(
                            ui,
                            "Aponte a pasta em Configurações > TronScript.",
                            "Se o Tron estiver em outra pasta, aponte o caminho em Configurações > \
                             TronScript (campo \"Pasta do Tron\") e clique em \"Procurar novamente\".",
                        );
                    }
                }
                // --------------- Baixar / atualizar o TronScript ---------------
                ui.add_space(8.0);
                {
                    let release = self.available_release.clone();
                    let erro = self.release_error.clone();
                    let busy_release = self.release_task.is_some();
                    let busy_update = self.update_task.is_some();
                    if let Some(r) = &release {
                        let tem_nova = info
                            .as_ref()
                            .map(|i| {
                                crate::core::tron_update::compare_version(&r.version, &i.version)
                                    == std::cmp::Ordering::Greater
                            })
                            .unwrap_or(true);
                        widgets::badge(
                            ui,
                            &format!("versão oficial: v{} ({})", r.version, r.date),
                            ACCENT,
                        );
                        if tem_nova {
                            widgets::badge(ui, "há versão mais nova", WARN);
                        } else {
                            widgets::badge(ui, "já está na versão mais nova", OK);
                        }
                        if ui
                            .add_enabled(!busy_update, widgets::primary_button(&format!(
                                "{} Tron v{}",
                                if tem_nova {
                                    "Atualizar"
                                } else {
                                    "Instalar"
                                },
                                r.version
                            )))
                            .on_hover_text(
                                "Baixa o pacote oficial do bmrf.org, confere o SHA-256, extrai com o \
                                 7-Zip (sem executar o instalador) e instala na pasta gerenciada do \
                                 PC Sentinel. Você precisa confirmar antes.",
                            )
                            .clicked()
                        {
                            install_release_requested = Some(r.clone());
                        }
                    } else if let Some(e) = &erro {
                        widgets::badge(ui, "fonte oficial indisponível", WARN);
                        hint_tip(ui, &format!("{e}"), "Não foi possível consultar a fonte oficial.");
                    }
                    if ui
                        .add_enabled(!busy_release && !busy_update, egui::Button::new(
                            "Verificar versão oficial",
                        ))
                        .on_hover_text(
                            "Consulta o índice oficial do TronScript (bmrf.org) e mostra a maior \
                             versão disponível com o SHA-256.",
                        )
                        .clicked()
                    {
                        check_release_requested = true;
                    }
                }
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if let Some(info) = &info {
                        if ui
                            .button("Abrir pasta do Tron")
                            .on_hover_text(
                                "Abre a pasta da instalação do TronScript no Explorador (somente leitura).",
                            )
                            .clicked()
                        {
                            if let Err(e) = hydra::open_folder(&info.root) {
                                toasts.err(format!("Não foi possível abrir a pasta do Tron: {e}"));
                            }
                        }
                    }
                    if ui
                        .button("Procurar novamente")
                        .on_hover_text(
                            "Refaz a detecção do TronScript (arquivos e versão) e recarrega perfis e histórico.",
                        )
                        .clicked()
                    {
                        reload_requested = true;
                    }
                });
            });
            ui.add_space(10.0);

            // ---------------------------- Perfis ----------------------------
            widgets::card(ui, "Perfis", |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Perfil:").color(MUTED).size(12.5));
                    let before = profile_name.clone();
                    let combo = egui::ComboBox::from_id_salt("tron-perfil")
                        .width(190.0)
                        .selected_text(profile_name.clone());
                    let combo_resp = combo.show_ui(ui, |ui| {
                        for (name, _) in &profiles {
                            ui.selectable_value(&mut profile_name, name.clone(), name.as_str());
                        }
                    });
                    combo_resp.response.on_hover_text(
                        "Cada perfil guarda um conjunto de switches do Tron. Trocar de perfil \
                         troca os switches marcados e o plano exibido.",
                    );
                    if profile_name != before {
                        let found = profiles
                            .iter()
                            .find(|(n, _)| *n == profile_name)
                            .map(|(_, s)| s.clone());
                        selected = found.unwrap_or_default();
                        profile_changed = true;
                    }
                });
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut novo_perfil)
                            .desired_width(210.0)
                            .hint_text("nome do novo perfil"),
                    );
                    if ui
                        .button("Salvar como perfil")
                        .on_hover_text(
                            "Salva os switches marcados como um perfil com o nome digitado ao lado \
                             (perfis embutidos não podem ser sobrescritos).",
                        )
                        .clicked()
                    {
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
                hint_tip(
                    ui,
                    "Perfis embutidos: padrão, só_antivirus e só_limpeza.",
                    "\"padrão\", \"só_antivirus\" e \"só_limpeza\" são perfis embutidos do app e não \
                     podem ser excluídos nem sobrescritos.",
                );
            });
            ui.add_space(10.0);

            // --------------------------- Opcoes ----------------------------
            widgets::card(ui, "Opções do Tron", |ui| {
                let Some(info_ref) = info.as_ref() else {
                    hint_tip(
                        ui,
                        "TronScript não encontrado.",
                        "Sem instalação local do TronScript não há opções para exibir.",
                    );
                    return;
                };
                if info_ref.options.is_empty() {
                    hint_tip(
                        ui,
                        "Nenhuma opção reconhecida.",
                        "Nenhuma opção reconhecida em tron.bat / tron_settings.bat.",
                    );
                    return;
                }
                hint_tip(
                    ui,
                    "Interruptor ligado = o switch entra na linha de comando.",
                    "Marque um switch para incluí-lo na linha de comando do Tron. As opções SKIP_* \
                     (destaque laranja) pulam a etapa correspondente quando ligadas.",
                );
                ui.add_space(6.0);

                // Agrupa por stage preservando a ordem de aparição.
                let mut groups: Vec<(String, Vec<tron::TronOption>)> = Vec::new();
                for opt in &info_ref.options {
                    let key = if opt.stage.is_empty() {
                        "geral".to_string()
                    } else {
                        opt.stage.clone()
                    };
                    match groups.iter_mut().find(|(k, _)| *k == key) {
                        Some((_, list)) => list.push(opt.clone()),
                        None => groups.push((key, vec![opt.clone()])),
                    }
                }

                for (stage, opts) in &groups {
                    let total = opts.iter().filter(|o| o.switch.is_some()).count();
                    let on = opts
                        .iter()
                        .filter(|o| {
                            o.switch.is_some() && selected.get(&o.var).copied().unwrap_or(false)
                        })
                        .count();
                    let title = stage_label(stage);
                    let count = format!("{on} de {total} ligados");
                    let stage_tools = info_ref.stage_tools.get(stage).cloned().unwrap_or_default();
                    // "Geral" começa aberta; as demais etapas ficam recolhidas para
                    // reduzir a rolagem (o estado é lembrado pelo egui entre frames).
                    let default_open = stage == "geral";
                    let id = ui.make_persistent_id(("tron-stage", stage.clone()));
                    let state = egui::collapsing_header::CollapsingState::load_with_default_open(
                        ui.ctx(),
                        id,
                        default_open,
                    );
                    let _ = state
                        .show_header(ui, |ui| {
                            ui.label(RichText::new(&title).strong().size(13.0).color(ACCENT));
                            ui.label(RichText::new(&count).size(11.5).color(MUTED));
                        })
                        .body(|ui| {
                            if !stage_tools.is_empty() {
                                hint_tip(
                                    ui,
                                    &format!("Ferramentas: {}", stage_tools.join(", ")),
                                    &format!(
                                        "Ferramentas usadas por este estágio do Tron: {}",
                                        stage_tools.join(", ")
                                    ),
                                );
                            }
                            for opt in opts {
                                let Some(sw) = opt.switch.as_deref() else {
                                    // Opção sem switch: apenas informativa.
                                    let resp = ui
                                        .horizontal(|ui| {
                                            ui.label(RichText::new("•").color(MUTED).size(12.0));
                                            ui.label(
                                                RichText::new(&opt.var)
                                                    .monospace()
                                                    .size(11.5)
                                                    .color(MUTED),
                                            );
                                            if !opt.desc.is_empty() {
                                                ui.label(
                                                    RichText::new(&opt.desc).color(MUTED).size(11.5),
                                                );
                                            }
                                        })
                                        .response;
                                    resp.on_hover_text(format!(
                                        "Opção informativa (sem switch na linha de comando): {}",
                                        opt.var
                                    ));
                                    continue;
                                };
                                let mut value = selected.get(&opt.var).copied().unwrap_or(false);
                                let title = tron::option_title(&opt.var);
                                let tip = tron::option_tooltip(opt);
                                let row = ui.horizontal(|ui| {
                                    let resp = widgets::switch(ui, &mut value);
                                    resp.clone().on_hover_text(&tip);
                                    ui.add_space(4.0);
                                    // Opções SKIP_* ganham um realce laranja discreto.
                                    let color = if opt.is_skip { WARN } else { TEXT };
                                    ui.label(RichText::new(&title).size(13.0).color(color));
                                    // Opção desconhecida (Tron mais novo): mostra a variável
                                    // para o usuário saber o que é (sem inventar comportamento).
                                    if tron::var_help(&opt.var).is_none() {
                                        ui.label(
                                            RichText::new(&opt.var)
                                                .monospace()
                                                .size(11.0)
                                                .color(MUTED),
                                        );
                                    }
                                    ui.label(
                                        RichText::new(format!("[{sw}]"))
                                            .monospace()
                                            .size(11.5)
                                            .color(MUTED),
                                    );
                                    widgets::badge(ui, &tron::default_badge(&opt.var, &opt.default), MUTED);
                                    resp
                                });
                                row.response.on_hover_text(&tip);
                                if row.inner.changed() {
                                    selected.insert(opt.var.clone(), value);
                                }
                            }
                        });
                }
            });
            ui.add_space(10.0);

            // ---------------------------- Plano -----------------------------
            widgets::card(ui, "Plano de execução", |ui| {
                let Some(info_ref) = info.as_ref() else {
                    hint_tip(
                        ui,
                        "TronScript não encontrado.",
                        "Sem instalação local do TronScript não há plano para exibir.",
                    );
                    return;
                };
                let plan = tron::preview_plan(info_ref, &selected);
                let args = tron::build_args(info_ref, &selected);
                let pulados = plan.iter().filter(|i| i.skipped).count();
                if plan.is_empty() {
                    hint_tip(
                        ui,
                        "Plano vazio.",
                        "Plano vazio: nenhuma opção reconhecida do Tron foi mapeada.",
                    );
                } else {
                    ui.horizontal(|ui| {
                        widgets::badge(ui, &format!("{} itens ativos", args.len()), OK);
                        widgets::badge(ui, &format!("{pulados} pulados"), WARN);
                        if args.iter().any(|a| a == "-d") {
                            widgets::badge(ui, "Simulação (-d)", ACCENT);
                        }
                    });
                    ui.add_space(6.0);
                    ui.label(RichText::new("Comando gerado:").size(12.0).color(MUTED));
                    widgets::mono(ui, &tron::profile_command_preview(info_ref, &selected));
                    ui.add_space(8.0);

                    // A lista completa fica recolhida: o resumo acima já diz o essencial.
                    let id = ui.make_persistent_id("tron-plano-detalhe");
                    let state =
                        egui::collapsing_header::CollapsingState::load_with_default_open(ui.ctx(), id, false);
                    let _ = state
                        .show_header(ui, |ui| {
                            ui.label(RichText::new("Ver plano detalhado").size(12.5).color(ACCENT));
                            ui.label(
                                RichText::new(format!("{} itens", plan.len()))
                                    .size(11.5)
                                    .color(MUTED),
                            );
                        })
                        .body(|ui| {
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
                                                ui.label(
                                                    RichText::new(format!("motivo: {}", item.reason))
                                                        .color(MUTED)
                                                        .size(11.5),
                                                );
                                            }
                                            ui.label(
                                                RichText::new(format!("estágio: {}", item.stage))
                                                    .color(MUTED)
                                                    .size(11.5),
                                            );
                                        });
                                    }
                                });
                        });
                }
            });
            ui.add_space(10.0);

            // ---------------------------- Pre-voo ---------------------------
            {
                let pf = self.preflight.clone();
                let loading = self.preflight_loading;
                let block = pf.as_ref().and_then(|p| p.hard_block());
                let warns = pf
                    .as_ref()
                    .map(|p| p.soft_warnings())
                    .unwrap_or_default();
                widgets::card(ui, "Pré-voo", |ui| {
                    if loading && pf.is_none() {
                        ui.horizontal(|ui| {
                            ui.spinner();
                            widgets::hint(ui, "Coletando espaço em disco, bateria e ponto de restauração…");
                        });
                    }
                    match &pf {
                        Some(p) => {
                            // Disco
                            ui.horizontal(|ui| {
                                if p.disk.free_bytes > 0
                                    && p.disk.free_bytes < tron::PREFLIGHT_MIN_FREE_BYTES
                                {
                                    widgets::badge(ui, "Espaço em disco insuficiente", WARN);
                                } else {
                                    widgets::badge(ui, "Disco OK", OK);
                                }
                                if p.disk.total_bytes > 0 {
                                    widgets::badge(
                                        ui,
                                        &format!(
                                            "{} livres de {}",
                                            tron::human_bytes(p.disk.free_bytes),
                                            tron::human_bytes(p.disk.total_bytes)
                                        ),
                                        MUTED,
                                    );
                                }
                            });
                            // Bateria
                            if p.battery.present {
                                ui.horizontal(|ui| {
                                    if p.battery.charging {
                                        widgets::badge(ui, "Na tomada", OK);
                                    } else {
                                        widgets::badge(ui, "Na bateria", WARN);
                                    }
                                    if let Some(pct) = p.battery.percent {
                                        widgets::badge(ui, &format!("{pct}%"), MUTED);
                                    }
                                });
                            }
                            // Ponto de restauracao
                            ui.horizontal(|ui| {
                                if p.restore.available {
                                    widgets::badge(ui, "Ponto de restauração recente", OK);
                                } else {
                                    widgets::badge(ui, "Ponto de restauração indisponível", WARN);
                                }
                                if !p.restore.last.is_empty() {
                                    widgets::hint(ui, &p.restore.last);
                                }
                            });
                            // Estado do Tron
                            if p.tron_running {
                                widgets::badge(ui, "Tron já em execução", WARN);
                            }
                            for w in warns.iter() {
                                widgets::hint(ui, w);
                            }
                            if let Some(b) = &block {
                                widgets::badge(ui, "Execução bloqueada no pré-voo", WARN);
                                widgets::hint(ui, b);
                            }
                        }
                        None => {
                            widgets::hint(
                                ui,
                                "Pré-voo ainda não coletado.",
                            );
                        }
                    }
                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        if ui
                            .add_enabled(!loading, egui::Button::new("Atualizar pré-voo"))
                            .on_hover_text(
                                "Recoleta espaço em disco, bateria, ponto de restauração e o estado do Tron. \
                                 Roda em segundo plano — a janela não trava.",
                            )
                            .clicked()
                        {
                            preflight_requested = true;
                        }
                        widgets::hint(
                            ui,
                            "Coleta em segundo plano; a janela não trava.",
                        );
                    });
                });
                ui.add_space(10.0);
            }

            // ---------------------------- Acoes -----------------------------
            widgets::card(ui, "Ações", |ui| {
                let Some(info_ref) = info.as_ref() else {
                    hint_tip(
                        ui,
                        "TronScript não encontrado.",
                        "Sem instalação local do TronScript não há nada a executar.",
                    );
                    return;
                };
                let admin = proc::is_admin();
                let live = self.tron_alive;
                // Bloqueio duro do pre-voo (pouco espaco / Tron ja rodando).
                let preflight_block = self.preflight.as_ref().and_then(|p| p.hard_block());
                let can_run = admin && !live && preflight_block.is_none();
                ui.horizontal(|ui| {
                    let tip = if !admin {
                        "Requer administrador — eleve pelo topo da janela para habilitar."
                    } else if live {
                        "Já existe um Tron em execução acompanhado por este app."
                    } else if let Some(b) = preflight_block.as_ref() {
                        b.as_str()
                    } else {
                        "Abre um console com cmd /k tron.bat e os switches do plano. \
                         Exige digitar CONFIRMAR para confirmar."
                    };
                    if ui
                        .add_enabled(can_run, widgets::primary_button("Iniciar Tron"))
                        .on_hover_text(tip)
                        .clicked()
                    {
                        start_requested = Some((tron::build_args(info_ref, &selected), false));
                    }
                    if ui
                        .add_enabled(can_run, egui::Button::new("Simulação (-d)"))
                        .on_hover_text(
                            "Roda o Tron em modo SIMULAÇÃO: percorre o script inteiro sem aplicar \
                             as correções — nada é alterado no Windows. Usa o mesmo fluxo de \
                             confirmação (digitar CONFIRMAR).",
                        )
                        .clicked()
                    {
                        start_requested = Some((
                            tron::with_dry_run(&tron::build_args(info_ref, &selected)),
                            true,
                        ));
                    }
                    if ui
                        .button("Abrir pasta do Tron")
                        .on_hover_text(
                            "Abre a pasta da instalação do TronScript no Explorador (somente leitura).",
                        )
                        .clicked()
                    {
                        if let Err(e) = hydra::open_folder(&info_ref.root) {
                            toasts.err(format!("Não foi possível abrir a pasta do Tron: {e}"));
                        }
                    }
                });
                if !admin {
                    hint_tip(
                        ui,
                        "Requer administrador — eleve pelo topo.",
                        "O TronScript precisa alterar serviços, registro e arquivos do Windows: \
                         sem elevação o botão \"Iniciar Tron\" fica desabilitado.",
                    );
                } else if live {
                    hint_tip(
                        ui,
                        "Tron em execução.",
                        "Já existe um Tron em execução acompanhado por este app. Aguarde terminar \
                         ou feche o console do Tron antes de iniciar outro.",
                    );
                } else if let Some(b) = preflight_block.as_ref() {
                    widgets::badge(ui, "Execução bloqueada no pré-voo", WARN);
                    hint_tip(ui, b, b);
                }
                ui.add_space(10.0);
                divider(ui);
                ui.add_space(10.0);

                let has_settings = info_ref.settings_path.as_ref().map(|p| p.exists()).unwrap_or(false);
                let backup = tron::last_backup(info_ref);
                ui.horizontal(|ui| {
                    if ui
                        .add_enabled(has_settings, egui::Button::new("Aplicar overlay"))
                        .on_hover_text(
                            "Grava os SKIP_* do perfil em resources\\functions\\tron_settings.bat \
                             (cria um backup .bak-<timestamp> antes de escrever).",
                        )
                        .clicked()
                    {
                        overlay_requested = true;
                    }
                    if ui
                        .add_enabled(backup.is_some(), egui::Button::new("Restaurar backup"))
                        .on_hover_text(
                            "Desfaz o overlay copiando o backup .bak mais recente de volta para \
                             tron_settings.bat.",
                        )
                        .clicked()
                    {
                        restore_requested = backup.clone();
                    }
                });
                if !has_settings {
                    hint_tip(
                        ui,
                        "tron_settings.bat não encontrado.",
                        "Sem o arquivo de settings nesta instalação o overlay fica indisponível.",
                    );
                }
                if let Some(path) = &backup {
                    widgets::kv(ui, "Último backup:", &path.display().to_string());
                } else {
                    hint_tip(
                        ui,
                        "Nenhum backup encontrado.",
                        "Nenhum arquivo tron_settings.bat.bak-* foi encontrado ao lado do settings.",
                    );
                }
                hint_tip(
                    ui,
                    "O overlay só mexe nas variáveis SKIP_*.",
                    "O overlay só mexe nas variáveis SKIP_* do arquivo de settings; o backup fica \
                     ao lado dele.",
                );
            });
            ui.add_space(10.0);

            // ------------------------ Ultima execucao ----------------------
            {
                let summary = self.last_summary.clone();
                let loading = self.last_summary_loading;
                widgets::card(ui, "Última execução", |ui| {
                    if loading && summary.is_none() {
                        ui.horizontal(|ui| {
                            ui.spinner();
                            widgets::hint(ui, "Lendo o log do Tron…");
                        });
                    }
                    match &summary {
                        Some(s) if !s.is_empty() => {
                            ui.horizontal(|ui| {
                                if !s.version.is_empty() {
                                    widgets::badge(ui, &format!("v{}", s.version), MUTED);
                                }
                                if let Some(secs) = s.duration_secs {
                                    widgets::badge(ui, &format!("duração {secs:.0} s"), MUTED);
                                }
                                if s.error_count > 0 {
                                    widgets::badge(ui, &format!("{} erro(s)", s.error_count), WARN);
                                }
                                if s.critical_count > 0 {
                                    widgets::badge(ui, &format!("{} crítico(s)", s.critical_count), ERR);
                                }
                                if s.reboot_signals.is_empty() {
                                    widgets::badge(ui, "sem reinício", OK);
                                } else {
                                    widgets::badge(
                                        ui,
                                        &format!("reboot/{}", s.reboot_signals.join(", ")),
                                        WARN,
                                    );
                                }
                            });
                            if !s.stop_reason.is_empty() {
                                widgets::hint(ui, &s.stop_reason);
                            }
                            if !s.stages.is_empty() {
                                ui.add_space(4.0);
                                ui.label(
                                    RichText::new("Etapas executadas:")
                                        .size(12.5)
                                        .color(MUTED),
                                );
                                ui.horizontal_wrapped(|ui| {
                                    for st in s.stages.iter() {
                                        match crate::core::tron::stage_label(st) {
                                            Some(lbl) => widgets::badge_tip(ui, lbl, MUTED, st),
                                            None => widgets::badge_tip(
                                                ui,
                                                st,
                                                MUTED,
                                                "Estágio não traduzido (mostrando o nome do log).",
                                            ),
                                        }
                                    }
                                });
                            }
                            if !s.errors.is_empty() {
                                ui.add_space(4.0);
                                ui.label(RichText::new("Primeiros erros:").size(12.5).color(MUTED));
                                for e in s.errors.iter().take(5) {
                                    let line = ellipsis(e, 110);
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(&line).monospace().size(11.0).color(WARN),
                                        )
                                        .wrap(),
                                    )
                                    .on_hover_text(e);
                                }
                            }
                        }
                        Some(_) => {
                            hint_tip(
                                ui,
                                "Sem log do Tron para resumir.",
                                "O log da última execução não foi encontrado (ou está vazio). O resumo \
                                 aparece aqui depois da primeira execução do TronScript.",
                            );
                        }
                        None => {
                            widgets::hint(ui, "Resumo ainda não coletado.");
                        }
                    }
                    ui.add_space(4.0);
                    if ui
                        .add_enabled(!loading, egui::Button::new("Atualizar resumo"))
                        .on_hover_text(
                            "Relê o log do Tron e refaz o resumo da última execução (erros, \
                             duração, etapas e sinais de reinício).",
                        )
                        .clicked()
                    {
                        summary_requested = true;
                    }
                });
                ui.add_space(10.0);
            }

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
                            ui.label(
                                RichText::new(format!("PID {}", r.pid)).size(12.5).color(TEXT_SEC),
                            );
                        });
                        ui.add_space(6.0);
                        widgets::kv(ui, "Iniciado em:", r.started_at.as_str());
                        widgets::kv(ui, "Perfil:", r.profile.as_str());
                        widgets::kv(ui, "Args:", &r.args.join(" "));
                        widgets::kv(ui, "Log:", &r.log_path.display().to_string());
                        ui.add_space(8.0);
                        ui.horizontal(|ui| {
                            if self.tracking {
                                if ui
                                    .button("Parar acompanhamento")
                                    .on_hover_text(
                                        "Só para de ler o log — o Tron continua rodando no console.",
                                    )
                                    .clicked()
                                {
                                    stop_tracking = true;
                                }
                            } else if ui
                                .button("Retomar acompanhamento")
                                .on_hover_text("Volta a ler o log do Tron em tempo real.")
                                .clicked()
                            {
                                resume_tracking = true;
                            }
                            if ui
                                .button("Limpar log")
                                .on_hover_text(
                                    "Limpa apenas o log mostrado na tela (não apaga arquivos nem o log do Tron).",
                                )
                                .clicked()
                            {
                                self.log_lines.clear();
                            }
                        });
                        if r.log_path.as_os_str().is_empty() || !r.log_path.exists() {
                            hint_tip(
                                ui,
                                "Log esperado em C:\\logs\\tron\\tron.log",
                                "O Tron grava o log em C:\\logs\\tron\\tron.log; esse caminho ainda \
                                 não existe no disco.",
                            );
                        }
                        self.log_lines.ui(ui, 220.0);
                    }
                    None => {
                        hint_tip(
                            ui,
                            "Nenhuma execução em acompanhamento.",
                            "Use \"Iniciar Tron\" para rodar o TronScript; esta aba acompanha o log \
                             em tempo real.",
                        );
                        if !self.log_lines.lines.is_empty() {
                            if ui
                                .button("Limpar log")
                                .on_hover_text(
                                    "Limpa apenas o log mostrado na tela (não apaga arquivos nem o log do Tron).",
                                )
                                .clicked()
                            {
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
                    hint_tip(
                        ui,
                        "Sem execuções registradas.",
                        "Nenhuma execução do TronScript foi registrada neste PC.",
                    );
                } else {
                    egui::ScrollArea::vertical()
                        .max_height(140.0)
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            egui::Grid::new("tron-historico")
                                .num_columns(4)
                                .striped(true)
                                .show(ui, |ui| {
                                    ui.label(RichText::new("Início").strong().size(12.0).color(MUTED));
                                    ui.label(RichText::new("Perfil").strong().size(12.0).color(MUTED));
                                    ui.label(
                                        RichText::new("Versão").strong().size(12.0).color(MUTED),
                                    );
                                    ui.label(
                                        RichText::new("Argumentos").strong().size(12.0).color(MUTED),
                                    );
                                    ui.end_row();
                                    for h in history.iter().take(10) {
                                        let started = h.get("started_at").and_then(|v| v.as_str()).unwrap_or("—");
                                        let profile = h.get("profile").and_then(|v| v.as_str()).unwrap_or("—");
                                        let version = h.get("version").and_then(|v| v.as_str()).unwrap_or("—");
                                        let args = h
                                            .get("args")
                                            .and_then(|v| v.as_array())
                                            .map(|a| {
                                                a.iter()
                                                    .filter_map(|x| x.as_str())
                                                    .collect::<Vec<_>>()
                                                    .join(" ")
                                            })
                                            .unwrap_or_default();
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(short_time(started)).size(12.0),
                                            ),
                                        )
                                        .on_hover_text(started);
                                        ui.label(RichText::new(profile).size(12.0));
                                        ui.label(RichText::new(version).size(12.0));
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(ellipsis(&args, 70))
                                                    .monospace()
                                                    .size(11.5),
                                            ),
                                        )
                                        .on_hover_text(&args);
                                        ui.end_row();
                                    }
                                });
                        });
                }
            });
            ui.add_space(10.0);

            hint_tip(
                ui,
                "O Tron age sobre o Windows local — o app só prepara switches e acompanha o log.",
                "Aviso honesto: o Tron não varre pastas específicas — ele age sobre a instalação \
                 local do Windows que está rodando. O PC Sentinel apenas prepara switches, mostra o \
                 plano e acompanha o log.",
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
        if preflight_requested {
            self.start_preflight();
        }
        if summary_requested {
            self.start_last_summary();
        }
        if check_release_requested {
            self.start_release_check();
        }
        if let Some(rel) = install_release_requested {
            self.pending_release = Some(rel.clone());
            self.update_confirm = Some(ConfirmState::new(
                format!("Instalar o TronScript v{}", rel.version),
                Self::install_confirm_body(&rel),
                "Baixar e instalar",
                true,
            ));
        }
        if open_releases {
            // Abre o navegador padrao na pagina de releases (sem chamada extra de rede).
            let _ = crate::core::proc::run_command(
                "explorer.exe",
                &["https://github.com/bmrf/tron/releases".to_string()],
                None,
                &[],
                Some(std::time::Duration::from_secs(10)),
            );
        }

        // Cada acao destrutiva vira uma confirmacao explicita.
        if let Some((args, dry_run)) = start_requested {
            let mut body = if dry_run {
                format!(
                    "SIMULAÇÃO: o Tron vai percorrer o script inteiro sem aplicar correções — \
                     nada será alterado no Windows.\n\n\
                     Isso abre um console (cmd /k tron.bat) com {} switch(es), incluindo o -d \
                     (simulação) do modo de teste.\n\n\
                     Confirme para continuar.",
                    args.len()
                )
            } else {
                format!(
                    "Isso abre um console (cmd /k tron.bat) com {} switch(es) e roda o Tron de \
                     verdade no Windows.\n\n\
                     O Tron altera o sistema (serviços, registro, arquivos) e pode reiniciar a máquina.\n\n\
                     Confirme para continuar.",
                    args.len()
                )
            };
            // Aviso de reinicio: -r (reinicia), -o (desliga), -asm (reinicia em
            // Modo de Seguranca). O aviso e apenas informative — a confirmacao
            // exigindo CONFIRMAR continua igual.
            if tron::requests_reboot(&args) {
                body.push_str(
                    "\n\nATENÇÃO: a seleção atual pede REINÍCIO/DESLIGAMENTO no final \
                     (-r reinicia, -o desliga, -asm reinicia em Modo de Segurança). \
                     O PC pode reiniciar ou desligar sozinho quando o Tron terminar.",
                );
            }
            self.confirm = Some(
                ConfirmState::new(
                    if dry_run {
                        "Simular TronScript (-d)"
                    } else {
                        "Iniciar TronScript"
                    },
                    body,
                    if dry_run { "Simular" } else { "Iniciar Tron" },
                    !dry_run,
                )
                .typed("CONFIRMAR"),
            );
            self.pending = Some(TronAction::StartRun { args, dry_run });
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
        self.reattach_live_run();
        self.loaded = true;
    }

    /// Re-atacha a execucao viva do historico (F10/M6).
    ///
    /// Ao reabrir o app, se a ultima execucao do `tron_runs.json` ainda tem um
    /// PID vivo, o card "Execucao do Tron" volta a acompanhar o log em vez de
    /// mostrar "nenhuma execucao em acompanhamento".
    fn reattach_live_run(&mut self) {
        if self.run.is_some() {
            return;
        }
        let history = tron::run_history();
        let Some(handle) = tron::pick_live_run(&history, &|pid| tron::is_running(pid)) else {
            return;
        };
        self.run = Some(handle);
        self.tron_alive = true;
        self.tracking = true;
        self.log_offset = 0;
        self.log_seen_at = None;
        self.last_tail = Instant::now();
        self.last_alive_check = Instant::now();
    }

    /// Coleta o pre-voo em background (nunca no frame).
    fn start_preflight(&mut self) {
        if self.preflight_loading {
            return;
        }
        self.preflight_loading = true;
        self.preflight_token += 1;
        let (tx, rx) = std::sync::mpsc::channel::<tron::Preflight>();
        self.preflight_rx = Some(rx);
        let _ = std::thread::Builder::new()
            .name("task-tron-preflight".into())
            .spawn(move || {
                let p = tron::collect_preflight();
                let _ = tx.send(p);
            });
    }

    /// Le e resume o log da ultima execucao em background.
    fn start_last_summary(&mut self) {
        if self.last_summary_loading {
            return;
        }
        let Some(info) = self.info.clone() else {
            return;
        };
        let Some(log_path) = info.log_path.clone() else {
            return;
        };
        self.last_summary_loading = true;
        let (tx, rx) = std::sync::mpsc::channel::<tron::TronRunSummary>();
        self.summary_rx = Some(rx);
        let _ = std::thread::Builder::new()
            .name("task-tron-resumo".into())
            .spawn(move || {
                // Le so o fim do log: o resumo nao precisa do arquivo inteiro.
                let text = read_tail(&log_path, 512 * 1024);
                let s = tron::parse_last_run_summary(&text);
                let _ = tx.send(s);
            });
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
            TronAction::StartRun { args, dry_run } => {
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
                        if dry_run {
                            toasts.ok(format!(
                                "Simulação do Tron iniciada (PID {pid}) — nada será alterado."
                            ));
                        } else {
                            toasts.ok(format!(
                                "Tron iniciado (PID {pid}) — acompanhe o log abaixo."
                            ));
                        }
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
        // Coletas em background (pre-voo e resumo da ultima execucao).
        if let Some(rx) = &self.preflight_rx {
            if let Ok(p) = rx.try_recv() {
                self.preflight = Some(p);
                self.preflight_loading = false;
                self.preflight_rx = None;
            }
        }
        if let Some(rx) = &self.summary_rx {
            if let Ok(s) = rx.try_recv() {
                self.last_summary = Some(s);
                self.last_summary_loading = false;
                self.summary_rx = None;
            }
        }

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

/// Linha curta com a explicação completa no tooltip (evita paredes de texto).
fn hint_tip(ui: &mut egui::Ui, short: &str, tip: &str) {
    ui.add(egui::Label::new(RichText::new(short).color(TEXT_SEC).size(12.0)).wrap())
        .on_hover_text(tip);
}

/// Divisor fino entre blocos (demarca a hierarquia sem parecer clicável).
fn divider(ui: &mut egui::Ui) {
    let (line, _) =
        ui.allocate_exact_size(egui::vec2(ui.available_width(), 1.0), egui::Sense::hover());
    ui.painter()
        .rect_filled(line, egui::CornerRadius::ZERO, BORDER);
}

/// Timestamp legível (sem fração de segundo nem fuso).
fn short_time(stamp: &str) -> String {
    let s = stamp.trim();
    match s.get(..19) {
        Some(head) => head.replace('T', " "),
        None => s.to_string(),
    }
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

/// Le apenas o fim de um arquivo (o log do Tron pode ter dezenas de MB).
fn read_tail(path: &std::path::Path, max_bytes: u64) -> String {
    let Ok(meta) = std::fs::metadata(path) else {
        return String::new();
    };
    let len = meta.len();
    let mut f = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(_) => return String::new(),
    };
    use std::io::{Read, Seek, SeekFrom};
    let start = len.saturating_sub(max_bytes);
    if f.seek(SeekFrom::Start(start)).is_err() {
        return String::new();
    }
    let mut buf = Vec::new();
    if f.read_to_end(&mut buf).is_err() {
        return String::new();
    }
    String::from_utf8_lossy(&buf).into_owned()
}
