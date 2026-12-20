//! View da central de atualizacoes (checkers Rust + relatorio markdown).
use super::widgets::{
    self, ConfirmAnswer, ConfirmState, LogView, TaskSlot, Toasts, ACCENT, ERR, MUTED, OK, WARN,
};
use crate::core::{
    config::Config,
    hydra, paths, proc, selfupdate, tron_update,
    updates::{self, UpdatesReport},
    windows_tools,
};
use eframe::egui::{self, RichText};
use std::path::PathBuf;
use std::time::{Duration, Instant};

pub struct UpdatesView {
    report: Option<UpdatesReport>,
    task: Option<TaskSlot<UpdatesReport>>,
    logs: LogView,
    last_attempt: Option<Instant>,
    file_stamp: Option<(u64, u64, u64)>,
    /// Tarefa de download/verificacao da atualizacao do proprio app.
    update_task: Option<TaskSlot<UpdateOutcome>>,
    /// Confirmacao do download (pendente).
    update_confirm: Option<ConfirmState>,
    /// Release escolhido para atualizar (tag + assets).
    update_release: Option<selfupdate::SelfRelease>,
    /// O app deve fechar (o helper da atualizacao ja foi disparado).
    close_requested: bool,
    /// Um novo relatório foi carregado (o painel de protecao deve se atualizar).
    report_fresh: bool,
    /// Atualizacao de componente seguro (TronScript / assinaturas do Defender).
    comp_task: Option<TaskSlot<String>>,
    comp_confirm: Option<ConfirmState>,
    comp_action: Option<CompAction>,
    /// Versao para a qual a auto-atualizacao ja foi disparada (evita loop).
    auto_update_for: Option<String>,
}

/// Executa o download/verificacao/agendamento da atualizacao do app (worker).
fn apply_release_update(
    ctx: &crate::core::tasks::TaskCtx,
    rel: selfupdate::SelfRelease,
) -> Result<UpdateOutcome, String> {
    let exe = selfupdate::find_exe_asset(&rel)
        .ok_or("o release não traz o arquivo pc-sentinel.exe")?
        .clone();
    let sum = selfupdate::find_checksum_asset(&rel)
        .ok_or("o release não traz o arquivo SHA256SUMS.txt")?
        .clone();
    ctx.log(format!("Baixando {}.", exe.name));
    let dir = selfupdate::updates_dir();
    let out = selfupdate::download_verified(&exe, &sum, &dir)?;
    ctx.log(format!("SHA-256 conferido: {}", out.sha256));
    let atual = std::env::current_exe().map_err(|e| format!("executável atual: {e}"))?;
    let script = selfupdate::stage_apply_script(&out.path, &atual, std::process::id(), &dir)?;
    ctx.log("Aplicando a atualização (o app vai fechar).");
    selfupdate::launch_apply_script(&script)?;
    Ok(UpdateOutcome::Aplicado(out.path))
}

/// Busca a lista de releases do proprio app no GitHub (canal estavel/beta).
fn fetch_release(beta: bool) -> Result<selfupdate::SelfRelease, String> {
    let url = "https://api.github.com/repos/slydtaz/pc-sentinel/releases?per_page=30";
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(6))
        .timeout(Duration::from_secs(15))
        .build();
    let req = agent
        .get(url)
        .set("User-Agent", "pc-sentinel/1.3")
        .set("Accept", "application/vnd.github+json");
    let resp = req.call().map_err(|e| format!("falha de rede: {e}"))?;
    let body: serde_json::Value = resp
        .into_json()
        .map_err(|e| format!("resposta inválida: {e}"))?;
    let releases = selfupdate::parse_releases(&body);
    selfupdate::pick_release(&releases, beta)
        .cloned()
        .ok_or_else(|| "nenhum release disponível".to_string())
}

/// Resultado da tarefa de auto-atualizacao.
enum UpdateOutcome {
    /// Aplicacao concluida: o helper foi disparado e o app deve fechar.
    /// Carrega o caminho do executador novo (informativo no log).
    Aplicado(#[allow(dead_code)] PathBuf),
}

#[derive(Clone, Copy)]
enum CompAction {
    Tron,
    Defender,
}

impl UpdatesView {
    pub fn new() -> Self {
        let path = paths::updates_last_path();
        Self {
            report: updates::load_last(&path),
            task: None,
            logs: LogView::default(),
            last_attempt: None,
            file_stamp: Self::stamp(&path),
            update_task: None,
            update_confirm: None,
            update_release: None,
            close_requested: false,
            report_fresh: false,
            comp_task: None,
            comp_confirm: None,
            comp_action: None,
            auto_update_for: None,
        }
    }

    /// O app deve fechar (chamado pelo shell).
    pub fn take_close_request(&mut self) -> bool {
        std::mem::take(&mut self.close_requested)
    }

    /// Verdadeiro uma vez depois que um novo relatório de atualizacoes carregou.
    ///
    /// O shell usa isso para invalidar o painel de protecao (que senao ficaria
    /// "não verificado" ate o cooldown de 60 s).
    pub fn take_report_fresh(&mut self) -> bool {
        std::mem::take(&mut self.report_fresh)
    }

    /// Busca o release mais recente do proprio app (canal do config).
    fn fetch_self_release(&self) -> Result<selfupdate::SelfRelease, String> {
        fetch_release(Config::load(None).get_bool("update_beta_channel"))
    }

    /// Baixa, verifica e prepara a aplicacao da atualizacao (em thread).
    fn start_update(&mut self, rel: selfupdate::SelfRelease) {
        if self.update_task.is_some() {
            return;
        }
        self.auto_update_for = Some(rel.tag.trim_start_matches('v').to_string());
        self.update_task = Some(TaskSlot::spawn(
            format!("Atualizando para {}", rel.tag),
            move |ctx, _p| apply_release_update(&ctx, rel),
        ));
    }

    /// Dispara a auto-atualizacao em background (quando habilitada nas Configuracoes).
    fn start_auto_update(&mut self, cfg: &Config, toasts: &mut Toasts, versao: String) {
        if self.update_task.is_some() {
            return;
        }
        self.auto_update_for = Some(versao.clone());
        let beta = cfg.get_bool("update_beta_channel");
        toasts.ok(format!(
            "Atualização automática ligada: baixando v{versao}…"
        ));
        self.update_task = Some(TaskSlot::spawn(
            format!("Atualização automática para {versao}"),
            move |ctx, _p| {
                let rel = fetch_release(beta)?;
                apply_release_update(&ctx, rel)
            },
        ));
    }

    /// Processa tarefas em background e dispara a auto-atualizacao mesmo fora da aba.
    pub fn poll_background(&mut self, cfg: &Config, toasts: &mut Toasts) {
        let mut finished = None;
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
            match res {
                Ok(rep) => {
                    let n = rep.changed.len();
                    let items = rep.items.len();
                    self.report = Some(rep);
                    self.file_stamp = Self::stamp(&paths::updates_last_path());
                    self.report_fresh = true;
                    if n > 0 {
                        toasts.ok(format!(
                            "Verificação concluída: {items} itens, {n} mudança(s) desde a última vez"
                        ));
                    } else {
                        toasts.ok(format!(
                            "Verificação concluída: {items} itens, sem mudanças"
                        ));
                    }
                }
                Err(e) => toasts.err(format!("Falha na verificação: {e}")),
            }
        }

        let mut comp_finished: Option<Result<String, String>> = None;
        if let Some(slot) = &mut self.comp_task {
            self.logs.extend(slot.drain_logs());
            if let Some(r) = slot.poll() {
                comp_finished = Some(r);
            }
        }
        if let Some(res) = comp_finished {
            if let Some(slot) = self.comp_task.take() {
                self.logs.extend(slot.drain_logs());
            }
            crate::core::sound::play_completion(res.is_err());
            match res {
                Ok(msg) => toasts.ok(msg),
                Err(e) if e == "cancelado" => {
                    toasts.ok("Atualização cancelada — nada foi alterado.")
                }
                Err(e) => toasts.err(format!("Falha ao atualizar componente: {e}")),
            }
        }

        let mut update_finished: Option<Result<UpdateOutcome, String>> = None;
        if let Some(slot) = &mut self.update_task {
            self.logs.extend(slot.drain_logs());
            if let Some(r) = slot.poll() {
                update_finished = Some(r);
            }
        }
        if let Some(res) = update_finished {
            self.update_task = None;
            match res {
                Ok(UpdateOutcome::Aplicado(_)) => {
                    toasts.ok("Atualização pronta — o app vai fechar e abrir de novo");
                    self.close_requested = true;
                }
                Err(e) => toasts.err(format!("Falha na atualização: {e}")),
            }
        }

        // Auto-atualizacao: so roda com a opcao ligada e quando o relatorio aponta
        // versao mais nova do proprio PC Sentinel. Tenta uma vez por versao.
        if cfg.get_bool("auto_update_app")
            && cfg.get_bool("auto_update_app_confirmed")
            && self.update_task.is_none()
        {
            let versao = self
                .report
                .as_ref()
                .and_then(|r| {
                    r.items
                        .iter()
                        .find(|i| i.id == "pc_sentinel" && i.status == "atualizacao_disponivel")
                        .map(|i| i.disponivel.clone())
                })
                .filter(|v| !v.is_empty());
            if let Some(v) = versao {
                if self.auto_update_for.as_deref() != Some(v.as_str()) {
                    self.start_auto_update(cfg, toasts, v);
                }
            }
        }
    }

    pub fn busy(&self) -> bool {
        self.task.as_ref().map(|s| s.running()).unwrap_or(false)
            || self
                .update_task
                .as_ref()
                .map(|s| s.running())
                .unwrap_or(false)
            || self
                .comp_task
                .as_ref()
                .map(|s| s.running())
                .unwrap_or(false)
    }

    /// Inicia a atualizacao de um componente seguro (em background).
    fn start_component(&mut self, action: CompAction) {
        if self.comp_task.is_some() {
            return;
        }
        self.comp_task = Some(match action {
            CompAction::Tron => TaskSlot::spawn("Baixar e atualizar TronScript", |ctx, p| {
                let mut log = |l: &str| ctx.log(l);
                let rel = tron_update::fetch_latest_tron()?;
                log(&format!(
                    "Fonte oficial: Tron v{} ({} bytes)",
                    rel.version, rel.size
                ));
                let mut prog = |d: u64, t: u64, txt: &str| {
                    widgets::set_progress(&p, d as usize, t as usize, txt.to_string());
                };
                let out = tron_update::install_latest_tron(&rel, Some(&ctx), &mut prog, &mut log)?;
                Ok(format!(
                    "Tron v{} instalado em {}",
                    out.version,
                    out.dest.display()
                ))
            }),
            CompAction::Defender => {
                TaskSlot::spawn("Atualizar assinaturas do Defender", |ctx, _p| {
                    let mut log = |l: &str| ctx.log(l);
                    windows_tools::defender_update_signatures(Some(&ctx), &mut log)
                })
            }
        });
    }

    /// Tarefas desta view para o pop-up global.
    pub fn task_summaries(&self) -> Vec<widgets::TaskSummary> {
        let mut out: Vec<widgets::TaskSummary> = Vec::new();
        if let Some(slot) = self.task.as_ref().filter(|s| s.running()) {
            out.push(widgets::TaskSummary {
                id: "updates-main".into(),
                view: "Atualizações",
                label: slot.label.clone(),
                elapsed_secs: slot.elapsed_secs(),
                progress: slot.progress(),
                cancellable: false,
            });
        }
        if let Some(slot) = self.update_task.as_ref().filter(|s| s.running()) {
            out.push(widgets::TaskSummary {
                id: "updates-self".into(),
                view: "Atualizações",
                label: slot.label.clone(),
                elapsed_secs: slot.elapsed_secs(),
                progress: slot.progress(),
                cancellable: false,
            });
        }
        if let Some(slot) = self.comp_task.as_ref().filter(|s| s.running()) {
            out.push(widgets::TaskSummary {
                id: "updates-comp".into(),
                view: "Atualizações",
                label: slot.label.clone(),
                elapsed_secs: slot.elapsed_secs(),
                progress: slot.progress(),
                cancellable: true,
            });
        }
        out
    }

    /// Cancela a tarefa com o id informado (pop-up global).
    pub fn cancel_task(&mut self, id: &str) -> bool {
        if id == "updates-main" {
            if let Some(slot) = &self.task {
                slot.cancel();
            }
            return true;
        }
        if id == "updates-comp" {
            if let Some(slot) = &self.comp_task {
                slot.cancel();
            }
            return true;
        }
        false
    }

    fn stamp(path: &std::path::Path) -> Option<(u64, u64, u64)> {
        let m = std::fs::metadata(path).ok()?;
        let mt = m
            .modified()
            .ok()?
            .duration_since(std::time::UNIX_EPOCH)
            .ok()?
            .as_secs();
        Some((mt, m.len(), mt))
    }

    fn stale(&self) -> bool {
        let path = paths::updates_last_path();
        match std::fs::metadata(&path).and_then(|m| m.modified()) {
            Ok(mt) => mt
                .elapsed()
                .map(|e| e >= Duration::from_secs(600))
                .unwrap_or(true),
            Err(_) => true,
        }
    }

    fn start_check(&mut self, cfg2: Config) {
        if self.task.is_some() {
            return;
        }
        self.last_attempt = Some(Instant::now());
        self.task = Some(TaskSlot::spawn(
            "Verificar atualizações",
            move |ctx, _p| {
                ctx.log("Consultando fontes (GitHub, endoflife.date, VirusTotal, Windows).");
                let mut rep = updates::check_all(&cfg2);
                let path = paths::updates_last_path();
                let prev = updates::load_last(&path);
                rep.changed = updates::changed_since(prev.as_ref(), &rep);
                if let Err(e) = updates::save_report(&rep, &path) {
                    ctx.log(format!("Aviso: falha ao salvar último relatório: {e}"));
                }
                Ok(rep)
            },
        ));
    }

    /// Auto-load na abertura: se não há relatório ou ele está velho (> 10 min), verifica tudo em background.
    pub fn preload(&mut self, cfg: &Config) {
        let path = paths::updates_last_path();
        self.file_stamp = Self::stamp(&path);
        if !cfg.get("auto_check_updates").as_bool().unwrap_or(true) {
            return;
        }
        let stale = self.stale();
        let cooldown_ok = self
            .last_attempt
            .map(|t| t.elapsed() >= Duration::from_secs(120))
            .unwrap_or(true);
        if stale && cooldown_ok {
            self.start_check(cfg.clone());
        }
    }

    /// Ao abrir a aba: recarrega se o arquivo de relatório mudou fora do app; auto-verifica se estiver velho.
    pub fn refresh_if_changed(&mut self, cfg: &mut Config) {
        let path = paths::updates_last_path();
        let stamp = Self::stamp(&path);
        if stamp != self.file_stamp {
            if let Some(rep) = updates::load_last(&path) {
                self.report = Some(rep);
                self.report_fresh = true;
            }
            self.file_stamp = stamp;
        }
        if self.task.is_none() {
            let cooldown_ok = self
                .last_attempt
                .map(|t| t.elapsed() >= Duration::from_secs(120))
                .unwrap_or(true);
            let auto = cfg.get("auto_check_updates").as_bool().unwrap_or(true);
            if auto && self.stale() && cooldown_ok {
                self.start_check(cfg.clone());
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
        self.poll_background(cfg, toasts);

        if let Some(slot) = &self.task {
            widgets::task_panel(ui, slot);
            ui.add_space(8.0);
        }

        // Confirmacao da auto-atualizacao (modal).
        match widgets::confirm(ctx, &mut self.update_confirm) {
            ConfirmAnswer::Confirmed => {
                if let Some(rel) = self.update_release.take() {
                    self.start_update(rel);
                }
            }
            ConfirmAnswer::Cancelled => {
                self.update_release = None;
            }
            ConfirmAnswer::Pending => {}
        }
        // Confirmacao de atualizacao de componente seguro (Tron / Defender).
        match widgets::confirm_with_id(ctx, &mut self.comp_confirm, "updates-comp-confirm") {
            ConfirmAnswer::Confirmed => {
                if let Some(action) = self.comp_action.take() {
                    self.start_component(action);
                }
            }
            ConfirmAnswer::Cancelled => self.comp_action = None,
            ConfirmAnswer::Pending => {}
        }
        if let Some(slot) = &self.update_task {
            widgets::task_panel(ui, slot);
            ui.add_space(8.0);
        }
        if let Some(slot) = &self.comp_task {
            widgets::task_panel(ui, slot);
            ui.add_space(8.0);
        }

        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
            ui.heading("Atualizações");
            widgets::hint(ui, "Verifica Tron, Hydra, Defender, suporte do Windows, chaves do VirusTotal, Rust, PowerShell e o próprio PC Sentinel.");
            ui.add_space(8.0);

            ui.horizontal(|ui| {
                if ui
                    .add_enabled(self.task.is_none(), widgets::primary_button("Verificar agora"))
                    .on_hover_text("Consulta as fontes oficiais (GitHub, endoflife.date e Windows). Só leitura de rede; nada é instalado ou baixado.")
                    .clicked()
                {
                    self.start_check(cfg.clone());
                }
                let has = self.report.is_some();
                if ui
                    .add_enabled(has && self.task.is_none(), egui::Button::new("Salvar .md"))
                    .on_hover_text("Salva o relatório atual em Markdown na pasta data/reports.")
                    .clicked()
                {
                    if let Some(rep) = &self.report {
                        let md = updates::markdown_report(rep);
                        let path = paths::reports_dir().join(format!(
                            "updates-{}.md",
                            chrono::Local::now().format("%Y%m%d-%H%M%S")
                        ));
                        match std::fs::write(&path, md) {
                            Ok(()) => toasts.ok(format!("Relatório salvo em {}", path.display())),
                            Err(e) => toasts.err(format!("Falha ao salvar relatório: {e}")),
                        }
                    }
                }
                if ui
                    .add_enabled(has, egui::Button::new("Copiar"))
                    .on_hover_text("Copia o relatório em Markdown para a área de transferência (útil para compartilhar).")
                    .clicked()
                {
                    if let Some(rep) = &self.report {
                        ctx.copy_text(updates::markdown_report(rep));
                        toasts.ok("Relatório copiado para a área de transferência");
                    }
                }
                if ui
                    .button("Abrir relatórios")
                    .on_hover_text("Abre a pasta data/reports no Explorador.")
                    .clicked()
                {
                    if let Err(e) = hydra::open_folder(&paths::reports_dir()) {
                        toasts.err(format!("Não foi possível abrir a pasta: {e}"));
                    }
                }
            });

            if !self.logs.lines.is_empty() {
                ui.add_space(6.0);
                egui::CollapsingHeader::new("Detalhes da verificação")
                    .id_salt("updates-logs")
                    .default_open(false)
                    .show(ui, |ui| {
                        self.logs.ui(ui, 120.0);
                    });
            }

            ui.add_space(10.0);
            // Auto-atualizacao do proprio app (so quando ha versao nova).
            {
                let versao = self
                    .report
                    .as_ref()
                    .and_then(|r| {
                        r.items
                            .iter()
                            .find(|i| i.id == "pc_sentinel")
                            .filter(|i| i.status == "atualizacao_disponivel")
                            .map(|i| i.disponivel.clone())
                    });
                if let Some(versao) = versao {
                    widgets::card(ui, "Atualização do PC Sentinel", |ui| {
                        widgets::badge(ui, "versão nova disponível", ACCENT);
                        widgets::hint(
                            ui,
                            &format!(
                                "Instalada: {} — disponível: {}. O download vem do repositório \
                                 oficial e é conferido por SHA-256 antes de ser aplicado.",
                                crate::core::paths::app_version(),
                                versao
                            ),
                        );
                        ui.add_space(4.0);
                        let resp = ui.add_enabled(
                            self.update_task.is_none() && self.task.is_none(),
                            widgets::primary_button(&format!("Baixar e atualizar para {versao}")),
                        );
                        let resp = resp.on_hover_text(
                            "Baixa o release do GitHub, confere o SHA-256, faz backup do \
                             executável atual e reinicia o app. As tarefas em andamento serão \
                             interrompidas.",
                        );
                        if resp.clicked() {
                            match self.fetch_self_release() {
                                Ok(rel) => {
                                    self.update_confirm = Some(ConfirmState::new(
                                        format!("Atualizar para {versao}"),
                                        format!(
                                            "Vai BAIXAR a versão {versao} do PC Sentinel do \
                                             repositório oficial (slydtaz/pc-sentinel), \
                                             conferir o SHA-256, fazer backup do executável \
                                             atual em data/updates, fechar este app e abrir \
                                             o novo.\n\nTarefas em andamento serão \
                                             interrompidas.\n\nConfirmar?"
                                        ),
                                        "Atualizar",
                                        true,
                                    ));
                                    self.update_release = Some(rel);
                                }
                                Err(e) => toasts.err(format!(
                                    "Não foi possível preparar a atualização: {e}"
                                )),
                            }
                        }
                    });
                    ui.add_space(10.0);
                }
            }

            // ---------- atualizar componentes seguros (exceto Hydra) ----------
            let tron_new = self
                .report
                .as_ref()
                .and_then(|r| {
                    r.items
                        .iter()
                        .find(|i| i.id == "tron" && i.status == "atualizacao_disponivel")
                        .map(|i| i.disponivel.clone())
                })
                .filter(|v| !v.is_empty());
            let admin = proc::is_admin();
            let busy_comp =
                self.task.is_some() || self.update_task.is_some() || self.comp_task.is_some();
            widgets::card(ui, "Atualizar componentes", |ui| {
                widgets::hint(
                    ui,
                    "Atualizações seguras feitas pelo próprio app: TronScript (fonte oficial + \
                     SHA-256), assinaturas do Defender e o PC Sentinel (card acima). Hydra/Hydra Neo \
                     NÃO são baixados nem atualizados pelo app — atualize pelo próprio launcher. \
                     PowerShell, Rust e Windows são apenas informativos (links).",
                );
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    let label = match &tron_new {
                        Some(v) => format!("Baixar e atualizar Tron {v}"),
                        None => "Baixar/atualizar Tron (última versão)".to_string(),
                    };
                    if ui
                        .add_enabled(!busy_comp, widgets::primary_button(&label))
                        .on_hover_text(
                            "Busca a versão oficial em bmrf.org/repos/tron, baixa (~431 MB), \
                             confere o SHA-256 e extrai com 7-Zip para uma pasta gerenciada do \
                             PC Sentinel. O executável baixado nunca é executado e a instalação \
                             antiga do usuário é preservada.",
                        )
                        .clicked()
                    {
                        self.comp_confirm = Some(ConfirmState::new(
                            "Baixar e atualizar TronScript",
                            "Vai consultar a fonte oficial (bmrf.org/repos/tron), baixar o pacote \
                             (~431 MB) em data/updates, conferir o SHA-256 oficial, extrair com o \
                             7-Zip e instalar em uma pasta gerenciada do PC Sentinel.\n\nO \
                             executável baixado NÃO é executado e a instalação antiga do usuário \
                             não é apagada.\n\nConfirmar?",
                            "Baixar e atualizar",
                            true,
                        ));
                        self.comp_action = Some(CompAction::Tron);
                    }
                    ui.add_space(6.0);
                    let def_resp = ui.add_enabled(
                        !busy_comp && admin,
                        egui::Button::new("Atualizar assinaturas do Defender"),
                    );
                    let def_resp = if admin {
                        def_resp.on_hover_text("Executa Update-MpSignature em segundo plano.")
                    } else {
                        def_resp.on_hover_text("Requer administrador (use Elevar agora).")
                    };
                    if def_resp.clicked() {
                        self.comp_confirm = Some(ConfirmState::new(
                            "Atualizar assinaturas do Defender",
                            "Vai executar Update-MpSignature em segundo plano (requer \
                             administrador). Confirmar?",
                            "Atualizar assinaturas",
                            false,
                        ));
                        self.comp_action = Some(CompAction::Defender);
                    }
                    if !admin {
                        widgets::badge(ui, "Defender requer admin", WARN);
                    }
                });
            });
            ui.add_space(10.0);

            let Some(rep) = &self.report else {
                widgets::card(ui, "Nenhuma verificação ainda", |ui| {
                    widgets::hint(ui, "Clique em \"Verificar agora\" para consultar as ferramentas e integrações. O resultado fica salvo em data/updates_last.json.");
                });
                return;
            };

            widgets::card(ui, "Resumo", |ui| {
                let updates_found = rep
                    .items
                    .iter()
                    .filter(|i| i.status == "atualizacao_disponivel" || i.status == "desatualizado")
                    .count();
                let errors = rep
                    .items
                    .iter()
                    .filter(|i| i.status == "erro" || i.status == "sem_conexao")
                    .count();
                ui.horizontal_wrapped(|ui| {
                    widgets::badge(ui, &format!("{} itens verificados", rep.items.len()), MUTED);
                    widgets::badge(
                        ui,
                        &format!("{updates_found} com atualização/desatualizados"),
                        if updates_found > 0 { WARN } else { OK },
                    );
                    widgets::badge(
                        ui,
                        &format!("{errors} com erro/sem conexão"),
                        if errors > 0 { ERR } else { OK },
                    );
                });
                ui.add_space(4.0);
                widgets::hint(
                    ui,
                    &format!(
                        "Verificado em: {}",
                        updates::format_stamp(&rep.checked_at)
                    ),
                );
                widgets::hint(
                    ui,
                    "Cada linha do Hydra é conferida na sua própria linhagem: o Neo (5.x) e o \
                     Electron (4.x) são comparados com a maior versão estável da mesma série.",
                );
            });
            ui.add_space(10.0);

            widgets::card(ui, "Ferramentas e integrações", |ui| {
                // Larguras controladas: a tabela cabe na janela (sem scroll
                // horizontal) e cada celula truncada mostra o valor completo
                // no tooltip.
                let avail = ui.available_width() - 5.0 * 10.0;
                let w_link = 52.0;
                let w_status = 104.0;
                let w_disp = 76.0;
                let w_inst = 124.0;
                let w_ferramenta = (avail * 0.19).clamp(120.0, 190.0);
                let w_detalhe = (avail
                    - w_ferramenta
                    - w_status
                    - w_disp
                    - w_inst
                    - w_link)
                    .max(150.0);

                egui::Grid::new("updates-grid")
                    .num_columns(6)
                    .spacing([10.0, 6.0])
                    .striped(true)
                    .show(ui, |ui| {
                        ui.add_sized(
                            [w_ferramenta, 18.0],
                            egui::Label::new(RichText::new("Ferramenta").strong().size(12.0)),
                        );
                        ui.add_sized(
                            [w_inst, 18.0],
                            egui::Label::new(RichText::new("Instalado").strong().size(12.0)),
                        );
                        ui.add_sized(
                            [w_disp, 18.0],
                            egui::Label::new(RichText::new("Disponível").strong().size(12.0)),
                        );
                        ui.add_sized(
                            [w_status, 18.0],
                            egui::Label::new(RichText::new("Status").strong().size(12.0)),
                        );
                        ui.add_sized(
                            [w_detalhe, 18.0],
                            egui::Label::new(RichText::new("Detalhe").strong().size(12.0)),
                        );
                        ui.add_sized(
                            [w_link, 18.0],
                            egui::Label::new(RichText::new("Link").strong().size(12.0)),
                        );
                        ui.end_row();
                        for it in &rep.items {
                            let nome = if it.nome.is_empty() { "—" } else { &it.nome };
                            ui.add_sized(
                                [w_ferramenta, 18.0],
                                egui::Label::new(RichText::new(nome).strong().size(12.0))
                                    .truncate(),
                            )
                            .on_hover_text(nome);
                            let inst = if it.instalado.is_empty() {
                                "—"
                            } else {
                                &it.instalado
                            };
                            ui.add_sized(
                                [w_inst, 18.0],
                                egui::Label::new(RichText::new(inst).size(12.0)).truncate(),
                            )
                            .on_hover_text(inst);
                            let disp = if it.disponivel.is_empty() {
                                "—"
                            } else {
                                &it.disponivel
                            };
                            ui.add_sized(
                                [w_disp, 18.0],
                                egui::Label::new(RichText::new(disp).size(12.0)).truncate(),
                            )
                            .on_hover_text(disp);
                            let (label, color, dica) = status_badge(&it.status);
                            let badge = widgets::badge_sized(ui, label, color, w_status);
                            badge.on_hover_text(dica);
                            ui.add_sized(
                                [w_detalhe, 18.0],
                                egui::Label::new(RichText::new(&it.detalhe).size(11.5)).truncate(),
                            )
                            .on_hover_text(&it.detalhe);
                            if it.url.is_empty() {
                                ui.add_sized(
                                    [w_link, 18.0],
                                    egui::Label::new(RichText::new("—").size(12.0)),
                                );
                            } else {
                                ui.hyperlink_to("abrir", &it.url);
                            }
                            ui.end_row();
                        }
                    });
                widgets::hint(
                    ui,
                    "Passe o mouse sobre uma linha truncada para ver o valor completo.",
                );
            });

            if !rep.changed.is_empty() {
                ui.add_space(10.0);
                widgets::card(ui, "Mudanças desde a verificação anterior", |ui| {
                    for c in &rep.changed {
                        ui.label(RichText::new(format!("• {c}")).size(12.5));
                    }
                });
            }
            ui.add_space(12.0);
        });
    }
}

/// Selo de status: rotulo curto (cabe na coluna) + explicacao no tooltip.
fn status_badge(s: &str) -> (&'static str, egui::Color32, &'static str) {
    match s {
        "ok" => ("Em dia", OK, "A versão instalada é a mais recente."),
        "atualizacao_disponivel" => (
            "Nova versão",
            ACCENT,
            "Há uma versão mais nova disponível para baixar.",
        ),
        "desatualizado" => (
            "Desatualizado",
            WARN,
            "A versão instalada está antiga (o app não atualiza esse item sozinho).",
        ),
        "nao_configurado" => (
            "Não detectado",
            MUTED,
            "O item não foi encontrado nesta máquina.",
        ),
        "erro" => ("Erro", ERR, "A verificação falhou."),
        "sem_conexao" => (
            "Sem conexão",
            ERR,
            "Não foi possível consultar a fonte (sem rede ou indisponível).",
        ),
        "informativo" => (
            "Informativo",
            MUTED,
            "Sem ação automática:Atualize pelo próprio programa.",
        ),
        _ => ("Informativo", MUTED, "Sem ação automática para este item."),
    }
}
