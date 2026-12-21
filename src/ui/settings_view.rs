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

/// Resultado da deteccao de caminhos (feito em background).
#[derive(Clone, Debug, Default)]
pub struct DetectResult {
    /// Caminho do Tron detectado + versao.
    pub tron: Option<(String, String)>,
    /// A deteccao do Tron usou a busca automatica (desligada = so o manual).
    pub tron_auto: bool,
    /// Hydras detectados: (flavor, versao, caminho).
    pub hydras: Vec<(String, String, String)>,
    /// A deteccao do Hydra usou a busca automatica (desligada = so o manual).
    pub hydra_auto: bool,
    /// Pastas de jogos detectadas.
    pub games_dirs: Vec<String>,
}

/// Estado mostrado na tela de caminhos.
#[derive(Clone, Debug, Default)]
pub struct DetectState {
    /// Rotulo do que esta sendo verificado ("Verificando…").
    pub checking: Option<String>,
    /// Ultimo resultado.
    pub result: Option<DetectResult>,
}

pub struct SettingsView {
    /// Chave nova (a digitando; nunca e gravada em log).
    key_input: String,
    /// Rotulo opcional da chave nova.
    label_input: String,
    /// Teste de chaves em andamento (todas ou uma selecionada).
    key_task: Option<TaskSlot<Vec<KeyTest>>>,
    /// Ultimo resultado por chave: id -> (status, detalhe).
    key_states: HashMap<String, (String, String)>,
    reentry_inputs: HashMap<String, String>,
    include_dpapi_backup: bool,
    budget: String,
    cap: String,
    tron_path: String,
    hydra_dirs: String,
    /// Caminho do Hydra portátil (exe ou pasta).
    hydra_manual: String,
    /// Detecção automática do Tron (ligado = ignora o caminho manual).
    tron_auto: bool,
    /// Detecção automática do Hydra (ligado = ignora o caminho manual).
    hydra_auto: bool,
    /// Pastas de jogos detectadas automaticamente (ligado = inclui a padrão).
    hydra_games_auto: bool,
    /// Sons: ligando, sucesso e erro.
    sound_enabled: bool,
    sound_success: String,
    sound_error: String,
    /// Caminho do WAV personalizado.
    sound_wav: String,
    /// Estado da deteccao de caminhos (calculado em background).
    detect: DetectState,
    /// Tarefa de deteccao em andamento (id -> rotulo).
    detect_task: Option<TaskSlot<DetectResult>>,
    /// Nova deteccao pedida enquanto ainda havia uma rodando.
    detect_pending: bool,
    /// Seletor nativo aberto/erro (id da operacao).
    picker_busy: Option<String>,
    /// Tarefa do seletor nativo.
    picker_task: Option<TaskSlot<(String, Result<String, String>)>>,
    /// Resultado do seletor (id -> caminho escolhido).
    picker_result: Option<(String, String)>,
    /// Erro do seletor (id -> mensagem).
    picker_error: Option<(String, String)>,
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
            reentry_inputs: HashMap::new(),
            include_dpapi_backup: false,
            budget: cfg.get_i64("vt_daily_budget").to_string(),
            cap: cfg.get_i64("vt_scan_cap").to_string(),
            tron_path: cfg.get_str("tron_path").unwrap_or_default(),
            hydra_dirs: cfg.get_string_list("hydra_games_dirs").join("\n"),
            hydra_manual: cfg.get_str("hydra_manual_path").unwrap_or_default(),
            tron_auto: cfg.get_bool("tron_auto_detect"),
            hydra_auto: cfg.get_bool("hydra_auto_detect"),
            hydra_games_auto: cfg.get_bool("hydra_games_auto_dirs"),
            sound_enabled: cfg.get_bool("sound_enabled"),
            sound_success: cfg
                .get_str("sound_success")
                .unwrap_or_else(|| "Asterisk".into()),
            sound_error: cfg
                .get_str("sound_error")
                .unwrap_or_else(|| "Exclamation".into()),
            sound_wav: cfg.get_str("sound_wav").unwrap_or_default(),
            detect: DetectState::default(),
            detect_task: None,
            detect_pending: false,
            picker_busy: None,
            picker_task: None,
            picker_result: None,
            picker_error: None,
            allow_upload: cfg.get_bool("vt_allow_upload"),
            include_all: cfg.get_bool("vt_include_all_files"),
            auto_remediate: cfg.get_bool("auto_remediate_games"),
            auto_elevate: cfg.get_bool("auto_elevate"),
            cfg_stamp: cfg_stamp(&cfg.path),
        }
    }

    pub fn busy(&self) -> bool {
        self.key_task.as_ref().map(|s| s.running()).unwrap_or(false)
            || self
                .detect_task
                .as_ref()
                .map(|s| s.running())
                .unwrap_or(false)
            || self
                .picker_task
                .as_ref()
                .map(|s| s.running())
                .unwrap_or(false)
    }

    /// Tarefas desta view para o pop-up global.
    pub fn task_summaries(&self) -> Vec<widgets::TaskSummary> {
        let mut out: Vec<widgets::TaskSummary> = Vec::new();
        if let Some(slot) = self.key_task.as_ref().filter(|s| s.running()) {
            out.push(widgets::TaskSummary {
                id: "settings-keys".into(),
                view: "Configurações",
                label: slot.label.clone(),
                elapsed_secs: slot.elapsed_secs(),
                progress: slot.progress(),
                cancellable: false,
            });
        }
        if let Some(slot) = self.detect_task.as_ref().filter(|s| s.running()) {
            out.push(widgets::TaskSummary {
                id: "settings-detect".into(),
                view: "Configurações",
                label: slot.label.clone(),
                elapsed_secs: slot.elapsed_secs(),
                progress: slot.progress(),
                cancellable: false,
            });
        }
        out
    }

    /// Cancela a tarefa com o id informado (pop-up global).
    pub fn cancel_task(&mut self, id: &str) -> bool {
        if id == "settings-keys" {
            if let Some(slot) = &self.key_task {
                slot.cancel();
            }
            return true;
        }
        false
    }

    /// Inicia (ou refaz) a deteccao de caminhos em background (nunca trava a UI).
    ///
    /// Se ja houver uma deteccao rodando, a proxima e agendada (`detect_pending`)
    /// para nao perder a mudanca (ex.: o usuario salvou um caminho).
    fn start_detect(&mut self, cfg: &Config) {
        if self.detect_task.is_some() {
            self.detect_pending = true;
            return;
        }
        self.detect.checking = Some("Verificando…".into());
        self.detect_pending = false;
        let cfg2 = cfg.clone();
        self.detect_task = Some(TaskSlot::spawn(
            "Verificando caminhos instalados",
            move |_ctx, _p| {
                let mut r = DetectResult::default();
                r.tron_auto = cfg2.get_bool("tron_auto_detect");
                r.hydra_auto = cfg2.get_bool("hydra_auto_detect");
                if let Some(t) = crate::core::tron::discover(Some(&cfg2)) {
                    r.tron = Some((t.root.display().to_string(), t.version.clone()));
                }
                for h in crate::core::hydra::detect_all(Some(&cfg2)) {
                    r.hydras.push((
                        h.flavor.label().to_string(),
                        h.version.clone(),
                        h.root.display().to_string(),
                    ));
                }
                let mut dirs: Vec<String> = Vec::new();
                for d in crate::core::hydra::default_games_dirs_with(
                    None,
                    &[],
                    cfg2.get_bool("hydra_games_auto_dirs"),
                ) {
                    dirs.push(d.display().to_string());
                }
                r.games_dirs = dirs;
                Ok(r)
            },
        ));
    }

    /// Deteccao inicial: chamada na abertura do app para os blocos
    /// Tron/Hydra ja mostrarem o status ("detectado" / "não encontrado").
    pub fn preload(&mut self, cfg: &Config) {
        self.start_detect(cfg);
    }

    /// Abre o seletor nativo (pasta ou arquivo) em thread separada.
    fn start_picker(&mut self, id: &str, folder: bool, filter: &str, title: &str) {
        if self.picker_busy.is_some() {
            return;
        }
        self.picker_busy = Some(id.to_string());
        let id = id.to_string();
        let filter = filter.to_string();
        let title = title.to_string();
        self.picker_task = Some(TaskSlot::spawn("Selecionar caminho", move |_ctx, _p| {
            let r = if folder {
                crate::core::windows_tools::pick_folder(&title)
            } else {
                crate::core::windows_tools::pick_file(&title, &filter)
            };
            Ok((id, r))
        }));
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
        self.hydra_manual = cfg.get_str("hydra_manual_path").unwrap_or_default();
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
            crate::core::sound::play_completion(r.is_err());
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

        // Resultado da deteccao de caminhos (background).
        if let Some(slot) = &mut self.detect_task {
            if let Some(r) = slot.poll() {
                match r {
                    Ok(det) => {
                        self.detect.result = Some(det);
                        self.detect.checking = None;
                    }
                    Err(e) => {
                        self.detect.checking = None;
                        toasts.err(format!("Falha ao detectar caminhos: {e}"));
                    }
                }
                self.detect_task = None;
                // Havia uma nova deteccao pedida enquanto esta rodava: refaz.
                if self.detect_pending {
                    self.detect_pending = false;
                    self.start_detect(cfg);
                }
            }
        }
        // Resultado do seletor nativo.
        if let Some(slot) = &mut self.picker_task {
            if let Some(r) = slot.poll() {
                match r {
                    Ok((id, res)) => match res {
                        Ok(path) => self.picker_result = Some((id, path)),
                        Err(e) => self.picker_error = Some((id, e)),
                    },
                    Err(e) => self.picker_error = Some(("picker".into(), e)),
                }
                self.picker_task = None;
                self.picker_busy = None;
            }
        }

        // Resultado do seletor nativo aplicado aos campos.
        if let Some((id, caminho)) = self.picker_result.take() {
            let mut refaz_deteccao = false;
            match id.as_str() {
                "tron" => {
                    self.tron_path = caminho.clone();
                    cfg.set("tron_path", json!(caminho.clone()));
                    toasts.ok(format!("Pasta do Tron: {caminho}"));
                    refaz_deteccao = true;
                }
                "hydra" => {
                    self.hydra_manual = caminho.clone();
                    cfg.set("hydra_manual_path", json!(caminho.clone()));
                    toasts.ok(format!("Hydra portátil: {caminho}"));
                    refaz_deteccao = true;
                }
                "wav" => {
                    self.sound_wav = caminho.clone();
                    cfg.set("sound_wav", json!(caminho.clone()));
                    toasts.ok(format!("Som escolhido: {caminho}"));
                }
                "games" => {
                    let mut dirs = self
                        .hydra_dirs
                        .lines()
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect::<Vec<_>>();
                    if !dirs.contains(&caminho) {
                        dirs.push(caminho.clone());
                    }
                    self.hydra_dirs = dirs.join("\n");
                    cfg.set("hydra_games_dirs", json!(dirs));
                    toasts.ok(format!("Pasta de jogos adicionada: {caminho}"));
                }
                "backup-export" | "backup-export-dpapi" => {
                    let filename = format!(
                        "pc-sentinel-config-{}.json",
                        chrono::Local::now().format("%Y%m%d-%H%M%S")
                    );
                    let path = std::path::PathBuf::from(&caminho).join(filename);
                    let include = id == "backup-export-dpapi";
                    match cfg.export_backup_to(&path, include) {
                        Ok(()) => toasts.ok(format!(
                            "Backup de configuração exportado: {}",
                            path.display()
                        )),
                        Err(e) => toasts.err(format!("Falha ao exportar backup: {e}")),
                    }
                }
                "backup-import" => {
                    match Config::import_backup_from(std::path::Path::new(&caminho), cfg) {
                        Ok(imported) => {
                            *cfg = imported;
                            match cfg.save() {
                                Ok(()) => {
                                    *self = SettingsView::new(cfg);
                                    toasts.ok(
                                        "Configuração restaurada; confira a situação das chaves VT",
                                    );
                                }
                                Err(e) => toasts
                                    .err(format!("Falha ao salvar configuração restaurada: {e}")),
                            }
                        }
                        Err(e) => toasts.err(format!("Não foi possível importar o backup: {e}")),
                    }
                }
                _ => {}
            }
            if let Err(e) = cfg.save() {
                toasts.err(format!("Falha ao salvar: {e}"));
            }
            // Revalida a deteccao (o caminho manual mudou).
            if refaz_deteccao {
                self.start_detect(cfg);
            }
        }
        if let Some((id, e)) = self.picker_error.take() {
            toasts.err(format!("Seleção de caminho: {e}"));
            let _ = id;
        }

        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
            ui.heading("Configurações");
            widgets::hint(ui, "Tudo fica nesta máquina. Segredos são protegidos com DPAPI (usuário atual do Windows). Nada é enviado sem ação explícita.");
            ui.add_space(8.0);

            if let Some(slot) = &self.key_task {
                widgets::task_panel(ui, slot);
                ui.add_space(8.0);
            }

            section_heading(ui, "Integrações");
            self.vt_card(ui, cfg, toasts);
            ui.add_space(10.0);

            widgets::card(ui, "Cota e privacidade do VirusTotal", |ui| {
                // Taxa combinada: cada chave habilitada = +4 consultas/min.
                let ativas = cfg
                    .vt_keys()
                    .iter()
                    .filter(|k| k.enabled && !cfg.vt_key_secret(&k.id).trim().is_empty())
                    .count();
                let rpm = ativas as u32 * VT_RPM;
                ui.horizontal(|ui| {
                    widgets::badge(
                        ui,
                        &format!("{ativas} chave(s) ativas = {rpm} consultas/min"),
                        if ativas > 0 { OK } else { MUTED },
                    );
                    widgets::badge(ui, "cada chave = +4 consultas/min", MUTED);
                });
                widgets::hint(
                    ui,
                    "O VirusTotal permite 4 consultas por minuto por chave. Para acelerar um scan, \
                     basta adicionar mais chaves (até 8): o app usa todas em paralelo e, quando \
                     todas estão no limite, espera o próximo slot livre (de forma cancelável). \
                     O orçamento diário abaixo é por chave.",
                );
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    ui.label("Orçamento diário:");
                    ui.add(egui::TextEdit::singleline(&mut self.budget).desired_width(64.0));
                    ui.label(RichText::new("consultas/dia por chave (padrão 450)").color(MUTED).size(12.5));
                });
                ui.horizontal(|ui| {
                    ui.label("Teto por scan de jogo:");
                    ui.add(egui::TextEdit::singleline(&mut self.cap).desired_width(64.0));
                    ui.label(RichText::new("consultas (padrão 250)").color(MUTED).size(12.5));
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
                let mut auto = self.hydra_auto;
                let r = widgets::switch_row(
                    ui,
                    "Detecção automática do Hydra",
                    "Procura o Hydra Neo, o Electron e o portátil",
                    &mut auto,
                    "Ligado: o app procura o Hydra nas pastas padrão e no registro de \
                     desinstalação. Desligado: vale só o caminho manual informado abaixo.",
                );
                if r.changed() {
                    self.hydra_auto = auto;
                    cfg.set("hydra_auto_detect", json!(auto));
                    match cfg.save() {
                        Ok(()) => {
                            toasts.ok("Detecção automática do Hydra salva");
                            self.start_detect(cfg);
                        }
                        Err(e) => toasts.err(format!("Falha ao salvar: {e}")),
                    }
                }
                // Status: quais Hydras foram detectados.
                let hydra_auto = self.hydra_auto;
                match &self.detect.result {
                    Some(d) if !d.hydras.is_empty() => {
                        for (flavor, versao, caminho) in d.hydras.iter() {
                            ui.horizontal(|ui| {
                                widgets::badge(ui, flavor, widgets::OK);
                                widgets::hint(
                                    ui,
                                    &format!("{versao} em {caminho}"),
                                );
                            });
                        }
                    }
                    Some(d) => {
                        widgets::badge(ui, "não encontrado", widgets::WARN);
                        if hydra_auto {
                            widgets::hint(
                                ui,
                                "Nenhum Hydra encontrado nas pastas padrão nem no registro.",
                            );
                        } else {
                            widgets::hint(
                                ui,
                                "Não encontrado — informe o caminho manualmente abaixo.",
                            );
                        }
                        let _ = d;
                    }
                    None => {
                        if self.detect.checking.is_some() {
                            ui.horizontal(|ui| {
                                ui.spinner();
                                widgets::hint(ui, "Verificando…");
                            });
                        }
                    }
                }
                // Pastas de jogos: deteccao automatica.
                let mut gauto = self.hydra_games_auto;
                let rg = widgets::switch_row(
                    ui,
                    "Pastas de jogos detectadas automaticamente",
                    "Inclui a pasta padrão de jogos do Hydra",
                    &mut gauto,
                    "Ligado: a pasta padrão (Downloads\\hydra games) entra na varredura \
                     **junto** das pastas extras informadas abaixo. Desligado: valem so as \
                     pastas extras que voce informar.",
                );
                if rg.changed() {
                    self.hydra_games_auto = gauto;
                    cfg.set("hydra_games_auto_dirs", json!(gauto));
                    match cfg.save() {
                        Ok(()) => toasts.ok("Pastas de jogos automáticas salvas"),
                        Err(e) => toasts.err(format!("Falha ao salvar: {e}")),
                    }
                }
                if let Some(d) = &self.detect.result {
                    for dir in d.games_dirs.iter() {
                        widgets::hint(ui, &format!("Pasta detectada: {dir}"));
                    }
                }
                ui.add_space(6.0);
                // O campo manual so vale com a deteccao automatica DESLIGADA.
                ui.label(
                    RichText::new("Pasta/exe do Hydra portátil (caminho manual):")
                        .size(12.5),
                );
                let dica_manual = "Desligue a detecção automática para informar um caminho manual.";
                ui.horizontal(|ui| {
                    ui.add_enabled(
                        !hydra_auto,
                        egui::TextEdit::singleline(&mut self.hydra_manual)
                            .desired_width(320.0)
                            .hint_text(r"C:\Jogos\Hydra\Hydra.exe"),
                    )
                    .on_hover_text(dica_manual);
                    if ui
                        .add_enabled(!hydra_auto, egui::Button::new("Alterar…"))
                        .on_hover_text(if hydra_auto {
                            dica_manual.to_string()
                        } else {
                            "Abre o seletor nativo (pasta ou .exe) do Hydra portátil.".to_string()
                        })
                        .clicked()
                    {
                        self.start_picker(
                            "hydra",
                            true,
                            "",
                            "Escolher a pasta do Hydra portátil",
                        );
                    }
                    if ui
                        .add_enabled(!hydra_auto, egui::Button::new("Salvar"))
                        .on_hover_text(if hydra_auto {
                            dica_manual.to_string()
                        } else {
                            "Salva o caminho do Hydra portátil. O app passa a detectar esse \
                             Hydra mesmo fora das pastas padrão."
                                .to_string()
                        })
                        .clicked()
                    {
                        let v = self.hydra_manual.trim().to_string();
                        cfg.set("hydra_manual_path", json!(v.clone()));
                        match cfg.save() {
                            Ok(()) => {
                                toasts.ok("Caminho do Hydra portátil salvo");
                                self.hydra_manual = v;
                                self.start_detect(cfg);
                            }
                            Err(e) => toasts.err(format!("Falha ao salvar: {e}")),
                        }
                    }
                });
                widgets::hint(
                    ui,
                    if hydra_auto {
                        "Com a detecção automática ligada o app ignora este campo — o Hydra é \
                         procurado sozinho nas pastas padrão e no registro."
                    } else {
                        "Use quando o Hydra estiver instalado fora das pastas padrão do Windows."
                    },
                );
                ui.add_space(6.0);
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
                ui.horizontal(|ui| {
                    if ui
                        .button("Alterar…")
                        .on_hover_text(
                            "Abre o seletor nativo de pastas e adiciona a pasta escolhida à lista.",
                        )
                        .clicked()
                    {
                        self.start_picker(
                            "games",
                            true,
                            "",
                            "Escolher uma pasta de jogos",
                        );
                    }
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
            });
            ui.add_space(10.0);

            widgets::card(ui, "TronScript", |ui| {
                let mut auto = self.tron_auto;
                let r = widgets::switch_row(
                    ui,
                    "Detecção automática",
                    "Procura o TronScript nas pastas padrão",
                    &mut auto,
                    "Ligado: o app procura o TronScript sozinho (Downloads, tron cleaner, \\
                     %LOCALAPPDATA%\\Programs…) e ignora o caminho manual. Desligado: vale só o \
                     caminho que você informar abaixo.",
                );
                if r.changed() {
                    self.tron_auto = auto;
                    cfg.set("tron_auto_detect", json!(auto));
                    match cfg.save() {
                        Ok(()) => {
                            toasts.ok("Detecção automática do Tron salva");
                            self.start_detect(cfg);
                        }
                        Err(e) => toasts.err(format!("Falha ao salvar: {e}")),
                    }
                }
                let tron_auto = self.tron_auto;
                match &self.detect.result {
                    Some(d) => match &d.tron {
                        Some((caminho, versao)) => {
                            widgets::badge(ui, "detectado", widgets::OK);
                            widgets::hint(
                                ui,
                                &format!("{}: {caminho} (v{versao})", if tron_auto {
                                    "Detectado automaticamente"
                                } else {
                                    "Caminho informado"
                                }),
                            );
                        }
                        None => {
                            widgets::badge(ui, "não encontrado", widgets::WARN);
                            if tron_auto {
                                widgets::hint(
                                    ui,
                                    "Nenhum TronScript encontrado nas pastas padrão — desligue a \
                                     detecção e informe o caminho.",
                                );
                            } else {
                                widgets::hint(
                                    ui,
                                    "Não encontrado — informe o caminho manualmente abaixo.",
                                );
                            }
                        }
                    },
                    None => {
                        if self.detect.checking.is_some() {
                            ui.horizontal(|ui| {
                                ui.spinner();
                                widgets::hint(ui, "Verificando…");
                            });
                        }
                    }
                }
                if ui
                    .small_button("Verificar agora")
                    .on_hover_text("Refaz a busca do TronScript em segundo plano.")
                    .clicked()
                {
                    self.start_detect(cfg);
                }
                ui.add_space(6.0);
                // O campo manual so vale com a deteccao automatica DESLIGADA.
                ui.label(RichText::new("Pasta do Tron (caminho manual):").size(12.5));
                let dica_manual = "Desligue a detecção automática para informar um caminho manual.";
                ui.horizontal(|ui| {
                    ui.add_enabled(
                        !tron_auto,
                        egui::TextEdit::singleline(&mut self.tron_path)
                            .desired_width(460.0)
                            .hint_text("ex.: C:\\caminho\\para\\tron"),
                    )
                    .on_hover_text(dica_manual);
                    if ui
                        .add_enabled(!tron_auto, egui::Button::new("Alterar…"))
                        .on_hover_text(if tron_auto {
                            dica_manual.to_string()
                        } else {
                            "Abre o seletor nativo de pastas para escolher onde o TronScript está."
                                .to_string()
                        })
                        .clicked()
                    {
                        self.start_picker("tron", true, "", "Escolher a pasta do TronScript");
                    }
                    if ui
                        .add_enabled(!tron_auto, widgets::primary_button("Salvar pasta"))
                        .on_hover_text(if tron_auto {
                            dica_manual.to_string()
                        } else {
                            "Define manualmente a pasta do TronScript.".to_string()
                        })
                        .clicked()
                    {
                        let v = self.tron_path.trim().to_string();
                        cfg.set("tron_path", if v.is_empty() { serde_json::Value::Null } else { json!(v) });
                        match cfg.save() {
                            Ok(()) => {
                                toasts.ok("Caminho do Tron salvo");
                                self.start_detect(cfg);
                            }
                            Err(e) => toasts.err(format!("Falha ao salvar: {e}")),
                        }
                    }
                });
                widgets::hint(
                    ui,
                    if tron_auto {
                        "Com a detecção automática ligada o app ignora este campo — o \
                         TronScript é procurado sozinho (Downloads, tron cleaner, \
                         %LOCALAPPDATA%\\Programs…)."
                    } else {
                        "O app não baixa nem instala o Tron; só controla uma instalação local e \
                         mostra o plano antes de executar."
                    },
                );
            });
            ui.add_space(10.0);

            section_heading(ui, "Atualizações");
            widgets::card(ui, "Atualizações do app", |ui| {
                let mut auto_check = cfg.get_bool("auto_check_updates");
                let r_check = widgets::switch_row(
                    ui,
                    "Verificar atualizações automaticamente",
                    "Consulta as fontes ao abrir o app e quando o relatório fica velho",
                    &mut auto_check,
                    "Ligado: a Central de Atualizações consulta GitHub/endoflife/Windows em \
                     segundo plano (padrão). Desligado: só verifica quando você clicar em \
                     Verificar agora.",
                );
                if r_check.changed() {
                    cfg.set("auto_check_updates", json!(auto_check));
                    match cfg.save() {
                        Ok(()) => toasts.ok("Verificação automática salva"),
                        Err(e) => toasts.err(format!("Falha ao salvar: {e}")),
                    }
                }
                let mut auto_update = cfg.get_bool("auto_update_app")
                    && cfg.get_bool("auto_update_app_confirmed");
                let r_upd = widgets::switch_row(
                    ui,
                    "Baixar e instalar atualizações automaticamente",
                    "Auto-atualização do PC Sentinel (baixa, confere SHA-256 e reinicia)",
                    &mut auto_update,
                    "Desligado por padrão. Ao ligar, você autoriza futuras atualizações no canal \
                     escolhido: o app baixa do repositório oficial, confere o SHA-256, faz backup \
                     e reinicia sozinho. \
                     Desligado: só mostra o botão 'Baixar e atualizar' para você confirmar.",
                );
                if r_upd.changed() {
                    cfg.set("auto_update_app", json!(auto_update));
                    cfg.set("auto_update_app_confirmed", json!(auto_update));
                    match cfg.save() {
                        Ok(()) => toasts.ok("Atualização automática salva"),
                        Err(e) => toasts.err(format!("Falha ao salvar: {e}")),
                    }
                }
                let mut beta = cfg.get_bool("update_beta_channel");
                let r = widgets::switch_row(
                    ui,
                    "Incluir versões beta (pré-lançamentos)",
                    "Canal de atualização do próprio PC Sentinel",
                    &mut beta,
                    "Com o canal beta, a Central de Atualizações também considera os \
                     pré-lançamentos do repositório (ex.: v1.2.0-beta.1). Sem isso, só a \
                     maior versão estável é oferecida.",
                );
                if r.changed() {
                    cfg.set("update_beta_channel", json!(beta));
                    match cfg.save() {
                        Ok(()) => toasts.ok("Canal de atualização salvo"),
                        Err(e) => toasts.err(format!("Falha ao salvar: {e}")),
                    }
                }
                widgets::hint(
                    ui,
                    "A atualização do próprio app é baixada do repositório oficial \
                     (slydtaz/pc-sentinel) e conferida por SHA-256 antes de ser aplicada. \
                     Com a atualização automática ligada, o app reinicia sozinho ao aplicar; \
                     desligue acima se preferir confirmar manualmente.",
                );
            });
            ui.add_space(10.0);

            section_heading(ui, "Aparência e sons");
            widgets::card(ui, "Sons", |ui| {
                let mut enabled = self.sound_enabled;
                let r = widgets::switch_row(
                    ui,
                    "Tocar som ao concluir ações",
                    "Aviso sonoro no fim de tarefas e ações",
                    &mut enabled,
                    "Toca um som quando uma tarefa em background termina (sucesso ou erro). \
                     Cancelamentos não tocam som. Nada sai do PC: o som é do Windows ou um \
                     arquivo .wav escolhido por você.",
                );
                if r.changed() {
                    self.sound_enabled = enabled;
                    cfg.set("sound_enabled", json!(enabled));
                    match cfg.save() {
                        Ok(()) => toasts.ok("Preferência de som salva"),
                        Err(e) => toasts.err(format!("Falha ao salvar: {e}")),
                    }
                }
                let mut success = self.sound_success.clone();
                let mut error = self.sound_error.clone();
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Sucesso:").size(12.5).color(MUTED));
                    sound_combo(ui, &mut success, "Som de sucesso");
                    ui.label(RichText::new("Erro:").size(12.5).color(MUTED));
                    sound_combo(ui, &mut error, "Som de erro");
                });
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Arquivo .wav:").size(12.5).color(MUTED));
                    ui.add(
                        egui::TextEdit::singleline(&mut self.sound_wav)
                            .desired_width(260.0)
                            .hint_text(r"C:\Sons\ok.wav"),
                    );
                    if ui
                        .button("Escolher arquivo…")
                        .on_hover_text("Abre o seletor nativo de arquivos (.wav).")
                        .clicked()
                    {
                        self.start_picker(
                            "wav",
                            false,
                            "Arquivos .wav (*.wav)|*.wav",
                            "Escolher um som (.wav)",
                        );
                    }
                });
                if !self.sound_wav.trim().is_empty() {
                    match crate::core::sound::validate_custom(&self.sound_wav) {
                        Ok(p) => widgets::hint(ui, &format!("Arquivo válido: {}", p.display())),
                        Err(e) => {
                            widgets::badge(ui, "arquivo inválido", widgets::WARN);
                            widgets::hint(ui, &e);
                        }
                    }
                }
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    if ui
                        .button("Testar som de sucesso")
                        .on_hover_text("Toca o som escolhido para sucesso (sem alterar nada).")
                        .clicked()
                    {
                        crate::core::sound::play_async(&crate::core::sound::parse_kind(&success));
                    }
                    if ui
                        .button("Testar som de erro")
                        .on_hover_text("Toca o som escolhido para erro (sem alterar nada).")
                        .clicked()
                    {
                        crate::core::sound::play_async(&crate::core::sound::parse_kind(&error));
                    }
                    if ui
                        .button("Parar som")
                        .on_hover_text("Interrompe o som que estiver tocando.")
                        .clicked()
                    {
                        crate::core::sound::stop();
                    }
                });
                ui.add_space(4.0);
                if ui
                    .button("Salvar sons")
                    .on_hover_text("Salva o som ligado/desligado, os sons de sucesso e erro e o caminho do .wav.")
                    .clicked()
                {
                    cfg.set("sound_enabled", json!(self.sound_enabled));
                    cfg.set("sound_success", json!(success.clone()));
                    cfg.set("sound_error", json!(error.clone()));
                    cfg.set("sound_wav", json!(self.sound_wav.clone()));
                    match cfg.save() {
                        Ok(()) => toasts.ok("Sons salvos"),
                        Err(e) => toasts.err(format!("Falha ao salvar: {e}")),
                    }
                }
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

            section_heading(ui, "Dados locais");
            widgets::card(ui, "Dados e relatórios", |ui| {
                for (label, path) in [
                    ("Dados:", paths::data_dir()),
                    ("Config:", paths::config_path()),
                ] {
                    let path = path.display().to_string();
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(label).color(MUTED).size(12.5));
                        ui.add_sized(
                            [ui.available_width(), 18.0],
                            egui::Label::new(
                                RichText::new(&path).size(12.5).monospace(),
                            )
                            .truncate(),
                        )
                        .on_hover_text(&path);
                    });
                }
                ui.label(RichText::new(paths::migration_status()).color(MUTED).size(12.5));
                ui.add_space(6.0);
                ui.checkbox(&mut self.include_dpapi_backup, "Incluir blobs DPAPI cifrados no backup");
                if self.include_dpapi_backup {
                    widgets::hint(ui, "Os blobs permanecem cifrados e só podem ser decifrados no mesmo usuário Windows e na mesma máquina. Nunca exportamos a chave em texto claro.");
                } else {
                    widgets::hint(ui, "Por padrão, o backup omite as chaves do VirusTotal. Configurações e metadados de chaves são exportados.");
                }
                ui.horizontal_wrapped(|ui| {
                    if ui.button("Exportar backup da configuração").clicked() {
                        let id = if self.include_dpapi_backup { "backup-export-dpapi" } else { "backup-export" };
                        self.start_picker(id, true, "", "Escolha a pasta para salvar o backup");
                    }
                    if ui.button("Importar backup da configuração").clicked() {
                        self.start_picker("backup-import", false, "JSON (*.json)|*.json", "Escolha um backup do PC Sentinel");
                    }
                });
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
                let secret_read = cfg.vt_key_read(&meta.id);
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new(&meta.label).strong().size(13.0));
                    match &secret_read {
                        config::SecretRead::Missing => { ui.label(RichText::new("sem valor").color(WARN).size(12.5)); }
                        config::SecretRead::Readable(secret) => { ui.label(RichText::new(config::mask_secret(secret)).color(MUTED).size(12.5)); }
                        config::SecretRead::Unreadable => { ui.label(RichText::new("ilegível — re-digite").color(ERR).size(12.5)); }
                    }
                    let status = self.key_states.get(&meta.id).map(|(s, _)| s.clone());
                    key_badge(ui, status.as_deref());
                    if !meta.enabled {
                        widgets::badge(ui, "desabilitada", MUTED);
                    }
                    if ui
                        .add_enabled(self.key_task.is_none() && matches!(&secret_read, config::SecretRead::Readable(_)), egui::Button::new("Testar"))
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
                    ui.label(RichText::new(detail.clone()).color(MUTED).size(12.5));
                }
                if matches!(
                    &secret_read,
                    config::SecretRead::Unreadable | config::SecretRead::Missing
                ) {
                    ui.horizontal_wrapped(|ui| {
                        let input = self.reentry_inputs.entry(meta.id.clone()).or_default();
                        ui.add(
                            egui::TextEdit::singleline(input)
                                .password(true)
                                .desired_width(260.0)
                                .hint_text("Digite novamente a chave"),
                        );
                        if ui
                            .add_enabled(
                                self.key_task.is_none() && !input.trim().is_empty(),
                                egui::Button::new("Salvar chave novamente"),
                            )
                            .clicked()
                        {
                            match cfg.vt_replace_key_secret(&meta.id, input) {
                                Ok(()) => match cfg.save() {
                                    Ok(()) => {
                                        input.clear();
                                        self.key_states.remove(&meta.id);
                                        toasts.ok("Chave protegida novamente; cota preservada");
                                    }
                                    Err(e) => {
                                        toasts.err(format!("Falha ao salvar configuração: {e}"))
                                    }
                                },
                                Err(e) => toasts.err(e),
                            }
                        }
                    });
                }
                ui.add_space(2.0);
            }

            ui.add_space(6.0);
            ui.label(RichText::new("Chaves ilegíveis permanecem listadas até serem substituídas ou removidas. O id e o estado de cota são preservados ao digitar a chave novamente.").color(MUTED).size(12.5));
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

fn section_heading(ui: &mut egui::Ui, title: &str) {
    ui.add_space(4.0);
    ui.label(
        RichText::new(title)
            .size(14.0)
            .strong()
            .color(widgets::ACCENT),
    );
    ui.add_space(2.0);
}

/// Carimbo do arquivo (mtime em segundos, tamanho) para detectar mudancas externas.
/// Combo de sons (Windows + WAV personalizado).
fn sound_combo(ui: &mut egui::Ui, value: &mut String, label: &str) {
    let atual = crate::core::sound::parse_kind(value);
    let texto = match &atual {
        crate::core::sound::SoundKind::None => "Nenhum".to_string(),
        crate::core::sound::SoundKind::Windows(a) => crate::core::sound::WINDOWS_SOUNDS
            .iter()
            .find(|(id, _)| *id == a)
            .map(|(_, label)| (*label).to_string())
            .unwrap_or_else(|| a.clone()),
        crate::core::sound::SoundKind::Custom(p) => {
            format!(
                "Personalizado ({})",
                p.file_name().unwrap_or_default().to_string_lossy()
            )
        }
    };
    egui::ComboBox::from_id_salt(label)
        .width(190.0)
        .selected_text(texto)
        .show_ui(ui, |ui| {
            ui.selectable_value(value, "none".to_string(), "Nenhum");
            for (alias, rotulo) in crate::core::sound::WINDOWS_SOUNDS {
                ui.selectable_value(value, (*alias).to_string(), *rotulo);
            }
            ui.selectable_value(
                value,
                "wav:__personalizado__".to_string(),
                "Personalizado (.wav)…",
            );
        });
}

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
