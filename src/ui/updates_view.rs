//! View da central de atualizacoes (checkers Rust + relatorio markdown).
use super::widgets::{self, LogView, TaskSlot, Toasts, ACCENT, ERR, MUTED, OK, WARN};
use crate::core::{
    config::Config,
    hydra, paths,
    updates::{self, UpdatesReport},
};
use eframe::egui::{self, RichText};
use std::time::{Duration, Instant};

pub struct UpdatesView {
    report: Option<UpdatesReport>,
    task: Option<TaskSlot<UpdatesReport>>,
    logs: LogView,
    last_attempt: Option<Instant>,
    file_stamp: Option<(u64, u64, u64)>,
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
        }
    }

    pub fn busy(&self) -> bool {
        self.task.is_some()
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
            match res {
                Ok(rep) => {
                    let n = rep.changed.len();
                    let items = rep.items.len();
                    self.report = Some(rep);
                    self.file_stamp = Self::stamp(&paths::updates_last_path());
                    if n > 0 {
                        toasts.ok(format!("Verificação concluída: {items} itens, {n} mudança(s) desde a última vez"));
                    } else {
                        toasts.ok(format!(
                            "Verificação concluída: {items} itens, sem mudanças"
                        ));
                    }
                }
                Err(e) => toasts.err(format!("Falha na verificação: {e}")),
            }
        }

        if let Some(slot) = &self.task {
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
                        if rep.checked_at.is_empty() { "—" } else { &rep.checked_at }
                    ),
                );
            });
            ui.add_space(10.0);

            widgets::card(ui, "Ferramentas e integrações", |ui| {
                egui::Grid::new("updates-grid")
                    .num_columns(6)
                    .spacing([12.0, 6.0])
                    .striped(true)
                    .show(ui, |ui| {
                        ui.strong("Ferramenta");
                        ui.strong("Instalado");
                        ui.strong("Disponível");
                        ui.strong("Status");
                        ui.strong("Detalhe");
                        ui.strong("Link");
                        ui.end_row();
                        for it in &rep.items {
                            ui.label(RichText::new(&it.nome).strong().size(12.5));
                            ui.label(
                                RichText::new(if it.instalado.is_empty() { "—" } else { &it.instalado })
                                    .size(12.0),
                            );
                            ui.label(
                                RichText::new(if it.disponivel.is_empty() { "—" } else { &it.disponivel })
                                    .size(12.0),
                            );
                            let (label, color) = status_badge(&it.status);
                            widgets::badge(ui, label, color);
                            ui.add(egui::Label::new(RichText::new(truncate(&it.detalhe, 58)).size(11.5)))
                                .on_hover_text(&it.detalhe);
                            if it.url.is_empty() {
                                ui.label("—");
                            } else {
                                ui.hyperlink_to("abrir", &it.url);
                            }
                            ui.end_row();
                        }
                    });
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

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    let head: String = s.chars().take(max).collect();
    format!("{head}…")
}

fn status_badge(s: &str) -> (&'static str, egui::Color32) {
    match s {
        "ok" => ("Em dia", OK),
        "atualizacao_disponivel" => ("Atualização disponível", ACCENT),
        "desatualizado" => ("Desatualizado", WARN),
        "nao_configurado" => ("Não configurado", MUTED),
        "erro" => ("Erro", ERR),
        "sem_conexao" => ("Sem conexão", ERR),
        _ => ("Informativo", MUTED),
    }
}
