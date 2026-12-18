//! View da central de atualizacoes (checkers Rust + relatorio markdown).
use super::widgets::{self, LogView, TaskSlot, Toasts, ACCENT, ERR, MUTED, OK, WARN};
use crate::core::{
    config::Config,
    hydra, paths,
    updates::{self, UpdatesReport},
};
use eframe::egui::{self, RichText};

pub struct UpdatesView {
    report: Option<UpdatesReport>,
    task: Option<TaskSlot<UpdatesReport>>,
    logs: LogView,
}

impl UpdatesView {
    pub fn new() -> Self {
        Self {
            report: updates::load_last(&paths::updates_last_path()),
            task: None,
            logs: LogView::default(),
        }
    }

    pub fn busy(&self) -> bool {
        self.task.is_some()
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

        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
            ui.heading("Atualizações");
            widgets::hint(ui, "Verifica Tron, Hydra, Defender, suporte do Windows (build atual), chave VirusTotal, Rust, PowerShell e PC Sentinel. Precisa de internet; nada é instalado ou baixado.");
            ui.add_space(8.0);

            ui.horizontal(|ui| {
                if ui
                    .add_enabled(self.task.is_none(), egui::Button::new(RichText::new("Verificar agora").strong()))
                    .clicked()
                {
                    let cfg2 = cfg.clone();
                    self.task = Some(TaskSlot::spawn("Verificar atualizações", move |ctx, _p| {
                        ctx.log("Consultando fontes (GitHub, endoflife.date, VirusTotal, Windows)…");
                        let mut rep = updates::check_all(&cfg2);
                        let path = paths::updates_last_path();
                        let prev = updates::load_last(&path);
                        rep.changed = updates::changed_since(prev.as_ref(), &rep);
                        if let Err(e) = updates::save_report(&rep, &path) {
                            ctx.log(format!("Aviso: falha ao salvar último relatório: {e}"));
                        }
                        Ok(rep)
                    }));
                }
                let has = self.report.is_some();
                if ui.add_enabled(has && self.task.is_none(), egui::Button::new("Salvar .md")).clicked() {
                    if let Some(rep) = &self.report {
                        let md = updates::markdown_report(rep);
                        let path = paths::reports_dir().join(format!("updates-{}.md", chrono::Local::now().format("%Y%m%d-%H%M%S")));
                        match std::fs::write(&path, md) {
                            Ok(()) => toasts.ok(format!("Relatório salvo em {}", path.display())),
                            Err(e) => toasts.err(format!("Falha ao salvar relatório: {e}")),
                        }
                    }
                }
                if ui.add_enabled(has, egui::Button::new("Copiar")).clicked() {
                    if let Some(rep) = &self.report {
                        ctx.copy_text(updates::markdown_report(rep));
                        toasts.ok("Relatório copiado para a área de transferência");
                    }
                }
                if ui.button("Abrir relatórios").clicked() {
                    if let Err(e) = hydra::open_folder(&paths::reports_dir()) {
                        toasts.err(format!("Não foi possível abrir a pasta: {e}"));
                    }
                }
            });

            if let Some(slot) = &self.task {
                ui.add_space(8.0);
                widgets::task_panel(ui, slot);
            }
            if !self.logs.lines.is_empty() {
                ui.add_space(6.0);
                self.logs.ui(ui, 120.0);
            }

            ui.add_space(10.0);
            let Some(rep) = &self.report else {
                widgets::hint(ui, "Nenhuma verificação ainda. Clique em \"Verificar agora\".");
                return;
            };

            widgets::card(ui, "Resumo", |ui| {
                widgets::kv(ui, "Verificado em:", if rep.checked_at.is_empty() { "—" } else { &rep.checked_at });
                widgets::kv(ui, "Itens verificados:", &rep.items.len().to_string());
                let updates_found = rep.items.iter().filter(|i| i.status == "atualizacao_disponivel" || i.status == "desatualizado").count();
                widgets::kv(ui, "Com atualização/desatualizados:", &updates_found.to_string());
                let errors = rep.items.iter().filter(|i| i.status == "erro" || i.status == "sem_conexao").count();
                widgets::kv(ui, "Com erro/sem conexão:", &errors.to_string());
            });
            ui.add_space(8.0);

            widgets::card(ui, "Ferramentas", |ui| {
                egui::ScrollArea::horizontal().auto_shrink([false, false]).show(ui, |ui| {
                    egui::Grid::new("updates-grid").num_columns(6).spacing([14.0, 6.0]).striped(true).show(ui, |ui| {
                        ui.strong("Ferramenta");
                        ui.strong("Instalado");
                        ui.strong("Disponível");
                        ui.strong("Status");
                        ui.strong("Detalhe");
                        ui.strong("Link");
                        ui.end_row();
                        for it in &rep.items {
                            ui.label(RichText::new(&it.nome).strong().size(13.0));
                            ui.label(if it.instalado.is_empty() { "—" } else { &it.instalado });
                            ui.label(if it.disponivel.is_empty() { "—" } else { &it.disponivel });
                            let (label, color) = status_badge(&it.status);
                            widgets::badge(ui, label, color);
                            ui.label(RichText::new(&it.detalhe).size(12.0));
                            if it.url.is_empty() {
                                ui.label("—");
                            } else {
                                ui.hyperlink_to("abrir", &it.url);
                            }
                            ui.end_row();
                        }
                    });
                });
            });

            if !rep.changed.is_empty() {
                ui.add_space(8.0);
                widgets::card(ui, "Mudanças desde a última verificação", |ui| {
                    for c in &rep.changed {
                        ui.label(RichText::new(format!("• {c}")).size(12.5));
                    }
                });
            }
            ui.add_space(12.0);
        });
    }
}

fn status_badge(s: &str) -> (&'static str, egui::Color32) {
    match s {
        "ok" => ("OK", OK),
        "atualizacao_disponivel" => ("Atualização disponível", ACCENT),
        "desatualizado" => ("Desatualizado", WARN),
        "nao_configurado" => ("Não configurado", MUTED),
        "erro" => ("Erro", ERR),
        "sem_conexao" => ("Sem conexão", ERR),
        _ => ("Informativo", MUTED),
    }
}
