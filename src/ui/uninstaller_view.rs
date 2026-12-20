//! Inventário de aplicativos; por enquanto, somente leitura.
use super::widgets::{self, TaskSlot, Toasts, ACCENT, MUTED, WARN};
use crate::core::uninstaller::{self, InstalledApp};
use eframe::egui::{self, RichText};

#[derive(Default)]
pub struct UninstallerView {
    apps: Vec<InstalledApp>,
    task: Option<TaskSlot<Vec<InstalledApp>>>,
    query: String,
    selected: Option<String>,
    error: Option<String>,
}

impl UninstallerView {
    pub fn preload(&mut self) {
        self.refresh();
    }

    fn refresh(&mut self) {
        if self.task.as_ref().is_some_and(TaskSlot::running) {
            return;
        }
        self.error = None;
        self.task = Some(TaskSlot::spawn(
            "Ler aplicativos instalados",
            |_ctx, _progress| uninstaller::inventory(),
        ));
    }

    fn poll(&mut self, toasts: &mut Toasts) {
        let result = self.task.as_mut().and_then(TaskSlot::poll);
        if let Some(result) = result {
            self.task = None;
            match result {
                Ok(apps) => self.apps = apps,
                Err(error) => {
                    self.error = Some(error.clone());
                    toasts.err(error);
                }
            }
        }
    }

    pub fn busy(&self) -> bool {
        self.task.as_ref().is_some_and(TaskSlot::running)
    }

    pub fn task_summaries(&self) -> Vec<widgets::TaskSummary> {
        self.task
            .as_ref()
            .filter(|task| task.running())
            .map(|task| {
                vec![widgets::TaskSummary {
                    id: "uninstaller-inventory".into(),
                    view: "Desinstalador",
                    label: task.label.clone(),
                    elapsed_secs: task.elapsed_secs(),
                    progress: task.progress(),
                    cancellable: false,
                }]
            })
            .unwrap_or_default()
    }

    pub fn cancel_task(&mut self, id: &str) -> bool {
        if id == "uninstaller-inventory" {
            if let Some(task) = &self.task {
                task.cancel();
            }
            return true;
        }
        false
    }

    pub fn ui(&mut self, ui: &mut egui::Ui, toasts: &mut Toasts) {
        self.poll(toasts);
        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
        ui.heading("Desinstalador");
        ui.add_space(8.0);
        widgets::card(ui, "Aplicativos instalados", |ui| {
            ui.label(RichText::new("Inventário Win32 do registro (usuário e máquina, visões de 32/64 bits). Esta tela é somente leitura.").color(MUTED));
            ui.horizontal_wrapped(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut self.query)
                        .desired_width(280.0)
                        .hint_text("Buscar nome, editor ou versão"),
                );
                if ui
                    .add_enabled(!self.busy(), egui::Button::new("Atualizar inventário"))
                    .clicked()
                {
                    self.refresh();
                }
                if self.busy() {
                    ui.spinner();
                    ui.label("Lendo registro…");
                }
            });
            if let Some(error) = &self.error {
                widgets::badge(ui, "falha na leitura", WARN);
                ui.label(error);
            } else if !self.busy() && self.apps.is_empty() {
                widgets::hint(ui, "Nenhum item Win32 foi encontrado. O inventário não inclui apps da Microsoft Store.");
            }
            let q = self.query.trim().to_lowercase();
            let filtered = self
                .apps
                .iter()
                .filter(|app| {
                    q.is_empty()
                        || app.name.to_lowercase().contains(&q)
                        || app.publisher.to_lowercase().contains(&q)
                        || app.version.to_lowercase().contains(&q)
                })
                .collect::<Vec<_>>();
            widgets::list_box_scrolled(ui, "Resultados", Some(filtered.len()), 430.0, |ui| {
                if filtered.is_empty() && !self.apps.is_empty() {
                    widgets::hint(ui, "Nenhum aplicativo corresponde à busca.");
                }
                for app in filtered {
                    let active = self.selected.as_deref() == Some(&app.id);
                    ui.horizontal_wrapped(|ui| {
                        let text = if app.version.is_empty() {
                            app.name.clone()
                        } else {
                            format!("{} · {}", app.name, app.version)
                        };
                        if ui.selectable_label(active, text).clicked() {
                            self.selected = Some(app.id.clone());
                        }
                        widgets::badge(ui, app.scope.label(), ACCENT);
                        if app.system_component {
                            widgets::badge(ui, "componente do sistema", WARN);
                        }
                    });
                    if !app.publisher.is_empty() {
                        ui.label(RichText::new(&app.publisher).size(11.5).color(MUTED));
                    }
                    ui.separator();
                }
            });
            if let Some(app) = self
                .apps
                .iter()
                .find(|app| self.selected.as_deref() == Some(&app.id))
            {
                widgets::card(ui, "Detalhes", |ui| {
                    ui.label(RichText::new(&app.name).strong());
                    if !app.publisher.is_empty() {
                        ui.label(format!("Editor: {}", app.publisher));
                    }
                    if !app.version.is_empty() {
                        ui.label(format!("Versão: {}", app.version));
                    }
                    if !app.install_date.is_empty() {
                        ui.label(format!("Data informada: {}", app.install_date));
                    }
                    if let Some(bytes) = app.estimated_bytes {
                        ui.label(format!("Tamanho estimado: {} MB", bytes / (1024 * 1024)));
                    }
                    if !app.install_location.is_empty() {
                        ui.label(format!("Local: {}", app.install_location))
                            .on_hover_text(&app.install_location);
                    }
                    if !app.uninstall_command.is_empty() {
                        ui.label("Comando oficial disponível")
                            .on_hover_text(&app.uninstall_command);
                    }
                    widgets::hint(ui, "A execução do desinstalador oficial, análise de restos e quarentena reversível ainda precisam do fluxo de confirmação e validação de caminhos.");
                });
            }
        });
            });
    }
}
