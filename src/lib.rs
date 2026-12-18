pub mod core;

pub fn run() -> eframe::Result {
    let options = eframe::NativeOptions::default();
    eframe::run_native(
        "PC Sentinel",
        options,
        Box::new(|_cc| Ok(Box::new(Probe::default()))),
    )
}

#[derive(Default)]
struct Probe;

impl eframe::App for Probe {
    fn update(&mut self, ctx: &eframe::egui::Context, _frame: &mut eframe::Frame) {
        eframe::egui::CentralPanel::default().show(ctx, |ui| {
            ui.heading("PC Sentinel");
        });
    }
}
