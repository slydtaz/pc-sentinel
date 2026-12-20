pub mod core;
pub mod ui;

pub fn run() -> eframe::Result {
    let icon = eframe::egui::IconData {
        rgba: include_bytes!("../assets/logo_64.rgba").to_vec(),
        width: 64,
        height: 64,
    };
    let options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_inner_size([1200.0, 800.0])
            .with_min_inner_size([980.0, 640.0])
            .with_title("PC Sentinel")
            .with_icon(std::sync::Arc::new(icon))
            // Abre em tela cheia (borderless fullscreen) e em primeiro plano.
            // F11 dentro do app alterna tela cheia/janela.
            .with_fullscreen(true)
            .with_active(true),
        ..Default::default()
    };
    eframe::run_native(
        "PC Sentinel",
        options,
        Box::new(|cc| Ok(Box::new(ui::App::new(cc)))),
    )
}
