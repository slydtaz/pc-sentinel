// Binario do PC Sentinel com interface React (Tauri 2).
//
// O app principal (egui) continua em `src/main.rs` do pacote raiz; este
// binario e a segunda porta de entrada (mesmo core, interface web).
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    pc_sentinel_desktop::run()
}
