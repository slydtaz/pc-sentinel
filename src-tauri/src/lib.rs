//! Shell Tauri 2 do PC Sentinel: a interface React fala com o core Rust
//! (`pc_sentinel::core`) por meio de comandos tipados.
//!
//! A UI egui (`src/ui`) continua intacta e funcional: este binario e uma
//! segunda porta de entrada para o mesmo core, sem alterar comportamento nem
//! regras de seguranca.
pub mod commands;
pub mod dto;
pub mod mapping;
// Os comandos viram macros `#[macro_export]` (exigidos pelo `generate_handler!`).
pub use commands::*;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

use pc_sentinel::core::{config::Config, paths, proc};
use tauri::{Emitter, Manager, WindowEvent};

/// Evento emitido quando o usuario fecha a janela (pede confirmacao).
pub const CLOSE_REQUEST_EVENT: &str = "pc-sentinel://close-requested";

/// Prepara o app e sobe a janela principal.
pub fn run() {
    // Pastas de dados (e migracao legada) antes de qualquer comando.
    paths::ensure_dirs();
    // Configuracao viva: o arquivo real do usuario, nunca um mock.
    let config = Config::load(None);

    tauri::Builder::default()
        .manage(AppState {
            config: Mutex::new(config),
            close_confirmed: AtomicBool::new(false),
            running_scans: Mutex::new(Vec::new()),
            scan_errors: Mutex::new(Vec::new()),
        })
        .invoke_handler(tauri::generate_handler![
            app_info,
            protection_snapshot,
            settings_get,
            settings_save,
            vt_replace_key,
            vt_add_key,
            vt_remove_key,
            vt_set_key_enabled,
            vt_test_key,
            backup_export,
            backup_import,
            apps_inventory,
            tron_snapshot,
            tron_save_option,
            tron_start,
            tron_log_tail,
            tron_save_profile,
            windows_snapshot,
            windows_temp_analyze,
            windows_temp_clean,
            windows_run_tool,
            booster_snapshot,
            booster_apply,
            booster_revert,
            booster_save_reference,
            booster_compare_reference,
            games_snapshot,
            games_scan_status,
            games_scan_start,
            games_scan_report,
            games_accept_fp,
            games_remove_fp,
            games_dismiss_error,
            updates_snapshot,
            updates_check,
            tron_update_install,
            app_update_apply,
            tron_open_folder,
            startup_set_enabled,
            app_elevate,
            app_close,
            app_open_data_dir,
            app_open_reports_dir,
            games_open_folder,
            app_play_sound,
        ])
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                // Mesma regra do app egui: fechar o app pede confirmacao e
                // encerra **apenas** os filhos auxiliares (nunca o TronScript).
                let confirmed = window
                    .state::<AppState>()
                    .close_confirmed
                    .load(Ordering::Relaxed);
                if !confirmed {
                    api.prevent_close();
                    let _ = window.emit(CLOSE_REQUEST_EVENT, ());
                }
            }
            if let WindowEvent::Destroyed = event {
                proc::kill_all_children();
            }
        })
        .run(tauri::generate_context!())
        .expect("falha ao iniciar o PC Sentinel (Tauri 2)");
}
