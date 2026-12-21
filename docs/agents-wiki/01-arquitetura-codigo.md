# 01 — Arquitetura e código

## Stack
- Rust (MSRV 1.80), `eframe`/`egui` **0.31.1** (glow, default_fonts), `serde`, `serde_json`, `ureq 2.12`, `rusqlite 0.32` (bundled), `chrono`, `winreg 0.52`, `windows-sys 0.59`, `winresource` (build).
- Binário Windows GUI (`windows_subsystem = "windows"`); sem serviço/daemon; local-first.
- Dados canônicos em `%LOCALAPPDATA%\PCSentinel\data` (via `paths::data_dir()`; override `PCSENTINEL_DATA_DIR`): `config.json` (segredos VT em DPAPI), `backups/` (recibos), `logs/sentinel.log`, `reports/`, `scans.db` (SQLite: cache VT, histórico/relatórios de scan, FPs aceitos), `updates/`, `vt_usage.json`, `updates_last.json`, `tron_profiles.json`, `tron_runs.json`, `cache/`. Dados legados ao lado do exe/raiz dev migram no startup com backup sem remover a origem.

## Módulos `src/core/`
- `config.rs` — config JSON schema 2 com defaults aditivos; `vt_keys` (até 8) + DPAPI (`vt_add_key`/`vt_remove_key`), estado DPAPI ilegível preservado para reentrada pelo mesmo ID, flags de UI/automação (`*_auto_detect`, `hydra_games_auto_dirs`, `sound_*`, `update_beta_channel`, etc.).
- `paths.rs` — diretórios, `APP_VERSION = env!("CARGO_PKG_VERSION")`, caminhos de dados/relatórios/updates.
- `proc.rs` — execução de PowerShell (`ps_exe`: PowerShell 7 se existir, senão 5.1), `winps_exe()` (5.1 para cmdlets antigos), `CREATE_NO_WINDOW` para auxiliares, registro/kill de filhos, `strip_ansi`, erros curtos (sem ANSI/verbose), streaming/cancelamento, `run_ps_json`.
- `tasks.rs` — `TaskCtx` (cancel/log), `spawn_task`.
- `safety.rs` — recibos/journals (`data/backups`), leitura/escrita de registro, restauração.
- `booster.rs` — catálogo de 34 tweaks (`Tweak`, `TweakAction`), `detect`, `apply_tweak`, `revert_tweak_in`, `health`, `tweak_help` (texto “para que serve / o que perde / recomendação”), índice UWP em lote.
- `tron.rs` — discover/parse de Tron (v11/v12/v13): `tron.bat`, `resources/functions/initialize_environment.bat`, `resources/functions/tron_settings.bat`; `TronVarHelp`/`var_help`/`var_loss`/`option_tooltip`, `preview_plan`, `build_args`, `apply_settings_overlay` (backup + lock), perfis, histórico, execução, resumo do último log, pré-voo.
- `tron_update.rs` — baixa/verifica/instala Tron oficial: parse do index `bmrf.org/repos/tron/`, `sha256sums.txt` (hashdeep), `fetch_latest_tron`, `download_and_verify` (streaming/cancelável), `extract_tron` (7-Zip), `install_managed` (pasta gerenciada + backup), `install_latest_tron`.
- `hydra.rs` — `HydraFlavor { Neo, Electron, Portable }`, `detect_all`, bancos por flavor (`hydralauncher-native` x `hydralauncher`), `read_library`/`read_library_all` com dedup por `shop:object_id`, reconciliação com disco, nunca escreve no LevelDB.
- `hydra_cleanup.rs` — classificação (Installed/Incomplete/LeftoverDir/Ghost), roots/whitelist, canonicalização, rejeita reparse, `delete_items`, `uninstall_game`, bloqueio se Hydra roda.
- `scanners.rs` — pipeline de scan de jogos: inventário, Authenticode em streaming, heurísticas, VT, dependências, Defender; **etapas independentes em paralelo**, `GameScanOptions`, `run_game_scan`/`run_game_scan_into`, `vt_findings` (detecção isolada = Low/provável FP), `compute_verdict`/`recompute_verdict`, relatórios/Markdown/`scans.db`, `ScanReport`, `Finding`, `Severity`, `Verdict`.
- `game_deps.rs` — imports PE, DLLs ausentes, scripts/ativadores, indicadores de rede, `monitor_network`.
- `virustotal.rs` — `VTClient`, cache SQLite, `KeyPool` (multi-chave DPAPI), `RateLimiter` por chave (4 req/min), fallback 401/403/429/rede, `scan_hashes` com espera cancelável quando todas Busy, `url_report`, upload opt-in.
- `windows_tools.rs` — temp scan/clean, disco, `defender_status/threats/scan/remove_threat/update_signatures`, restore point (WinPS 5.1), DISM/SFC/CHKDSK/otimizar, rede/DNS, SMART (`disk_health`), eventos críticos (`recent_critical_events`), seletores WinForms (`pick_folder`/`pick_file`).
- `dangerous.rs` — seleção/validação de arquivos perigosos, quarentena reversível com manifesto, anti-reparse.
- `startup.rs` — itens de inicialização (Run/StartupApproved/pastas), leitura e toggle reversível por recibo.
- `protection.rs` — agregação pura do painel de proteção.
- `updates.rs` — checkers (Tron, Hydra Neo/Electron por lista de releases, Defender, Windows EOL, VT, Rust, PowerShell, PC Sentinel), relatório `updates_last.json`/Markdown, `format_stamp`.
- `selfupdate.rs` — releases do próprio app (canal estável/beta), assets `pc-sentinel.exe` + `SHA256SUMS.txt`, validação URL/SHA-256, download, script de aplicação/backup/restart.
- `sound.rs` — sons de conclusão via WinMM (`PlaySoundW` para eventos WAV e arquivos customizados), `play_async`/`play_completion`/`stop`, validação RIFF/WAVE.
- `uninstaller.rs` — inventário de aplicativos Win32 registrado em HKCU/HKLM (visões nativa/32/64); leitura somente, sem executar os comandos do registro.
- `log.rs` — log rotativo simples.

## `src/ui/`
- `mod.rs` — shell `App` (eframe::App): navegação/sidebar (7 abas), topo, painel de proteção (TaskSlot em background, cooldown 60 s), pop-up de tarefas global (`egui::Window` arrastável, fixar/minimizar/cancelar por id), modal de fechamento (`ConfirmState` + `kill_all_children`; Tron não é morto), auto-elevação (`PCSENTINEL_NO_ELEVATE=1` desliga), `take_close_request` para auto-update.
- `widgets.rs` — design system: cores/tema, `card` (barra de acento + divisor), `switch`/`switch_row`, `switch_with_sync`/`SyncState` (spinner no ativo + cadeado nos demais), `badge`/`badge_sized`, `primary_button`/`danger_button`, `hint`, `kv`, `mono`, `list_box`/`list_box_scrolled`, `collapsible_row`, `TaskSlot` (`running()` = `!ctx.is_done()`), `task_panel`, `set_progress`, `TaskSummary`, `LogView`, `Toasts`, `ConfirmState`/`confirm`/`confirm_with_id`, `selectable_labels=false`.
- Views: `tron_view.rs`, `windows_view.rs`, `booster_view.rs`, `games_view.rs`, `updates_view.rs`, `settings_view.rs`, `uninstaller_view.rs`. A aba Aplicativos carrega o inventário em background, filtra nome/editor/versão e mostra detalhes somente leitura.
- Fluxo comum: tarefas em `TaskSlot<T>` drenam logs/poll no `ui()`; resultados aplicam toasts/som; preloads em background na abertura do app; tarefas concluídas de abas inativas não contam mais em `busy`/`task_summaries`.

## `src-tauri/` (shell Tauri 2 — interface React)
- **Segunda porta de entrada para o mesmo core**: `apps/desktop/web` (React/Vite) fala com `pc_sentinel::core` por comandos Tauri tipados. A UI egui (`src/ui`) continua intacta como fallback — nenhuma regra do `core` foi alterada.
- `Cargo.toml` — workspace próprio (o pacote raiz `pc-sentinel` segue compilando igual), `tauri 2.12+`, `tauri-build`, `winreg` (leitura do registro), dependência de caminho `pc-sentinel = { path = ".." }`. Reusa `CARGO_TARGET_DIR` do root.
- `tauri.conf.json` — `frontendDist: "../apps/desktop/web/dist"` (o build exige `npm run build` antes), janela `main` 1280×840, CSP restritiva (`default-src 'self'`, `object-src 'none'`), `bundle.active = false` (esta etapa não empacota instalador).
- `capabilities/default.json` — permissões mínimas: `core:app:allow-version`, `core:event:default` e o mínimo de `core:window` (fechar/minimizar/maximizar/arrastar). **Sem** acesso a arquivo, rede, shell ou execução arbitrária pelo webview.
- `src/lib.rs` — `paths::ensure_dirs()` + `Config::load(None)` no estado (`Mutex<Config>`); `CloseRequested` é interceptado (pede confirmação à interface) e `Destroyed` chama `proc::kill_all_children()` (o TronScript **nunca** é morto).
- `src/commands.rs` — comandos Rust reais (`app_info`, `protection_snapshot`, `settings_get/save`, `vt_*`, `backup_export/import`, `apps_inventory`, `tron_snapshot/save_option/start`, `windows_snapshot/temp_analyze/temp_clean/run_tool`, `booster_*`, `startup_set_enabled`, `games_snapshot/scan_start`, `updates_snapshot/check`, `app_elevate/close/open_data_dir/play_sound`). Comandos pesados rodam em `spawn_blocking` para nunca travar a janela.
- `src/dto.rs` / `src/mapping.rs` — contrato `camelCase` idêntico ao `apps/desktop/web/src/lib/ipc.ts`; **segredos nunca atravessam** (chave VT vira máscara + estado + cota).
- Ícones: `src-tauri/icons/` reaproveita `assets/logo.*`.

## Convenções
- Nomes de código consistentes com o módulo; UI/documentação em pt-BR com acentos.
- Erros para UI curtos e amigáveis; logs sem segredos; sem `unwrap()` em I/O de UI.
- Novos recursos: lógica pura testável em `core`, UI fina em `ui`; testes inline `#[cfg(test)]`.

