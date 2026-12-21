# UI React integrada ao app real (Tauri 2 + comandos Rust sobre o core)

**Data:** 2026-12-21
**Branch:** `feature/desktop-react-ui-v1.4.0-beta.1` (base `679d7fa`)
**Escopo:** camada de apresentação + **shell Tauri 2 novo** em `src-tauri/`. O `src/core` **não** foi alterado (nenhuma regra de segurança mudou) e a UI egui (`src/ui`) continua intacta como fallback.

Continuação de `2026-12-21-ui-react-continuacao.md` (que deixou o shell Tauri como pendência).

## O que foi feito

### 1. Shell Tauri 2 (`src-tauri/`, novo)
- `Cargo.toml` — workspace próprio (o pacote raiz `pc-sentinel` segue compilando exatamente como antes), `tauri =2.12.5`, `tauri-build =2.7.4`, `winreg 0.52` (leitura do registro), `pc-sentinel = { path = ".." }`. Reaproveita `CARGO_TARGET_DIR` do root (`target/`).
- `build.rs` — `tauri_build::build()` (ACL + recurso de ícone/versão no Windows).
- `tauri.conf.json` — `frontendDist: "../apps/desktop/web/dist"`, janela `main` 1280×840 (mín. 980×640), CSP restritiva (`default-src 'self'; object-src 'none'; frame-ancestors 'none'`), `bundle.active = false` (esta etapa **não** empacota instalador).
- `capabilities/default.json` — permissões mínimas: `core:app:allow-version`, `core:app:allow-tauri-version`, `core:event:default` e o mínimo de `core:window` (fechar/minimizar/maximizar/is-maximized/is-visible/set-title/start-dragging). **Sem** acesso a arquivo, rede, shell ou execução arbitrária pelo webview.
- `icons/` — reaproveita `assets/logo.ico` / `logo.png`.
- `src/lib.rs` — `paths::ensure_dirs()` + `Config::load(None)` no estado (`Mutex<Config>`); `CloseRequested` é interceptado e vira evento para a interface pedir confirmação; `Destroyed` chama `proc::kill_all_children()` (o **TronScript nunca é morto** — ele tem janela própria).
- `src/dto.rs` — contrato `camelCase` idêntico ao `apps/desktop/web/src/lib/ipc.ts`.
- `src/mapping.rs` — conversões do core para o contrato da interface (inclui a leitura de `vt_usage.json` para a cota por chave).
- `src/commands.rs` — os comandos Rust reais.

### 2. Comandos implementados (todos reais, sobre `pc_sentinel::core`)

**Contrato do frontend (`apps/desktop/web/src/lib/ipc.ts`) — 24/24 implementados:**

| Comando | Origem no core |
|---|---|
| `app_info` | `paths::app_version/data_dir/config_path/migration_status` + `proc::is_admin` |
| `protection_snapshot` | `protection::collect_snapshot` + `updates::load_last` + registro (`RebootPending`) |
| `settings_get` / `settings_save` | `config::Config` (+ `tron::discover`, `hydra::detect_all`) |
| `vt_replace_key` | `Config::vt_replace_key_secret` (DPAPI) |
| `vt_add_key` | `Config::vt_add_key` (DPAPI, limite de 8) |
| `vt_remove_key` | `Config::vt_remove_key` |
| `vt_set_key_enabled` | `Config::vt_set_key_enabled` |
| `vt_test_key` | `virustotal::KeyPool::verify_all` (`/users/current`, cota por chave) |
| `backup_export` | `Config::export_backup_to` → `data/exports/config-backup-<timestamp>.json` |
| `backup_import` | `Config::import_backup_from` (backup **mais recente** de `data/exports`) |
| `apps_inventory` | `uninstaller::inventory` (HKCU/HKLM 32/64 bits, somente leitura) |
| `tron_snapshot` | `tron::discover` + `tron::var_help/var_loss/option_title` + `tron::presets/profiles_load/run_history` |
| `tron_save_option` | `tron::apply_settings_overlay` (backup único do `tron_settings.bat` + validação) |
| `windows_snapshot` | `windows_tools::scan_temp/disk_health/recent_critical_events/defender_status/defender_threats` |
| `windows_temp_analyze` | `windows_tools::scan_temp` |
| `windows_temp_clean` | `windows_tools::clean_temp` |
| `booster_snapshot` | `booster::health/catalog/detect` + `safety::list_receipts` + `startup::list` + `health_snapshots::load_reference` |
| `booster_apply` / `booster_revert` | `booster::apply_tweak` / `safety::revert` (recibo obrigatório para reverter) |
| `games_snapshot` | `hydra::detect_all` + `hydra::read_library_all` + `scanners::list_scans/get_scan_report/list_accepted_fps` |
| `games_scan_start` | `scanners::run_game_scan` em background (inventário → Authenticode → heurísticas → VT → Defender) |
| `updates_snapshot` | `updates::load_last` |
| `updates_check` | `updates::check_all` + `updates::finalize_report` (grava `updates_last.json`) |

**Comandos extras (além do contrato, para tirar actions falsas da UI):**
`tron_start` (execução real com `-d` opcional; o core exige admin, recusa execução simultânea e valida switches), `windows_run_tool` (`sig`/`quick`/`full`/`dism`/`sfc`/`winsock`), `booster_save_reference`, `booster_compare_reference`, `startup_set_enabled` (grava **só** `StartupApproved`, com recibo), `app_elevate` (UAC), `app_close`, `app_open_data_dir`, `app_play_sound`.

### 3. Frontend ligado ao backend real
- `src/lib/ipc.ts` — contrato estendido (`readOnly` nas opções do Tron, `notInstalled` na biblioteca, `ActionResult`, `KeyTestResult`, `StartupToggleResult`, `TronStartResult`) + novos métodos. O **adaptador de demonstração continua só para o navegador**; em runtime Tauri (`__TAURI_INTERNALS__`) sempre vai para `invoke`.
- Telas com **nenhuma simulação**: as chamadas que usavam `startTask` (tarefa fictícia com duração falsa) foram trocadas por IPC real — Windows (análise/limpeza/ferramentas/Defender), Booster (saúde/referência/comparação/tweaks/inicialização), Tron (opções/execução/simulação), Jogos (scan), Atualizações (verificação), Aplicativos (inventário), Configurações (abrir pasta/testar som) e o shell (elevar, fechar).
- Fim das **ações falsas** que sobraram: o "Pré-voo" do Tron não mostra mais "Disco livre: 84 GB"/"Bateria: na tomada"; a biblioteca de jogos não usa mais o número mágico `23`; a lista de componentes de atualização mostra "sem ação automática" em vez de um botão que fingia baixar.
- **Erro honesto**: quando um comando falha, a tela mostra `ErrorState`/toast com a mensagem real do backend — nunca dado de demonstração.

### 4. Segredos
- Nenhum segredo atravessa para o webview: a chave VT vira `{ id, label, enabled, state, masked, usageToday, dailyBudget }` (`masked` = `config::mask_secret`, e vazio quando o blob DPAPI está ilegível).
- A chave em texto puro só existe dentro do Rust (DPAPI no `config.json`) e no header `x-apikey` do `vt_test_key`.
- Cota por chave lida de `vt_usage.json` (schema 2 e o legado schema 1).

### 5. Confirmações e privilégios (preservados)
- Limpeza de temporários: confirmação digitada `APAGAR` na interface; ferramentas nativas perigosas: `CONFIRMAR`; início do Tron: `CONFIRMAR`; remoção de chave VT: diálogo de confirmação.
- Ações de admin continuam **desabilitadas na origem** sem elevação (`needs_admin` do core) e o botão de elevar usa `proc::elevate()` (UAC de verdade).
- `auto_update_app` só vale com o consentimento explícito (`auto_update_app_confirmed`), igual ao app egui.

## Gates (resultados literais)

**Frontend** (`apps/desktop/web`)
- `npm run typecheck` (`tsc --noEmit`): **passou** (sem saída).
- `npm run lint` (`eslint .`): **0 erros**, 5 avisos (todos `react-refresh/only-export-components`, pré-existentes).
- `npm test` (`vitest run`): **4 testes passaram em 3 arquivos** (`ui.test.tsx`, `AppsScreen.test.tsx`, `SettingsScreen.test.tsx`); 19,20 s. Dois testes novos (`BoosterScreen.test.tsx`, `UpdatesScreen.test.tsx`) apareceram no worktree **depois** desta execução, vindos de trabalho paralelo, e **não** foram rodados aqui.
- `npm run build` (`tsc --noEmit && vite build`): **passou** em 15,72 s — `dist/index.html` 0,45 kB, CSS 55,13 kB, JS 647,68 kB; 1 aviso de chunk >500 kB.

**Rust — pacote raiz (`pc-sentinel`)**
- `cargo fmt --all -- --check`: **passou** (exit 0, sem diff).
- `cargo check --all-targets`: **passou** (`Finished dev profile in 4.70s`; 1 aviso pré-existente em `src/core/sound.rs:273` — `unused_mut`).
- `cargo test --lib`: **280 passaram, 0 falharam** (48,59 s).

**Rust — `src-tauri`**
- `cargo fmt --all -- --check`: **passou** (exit 0).
- `cargo check --manifest-path src-tauri/Cargo.toml`: **passou**.
- `cargo build --release --manifest-path src-tauri/Cargo.toml`: **passou** (`Finished release profile in 6m 48s`) com 1 aviso de linker não fatal (ver abaixo).

## Build do executável

- **Pré-requisito:** o `frontendDist` aponta para `apps/desktop/web/dist`, que **não é versionado** (`.gitignore` da app web). É preciso rodar `npm run build` em `apps/desktop/web` **antes** do build Rust.
- Toolchain: `stable-x86_64-pc-windows-gnu` (o toolchain padrão da máquina é MSVC e não há linker MSVC aqui). `tauri-build` gera o recurso de ícone/versão com `windres` (mingw-w64 presente) e copia o `WebView2Loader.dll` para `target/release/`.
- Resultado real (retomada de 2026-12-21): **build concluído com sucesso** em 6m 48s. O único aviso veio do linker GNU e **não** impediu o executável: `ld.exe: .rsrc merge failure: multiple non-default manifests` (`#[warn(linker_messages)]`). Não houve nova tentativa de build após o diagnóstico.
- Executável: `target/release/pc-sentinel-desktop.exe` — **13.173.760 bytes**, SHA-256 `E3748B85231A700D9303E44F9389E4EC69B94F9A0DA4FDC655ECA19554D532BD`.
- Cópia entregue em `artifacts/pc-sentinel-desktop-v1.4.0-beta.1.exe` (mesmo hash) com `artifacts/WebView2Loader.dll` (160.880 bytes) ao lado. `artifacts/` está no `.gitignore`: o binário não entra no commit.
- **Não** foi gerado instalador (`bundle.active = false`) nem executado smoke test da janela (sem sessão gráfica neste agente). O aviso de manifesto do linker merece verificação em uma máquina com toolchain MSVC antes de distribuir.
- Testes unitários do workspace `src-tauri` (`cargo test --manifest-path src-tauri/Cargo.toml --lib`): **compilaram**, mas o binário de teste não iniciou — `STATUS_ENTRYPOINT_NOT_FOUND` (`exit code: 0xc0000139`) em `pc_sentinel_desktop-d9b69a8a75fd4eef.exe`. Uma tentativa de diagnóstico (copiar `WebView2Loader.dll` ao lado do exe de teste) não mudou o resultado; não houve nova tentativa. Os 8 testes puros em `src-tauri/src/tests.rs` ficam **não executados** nesta toolchain GNU. Os 280 testes do pacote raiz passaram normalmente.

## O que NÃO foi conectado (honesto, sem dado falso)

1. **Baixar/aplicar atualizações** (Tron, Hydra, PC Sentinel): não há comando. A tela mostra "sem ação automática" e um aviso; a atualização do próprio app (auto-update com SHA-256) continua só no app egui.
2. **Log do Tron ao vivo**: a tela mostra o histórico gravado (`tron_runs.json`) e o trecho final do log; não há streaming do log em tempo real.
3. **Opções do scan de jogos**: o `games_scan_start` usa os padrões do core (VT, Defender somente detectar, dependências, Authenticode); os interruptores da tela ainda não chegam ao backend.
4. **Restos/órfãos do Hydra**: o campo existe no contrato, mas o backend devolve lista vazia (o core não expõe uma listagem segura de órfãos para leitura).
5. **Empacotamento**: `bundle.active = false` — não há instalador `.msi`/`.exe` gerado, nem job de CI para Node/Tauri, nem artifact beta.
6. **Confirmação de fechar**: implementada (evento `pc-sentinel://close-requested` + diálogo + `app_close`), mas sem a palavra digitada (o app egui também pede só confirmação por clique).
7. **Replay/sincronização de tema**: o tema segue salvo em `localStorage` pelo webview; o `config.json` recebe o campo `theme`, mas a interface ainda não o lê de volta.

## Riscos / pendências

- `src-tauri` é um **workspace separado**: os gates do CI precisam de um passo extra (`npm run build` + `cargo build --manifest-path src-tauri/Cargo.toml`) e o `src-tauri/Cargo.lock` deve ser versionado junto.
- O `cargo check --all-targets` do pacote raiz **não** cobre `src-tauri` (workspace separado) — o gate do Tauri tem de ser explícito no CI.
- A UI egui continua sendo o build "oficial" até haver decisão sobre a remoção; as duas interfaces usam o **mesmo** `config.json` e o **mesmo** diretório de dados.
- Enquanto o frontend roda no navegador (prévia), ele continua usando o adaptador de demonstração — o banner "Dados de demonstração" sinaliza isso (no runtime Tauri, `app_info.is_demo` é sempre `false`).
