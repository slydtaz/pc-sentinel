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
- **Não** foi gerado instalador (`bundle.active = false`). O aviso de manifesto do linker merece verificação em uma máquina com toolchain MSVC antes de distribuir.
- **Smoke test real (continuação):** `Start-Process` de `artifacts/pc-sentinel-desktop-v1.4.0-beta.1.exe` com `WorkingDirectory` em `artifacts/` (o `WebView2Loader.dll` precisa estar ao lado). Após 6 s: `PID=27292`, `HasExited=False`, `MainWindowHandle=854026`, `MainWindowTitle=[PC Sentinel]`, `Responding=True`; encerrado com `Stop-Process -Force`. O `Exit code: 1` final veio do `Get-Process` sem correspondência após o encerramento, **não** de crash do app. Nada foi instalado e o app instalado não foi tocado.
- Testes unitários do workspace `src-tauri` (`cargo test --manifest-path src-tauri/Cargo.toml --lib`): **compilaram**, mas o binário de teste não iniciou — `STATUS_ENTRYPOINT_NOT_FOUND` (`exit code: 0xc0000139`) em `pc_sentinel_desktop-d9b69a8a75fd4eef.exe`. Uma tentativa de diagnóstico (copiar `WebView2Loader.dll` ao lado do exe de teste) não mudou o resultado; não houve nova tentativa. Os 8 testes puros em `src-tauri/src/tests.rs` ficam **não executados** nesta toolchain GNU. Os 280 testes do pacote raiz passaram normalmente.

## O que NÃO foi conectado (honesto, sem dado falso)

1. **Baixar/aplicar atualizações** (Tron, Hydra, PC Sentinel): não há comando. Na continuação, a tela deixou de prometer download/application: `component.action` é sempre `None` no backend e o adaptador de demonstração também não inventa ação; o texto diz explicitamente "Esta build apenas verifica versões: não baixa nem aplica atualizações." A atualização do próprio app (auto-update com SHA-256) continua só no app egui.
2. ~~**Log do Tron ao vivo**~~ — **conectado na continuação** via `tron_log_tail` (cursor de byte, somente leitura); linhas parciais ficam para a próxima leitura, o acompanhamento começa quando o app inicia o Tron nesta sessão e termina quando o backend confirma que o PID terminou.
3. ~~**Opções do scan de jogos**~~ — **conectadas na continuação**: os quatro interruptores são persistidos em `config.json` (`scan_options`), voltam no snapshot como `defaultOn` e são enviados a `games_scan_start` como `options`. `defender_detect_only` continua fixo em `true` (somente detectar).
4. ~~**Restos/órfãos do Hydra**~~ — **conectados na continuação** com a mesma varredura somente leitura do app egui (`hydra_cleanup::scan_cleanup`), sem apagar nada. Sem Hydra instalado a lista permanece vazia.
5. **Empacotamento**: `bundle.active = false` — não há instalador `.msi`/`.exe` gerado, nem job de CI para Node/Tauri, nem artifact beta.
6. **Confirmação de fechar**: implementada (evento `pc-sentinel://close-requested` + diálogo + `app_close`), mas sem a palavra digitada (o app egui também pede só confirmação por clique).
7. ~~**Replay/sincronização de tema**~~ — **conectado na continuação**: `ThemeProvider` lê `theme` de `settings_get` no runtime Tauri (o `localStorage` só pinta antes da primeira leitura) e grava via `settings_save`. A mudança feita pelo usuário tem prioridade sobre a leitura inicial.

## Riscos / pendências

- `src-tauri` é um **workspace separado**: os gates do CI precisam de um passo extra (`npm run build` + `cargo build --manifest-path src-tauri/Cargo.toml`) e o `src-tauri/Cargo.lock` deve ser versionado junto.
- O `cargo check --all-targets` do pacote raiz **não** cobre `src-tauri` (workspace separado) — o gate do Tauri tem de ser explícito no CI.
- A UI egui continua sendo o build "oficial" até haver decisão sobre a remoção; as duas interfaces usam o **mesmo** `config.json` e o **mesmo** diretório de dados.
- Enquanto o frontend roda no navegador (prévia), ele continua usando o adaptador de demonstração — o banner "Dados de demonstração" sinaliza isso (no runtime Tauri, `app_info.is_demo` é sempre `false`).

## Continuação — ligações finais ao core (2026-12-21, mesmo branch)

### Contrato e comandos
- `src-tauri/src/commands.rs`: `games_scan_start(app, game_id, options)` passa a receber os quatro interruptores (`vt`, `defender`, `deps`, `authenticode`) e usa `scan_options_from` — `defender_detect_only` continua `true`, sem remediar. A seleção enviada pelo frontend tem prioridade sobre o `config.json`.
- `tron_log_tail(state, offset)` usa `tron::tail_log` com cursor de byte e devolve `{ lines, offset, running }`; `running` vem do PID real em `tron_runs.json`, não de heurística de texto.
- `tron_save_profile(app, profile, selection)` valida as opções contra `TronInfo`, recusa perfis embutidos, grava `tron_profiles.json` e atualiza `tron_profile` no `config.json` **e no `Config` vivo do `AppState`** (gravar só no clone deixaria `settings_get` devolvendo o perfil antigo até reiniciar).
- `src-tauri/src/lib.rs`: os dois comandos novos registrados no `generate_handler!`.
- `src-tauri/src/dto.rs`: `SettingsPatch.scan_options` e `TronLogTail`. `src-tauri/src/mapping.rs`: `game_scan_options(cfg)` (lê `scan_options`) e `game_orphans(report)` (somente leitura, máx. 50 itens, ordenados por tamanho).
- `apps/desktop/web/src/lib/ipc.ts`: `tronLogTail`, `tronSaveProfile`, `gamesScanStart(gameId, options)` e `saveSettings(SettingsPatch)`.

### Interface
- `app/providers.tsx`: tema lido de `settings_get` e gravado por `settings_save` no runtime Tauri; `localStorage` apenas antecipa a pintura.
- `features/games/GamesScreen.tsx`: switches persistem em `config.json` e alimentam o scan; órfãos mostram o motivo e tamanho legível (MB/GB). Nenhuma remoção foi ligada.
- `features/tron/TronScreen.tsx`: log ao vivo com polling de 2,5 s enquanto o PID estiver ativo, parando quando o backend confirmar o fim; "Salvar perfil" agora chama o backend e é desabilitado para perfis embutidos. Confirmação digitada `CONFIRMAR` e bloqueio de admin preservados.
- `features/updates/UpdatesScreen.tsx`: botão/diálogo que prometiam "baixar e aplicar" removidos; o teste antigo que exigia essa ação falsa foi reescrito para verificar a ausência dela.

### Gates reais da continuação
- `npx tsc --noEmit` (`apps/desktop/web`): **passou** ("No errors found").
- `npx vitest run` (`apps/desktop/web`): **7 passaram, 0 falharam** (inclui os 2 testes de `UpdatesScreen` reescritos).
- `npm run lint` (`apps/desktop/web`): **0 erros**, 5 avisos `react-refresh/only-export-components` (pré-existentes, em `providers.tsx`, `state.tsx` e `AppShell.tsx`).
- `cargo check --all-targets` (pacote raiz): **passou**, 0 erros, 1 aviso pré-existente em `src/core/sound.rs:273` (`unused_mut`).
- `cargo fmt --all -- --check` (pacote raiz): **passou**.
- `cargo check --manifest-path src-tauri/Cargo.toml --all-targets`: **passou** (`Finished dev profile in 8.26s` na revalidação final). Na primeira execução deste gate apareceu `E0596` (`cfg` não mutável em `tron_save_profile`); corrigido e revalidado.
- `cargo fmt --manifest-path src-tauri/Cargo.toml --all -- --check`: **passou** após `cargo fmt` no workspace Tauri.
- `cargo test --manifest-path src-tauri/Cargo.toml --lib`: **falha reproduzível** com `0xc0000139 STATUS_ENTRYPOINT_NOT_FOUND` no binário de teste, mesmo após copiar `WebView2Loader.dll` para o diretório do exe. Os 8 testes puros de `src-tauri/src/tests.rs` seguem **não executados** nesta toolchain GNU; os 280 testes do pacote raiz passaram.

### Artefato
- O executável em `artifacts/pc-sentinel-desktop-v1.4.0-beta.1.exe` (13.173.760 bytes, SHA-256 `E3748B85231A700D9303E44F9389E4EC69B94F9A0DA4FDC655ECA19554D532BD`) é o da revisão **anterior** a estas ligações: não houve rebuild de release nesta etapa. O smoke test documentado acima foi feito com esse binário. Nenhum commit, push ou instalação foi feito; as alterações ficaram no working tree.

### Revisao complementar 2026-12-21 (execucao interrompida)
- Alterado o contrato TS de `WindowsSnapshot.temp.categories` para incluir `needsAdmin`; UI desabilita categorias admin quando `admin=false` e as identifica. Arquivos: `apps/desktop/web/src/lib/ipc.ts`, `apps/desktop/web/src/features/windows/WindowsScreen.tsx`.
- A UI agora envia `APAGAR`/`CONFIRMAR` pela bridge depois da confirmação digitada no diálogo; os handlers Rust ainda precisam aceitar e validar esses argumentos e impor admin. Esta parte não está concluída.
- Scan de jogos já recebia `options` em `games_scan_start` e usava `scan_options_from`; não foi alterado. Abrir pasta/relatório não foi ligado nesta execução.
- Gates desta execução: `npx tsc --noEmit` **falhou**: 5 fixtures demo sem `needsAdmin`; `npx vitest run` **falhou ao iniciar**: esbuild `Cannot read directory "../../../..": Acesso negado` / não resolveu `vitest.config.ts`; `npx eslint .` **0 erros, 5 avisos** (`react-refresh/only-export-components`). Gates Rust e build/smoke/hash não foram executados.
- VT mutations e `backup_import` permanecem síncronos nesta execução; admin/confirmação no backend, correções TS restantes e artefato release estão pendentes.

### Fechamento 2026-12-21 (revisao Codex + correcoes finais)
- `WindowsScreen`/`ipc.ts`: `needsAdmin` incluido nas fixtures demo e na UI (categorias que exigem admin ficam desabilitadas sem elevacao, com aviso).
- `src-tauri/src/commands.rs`: `vt_replace_key`, `vt_add_key`, `vt_remove_key`, `vt_set_key_enabled` e `backup_import` agora rodam em `blocking`/`spawn_blocking`; `windows_temp_clean(category_ids, confirmation)` exige `APAGAR`, rejeita categoria desconhecida e categoria `needs_admin` sem administrador; `windows_run_tool(id, confirmation)` exige admin e `CONFIRMAR` para `dism`/`sfc`/`winsock`.
- Novos comandos `games_open_folder` (resolve a pasta pela biblioteca Hydra e valida que existe; nunca aceita caminho do frontend) e `app_open_reports_dir`, ligados aos botoes "Abrir pasta"/"Ver ultimo relatorio"/"Abrir relatorios" de Jogos.
- Gates finais: `npx tsc --noEmit` exit 0; `npx vitest run` 7 testes passando em 5 arquivos; `npx eslint .` 0 erros e 5 avisos preexistentes; `vite build` OK; `cargo fmt --all -- --check` e `cargo fmt --manifest-path src-tauri/Cargo.toml -- --check` OK; `cargo check --all-targets` OK; `cargo check --manifest-path src-tauri/Cargo.toml --all-targets` OK; `cargo test --lib` 280 passando.
- Release Tauri reconstruido (`cargo build --release --manifest-path src-tauri/Cargo.toml`, 14m07s, binario em `src-tauri/target/release/pc-sentinel-desktop.exe`, aviso de linker sobre manifest preexistente). Artefato atualizado em `artifacts/pc-sentinel-desktop-v1.4.0-beta.1.exe`: 13.458.944 bytes, SHA-256 `126eb01ec3d508e37f428a106404bbbfc1b7e8d1e44df0733ec9fbed295e1b98`.
- Smoke test do artefato novo com `PCSENTINEL_DATA_DIR` temporario: processo permaneceu vivo e respondendo em 6 s, janela `PC Sentinel`, encerrado em seguida sem tocar no app instalado.
- Pendente conhecido: `cargo test --manifest-path src-tauri/Cargo.toml --lib` continua sem iniciar no GNU (`0xc0000139 STATUS_ENTRYPOINT_NOT_FOUND`; 8 testes de conversao nao executados). Aplicacao automatica de atualizacoes do app e download do Tron seguem sem comando real (UI nao simula sucesso).

### Continuação final — auditoria React, atualizações e gates (2026-12-21)

#### Mudanças
- Auditoria das ações React contra `src-tauri/src/commands.rs` e `src/lib/ipc.ts`: **Elevar agora**, atualizar inventário, analisar temporários, saúde/referência/comparação do Booster, testar som, abrir dados, abrir pasta/relatórios de jogos e demais operações já ligadas usam comandos reais com tratamento de erro. Removido o botão “Limpar resultado”, que só emitia toast e não alterava estado.
- `TronScreen`: “Mostrar pasta” chama `tron_open_folder`; atualização é oferecida na aba Atualizações e exige `CONFIRMAR`. O comando verifica admin e usa `core::tron_update::fetch_latest_tron` + `install_latest_tron` (origem oficial, SHA-256, extração e backup gerenciado).
- Atualização do app: `app_update_apply` exige `CONFIRMAR`, lê o canal salvo e usa `core::selfupdate` para release SemVer superior, URL oficial, SHA-256, backup, helper e restart. O asset precisa ter o mesmo nome do executável atual (`pc-sentinel-desktop.exe`); sem asset compatível a ação falha com mensagem clara e não substitui o shell por outro binário.
- O shell Tauri reporta sua própria versão de pacote (`1.4.0-beta.1`) nas telas e na comparação do PC Sentinel; o core embutido permanece `1.3.0-beta.3`.
- Removido `uninstall` de `InstalledApp`, fixtures, DTO Rust e mapeamento. A tela Aplicativos explicita que só mostra metadados de registro e não lê `UninstallString`.
- Os testes puros de `src-tauri/src/tests.rs` foram isolados em `src-tauri/tests-pure`, sem linkar a camada Tauri/WebView2. O runner GNU anterior terminava com `0xc0000139 STATUS_ENTRYPOINT_NOT_FOUND`; o harness separado executa os **9** testes normalmente.

#### Gates finais (saída literal resumida)
- Web: `npx tsc --noEmit` — **exit 0, sem saída**; `npx vitest run` — **Test Files 5 passed (5), Tests 7 passed (7)**; `npx eslint .` — **0 errors, 5 warnings** (`react-refresh/only-export-components`); `npx vite build` — **✓ 2085 modules transformed; ✓ built in 16.20s**, aviso de chunk JS >500 kB.
- Raiz: `cargo fmt --all -- --check` — **exit 0**; última execução de `cargo check --all-targets` — **Finished dev profile ... in 8.73s**, aviso `unused_mut` em `src/core/sound.rs:273`; `cargo clippy --all-targets` — **exit 0**, 41 warnings na lib e 63 na lib de teste (sugestões de lint); última execução de `cargo test --lib` — **280 passed; 0 failed; finished in 52.32s**.
- Tauri: `cargo fmt --manifest-path src-tauri/Cargo.toml -- --check` — **exit 0**; `cargo check --manifest-path src-tauri/Cargo.toml --all-targets` — **Finished dev profile ... in 9.89s**; `cargo test --manifest-path src-tauri/tests-pure/Cargo.toml` — **9 passed; 0 failed; finished in 0.02s**.
- Release: `cargo build --release --manifest-path src-tauri/Cargo.toml` — **Finished release profile [optimized] target(s) in 7m 34s**, com aviso linker `ld.exe: .rsrc merge failure: multiple non-default manifests`.

#### Executável e smoke test
- Saída efetiva: `src-tauri/target/release/pc-sentinel-desktop.exe`.
- Cópia: `artifacts/pc-sentinel-desktop-v1.4.0-beta.1.exe` (**13.594.624 bytes**, SHA-256 `AA610A03B1849690B8F02DD82DF0BEF6D9CDA055AD2A3670511EE2AA225416AF`); `WebView2Loader.dll` presente ao lado.
- Smoke com `PCSENTINEL_DATA_DIR` temporário: após 6 s `PID=1524`, `HasExited=False`, `WindowTitle=PC Sentinel`, `Responding=True`; processo encerrado com `Stop-Process`. Nenhuma instalação foi feita.
- Não foi executado download real de release do PC Sentinel nem instalação real do Tron durante a validação. A aplicação do PC Sentinel só funcionará quando o release oficial tiver checksum e asset com o nome exato `pc-sentinel-desktop.exe`; a presença desse asset não foi validada nesta execução.

### Release beta 1.4.0-beta.2/beta.3 e correção do auto-update (2026-12-21)

#### Diagnóstico
- O app instalado `1.3.0-beta.1` (egui) já estava com `auto_update_app=true`, `auto_update_app_confirmed=true` e `update_beta_channel=true`; ele só aceita assets `pc-sentinel.exe` + `SHA256SUMS.txt` e só substitui o `.exe` (não copia DLLs).
- A build GNU local (`pc-sentinel-desktop.exe`) exige `WebView2Loader.dll` ao lado (sem a DLL sai `0xC0000135`); por isso a release usa a build MSVC do CI (`windows-latest`), na qual `webview2-com-sys` linka `WebView2LoaderStatic` e o exe é arquivo único.
- Simulação isolada do auto-update com a `v1.4.0-beta.2`: o app 1.3.0-beta.1 detectou a versão, baixou e conferiu o SHA-256, mas fechou sem aplicar. Causa: `launch_apply_script` usava `DETACHED_PROCESS` e o Windows PowerShell 5.1 deste Windows saía com código 0 sem executar o script.

#### Correção
- `src/core/selfupdate.rs`: `launch_apply_script` passou a usar `CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP`, com `stdin/stdout/stderr` nulos, sem `DETACHED_PROCESS`; teste de regressão `launch_apply_script_executa_o_helper` executa o helper de verdade. Versões bumpadas para `1.4.0-beta.3` (`src-tauri/Cargo.toml`, `Cargo.lock`, `tauri.conf.json`, `package.json`, `package-lock.json`). Commit `71626ef`.
- Gates: `cargo fmt --all -- --check` exit 0; `cargo test --lib` **281 passed; 0 failed**; web `npx tsc --noEmit` sem erros e `npx vitest run` **7 passed**.
- CI run `50857423645` (MSVC `windows-latest`): **success** nos 3 jobs (Frontend, Build/lint/testes, Tauri desktop MSVC). Artifact MSVC baixado: `pc-sentinel-desktop.exe`, **16.968.192 bytes**, SHA-256 `d5624229697a4890c616768cb86630bb35d3a2ab298e14dcaaa334fa950dfa05`, versão `1.4.0-beta.3`. Smoke sem `WebView2Loader.dll` e com `PCSENTINEL_DATA_DIR` temporário: janela `PC Sentinel` respondendo.

#### Release publicada
- Tag `v1.4.0-beta.3` no commit `71626ef`; pré-release em https://github.com/slydtaz/pc-sentinel/releases/tag/v1.4.0-beta.3 com `pc-sentinel.exe` (16.968.192 bytes) e `SHA256SUMS.txt` (`d5624229...  pc-sentinel.exe`). Download real conferido: SHA-256 do asset igual ao checksum.
- A pré-release `v1.4.0-beta.2` (que continha o helper quebrado) e a tag foram removidas do GitHub.
- Cópia local do asset: `artifacts/pc-sentinel-v1.4.0-beta.3.exe` (mesmo SHA-256).

#### App instalado
- Transição única (o app 1.3.0-beta.1 não conseguia se substituir sozinho): backup do exe antigo em `%LOCALAPPDATA%\PCSentinel\data\updates\backup-pc-sentinel-1.3.0-beta.1.exe` (SHA-256 `9e250ec7...`), cópia do exe beta.3 MSVC para `%LOCALAPPDATA%\Programs\PCSentinel\pc-sentinel.exe` e atualização do `SHA256SUMS.txt` da pasta de instalação.
- Verificado: exe instalado com versão `1.4.0-beta.3` e SHA-256 `d5624229...`; app abre, janela `PC Sentinel` responde e processos de teste foram encerrados.
- Dados: `scans.db` em `%LOCALAPPDATA%\PCSentinel\data` restaurado a partir do backup da migração (3 scans, 403 entradas `vt_cache`, 1 `accepted_fps`); `config.json` canônico mantém `auto_update_app`, `auto_update_app_confirmed` e `update_beta_channel` em `true`, além de `auto_elevate`, `sound_enabled`, `first_run` e os 4 segredos. Relatório legado `updates_last.json` (que dizia "Nenhum release disponível" para 1.3.0-beta.1) foi movido para `%LOCALAPPDATA%\PCSentinel\updates_last.legacy-pre-tauri.json.bak` para não ser re-migrado.
