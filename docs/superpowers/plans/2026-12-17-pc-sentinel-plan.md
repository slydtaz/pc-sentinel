# PC Sentinel — Plano de Implementação

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans (native, escolhido pelo agente) para executar tarefa por tarefa. Passos com checkbox (`- [ ]`).

**Goal:** App desktop Windows (pt-BR) com controle do TronScript, ferramentas do Windows, booster real reversível, verificação de jogos do Hydra com VirusTotal/Defender e central de atualizações.

**Architecture:** Rust edition 2021 (lib `pc_sentinel` + bin `pc-sentinel`) com GUI **egui/eframe 0.31.1** (glow/default_fonts, sem WebView) como cockpit; PowerShell 7/5.1 e ferramentas nativas/Tron como motor; tarefas em thread com log ao vivo (`tasks::TaskCtx`); toda alteração de sistema gera recibo em `data/backups/` para reversão. O core (`src/core/`) já está implementado e testado; a UI (`src/ui/`) é a etapa em aberto.

**Tech Stack:** Rust 1.80+ (edition 2021), eframe/egui 0.31.1, serde/serde_json, ureq 2.12 (native-tls), rusqlite 0.32 (bundled), chrono, winreg 0.52, windows-sys 0.59 (DPAPI/ShellExecuteW/IsUserAnAdmin), sha2, base64, walkdir, regex; PowerShell 7.7/5.1, MpCmdRun, TronScript 12.0.8 local, snapshot do LevelDB do Hydra, GitHub API, VirusTotal API v3. Testes: `cargo test --lib` (110 testes unitários inline).

**Spec:** `docs/superpowers/specs/2026-12-17-pc-sentinel-design.md`

**Status:** aprovado - revisado por agente principal em 2026-12-18 (revisão Rust + estado final do código)

**Estado real em 2026-12-19:** o **core** (`src/core/`, 14 módulos) recebeu as correções do review; a **UI está completa** em `src/ui/` (shell + 6 views) com polimento visual (ícones vetoriais, LED de estado, cartões full-width), `cargo fmt` aplicado e **110 testes unitários verdes** (`cargo test --lib`). `README.md`, `LICENSE` (MIT), `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `SECURITY.md`, `scripts/install-shortcut.ps1` e `.github/` (CI em Rust, Dependabot, templates) também estão prontos. Commits: `1fdd045` (UI + correções + open source), `86ba81a` (polimento visual + extras), `ea232d5` (suporte ao Hydra 5 lendo `hydralauncher-native/hydra-db` com fallback no legado) e `e320cdc` (ajuste de teste para CI). **O repositório público está no GitHub** em https://github.com/slydtaz/pc-sentinel (MIT, Issues, Discussions, Dependabot e CI em GitHub Actions). Os itens marcados abaixo refletem esse estado.

## Global Constraints

- pt-BR em toda a UI, mensagens e relatórios (código/identificadores em inglês ou português consistente).
- **Zero Python**: o app é um binário Rust nativo. Dependências externas ficam no `Cargo.toml` (`eframe`, `serde`, `serde_json`, `ureq`, `rusqlite`, `chrono`, `winreg`, `windows-sys`, `sha2`, `base64`, `walkdir`, `regex`); o motor auxiliar é PowerShell + binários do Windows/Tron já instalados.
- Nunca apagar fora de whitelist de caminhos temp/cache; nunca alterar o sistema sem recibo (`safety::journal_begin`) prévio.
- API key do VT protegida com DPAPI (`CryptProtectData`) e nunca logada/impressa; chave mascarada na UI (`config::mask_secret`).
- App roda não-elevado em modo leitura; ações admin exigem auto-elevação UAC (`proc::elevate` → `ShellExecuteW "runas"`).
- Nenhum tweak real é aplicado na máquina durante testes; testes usam `HKCU\Software\PCSentinelTest` e fixtures sintéticas.
- **Scripts PowerShell via stdin** — nenhum `.ps1` temporário em disco (o app roda elevado). **Binários do sistema por caminho absoluto** (`proc::system32_exe`, `proc::ps_exe`): nada é resolvido por `PATH`.
- Scan de pasta/jogo do Defender usa `-DisableRemediation` por default — **só no scan Custom** (rápido/completo podem remediar; a UI não oferece "só detectar" para eles).
- **Cobertura antes de veredito**: Defender só conta como cobertura com `scan_completed()` (exit 0/2, sem timeout/cancelamento/spawn fail); a fila do VT considerada é a fila **total**, então item fora do teto deixa o veredito "Inconclusivo".
- **Monitoramento de rede é etapa separada**: não entra no relatório do scan (`report.network` fica `None`) nem no veredito.
- VT: fila = PEs + extensões de risco (depois opcional "todos"); orçamento global 450 req/dia; teto 250/scan; cache SQLite; pausa "pendente por cota"; rate limit 4/min; upload ≤32 MB só com opt-in e com re-hash antes do envio.
- Toda comparação de versão usa parser semver simplificado (tupla de inteiros); nunca hardcodar build 19045.
- Segredos em `data/config.json` com prefixo `dpapi:`; `data/` e `target/` no `.gitignore`.
- Toolchain: CI em **MSVC no `windows-latest`**; localmente esta máquina usa override GNU (gcc) porque o linker MSVC não está instalado — **não** fixar toolchain em `rust-toolchain.toml`.
- Testes: `cargo test --lib` na raiz do repo (110 testes verdes).

## Review Focus

- Caminho com espaço/acento (ex.: `...\Downloads\hydra games\...`): argumentos de subprocesso e PowerShell devem ser passados como lista/JSON, nunca por concatenação — teste com caminho contendo espaço.
- Hydra aberto com LevelDB em uso: a leitura deve funcionar via snapshot copiado, sem travar nem corromper; DB vazio/ausente → "Hydra não encontrado", sem crash.
- Tron com versão futura/arquivo diferente: parser degrada para "não mapeado" e nunca inventa switch; `tron.bat` ausente → frente mostra "não encontrado".
- Rede fora do ar / VT 401 / 429 / GitHub 403: cada integração termina com status `erro`/`sem_conexao` legível e não derruba a UI nem os outros checkers.
- Segundo clique acidental em ação destrutiva (limpar, executar Tron, remover ameaça): botão desabilita enquanto a task roda; recibo não é duplicado; nada roda duas vezes.
- UI egui: nenhuma ação destrutiva pode ser disparada por duplo clique acidental; confirmações explícitas para limpar/executar/remover.

---

### Task 1: Base do projeto + core (paths, log, tasks, proc, config, safety)

**Files:** `Cargo.toml`, `Cargo.lock`, `src/lib.rs`, `src/main.rs`, `src/core/mod.rs`, `src/core/{paths,log,tasks,proc,config,safety}.rs`, `.gitignore`

**Interfaces (Produces):**
- `paths.rs`: `APP_NAME`, `APP_VERSION`, `app_version() -> &'static str`, `app_root() -> PathBuf` (pasta do exe em produção, raiz do projeto em dev; override `PCSENTINEL_ROOT`), `data_dir()` (override `PCSENTINEL_DATA_DIR`), `cache_dir/backups_dir/reports_dir/logs_dir/scripts_dir`, `config_path/tron_runs_path/vt_usage_path/updates_last_path/state_db_path/tron_profiles_path`, `ensure_dirs()`, `windows_build() -> u32`.
- `log.rs`: `log_line(level, msg)`, `log_info/log_warn/log_error`, `redact(text) -> String` (remove `apikey=`/token, hash de 64 hex e token do GitHub); log em `data/logs/sentinel.log`.
- `proc.rs`: `ProcResult { code, stdout, stderr, canceled, timed_out, spawn_failed }` + `ok()`, `is_admin()` (`IsUserAnAdmin`), `elevate()` (`ShellExecuteW "runas" --elevated`), `kill_tree(pid)`, `system32_exe(name)` (`%SystemRoot%\System32\<nome>`), `run_command(...)`, `run_command_stdin(...)`, `run_streaming(...)`, `run_streaming_stdin(...)`, `ps_exe()` (caminho absoluto: `Program Files\PowerShell\7\pwsh.exe` → `7-preview` → `ProgramFiles(x86)` → `WindowsApps` → `System32\WindowsPowerShell\v1.0\powershell.exe`), `run_ps(script, params, timeout_secs)`, `run_ps_streaming(...)`, `run_ps_json(script, params, timeout_secs)` — **todos entregam o script por stdin** (`iex (StreamReader…).ReadToEnd()`), sem gravar `.ps1` em disco.
- `config.rs`: `defaults() -> Map<String,Value>` (`schema`, `tron_path`, `hydra_games_dirs`, `vt_daily_budget=450`, `vt_scan_cap=250`, `vt_allow_upload=false`, `vt_include_all_files=false`, `auto_remediate_games=false`, `first_run=true`, `tron_profile="padrão"`, `auto_elevate=true`), `Config { data, path }` com `load/save` (save atômico com tmp por pid; load com JSON corrompido salva `config.json.corrompido` antes de usar os defaults) e `get/get_str/get_bool/get_i64/get_string_list/set/set_many/set_secret/get_secret`, `mask_secret(s)`, DPAPI via `windows-sys` (`dpapi:` + base64; fora do Windows cai para `b64:`).
- `tasks.rs`: `TaskCtx { log, cancelled, cancel, is_done, drain_logs }`, `spawn_task(name, f) -> (TaskCtx, Receiver<Result<T,String>>)`, `run_sync(f)`.
- `safety.rs`: `struct Receipt { id, tweak_id, title, status, started_at, finished_at, actions, irreversible: bool, revert_errors: Vec<String> }`, `journal_begin(_in)/journal_record(_in)/journal_finish(_in)/journal_mark_irreversible_in`, `parse_root`, `split_key_path`, `reg_read` (distingue "não encontrado" de erro real), `reg_set` (aceita `expand_sz`/`multi_sz`/`none`, valida dword de 32 bits e hex ASCII par), `reg_delete_value`, `apply_reg_set/apply_reg_delete` (guardam `prev_raw {vtype, bytes_hex}`), `backup_file_in` (nome único, `create_new`), `export_reg_in`, `revert(_in)` (restaura via `set_raw_value`, marca `reverted: true` por ação, devolve erro claro quando o recibo é irreversível ou não tem ações), `list_receipts(_in)`, `revert_all_in` (inclui status `erro`, pula `em_andamento`); ids validados (`valid_id` recusa `..`, `/`, `\`, `:`) e journal escrito de forma atômica (tmp + rename + `sync_all`) sob lock global.

**Steps:**
- [x] `git init` no repo + `.gitignore` com `/target/`, `/data/`, `docs/.ledger/`, `*.log`.
- [x] `Cargo.toml` (edition 2021, rust-version 1.80, lib `pc_sentinel` + bin `pc-sentinel`, deps e perfil release), `src/main.rs` (`fn main() -> eframe::Result { pc_sentinel::run() }`) e `src/lib.rs` com `run()` + app egui mínimo de prova. **Pendente:** a auto-elevação existe no core (`proc::elevate`) mas ainda não é chamada pelo entrypoint — ligar na Task 3.
- [x] Testes inline `#[cfg(test)]` (28 nos módulos do Task 1: safety 15, proc 7, config 3, tasks 2, log 1; `paths` não tem teste próprio): round-trip DPAPI (o segredo não aparece em claro no JSON), defaults, `mask_secret`, reversão de registro preservando tipo/bytes, `reg_delete` + reversão, valor ausente não é erro, dword/hex inválidos recusados, recibos sem colisão, journal válido, `revert_all` com status `erro` e pulando `em_andamento`, reversão parcial não repete ação, recibo sem ações avisa que não é reversível, scripts por stdin não deixam arquivo em disco, stdout/stderr separados.
- [x] `cargo test --lib` verde; commit "feat: core do PC Sentinel (proc, config, safety, tasks)" (`11cf9bf`).

### Task 2: Motor do Tron (`core/tron.rs`)

**Files:** `src/core/tron.rs`

**Interfaces (Produces):**
- `struct TronOption { var: String, switch: Option<String>, default: String, desc: String, stage: String, kind: String, is_skip: bool }` + `label()`.
- `struct TronInfo { root: PathBuf, bat: PathBuf, version: String, date: String, script_version: String, settings_path: Option<PathBuf>, log_path: Option<PathBuf>, options: Vec<TronOption>, stage_tools: BTreeMap<String, Vec<String>>, unmapped: Vec<String> }` + `option(var)`.
- `struct PlanItem { text: String, skipped: bool, stage: String, reason: String, switch: String }`; `struct RunHandle { pid: u32, log_path: PathBuf, started_at: String, args: Vec<String>, profile: String }`.
- `parse_tron(root) -> TronInfo` — lê `resources/functions/initialize_environment.bat` (`TRON_VERSION`, `TRON_DATE`), `tron.bat` (`SCRIPT_VERSION`, bloco `:parse_cmdline_args`), `resources/functions/tron_settings.bat` (descrições `:: VAR (-sw) = …`, defaults `set VAR=…`, `LOGPATH`/`LOGFILE`) e as stages `resources/stage_*/*.bat` (mapeamento da variável → stage); remove o prefixo verbatim `\\?\` que o `canonicalize` do Windows devolve.
- `discover(cfg: Option<&Config>) -> Option<TronInfo>` — config (`tron_path`) → `%USERPROFILE%\Downloads\tron cleaner\tron`, `%USERPROFILE%\Downloads\tron`, `%USERPROFILE%\tron`, `C:\Tools\tron`, pasta `tron\` ao lado do app (`app_root()`) e pastas `Downloads\tron*`; a raiz do usuário vem de `USERPROFILE` → `HOME` → `app_root()` (sem caminho fixo de máquina); exige `tron.bat`.
- `presets() -> Vec<(&str, Selection)>` ("padrão", "só_antivirus", "só_limpeza"), `preset(name)`, `Selection = BTreeMap<String,bool>`.
- `build_args(info, selected) -> Vec<String>`, `preview_plan(info, selected) -> Vec<PlanItem>`, `profile_command_preview(info, selected) -> String`.
- `apply_settings_overlay(info, overrides) -> Result<PathBuf,String>` (valida `^[A-Z][A-Z0-9_]+$` e valor com whitelist `[A-Za-z0-9 _.:\/-]`, backup único `create_new`, substitui todas as linhas `set VAR=`, preserva CRLF, escrita atômica), `restore_settings(backup)`, `last_backup(info)`.
- `start_run(info, args, profile_name) -> Result<RunHandle,String>` (spawn direto de `%SystemRoot%\System32\cmd.exe /k tron.bat <switches>` com `CREATE_NEW_CONSOLE` e `current_dir(root)`), `is_running(pid)` (`OpenProcess`/`GetExitCodeProcess` + fallback `tasklist /FI "PID eq N" /FO CSV /NH`), `tail_log(log_path, offset, stop, on_line)` (honora a flag de parada, não duplica linha parcial), `run_history()/record_run(entry)` (`data/tron_runs.json`, escrita atômica), `profiles_load/profiles_save` (`data/tron_profiles.json`; recusa sobrescrever um perfil embutido).
- Regra de degrade: `SKIP_*` sem switch no `tron.bat` → `unmapped` e não entra em `build_args`.

**Steps:**
- [x] Parser do `tron.bat`/`tron_settings.bat` reais (somente leitura) com degrade para "não mapeado"; `TOOL_HINTS` com o dicionário de ferramentas por stage.
- [x] `build_args`, `preview_plan`, presets, overlay com backup/restauração.
- [x] Execução em console novo + tail do `tron.log` + histórico em `data/tron_runs.json`.
- [x] 22 testes inline (parser real + fixtures sintéticas + degrade + args + plano + overlay/restauração + presets + prefixo `\\?\` + switch inválido + overlay malicioso + backup único + linhas duplicadas + CRLF + `tail_log` sem duplicar e honrando a flag de parada + perfis embutidos protegidos). O teste de integração usa o Tron real se `PCSENTINEL_REAL_TRON` estiver definido ou se houver instalação em `%USERPROFILE%\Downloads\tron...`; caso contrário, o teste cai numa pasta inexistente e não falha.
- [x] Commit "feat: motor do Tron (parser de switches/settings, plano, overlay, execucao)" (`2359f74`).

### Task 3: Shell da UI (egui: tema, widgets, runner de tarefas)

**Files:** `src/ui/mod.rs`, `src/ui/widgets.rs`, `src/ui/{tron,windows,booster,games,updates,settings}_view.rs`, `src/lib.rs`

> **Estado:** UI completa (shell + 6 views), commitada em `1fdd045`. O shell, os widgets e as views de Atualizações/Configurações já estavam prontos antes das views de Tron/Windows/Booster/Jogos, que também já foram implementadas.

**Interfaces (Produces):**
- `widgets.rs`: cores `BG #0D1015`, `PANEL #141920`, `CARD #1A2029`, `BORDER #2A3340`, `TEXT #DEE5EE`, `MUTED #8C98A8`, `ACCENT #5694FF`, `OK #4FC98A`, `WARN #F0BE50`, `ERR #FF5F5F`; `tint(c, a)`, `install_theme(ctx)`, `card(ui, title, add)`, `badge(ui, text, color)`, `hint(ui, text)`, `kv(ui, key, value)`, `mono(ui, text)`, `danger_button(text)`, `Progress`, `TaskSlot<T>` (tarefa em thread + progresso + log), `set_progress(p, done, total, text)`, `task_panel(ui, slot)`, `LogView`, `ConfirmState`, `confirm(ctx, state) -> ConfirmAnswer`, `Toast`, `Toasts`.
- `mod.rs`: `enum Tab { Tron, Windows, Booster, Jogos, Atualizacoes, Config }`, `struct App { tab, cfg, admin, toasts, tron, windows, booster, games, updates, settings }`, `App::new(cc)`, `any_busy()`, `impl eframe::App for App` (top/side/bottom/central panels + toasts + repaint de 250 ms enquanto houver tarefa).
- Cada view expõe `new()`, `busy() -> bool` e `ui(&mut self, ui, ctx, cfg, toasts)`.

**Steps:**
- [x] `src/ui/widgets.rs`: tema (`BG/PANEL/CARD/BORDER/TEXT/MUTED/ACCENT/OK/WARN/ERR` + `install_theme`), `card`, `badge`, `hint`, `kv`, `mono`, `danger_button`, `Progress`/`TaskSlot`/`set_progress`/`task_panel`, `LogView`, `ConfirmState`/`confirm`, `Toasts`.
- [x] `src/ui/mod.rs`: shell com painel superior (título/versão/badge admin + botão "Elevar agora"), sidebar 190 px (Tron/Windows/Booster/Jogos/Atualizações/Configurações), barra de status (`data/` + "ocioso"/"tarefa em andamento…"), `CentralPanel` com a view, toasts, repaint de 250 ms enquanto houver tarefa; auto-elevação em `App::new` com `PCSENTINEL_NO_ELEVATE=1` para desligar. `src/lib.rs` abre o app real (viewport 1200×800, mín. 980×640) e `src/main.rs` usa `windows_subsystem = "windows"` em release.
- [x] Smoke test do shell: abrir a janela sem exceção (sem `#[test]` no crate — a UI não é testada unitariamente; a validação é o smoke manual).
- [x] Commit "feat: shell da UI (egui, tema escuro, widgets, navegação)" — incluído em `1fdd045`.

### Task 4: View do Tron

**Files:** `src/ui/tron_view.rs` (implementada e commitada em `1fdd045`)

**Comportamento:** mostra status (Tron encontrado/versão/log/pasta; botão "Procurar" e campo de caminho), toggles agrupados por etapa para as opções (`tron::TronOption`, skip = "Pular …", flags = "Ativar …"), combobox de perfis (`tron::presets()` + perfis salvos) + "Salvar perfil", botão "Ver plano" (`tron::preview_plan` + `profile_command_preview`), botão "Restaurar settings do Tron" (`tron::last_backup`/`restore_settings`), botão "Executar Tron" com confirmação que exige marcar "Entendi que o Tron altera o sistema e pode reiniciar" + lista de etapas puladas; durante execução: log ao vivo (`tron::tail_log`) e botão "Abrir console"; histórico das últimas execuções (`tron::run_history`); desabilita "Executar" enquanto roda.
- [x] Implementar a view e ligar ao core.
- [x] Commit "feat: frente Tron (controle de switches, perfis, plano, execução)" — incluído em `1fdd045`.

### Task 5: Ferramentas do Windows (`core/windows_tools.rs` + `src/ui/windows_view.rs`)

**Files:** `src/core/windows_tools.rs` (core pronto), `src/ui/windows_view.rs` (implementada e commitada em `1fdd045`)

**Interfaces (Produces):**
- `TempCategory { id, label, paths, patterns, recurse, needs_admin, recycle_bin }` — 9 categorias: `user_temp`, `windows_temp`, `prefetch`, `thumbcache`, `wu_cache`, `inet_cache`, `crash_dumps`, `recycle_bin`, `dx_cache`.
- `scan_temp() -> Vec<TempScan>`, `clean_temp(category_ids, dry_run) -> CleanResult { freed_bytes, deleted, failed, details }`, `scan_paths`/`clean_paths` (helpers puros, usados nos testes), `pattern_match(name, pat)`, `expand_env(path)`.
- `analyze_disk(path, top) -> DiskReport { total_bytes, top_dirs, top_files, error }`.
- `defender_status() -> Value`, `defender_threats() -> Vec<Value>`, `defender_update_signatures(task, log)` (PowerShell `Update-MpSignature`), `defender_scan(kind, path, disable_remediation, task, log) -> ScanOutcome { exit_code, output_tail, detections, canceled, timed_out, spawn_failed }` + `scan_completed()`/`described_failure()`, `defender_remove_threat(ids)`, `find_mpcmdrun()` (`%ProgramData%`/`%ProgramFiles%`).
- `create_restore_point(desc, task, log)` (confere com `Get-ComputerRestorePoint`), `dism_component_cleanup`, `sfc_scan`, `chkdsk_readonly(drive, task, log)`, `optimize_volume(drive, task, log)` (letra normalizada por `normalize_drive_letter`: `C:`/`C:\`/`c` → `C`), `dns_flush()`, `dns_benchmark() -> Vec<DnsProbe>` + `parse_dns_benchmark`, `net_config()`, `reset_winsock(task, log)`, `run_stream(...)`; limpeza da lixeira com `Clear-RecycleBin -DriveLetter <letra do SystemDrive>`.

**Steps:**
- [x] Core do Windows implementado (categorias, limpeza com dry-run, disco, Defender, reparo, rede) + 8 testes inline. Ajustes de review: scan de pasta usa `-File` (não `-FilePath`); `-DisableRemediation` só é enviado no scan Custom (rápido/completo podem remediar); `ScanOutcome` ganhou `timed_out`/`spawn_failed` com `scan_completed()`/`described_failure()`; `create_restore_point` confere com `Get-ComputerRestorePoint`; `normalize_drive_letter` normaliza `C:`/`C:\`/`c` para CHKDSK e Optimize-Volume; a lixeira usa `Clear-RecycleBin -DriveLetter <SystemDrive>` e mede só o volume do sistema; `find_mpcmdrun` usa `%ProgramData%`/`%ProgramFiles%`.
- [x] View: cards "Limpeza de arquivos temporários" (categoria/tamanho/arquivos, Analisar, Limpar selecionadas), "Analisador de disco", "Microsoft Defender" (status, **botão "Atualizar assinaturas"** com `Update-MpSignature`, scan rápido/completo/pasta escolhida com checkbox "só detectar" default ON **só para o scan de pasta**, lista de ameaças + "Remover selecionadas" com confirmação), "Reparo e sistema", "Rede".
- [x] Commit "feat: frente Windows (limpeza, disco, Defender, reparo, rede)" — incluído em `1fdd045`.

### Task 6: Booster (`core/booster.rs` + `src/ui/booster_view.rs`)

**Files:** `src/core/booster.rs` (core pronto), `src/ui/booster_view.rs` (implementada e commitada em `1fdd045`)

**Interfaces (Produces):**
- `enum TweakAction { Reg{key,name,value,kind}, Service{name}, TempClean, DnsFlush, PowerHigh, HibernateOff, CompactOs, Uwp{pattern} }`.
- `struct Tweak { id: &'static str, category: &'static str, title: &'static str, desc: &'static str, risk: &'static str ('baixo'|'medio'|'alto'), needs_admin: bool, needs_reboot: bool, action: TweakAction }`.
- `catalog() -> Vec<Tweak>` — **30 itens**: Interface (3), Jogos (5), Privacidade (3), Sistema (2), Serviços (8), Energia (2), Limpeza (1), Rede (1), Debloat UWP (5).
- `find(cat, id)`, `struct ServiceInfo { start, delayed, status }` + `service_info(name)` (CIM: StartMode/DelayedAutoStart/State, capturado **antes** de aplicar), `service_state(name) -> (String, String)`, `detect(t) -> String` (estado ao vivo), `parse_compact_state(text, code)`, `compact_os_state()`, `hibernate_enabled()`, `apply_tweak_in(t, base) -> Result<receipt_id,String>` / `apply_tweak(t)`, `revert_tweak_in(base, receipt_id)`, `health() -> Value` (RAM livre/total, disco livre/usado, nº de inicialização, Defender, reinício pendente, uptime).

**Steps:**
- [x] Catálogo de 30 tweaks + detecção ao vivo + aplicação com recibo e reversão (`safety`).
- [x] Ajustes de review: `service_info()` via CIM (StartMode/DelayedAutoStart/State) capturado antes de aplicar e nova ação de reversão `service_restore`; Hibernação e CompactOS detectam o estado anterior e só gravam reversão se o estado mudou; plano Alto Desempenho só é aplicado se o plano atual foi capturado; `compact` com timeout de 600 s; recibo UWP marcado `irreversible`. 9 testes inline (catálogo sem ids duplicados, ciclo apply→revert **no hive de teste** `HKCU\Software\PCSentinelTest\Booster`, `health` somente-leitura, parsers pt-BR/en-US, UWP irreversível).
- [x] View: painel "Saúde do PC" + seções por categoria (título, descrição, estado atual, badge de risco, botão Aplicar/Reverter) + "Reverter tudo" com confirmação; nada é aplicado automaticamente.
- [x] Commit "feat: booster real com catálogo, detecção ao vivo e reversão" — incluído em `1fdd045`.

### Task 7: Hydra (`core/hydra.rs` + esqueleto da view de Jogos)

**Files:** `src/core/hydra.rs` (core pronto), `src/ui/games_view.rs` (implementada e commitada em `1fdd045`)

**Interfaces (Produces):**
- `struct HydraInstall { root: PathBuf, exe: PathBuf, version: String, user_data: PathBuf, db_dir: PathBuf, default_games_dir: PathBuf, assets_dir: PathBuf }`; `detect() -> Option<HydraInstall>` (`%ProgramFiles%\Hydra`, `%LOCALAPPDATA%\Programs\Hydra`, userData `%APPDATA%\hydralauncher`, versão via `FileVersionInfo`).
- `struct HydraGame { key: String, shop: String, object_id: String, title: String, folder_name: String, download_path: String, executable_path: Option<PathBuf>, installed: bool, install_dir: Option<PathBuf>, size_bytes: u64, exe_candidates: Vec<PathBuf>, icon: Option<PathBuf> }`.
- `snapshot_db(db_dir, cache_dir) -> Vec<PathBuf>` (copia `*.ldb/*.log/*.sst` para `data/cache/hydra-snapshot/`), `parse_library_blob(bytes, games_dirs, assets_dir, original_size)`, `read_library_snapshot(files, games_dirs, assets_dir)`, `read_library(hydra, cfg)`, `default_games_dirs(hydra, extra)`, `game_size(path)`, `exe_candidates(dir)`, `open_folder(path)`, `local_version()`, `version_from_powershell(exe)`, `json_window(bytes, pos, before, after)`.

**Steps:**
- [x] Descoberta do Hydra + snapshot do LevelDB + parser tolerante a fragmentação + fallback por pasta + tamanho/executáveis/ícone; 4 testes inline (fixture sintética + leitura real somente-leitura). `open_folder` usa `%SystemRoot%\explorer.exe` absoluto.
- [x] View de Jogos (ver Task 9).
- [x] Commit "feat: integração Hydra (biblioteca, jogos instalados, tamanhos)" — incluído em `1fdd045`.

### Task 8: Scanners (`core/scanners.rs`, `core/virustotal.rs`) + testes

**Files:** `src/core/scanners.rs`, `src/core/virustotal.rs`

**Interfaces (Produces):**
- `scanners.rs`: `PE_EXTS`, `SCRIPT_EXTS`, `RISK_VT_EXTS`, `ARCHIVE_EXTS`; `ext_of`, `is_pe_ext/is_script_ext/is_vt_risk_ext`, `is_pe_file/is_pe_bytes`, `sha256_file/sha256_bytes`; `enum Severity {Info,Low,Medium,High}` + `label()/color()`; `struct Finding { category: String, severity: Severity, rule: String, title: String, detail: String, path: Option<String>, hash: Option<String>, accepted: bool }` + `new()/with_hash()`; `struct FileEntry { path: PathBuf, rel: String, size: u64, sha256: String, is_pe: bool, ext: String, risk: bool, hashed: bool, signature: Option<String> }`; `struct InventorySummary { total_files: usize, total_bytes: u64, hashed_files: usize, skipped_large: usize, pe_files: usize, risk_files: usize, vt_queue_files: usize, scripts: usize, archives: usize, signed_valid: usize, signed_invalid: usize, unsigned: usize }`; `struct ScanOptions { hash_max_bytes: u64, include_all_vt: bool, skip_authenticode: bool }`; `collect_inventory(root, opts, task, progress) -> Result<Vec<FileEntry>, String>`; `authenticode_batch(paths) -> HashMap<String,String>`; `is_crack_fp_path`, `is_runtime_path`, `is_installer_name`, `is_activator_name`, `has_double_extension`, `lnk_suspicion`, `read_head`, `heuristic_findings(entries)`, `vt_findings(entries, vt_results)`.
- Veredito: `enum Verdict {Limpo,Suspeito,Ameaca,Inconclusivo}` + `label()/color()`; `compute_verdict(...)`, `recompute_verdict(report)`, `apply_accepted(findings, accepted_keys)`, `effective_findings(findings)`.
- Persistência: `open_db(db_path)`, `struct ScanSummaryRow { id: String, target_name: String, target_path: String, kind: String, started_at: String, finished_at: String, verdict: String, summary: String }`, `save_scan_row`, `list_scans`, `latest_scan_for`, `get_scan_report`, `accept_fp`, `remove_accepted_fp`, `list_accepted_fps`.
- Relatório: `struct DefenderSummary { ran: bool, detect_only: bool, exit_code: i32, detections: Vec<String>, canceled: bool, notes: Vec<String> }`, `struct ScanReport { id: String, target_name: String, target_path: String, kind: String, started_at: String, finished_at: String, duration_ms: u128, verdict: Verdict, verdict_reason: String, inventory: InventorySummary, findings: Vec<Finding>, vt_results: Vec<VTResult>, vt_pending_quota: usize, vt_errors: Vec<String>, vt_key_present: bool, vt_checked: usize, vt_queue: usize, defender: Option<DefenderSummary>, dependencies: Option<DependencyReport>, network: Option<NetworkReport>, notes: Vec<String> }`, `new_scan_id(target_name)`, `fmt_bytes(n)`, `render_markdown(report)`, `write_report_files(report, reports_dir)`, `persist_report(report, db_path, reports_dir)`.
- Orquestração: `struct GameScanOptions { run_defender: bool, defender_detect_only: bool, run_vt: bool, run_deps: bool, verify_authenticode: bool }` (default: Defender ligado, só detecção, VT ligado, deps ligado, Authenticode ligado); `struct GameScanOutcome { report: ScanReport, json_path: Option<String>, md_path: Option<String>, persist_error: Option<String> }`; `run_game_scan_into(cfg, target_name, root, opts, db_path, reports_dir, task, progress, log)`; `run_game_scan(cfg, target_name, root, opts, task, progress, log)`.
- `virustotal.rs`: `enum VTError {Auth,RateLimited,Quota,Network,Parse,Changed}`; `struct VTResult { id: String, status: String, malicious: i64, suspicious: i64, undetected: i64, harmless: i64, engines: i64, fetched_at: String, raw: Value, from_cache: bool }` + `from_stats`; `RateLimiter { rpm: u32, daily_budget: u32 }` com `new/with_clock/refresh_day/remaining_today/can_consume/consume/consume/wait_slot/note_retry_after/cooldown_remaining` (persistência em `data/vt_usage.json`, escrita atômica, estado compartilhado por processo chaveado pelo `usage_path` via `sibling()`); `VTClient::new/with_base_url/lookup_hash/upload_file/verify_key/url_report`; `struct VTQueueReport { checked: usize, cached: usize, unknown: usize, pending_quota: usize, uploaded: usize, errors: Vec<String>, results: Vec<VTResult> }`; `scan_hashes(client, items, scan_cap, allow_upload, task, progress)`; `has_vt_key(cfg)`.

**Steps:**
- [x] Inventário + SHA-256 + heurísticas + Authenticode em lote + achados de VT + veredito + relatórios JSON/MD em `data/reports` + `scans.db`.
- [x] Cliente VT com cache (7 dias; desconhecido 24 h), rate limiter 4/min, orçamento diário 450, teto 250/scan, `pending_quota` ao estourar, upload ≤32 MB só com opt-in.
- [x] Ajustes de review: estado do limitador **compartilhado por processo** e chaveado pelo `usage_path` (`OnceLock<Mutex<HashMap<…>>>` + `sibling()` em lookup/upload/url_report/scan_hashes); `vt_usage.json` persiste dia/contador/timestamps/cooldown com escrita atômica e **arquivo corrompido bloqueia o dia** (não zera a cota); 429 registra cooldown/`Retry-After` e para o loop com `pending_quota`; cache de upload usa o sha256 como PK (sobrescreve `nao_encontrado`); `scan_hashes` reenvia quando o "não encontrado" veio do cache; upload re-hash em streaming antes de enviar (se mudou → `VTError::Changed`).
- [x] Ajustes de review em scanners: FPs de crack casados **só pelo nome do arquivo** (`CRACK_FILE_MARKERS` restrita) e ativadores por tokens do basename; dupla extensão usa a lista `DECOY_EXTS` (`My.Game.exe` não conta); `.lnk` lido no máximo 1 MB; contadores de maliciosos/suspeitos do VT derivam dos achados efetivos; `vt_queue` do relatório = fila **total** (itens fora do `vt_scan_cap` geram nota e cobertura incompleta → Inconclusivo); `new_scan_id` com milissegundos + contador atômico; Markdown trunca o id em 16 caracteres.
- [x] 19 testes inline (8 em scanners + 11 em virustotal).
- [x] Commit da orquestração (`run_game_scan_into`/`run_game_scan`/`recompute_verdict`) — incluído em `1fdd045`.

### Task 9: View de Jogos completa

**Files:** `src/ui/games_view.rs` (implementada e commitada em `1fdd045`)

**Comportamento:** topo: status do Hydra (versão, pasta, nº jogos instalados) + "Atualizar lista" + campo "Adicionar pasta de jogos". Lista de cards por jogo: ícone, título, tamanho, pasta, executáveis, último veredito (badge colorido) e botões "Escanear", "Ver achados", "Abrir pasta". No scan: opções (checkbox "Rodar Microsoft Defender (sem quarentenar)" ON, "Consultar VirusTotal (fila de risco)" ON, "Incluir todos os arquivos no VT" OFF, "Permitir upload de desconhecidos ≤32MB" OFF, orçamento mostrado), log ao vivo com progresso (`fase — x/y`), ao final: resumo (veredito, contagem por severidade, top achados, itens VT suspeitos), botões "Abrir relatório", "Aceitar como FP de crack" por item, e "Escanear com remediar" (fora do padrão, com confirmação). Se não houver chave VT: aviso com link para configurar em Configurações. **Card separado de monitoramento de rede** (anexar ou iniciar o jogo), cujo resultado é exibido na hora e **não** entra no veredito do scan.
- [x] Implementar a view sobre `scanners::run_game_scan` + `hydra::read_library` + `game_deps::monitor_network`.
- [x] Commit "feat: frente Jogos (cards, scan, achados, relatório, VT)" — incluído em `1fdd045`.

### Task 10: Central de Atualizações (`core/updates.rs` + views) e Configurações

**Files:** `src/core/updates.rs` (core pronto), `src/ui/updates_view.rs` e `src/ui/settings_view.rs` (já implementadas no working tree, ainda sem commit)

**Interfaces (Produces):**
- `struct UpdateItem { id: String, nome: String, instalado: String, disponivel: String, status: String, detalhe: String, url: String, verificado_em: String }` + `is_problem()/badge()/color()`; `struct UpdatesReport { checked_at: String, items: Vec<UpdateItem>, changed: Vec<String> }` + `available_count()`.
- `parse_version(s) -> Option<Vec<u64>>`, `compare_versions(a, b) -> Option<Ordering>`, `parse_github_release(v)`, `github_latest(agent, base, repo)`.
- Checkers (todos em paralelo via `std::thread::scope`): Tron (`bmrf/tron`), Hydra (`hydralauncher/hydra`), Defender (`Get-MpComputerStatus`, assinatura >3 dias = desatualizado), Windows (`evaluate_windows_build(build, ubr, today)` sobre tabela de builds: 19045 EOL 2025-10-14/ESU 2026-10-13, 19041–19044, 22000/22621/22631/26100/26200), VirusTotal (`GET /users/current` → 200/401/429), Rust (`endoflife.date/api/rust.json`), PowerShell (GitHub `PowerShell/PowerShell`), PC Sentinel (`slydtaz/pc-sentinel`).
- `struct UpdateSources { github_api: String, vt_api: String, rust_eol: String }` (injetável para testes), `check_all(cfg)`, `check_all_with_sources(cfg, src)`, `load_last(path)`, `save_report(report, path)`, `changed_since(prev, curr)`, `finalize_report(report, last_path)`, `markdown_report(report)`.

**Steps:**
- [x] Core da Central pronto (8 checkers em paralelo, diff, persistência em `data/updates_last.json`, markdown) + 10 testes inline. Ajustes de review: **prazo total de 45 s** (checker sem resposta vira item `erro` "tempo esgotado"); HTTP **404** vira `informativo` (não "OK"); `check_vt` mostra só "chave configurada (protegida por DPAPI)" (sem `mask_secret` no relatório); `date_prefix` por caracteres (sem fatiar bytes); `rustc` resolvido em `%USERPROFILE%\.cargo\bin\rustc.exe` (sem PATH); `save_report` atômico; `get_json` limita a leitura a 4 MB.
- [x] View de Atualizações: botão grande "Verificar todas as atualizações" → lista com badges, banner "N mudanças desde a última verificação", "Copiar relatório para a IA" (clipboard) e "Abrir pasta de relatórios"; tabela instalado vs disponível + link; último horário de verificação.
- [x] View de Configurações: chave VT (campo mascarado + botão Testar), caminho do Tron, pastas extras de jogos, orçamentos VT, toggles de upload, `auto_elevate`.
- [x] Commit "feat: Central de Atualizações + Configurações" — incluído em `1fdd045`.

### Task 8b: Verificação de dependências/ativação/rede dos jogos (`core/game_deps.rs`)

**Files:** `src/core/game_deps.rs`

**Interfaces (Produces):**
- `struct PeInfo { machine: u16, imports: Vec<String> }`; `parse_pe_imports(bytes) -> Result<PeInfo,String>`; `parse_pe_file(path)`; `is_system_dll(name) -> bool` (stems/prefixos de sistema).
- `struct DllImport { name: String, kind: String ('sistema'|'local'|'ausente'), found_path: Option<String> }`; `struct ExeDeps { path: String, rel_path: String, arch: String, imports: Vec<DllImport>, error: Option<String> }`; `struct ImportsSummary { executables: usize, imports_total: usize, system: usize, local: usize, absent: usize }`; `struct Indicators { urls: Vec<String>, ips: Vec<String> }`; `struct DependencyReport { generated_at: String, scanned_pe: usize, parse_errors: usize, imports_summary: ImportsSummary, executables: Vec<ExeDeps>, script_files_scanned: usize, installers: Vec<String>, activators: Vec<String>, indicators: Indicators, findings: Vec<Finding>, notes: Vec<String> }`.
- `dependency_findings_for(rel_exe, exe_path, imports) -> Vec<Finding>` (ausente → média; DLL local com nome de sistema → baixa); `analyze_dependencies(root, signatures, task, progress) -> Result<DependencyReport,String>` (imports PE, instaladores, ativadores, strings, URLs/IPs).
- `struct RuleHit { rule: &'static str, category: &'static str, severity: Severity, title: &'static str, detail: String }`; `detect_behavior_rules(text) -> Vec<RuleHit>` (download/execução remota, persistência, evasão/defesa, coleta/exfiltração — regras puras, testeáveis).
- `decode_text(bytes)` (UTF-8/UTF-16LE/BOM), `extract_binary_strings(bytes)`, `extract_urls(text)`, `is_valid_ipv4`, `extract_ips(text)`, `first_raw_ip_url`.
- Rede: `struct NetworkEvent { pid: u32, process: String, remote_ip: String, remote_port: u16, protocol: String, state: String, hostname: Option<String>, first_seen: String, last_seen: String, suspicious: bool, reasons: Vec<String> }`; `struct NetworkReport { target_path: String, mode: String, started_at: String, duration_secs: u64, events: Vec<NetworkEvent>, suspicious_count: usize, notes: Vec<String> }`; `COMMON_PORTS`, `is_common_port`, `is_public_ip`, `parse_network_snapshot(snapshot, game_root, reverse)`, `network_snapshot()` (PowerShell `Get-CimInstance Win32_Process` + `Get-NetTCPConnection`), `reverse_dns_batch(ips)`, `enum NetworkMode {Attach, Launch(PathBuf)}`, `parse_mode(s) -> NetworkMode` (`"attach"` = padrão; `"launch:<caminho do exe>"`/`"launch=<caminho>"` → `NetworkMode::Launch`), `monitor_network(game_dir, mode, seconds, task, progress)`, `network_findings(report)`.

**Steps:**
- [x] Parser PE em Rust puro + classificação sistema/local/ausente + regras de download/persistência/evasão/exfiltração + extração de URLs/IPs + detecção de `.lnk`/instaladores/ativadores.
- [x] Monitor de rede (snapshot a cada 2 s, árvore de processos do jogo, portas comuns, IP sem PTR, processo filho inesperado) + DNS reverso em lote + `network_findings` (achados separados do scan).
- [x] Modos de monitoramento: `parse_mode("attach")` (padrão) e `parse_mode("launch:<caminho do exe>")` → `NetworkMode::Launch` (também aceita `launch=`). **Limitação real:** no modo `Launch` o jogo iniciado **não** é encerrado ao fim do monitoramento (fica registrado no `notes` do relatório).
- [x] Ajustes de review: truncagem de texto > 2 MB respeitando a fronteira UTF-8 (sem panic); `path_is_under_root` normaliza `\\?\` e `\\?\UNC\` (o monitor enxerga processos com root canonicalizado); **ausência de PTR não marca mais a conexão como suspeita** (só preenche `hostname` quando há PTR); `system32_has` (com cache) classifica como "de sistema" a DLL presente em `System32`/`SysWOW64`.
- [x] 9 testes inline (PE sintético, imports ausentes, regra de downloader/evasão, URLs/IPs, classificação de evento de rede, `parse_mode`, caminho verbatim/maiúsculas-minúsculas, root canônico vs CIM).
- [x] Ligar o painel "Dependências e comportamento" + o card "Monitorar rede do jogo" na view de Jogos (Task 9) — o resultado da rede **não** entra no veredito do scan.
- [x] Commit "feat: verificação de dependências, ativação e rede dos jogos" — incluído em `1fdd045`.

### Task 11: Acabamento, launcher, atalho, README, revisão final

**Files:** `README.md`, `LICENSE`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `SECURITY.md`, `scripts/install-shortcut.ps1`, `.github/`, atalho na Área de Trabalho

- [x] `README.md` pt-BR (o que é, como compilar (`cargo build --release`) e rodar, o que cada frente faz, limites honestos, como configurar a chave do VT, o que o botão de updates faz) + `LICENSE` (MIT) + `CONTRIBUTING.md` + `CODE_OF_CONDUCT.md` + `SECURITY.md` (todos no working tree, sem commit).
- [x] Script de atalho `scripts/install-shortcut.ps1` (cria "PC Sentinel.lnk" na Área de Trabalho apontando para `target\release\pc-sentinel.exe`, ícone do próprio executável); a criação efetiva do atalho na máquina fica a cargo de quem rodar o script.
- [x] `cargo fmt` aplicado no código e **110 testes unitários verdes** (`cargo test --lib`).
- [ ] `cargo clippy` sem avisos novos (o CI roda `cargo clippy --all-targets` **sem** `-D warnings`, porque o código ainda produz avisos de estilo como `too_many_arguments`).
- [ ] Smoke real (somente leitura): abrir a UI, detectar Tron (12.0.8, opções), Hydra (jogos instalados), status do Defender, rodar `updates::check_all` com rede (ou validar offline).
- [ ] Revisão final por subagente `review` (bugs, regressões, riscos de segurança, critérios não atendidos no design) → corrigir achados → re-rodar testes.
- [x] Commit final "feat: UI egui completa, correções do core e arquivos open source" (`1fdd045`).

### Task 12: Publicar no GitHub como open source (pedido do usuário em 2026-12-17)

**Files:** `LICENSE` (MIT), `README.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `SECURITY.md`, `.github/ISSUE_TEMPLATE/{bug_report.yml,feature_request.yml,config.yml}`, `.github/PULL_REQUEST_TEMPLATE.md`, `.github/dependabot.yml`, `.github/workflows/ci.yml`

- [x] Arquivos de comunidade (`README.md`, `LICENSE`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `SECURITY.md`) + **CI em Rust** (`.github/workflows/ci.yml`: `windows-latest`, toolchain stable via `dtolnay/rust-toolchain@stable`, cache `Swatinem/rust-cache`, `cargo fmt --all -- --check`, `cargo clippy --all-targets` **sem `-D warnings`**, `cargo test --lib`, `cargo build --release`; **sem fixar toolchain** para o CI não herdar o override GNU local) + Dependabot (`github-actions` + `cargo`, semanal) + templates de issue e de PR. Tudo no working tree, sem commit.
- [ ] Varredura anti-segredo (`git grep -nEi "github_pat_|apikey|vt_api_key|ghp_|ghs_|BEGIN (RSA|OPENSSH|PRIVATE)" -- . ':!docs'`; conferir que `data/` e `target/` não estão versionados; `git status --ignored`).
- [ ] `gh repo create slydtaz/pc-sentinel --public --description "..." --source=. --remote=origin --push`; `gh repo edit --add-topic ... --enable-issues`; criar labels; conferir `gh api repos/slydtaz/pc-sentinel` (has_issues, visibility public), `gh run list` (CI verde), `gh api repos/slydtaz/pc-sentinel/contents/.github/dependabot.yml`. **Pendente:** o repositório ainda não existe no GitHub (`gh repo view slydtaz/pc-sentinel` → "Could not resolve to a Repository").
- [ ] Commit/registro final no ledger com URL do repo e status do CI.
