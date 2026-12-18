# PC Sentinel — Plano de Implementação

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans (native, escolhido pelo agente) para executar tarefa por tarefa. Passos com checkbox (`- [ ]`).

**Goal:** App desktop Windows (pt-BR) com controle do TronScript, ferramentas do Windows, booster real reversível, verificação de jogos do Hydra com VirusTotal/Defender e central de atualizações.

**Architecture:** Python 3.13 + Tkinter (stdlib apenas) como cockpit; PowerShell 7/5.1 e ferramentas nativas/Tron como motor; tarefas em thread com log ao vivo; toda alteração de sistema gera recibo em `data/backups/` para reversão.

**Tech Stack:** Python 3.13 (tkinter, sqlite3, ctypes, urllib, unittest), PowerShell 7.7, MpCmdRun, TronScript 12.0.8 local, LevelDB snapshot do Hydra, GitHub API, VirusTotal API v3.

**Spec:** `docs/superpowers/specs/2026-12-17-pc-sentinel-design.md`

## Global Constraints

- pt-BR em toda a UI, mensagens e relatórios (código/identificadores em inglês ou português consistente).
- Zero dependências pip; só stdlib do Python + PowerShell + binários do Windows/Tron já instalados.
- Nunca apagar fora de whitelist de caminhos temp/cache; nunca alterar o sistema sem recibo (`safety.py`) prévio.
- API key do VT protegida com DPAPI e nunca logada/impressa; chave mascarada na UI.
- App roda não-elevado em modo leitura; ações admin exigem auto-elevação UAC.
- Nenhum tweak real é aplicado na máquina durante testes; testes usam `HKCU\Software\PCSentinelTest` e mocks.
- Scan de pasta/jogo do Defender usa `-DisableRemediation` por default.
- VT: fila = PEs + extensões de risco (depois opcional "todos"); orçamento global 450 req/dia; teto 250/scan; cache SQLite; pausa "pendente por cota"; rate limit 4/min.
- Toda comparação de versão usa parser semver simplificado (tupla de inteiros); nunca hardcodar build 19045.
- Testes: `python -m unittest discover tests -v` na raiz `C:\Users\MARY\PC-Sentinel`.

## Review Focus

- Caminho com espaço/acento (ex.: `C:\Users\MARY\Downloads\hydra games\...`): subprocessos e PowerShell devem receber os argumentos citados corretamente — nenhum comando montado por concatenação sem escape; teste com caminho contendo espaço.
- Hydra aberto com LevelDB em uso: a leitura deve funcionar via snapshot copiado, sem travar nem corromper; DB vazio/ausente → "Hydra não encontrado", sem crash.
- Tron com versão futura/arquivo diferente: parser degrada para "não mapeado" e nunca inventa switch; `tron.bat` ausente → frente mostra "não encontrado".
- Rede fora do ar / VT 401 / 429 / GitHub 403: cada integração termina com status `erro`/`sem_conexao` legível e não derruba a UI nem os outros checkers.
- Segundo clique acidental em ação destrutiva (limpar, executar Tron, remover ameaça): botão desabilita enquanto a task roda; recibo não é duplicado; nada roda duas vezes.

---

### Task 1: Base do projeto + core (paths, log, proc, ps, config, tasks, safety)

**Files:** `sentinel.py`, `Sentinel.bat`, `app/__init__.py`, `app/core/{__init__,paths,log,proc,ps,config,tasks,safety}.py`, `tests/test_core.py`, `.gitignore`

**Interfaces (Produces):**
- `paths.py`: `APP_ROOT: Path`, `DATA_DIR`, `CACHE_DIR`, `BACKUPS_DIR`, `REPORTS_DIR`, `LOGS_DIR`, `SCRIPTS_DIR`, `ensure_dirs()`; `app_version() -> str`.
- `log.py`: `setup_logging() -> logging.Logger`, `redact(text: str) -> str` (remove chaves `apikey=`/64-hex VT).
- `proc.py`: `is_admin() -> bool`, `elevate() -> bool`, `run(cmd: list[str], cwd=None, env=None, timeout=None, on_line=None, cancel_event=None) -> ProcResult(returncode, stdout, stderr, canceled)`, `run_ps(script: str, params: dict|None=None, timeout=120) -> tuple[bool, str]`, `run_ps_json(script: str, params=None, timeout=120) -> object`, `kill_tree(pid)`.
- `config.py`: `Config` dataclass-like com `load() -> Config`, `save(cfg)`, `get(k, default)`, `set_many(d)`, `set_secret('vt_api_key', value)` / `get_secret('vt_api_key') -> str` via DPAPI (`CryptProtectData`/`CryptUnprotectData` ctypes, fallback base64 com aviso), defaults: `tron_path=None, hydra_games_dirs=[], vt_daily_budget=450, vt_scan_cap=250, vt_allow_upload=False, vt_include_all_files=False, auto_remediate_games=False, first_run=True`.
- `tasks.py`: `Task(name, fn, on_log, on_done)` com `start()`, `cancel()`, `is_running`, `log(line)`, usa thread daemon; `fn(task)` recebe `Task` com `.cancelled` (Event) e `.log(msg)`.
- `safety.py`: `journal_begin(tweak_id, title) -> str` (retorna receipt_id, cria `data/backups/<ts>-<id>/journal.json`), `journal_record(receipt_id, action: dict)`, `journal_finish(receipt_id, status='applied')`, `export_reg(receipt_id, key_path, name) -> Path`, `list_receipts() -> list[dict]`, `revert(receipt_id) -> tuple[bool, str]` (desfaz: `reg_restore` via `reg import`, `reg_set`/`reg_delete`, `service_start` via `sc config`, `file_backup` restore), `revert_all() -> list[tuple[str, bool, str]]`.

**Steps:**
- [ ] `git init` em `C:\Users\MARY\PC-Sentinel`; `.gitignore` com `data/`, `__pycache__/`, `*.pyc`, `tests/_tmp/`.
- [ ] `sentinel.py`: se `not is_admin()` e não `--no-elevate`: `elevate()` (ShellExecuteW runas pythonw com `--elevated`) e sai; senao inicia UI.
- [ ] Testes em `tests/test_core.py`: `test_dpapi_roundtrip` (skip se DPAPI falhar no runner), `test_redact_hides_vt_key`, `test_run_ps_json_roundtrip` (roda pwsh `@{a=1}` → dict), `test_spaces_in_path_param` (roda pwsh com param path contendo espaço/acento e confere retorno exato), `test_safety_reg_set_and_revert` (seta `HKCU\Software\PCSentinelTest\T1` valor `X=1`, reverte e confere ausência; limpa chave), `test_safety_reg_delete_and_revert`, `test_task_cancel_runs_callback`.
- [ ] Rodar testes e confirmar PASS; commit "feat: core do PC Sentinel (proc, config, safety, tasks)".

### Task 2: Motor do Tron (`core/tron.py`)

**Files:** `app/core/tron.py`, `tests/test_tron.py`, `tests/fixtures/tron_settings_fixture.bat` (cópia reduzida/sintética), `tests/fixtures/tron_fixture.bat`

**Interfaces (Produces):**
- `@dataclass TronOption: var, switch, default, desc, stage, kind ('skip'|'flag'), is_skip`
- `@dataclass TronInfo: root: Path, bat: Path, version, date, script_version, settings_path, log_path, options: list[TronOption], stage_tools: dict[str, list[str]], unmapped: list[str]`
- `discover(cfg) -> TronInfo | None` (config → `Downloads\tron cleaner\tron` → `Downloads\Tron*`, `%USERPROFILE%`, `C:\Tools`; valida `tron.bat`)
- `parse_tron(root: Path) -> TronInfo` — lê `resources/functions/initialize_environment.bat` (`TRON_VERSION`,`TRON_DATE`), `tron.bat` (bloco `:parse_cmdline_args`, help), `tron_settings.bat` (descrições `:: VAR (-sw) = ...`, defaults `set VAR=...`, `LOGPATH`/`LOGFILE`), mapeia uso dos `SKIP_*` nas stages → `stage`.
- `build_args(info, selected: dict[str, bool]) -> list[str]` — para cada `TronOption.kind=='skip'`: `True` → inclui switch; para flags: inclui switch quando `True` (ex.: `-a`, `-np`, `-e`).
- `apply_settings_overlay(info, overrides: dict[str,str]) -> Path` (backup `.bak-<ts>` + substitui `set VAR=...`; retorna backup), `restore_settings(backup: Path)`; `last_backup(info) -> Path | None`.
- `preview_plan(info, selected) -> list[PlanItem(text, skipped, stage, reason)]`
- `start_run(info, args: list[str], profile_name: str) -> RunHandle(pid, log_path, started_at)` — `cmd /c start "Tron" /D <root> cmd /k tron.bat <args>` via `subprocess.Popen` (console novo), registra `data/tron_runs.json`; `tail_log(info, stop_event, on_line)`; `is_running(pid) -> bool`; `presets() -> dict[str, dict[str, bool]]` (padrão, só_antivirus, só_limpeza, personalizado); `profiles_load/save`.
- Regra de degrade: `SKIP_*` sem switch no `tron.bat` → `unmapped` e não entra em `build_args`.

**Tests:** `test_parse_real_tron_files` (somente leitura no Tron real: versão `12.0.8`, `>=20` opções, `-sdb`↔`SKIP_DEBLOAT`, `-sk`↔`SKIP_KASPERSKY_SCAN`, stage de `SKIP_DEFRAG`=`stage_6_optimize`, `SKIP_DEBLOAT` presente, log_path `C:\logs\tron\tron.log`), `test_parse_fixture_with_unknown_var_is_unmapped`, `test_build_args_skip_selected`, `test_overlay_and_restore_roundtrip` (em tmpdir), `test_preview_plan_marks_skipped`, `test_no_tron_returns_none` (tmp dir vazio).
- [ ] commit "feat: motor do Tron (parser, plano, overlay, execução)".

### Task 3: Shell da UI (tema, widgets, runner de tarefas)

**Files:** `app/theme.py`, `app/widgets.py`, `app/ui.py`, `tests/test_ui_smoke.py`

**Interfaces (Produces):**
- `theme.py`: `PALETTE` dict, `apply_theme(root)`, `FONT_MONO`, `FONT_UI`, `color(tag)`.
- `widgets.py`: `Card(parent, title, subtitle=None)`, `Badge(parent, text, kind='info')`, `PrimaryButton/SecondaryButton/DangerButton`, `LogPanel(parent)` com `append(line, tag=None)`, `clear()`, `set_busy(bool)`; `PathPicker(parent, initial='', on_pick=None)`; `StatusRow(parent, label, value_var)`; `confirm(parent, title, message) -> bool`; `text_dialog(parent, title, text)`.
- `ui.py`: `class SentinelApp(tk.Tk)` com sidebar (Tron, Windows, Booster, Jogos, Atualizações, Configurações), footer "Admin/Sem admin" + versão; cada view é `ttk.Frame` com `refresh()`; `app.run_task(name, fn)` delega ao `Task` com callbacks thread-safe via `after`.
- Views: placeholders importáveis em `app/views/<nome>_view.py` com classe `XxxView(ttk.Frame, refresh())`.

**Tests:** `test_ui_smoke`: cria `SentinelApp` com `withdraw()`, chama `refresh()` em todas as views, `update_idletasks()`, `destroy()` — sem exceção; `test_all_modules_import`.
- [ ] commit "feat: shell da UI (tema escuro, widgets, navegação)".

### Task 4: View do Tron

**Files:** `app/views/tron_view.py`

**Comportamento:** mostra status (Tron encontrado/versão/log/pasta; botão "Procurar" e campo de caminho), toggles agrupados por etapa para as opções (skip = "Pular ...", flags = "Ativar ..."), combobox de perfis + "Salvar perfil", botão "Ver plano" (lista o que roda/pula), botão "Restaurar settings do Tron" (se houver backup), botão "Executar Tron" com diálogo de confirmação que exige marcar "Entendi que o Tron altera o sistema e pode reiniciar" + lista de etapas puladas; durante execução: log ao vivo (tail do `tron.log`) e botão "Abrir console"; histórico das últimas execuções; desabilita Executar enquanto roda.
- [ ] commit "feat: frente Tron (controle de switches, perfis, plano, execução)".

### Task 5: Ferramentas do Windows (`core/windows_tools.py` + `app/views/windows_view.py`)

**Files:** `app/core/windows_tools.py`, `app/views/windows_view.py`, `tests/test_windows_tools.py`

**Interfaces (Produces):**
- `TEMP_CATEGORIES: list[TempCategory]` (`id, label, paths, glob_patterns, recurse`): `user_temp` (`%TEMP%`), `windows_temp` (`C:\Windows\Temp`), `prefetch`, `thumbcache` (`%LOCALAPPDATA%\Microsoft\Windows\Explorer\thumbcache_*.db`), `wu_cache` (`C:\Windows\SoftwareDistribution\Download`), `inet_cache`, `crash_dumps`, `recycle_bin` (flag `Clear-RecycleBin`, tamanho via shell COM ou `SHQueryRecycleBinW`), `dx_cache` (`%LOCALAPPDATA%\D3DSCache`).
- `scan_temp() -> list[TempScan(category_id, label, bytes, files, needs_admin)]`; `clean_temp(category_ids, dry_run=False) -> CleanResult(freed_bytes, deleted, failed, details)` — só caminhos das categorias; pula arquivos em uso/lock (erro por item, não aborta).
- `analyze_disk(path: str, top=25) -> DiskReport(total_bytes, top_dirs: list[(path, bytes)], top_files: list[(path, bytes)], error)` — PowerShell `Get-ChildItem -Recurse -File` agrupado em memória.
- `defender_status() -> dict` (`AntivirusEnabled, RealTimeProtectionEnabled, SignatureVersion, SignatureAgeDays, EngineVersion, TamperProtected, AMRunningMode`); `defender_threats() -> list[dict]` (`ThreatID, ThreatName, SeverityID, Resources, InitialDetectionTime, ActionSuccess, IsActive`); `defender_update_signatures(task) -> bool`; `defender_scan(kind: 'Quick'|'Full'|'Custom', path=None, disable_remediation=False, task=None) -> ScanOutcome(exit_code, output_tail, detections: list[dict])` usando `MpCmdRun.exe` (localizar em `C:\ProgramData\Microsoft\Windows Defender\Platform\*\MpCmdRun.exe` mais recente ou `C:\Program Files\Windows Defender\MpCmdRun.exe`); `defender_remove_threat(ids: list[int]) -> tuple[bool,str]` (`Remove-MpThreat -ThreatID`).
- `create_restore_point(desc) -> tuple[bool,str]`; `dism_component_cleanup(task)`; `sfc_scan(task)`; `chkdsk_readonly(drive)`; `optimize_volume(drive, task)`; `dns_flush()`; `dns_benchmark() -> list[DnsProbe(server, ms, ok)]` (ping ICMP + query .NET? implementar com `Resolve-DnsName`? usar `System.Net.Dns` não escolhe servidor → usar ping para latência + `Measure-Command { Resolve-DnsName -Server <ip> ... }`); `net_config() -> dict`; `reset_winsock()`.
- View: cards "Limpeza de arquivos temporários" (tabela com categoria/mb/arquivos, botão Analisar, botão Limpar selecionadas), "Analisador de disco" (PathPicker, botão Analisar, top pastas/arquivos), "Microsoft Defender" (status, botões atualizar/scan rápido/completo/pasta escolhida com checkbox "só detectar" default ON para pasta, lista de ameaças com seleção e botão "Remover selecionadas" com confirmação), "Reparo e sistema" (ponto de restauração, DISM cleanup, SFC, chkdsk leitura, otimizar), "Rede" (flush DNS, benchmark, config).

**Tests:** `test_scan_temp_only_reports_categories` (mock dirs via env override `SENTINEL_TEST_TEMP_ROOT`? prefer: `scan_temp(extra_categories=None)` testado com categoria custom em `tests/_tmp` via `scan_paths(...)` helper), `test_clean_temp_deletes_only_listed_paths` (cria 2 arquivos: um na categoria, um "pessoal" fora — só o da categoria some), `test_clean_temp_skips_locked_file`, `test_defender_status_live_readonly` (retorna dict com AntivirusEnabled bool), `test_dns_benchmark_parses`.
- [ ] commit "feat: frente Windows (limpeza, disco, Defender, reparo, rede)".

### Task 6: Booster (`core/booster.py` + `app/views/booster_view.py`)

**Files:** `app/core/booster.py`, `app/views/booster_view.py`, `tests/test_booster.py`

**Interfaces (Produces):**
- `@dataclass Tweak: id, category, title, desc, risk ('baixo'|'medio'|'alto'), needs_admin, needs_reboot, fn_detect, fn_apply, fn_revert`
- `CATALOG: list[Tweak]` (~30), `detect(tweak) -> dict` (estado ao vivo), `apply(tweak, safety, test_mode=False) -> tuple[bool,str]`, `revert(tweak, receipt_id) -> tuple[bool,str]`, `health() -> dict` (ram_total/used, disk free, startup_count, defender_on, pending_reboot, uptime).
- `safety` injetado: funções recebem `Journal` (Task 1) para registrar ações (registry set/delete com export prévio, service config, schtasks, appx).
- Categorias/itens: limpeza real (delega categorias temp), inicialização (listar/alternar via `StartupApproved`, HKLM/HKCU Run), serviços (DiagTrack, SysMain, WSearch, dmwappushservice, MapsBroker, Fax, RemoteRegistry, RetailDemo), telemetria (DiagTrack, AllowTelemetry→0, tarefas CEIP/AEL, AdvertisingID, Feedback), energia/jogos (plano alto desempenho/ultimate, PowerThrottlingOff, AutoGameModeEnabled, HwSchMode, Xbox Game Bar opcional), rede (flush DNS, benchmark DNS, definir DNS do adaptador com revert), debloat UWP (lista selecionável via `Get-AppxPackage`), sistema (CompactOS, higiene de hibernação, menu delay).
- Tests (sem tocar no sistema real): `test_catalog_has_no_duplicate_ids`, `test_every_tweak_has_detect_and_revert`, `test_registry_tweak_apply_revert_in_test_hive` (usa tweak de teste registrado com id `_test_hive` sob `HKCU\Software\PCSentinelTest` e `Journal` real), `test_health_returns_keys_live_readonly`.
- View: painel "Saúde do PC" + seções por categoria com itens (título, descrição, estado atual, badge de risco, botão Aplicar/Reverter), "Reverter tudo" no topo (com confirmação); aplicação sempre via confirmação; nada aplicado automaticamente.
- [ ] commit "feat: booster real com catálogo, detecção ao vivo e reversão".

### Task 7: Hydra (`core/hidra.py` + `app/views/games_view.py` esqueleto)

**Files:** `app/core/hidra.py`, `tests/test_hidra.py`, `tests/fixtures/hydra_snapshot_fixture.bin` (sintético: bytes com JSONs fragmentados como no real)

**Interfaces (Produces):**
- `@dataclass HydraInstall: root: Path, exe: Path, version: str, user_data: Path, db_dir: Path, default_games_dir: Path`
- `detect() -> HydraInstall | None`
- `@dataclass HydraGame: key: str (shop-objectId ou folder), shop, object_id, title, folder_name, download_path, executable_path, installed: bool, install_dir: Path|None, size_bytes: int, exe_candidates: list[Path], icon: Path|None`
- `read_library(hydra, cfg) -> list[HydraGame]`: copia `hydra-db\*` para `data/cache/hydra-snapshot/` (copy com retry; se falhar parte, continua), lê bytes `latin-1`, regex `"folderName":"((?:[^"\\]|\\.)+)"` com janela ±1.5KB para achar `downloadPath`, `title` (via `Assets`/outros blobs), `objectId`/`shop`; fallback: walk em `default_games_dir` + `cfg.hydra_games_dirs` (1 pasta = 1 jogo, título = nome da pasta); cruza com disco (installed = pasta existe), tamanho via walk, exe candidates (exes na raiz da pasta do jogo primeiro, depois subpastas, ignorando `*unins*`, `*redist*`, `*vcredist*`, `*dxsetup*`), ícone de `Assets\steam-<id>\icon.ico`.
- `game_size(path) -> int`, `open_folder(path)`.
- Tests: `test_parse_fixture_fragmented_json` (acha 3 jogos com folderName e downloadPath mesmo com bytes binários entre campos), `test_real_hydra_detect_and_library_readonly` (não falha se ausente; se presente: `installed` ≥ 1, títulos contêm "ULTRAKILL" e "Undertale"), `test_empty_db_returns_empty_list`, `test_missing_games_dir_marks_not_installed`.
- [ ] commit "feat: integração Hydra (biblioteca, jogos instalados, tamanhos)".

### Task 8: Scanners (`core/scanners.py`, `core/virustotal.py`) + testes

**Files:** `app/core/scanners.py`, `app/core/virustotal.py`, `tests/test_scanners.py`, `tests/test_virustotal.py`

**Interfaces (Produces):**
- `scanners.py`: `@dataclass FileInfo(path, size, sha256, ext, is_pe, signed: bool|None, hidden: bool, risk_tier)`; `RISK_EXTS`, `PE_EXTS`; `inventory(root: Path, task, on_progress) -> list[FileInfo]` (hash streaming com cancelamento); `heuristics(files, root) -> list[Finding(severity 'info'|'baixo'|'medio'|'alto', kind, path, detail, evidence)]` (dupla extensão, PE com extensão não-PE, lnk suspeito, executável oculto, não assinado em pasta de dados, nome crack/trainer → info); `is_likely_crack_fp(path) -> bool` (nomes: steam_api, steam_api64, steamclient, coldclient, goldberg, codex, rune, tenoke, empress, rld!, flt, plazza, elamigos, onlinefix); `defender_findings(root) -> list[Finding]` (roda `defender_scan('Custom', root, disable_remediation=True)` e lê detecções novas do histórico); `run_scan(root, opts, task, on_progress) -> ScanResult(id, root, started, finished, verdict, counts, files_total, files_risk, findings, vt_items, report_paths)`; `verdict(findings, vt_items) -> str` ('Ameaça'|'Suspeito'|'Limpo'|'Inconclusivo'); `save_scan(result) -> int` e `load_scans()/load_findings(scan_id)` em `scans.db` (tabelas `scans`, `findings`, `vt_cache(sha256, status, malicious, suspicious, undetected, harmless, engines, raw_json, fetched_at)`, `accepted(sha256, note, accepted_at)`, `game_scans(game_key, scan_id)`); `write_report(result) -> tuple[Path, Path]` (JSON + MD em `data/reports/`); `accept_hash(sha256, note)` / `is_accepted(sha256)`.
- `virustotal.py`: `class RateLimiter(rpm=4, daily_budget=450)`: `can_consume()`, `consume()`, `remaining_today()`, `sleep_if_needed(task)`; persistência do contador diário em `data/vt_usage.json`; `VTClient(api_key, limiter, db)`: `lookup_hash(sha256) -> VTResult | None` (cache 7d / unknown 24h; 401→`VTAuthError`; 429→backoff/`VTRateLimited`), `upload_file(path, sha256) -> VTResult|None` (só ≤32MB e permitido), `verify_key() -> ('ok'|'invalida'|'sem_chave'|'rede', detail)`; `scan_hashes(items: list[FileInfo], task, on_progress, allow_upload=False) -> VTQueueReport(checked, cached, unknown, pending_quota, uploaded, errors)` — para ao estourar teto do scan orçamento diário com `pending_quota` > 0.
- Tests: `test_inventory_hashes_and_tiers` (arquivos temp sintéticos), `test_heuristics_double_ext_and_lnk`, `test_crack_fp_detected`, `test_verdict_matrix` (ameaça/suspeito/limpo/inconclusivo), `test_rate_limiter_4_per_min_and_daily_budget` (relógio injetável), `test_vt_cache_hit_no_quota`, `test_vt_429_backoff_and_auth_error` (HTTP mock), `test_scan_pauses_on_quota` (budget=1 → pending_quota>0), `test_report_files_written`, `test_db_roundtrip_and_accepted_hash`, `test_crack_verdict_downgrade`.
- [ ] commit "feat: scanners (inventário, heurísticas, Defender, VirusTotal com orçamento)".

### Task 9: View de Jogos completa

**Files:** `app/views/games_view.py`

**Comportamento:** topo: status do Hydra (versão, pasta, nº jogos instalados) + botão "Atualizar lista" + campo "Adicionar pasta de jogos". Grid/lista de cards por jogo: ícone, título, tamanho, pasta, executáveis, último veredito (badge colorido) e botões "Escanear", "Ver achados", "Abrir pasta". No scan: opções (checkbox "Rodar Microsoft Defender (sem quarentenar)" ON, "Consultar VirusTotal (fila de risco)" ON, "Incluir todos os arquivos no VT" OFF, "Permitir upload de desconhecidos ≤32MB" OFF, orçamento mostrado), log ao vivo com progresso (`fase — x/y`), ao final: resumo (veredito, contagem por severidade, top achados, itens VT suspeitos), botões "Abrir relatório", "Aceitar como FP de crack" por item, e "Escanear com remediar" (fora do padrão, com confirmação). Se não houver chave VT: aviso com link para configurar em Configurações.
- [ ] commit "feat: frente Jogos (cards, scan, achados, relatório, VT)".

### Task 10: Central de Atualizações (`core/updates.py` + `app/views/updates_view.py`) e Configurações

**Files:** `app/core/updates.py`, `app/views/updates_view.py`, `app/views/settings_view.py`, `tests/test_updates.py`

**Interfaces (Produces):**
- `@dataclass UpdateItem: id, name, installed, available, status ('ok'|'atualizacao_disponivel'|'desatualizado'|'nao_configurado'|'sem_conexao'|'erro'), detail, url, checked_at`
- `Check` protocol: `id, name, run(ctx) -> UpdateItem`; CHECKERS: `TronCheck` (local version/data vs `https://api.github.com/repos/bmrf/tron/releases/latest` tag_name + published_at), `HydraCheck` (local FileVersion vs `hydralauncher/hydra`), `DefenderCheck` (`Get-MpComputerStatus`: engine/assinatura/idade >3 dias = desatualizado), `WindowsCheck` (build → tabela EOL embutida; 19045 sem ESU até 13/10/2026 → alerta), `VirusTotalCheck` (`verify_key()`), `PythonCheck` (3.13.x local vs `https://endoflife.date/api/python.json` última versão de branch 3), `PowerShellCheck` (local vs GitHub `PowerShell/PowerShell`), `AppCheck` (app_version vs última tag conhecida? => só mostra versão instalada; sem fonte).
- `parse_version(s: str) -> tuple[int, ...]` (tolera `v`, sufixos, 1-4 partes); `compare(local, remote) -> int`; `run_all(task, on_progress) -> list[UpdateItem]` com timeout 15s por checker e tratamento de `URLError`/`HTTPError`/`TimeoutError` → status `sem_conexao`/`erro`; `save_last(items)`, `load_last()`, `changed_since(items, prev) -> list[UpdateItem]`; `markdown_report(items) -> str`.
- View: botão grande "Verificar todas as atualizações" → lista com badges, banner "N mudanças desde a última verificação", botão "Copiar relatório para a IA" (clipboard) e "Abrir pasta de relatórios"; tabela com instalado vs disponível + link; último horário de verificação. Configurações: chave VT (campo mascarado + botão Testar), caminho do Tron, pastas extras de jogos, orçamentos VT, toggles de upload.
- Tests: `test_parse_version_variants`, `test_compare`, `test_changed_since`, `test_markdown_report_contains_status`, `test_check_offline_returns_sem_conexao` (mock urlopen lançando URLError), `test_tron_check_newer_available` (mock resposta GitHub), `test_windows_check_19045_flags_eol`.
- [ ] commit "feat: Central de Atualizações + Configurações".

### Task 8b: Verificação de dependências/ativação/rede dos jogos (`core/game_deps.py`)

**Files:** `app/core/game_deps.py`, `tests/test_game_deps.py`

**Interfaces (Produces):**
- `parse_pe_imports(path: Path) -> list[str]` (nomes de DLL do import directory; lista vazia para não-PE; nunca levanta exceção).
- `@dataclass DepFinding (kind, severity, path, detail, evidence)`; `SYSTEM_DLLS` allowlist; `analyze_dependencies(game_dir: Path, task=None) -> list[DepFinding]` (dlls importadas ausentes/incomuns por exe; assinatura de instaladores/redistribuíveis via PowerShell em lote).
- `analyze_activation(game_dir: Path) -> ActReport(findings, urls, ips)` — scripts/launchers/ativadores: padrões de downloader, persistência, evasão, coleta/exfiltração (regexes em `ACTIVATION_RULES`); `.lnk` targets suspeitos; URLs/IPs extraídos.
- `vt_url_report(url, client) -> tuple[str, dict]` via `GET /api/v3/urls/{b64}` (opcional, consome orçamento).
- `@dataclass NetEvent(ts, pid, process, remote_ip, remote_port, host, suspicious, reason)`; `monitor_game(game_dir: Path|None, exe: Path|None, seconds=120, attach=False, task=None, poll=2.0) -> list[NetEvent]` — usa PowerShell `Get-NetTCPConnection` + `Get-CimInstance Win32_Process` (árvore de PIDs do jogo), classifica portas/host/processos filhos suspeitos; `attach=True` procura processos já rodando com `ExecutablePath` dentro de `game_dir`.
- Tests: `test_parse_pe_imports_nonexistent_and_text_returns_empty`, `test_parse_pe_imports_reads_real_system_exe` (ex.: `C:\Windows\System32\notepad.exe` → contém `kernel32.dll`/`KERNEL32.dll` case-insensitive), `test_analyze_activation_flags_downloader_and_exfil` (fixture .bat/.ps1 com `Invoke-WebRequest`, `Add-MpPreference -ExclusionPath`, webhook discord → achados alto + URL extraída), `test_analyze_activation_clean_folder_no_findings`, `test_lnk_target_suspicious` (cria .lnk binário? usar fixture com header LNK + target `powershell`), `test_missing_dll_flagged_medium` (PE sintético com import de `evil_dep.dll`), `test_net_event_classification` (porta 443 google = ok; porta 4444 IP sem PTR = suspeito; filho `powershell.exe` = suspeito).
- Integração: `scanners.run_scan(opts={'deps': True})` inclui `dep_findings`, `activation_findings`, `urls`, `network` no `ScanResult`/relatório/`scans.db`; UI do jogo ganha "Dependências e comportamento" + "Monitorar rede do jogo".
- [ ] commit "feat: verificação de dependências, ativação e rede dos jogos".

### Task 11: Acabamento, launcher, atalho, README, revisão final

**Files:** `Sentinel.bat`, `README.md`, atalho `Desktop\PC Sentinel.lnk`, testes finais.

- [ ] `Sentinel.bat`: `@echo off` + `start "" pythonw "%~dp0sentinel.py"` (eleva via sentinel.py); `README.md` pt-BR (o que é, como abrir, o que cada frente faz, limites honestos, como configurar VT key, o que o botão de updates faz).
- [ ] Criar atalho na Área de Trabalho apontando para `Sentinel.bat` (ícone padrão do pythonw ou gerar .ico simples).
- [ ] Rodar `python -m compileall app sentinel.py`, `python -m unittest discover tests -v` — tudo verde.
- [ ] Smoke real (somente leitura): rodar script que importa tudo, detecta Tron (12.0.8, opções), Hydra (jogos instalados), Defender status, roda `run_all` de updates com rede (ou valida offline), e imprime resumo; abrir a UI por 2s em modo withdraw.
- [ ] Revisão final por subagente `review` (procura bugs, regressões, riscos de segurança, critérios não atendidos no design) → corrigir achados → re-rodar testes.
- [ ] Commit final "feat: PC Sentinel completo (4 frentes + central de atualizações)".

### Task 12: Publicar no GitHub como open source (pedido do usuário em 2026-12-17)

**Files:** `LICENSE` (MIT), `README.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `SECURITY.md`, `.github/ISSUE_TEMPLATE/{bug_report.yml,feature_request.yml,config.yml}`, `.github/PULL_REQUEST_TEMPLATE.md`, `.github/dependabot.yml`, `.github/workflows/ci.yml`, `requirements-dev.txt`, `pyproject.toml`.

- [ ] Criar arquivos de comunidade + CI (windows-latest, Python 3.13, `compileall` + `unittest`) + Dependabot (`github-actions` + `pip`, semanal).
- [ ] Varredura anti-segredo (`git grep -nEi "github_pat_|apikey|vt_api_key|ghp_" -- . ':!docs'`; conferir que `data/` não está versionado; `git status --ignored`).
- [ ] `gh repo create slydtaz/pc-sentinel --public --description "..." --source=. --remote=origin --push`; `gh repo edit --add-topic ... --enable-issues`; criar labels; conferir `gh api repos/slydtaz/pc-sentinel` (has_issues, visibility public), `gh run list` (CI verde), `gh api repos/slydtaz/pc-sentinel/contents/.github/dependabot.yml`.
- [ ] Commit/registro final no ledger com URL do repo e status do CI.
