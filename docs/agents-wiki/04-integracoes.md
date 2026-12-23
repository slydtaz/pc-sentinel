# 04 — Integrações (Tron, Hydra, Defender, VT, updater, sons)

## TronScript
- Descoberta: `tron::discover(Some(cfg))` considera pasta gerenciada (instalada pelo app), depois detecção automática (se `tron_auto_detect`) ou caminho manual (`tron_path`). Estrutura esperada: `tron.bat` + `resources/functions/initialize_environment.bat` + `resources/functions/tron_settings.bat` (v12/v13).
- Parser dinâmico: extrai versão/data/script, opções `VAR (-sw)` com default, etapas e ferramentas; `TronVarHelp` cobre 33 opções + flags gerais, normaliza typos (`SKIP_KASKPERSKY_SCAN`), fallback para opções desconhecidas.
- UI: switches por opção agrupados por etapa, badges de padrão/SKIP, tooltips completos (com “O que você perde” e “Original (EN)”), perfis, plano, pré-voo (disco/bateria/restore point/Tron rodando), simulação `-d`, ações de execução/overlay/restore, histórico, “Última execução” (parser de log) e reatar execução viva do histórico.
- Download/update: `tron_update`: `parse_index` (HTML oficial), `parse_sha256sums` (hashdeep), `pick_latest`, `fetch_latest_tron`, `download_and_verify` (streaming/SHA-256/tamanho/espaço), `extract_tron` (7-Zip: `7z x -y -o<staging> -bso0 -bsp0`; achar subpasta com `tron.bat`), `install_managed` (backup + destino gerenciado), `install_latest_tron`. UI na aba Tron e na Central (“Atualizar componentes”).
- `tron_settings.bat` é editado só via overlay com backup/lock; nunca apagar a instalação antiga do usuário.

## Hydra
- Flavors: `Neo` (Hydra Neo, banco `%APPDATA%\hydralauncher-native\hydra-db`), `Electron` (Hydra 4, `%APPDATA%\hydralauncher\hydra-db`), `Portable` (caminho manual/pasta fora dos padrões). `detect_all(cfg)` combina caminhos padrão + registro de desinstalação + `hydra_manual_path`; respeita `hydra_auto_detect`.
- Biblioteca: `read_library`/`read_library_all` com merge por `key` (`shop:object_id`), reconciliação com disco; nunca escrever no banco.
- UI Jogos: cartão Hydra lista todos os detectados (flavor/versão/caminho/banco); biblioteca em acordeão (instalados + grupo “Jogos da biblioteca não instalados (N)”), restos, ações e “Mais opções”.
- Updates: **não** usar `/releases/latest` para Hydra (retorna só 4.4.3); ler a lista de releases de `hydralauncher/hydra` e pegar a maior versão estável por linhagem: item “Hydra Neo (nativo)” (≥5.x) e “Hydra Launcher (Electron)” (4.x). **App não baixa/atualiza Hydra.**

## Microsoft Defender
- `windows_tools`: `defender_status` (Get-MpComputerStatus), `defender_threats` (Get-MpThreat/ThreatDetection, marcador `empty`), `defender_scan` (MpCmdRun, `-DisableRemediation` por padrão; detecções só com exit 2/bloco `Threat information`), `defender_remove_threat` tolerante por ID, `defender_update_signatures` (Update-MpSignature).
- Badge de assinaturas: >3 dias = WARN (igual à Central). Ações de admin bloqueadas sem elevação. Erros curtos, sem ANSI.
- Scan de jogos: etapa Defender em paralelo às outras; se `defender_detect_only=false` exige `CONFIRMAR`.

## VirusTotal
- `virustotal.rs`: `VTClient::from_config` → `KeyPool` com chaves habilitadas (até 8, DPAPI), `RateLimiter` por chave (4 req/min + orçamento diário por chave, estado em `vt_usage.json` schema 2), cache SQLite (7 dias; não encontrado/enviado 24 h).
- `with_key`: round-robin/último bom, fallback 401/403/429/rede; em pool com várias chaves, quando todas estão `Busy` (janela cheia) `scan_hashes` aguarda slot livre de forma cancelável (não para o scan) — 4 req/min por chave, taxa combinada na UI.
- `scan_hashes`: respeita `vt_scan_cap`, `vt_allow_upload` (opt-in, ≤32 MB, revalida hash), `vt_include_all_files`; relata `pending_quota`/erros sem segredo.
- `vt_findings`: detecção isolada (malicious 1–2 e suspicious ≤2 com ≥10 engines) → `Severity::Low` e título “provável falso positivo”, explicando builds não oficiais/hash diferente; crack FP leve (≤3) → Info; high-confidence → High/Medium. `compute_verdict` só marca Ameaça por VT se `vt_malicious_files > 0` (High) ou Defender; Low vira observação no veredito Limpo.
- Opção Sim/Não: `GameScanOptions.run_vt`; tooltip e confirmação explicitam; com VT desligado o veredito não pede chave VT.

## Atualizações e auto-update
- `updates.rs`: checkers paralelos com prazo; `updates_last.json` + relatório Markdown; itens Hydra por linhagem; PC Sentinel pela lista de releases com canal beta (`update_beta_channel`); timestamp formatado local.
- `selfupdate.rs`: `parse_releases`, `pick_release(beta)`, `find_exe_asset`/`find_checksum_asset`, `validate_asset_url`, `parse_checksum`, `download_verified` (streaming, limite 100 MB, SHA-256), `stage_apply_script` (PowerShell desacoplado: espera PID, backup, cópia, relaunch, restauração), `launch_apply_script`.
- Atualizações na UI React: Tron pode ser baixado da fonte oficial e instalado com confirmação digitada, SHA-256 e backup gerenciado (`tron_update_install`, grava `tron_managed_path`/`tron_path`); o PC Sentinel usa `core::selfupdate` (release do canal escolhido, URL oficial, SHA-256, script de backup/restart) via `app_update_apply` e exige confirmação digitada; o botão “Atualizar assinaturas” do Defender chama `windows_run_tool('sig')` (exige admin na origem, não é destrutivo). A aplicação do app só aceita um asset cujo nome corresponda ao executável atual; releases sem `pc-sentinel.exe` ficam indisponíveis, sem substituir a UI Tauri por outro binário. Hydra é atualizado pelo launcher; PowerShell/Rust/Windows são informativos.
- `updates_snapshot` (Tauri) expõe `action_id`/`action_label` por componente; a linha do próprio app usa a versão do shell (`env!("CARGO_PKG_VERSION")` de `src-tauri`) para comparar com o release remoto e normaliza o detalhe do core (que ainda carrega a versão do crate raiz `1.3.0-beta.3`). Ações de admin ficam desabilitadas sem elevação.

## Jogos no shell React/Tauri
- `games_snapshot` retorna biblioteca Hydra (instalados + contagem não instalados), achados/relatórios persistidos em `scans.db`, `runningScans`, `scanErrors` e `scanOptions`.
- `games_scan_start` valida jogo/limite de 4/pasta, usa `scanners::run_game_scan` (mesmas regras do egui), registra progresso na lista de scans ativos, limpa erro anterior, persiste relatório JSON/MD em `data/reports` e registra falhas em `scanErrors` (log em `sentinel.log`).
- `games_scan_status` é o polling leve (1 s) da UI: devolve só scans ativos e falhas; o snapshot completo só é recarregado quando um scan termina.
- `games_scan_report` devolve o relatório detalhado (inventário, VT, Defender, dependências, rede, arquivos, achados com `fpKey`); `games_accept_fp`/`games_remove_fp` aplicam/removem falso positivo com recibo em `scans.db` e recomputam o veredito; `games_dismiss_error` limpa falhas (uma ou todas).
- `scan_options` (VT, Defender, dependências, Authenticode) são persistidos em `config.json` com merge parcial (`merge_scan_options`); `defender_detect_only` nunca é alterado pelo scan de jogos.

## Caminhos e sons
- Caminhos: configs `tron_auto_detect`, `hydra_auto_detect`, `hydra_games_auto_dirs` (default true) + `tron_path`, `hydra_manual_path`, `hydra_games_dirs`. Configurações mostra status detectado/não encontrado em background; com auto ON campos manuais ficam desabilitados; OFF habilita campo + “Alterar…” (seletor nativo WinForms via PowerShell em thread; `parse_picker_output` testado; fallback manual).
- Sons: `sound.rs` + card “Sons” (switch, sucesso/erro com eventos `PlaySoundW` do Windows ou WAV próprio; Testar/Parar; Salvar). `play_completion` é chamado ao concluir tarefas (não em cancelamento); reprodução usa WinMM fora do frame, WAV passa por validação RIFF/WAVE e a interrupção chama a mesma API nativa. Falha só gera log curto.
- Inventário de aplicativos: `uninstaller.rs` enumera metadados do registro HKCU/HKLM nas visões 32 e 64 bits e converte os valores para uma lista ordenada. A view de `uninstaller_view.rs` é somente leitura; não lê comandos de desinstalação nem altera registro/arquivos. UWP e remoção de restos não estão implementados.
- Sync/lock: `SyncState` + `switch_with_sync` no Booster e Configurações; active toggle = spinner/“sincronizando…”, demais = cadeado + tooltip.

## Dependências / fontes
- `Cargo.toml`: eframe 0.31.1, ureq 2.12, rusqlite 0.32, chrono 0.4, winreg 0.52, windows-sys 0.59, winresource (build); `rust-version = "1.80"`; `cargo update` semver-safe documentado em relatórios.
- Fontes externas: GitHub API (`api.github.com`), endoflife.date, VirusTotal API v3, bmrf.org (Tron), GitHub do app. Sem serviços pagos.
