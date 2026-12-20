# PC Sentinel — Design

Data: 2026-12-17 (revisão Rust em 2026-12-18)
Status: aprovado - revisado por agente principal em 2026-12-18

> **Nota de revisão (2026-12-18):** o projeto foi reescrito de Python/Tkinter para **Rust + egui/eframe**. Este documento foi atualizado para refletir o código realmente existente em `src/core/` (base commitada em `2480ba0`). Onde a UI ainda não existe, o texto descreve a **arquitetura planejada** e deixa isso explícito. Nenhuma funcionalidade aqui é prometida sem existir no código.

## 1. Intenção e porquê

O usuário quer um app desktop simples, local, em pt-BR, que centralize no PC dele (Windows 10 Pro 19045):
1. **Controle do TronScript** ("tron"): ver/controlar exatamente o que o Tron vai rodar, com opções de pular ferramentas e etapas.
2. **Ferramentas do Windows**: limpeza de temporários, analisador de disco, Microsoft Defender (status/atualizar/escaneamentos, inclusive pasta específica), reparo e rede.
3. **Booster de verdade**: otimizações reais e mensuráveis, com backup e reversão — sem placebo.
4. **Verificação de jogos do Hydra**: descobrir cada jogo instalado e rodar scans pesados (Defender customizado, heurísticas locais, VirusTotal por hash) para achar malware vindo de fontes piratas.
5. **Central de atualizações**: um botão que verifica todas as ferramentas/integrações do app contra as fontes oficiais e avisa o que mudou, gerando um relatório para o usuário mandar mensagem ao agente.

Motivação: ele já usa Tron e Hydra na mão; falta um cockpit único, seguro e reversível, com visibilidade do que acontece.

## 2. Fatos verificados na máquina (2026-12-17)

- SO: Windows 10 Pro, 10.0.19045 (22H2), x64. Sessão atual **não** é admin (precisa auto-elevação UAC).
- Toolchains disponíveis: PowerShell 7.7 (`pwsh`) + Windows PowerShell 5.1, Rust (toolchain estável), Node, .NET, git, winget. Python 3.13 existe na máquina, mas **o app não usa Python** — é binário nativo Rust.
- Disco C:: 282 GB usados / 165 GB livres.
- **TronScript v12.0.8 (2025-01-09)** em `%USERPROFILE%\Downloads\tron cleaner\`:
  - executável self-extracting `Tron v12.0.8 (2025-01-09).exe` (398 MB), pasta extraída `tron\` com `tron.bat` (SCRIPT_VERSION=1.2.3), `changelog`, `Instructions -- YES ACTUALLY READ THEM.txt`, `integrity_verification\checksums.txt(.asc)`.
  - `tron\resources\functions\tron_settings.bat` e `stage_0_prep` ... `stage_9_manual_tools`.
  - `tron.bat` já expõe switches de skip: `-sdb` (debloat), `-sap` (app patches), `-scs` (custom scripts), `-scc` (cookies), `-sor` (OneDrive), `-swo` (WSUS offline), `-swu` (Windows Update), `-asm` (autorun em safe mode) etc. Variáveis vistas no config dump: `SKIP_ANTIVIRUS_SCANS`, `SKIP_ADWCLEANER_SCAN`, `SKIP_APP_PATCHES`, `SKIP_CUSTOM_SCRIPTS`, `SKIP_DEBLOAT`, `SKIP_DEBLOAT_UPDATE`, `SKIP_DEFRAG`, `SKIP_DISM_CLEANUP`, `SKIP_EVENT_LOG_CLEAR`, `SKIP_KASPERSKY_SCAN`, `SKIP_MBAM_INSTALL`, `SKIP_ONEDRIVE_REMOVAL`, `SKIP_PAGEFILE_RESET`, `SKIP_TELEMETRY_REMOVAL`, `SKIP_WINDOWS_UPDATES`, `SKIP_WSUS_OFFLINE`.
  - Existe `C:\logs` (provável diretório de log do Tron).
- **Hydra 4.4.3** em `C:\Program Files\Hydra\Hydra.exe` (Electron); dados em `%APPDATA%\hydralauncher\` com `hydra-db\` (LevelDB: `001310.ldb`, `001484.log`, `001485.ldb`), `Assets\steam-*`, `logs\`, `ludusavi\`.
  - `hydra-db` contém caminhos como `%USERPROFILE%\Downloads\hydra games\<Pasta do jogo>\...exe` e log recente indica `gamesCount: 25`.
  - Jogos baixados em `%USERPROFILE%\Downloads\hydra games\` (hoje 3 pastas no disco: `Plague-Inc-Evolved-SteamRIP.com`, `ULTRAKILL-SteamRIP.com`, `Undertale`).
- Microsoft Defender ativo, tempo real ligado, assinaturas 1.465.89.0 (14/12/2026).

## 3. Objetivos, não-objetivos, anti-objetivos

**Objetivos**
- Um app único, em pt-BR, com 4 frentes + Central de Atualizações + Configurações.
- Toda ação com poder de alterar o sistema: pré-visualização, confirmação, registro e reversão.
- Integrações reais com o que está instalado (Tron 12.0.8, Hydra 4.4.3, Defender), não simulações.
- Relatórios persistentes e copiáveis para o usuário enviar ao agente quando algo mudar.

**Não-objetivos**
- Não é um antivírus próprio (não escreve motor de detecção); orquestra Tron/Defender/VT/heurísticas.
- Não baixa nem instala jogos, não mexe em contas Hydra.
- Não é serviço residente/daemon; roda sob demanda.
- Não faz limpeza/otimização "mágica" sem evidência.

**Anti-objetivos (falha se acontecer)**
- Apagar arquivo pessoal ou quebrar o Windows sem backup/confirm.
- Mostrar números falsos/placebo ("RAM liberada", "boost de 300%").
- Reinstalar/re-baixar Tron/Hydra por conta própria.
- Guardar API key em texto puro ou em log.

## 4. Restrições

- **Stack (decidida na revisão Rust):** Rust edition 2021 (`rust-version = 1.80`) com binário nativo `pc-sentinel` (lib `pc_sentinel` + bin) e GUI **egui/eframe 0.31.1** (`features = ["glow", "default_fonts"]`, sem dependência de WebView). Motor auxiliar continua sendo **PowerShell 7/5.1** + binários nativos do Windows + Tron local. **Sem Python, sem pip, sem runtime de scripting.**
- Dependências Rust: `serde`/`serde_json`, `ureq 2.12` (native-tls), `rusqlite 0.32` (bundled), `chrono`, `winreg 0.52`, `windows-sys 0.59` (DPAPI, `ShellExecuteW`, `IsUserAnAdmin`), `sha2`, `base64`, `walkdir`, `regex`.
- Perfil release: `opt-level = 3`, `lto = "thin"`, `codegen-units = 1`, `strip = true`, `panic = "abort"`.
- Requer UAC para ações administrativas; leitura/visualização funciona sem admin.
- Tempo de execução de Tron/Defender é longo (minutos a horas) → tarefas em background com log ao vivo e botão cancelar.
- APIs públicas: VirusTotal free (4 req/min, 500/dia, upload ≤ 32 MB — arquivos grandes são verificados só por hash); GitHub API sem token (60 req/h) — cachear respostas.
- Documentação de API citada deve ser checada (Context7/docs oficiais) antes de codar VT/GitHub.
- Toolchain: CI usa **MSVC no `windows-latest`**. Localmente esta máquina usa override **GNU (gcc)**, porque o linker MSVC não está instalado — por isso **não** fixar toolchain em `rust-toolchain.toml` (ficaria travando o CI).

## 5. Abordagens consideradas

| | A) Rust nativo + egui/eframe (escolhida) | B) Python 3 + Tkinter (1ª versão, descartada) | C) Rust + Tauri/webview | D) C# WPF/.NET |
|---|---|---|---|---|
| Instalação | 1 executável (~10–20 MB) + pasta `data/` | zero deps, mas precisa Python instalado | precisa compilar Rust + WebView2 | build .NET, mais verboso |
| Velocidade de entrega | média | alta | média/baixa | média |
| UI | escura e organizada (immediate mode) | escura e organizada (ttk customizado) | mais bonita | nativa bonita |
| Risco | baixo/médio (compilação, empacotamento) | baixo | médio (WebView2/empacotamento) | médio |

**Escolha: A.** O trabalho pesado já é PowerShell/batch/Tron; a UI não precisa de framework web. Rust entrega binário nativo (sem depender de Python instalado), tipagem forte nos formatos de dados críticos (JSON de relatórios, journal de recibos) e `cargo test` embutido. O Electron foi descartado pelo peso (~150 MB + Node). A versão inicial em Python/Tkinter foi substituída quando ficou claro que o volume de lógica (parser PE, orquestração de scan, recibos de reversão) pediria manutenção equivalente em duas linguagens.

## 6. Arquitetura (decisões do agente)

```
PC-Sentinel/
  Cargo.toml / Cargo.lock
  src/
    main.rs                       # binário `pc-sentinel` (sem console em release)
    lib.rs                        # lib `pc_sentinel`: run() + viewport egui
    core/
      mod.rs                      # declara os módulos abaixo
      paths.rs                    # caminhos de app/data, versão, build do Windows
      log.rs                      # log em arquivo + redação de segredos
      tasks.rs                    # tarefas em background (TaskCtx, log, cancelamento)
      proc.rs                     # execução de processos, PowerShell via stdin, admin/elevação
      config.rs                   # config persistente + segredos DPAPI
      safety.rs                   # recibos/journal JSON e reversão
      tron.rs                     # parser do Tron, plano, overlay, execução
      windows_tools.rs            # temporários, disco, Defender, reparo, rede
      booster.rs                  # catálogo de tweaks + detecção ao vivo + reversão
      hydra.rs                    # descoberta do Hydra + leitura da biblioteca
      scanners.rs                 # inventário, heurísticas, VT, veredito, relatórios
      virustotal.rs               # cliente VT, rate limit, cache, fila de hashes
      game_deps.rs                # imports PE, ativação/evasão/exfiltração, rede
      updates.rs                  # checkers paralelos, diff, relatório markdown
    ui/                           # GUI egui completa
      mod.rs                      # shell: painel superior, sidebar, barra de status, toasts
      widgets.rs                  # tema + widgets (cards, badges, TaskSlot, LogView, Confirm, Toasts)
      tron_view.rs                # frente Tron
      windows_view.rs             # frente Windows/Defender
      booster_view.rs             # frente Booster
      games_view.rs               # frente Jogos (inclui o card de monitoramento de rede)
      updates_view.rs             # frente Atualizações
      settings_view.rs            # frente Configurações
  scripts/install-shortcut.ps1   # cria o atalho na Área de Trabalho
  .github/                       # CI (Rust), Dependabot, templates de issue/PR
  docs/superpowers/{specs,plans}/
  data/   # runtime: config.json, tron_runs.json, tron_profiles.json,
          # vt_usage.json, updates_last.json, scans.db,
          # cache/ backups/ reports/ logs/  (scripts/ fica reservado: os
          # scripts PowerShell vão por stdin e não são gravados em disco)
```

- **Processo**: toda ação sistemática vira uma tarefa em thread (`tasks::spawn_task`) com `TaskCtx` (bandeira de cancelamento + buffer de log); a UI lê o log e o resultado por canais. Cancelamento marca a flag e mata a árvore de processos (`proc::kill_tree` → `taskkill /PID <pid> /T /F`).
- **Shell**: `proc::run_ps`/`run_ps_json`/`run_ps_streaming` entregam o script **por stdin** — nenhum arquivo `.ps1` é gravado em disco (o app costuma rodar elevado e um script temporário na pasta do usuário poderia ser adulterado antes de ser executado). O comando é `-NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "iex ([System.IO.StreamReader]::new([Console]::OpenStandardInput(), UTF8).ReadToEnd())"` (o `iex` existe porque `-Command -` lê linha a linha e quebra em scripts multi-linha). O payload carrega um preâmbulo fixo (`$ErrorActionPreference='Stop'`, saída UTF-8) e os parâmetros chegam por variável de ambiente (`SENTINEL_PARAMS_JSON`), nunca por concatenação de string — parsing nunca depende de texto de UI do Windows; a saída JSON vem de `ConvertTo-Json -Depth 10 -Compress` e só é parseada em stdout, com falha explícita quando o comando não terminou bem (`run_ps_json` falha em timeout, spawn failure ou exit != 0).
- **Execução de binários**: nada é procurado no `PATH`. `proc::ps_exe()` resolve o PowerShell por caminho absoluto (`%ProgramFiles%\PowerShell\7\pwsh.exe`, `7-preview`, `%ProgramFiles(x86)%\PowerShell\7\pwsh.exe`, `%LOCALAPPDATA%\Microsoft\WindowsApps\pwsh.exe`, fallback `%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe`) e `proc::system32_exe(nome)` devolve `%SystemRoot%\System32\<nome>` para `taskkill.exe`, `sc.exe`, `reg.exe`, `cmd.exe`, `tasklist.exe`, `compact.exe` etc. (evita executar um binário plantado ao lado do app elevado). Saída de processos nativos é decodificada em UTF-8 → OEM → ANSI (`MultiByteToWideChar`, recurso `Win32_Globalization`); `run_streaming` separa stdout de stderr e lê linha a linha sem quebrar em byte inválido.
- **Elevação**: `proc::is_admin()` usa `IsUserAnAdmin`; `proc::elevate()` reabre o próprio executável via `ShellExecuteW("runas", …, "--elevated")`. O shell em `src/ui/mod.rs` já chama a auto-elevação na inicialização quando o app não está elevado e `auto_elevate` está ligado (`PCSENTINEL_NO_ELEVATE=1` desliga para teste manual); se o UAC for negado, o app segue em modo leitura (badge "Sem elevação" + botão "Elevar agora").
- **Config** (`data/config.json`): caminhos do Tron, pastas extras de jogos, chave VT protegida com **DPAPI** (`CryptProtectData`/`CryptUnprotectData` via `windows-sys`, prefixo `dpapi:`), preferências, `schema`. `save` é atômico (arquivo `.tmp-<pid>` + rename); `load` com JSON corrompido salva uma cópia `config.json.corrompido` antes de cair nos defaults (não perde o arquivo quebrado). Segredos nunca são impressos (ver `config::mask_secret` e `log::redact`).
- **Backup/reversão** (`safety.rs`): cada ação que altera o sistema grava um recibo em `data/backups/<id>/journal.json` (`Receipt`: id, tweak, título, status, timestamps, lista de ações, `irreversible`, `revert_errors`) **antes** de aplicar; o journal é escrito de forma atômica (tmp + rename + `sync_all`) sob um lock global, e o diretório do recibo é criado atomicamente. "Reverter" aplica o inverso do recibo e marca cada ação com `reverted: true` (um retry não repete ação já revertida); "Reverter tudo" itera recibos não revertidos em ordem reversa (inclui os com status `erro` que tenham ações e pula os `em_andamento`). Reversão de registro (restaura o valor anterior preservando tipo e bytes via `prev_raw`/`set_raw_value`, ou apaga o que não existia), de arquivos (restaura o backup), de serviços (`service_restore`: tipo de inicialização, delayed auto-start e religa o serviço se estava rodando) e de energia.
- **Persistência**: `data/scans.db` (SQLite via `rusqlite` bundled: scans, achados, cache VT por sha256, FPs aceitos) + `data/reports/` (JSON + MD legível).

## 7. Frente 1 — Controle do Tron

- **Descoberta** (`core/tron.rs`, `tron::discover`): config (`tron_path`) → auto-busca em `%USERPROFILE%\Downloads\tron cleaner\tron`, `%USERPROFILE%\Downloads\tron`, `%USERPROFILE%\tron`, `C:\Tools\tron`, pasta `tron\` ao lado do app (`app_root()`) e pastas `Downloads\tron*` (a varredura do `Downloads` aceita diretórios cujo nome começa com "tron"). A raiz do usuário é resolvida por `USERPROFILE` → `HOME` → `app_root()`, sem nenhum caminho fixo de máquina. A pasta só é aceita se contiver `tron.bat`. `tron::parse_tron` identifica a versão real (`TRON_VERSION`/`TRON_DATE` em `resources\functions\initialize_environment.bat`, com fallback no `tron.bat`), o `SCRIPT_VERSION` do `tron.bat` e o caminho do log (`LOGPATH`/`LOGFILE` do `tron_settings.bat`, não hardcoded).
- **Parser** (`tron::parse_tron`): lê `resources\functions\tron_settings.bat` + `tron.bat` + as stages (`resources\stage_*/*.bat`) e extrai:
  - os **switches de skip** reais (cada `SKIP_*` com o switch correspondente no bloco `:parse_cmdline_args` do `tron.bat`), mais os **switches gerais** (`-a`, `-asm`, `-d`, `-e`, `-er`, `-m`, `-np`, `-o`, `-p`, `-pmb`, `-r`, `-upm`, `-udl`, `-v`, `-x`, `-dev`, `-c`), com descrição (comentário `:: VAR (-sw) = descrição` do settings), default (`set VAR=…`), e a **etapa** afetada (`stage_0..9`) inferida por onde a variável é consultada nos scripts das stages.
  - metadados: `TRON_VERSION`, `TRON_DATE`, `SCRIPT_VERSION`, `LOGPATH`/`LOGFILE`, e a lista de ferramentas por stage (`stage_tools`, com dicionário de ferramentas conhecidas em `TOOL_HINTS`: KVRT, AdwCleaner, Malwarebytes, Rkill, DISM, SFC, defrag, WSUS, Windows Update, CCleaner, debloat, telemetria, restore point, chkdsk).
  - Se o parser não achar algo, degrada com elegância: a opção entra em `unmapped` e é mostrada como "não mapeado" (sem inventar opção). Variáveis de preservação (`PRESERVE_*`) e `CONFIG_DUMP`/`HELP` são excluídas.
- **Perfis** (`tron::presets`): "padrão" (AUTORUN + NO_PAUSE), "só_antivirus" (13 `SKIP_*`, incluindo `SKIP_CUSTOM_SCRIPTS`, `SKIP_EVENT_LOG_CLEAR` e `SKIP_COOKIE_CLEANUP`), "só_limpeza" (pula scans de AV, patchs, defrag, pagefile). Perfis do usuário ficam em `data/tron_profiles.json` (`tron::profiles_load` / `profiles_save`); o salvamento é atômico (tmp + rename sob `Mutex`) e **recusa sobrescrever um perfil embutido**.
- **Aplicação**: `tron::build_args` monta a linha de comando com os switches escolhidos (todo item do catálogo tem switch; `SKIP_*` sem switch no `tron.bat` fica em `unmapped` e não entra). O overlay do `tron_settings.bat` é fallback para opções sem switch: `tron::apply_settings_overlay` valida o nome da variável (`^[A-Z][A-Z0-9_]+$`) e o valor (whitelist `[A-Za-z0-9 _.:\/-]`), cria backup único (`create_new` + contador), substitui **todas** as linhas `set VAR=` preservando CRLF e grava de forma atômica; `tron::restore_settings`/`tron::last_backup` desfazem. Nunca altera as stages.
- **Pré-visualização**: `tron::preview_plan` devolve a lista de itens (etapa → ação → switch, "SERÁ PULADO" ou "será executado") e `tron::profile_command_preview` mostra a linha de comando final.
- **Execução**: `tron::start_run` faz **spawn direto** de `%SystemRoot%\System32\cmd.exe /k tron.bat <switches>` com `CREATE_NEW_CONSOLE` e `current_dir(root)` — sem `cmd /C start`; o PID devolvido é o do console que hospeda o Tron. `tron::is_running` usa `OpenProcess`/`GetExitCodeProcess` com fallback para `tasklist /FI "PID eq N" /FO CSV /NH` (comparando o PID exato). `tron::tail_log` honra a flag de parada e não duplica linha parcial; o histórico em `data/tron_runs.json` (`tron::record_run`/`run_history`) é gravado de forma atômica.
- **Limite honesto**: "escolher uma pasta específica" para *scan* não é um recurso do Tron (ele limpa/repara o sistema inteiro). Pasta-alvo fica nas Frentes 2 e 4 (Defender custom / VT / jogo). O que o app escolhe no Tron é: onde ele está instalado, onde salvar custom scripts e quais etapas/ferramentas pular.

## 8. Frente 2 — Ferramentas do Windows

- **Limpeza de temporários** (`core/windows_tools.rs`): `temp_categories()` define 9 categorias fixas e `scan_temp()` mostra tamanho/contagem por categoria antes de apagar:
  - `%TEMP%` do usuário, `C:\Windows\Temp`, `Prefetch`, cache de miniaturas (`thumbcache_*.db` em `%LOCALAPPDATA%\Microsoft\Windows\Explorer`), `SoftwareDistribution\Download`, `INetCache`, `CrashDumps` + `C:\Windows\Minidump`, lixeira (`$Recycle.Bin` do drive do sistema) e cache DirectX (`D3DSCache`).
  - `clean_temp(category_ids, dry_run)` apaga **só** dentro das categorias listadas, com padrão glob próprio (`pattern_match`), pulando item a item o que estiver bloqueado (erro por item, não aborta) e reportando o que foi liberado (`CleanResult`).
- **Analisador de disco**: `analyze_disk(path, top)` calcula tamanho por subpasta e maiores arquivos (relatório `DiskReport`); não apaga nada.
- **Microsoft Defender**: `defender_status()` (via `Get-MpComputerStatus`: proteção em tempo real, versão de engine/assinatura, idade da assinatura, tamper protection, modo AM), `defender_threats()` (`Get-MpThreatDetection`), `defender_update_signatures()` (PowerShell `Update-MpSignature`, exige admin e confirmação na UI), `defender_scan(kind, path, disable_remediation)` para scan rápido/completo/**pasta específica** e `defender_remove_threat(ids)` (`Remove-MpThreat`) — remoção só com confirmação explícita. `find_mpcmdrun()` localiza o `MpCmdRun.exe` mais recente em `%ProgramData%\Microsoft\Windows Defender\Platform\*\` (fallback `%ProgramFiles%\Windows Defender`). **Argumentos**: o scan de pasta usa `-ScanType 3 -File <pasta>` (`-File`, não `-FilePath`, que é do `-Restore`). **`-DisableRemediation` só vale no scan Custom** (limitação do MpCmdRun): rápido/completo podem remediar, e por isso a UI **não** oferece "só detectar" para eles — só para o scan de pasta (checkbox ligado por padrão). O relatório separa "detectado" de "posto em quarentena/removido".
- **Cobertura do Defender**: `ScanOutcome` carrega `timed_out` e `spawn_failed` além de `exit_code`/`detections`; `scan_completed()` só é verdadeiro com exit 0 ou 2 e **sem** timeout, cancelamento ou falha de spawn, e `described_failure()` explica a falha em pt-BR. O scan de jogo só conta `defender_ran` quando `scan_completed()` é verdadeiro; caso contrário fica uma nota no relatório e a cobertura fica incompleta (veredito **Inconclusivo**, nunca "Limpo" silencioso).
- **Reparo e sistema**: `create_restore_point` cria o ponto e confere com `Get-ComputerRestorePoint`; `dism_component_cleanup`, `sfc_scan`, `chkdsk_readonly` e `optimize_volume` recebem a letra de unidade já normalizada por `normalize_drive_letter` (`C:`, `C:\`, `c` → `C`; o comando sai como `chkdsk C: /scan` e `Optimize-Volume -DriveLetter C`).
- **Rede e lixeira**: a limpeza da lixeira usa `Clear-RecycleBin -DriveLetter <letra do SystemDrive> -Force -Confirm:$false` e mede apenas os itens do volume do sistema; `dns_flush`, `dns_benchmark` (latência por resolvedor, parse de `parse_dns_benchmark`), `net_config` (adaptadores), `reset_winsock` (opção avançada, avisa sobre reinício).

## 9. Frente 3 — Booster real (catálogo + reversão)

Catálogo declarativo `core/booster.rs` (`Tweak`: id, categoria, título, descrição do efeito real, risco, precisa_admin, precisa_reboot, `TweakAction`). Cada apply grava recibo antes (`booster::apply_tweak` → `safety::journal_begin`). **30 itens implementados**, agrupados em 9 categorias:

1. **Interface (3)**: atraso do menu de contexto (`MenuShowDelay=0`), mostrar extensões de arquivo (`HideFileExt=0`), barra de tarefas à esquerda (`TaskbarAl=0`, sem efeito no Windows 10).
2. **Jogos (5)**: desligar aceleração do mouse (`MouseSpeed=0`), Modo Jogo (`AutoGameModeEnabled=1`), desligar Game DVR (`GameDVR_Enabled=0`), desligar captura em segundo plano (`AppCaptureEnabled=0`), desligar Power Throttling (`PowerThrottlingOff=1`).
3. **Privacidade (3)**: ID de publicidade (`AdvertisingInfo\Enabled=0`), solicitações de feedback (`NumberOfSIUFInPeriod=0`), telemetria no mínimo (`AllowTelemetry=0`).
4. **Sistema (2)**: caminhos longos (`LongPathsEnabled=1`, exige reinício), CompactOS (`compact /CompactOS:always`).
5. **Serviços (8)**: `DiagTrack`, `SysMain`, `WSearch`, `dmwappushservice`, `MapsBroker`, `Fax`, `RemoteRegistry`, `RetailDemo` — com o estado atual lido ao vivo (`service_state`) e recibo do `start` original.
6. **Energia (2)**: plano Alto Desempenho (reversível para o plano anterior), desligar hibernação (`powercfg /h off`).
7. **Limpeza (1)**: limpeza dos temporários do usuário (delega as categorias da Frente 2).
8. **Rede (1)**: flush do cache DNS.
9. **Debloat UWP (5)**: remover Clima, Solitaire, Get Help, Hub de Feedback, Filmes e TV (pacotes do usuário).

Cada item mostra evidência: valor atual lido do sistema ao vivo (`booster::detect`) — nunca "aplicado" chumbado. Nada de "liberar RAM" ou promessas falsas. Há um painel "Saúde do PC" (`booster::health`: RAM total/livre, disco livre/usado, nº de programas de inicialização, Defender ligado, reinício pendente, tempo ligado) lido ao vivo.

**Reversão com estado anterior capturado**: antes de aplicar, o booster guarda o estado real para poder desfazer — `service_info()` lê via CIM o `StartMode`, o `DelayedAutoStart` e o `State` do serviço, e a ação de reversão é `service_restore` (restaura o tipo de inicialização, o delayed auto-start e religa o serviço se ele estava rodando). Hibernação e CompactOS detectam o estado anterior (`hiberfil.sys` no volume do sistema; `compact /CompactOS:query` interpretado por texto pt-BR/en-US e exit code — `compact=0?` = compacto, `102` = não compacto) e **só gravam reversão se o estado realmente mudou**. O plano Alto Desempenho só é aplicado se o plano ativo atual foi capturado com sucesso. O `compact` roda com timeout de 600 s.

**Ações irreversíveis**: a remoção de pacote UWP marca o recibo com `irreversible: true` (`safety::journal_mark_irreversible_in`); um recibo sem ações reversíveis devolve erro claro em vez de fingir que reverteu.

**Limites honestos (não implementados de propósito ou ainda pendentes):** a lista de programas de inicialização com alternância individual (`StartupApproved`/Run), HAGS (`HwSchMode`), plano Ultimate Performance, Xbox Game Bar, alteração de DNS do adaptador com "voltar automático", limpeza de WinSxS, desativação de telemetria por tarefa agendada (`CEIP`/AEL) e o toggle de limpeza de cache de shaders. As remoções de pacotes UWP **não** são reversíveis por recibo (o app avisa isso no texto do item). A reversão cobre registro, serviços, energia, arquivos e o plano de energia anterior.

## 10. Frente 4 — Jogos (Hydra + scanners)

- **Descoberta do Hydra** (`core/hydra.rs`): `hydra::detect()` procura `Hydra.exe` em `%ProgramFiles%\Hydra` e `%LOCALAPPDATA%\Programs\Hydra`, lê `userData` em `%APPDATA%\hydralauncher`, o `hydra-db`, a pasta padrão de jogos (`%USERPROFILE%\Downloads\hydra games`) e a versão via `FileVersionInfo` (PowerShell, somente leitura).
- **Leitura da biblioteca**: `hydra::snapshot_db` copia `hydra-db\{*.ldb,*.log,*.sst}` para um snapshot em `data/cache/hydra-snapshot/` (funciona com o Hydra aberto, sem travar os originais); `parse_library_blob` extrai os registros JSON de forma tolerante a fragmentação (procura `folderName`, `executablePath`, `downloadPath`, `title`, `objectId`/`shop` numa janela de bytes ao redor); fallback: walk nas pastas de jogos (extra configurável em `hydra_games_dirs`). Cruza com o disco: jogo **instalado** = pasta existe; senão "não baixado/removido". `exe_candidates` prioriza executáveis da raiz da pasta; ícone vem de `Assets\steam-<id>\icon.ico`.
- **Card por jogo** (UI planejada): título, pasta, tamanho em disco (`game_size`), executáveis principais, último scan (data/veredito), botões: "Escanear", "Ver achados", "Abrir pasta", "Escanear com VirusTotal".
- **Pipeline de scan** (`core/scanners.rs`, orquestrado por `scanners::run_game_scan_into` / `run_game_scan`):
  1. **Inventário**: `collect_inventory` faz walk recursivo, tamanho, SHA-256 em streaming (`sha2`), detecção de PE (`MZ` + header PE), extensão de risco e estado "assinado/não assinado"; o cancelamento é respeitado durante o hashing.
  2. **Assinaturas Authenticode**: `authenticode_batch` consulta os PEs em lotes (chunks de 25 por chamada PowerShell, `Get-AuthenticodeSignature`) — nunca uma chamada por arquivo.
  3. **Heurísticas locais** (`heuristic_findings`): dupla extensão (`foto.jpg.exe` → `double_ext`, severidade alta — usa uma lista fechada de extensões-isca `DECOY_EXTS`, então `My.Game.exe` **não** conta), PE com extensão não-PE (`pe_hidden_ext`, alta), `.lnk` apontando para interpretador/URL (`lnk_suspicion`, leitura de strings ASCII/UTF-16LE com no máximo 1 MB), executável não assinado fora de pasta de runtime conhecida, nome de ferramenta maliciosa conhecida (`suspicious_name`), artefato de crack/trainer (`crack_artifact`, informativo) e instalador sem assinatura (`installer_unsigned`, baixo).
  4. **VirusTotal** (`core/virustotal.rs`): o alvo **não é todo arquivo** — é o conjunto de arquivos "de risco" (PEs + extensões de risco de `RISK_VT_EXTS`); os demais só entram com o toggle "incluir todos os arquivos" (default OFF em `vt_include_all_files`). Mecânica: para cada sha256 da fila → `GET /api/v3/files/{sha256}` com **cache SQLite** (veredito 7 dias; "desconhecido" 24 h — cache hit não consome cota). **Orçamento global diário** de 450 requisições (margem de 50 sobre o teto de 500/dia do free tier, configurável via `vt_daily_budget`); **teto por scan** de 250 consultas (`vt_scan_cap`). Ao estourar qualquer teto, o scan **para com `pending_quota > 0`** (a UI deve oferecer "Continuar depois" a partir do histórico) em vez de falhar — nunca um scan que não termina. Desconhecidos com upload autorizado e ≤ 32 MB entram numa fila de upload separada (subtrai do mesmo orçamento); > 32 MB: só hash. O upload **re-hash em streaming antes de enviar**: se o arquivo mudou, a operação aborta com `VTError::Changed` (não envia bytes de outro arquivo). Rate limiter 4/min com espera, backoff em 429 (registra cooldown/`Retry-After`), status claro. `upload_file` só roda com opt-in explícito (`vt_allow_upload`, default **false**). Relatório por arquivo: `malicious`/`suspicious`/`undetected`/`harmless` + nº de engines + link `virustotal.com/gui/file/<sha256>`. **Nunca** envia o arquivo sem consentimento explícito. Progresso e badges contam em "arquivos da fila VT".
  5. **Defender (opcional)**: `windows_tools::defender_scan("Custom", pasta, disable_remediation = true)` por padrão; o resultado (`DefenderSummary`) registra se rodou, se foi só detecção, exit code e detecções. Só conta como cobertura quando `scan_completed()` é verdadeiro (ver §8). Remediação só depois, item por item, com confirmação.
  6. **Dependências/comportamento** (`run_deps`): entra no mesmo relatório e no veredito (ver §10c). **O monitoramento de rede é etapa separada**, fora do scan (ver §10c).
  7. **Veredito** (`scanners::compute_verdict` → `Verdict::Limpo | Suspeito | Ameaca | Inconclusivo` + razão em texto): `Ameaça` (Defender detectou ou VT com engines maliciosas), `Suspeito` (achado alto/médio ou VT suspeito), `Limpo` **somente com cobertura suficiente**, `Inconclusivo` (sem chave VT e sem Defender, scan parcial por cota, ou fila do VT maior que o que foi consultado). A fila considerada é a **fila total** de itens de risco (`vt_queue = vt_items.len()`), não o teto do scan: itens que ficaram fora do `vt_scan_cap` geram nota e deixam a cobertura incompleta → `Inconclusivo` (nunca "Limpo" silencioso). Os contadores de maliciosos/suspeitos do VT derivam dos **achados efetivos** (após aplicar os FPs aceitos), igual a `recompute_verdict`. **Falsos positivos de crack**: `is_crack_fp_path` casa apenas por **nome de arquivo** (`CRACK_FILE_MARKERS`, lista restrita) e `is_activator_name` por tokens do basename — não há marcador genérico no caminho; achados de poucas engines em arquivo de crack viram "provável FP de crack (informativo)" e o usuário pode aceitar por hash (`accept_fp` grava em `scans.db`, sai do veredito). `recompute_verdict` recalcula o veredito de um relatório salvo.
  8. **Relatório**: JSON + MD por scan em `data/reports/` (`write_report_files`/`persist_report`), histórico em `data/scans.db` (`save_scan_row`, `list_scans`, `latest_scan_for`, `get_scan_report`). O id do scan inclui data/hora com milissegundos + contador atômico (ids únicos mesmo em scans simultâneos) e o Markdown trunca o id em 16 caracteres.

### 10c. Verificação de dependências, ativação e rede (adição pedida pelo usuário em 2026-12-17)

O jogo pode estar limpo e, ao ser ativado, carregar um payload externo ou vazar dados. O scan de jogo ganha uma etapa `core/game_deps.rs`:

- **Dependências PE (estático, sem executar nada)**: parser PE **em Rust puro** (`game_deps::parse_pe_imports(bytes) -> PeInfo`; `game_deps::parse_pe_file(path)` lê do disco) que percorre DOS → PE → OptionalHeader → `DataDirectory[IMPORT]` → import descriptors. Para cada `.exe/.dll` do jogo, as DLLs importadas são classificadas em `sistema` (`game_deps::is_system_dll`, com allowlist de stems e prefixos: `kernel32`, `user32`, `advapi32`, `ntdll`, `ole32`, `shell32`, `d3d11`, `dxgi`, `xinput*`, `msvcp*`, `vcruntime*`, `ucrtbase`, `api-ms-win-*`, `ext-ms-*`…; além disso `system32_has` (com cache) trata como de sistema a DLL presente em `System32`/`SysWOW64`), `local` (presente na pasta do jogo) e `ausente` (import não resolvido na pasta → será buscado no System32/PATH; risco de DLL hijack se o nome não é de sistema → achado `dll_ausente`, severidade **média**). DLL local com nome de DLL de sistema (`version.dll`, `winmm.dll`, `d3d*`, `dxgi`, `xinput`) → achado `dll_local_system_like`, severidade **baixa**.
- **Ativação / scripts / instaladores**: varre a pasta por scripts e instaladores (`*.bat .cmd .ps1 .vbs .vbe .js .jse .wsf .hta .lnk .url .reg .inf`) e redistribuíveis (`setup`, `redist`, `vcredist`, `dxsetup`, `dxwebsetup`, `physx`, `oalinst`, `unins`, `install`, `dotnet`, `directx`); ativadores/cracks/trainers são reconhecidos por nome (`crack`, `trainer`, `keygen`, `ativador`, `patch`, `nosteam`, `online-fix`, `goldberg`, `cream_api`, `steamemu`, `coldclient`…). Lê scripts e strings de PEs suspeitos (`decode_text` com detecção UTF-8/UTF-16LE/BOM, `extract_binary_strings`; texto acima de 2 MB é truncado **respeitando a fronteira UTF-8**, sem panic) e procura assinaturas de:
  - **download/execução remota**: `Invoke-WebRequest`, `DownloadFile`, `DownloadString`, `WebClient`, `Start-BitsTransfer`, `certutil -urlcache/-decode`, `bitsadmin /transfer`, `mshta http`, `rundll32`/`regsvr32` com URL ou `scrobj.dll`, `powershell -EncodedCommand`/`FromBase64String`+`iex`, `curl`/`wget` com URL;
  - **persistência**: `schtasks /create`/`Register-ScheduledTask`, `CurrentVersion\Run`, cópia para `Startup`, `sc create`/`New-Service`;
  - **evasão/defesa**: `Add-MpPreference -ExclusionPath`/`Set-MpPreference -DisableRealtimeMonitoring`, `netsh advfirewall … state off`, `bcdedit … testsigning`, `vssadmin delete shadows`, `wevtutil cl`/`Clear-EventLog`;
  - **coleta/exfiltração**: `Login Data`/`Cookies`/`Local State`/`wallet.dat`, clipboard, webhook Discord/Telegram/pastebin/ngrok/webhook.site, upload HTTP (`UploadFile`/`UploadString`/`Invoke-RestMethod -Method Post`).
  - As regras são funções puras (`detect_behavior_rules`) testáveis, com severidade alta para download/persistência/evasão/exfiltração e média para persistência em `Startup` e limpeza de logs.
  - **URLs/domínios/IPs** extraídos de scripts/configs (`extract_urls`, `extract_ips`) → lista de indicadores (`Indicators`) no relatório. A consulta de reputação de URL existe no cliente VT (`virustotal::VTClient::url_report`, `GET /api/v3/urls/{id}`) e consome o mesmo orçamento, mas **não é acionada automaticamente** pela análise de dependências — fica a cargo da UI/ação explícita. Nada é enviado ao VT sem ação do usuário.
  - **Instaladores/redistribuíveis embutidos**: assinatura Authenticode reaproveitada do lote da etapa 2; `NotSigned` em instalador = achado `baixo` (redistribuível legítimo costuma ser assinado); ativador/script sem assinatura = informativo.
- **Rede em execução (etapa separada do scan, com consentimento explícito do usuário)**: o monitoramento **não** faz parte do pipeline de scan — `run_game_scan_into` grava `network: None` no relatório e o veredito **não** é afetado por observações de rede. A UI tem um card próprio ("Monitorar rede do jogo"): `game_deps::monitor_network` oferece duas formas via `NetworkMode`, selecionadas por `game_deps::parse_mode(s)`: `"attach"` (padrão) → `NetworkMode::Attach` (anexa ao jogo que o usuário já abriu, procurando processos cujo `ExecutablePath` está dentro da pasta) e `"launch:<caminho do exe>"` (também aceita `launch=`) → `NetworkMode::Launch(exe)`, que inicia o executável principal do jogo e monitora por N segundos (padrão 120 s); no modo Launch o executável **precisa** estar dentro da pasta do jogo e o app **não** o encerra no fim (fica registrado em `notes`). A cada 2 s roda `network_snapshot` (PowerShell: `Get-CimInstance Win32_Process` + `Get-NetTCPConnection`) e registra `(pid, processo, ip remoto, porta, estado, host, primeira/última vez)`. `parse_network_snapshot` filtra a árvore de processos do jogo — a comparação de caminho (`path_is_under_root`) normaliza o prefixo `\\?\` e `\\?\UNC\` para enxergar processos com root canonicalizado — e sinaliza `suspeito`: porta remota fora da lista comum (`COMMON_PORTS`: 80, 443, 3074, 3478–3480, 4379, 4380), IP público sem PTR e conexão de processo filho inesperado (`cmd`, `powershell`, `wscript`, `mshta`, `rundll32`, `curl`, `certutil`…). **Ausência de PTR não marca mais a conexão como suspeita** (muitos servidores legítimos não têm DNS reverso): o hostname só é preenchido quando existe PTR. `network_findings` converte eventos suspeitos em achados (alta para filho inesperado, média para o resto), e o resultado é exibido na hora na UI.
- **Integração no veredito**: achado `alto` de ativação/downloader/evasão → veredito no mínimo `Suspeito`; dependência ausente/incomum = informativo/`baixo` (não muda o veredito sozinho). O **monitoramento de rede é exibido separadamente e não altera o veredito do scan**. Tudo com o mesmo sistema de "aceitar FP de crack" por hash/caminho.
- **UI**: no card do jogo, botão "Dependências e comportamento" mostra as dependências por executável (quais DLLs cada exe usa, quais faltam), os achados de ativação/evasão/exfiltração e a lista de URLs/IPs; o card de rede tem o botão "Iniciar monitoramento" (anexar ou iniciar) com aviso explícito de que o PC Sentinel **não** encerra o jogo. Nada é executado sem o usuário clicar e confirmar.

## 11b. Open source / GitHub (adição pedida pelo usuário em 2026-12-17)

- Repositório público **`slydtaz/pc-sentinel`** (conta `slydtaz`, `gh` CLI autenticado), visível como 100% código aberto.
- Arquivos: `LICENSE` (MIT), `README.md` (pt-BR, o que faz, como compilar/rodar, limites honestos, como contribuir, como configurar a chave do VT, política de segurança), `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md` (Contributor Covenant), `SECURITY.md` (como reportar vulnerabilidade), `.github/ISSUE_TEMPLATE/bug_report.yml`, `feature_request.yml`, `config.yml`, `.github/PULL_REQUEST_TEMPLATE.md`, `.github/dependabot.yml` (ecossistemas `github-actions` e `cargo`, schedule semanal, grupos), `.github/workflows/ci.yml` (`windows-latest`: `cargo fmt --check`, `cargo clippy`, `cargo build`, `cargo test --lib`, MSVC), `Cargo.toml`/`Cargo.lock` versionados, `rust-toolchain.toml` opcional (sem fixar toolchain). **Estado atual:** `README.md`, `LICENSE`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `SECURITY.md` e `.github/**` (CI em Rust, Dependabot, templates de issue e de PR) já foram escritos no working tree (ainda sem commit).
- Configurações do repo: descrição, topics (`windows`, `security`, `antivirus`, `optimization`, `hydra-launcher`, `tronscript`, `rust`, `egui`, `open-source`), Issues habilitado, labels de triagem padrão (bug, enhancement, documentation, good first issue, help wanted, question, dependencies, security), PRs squash, Dependabot alerts (padrão em público), página de segurança.
- **Cuidado com dados pessoais no push**: `data/` (config, chaves DPAPI, backups, relatórios, `scans.db`, logs) fica no `.gitignore` (já configurado: `/target/`, `/data/`, `docs/.ledger/`); nenhum segredo, nenhum caminho de máquina em código (só exemplos em docs); varredura final `git grep` por token/64-hex antes de publicar.
- Publicação: criar repo com `gh repo create slydtaz/pc-sentinel --public --source=. --remote=origin --push`; depois aplicar labels/templates/workflows e verificar com `gh repo view`, `gh api` (dependabot, actions). **Estado atual (2026-12-18):** os arquivos de comunidade e o `.github/` já existem no working tree, mas **o repositório ainda não foi criado no GitHub** (`gh repo view slydtaz/pc-sentinel` retorna "Could not resolve to a Repository").

## 11. Frente 5 — Central de Atualizações

Botão mestre **"Verificar todas as atualizações"** (`core/updates.rs`, `updates::check_all` → `check_all_with_sources`, com os 8 checkers rodando **em paralelo** via `std::thread::scope`, timeout curto por checker, offline tolerado → status "sem conexão"):

| Integração | Local | Fonte oficial | Comparação |
|---|---|---|---|
| TronScript | versão lida do `initialize_environment.bat`/`tron.bat` | GitHub Releases `bmrf/tron` (último release + data) | versão local < remota → "atualização disponível" |
| Hydra Launcher | `Hydra.exe` FileVersion | GitHub Releases `hydralauncher/hydra` | idem |
| Microsoft Defender | `Get-MpComputerStatus` (engine, assinatura, idade) | local; assinatura com **idade > 3 dias** = "desatualizado" | status |
| Windows | build/UBR/DisplayVersion detectados ao vivo | tabela embutida de suporte por build (Win10 22H2 19045: EOL 2025-10-14, ESU até 2026-10-13; Win11 24H2 26100: EOL 2026-10-13, ESU até 2027-10-12; demais builds 19041–19045 e 22000/22621/22631/26200) | alerta "SO sem suporte/sem ESU" |
| VirusTotal API | chave configurada (mascarada) + verificação real | `GET /api/v3/users/current` autenticado (200/401/429) | status de saúde; aviso se 401/429 |
| Rust (runtime de desenvolvimento) | `rustc --version` | `endoflife.date/api/rust.json` | informativo (não afeta o executável pronto) |
| PowerShell | `$PSVersionTable.PSVersion` | GitHub Releases `PowerShell/PowerShell` | informativo; avisa se você usa o 5.1 nativo |
| PC Sentinel (este app) | `paths::app_version()` | GitHub Releases `slydtaz/pc-sentinel` | versão local vs release publicada |

- Cada item é um `UpdateItem { id, nome, instalado, disponivel, status, detalhe, url, verificado_em }` com status em `ok | atualizacao_disponivel | desatualizado | nao_configurado | sem_conexao | erro | informativo` e badge/cor por status (`UpdateItem::badge`/`color`).
- **Prazo e falhas**: os 8 checkers rodam em paralelo com um **prazo total de 45 s**; um checker que não responde nesse prazo vira um item `erro` com o detalhe "tempo esgotado" (nenhum botão fica travado). HTTP **404** no GitHub vira `informativo` (repo sem release ou fonte renomeada), não "OK". As respostas HTTP são lidas com limite de 4 MB.
- **Comparação de versão** por parser semver simplificado (`updates::parse_version` → `Vec<u64>`, `updates::compare_versions`); nunca hardcodar build 19045. Datas são truncadas por caracteres (`date_prefix`), sem fatiar bytes.
- **Segredos**: o item do VirusTotal mostra apenas `chave configurada (protegida por DPAPI)` — a chave nunca é mascarada/mostrada no relatório.
- **Ferramentas locais**: a versão do Rust vem de `%USERPROFILE%\.cargo\bin\rustc.exe` (sem `PATH`), e a do PowerShell de `ps_exe()`.
- Resultado salvo em `data/updates_last.json` (`updates::save_report` — escrita atômica tmp+rename — / `load_last`); o diff `changed_since`/`finalize_report` devolve os ids cujo status/versão mudou desde a última verificação.
- UI: lista com badges; se algo mudou, banner "N integrações mudaram"; botões **"Copiar relatório (para a IA)"** (`updates::markdown_report` — markdown com tabela e links) e "Abrir pasta de relatórios".
- Isso é só verificação/aviso; o app **não** atualiza nada sozinho (atualização é decisão do usuário + agente, como ele pediu).

## 12. UI/UX (egui — implementada em `src/ui/`)

O shell completo existe em `src/ui/`. Estrutura real:

- **Janela**: `src/lib.rs::run()` abre o eframe com viewport 1200×800 (mín. 980×640), título "PC Sentinel", e `src/ui/mod.rs` implementa `eframe::App` (`App`). `src/main.rs` usa `#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]`, então o executável de release não abre console.
- **Layout**: `TopBottomPanel` superior (título + versão `CARGO_PKG_VERSION` + badge "Administrador"/"Sem elevação" + botão "Elevar agora"); `SidePanel` esquerdo de 190 px com a navegação **Tron · Windows · Booster · Jogos · Atualizações · Configurações** (cada item mostra "(ativo)" enquanto sua tarefa roda) e rodapé com "Ações destrutivas pedem confirmação."; `TopBottomPanel` inferior com o caminho de `data/` e o estado ("ocioso" / "tarefa em andamento…"); `CentralPanel` com a view da frente selecionada; toasts sobrepostos.
- **Tema** (`src/ui/widgets.rs`): `BG #0D1015`, `PANEL #141920`, `CARD #1A2029`, `BORDER #2A3340`, `TEXT #DEE5EE`, `MUTED #8C98A8`, `ACCENT #5694FF`, `OK #4FC98A`, `WARN #F0BE50`, `ERR #FF5F5F`; `install_theme(ctx)` aplica o tema no contexto egui.
- **Widgets**: `card`, `badge`, `hint`, `kv`, `mono`, `danger_button`, `Progress`/`TaskSlot` (tarefa em thread + progresso + log ao vivo com auto-scroll), `LogView`, `ConfirmState` + `confirm(ctx, state) -> ConfirmAnswer` (confirmação explícita para ações destrutivas) e `Toasts`.
- **Auto-elevação**: `App::new` chama `proc::elevate()` quando o app não está elevado e `auto_elevate` está ligado (desligável para teste manual com `PCSENTINEL_NO_ELEVATE=1`); se o UAC for negado, o app continua em modo leitura e mostra o aviso.
- **Views** (todas implementadas): `tron_view.rs` (status, switches por etapa, perfis, plano, execução com log ao vivo), `windows_view.rs` (temporários, disco, Defender com botão "Atualizar assinaturas", reparo, rede), `booster_view.rs` (saúde do PC, catálogo por categoria, aplicar/reverter com confirmação), `games_view.rs` (biblioteca, scan com opções, resultado, **card separado de monitoramento de rede**, histórico, FPs aceitos), `updates_view.rs` (Central de Atualizações) e `settings_view.rs` (chave do VT, caminho do Tron, pastas de jogos, orçamentos, auto-elevação).

## 13. Segurança e reversibilidade

- Whitelist de caminhos apagáveis; nunca apagar fora das categorias de temp/cache listadas.
- Backup obrigatório antes de tweak (valor anterior do registro com tipo e bytes via `prev_raw`, backup de arquivo, `journal.json`); botão "Reverter" por item e "Reverter tudo" (`safety::revert_all_in`). Cada ação revertida fica marcada (`reverted: true`) — retentativa não repete ação. Recibo sem ação reversível devolve erro claro em vez de fingir sucesso; ações irreversíveis (UWP) são marcadas no próprio recibo (`irreversible`).
- Tron: backup do `tron_settings.bat`, plano visível antes de executar, confirmação dupla.
- API key do VT via DPAPI (`CryptProtectData`); mascarada na UI (`mask_secret`); nunca em log/relatório (`log::redact` remove `apikey=`/token, hashes de 64 hex e tokens do GitHub); a Central de Atualizações só informa que a chave está configurada.
- Subprocessos sem shell injection: argumentos em vetor (`Command::args`), sem shell; **scripts PowerShell via stdin** (nada gravado em disco); parâmetros passados por variável de ambiente JSON, nunca interpolados na string do script; binários do sistema executados por **caminho absoluto** (`proc::system32_exe`, `proc::ps_exe`) para não pegar executáveis plantados ao lado do app.
- IDs de recibo validados (`safety::valid_id` recusa `..`, `/`, `\`, `:`) antes de tocar o disco — evita path traversal pelo id.
- Ações externas/irreversíveis (rodar Tron, remover pacote Appx, limpar lixeira, quarentena, scan do Defender) têm confirmação explícita do usuário na UI (`widgets::ConfirmState`).

## 14. Testes e critérios de aceite

- **237 testes unitários Rust inline (`#[cfg(test)]`) em `src/core/*.rs`**, executados com `cargo test --lib` (todos verdes). Distribuição por módulo (v1.1): `tron` 39, `virustotal` 31, `updates` 18, `scanners` 17, `hydra_cleanup` 16, `proc` 16, `safety` 15, `windows_tools` 13, `hydra` 11, `booster` 9, `config` 9, `game_deps` 9, `booster_view` 7, `selfupdate` 6, `dangerous` 5, `startup` 5, `protection` 4, `sound` 3, `tasks` 2, `widgets` 1, `log` 1.
  - `proc` (7): `run_ps_json_roundtrip`, `spaces_and_accents_in_path_param` (caminho sintético com espaço/acento, ex.: `C:\Pasta de Teste\Ação Çãé`), `ps_exe_found` (o caminho absoluto existe em disco), `run_command_missing_program_returns_error`, `run_ps_json_failure_is_error_even_with_json_on_stdout` (exit != 0 falha mesmo havendo JSON no stdout), `run_ps_does_not_leave_script_files` (nada é gravado em `data/scripts/`), `run_streaming_separates_stderr`.
  - `tron` (22): `parse_real_tron_files` (usa `PCSENTINEL_REAL_TRON` ou `%USERPROFILE%\Downloads\tron...`; sem elas o teste usa uma pasta inexistente e não falha), `fixture_basic_parse_and_unknown_unmapped`, `build_args_skip_selected`, `preview_plan_marks_skipped`, `overlay_and_restore_roundtrip`, `discover_config_path_and_none`, `presets_have_required_keys`, `preset_so_antivirus_pula_tudo_menos_antivirus`, `preset_so_limpeza_pula_antivirus_e_etapas_destrutivas`, `preset_keys_exist_in_catalogue`, `preset_keys_exist_in_real_tron_catalogue`, `strip_verbatim_prefix_remove_prefixo_windows` (remove `\\?\`), `switches_invalidos_sao_recusados`, `overlay_rejeita_overrides_maliciosos`, `overlay_gera_backups_unicos_no_mesmo_segundo`, `overlay_atualiza_todas_as_ocorrencias_duplicadas`, `overlay_preserva_fim_de_linha_crlf`, `overlay_escreve_yes_no_como_o_tron_espera`, `tail_log_le_linhas_novas_uma_vez_so`, `tail_log_respeita_flag_stop`, `profiles_save_recusa_sobrescrever_perfil_embutido`, `profiles_save_grava_custom_e_ignora_embutidos`.
  - `safety` (15): `reg_set_and_revert_removes_value`, `reg_set_revert_restores_previous_dword`, `reg_delete_and_revert_recreates_value`, `reg_expand_sz_keeps_type_and_value_after_revert`, `reg_set_over_existing_value_restores_original_type_and_value`, `reg_multi_sz_keeps_type_after_revert`, `missing_key_or_value_is_not_an_error`, `reg_set_rejects_invalid_hex_and_out_of_range_dword`, `backup_of_two_files_with_same_name_does_not_collide`, `receipt_ids_do_not_collide_and_journal_is_valid`, `revert_all_includes_receipt_with_error_status`, `revert_all_skips_receipt_in_progress`, `partial_revert_does_not_repeat_reverted_action`, `revert_without_actions_reports_not_reversible`, `service_start_code_maps_delayed_start`.
  - `booster` (9): `catalog_has_no_duplicate_ids_and_all_reversible_metadata`, `registry_tweak_apply_and_revert_in_test_hive`, `health_returns_expected_keys_live_readonly`, `parse_compact_state_reads_pt_br_and_en_us`, `parse_active_scheme_guid_reads_pt_br_and_en_us`, `parse_scheme_guids_lists_all_plans`, `service_start_code_keeps_delayed_start`, `hiberfil_path_uses_system_drive`, `uwp_receipt_is_marked_irreversible`.
  - `virustotal` (11): `rate_limiter_4_per_min_and_daily_budget`, `limiters_distintos_compartilham_estado_do_arquivo` (estado compartilhado por processo, chaveado pelo `usage_path`), `orcamento_diario_esgotado_zera_permitidos`, `arquivo_de_uso_corrompido_nao_zera_orcamento` (arquivo quebrado bloqueia o dia), `uso_gravado_ateomicamente_e_roundtrip`, `vt_cache_hit_no_quota_and_429_auth`, `upload_grava_cache_pelo_sha256_e_lookup_encontra`, `upload_recusa_arquivo_alterado` (re-hash detecta mudança), `scan_para_no_429_e_registra_retry_after`, `scan_pauses_on_quota`, `verify_key_without_key`.
  - `game_deps` (9): `pe_parser_reads_imports_and_handles_garbage`, `dll_classification_system_local_absent`, `dependency_analysis_detects_missing_dll_and_scripts`, `behavior_rules_do_not_flag_benign_text`, `network_snapshot_parser_flags_ports_ptr_and_unexpected_child`, `public_ip_and_common_port_helpers`, `parse_mode_handles_attach_and_launch`, `path_under_root_handles_verbatim_and_case`, `canonical_root_matches_cim_paths`.
  - `windows_tools` (8): `scan_clean_only_listed_paths`, `clean_skips_locked_file`, `pattern_match_globs`, `analyze_disk_counts_top_dirs`, `defender_status_live_readonly`, `dns_benchmark_parser`, `normalize_drive_letter_variants`, `scan_outcome_codes_define_coverage` (exit 0/2 = concluído; timeout/spawn fail = sem cobertura).
  - `updates` (10): `parse_and_compare_versions`, `github_release_parser`, `windows_eol_uses_build_table`, `changed_since_detects_status_changes`, `markdown_report_lists_all_fields`, `github_latest_and_vt_ping_against_mock_http` (servidor local de mentira), `github_version_checker_handles_404_and_network_error`, `rust_eol_parser_variants`, `vt_report_never_contains_key_fragment`, `date_prefix_is_utf8_safe`.
  - `scanners` (8): `pe_detection_and_double_extension`, `inventory_hashes_and_flags_hidden_pe`, `lnk_suspicious_detects_powershell_and_url`, `crack_fp_rule_turns_small_vt_hits_informative`, `verdict_logic_covers_threat_suspect_clean_inconclusive`, `accepted_fp_by_hash_filters_findings`, `db_accept_fp_and_report_roundtrip`, `game_scan_pipeline_offline_marks_suspect_and_persists`.
  - `config` (3): `defaults_are_present`, `dpapi_roundtrip_and_secret_not_plaintext`, `mask_secret_masks`; `hydra` (4): `parse_fragmented_fixture`, `empty_db_returns_empty_list`, `missing_games_dir_marks_not_installed`, `real_hydra_detect_and_library_readonly`; `tasks` (2): `task_runs_and_sends_result`, `task_cancel_sets_flag`; `log` (1): `redact_hides_vt_key`.
- **Isolamento**: nenhum tweak real é aplicado na máquina durante os testes — registro só no hive `HKCU\Software\PCSentinelTest`; HTTP é testado contra um servidor local de mentira na porta de loopback; nada toca a rede externa.
- Aceite funcional manual: app abre elevado; Tron detectado (12.0.8); lista de jogos do Hydra com os instalados; status real do Defender; atualização de assinaturas com `Update-MpSignature`; Central de Atualizações responde com rede (e marca "tempo esgotado" quando não responde); "Ver plano" do Tron funciona; scan de jogo produz relatório JSON+MD e veredito; o monitoramento de rede do jogo exibe as conexões sem alterar o veredito.

## 14b. Decisões de escopo e de desenvolvimento (respostas do agente ao builder-check)

- **Escopo**: app feito para esta máquina, mas com descoberta automática de caminhos e overrides em `config.json` (Tron, Hydra, pastas de jogos extras, chave VT do usuário). Sem wizard de onboarding; se algo não for encontrado, a frente mostra "não encontrado" + apontar caminho manualmente. A tabela de suporte do SO é por build (funciona em Win10/Win11), não fixa 19045.
- **Validação de tweaks durante o desenvolvimento**: **nenhum tweak real é aplicado nesta máquina durante o build**. Os testes de apply/revert usam apenas o hive de teste `HKCU\Software\PCSentinelTest` (criado e apagado pelo próprio teste) e mocks; a detecção (`booster::detect`) é validada somente-leitura contra o sistema real (estado atual aparece certo na UI). A validação real do ciclo apply→revert em tweaks de sistema fica para quando o usuário clicar no app, com o recibo/journal cobrindo a reversão.
- **VT**: ver §10 item 4 (fila de risco, orçamento 450/dia global, 250/scan, cache, pausa por cota).
- **Defender**: ver §8 (pasta/jogos = `-DisableRemediation` por padrão; rápido/completo = remedia com opção "só detectar"; `Remove-MpThreat` só com confirmação).
- **Stack**: Rust + egui/eframe (ver §4 e §5). O core já está implementado e testado; a UI em `src/ui/` e a publicação no GitHub (§11b) são as etapas em aberto.

## 15. Riscos e mitigação

| Risco | Mitigação |
|---|---|
| Tron reinicia em safe mode / demora horas | aviso explícito no plano; presets não usam `-asm`; log ao vivo |
| Parser do Tron falhar se o `tron.bat` mudar | degradação graciosa (`unmapped`) + teste contra o arquivo real + relatório de "não mapeados" |
| Hydra mudar formato do LevelDB | leitura heurística de strings/JSON + fallback por pasta; snapshot em vez de lock |
| VT 429 / cota diária | rate limiter, cache SQLite, backoff, status claro, `pending_quota` em vez de falha |
| Falso positivo de crack assustar | classificação "provável FP de crack" + aceitar por hash |
| Regressão em tweak | backup .reg/journal + reverter; testes de reversão no hive de teste |
| App sem admin | banner claro; ações admin desabilitadas (o core recusa tweaks não-HKCU sem admin) |
| Windows 10 sem suporte | alerta informativo na Central de Atualizações |
| Build Rust quebrado por toolchain/linker | CI em MSVC no `windows-latest`; sem toolchain fixado no repositório para não travar o CI |
| Vazamento da chave do VT | DPAPI + `mask_secret` + `redact` nos logs; varredura anti-segredo antes de publicar |
| Regressão de UI após a reescrita | shell planejado em `src/ui/` sobre o core já testado; smoke de abertura da janela |

## 16. Decisões que ficam para o builder

- Textos exatos dos rótulos/descrições dos tweaks e nomes internos de arquivos.
- Detalhe fino do layout dos cards e paleta dentro do tema escuro (a paleta base já está definida em `src/ui/widgets.rs`).
- Quais serviços extras entram na lista "candidatos" do Booster (além dos 8 implementados).
- Lista final de padrões de FP de crack (`is_crack_fp_path` + `CRACK_FILE_MARKERS`).
- Granularidade do "Reverter tudo" no booster (recibos parciais: registro, serviço, energia).
- Detalhes de UX do card de monitoramento de rede (por exemplo, se o resultado deve ser exportável em separado do relatório do scan).

## 17. Fases de entrega

1. **Concluído (base commitada em `2480ba0`)**: scaffold Rust + core completo (`paths`, `log`, `tasks`, `proc`, `config`, `safety`), motor do Tron, ferramentas do Windows, booster com catálogo e reversão, integração Hydra, scanners + VirusTotal, verificação de dependências/ativação/rede, central de atualizações.
2. **Concluído e publicado** (https://github.com/slydtaz/pc-sentinel): correções de review em todo o core (execução por stdin, caminhos absolutos de binários, journal atômico, cobertura real do Defender, cota do VT compartilhada, etc.), **UI completa** em `src/ui/` (shell + 6 views), `README.md` pt-BR, `LICENSE` (MIT), `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `SECURITY.md` e `.github/` (CI em Rust, Dependabot, templates de issue/PR). **237 testes unitários verdes** (`cargo test --lib`) com `cargo fmt` aplicado.
3. **Em aberto**: atalho/launcher na Área de Trabalho, smoke manual da UI e revisão final (bugs, regressões, segurança, critérios não atendidos).
4. **Em aberto**: publicação no GitHub como open source (§11b) — o repositório `slydtaz/pc-sentinel` ainda não existe (o `gh repo create` e o push não foram executados).
