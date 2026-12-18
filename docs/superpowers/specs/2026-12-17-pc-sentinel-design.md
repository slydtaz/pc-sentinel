# PC Sentinel — Design

Data: 2026-12-17
Status: aprovado - revisado por subagente review (builder-check) em 2026-12-17; ajustes factuais e as 4 decisões em aberto aplicados pelo agente principal

## 1. Intenção e porquê

O MARY quer um app desktop simples, local, em pt-BR, que centralize no PC dele (Windows 10 Pro 19045):
1. **Controle do TronScript** ("tron"): ver/controlar exatamente o que o Tron vai rodar, com opções de pular ferramentas e etapas.
2. **Ferramentas do Windows**: limpeza de temporários, analisador de disco, Microsoft Defender (status/atualizar/escaneamentos, inclusive pasta específica), reparo e rede.
3. **Booster de verdade**: otimizações reais e mensuráveis, com backup e reversão — sem placebo.
4. **Verificação de jogos do Hydra**: descobrir cada jogo instalado e rodar scans pesados (Defender customizado, heurísticas locais, VirusTotal por hash) para achar malware vindo de fontes piratas.
5. **Central de atualizações**: um botão que verifica todas as ferramentas/integrações do app contra as fontes oficiais e avisa o que mudou, gerando um relatório para o MARY mandar mensagem ao agente.

Motivação: ele já usa Tron e Hydra na mão; falta um cockpit único, seguro e reversível, com visibilidade do que acontece.

## 2. Fatos verificados na máquina (2026-12-17)

- SO: Windows 10 Pro, 10.0.19045 (22H2), x64. Sessão atual **não** é admin (precisa auto-elevação UAC).
- Toolchains: PowerShell 7.7 (`pwsh`) + Windows PowerShell 5.1, Python 3.13.15 com tkinter 8.6 e pip, Node, .NET, Rust, git, winget.
- Disco C:: 282 GB usados / 165 GB livres.
- **TronScript v12.0.8 (2025-01-09)** em `C:\Users\MARY\Downloads\tron cleaner\`:
  - executável self-extracting `Tron v12.0.8 (2025-01-09).exe` (398 MB), pasta extraída `tron\` com `tron.bat` (SCRIPT_VERSION=1.2.3), `changelog`, `Instructions -- YES ACTUALLY READ THEM.txt`, `integrity_verification\checksums.txt(.asc)`.
  - `tron\resources\functions\tron_settings.bat` e `stage_0_prep` ... `stage_9_manual_tools`.
  - `tron.bat` já expõe switches de skip: `-sdb` (debloat), `-sap` (app patches), `-scs` (custom scripts), `-scc` (cookies), `-sor` (OneDrive), `-swo` (WSUS offline), `-swu` (Windows Update), `-asm` (autorun em safe mode) etc. Variáveis vistas no config dump: `SKIP_ANTIVIRUS_SCANS`, `SKIP_ADWCLEANER_SCAN`, `SKIP_APP_PATCHES`, `SKIP_CUSTOM_SCRIPTS`, `SKIP_DEBLOAT`, `SKIP_DEBLOAT_UPDATE`, `SKIP_DEFRAG`, `SKIP_DISM_CLEANUP`, `SKIP_EVENT_LOG_CLEAR`, `SKIP_KASPERSKY_SCAN`, `SKIP_MBAM_INSTALL`, `SKIP_ONEDRIVE_REMOVAL`, `SKIP_PAGEFILE_RESET`, `SKIP_TELEMETRY_REMOVAL`, `SKIP_WINDOWS_UPDATES`, `SKIP_WSUS_OFFLINE`.
  - Existe `C:\logs` (provável diretório de log do Tron).
- **Hydra 4.4.3** em `C:\Program Files\Hydra\Hydra.exe` (Electron); dados em `%APPDATA%\hydralauncher\` com `hydra-db\` (LevelDB: `001310.ldb`, `001484.log`, `001485.ldb`), `Assets\steam-*`, `logs\`, `ludusavi\`.
  - `hydra-db` contém caminhos como `C:\Users\MARY\Downloads\hydra games\<Pasta do jogo>\...exe` e log recente indica `gamesCount: 25`.
  - Jogos baixados em `C:\Users\MARY\Downloads\hydra games\` (hoje 3 pastas no disco: `Plague-Inc-Evolved-SteamRIP.com`, `ULTRAKILL-SteamRIP.com`, `Undertale`).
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

- Stack só com o que já existe: Python 3.13 + Tkinter (stdlib), PowerShell 7/5.1, ferramentas nativas do Windows e Tron local. **Sem dependências pip** (zero supply-chain, instalação = copiar pasta).
- Requer UAC para ações administrativas; leitura/visualização funciona sem admin.
- Tempo de execução de Tron/Defender é longo (minutos a horas) → tarefas em background com log ao vivo e botão cancelar.
- APIs públicas: VirusTotal free (4 req/min, 500/dia, upload ≤ 32 MB — arquivos grandes são verificados só por hash); GitHub API sem token (60 req/h) — cachear respostas.
- Documentação de API citada deve ser checada (Context7/docs oficiais) antes de codar VT/GitHub.

## 5. Abordagens consideradas

| | A) Python 3 + Tkinter + PowerShell (escolhida) | B) Tauri (Rust + web) | C) C# WPF/.NET | D) Electron |
|---|---|---|---|---|
| Instalação | zero deps, roda com Python 3.13 já instalado | precisa compilar Rust/Node | build .NET, mais verboso | ~150 MB, Node |
| Velocidade de entrega | alta | média/baixa | média | média |
| UI | escura e organizada via ttk customizado | mais bonita | nativa bonita | bonita |
| Risco | baixo | build/WebView2/empacotamento | médio | alto peso |

**Escolha: A.** O trabalho pesado já é PowerShell/batch/Tron; a UI não precisa de framework web. Sem pip, o app é uma pasta simples e fácil de eu manter/atualizar quando o MARY pedir. B/C dariam UI mais bonita, mas custam bem mais tempo e pontos de falha sem ganho funcional.

## 6. Arquitetura (decisões do agente)

```
C:\Users\MARY\PC-Sentinel\
  Sentinel.bat                  # duplo clique: pythonw sentinel.py (auto-eleva via UAC)
  sentinel.py                   # entrypoint
  app/
    ui.py                       # janela principal, navegação lateral, TaskRunner, tema
    widgets.py                  # Card, ToggleRow, LogPanel, PathPicker, ConfirmDialog, Badge, Toast
    views/  tron_view.py  windows_view.py  booster_view.py  games_view.py
            updates_view.py  settings_view.py
    core/   paths.py config.py proc.py ps.py safety.py tasks.py log.py
            tron.py windows_tools.py booster.py hidra.py scanners.py virustotal.py
            updates.py reports.py
  tests/                        # unittest (stdlib), fixtures sintéticas
  docs/superpowers/{specs,plans}/
  data/  (runtime) config.json cache/ backups/ reports/ logs/ scans.db
```

- **Processo**: toda ação sistemática vira uma `Task` (thread) com estados `idle → running → done/error/canceled`, buffer de log e callback de UI; a UI usa `root.after` para atualizar. Cancelamento = `taskkill /T /F` na árvore do processo.
- **Shell**: `proc.py` executa `pwsh`/`powershell.exe` `-NoProfile -NonInteractive` com scripts embutidos que emitem JSON (`ConvertTo-Json -Depth 6`) — parsing nunca depende de texto de UI do Windows; `-ExecutionPolicy Bypass` só para scripts gerados pelo app em `data/`.
- **Elevação**: `sentinel.py` detecta admin; se não, `ShellExecuteW("runas", pythonw, ...)` e encerra; se negado, abre em modo leitura (banner "sem admin: ações administrativas desabilitadas").
- **Config** (`data/config.json`): caminhos do Tron, pasta de jogos extra, chave VT protegida com **DPAPI** (`CryptProtectData` via ctypes), preferências, whitelist de achados, `esquema_versao`. Logs nunca imprimem segredo.
- **Backup/reversão** (`safety.py`): cada ação que altera o sistema grava um recibo em `data/backups/<ts>/journal.json` (id do tweak, antes/depois, arquivos `.reg` exportados, arquivos copiados) antes de aplicar; "Reverter" aplica o inverso do recibo; "Reverter tudo" itera recibos não revertidos em ordem reversa.
- **Persistência**: `scans.db` (SQLite: scans, achados, cache VT por sha256 com validade 7 dias, jogos, verdictos manuais) + `data/reports/` (JSON + MD/HTML legível).

## 7. Frente 1 — Controle do Tron

- **Descoberta**: config → auto-busca em `Downloads\tron cleaner\tron`, `Downloads\Tron*`, `%USERPROFILE%`, `C:\Tools`, `C:\logs`; identifica a versão real em `resources\functions\initialize_environment.bat` (`TRON_VERSION`/`TRON_DATE`, confirmado pelo revisor) e o `SCRIPT_VERSION` do `tron.bat`. Mostra versão, pasta, e se existe `tron_settings.bat`. Log real: `C:\logs\tron\tron.log` (caminho vem de `LOGPATH`/`LOGFILE` no settings, não hardcoded).
- **Parser** (em `core/tron.py`): lê `resources\functions\tron_settings.bat` + `tron.bat` + `resources\functions\initialize_environment.bat` e extrai:
  - os **20 switches de skip** reais (`-sa -sac -sap -scs -scc -sd -sdb -sdc -sdu -se -sk -sm -sor -spr -str -swu -swo` — cada um com variável `SKIP_*` e switch no bloco `:parse_cmdline_args` do `tron.bat`), mais os switches gerais (`-a`, `-asm`, `-d`, `-e`, `-er`, `-m`, `-np`, `-o`, `-p`, `-pmb`, `-r`, `-upm`, `-udl`, `-v`, `-x`, `-dev`, `-c`), com descrição em inglês vinda do help/settings, default, e a **etapa** afetada (`stage_0..9`) inferida por onde a variável é consultada nos scripts das stages (ex.: `SKIP_KASPERSKY_SCAN` → stage_3_disinfect; `SKIP_DEFRAG` → stage_6_optimize; `SKIP_DEBLOAT` → tron.bat/stage_2).
  - metadados: `TRON_VERSION`, `TRON_DATE`, `LOGPATH`/`LOGFILE`, e lista de ferramentas por stage (varrendo os `.bat` das stages: Kaspersky/KVRT, AdwCleaner, Malwarebytes, Rkill, DISM, SFC, defrag, debloat, WSUS, Windows Update, custom scripts etc.).
  - Se o parser não achar algo, degrada com elegância: mostra o que achou e marca o restante como "não mapeado" (sem inventar opção).
- **Perfis**: "Padrão do Tron", "Só antivírus" (pula debloat/patchs/otimizações), "Só limpeza e privacidade" (pula scans de AV), "Personalizado". Perfis são só conjuntos de flags/skip; podem ser salvos pelo usuário em `data/tron_profiles.json`.
- **Aplicação**: gera a linha de comando `tron.bat` com os switches escolhidos (todos os itens do catálogo têm switch — confirmado: 20 flags de skip + as gerais). O overlay do `tron_settings.bat` fica apenas como fallback para opções sem switch (ex.: `AUTO_REBOOT_DELAY`, `UNICORN_POWER_MODE`), sempre com backup prévio (`tron_settings.bat.bak-<ts>`) e botão "Restaurar settings originais". Nunca altera as stages.
- **Pré-visualização**: "Ver plano": lista o que será executado, o que será pulado e por quê (etapa → ação), avisos (ex.: defrag pulado automaticamente em SSD, Tron pode reiniciar/entrar em modo de segurança, duração típica longa) e o comando final gerado.
- **Execução**: confirmação explícita (checkbox "entendi que o Tron altera o sistema e pode reiniciar"); garante admin; registra recibo; dispara `tron.bat` em console visível (janela nova) + `-a`/flags escolhidas; o app faz tail do log do Tron (detecta o log em `C:\logs` ou na pasta `tron\logs`, com fallback para o stdout capturado) e mostra status "em execução" com botão "Abrir console".
- **Pós-execução**: resumo (duração, exit code, caminho do log, relatório JSON) e histórico em `data/tron_runs.json`.
- **Limite honesto**: "escolher uma pasta específica" para *scan* não é um recurso do Tron (ele limpa/repara o sistema inteiro). Pasta-alvo fica nas Frentes 2 e 4 (Defender custom / VT / jogo). O que o app escolhe no Tron é: onde ele está instalado, onde salvar custom scripts e quais etapas/ferramentas pular.

## 8. Frente 2 — Ferramentas do Windows

- **Limpeza de temporários**: varre categorias fixas e mostra tamanho/contagem por categoria antes de apagar:
  - `%TEMP%` e `C:\Windows\Temp` (só arquivos, nunca pastas em uso), Prefetch, Cache de miniaturas (Explorer), `SoftwareDistribution\Download`, Delivery Optimization (`/Delete /All` via PowerShell `Delete-DeliveryOptimizationCache` ou DISM), `INetCache`, CrashDumps, logs antigos (`C:\Windows\Logs\CBS`? não — só `*.log` de temp do usuário), Lixeira (opcional, `Clear-RecycleBin`), pastas `%LOCALAPPDATA%\Temp`.
  - Apaga só dentro de whitelist de caminhos; pula arquivos bloqueados; relatório do que foi liberado.
- **Analisador de disco**: escolhe pasta/unidade → PowerShell calcula tamanho por subpasta (top 25) e top 25 maiores arquivos; cache do último resultado; sem apagar nada.
- **Microsoft Defender**: status (`Get-MpComputerStatus`), ameaças (`Get-MpThreatDetection`/`Get-MpThreat`), botões: Atualizar assinaturas (`MpCmdRun -SignatureUpdate`), Scan rápido, Scan completo, **Scan em pasta específica** (`MpCmdRun -Scan -ScanType 3 -File <pasta>`), e remoção de ameaças (`Remove-MpThreat` por ID selecionado — somente com confirmação explícita). **Default de remediação (decisão)**: scan rápido/completo seguem o comportamento normal do Defender (remediam) com checkbox "só detectar (não remediar)"; **scan de pasta específica e todo scan da Frente 4 rodam por padrão com `-DisableRemediation` (só detecção)** — o `MpCmdRun` desta máquina suporta a flag (confirmado pelo revisor) — para não quarentenar falso positivo de crack; o usuário pode desmarcar. O relatório separa "detectado" de "posto em quarentena/removido".
- **Reparo e sistema**: criar ponto de restauração (`Checkpoint-Computer`, com nota de que a proteção do sistema precisa estar ligada), `DISM /Online /Cleanup-Image /StartComponentCleanup`, `SFC /scannow` (log ao vivo), `chkdsk` somente leitura (agendável? só leitura), `Optimize-Volume -ReTrim` em SSD / análise em HDD.
- **Rede**: flush DNS, teste de ping/DNS a servidores conhecidos (Cloudflare, Google, Quad9) vs atual, mostrar configuração de adaptadores; reset Winsock/TCP só como opção avançada com aviso de reinício.

## 9. Frente 3 — Booster real (catálogo + reversão)

Catálogo declarativo `core/booster.py` (`Tweak`: id, categoria, título, explicação do efeito real, risco, precisa_admin, precisa_reboot, detect(), apply(), revert()). Cada apply grava recibo antes. Categorias e itens planejados (~30):

1. **Limpeza real**: reusa categorias da Frente 2 (temp, cache, WU, DO, lixeira, dumps) + limpeza de cache de shaders/DirectX (opcional).
2. **Inicialização**: lista Run/RunOnce (HKCU/HKLM, 32/64 bits), pastas Startup, estado em `StartupApproved`; alterna habilitado/desabilitado (reversível pelo próprio Windows? registro + backup).
3. **Serviços**: lista serviços auto não-Microsoft + candidatos conhecidos (`DiagTrack`, `SysMain`, `WSearch`, `dmwappushservice`, `MapsBroker`, `Fax`, `RemoteRegistry`, `RetailDemo`) com estado atual; aplicar = `sc config <n> start= manual|disabled` + recibo do start original; reverter restaura.
4. **Telemetria/privacidade**: desligar DiagTrack, tarefas agendadas de telemetria/CEIP (`\Microsoft\Windows\Application Experience\*`, `Customer Experience Improvement Program`, `Feedback`...), ID de publicidade, histórico de atividades, frequência de feedback. Tudo com recibo (export `.reg`/schtasks).
5. **Energia e jogos**: plano Alto desempenho / Ultimate Performance (`powercfg -duplicatescheme`), desligar Power Throttling (`PowerThrottlingOff=1`), Game Mode ligado (`AutoGameModeEnabled=1`), HAGS ligado (`HwSchMode=2`, precisa reiniciar), desligar aceleração do mouse (opcional), Xbox Game Bar (opcional).
6. **Rede/DNS**: flush DNS; benchmark de latência DNS (1.1.1.1, 8.8.8.8, 9.9.9.9, gateway atual) medindo 5 consultas a domínios populares via .NET `Dns`? (medir latência de ping ao resolvedor); opcional definir DNS do adaptador ativo via `Set-DnsClientServerAddress` com recibo e "voltar automático".
7. **Debloat UWP**: lista pacotes removíveis (nomes amigáveis) com estado; remover selecionados com confirmação; aviso que alguns são reinstaláveis pela Store.
8. **Sistema/compactação**: CompactOS (`compact /compactos:query` → `:always`/`:never`), limpeza de componentes WinSxS (DISM), desligar hibernação (libera `hiberfil.sys`, aviso que afeta inicialização rápida), visual: atraso do menu 0.

Cada item mostra evidência: valor atual lido do sistema ao vivo (não "aplicado" chumbado). Nada de "liberar RAM" ou promessas falsas. Há um painel "Saúde do PC" (uso de RAM, espaço livre, nº de inicialização, Defender, reinício pendente, tempo ligado) lido ao vivo.

## 10. Frente 4 — Jogos (Hydra + scanners)

- **Descoberta do Hydra**: `C:\Program Files\Hydra\Hydra.exe` (versão via `FileVersionInfo`), userData `%APPDATA%\hydralauncher`, pasta padrão de jogos `%USERPROFILE%\Downloads\hydra games` (configurável + detecção de outras pastas via DB).
- **Leitura da biblioteca** (`core/hidra.py`): copia `hydra-db\{*.ldb,*.log,MANIFEST-*}` para snapshot em `data/cache/hydra-snapshot/` (funciona com Hydra aberto), extrai registros JSON dos games (procurando blobs com chaves `folderName`, `executablePath`, `downloadPath`, `title`) de forma tolerante a fragmentação/compactação LevelDB; fallback: walk em `Downloads\hydra games` (pastas → exes). Cruza com o disco: jogo **instalado** = pasta existe; senão "não baixado/removido". Título amigável vem do DB (`title`) ou do nome da pasta; ícone de `Assets\steam-<id>\icon.ico` quando houver.
- **Card por jogo**: título, pasta, tamanho em disco, executáveis principais, último scan (data/veredito), botões: "Escanear", "Ver achados", "Abrir pasta", "Escanear com VirusTotal".
- **Pipeline de scan** (`core/scanners.py`), por jogo ou pasta escolhida:
  1. **Inventário**: walk recursivo; path, tamanho, sha256 (streaming; > 1GB também, com opção "pular arquivos > X GB"), detecção de PE (`MZ` + PE header), assinatura Authenticode dos `.exe/.dll` (via PowerShell em lote), extensões de risco (`.exe .dll .scr .pif .com .bat .cmd .ps1 .vbs .vbe .js .jse .wsf .hta .lnk .msi .jar`), nomes suspeitos, executáveis ocultos/de sistema.
  2. **Heurísticas locais**: dupla extensão, arquivo PE com extensão não-PE, `.lnk` apontando para PowerShell/cmd/URL, executáveis não assinados fora de pastas de runtime conhecidas (Unity/steam emu são comuns em jogo pirata → severidade informativa), scripts de "crack/trainer" (informativo).
  3. **Microsoft Defender**: scan customizado na pasta do jogo com **`-DisableRemediation` por padrão** (decisão: detectar, não quarentenar, para não apagar FP de crack; o usuário pode desmarcar) e coleta das detecções do histórico (`Get-MpThreatDetection`) no período do scan. Remediação só depois, item por item, com confirmação.
  4. **VirusTotal (decisão de escopo e orçamento)**: o alvo do VT **não é todo arquivo** — é o conjunto de arquivos "de risco": PEs (`.exe/.dll/.scr/.pif/.com/.msi/.jar`) + extensões de risco (`.bat .cmd .ps1 .vbs .vbe .js .jse .wsf .hta .lnk`) + arquivos sem assinatura válida. Nos 3 jogos instalados isso dá ~411 arquivos (de 1241 totais, 5,4 GB), ~1,7 h a 4 req/min — os demais (~830 arquivos de dados) só entram com o toggle "incluir todos os arquivos" (default OFF). Mecânica: para cada sha256 da fila → `GET /api/v3/files/{sha256}` com **cache SQLite** (veredito 7 dias; "desconhecido" 24 h — cache hit não consome cota). **Orçamento global diário** de 450 requisições (margem de 50 sobre o teto de 500/dia do free tier), configurável; **teto por scan** de 250 consultas (configurável). Ao estourar qualquer teto, o scan **pausa com status "pendente por cota"** (progresso salvo em `scans.db`, botão "Continuar depois") em vez de falhar — nunca um scan que não termina. Desconhecidos com upload autorizado e ≤ 32 MB entram numa fila de upload separada (subtrai do mesmo orçamento); > 32 MB: só hash. Rate limiter 4/min com espera, backoff exponencial em 429, status claro. Relatório: `malicious`/`suspicious`/`undetected`/`harmless` por arquivo + engines + link `virustotal.com/gui/file/<sha256>`. **Nunca** envia o arquivo sem consentimento explícito. Progresso e badges contam em "arquivos da fila VT" (ex.: 123/411), não nos 1241.
  5. **Scanners externos**: detecta produtos AV instalados (`root\SecurityCenter2\AntiVirusProduct`) e mostra; integração com o Tron (Frente 1) como scan pesado adicional; não inventa CLI de terceiros que não esteja instalado.
  6. **Veredito**: `Ameaça` (Defender detectou ou VT ≥ 1 engine relevante), `Suspeito` (heurística média ou VT suspeito), `Limpo`, `Inconclusivo` (ex.: sem VT key e Defender não rodou). **Falsos positivos de crack**: se o arquivo for PE de emulação/crack conhecido (`steam_api*.dll`, `steamclient`, `ColdClient`, `Goldberg`, `CODEX`, `RUNE`, `TENOKE`...), achados de 1–3 engines viram "provável FP de crack (informativo)" e o usuário pode marcar "Aceitar" por sha256 (fica no `scans.db` e some do veredito).
  7. **Relatório** JSON + MD por scan em `data/reports/`; histórico em `scans.db`.

### 10c. Verificação de dependências, ativação e rede (adição pedida pelo usuário em 2026-12-17)

O jogo pode estar limpo e, ao ser ativado, carregar um payload externo ou vazar dados. O scan de jogo ganha uma etapa `core/game_deps.py`:

- **Dependências PE (estático, sem executar nada)**: parser PE em Python puro (DOS → PE → OptionalHeader → DataDirectory[IMPORT] → import descriptors) para cada `.exe/.dll` do jogo: lista DLLs importadas; classifica em `sistema` (allowlist `kernel32`, `user32`, `advapi32`, `ntdll`, `ole32`, `shell32`, `d3d11`, `dxgi`, `xinput*`, `msvcp*/vcruntime*/ucrtbase`, `api-ms-win-*`, `ext-ms-*`, etc.), `local` (presente na pasta do jogo) e `ausente` (import não resolvido na pasta → será buscado no System32/PATH; risco de DLL hijack se o nome não é de sistema → achado `medio`). DLLs importadas de caminho incomum ou nomes fora do padrão → `baixo/informativo`.
- **Ativação / scripts / instaladores**: varre a pasta por `.bat .cmd .ps1 .vbs .vbe .js .jse .wsf .hta .lnk .url .reg .inf` e instaladores/redistribuíveis (`*setup*.exe`, `*redist*`, `vcredist*`, `dxsetup*`, `dxwebsetup*`, `PhysX*`, `oalinst*`, `*unins*`, ativadores/cracks). Lê scripts e strings de PEs suspeitos e procura assinaturas de:
  - **download/execução remota**: `Invoke-WebRequest`, `DownloadFile`, `DownloadString`, `WebClient`, `Start-BitsTransfer`, `certutil -urlcache/-decode`, `bitsadmin`, `mshta`, `rundll32`/`regsvr32` com `http`, `powershell -enc/-e` + `FromBase64String`/`iex`, `curl/wget` com URL;
  - **persistência**: `schtasks /create`, `reg add ...\CurrentVersion\Run`, cópia para `AppData`/`Startup`, `sc create`, `New-Service`, atalho `.lnk` apontando para `powershell/cmd/mshta/wscript/URL`;
  - **evasão/defesa**: `Add-MpPreference -ExclusionPath`, `Set-MpPreference -DisableRealtimeMonitoring`, `netsh advfirewall ... state off`, `bcdedit ... testsigning`, `vssadmin delete shadows`;
  - **coleta/exfiltração**: referências a `Login Data`/`Cookies`/`Local State`/`wallet.dat`, clipboard, POST para webhook Discord/Telegram/raw IP/encurtador/pastebin/ngrok, envio de arquivos.
  - **URLs/domínios/IPs** extraídos de scripts/configs → lista de indicadores; reputação opcional via VirusTotal URL (`GET /api/v3/urls/{id}`, id = base64url da URL sem padding; consome o mesmo orçamento VT) — nunca envia nada.
  - **Instaladores/redistribuíveis embutidos**: assinatura Authenticode (mesma coleta em lote dos PE); `NotSigned` em instalador = achado `baixo` (redistribuível legítimo costuma ser assinado), ativador/script que baixa algo = `alto`.
- **Rede em execução (com consentimento explícito do usuário)**: botão **"Monitorar rede do jogo"** — duas formas: (a) iniciar o executável principal do jogo e monitorar por N segundos (padrão 120 s); (b) anexar ao jogo que o usuário já abriu pelo Hydra (encontra processos cujo caminho está dentro da pasta do jogo). A cada 2 s roda `Get-NetTCPConnection` + `Get-Process`/CIM (pai/filho) filtrando a árvore de processos do jogo → registra `(pid, processo, ip remoto, porta, host reverso, primeira/última vez)`. Sinaliza `suspeito`: porta remota fora da lista comum de jogos/Steam/HTTP(S) (80/443/3074/27000-27050/3478-3480/4379/4380/27036/27031-27036/50000-50100/etc.), IP sem PTR, conexão de processo filho inesperado (`cmd`, `powershell`, `wscript`, `mshta`, `rundll32`, `curl`, `certutil`...). Resultado entra no relatório do scan (`network` no JSON) e no histórico.
- **Integração no veredito**: achado `alto` de ativação/downloader/evasão → veredito no mínimo `Suspeito`; rede suspeita confirmada → `Suspeito`/`Ameaça` conforme padrão; dependência ausente/incomum = informativo/`baixo` (não muda veredito sozinho). Tudo com o mesmo sistema de "aceitar FP de crack" por hash/caminho.
- **UI**: no card do jogo, botão "Dependências e comportamento" abre painel com: grafo textual de dependências (quais DLLs cada exe usa, quais faltam), achados de ativação/evasão/exfiltração, lista de URLs/IPs, e botão "Monitorar rede do jogo" (iniciar por 120 s ou anexar ao já aberto). Nada é executado sem o usuário clicar e confirmar.

## 11b. Open source / GitHub (adição pedida pelo usuário em 2026-12-17)

- Repositório público **`slydtaz/pc-sentinel`** (conta `slydtaz`, `gh` CLI autenticado), visível como 100% código aberto.
- Arquivos: `LICENSE` (MIT), `README.md` (pt-BR, o que faz, como instalar/rodar, limites honestos, como contribuir, como configurar VT key, política de segurança), `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md` (Contributor Covenant), `SECURITY.md` (como reportar vulnerabilidade), `.github/ISSUE_TEMPLATE/bug_report.yml`, `feature_request.yml`, `config.yml`, `.github/PULL_REQUEST_TEMPLATE.md`, `.github/dependabot.yml` (ecossistemas `github-actions` e `pip`, schedule semanal, grupos), `.github/workflows/ci.yml` (windows-latest: `compileall` + `unittest`, Python 3.13, disparo em push/PR), `.github/workflows/codeql.yml` (opcional se publico), `requirements-dev.txt` (só ferramentas de dev opcionais: `ruff`, `pyinstaller` — runtime continua zero deps), `pyproject.toml` (metadados).
- Configurações do repo: descrição, topics (`windows`, `security`, `antivirus`, `optimization`, `hydra-launcher`, `tronscript`, `python`, `tkinter`, `open-source`), Issues habilitado, Discussions? (opcional), labels de triagem padrão (bug, enhancement, documentation, good first issue, help wanted, question, dependencies, security), PRs squash, Dependabot alerts (padrão em público), página de segurança.
- **Cuidado com dados pessoais no push**: `data/` (config, chaves DPAPI, backups, relatórios, scans.db, logs) fica no `.gitignore`; nenhum segredo, nenhum caminho de máquina em código (só exemplos em docs); varredura final `git grep` por token/64-hex antes de publicar.
- Publicação: criar repo com `gh repo create slydtaz/pc-sentinel --public --source=. --remote=origin --push`; depois aplicar labels/templates/workflows e verificar com `gh repo view`, `gh api` (dependabot, actions).

## 11. Frente 5 — Central de Atualizações

Botão mestre **"Verificar todas as atualizações"** (`core/updates.py`, checkers paralelos, timeout curto, offline tolerado → status "sem conexão"):

| Integração | Local | Fonte oficial | Comparação |
|---|---|---|---|
| TronScript | versão em `resources\functions\initialize_environment.bat` + data | GitHub Releases `bmrf/tron` (último release/tag + data) | versão local < remota → "atualização disponível" (no review de 2026-12-17: local 12.0.8, remoto v13.0.0) |
| Hydra | `Hydra.exe` FileVersion (4.4.3) | GitHub Releases `hydralauncher/hydra` | idem (no review: local 4.4.3, remoto v5.0.2) |
| VirusTotal API | chave configurada + último teste | ping `GET /api/v3/files/<hash fixo>` autenticado (200/401/429) | status de saúde; aviso se 401/429 |
| Microsoft Defender | `AMEngineVersion`, assinatura, data | `Get-MpComputerStatus` + idade > 3 dias = desatualizado; botão atualizar | status |
| Windows | build detectado ao vivo (`CurrentBuild`/`UBR`, ex. 19045) | tabela embutida de suporte por build (Win10 22H2 EOL 14/10/2025; ESU até 13/10/2026; Win11 23H2/24H2/25H2 datas próprias) | alerta "SO sem suporte/sem ESU" |
| Python (runtime) | 3.13.15 | `endoflife.date/api/python.json` (última 3.x) | informativo |
| PowerShell | 7.7 | GitHub Releases `PowerShell/PowerShell` | informativo |
| Tron `checksums.txt` | hash local do pacote? | opcional | informativo |

- Resultado salvo em `data/updates-last.json`: por item `{id, nome, instalado, disponivel, status: ok|desatualizado|atualizacao_disponivel|nao_configurado|erro, detalhe, url, verificado_em}`.
- UI: lista com badges; se algo mudou desde a última verificação, banner "N integrações mudaram"; botões **"Copiar relatório (para a IA)"** (markdown no clipboard — o MARY cola na mensagem) e "Abrir pasta de relatórios".
- Isso é só verificação/aviso; o app **não** atualiza nada sozinho (atualização é decisão do MARY + agente, como ele pediu).

## 12. UI/UX

- Janela única 1180×760 (mín. 1000×680), tema escuro (fundo #0F141B, cards #171E28, acento #4F9CF9, verde/amarelo/vermelho para status), ttk estilizado.
- Sidebar esquerda com: **Tron**, **Windows**, **Booster**, **Jogos**, **Atualizações**, **Configurações**; rodapé com status "Admin / Sem admin" e versão do app.
- Cada frente: cabeçalho com estado resumido + cards; tarefas longas abrem um painel de log inferior (monospace, auto-scroll, botão Cancelar, indicador de progresso indeterminado).
- Diálogos de confirmação com resumo do que será alterado; ações destrutivas em vermelho; resultados sempre em pt-BR com números reais (`MB/GB`).
- Toasts/linha de status para feedback rápido ("Assinaturas atualizadas", "Nada a atualizar").

## 13. Segurança e reversibilidade

- Whitelist de caminhos apagáveis; nunca `rmdir /s` fora de temp do usuário/Windows e caches listados.
- Backup obrigatório antes de tweak (`.reg` exportado + `journal.json`); botão "Reverter" por item e "Reverter tudo".
- Tron: backup do `tron_settings.bat`, plano visível antes de executar, confirmação dupla.
- API key do VT via DPAPI; mascarada na UI; nunca em log/relatório.
- Subprocessos sem shell injection: argumentos em lista, caminhos citados; scripts PowerShell gerados em `data/scripts/`.
- Ações externas/irreversíveis (rodar Tron, remover pacote Appx, limpar lixeira, quarentena) têm confirmação explícita do usuário na UI.

## 14. Testes e critérios de aceite

- `python -m unittest discover tests` cobre:
  - parser do Tron com fixture sintética + verificação somente-leitura contra o `tron.bat`/`tron_settings.bat` reais (espera ≥ 10 SKIPs, switches mapeados, stages detectadas);
  - parser do Hydra: fixture sintética de LevelDB-like + smoke contra cópia real do `hydra-db` (espera ≥ 1 jogo instalado encontrado e 3 pastas em `Downloads\hydra games`);
  - VirusTotal: rate limiter (4/min), cache, resposta 429, parsing de resposta mock; DPAPI round-trip da chave (se disponível);
  - updates: comparação de versões (semver simplificado) e montagem do relatório com mocks HTTP;
  - safety: aplicar/reverter recibo de registro num hive de teste HKCU\Software\PCSentinelTest e limpar depois;
  - scanners: heurísticas (dupla extensão, lnk suspeito, PE oculto, crack FP) com arquivos temporários sintéticos.
- Smoke: `compileall`, import de todos os módulos, e abrir a janela (criar e fechar via `root.after` em modo withdraw) sem exceção.
- Aceite funcional manual: app abre elevado; Tron detectado (12.0.8); lista de jogos do Hydra com 3 instalados; status do Defender real; Central de Atualizações responde com rede; botão "Ver plano" do Tron funciona.

## 14b. Decisões de escopo e de desenvolvimento (respostas do agente ao builder-check)

- **Escopo**: app feito para esta máquina, mas com descoberta automática de caminhos e overrides em `config.json` (Tron, Hydra, pastas de jogos extras, chave VT do usuário). Sem wizard de onboarding; se algo não for encontrado, a frente mostra "não encontrado" + apontar caminho manualmente. A tabela de suporte do SO é por build (funciona em Win10/Win11), não fixa 19045.
- **Validação de tweaks durante o desenvolvimento**: **nenhum tweak real é aplicado nesta máquina durante o build**. Os testes de apply/revert usam apenas o hive de teste `HKCU\Software\PCSentinelTest` (criado e apagado pelo próprio teste) e mocks; a detecção (`detect()`) é validada somente-leitura contra o sistema real (estado atual aparece certo na UI). A validação real do ciclo apply→revert em tweaks de sistema fica para quando o MARY clicar no app, com o recibo/journal cobrindo a reversão.
- **VT**: ver §10 item 4 (fila de risco, orçamento 450/dia global, 250/scan, cache, pausa por cota).
- **Defender**: ver §8 (pasta/jogos = `-DisableRemediation` por padrão; rápido/completo = remedia com opção "só detectar"; `Remove-MpThreat` só com confirmação).

## 15. Riscos e mitigação

| Risco | Mitigação |
|---|---|
| Tron reinicia em safe mode / demora horas | aviso explícito no plano; padrão não usar `-asm`; log ao vivo |
| Parser do Tron falhar se o tron.bat mudar | degradação graciosa + teste contra arquivo real + relatório de "não mapeados" |
| Hydra mudar formato do LevelDB | leitura heurística de strings/JSON + fallback por pasta; snapshot em vez de lock |
| VT 429 / cota diária | rate limiter, cache, backoff, status claro |
| Falso positivo de crack assustar | classificação "provável FP de crack" + aceitar por hash |
| Regressão em tweak | backup .reg/journal + reverter; testes de reversão |
| App sem admin | banner claro; ações admin desabilitadas |
| Windows 10 sem suporte | alerta informativo na Central de Atualizações |

## 16. Decisões que ficam para o builder

- Textos exatos dos rótulos/descrições dos tweaks e nomes internos de arquivos.
- Formato fino de layout dos cards e paleta exata dentro do tema escuro.
- Quais serviços extras entram na lista "candidatos" do Booster (além dos citados).
- Estratégia concreta de parsing do `tron.bat` (regex vs seções) — desde que testada contra o arquivo real.
- Lista final de padrões de FP de crack.
- Estrutura interna exata do snapshot LevelDB (regex JSON vs leitura de blocos SSTable).

## 17. Fases de entrega

1. Esqueleto do app + tema + core (proc/ps/tasks/config/safety/log) + launcher elevado.
2. Frente 1 Tron (parser, perfis, plano, execução, backup/restauração) + testes.
3. Frente 2 Windows (limpeza, disco, Defender, reparo, rede) + testes.
4. Frente 3 Booster (catálogo + reversão) + testes.
5. Frente 4 Jogos (Hydra + scanners + VT + relatórios) + testes.
6. Frente 5 Atualizações + Configurações + README + polimento visual.
7. Revisão final (subagente review), correções, smoke + testes, atalho na área de trabalho.
