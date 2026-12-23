# Pesquisa — Utilitários avançados, gamers e gerenciamento de componentes

> **Data:** 2026-12-22 · **Escopo:** PC Sentinel (`feature/desktop-react-ui-v1.4.0-beta.1`) · **Tipo:** pesquisa/documentação (sem código)
> **Pedido de origem:** “quero que ele seja capaz de atualizar instalar certos componentes” + catálogo de utilitários avançados para gamers/power users.
> **Restrições respeitadas:** nenhum arquivo fora deste foi alterado; nenhum `winget install/upgrade` real; nenhum registro/serviço/sistema tocado; nenhum commit/push.

---

## 1. Resumo executivo e metodologia

### 1.1 Resumo executivo

O pedido “instalar/atualizar componentes” é **tecnicamente viável e de alto valor** no PC Sentinel, e a melhor via é o **Windows Package Manager (`winget`)**, já presente no Windows 10 1809+ / 11 / Server 2025 via *App Installer*. Três achados mudam o desenho:

1. **O CLI `winget` v1.30 não tem saída JSON** — só `--output-locale` (BCP47). Parsear a tabela de texto é frágil (o CLI traduz colunas por locale e muda a largura). A rota confiável de dado estruturado é o **módulo PowerShell `Microsoft.WinGet.Client`** (`Get-WinGetPackage` → objetos `PSInstalledCatalogPackage` com `IsUpdateAvailable`, `InstalledVersion`, `AvailableVersions`) e/ou **`winget export -o arquivo.json`** (schema `https://aka.ms/winget-packages.schema.2.0.json`).
2. **O repositório comunitário `winget` é uma lista de *manifestos YAML*, não de binários.** O instalador vem do servidor do fornecedor e o cliente confere o **SHA-256 do manifesto** antes de rodar. Isso significa que o PC Sentinel **não deve** reimplementar o download: deve **delegar ao `winget`**, que já valida hash, assinatura e política.
3. **Existe um “ponto cego” real e mensurável:** ao rodar `winget export` numa máquina comum, mais de cem instalados apareceram como *“Pacote instalado não disponível em nenhuma fonte”* (Office LTSC, DaVinci Resolve, NVIDIA drivers, Visual C++ 2005/2012/2013, Edge, Samsung Magician, AnyDesk, Python… ). Logo, “detectar que há atualização” via `winget` **não cobre** boa parte do software de terceiros. O detector precisa ter um segundo caminho (descritor ARP/inventário) e dizer com honestidade *“não verificável”* em vez de *“atualizado”*.

Sobre utilitários avançados, a conclusão é de **duas categorias distintas**:

- **A implementar nativamente** (APIs/CLI oficiais do Windows, leitura ou ação reversível): diagnóstico de disco/energia/boot, inventário de drivers, recursos opcionais do Windows, conexões de rede, inicialização, tarefas agendadas, serviços, planos de energia, sensoriamento de GPU via `nvidia-smi`.
- **A *instalar* e recomendar** (ferramentas de terceiros que o app não deve reimplementar): HWiNFO, CPU-Z, GPU-Z, CrystalDiskInfo/Mark, LatencyMon, Sysinternals (Autoruns, Process Explorer, TCPView, RAMMap), SUMO, simplewall, WizTree/TreeSize, DDU/NVCleanstall, RTSS/Afterburner. O valor do PC Sentinel aqui é **curadoria + instalação segura + diagnóstico aberto a ferramenta certa**, não reescrita.

O item de **maior retorno e menor risco** é um **catálogo curado de componentes com “Instalar/Atualizar” via `winget`**, porque resolve o pedido literal do usuário e reaproveita um validador de cadeia de suprimentos já auditado pela Microsoft.

### 1.2 Metodologia

- **Leitura do repositório** (somente leitura): `AGENTS.md`, `docs/agents-wiki/{README,01,02,03,04}.md`, `src/core/{windows_tools,booster,updates,health_snapshots,protection,proc,safety,uninstaller,hydra,tron_update,selfupdate}.rs`, `src-tauri/src/commands.rs`, `apps/desktop/web/src/features/*`.
- **Documentação oficial**: Microsoft Learn (winget, Sysinternals, powercfg, WinSAT, DISM, DriverStore, hosts, NRPT, DirectX/D3D), repositórios oficiais (`microsoft/winget-cli`, `microsoft/winget-pkgs`), sites oficiais dos fabricantes (Resplendence/LatencyMon, CrystalMarkInfo, HWiNFO, TechPowerUp, NVIDIA, Eclipse/SUMO, Wagnardsoft, henrypp/simplewall).
- **Verificação empírica local** (somente leitura, 2026-12-22, Windows com `winget v1.30.320`): todos os IDs de pacote citados foram conferidos com `winget show --id <ID> --exact --source winget --accept-source-agreements --disable-interactivity`. Marcador **[v]** = existe (exit 0, verificado). A lista de IDs **testados e inexistentes** com a grafia citada está na §3.6 — nenhum ID entra no catálogo curado sem reconfirmação na data da implementação.
- **Nada foi instalado, atualizado, elevado nem removido.** `winget search/show/export` e `winget export` para arquivo temporário (removido em seguida) são operações de leitura.

> ⚠️ Nota de locale: o `winget` instalado nesta máquina responde em **português** (`winget list --help` traduz as opções). Qualquer parser de texto deve ser evitado por esse motivo — mais um argumento para o módulo PowerShell.

---

## 2. Baseline — o que o PC Sentinel já tem (leitura do código)

| Área | Já existe (arquivo:linha aprox.) | Lacuna |
|---|---|---|
| Temp/limpeza | `windows_tools::{scan_temp, clean_temp, recycle_bin_info}` | — |
| Disco/SMART | `windows_tools::disk_health` via `Get-PhysicalDisk`; `analyze_disk` (top dirs) | Leituras SMART *por disco* (temperatura, desgaste NVMe), `Get-StorageReliabilityCounter`, crystal disk mark |
| Eventos | `recent_critical_events` (log de sistema) | Tempo de boot (`Kernel-Boot`/Performance logs), `Reliability Monitor` (WMI `Win32_ReliabilityRecords`) |
| Rede | `dns_flush` (ipconfig /flushdns), `dns_benchmark` (4 resolvedores), `net_config` (adaptadores/DNS/IP/link speed), `reset_winsock` | Conexões/processos (netstat/TCPView), consumo por processo, editor de `hosts`, traceroute, DHCP, cache ARP/ND |
| Booster (tweaks) | `booster.rs` — 34 tweaks com recibo/reversão; categorias Interface/Jogos/Privacidade/Rede/Serviços/Sistema; `power_throttling_off`, `game_mode`, `game_dvr_off`, `game_capture_off`, `mouse_accel_off` já existem | Timer resolution, MSI mode, HAGS, core parking, ISLC/standby list, prioridade de processo, fullscreen optimizations, Game Bar, plano Ultimate Performance |
| Energia | `PowerHigh` (High Performance) | Ultimate Performance, `powercfg /requests`, `/batteryreport`, `/sleepstudy`, `/energy`, `/lastwake`, `/waketimers` |
| Updates | `updates.rs` — Windows/Defender/VT/Rust/PowerShell/PC Sentinel/Tron; `updates_last.json` + Markdown | **Nada de gerenciador de pacotes**: falta `winget list/upgrade/install`, `winget configure`, export/import, Detecção de pacotes desatualizados de terceiros |
| Desinstalador | `uninstaller.rs` — inventário **somente leitura** (HKCU/HLM 32/64) | Nada de remoção (bloqueado por regra 03) |
| Inicialização | `startup.rs` — Run/StartupApproved/pastas, toggle com recibo | Tarefas agendadas, serviços, drivers, WMI, Winlogon, AppInit, Browser Helper Objects (cobertura do Autoruns) |
| Rede/Proteção | `game_deps::monitor_network`, `virustotal.rs` (pool de chaves DPAPI, rate limit) | — |
| Trampos | `tron_update.rs` (URL oficial + SHA-256 + 7-Zip), `selfupdate.rs` (SHA-256 + script) | **Padrão de referência** para o instalador winget (mesma forma: hash + backup + confirmação) |
| Telas | Proteção, Tron, Windows, Booster, Jogos, Atualizações, Aplicativos, Configurações | Falta tela dedicada “Componentes” |

**Três padrões do próprio código que o novo módulo deve seguir:**
1. `proc::run_ps_json(script, params, timeout)` + parser puro testável separado (`parse_disk_health`, `parse_critical_events`, `parse_dns_benchmark`).
2. Confirmação digitada no **core**, nunca na UI: `ConfirmState::typed` com `CONFIRMAR`/`APAGAR` (ver `src/ui/widgets.rs`).
3. Recibo em `data/backups` para qualquer mudança reversível (`safety.rs`), com bloqueio do switch quando não há recibo.

---

## 3. Catálogo priorizado por área

Esforço: **P** = < 1 dia · **M** = 1–3 dias · **G** = > 3 dias.
Admin: **não** / **sim** / **parcial**. Confirmação: **—** (só leitura) · **CONFIRMAR** · **APAGAR**.

### 3.1 Gerenciamento de componentes (instalar/atualizar) — **prioridade máxima**

| Item | O que faz | Referência | Como integrar (core → comando → UI) | Risco / Revers. / Conf. / Admin | Esforço | Tela | Já existe? |
|---|---|---|---|---|---|---|---|
| **Catálogo curado de componentes via winget** | Instalar/atualizar pacotes com ID fixo e fonte `winget` | [winget install](https://learn.microsoft.com/en-us/windows/package-manager/winget/install), [winget-pkgs](https://github.com/microsoft/winget-pkgs) | `core::winget` (novo) → `components_install(id, confirmation)` / `components_upgrade(id, confirmation)` → `components_snapshot()` → tela **Componentes** | Baixo / reversível via `winget uninstall` / **CONFIRMAR** / parcial (machine-scope pede admin) | **M** | Componentes | ❌ (não existe) |
| **Detecção de winget + fontes + versão** | `winget --version`, `winget source list`, política via `winget --info` | [source](https://learn.microsoft.com/en-us/windows/package-manager/winget/source), [troubleshooting](https://learn.microsoft.com/en-us/windows/package-manager/winget/troubleshooting) | `core::winget::detect()` → `components_snapshot()` | — / — / **—** / não | **P** | Componentes | ❌ |
| **Status por componente: instalado / atualizável / desconhecido** | Compara versão instalada × disponível | `Get-WinGetPackage` (módulo `Microsoft.WinGet.Client`) ou `winget list --upgrade-available` + `winget export` | `core::winget::status(catalog)` → DTO | — / — / **—** / não | **M** | Componentes | ❌ |
| **Atualizar tudo (`--all`)** | Atualiza todos os pacotes com update pendente | `winget upgrade --all` | Comando separado, **fora** do botão “atualizar tudo” genérico | Médio / reversível por versão / **CONFIRMAR** / sim | **M** | Componentes | ❌ |
| **Exportar/importar lista de pacotes** | Backup/restauração do perfil de programas | [export](https://learn.microsoft.com/en-us/windows/package-manager/winget/export), [import](https://learn.microsoft.com/en-us/windows/package-manager/winget/import) | `components_export(path)` / `components_import(path, confirmation)` | Baixo / reversível / **CONFIRMAR** / não | **P** | Componentes | ❌ (o `backup_export` do app é de *config*, não de pacotes) |
| **Microsoft Store (fonte `msstore`)** | Instalar/extensões de codecs e apps da Store | `winget install --id <ProductId> -s msstore` | Mesmo pipeline, `source = msstore` | Baixo / **CONFIRMAR** / parcial (loja pode pedir conta) | **P** | Componentes | ❌ |
| **Chocolatey** | Gerenciador comunitário alternativo | [Chocolatey security](https://docs.chocolatey.org/en-us/information/security) | **Não integrar**; opcionalmente *detectar* e avisar | **Alto** (packages “Trusted” pulam revisão humana; `allowEmptyChecksumsSecure` ligado por padrão) / — / — / sim | — | — | ❌ |
| **Instalar MSI/EXE oficial com SHA-256** | Baixar de URL oficial, validar hash, rodar instalador | `winget hash`, [return codes](https://github.com/microsoft/winget-cli/blob/master/doc/windows/package-manager/winget/returnCodes.md) | Reaproveitar o padrão de `tron_update`/`selfupdate`: URL allowlist + SHA-256 + recibo | Médio / reversível só com uninstall / **CONFIRMAR** / parcial | **G** | Componentes | Parcial (padrão existe, fluxo novo não) |
| **winget configure (DSC)** | Declarar estado desejado do PC em um arquivo `.dsc.winget` | [configure](https://learn.microsoft.com/en-us/windows/package-manager/winget/configure), [configuration/check](https://learn.microsoft.com/en-us/windows/package-manager/winget/configuration/check) | Somente leitura do arquivo gerado; execução manual documentada | Médio / — / **CONFIRMAR** / sim | **G** | Componentes | ❌ |
| **Pinos (`winget pin`)** | Congelar versão de um pacote | [pinning](https://learn.microsoft.com/en-us/windows/package-manager/winget/pinning) | `components_pin/unpin` | Baixo / reversível / **CONFIRMAR** / não | **P** | Componentes | ❌ |
| **winget download (offline)** | Baixar instaladores sem instalar | `winget download` | Baixo valor para usuário final | Baixo / — / — / não | **P** | Componentes | ❌ |
| **Detecção de pacotes desatualizados fora do winget** | Achar programas desatualizados que o winget não conhece | [SUMO](https://eclipse.dev/sumo/) (Eclipse Foundation) | Leitura do inventário ARP + heurística de data/publisher; **nunca** baixar e instalar automaticamente | Baixo (leitura) / — / — / não | **G** | Atualizações | ❌ |

### 3.2 Diagnóstico, telemetria e desempenho de hardware

| Item | O que faz | Referência | Como integrar | Risco / Rev. / Conf. / Admin | Esf. | Tela | Já existe? |
|---|---|---|---|---|---|---|---|
| **SMART/NVMe por disco (contadores de confiabilidade)** | Temperatura, desgaste, horas de uso, erros | [Get-StorageReliabilityCounter](https://learn.microsoft.com/en-us/powershell/module/storage/get-storagereliabilitycounter) | `core::windows_tools::storage_reliability()` → `windows_snapshot` | — / — / **—** / não | **P** | Windows | Parcial (`disk_health` usa `Get-PhysicalDisk`) |
| **CrystalDiskInfo / CrystalDiskMark** | Referência: leitura de SMART e benchmark de disco | [crystalmark.info](https://crystalmark.info/en/software/crystaldiskinfo/) | Instalar via winget **[v] `CrystalDewWorld.CrystalDiskInfo` / `.CrystalDiskMark`**; rodar o Mark com consentimento | Médio (benchmark satura o disco) / — / **CONFIRMAR** / não | **P** | Componentes/Windows | ❌ |
| **HWiNFO** | Sensores em tempo real (CPU/GPU/RAM/disco) | [hwinfo.com](https://www.hwinfo.com/) | Instalar via winget **[v] `REALiX.HWiNFO`**; o app **não** integra o driver dele (kernel driver) | Baixo (só instalar) / — / **CONFIRMAR** / não | **P** | Componentes | ❌ |
| **CPU-Z / GPU-Z** | Inventário detalhado de CPU/GPU, clocks, cache | [cpuid.com](https://www.cpuid.com/softwares/cpu-z.html), [techpowerup.com/gpuz](https://www.techpowerup.com/gpuz/) | Instalar via winget **[v] `CPUID.CPU-Z` / `TechPowerUp.GPU-Z`** | Baixo / — / **CONFIRMAR** / não | **P** | Componentes | ❌ |
| **LatencyMon (DPC/ISR)** | Diagnóstico de latência de driver/áudio | [resplendence.com/latencymon](https://www.resplendence.com/latencymon) | Instalar via winget **[v] `Resplendence.LatencyMon`**; **não** reimplementar DPC/ISR | Baixo / — / **CONFIRMAR** / não | **P** | Componentes | ❌ |
| **Latência DPC/ISR nativa** | Medir latência de timer, page faults | `NtQueryTimerResolution`, ETW | `core::diag::dpc_latency()` via `NtQueryTimerResolution` (só resolução) e log de eventos `Microsoft-Windows-Diagnostics-Performance` | Baixo / — / **—** / não | **M** | Windows | ❌ |
| **Uso de GPU (NVIDIA)** | Utilização %, VRAM, temperatura, clocks | [nvidia-smi](https://docs.nvidia.com/deploy/nvidia-smi/index.html) | `core::diag::nvidia_smi()` → executa `nvidia-smi --query-gpu=... --format=csv,noheader,nounits` | Baixo / — / **—** / não | **P** | Windows/Jogos | ❌ |
| **Uso de GPU (AMD/Intel)** | Contadores de engine 3D via PDH | `Get-Counter '\GPU Engine(*)\Utilization Percentage'` | `core::diag::gpu_engines()` (PDH) | Baixo / — / **—** / não | **M** | Windows | ❌ |
| **Temperatura de CPU via WMI** | `MSAcpi_ThermalZoneTemperature` | CIM `root/wmi` | **Não prometer “CPU °C”**: em desktop moderno a classe retorna *“Not supported”* ou zona ACPI da placa, não o package. Se implementar, rotular honestamente “zona térmica ACPI (pode não ser a CPU)” | Baixo / — / **—** / não | **P** | Windows | ❌ |
| **`powercfg /batteryreport`** | Relatório de bateria (HTML) | [powercfg](https://learn.microsoft.com/en-us/windows-hardware/design/device-experiences/powercfg-command-line-options) | `core::diag::power_reports(kind)` → grava em `data/reports/` e abre | — / — / **—** / não | **P** | Windows | ❌ |
| **`powercfg /sleepstudy`** | Qualidade do Modern Standby | idem | idem | — / — / **—** / não | **P** | Windows | ❌ |
| **`powercfg /energy`** | Diagnóstico de eficiência energética (60 s) | idem | idem (requer ocioso; avisar) | — / — / **—** / admin p/ alguns | **P** | Windows | ❌ |
| **`powercfg /requests`, `/lastwake`, `/waketimers`** | O que impede o sono, o que acordou o PC | idem | `core::diag::power_requests()` | Baixo / — / **—** / admin | **P** | Windows | ❌ |
| **Tempo de boot via eventos** | `Kernel-Boot`/`Diagnostics-Performance` (evento 100) | [Kernel-Boot](https://learn.microsoft.com/en-us/windows/win32/perfctrs/kernel-boot-event) | `core::diag::boot_time()` | Baixo / — / **—** / não | **M** | Windows | ❌ |
| **Reliability Monitor (dados)** | Histórico de falhas de app/Windows | [Reliability Monitor](https://learn.microsoft.com/en-us/troubleshoot/windows-server/other-tools/use-reliability-monitor) | `Get-CimInstance Win32_ReliabilityRecords` → `core::diag::reliability(days)` | Baixo / — / **—** / não | **M** | Proteção | ❌ |
| **WinSAT** | Benchmark de CPU/memória/disco/DWM | [WinSAT](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/winsat-mem) | `winsat cpu -encryption`, `winsat disk -drive c`, `winsat mem`, `winsat formal` | Baixo (só leitura) / — / **—** / admin | **P** | Windows | ❌ |
| **Process Explorer / System Informer** | Processos, handles, DLLs, árvore | [Process Explorer](https://learn.microsoft.com/en-us/sysinternals/downloads/process-explorer), [System Informer](https://systeminformer.com/) | Instalar **[v] `Microsoft.Sysinternals.ProcessExplorer`**; `procmon` **[v] `Microsoft.Sysinternals.ProcessMonitor`** | Baixo / — / **CONFIRMAR** / Process Explorer pede admin | **P** | Componentes | ❌ |
| **RAMMap** | Uso de memória por categoria (standby, priority) | [RAMMap](https://learn.microsoft.com/en-us/sysinternals/downloads/rammap) | Instalar **[v] `Microsoft.Sysinternals.RAMMap`**; **não** automatizar “Empty Standby List” | Baixo / — / **CONFIRMAR** / admin | **P** | Componentes/Booster | ❌ |

### 3.3 Ajustes finos para jogos / power users — **o que é seguro x o que é mito**

| Ajuste | O que realmente faz | Referência | Implementar? | Risco / Rev. / Conf. / Admin | Esf. | Tela | Já existe? |
|---|---|---|---|---|---|---|---|
| **Game Mode** | Marca o jogo como prioridade e reduz trabalho de fundo | [Game Mode](https://learn.microsoft.com/en-us/gaming/gaming-services/game-mode) | Já está | Baixo / reversível / — / não | — | Booster | ✅ `game_mode` |
| **Game Bar / DVR** | Captura em segundo plano | — | Já está | Baixo / reversível / — / não | — | Booster | ✅ `game_dvr_off`, `game_capture_off` |
| **Power throttling** | Reduz clocks de processos em segundo plano | [Processor throttling](https://learn.microsoft.com/en-us/windows/win32/procthread/processor-throttling-and-performance-mode) | Já está | Baixo / reversível / — / não | — | Booster | ✅ `power_throttling_off` |
| **Aceleração de mouse 1:1** | Cursor 1:1 | — | Já está | Baixo / reversível / — / não | — | Booster | ✅ `mouse_accel_off` |
| **Plano Ultimate Performance** | `e9a42b02-d5df-448d-aa00-03f14749eb61`; desliga mais economia de energia | [GUIDs de planos de energia](https://learn.microsoft.com/en-us/windows-hardware/drivers/power/well-known-power-scheme-guids) | Sim, com aviso “mais consumo/calor, use com jogo” | Baixo / reversível (outro plano) / **CONFIRMAR** / admin | **P** | Booster | ❌ (só “High Performance”) |
| **Core parking (min/100%)** | Mantém núcleos acordados | `Processor performance boost mode`/`core parking` | **Cautela**: modern CPUs aceleram melhor; efeito marginal | Baixo / reversível / **CONFIRMAR** / admin | **P** | Booster | ❌ |
| **HAGS** | Passa o escalonamento de GPU para um processador na GPU; exige WDDM 2.7+ | [HAGS (DirectX blog)](https://devblogs.microsoft.com/directx/hardware-accelerated-gpu-scheduling/) | **Não mexer por registro**: `HwSchMode` não é contrato público documentado. Abrir `ms-settings:display-advancedgraphics-default` | Baixo / reversível pela UI / — / não | **P** | Booster | ❌ |
| **MSI mode** | MsgWaitForMultipleObjects → alertável, melhor para input de teclado/mouse em alguns casos | [MSI mode](https://learn.microsoft.com/en-us/windows-hardware/drivers/display/msi-mode) | Não aplicável no cliente final (é por driver/display) | — | — | — | ❌ |
| **Fullscreen optimizations** | Flip model em jogos em janela | [Fullscreen optimizations](https://devblogs.microsoft.com/directx/optimizing-games-and-background-applications-with-fullscreen-optimizations-in-windows-10/) | Só *abrir* a página de configurações; não editar `~ DISABLEDXMAXIMIZEDWINDOWEDMODE` | Baixo | **P** | Booster | ❌ |
| **Timer resolution (0,5 ms)** | Só muda a granularidade do wake do timer. **Desde o Win10 2004 a solicitação é por processo**: um tool externo não muda o timer do jogo. No Win11, janela minimizada/oculta perde a resolução garantida | [timer resolution](https://learn.microsoft.com/en-us/windows/win32/multimedia/timer-resolution), [`timeBeginPeriod`](https://learn.microsoft.com/en-us/windows/win32/api/timeapi/nf-timeapi-timebeginperiod) | **Não como tweak de “FPS”**. Só *mostrar* a resolução atual (leitura, `NtQueryTimerResolution`) e explicar | Baixo / — / **—** / não | **P** | Booster/Windows | ❌ |
| **`GlobalTimerResolutionRequests`** | Volta o comportamento global pré-2004 | `HKLM\SYSTEM\...\KernelCs`/GameConfig? (valor **não documentado**) | **Evitar** (não documentado, custa energia) | Médio / reversível / **CONFIRMAR** / admin | — | — | ❌ |
| **ISLC / esvaziar standby list** | Limpa cache de memória; alívio temporário, o Windows reconstrói | [RAMMap Empty](https://learn.microsoft.com/en-us/sysinternals/downloads/rammap), ISLC (Wagnardsoft) | **Opcional e sob demanda**, com aviso “efêmero, não aumenta FPS”. Evitar automação recorrente | Baixo / não reversível (é cache) / **CONFIRMAR** / admin | **P** | Booster | ❌ |
| **Limpar working sets** | Tira páginas do working set de cada processo → *re-paging*, piora latência | [Working set](https://learn.microsoft.com/en-us/windows/win32/memory/working-set) | **Não fazer.** É mito/anti-padrão | — | — | — | ❌ |
| **Prioridade de processo “Alta” para o jogo** | `SetPriorityClass`/`QoS` | [Priority classes](https://learn.microsoft.com/en-us/windows/win32/procthread/priority-classes) | Sim, mas **não** `REALTIME` (pode travar o sistema) | Baixo / reversível (volta a normal ao sair) / **CONFIRMAR** / não | **P** | Jogos | ❌ |
| **Background apps / apps de inicialização** | Reduzir ruído em jogo | `startup.rs` + `HKCU\...\BackgroundAccessApplications` | Sim | Baixo / reversível c/ recibo / — / não | **M** | Booster | Parcial (inicialização já existe) |
| **NetworkThrottlingIndex / SystemResponsiveness** | Valores abaixo de 10 são coercidos a 20; medição mostra latência DPC *pior* | [Processor throttling](https://learn.microsoft.com/en-us/windows/win32/procthread/processor-throttling-and-performance-mode) | **Evitar** (mito) | — | — | — | ❌ |
| **`netsh int tcp set global autotuninglevel=normal`** | Já é o padrão | — | **Evitar** (mito) | — | — | — | ❌ |
| **DNS 1.1.1.1 / 8.8.8.8 “para reduzir ping”** | Não muda o ping do jogo (latência até o servidor do jogo) | — | Oferecer como opção, **sem prometer FPS/ping** | Baixo | **P** | Windows | ✅ `dns_benchmark` (mede) |

### 3.4 Rede

| Item | O que faz | Referência | Como integrar | Risco / Rev. / Conf. / Admin | Esf. | Tela | Já existe? |
|---|---|---|---|---|---|---|---|
| **Conexões TCP/UDP por processo** | Quem está conectado a quê | [TCPView](https://learn.microsoft.com/en-us/sysinternals/downloads/tcpview), `tcpvcon -c` | `core::net::connections()` → `Get-NetTCPConnection` + `Get-Process` | — / — / **—** / não | **P** | Windows | ❌ |
| **Fechar conexão suspecta** | Encerrar sessão TCP estabelecida | TCPView `File\|Close Connections` | Ação destrutiva de rede | Médio / não reversível / **CONFIRMAR** / admin | **P** | Windows | ❌ |
| **Firewall por app (WFP)** | Bloquear tráfego por programa | [simplewall](https://github.com/henrypp/simplewall) (WFP, **não** é o Windows Firewall) | **Não reimplementar**; instalar via winget **[v] `Henry++.simplewall`** | Alto (bloqueio de rede pode isolar a máquina) / reversível desinstalando / **CONFIRMAR** / admin | **P** | Componentes | ❌ |
| **Controle do Windows Firewall** | Regras de entrada/saída, perfis | `netsh advfirewall` / `New-NetFirewallRule` | Regras **do próprio app** com recibo | Médio / reversível c/ recibo / **CONFIRMAR** / admin | **M** | Proteção | ❌ |
| **Editor de `hosts`** | Mapear domínios localmente | [hosts](https://learn.microsoft.com/en-us/hosts) | Editar `%SystemRoot%\System32\drivers\etc\hosts` com **backup + recibo** e validação de linhas | Médio / reversível c/ recibo / **CONFIRMAR** / admin | **P** | Rede/Windows | ❌ |
| **Troca de DNS (adaptador)** | DNS-over-HTTPS para resolvedores | `Set-DnsClientServerAddress` | `core::net::set_dns(adapter, servers)` com recibo do valor anterior | Baixo / reversível / **CONFIRMAR** / admin | **P** | Windows | Parcial (`net_config` só lê) |
| **NRPT (Name Resolution Policy Table)** | DNS condicional por domínio, **não afeta** jogos que usam IP literal | [NRPT](https://learn.microsoft.com/en-us/windows-server/networking/nrpt) | `Add-DnsClientNrptRule` | Baixo / reversível / **CONFIRMAR** / admin | **M** | Rede | ❌ |
| **Flush DNS** | Limpa cache do resolver | `ipconfig /flushdns` | Já existe | Baixo / sem estado / **—** / não | — | Windows | ✅ `dns_flush` |
| **Benchmark DNS** | Mede latência de resolvedores | `Resolve-DnsName` | Já existe (4 resolvedores) | — | — | Windows | ✅ `dns_benchmark` |
| **Ping / traceroute / MTU** | Diagnóstico de rota | `Test-Connection`, `tracert`, `ping -f -l` (MTU) | `core::net::path_diagnostics(target)` — **alvo fornecido pelo usuário**, limitar a 1 processo | Baixo / — / **CONFIRMAR** (alvo arbitrário = rede externa) / não | **P** | Rede | ❌ |
| **DHCP / adaptadores / lease** | Endereço, gateway, lease, DNS suffix | `Get-NetIPConfiguration`, `ipconfig /all` | `core::net::ip_config()` | — / — / **—** / não | **P** | Windows | Parcial (`net_config`) |
| **Consumo de rede por processo** | Bytes por app | `Get-NetAdapterStatistics` (total), `Get-NetTCPConnection` (conexões) | Só **total por adaptador** de forma confiável; por processo é estimativa | Baixo / — / **—** / não | **M** | Windows | ❌ |
| **ARP / Neighbor cache** | Mapa IP↔MAC | `Get-NetNeighbor` | `core::net::neighbors()` | — / — / **—** / não | **P** | Windows | ❌ |
| **CurrPorts (NirSoft)** | Referência leve de conexões +WhoIs | [nirsoft.net](https://www.nirsoft.net/) | **Não está no repositório winget** → só link externo, sem instalar | Baixo | — | — | ❌ |
| **DNS Jumper / namebench** | Trocar/medir DNS | [dnsjumper.net](https://dnsjumper.net/) | namebench foi descontinuado; o app já mede DNS | Baixo | — | — | Parcial |

### 3.5 Ferramentas de sistema

| Item | O que faz | Referência | Como integrar | Risco / Rev. / Conf. / Admin | Esf. | Tela | Já existe? |
|---|---|---|---|---|---|---|---|
| **Autoruns (cobertura completa)** | Tarefas agendadas, serviços, drivers, WMI, Winlogon, AppInit, BHO, codecs, LSP | [Autoruns](https://learn.microsoft.com/en-us/sysinternals/downloads/autoruns) (`autorunsc -a * -c -s -m -h`) | `core::autoruns::scan()` — **somente leitura**, via CIM `Win32_Service`/`Win32_StartupCommand` + `Get-ScheduledTask` | — / — / **—** / leitura; **toggle** = **CONFIRMAR** | **M** | Booster | Parcial (`startup.rs` cobre só Run/pastas) |
| **Tarefas agendadas** | Agenda do Windows | `Get-ScheduledTask` / `schtasks /query` | `core::autoruns::scheduled_tasks()` | — / — / **—** / leitura | **P** | Booster | ❌ |
| **Serviços (incl. drivers)** | Estado, tipo de inicialização | `Get-Service`, `Get-CimInstance Win32_SystemDriver` | `core::autoruns::services()` | — / — / **—** / leitura; mudar = **CONFIRMAR** + admin | **P** | Booster | Parcial (`booster.rs` já desliga alguns serviços) |
| **Process Explorer / Sysinternals** | Handles, DLLs, árvore de processos | [Process Explorer](https://learn.microsoft.com/en-us/sysinternals/downloads/process-explorer) | Instalar **[v] `Microsoft.Sysinternals.ProcessExplorer`**, `Microsoft.Sysinternals.Suite` | Baixo / — / **CONFIRMAR** / admin p/ PE | **P** | Componentes | ❌ |
| **DriverStore / drivers instalados** | Onde o Windows guarda drivers; `pnputil /enum-drivers` | [Driver store](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/driver-store), `pnputil /enum-drivers /files` | `core::drivers::store()` — **somente leitura** | — / — / **—** / leitura; **remover** = **APAGAR** + admin | **P** | Windows | ❌ |
| **Recursos opcionais do Windows** | NetFx3, Hyper-V, SMB1, WSL, XPS… | [DISM features](https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/enable-or-disable-windows-features-using-dism), `Get-WindowsOptionalFeature -Online` | `core::features::list()` (leitura) + `enable/disable` | Médio / reversível (mas pode exigir reboot) / **CONFIRMAR** / admin | **P** | Windows | ❌ |
| **Pontos de restauração** | Já existe | `windows_tools::create_restore_point` | — | — | — | Windows | ✅ |
| **Verificador de arquivos / driver store corruption** | `sfc /scannow` | `windows_tools::sfc_scan` | — | — | — | Windows | ✅ |
| **Arquivos grandes (WizTree / TreeSize)** | Disco cheio: maiores pastas/arquivos | [WizTree](https://antibodysoftware.com/wiztree/), [TreeSize](https://www.jam-software.com/treesize) | Instalar **[v] `AntibodySoftware.WizTree` / `JAMSoftware.TreeSize`**; ou reimplementar varredura **limitada e sem seguir reparse points** (o `analyze_disk` atual já dá o top-N) | Baixo / — / **CONFIRMAR** (instalação) / não | **P** | Componentes/Windows | Parcial (`analyze_disk`) |
| **Duplicados** | Encontrar cópias idênticas | hash local por arquivo | Implementação **cara e arriscada** (I/O pesado); preferir tool | Baixo / — / **CONFIRMAR** / não | **G** | Windows | ❌ |
| **Atualizações de programas de terceiros** | Detecta app desatualizado | [SUMO](https://eclipse.dev/sumo/) **[v] `EclipseFoundation.SUMO`** | Instalar via winget + leitura do inventário | Baixo / — / **CONFIRMAR** / não | **P** | Componentes | ❌ |
| **Gerenciador gráfico de pacotes (UniGetUI)** | GUI para winget/choco/scoop | [UniGetUI](https://devolutions.net/unigetui/) **[v] `Devolutions.UniGetUI`** | Oferecer como alternativa ao PC Sentinel (o app é o "gerenciador nativo") | Baixo | **P** | Componentes | ❌ |
| **Limpeza de driver de GPU (DDU / NVCleanstall)** | Remove driver de vídeo por completo | [DDU](https://www.wagnardsoft.com/display-driver-uninstaller-DDU-/) **[v] `Wagnardsoft.DisplayDriverUninstaller`**, [NVCleanstall](https://www.techpowerup.com/download/nvcleanstall/) **[v] `TechPowerUp.NVCleanstall`** | **Fora de escopo.** Só *explicar* e linkar; nunca executar | **Alto** (tela preta) / reversível só reinstalando driver / **CONFIRMAR** / admin | — | Componentes (link) | ❌ |
| **Overclock / undervolt (Afterburner / RTSS)** | Ajusta clock/volt da GPU, limitar FPS | [Afterburner](https://www.guru3d.com/166020/msi-afterburner) **[v] `Guru3D.Afterburner`**, [RTSS](https://www.guru3d.com/167597/rivatuner-statistics-server) **[v] `Guru3D.RTSS`**, CapFrameX **[v] `CXWorld.CapFrameX`** | Instalar via winget e **integrar o overlay de FPS do PC Sentinel via RTSS** (API documentada, sem reimplementar) | Médio (instabilidade/artefatos) / reversível / **CONFIRMAR** / não | **M** | Jogos | ❌ |
| **Malware Removal Tool (MRT)** | Varredura mensal offline | [MRT](https://www.microsoft.com/en-us/download/details.aspx?id=10836) | Baixar de URL oficial, **validar hash**, executar; ou só linkar | Baixo / — / **CONFIRMAR** / admin | **M** | Proteção | ❌ |

### 3.6 Referências de “instalar e usar” (candidatos naturais do catálogo)

| Produto | ID winget **[v]** | Nota |
|---|---|---|
| 7-Zip | `7zip.7zip` | cobre o `7z.exe` que o `tron_update` já usa |
| PowerToys | `Microsoft.PowerToys` | Microsoft oficial; útil (FancyZones, PowerToys Run) |
| Git | `Git.Git` | |
| Windows Terminal | `Microsoft.WindowsTerminal` | |
| Visual Studio Code | `Microsoft.VisualStudioCode` | |
| .NET Runtime / Desktop Runtime 8 e 9 | `Microsoft.DotNet.Runtime.8`, `.9`, `Microsoft.DotNet.DesktopRuntime.8`, `.9` | |
| VC++ Redist 2015+ (2022) x64/x86 | `Microsoft.VCRedist.2015+.x64`, `Microsoft.VCRedist.2015+.x86` | **atenção ao `+` no ID** |
| VC++ Redist 2013/2012/2010/2008/2005 | `Microsoft.VCRedist.2013.x64/.x86`, `.2012.x64/.x86`, `.2010.x64/.x86`, `.2008.x64/.x86`, `.2005.x64/.x86` | games legados dependem destes |
| DirectX End-User Runtime | `Microsoft.DirectX` | **não** `Microsoft.DirectX.DirectX` |
| DirectX Capabilities Viewer | `Microsoft.DirectX.CapsViewer` | |
| Windows App Runtime | `Microsoft.WindowsAppRuntime.1.6` | |
| Sysinternals Suite | `Microsoft.Sysinternals.Suite` | |
| Everything / TreeSize / WizTree | `voidtools.Everything`, `JAMSoftware.TreeSize`, `AntibodySoftware.WizTree` | |
| Node.js LTS / Python 3.13 / Rufus / Notepad++ | `OpenJS.NodeJS.LTS`, `Python.Python.3.13`, `Rufus.Rufus`, `Notepad++.Notepad++` | |
| OpenSSH | `Microsoft.OpenSSH.Preview` | Windows 11 já traz OpenSSH; `Preview` é o que existe no repositório |

**IDs testados e confirmados como inexistentes** (evitar erro de catálogo): `Microsoft.VCRedist.2015.x64` (o real tem `+`), `Microsoft.DirectX.DirectX`, `Microsoft.VCLibs.x64.14.00.Desktop`, `Microsoft.NETCore.App.Runtime.8`, `Microsoft.OpenSSH.Beta`, `Microsoft.WinGet.Preview`, `Microsoft.WinGet.Dev`, `UniGetUI.UniGetUI` (o real é `Devolutions.UniGetUI`), `Sysinternals.PsExec` (PsExec e ProcDump **não** estão no repositório comunitário).

**Códigos de origem (`msstore`)**: `9PMMSR1CGPWG` (HEIF Image Extension), `9N4D0MSMP0PT` (VP9 Video Extensions), `9MVZQVXJBQ9V` (AV1 Video Extension), `9WZDNCRFJ3PT` (Windows Media Player), `9NBLGGH4NNS1` (App Installer / winget). São *ProductIds* — não precisam de `--exact`.

---

## 4. Seção especial — Instalar e atualizar componentes com `winget`

### 4.1 Por que `winget` e não “instalador próprio”

| Requirement | `winget` resolve? | Evidência |
|---|---|---|
| Fonte oficial da Microsoft | Sim | Fontes padrão: `msstore`, `winget` (repositório comunitário), `winget-font` — [source](https://learn.microsoft.com/en-us/windows/package-manager/winget/source) |
| Verificação de integridade | Sim | O manifesto traz o SHA-256 do instalador; o cliente compara antes de executar (`INSTALLER_HASH_MISMATCH`) |
| Padrão de instalação silenciosa | Sim | Manifesto define switches por tipo de instalador (EXE/ZIP/INNO/NSIS/MSI/WIX/MSIX/BURN/PORTABLE/FONT) |
| Sandbox / política corporativa | Sim | `APPINSTALLER_CLI_ERROR_BLOCKED_BY_POLICY`, `MSSTORE_BLOCKED_BY_POLICY`; `winget --info` mostra as políticas |
| UAC / elevação | Parcial | Sem admin, o instalador pode pedir elevação via UAC; em shell admin não há prompt |
| Auditoria/log | Sim | `%LOCALAPPDATA%\Packages\Microsoft.DesktopAppInstaller_8wekyb3d8bbwe\LocalState\DiagOutputDir` + `--log <arquivo>` |
| Máquina de estado reprodutível | Sim | `winget export` / `import` / `configure` (DSC) |

**O que o `winget` NÃO resolve** (e o PC Sentinel precisa cobrir): pacotes de terceiros fora do repositório (≈100+ em uma máquina real), pacotes *pinned*, `msstore` atrás de política, desempenho do app em si, e a necessidade de **explicar ao usuário** o que vai acontecer antes de acontecer.

### 4.2 Arquitetura segura sugerida

```
┌──────────────────────────────────────────────────────────────────────┐
│ UI React (tela "Componentes")  — só apresenta + pede CONFIRMAR       │
│   • card por componente: nome, fonte, status, versão, botão           │
└───────────────┬──────────────────────────────────────────────────────┘
                │ comando Tauri (tipado, camelCase, DTO)
┌───────────────▼──────────────────────────────────────────────────────┐
│ src-tauri/src/commands.rs  →  components_snapshot()                  │
│                               components_install(id, confirmation)    │
│                               components_upgrade(id, confirmation)    │
│                               components_upgrade_all(confirmation)   │
│                               components_export(path) / _import(...) │
└───────────────┬──────────────────────────────────────────────────────┘
┌───────────────▼──────────────────────────────────────────────────────┐
│ src/core/winget.rs  (novo, 100% testável com mock de runner)         │
│   • CATALOGO: const CURATED: &[CuratedComponent]  (ID fixo, sem URL) │
│   • detect():  winget --version / source list / --info               │
│   • status():  Get-WinGetPackage  →  PSInstalledCatalogPackage       │
│   • install()/upgrade():  runner de linha de comando com timeout      │
│   • classifica exit code → mensagem curta em pt-BR                   │
│   • grava log em data/logs/components.log + recibo em data/backups   │
└───────────────┬──────────────────────────────────────────────────────┘
                │ proc::run_command / run_ps_json  (CREATE_NO_WINDOW)
┌───────────────▼──────────────────────────────────────────────────────┐
│ winget.exe  (App Installer)   →  fonte oficial  →  SHA-256  →  instalador    │
└──────────────────────────────────────────────────────────────────────┘
```

**Regras não negociáveis da arquitetura**

1. **Catálogo curado e imutável.** O app **nunca** aceita ID, nome, URL ou moniker vindos do usuário ou da rede. Só IDs presentes em `CURATED` podem ser instalados/atualizados. Um `id` fora do catálogo → erro “componente não está no catálogo do PC Sentinel”.
2. **Fonte fixa por item.** `winget` (comunidade, manifests com SHA-256) ou `msstore` (verificado). O item do catálogo declara `source`; o comando usa `--source <fonte>` explícito. Fontes de terceiros (`winget source add`) **não** são permitidas.
3. **Confirmação digitada `CONFIRMAR`** no *core* para instalar/atualizar (mesmo padrão do `windows_run_tool` em `src-tauri/src/commands.rs:1187`). Sem confirmação válida, o comando retorna erro **antes** de qualquer execução.
4. **Admin só quando necessário.** `--scope machine` (ou instalador que exija elevação) → exigir admin; sem admin, **desabilitar na origem** com tooltip (regra 03), não falhar depois do clique. Quando admin não estiver disponível, oferecer `--scope user` quando o manifesto permitir.
5. **Nunca silencioso sem consentimento.** `--silent` só depois do consentimento; registrar no log que o modo silencioso foi usado. Alternativa: `--interactive` para deixar o instalador do fabricante aparecer (mais seguro para o usuário leigo).
6. **Timeout e cancelamento.** `proc::run_streaming` com timeout (install: 20 min; list/search: 60 s; export: 120 s) e botão cancelar. Nenhum processo órfão: `proc::kill_all_children` no fechamento.
7. **Nunca executar binário baixado pelo app.** Para componentes winget, quem executa é o `winget.exe`, não o PC Sentinel. (O padrão de “baixar + SHA-256 + não executar” de `tron_update` continua válido para download avulso, se algum dia existir.)
8. **Log e recibo.** Toda execução grava em `data/logs/components.log` (linha por passo, sem caminhos pessoais) e um **recibo** em `data/backups` com: id, versão anterior, ação, data, resultado. O recibo permite “o que mudou” e desfazer via `winget uninstall`/`--version` fixada (sem promessa de reversão total).
9. **Erros curtos e honestos.** Traduzir exit code do winget em pt-BR (tabela 4.3), sem colar a saída bruta do console. Nunca expor segredos (winget não tem, mas o log não deve colar `headers` de fontes REST).
10. **Nunca tocar `winget source add/remove/reset`** pelo app. `source add` muda acesso do usuário e exige admin; `reset --force` apaga fontes. Se o usuário quiser, abrir `winget settings`/`source` em janela própria.

### 4.3 Comandos e APIs (comandos exatos)

**Detecção / diagnóstico (somente leitura)**
```powershell
winget --version                                   # "v1.30.320"
winget source list                                 # nome + argumento + explicit
winget source list --name winget                   # detalhe: Trust Level, Updated
winget --info                                      # versão + GRUPOS DE POLÍTICA + caminho dos logs
winget list --id 7zip.7zip --exact --source winget --accept-source-agreements --disable-interactivity
winget list --upgrade-available --accept-source-agreements --disable-interactivity
winget search <termo> --source winget --accept-source-agreements --disable-interactivity
```

**Instalar / atualizar (com consentimento)**
```powershell
winget install --id 7zip.7zip --exact --source winget `
  --accept-package-agreements --accept-source-agreements `
  --scope machine --silent --disable-interactivity --log "C:\…\data\logs\components.log"

winget upgrade --id 7zip.7zip --exact --source winget `
  --accept-package-agreements --accept-source-agreements --silent --disable-interactivity

winget upgrade --all --accept-package-agreements --accept-source-agreements --disable-interactivity
```

> ⚠️ **Sobre `--accept-package-agreements`:** a documentação oficial é explícita: a flag cobre **apenas os termos do pacote** — “This applies to the package's own license terms only — it does not affect optional components or bundled software offered by the installer”. Ou seja, aceitar o manifesto **não** significa que o usuário aceitou componentes extras promovidos pelo instalador. A UI do PC Sentinel deve deixar isso explícito e, para itens com componentes opcionais (VC++ Runtime, .NET, codecs), considerar `--interactive`.

**Saída estruturada (o ponto crítico)**

O CLI **v1.30** NÃO tem `--output json` (verificado: `winget list --help` só lista `--output-locale`). Dois caminhos machine-readable:

```powershell
# (A) Módulo oficial Microsoft.WinGet.Client (PSGallery) — objetos com tipagem
Install-Module -Name Microsoft.WinGet.Client -Repository PSGallery -Scope CurrentUser
Get-WinGetPackage | Where-Object IsUpdateAvailable |
  Select-Object Name, Id, InstalledVersion, AvailableVersions, IsUpdateAvailable
Find-WinGetPackage -Id 7zip.7zip -MatchOption Equals
Get-WinGetVersion
Assert-WinGetPackageManager
```
> ⚠️ O módulo **não** vem instalado por padrão no Windows (nesta máquina não estava). O PC Sentinel pode usar o **módulo já presente** se existir; caso contrário, cai para (B). *Instalar* o módulo por conta própria é uma decisão de produto (exige consentimento e adiciona um pacote NuGet à máquina).

```powershell
# (B) winget export — JSON padronizado
winget export -o "<data>\reports\packages.json" --include-versions `
  --accept-source-agreements --disable-interactivity
# schema: https://aka.ms/winget-packages.schema.2.0.json
# chaves: $schema, CreationDate, Sources[]{ Packages[], SourceDetails{} }, WinGetVersion
```
> O `winget export` lista **também** pacotes instalados que não estão em nenhuma fonte (com aviso no console). Isso é exatamente o “ponto cego” — o app deve marcar esses itens como **“não verificável pelo winget”**, nunca como “atualizado”.

**Códigos de saída** — [tabela oficial](https://github.com/microsoft/winget-cli/blob/master/doc/windows/package-manager/winget/returnCodes.md) (o próprio CLI descreve: `winget error 1603`). Subconjunto prático:

| Hex | Símbolo | Leitura para o usuário |
|---|---|---|
| `0x8A150001` | INTERNAL_ERROR | falha interna do winget |
| `0x8A150003` | COMMAND_FAILED | comando falhou |
| `0x8A150010` | NO_APPLICABLE_INSTALLER | nenhuma variante do instalador serve neste sistema (ex.: ARM) |
| `0x8A150011` | INSTALLER_HASH_MISMATCH | **hash divergiu — pacote descartado, nada foi instalado** |
| `0x8A150014` | NO_APPLICATIONS_FOUND | pacote não encontrado na fonte |
| `0x8A150016` | MULTIPLE_APPLICATIONS_FOUND | ambíguo — exigir `--exact` |
| `0x8A150019` | COMMAND_REQUIRES_ADMIN | exige administrador |
| `0x8A15001A` | SOURCE_NOT_SECURE | fonte não confiável |
| `0x8A15001B/1C` | MSSTORE_BLOCKED_BY_POLICY | Store bloqueado por política |
| `0x8A15002B` | UPDATE_NOT_APPLICABLE | já está na última versão |
| `0x8A15002C` | UPDATE_ALL_HAS_FAILURE | `upgrade --all` partially falhou |
| `0x8A15002D` | INSTALLER_SECURITY_CHECK_FAILED | falhou a varredura de segurança do instalador |
| `0x8A150035` | NOT_ALL_PACKAGES_FOUND | na importação, alguns pacotes não existem |
| `0x8A15003A` | BLOCKED_BY_POLICY | política de grupo bloqueou |
| `0x8A150041/46` | PACKAGE/SOURCE_AGREEMENTS_NOT_ACCEPTED | faltou `--accept-*-agreements` |
| `0x8A15004C` | DEPENDENCIES_VALIDATION_FAILED | dependência não satisfeita |
| `0x8A15004F/50` | UPGRADE_VERSION_NOT_NEWER / UNKNOWN | versão alvo não é mais nova / desconhecida |
| `0x8A150056` | INSTALLER_PROHIBITS_ELEVATION | instalador não roda em contexto admin |
| `0x8A150061` | PACKAGE_ALREADY_INSTALLED | já instalado |
| `0x8A150068` | PACKAGE_IS_PINNED | pin impede o upgrade |
| `0x8A15007D` | ADMIN_CONTEXT_ACTION_PROHIBITED | pacote de escopo usuário forbids contexto admin |
| `0x8A150101` | INSTALL_PACKAGE_IN_USE | app em uso — fechar e repetir |
| `0x8A150105` | INSTALL_DISK_FULL | disco cheio |
| `0x8A150107` | INSTALL_NO_NETWORK | sem rede |
| `0x8A150109/10A` | REBOOT_REQUIRED | reinício necessário para concluir |

**Erros do instalador (não do winget)**: o CLI repassa o código do instalador (ex.: MSI **1603**, **1618**, **3010** = reboot pendente). O app deve mostrar “código 1603 (falha do instalador)” e o log completo.

### 4.4 Limitações reais (medidas/observadas)

| Limitação | Impacto no PC Sentinel | Mitigação |
|---|---|---|
| **Cobertura incompleta** | Centenas de instalados (Office, drivers NVIDIA/AMD, DaVinci, VC++ antigos) **não** estão em nenhuma fonte | Marcar “não verificável”; oferecer link para o site do fabricante |
| **Sem `--output json` no CLI** | Parse de texto quebra com locale/tradução | Usar `Microsoft.WinGet.Client` ou `winget export` |
| **UAC em runtime** | Sem admin, o instalador abre prompt do Windows (fora do controle do app) | Preferir `--scope user`; com admin, sem prompt |
| **winget não roda em contexto SYSTEM** | Não dá para um serviço/agente de sistema instalar | O PC Sentinel roda como app de usuário — ok |
| **Política corporativa** | `BLOCKED_BY_POLICY`, `MSSTORE_BLOCKED_BY_POLICY`, inspeção SSL pode quebrar a Store | Ler `winget --info` e mostrar o motivo ao usuário |
| **Idioma** | Saída e agreements no idioma do Windows | Usar `--output-locale`? (apenas locale de saída, não agreements) |
| **Windows Server / Home** | `msstore` ausente no Server; App Installer pode não estar instalado | Detectar e informar; sugerir `Add-AppxPackage -RegisterByFamilyName -MainPackage Microsoft.DesktopAppInstaller_8wekyb3d8bbwe` |
| **Sandbox** | Sem winget/Store | Informar claramente |
| **`--accept-package-agreements` é limitado** | Só os termos do pacote, não componentes extras | Usar `--interactive` em itens com extras (VC++, .NET) ou avisar |
| **Reinício pendente** | Instaladores podem exigir reboot (`3010`, `INSTALL_REBOOT_REQUIRED`) | Registrar “reinício necessário” no recibo; **nunca** reiniciar sozinho |
| **Concorrência** | Duas instalações simultâneas → `INSTALL_INSTALL_IN_PROGRESS` | Fila única de tarefas (o app já tem `TaskSlot`/`spawn_task`) |
| **Cache da fonte** | Índice local desatualizado | `winget source update` antes da varredura (read-only, seguro) |
| **Pins** | `PACKAGE_IS_PINNED` | Expor o pin na UI |

### 4.5 Riscos e como mitigá-los

| Risco | Severidade | Mitigação no PC Sentinel |
|---|---|---|
| Supply chain: manifesto aponta para URL não oficial | **Alta** | Catálogo curado com IDs auditados; o winget valida o SHA-256 do manifesto; **nunca** permitir URL arbitrária; o app não baixa binário |
| Instalador abre diálogo do fabricante | Média | `--silent` após consentimento ou `--interactive` explícito |
| Instalação em `machine` muda o sistema | Média | Exigir admin + `CONFIRMAR`; recibo com versão anterior |
| Atualização com pacote “Trusted”/reempacotado (chocolatey) | **Alta** | Não integrar chocolatey; usar apenas `winget`/`msstore` |
| Comando remoto malicioso (RCE via manifesto) | Baixa (mas real) | `winget validate` + pipeline de validação de 10 passos do repositório oficial ([Validation.md](https://github.com/microsoft/winget-pkgs/blob/master/doc/Validation.md)); o repositório tem política estrita contra PUA ([Policies.md](https://github.com/microsoft/winget-pkgs/blob/master/doc/Policies.md)) |
| Execução sem o usuário ver nada | Média | Log sempre; UI mostra o comando exato antes de executar |

### 4.6 Catálogo inicial curado (16 itens) — todos com ID verificado em 2026-12-22

| # | Componente | ID winget | Fonte | Por que | Scope | Admin | Confirmação |
|---|---|---|---|---|---|---|---|
| 1 | 7-Zip | `7zip.7zip` | winget | Compactador; o app já depende de `7z.exe` para o Tron | machine | não | CONFIRMAR |
| 2 | Visual C++ 2015–2022 x64 | `Microsoft.VCRedist.2015+.x64` | winget | Runtime de C/C++ — causa nº1 de jogo que não abre | machine | **sim** | CONFIRMAR |
| 3 | Visual C++ 2015–2022 x86 | `Microsoft.VCRedist.2015+.x86` | winget | idem, para apps 32-bit | machine | **sim** | CONFIRMAR |
| 4 | Visual C++ 2013 x64 | `Microsoft.VCRedist.2013.x64` | winget | Jogos antigos | machine | **sim** | CONFIRMAR |
| 5 | Visual C++ 2013 x86 | `Microsoft.VCRedist.2013.x86` | winget | Jogos antigos | machine | **sim** | CONFIRMAR |
| 6 | Visual C++ 2010 x64 | `Microsoft.VCRedist.2010.x64` | winget | Legacy | machine | **sim** | CONFIRMAR |
| 7 | DirectX End-User Runtime | `Microsoft.DirectX` | winget | DX9 para jogos antigos | machine | **sim** | CONFIRMAR |
| 8 | .NET Desktop Runtime 8 | `Microsoft.DotNet.DesktopRuntime.8` | winget | .NET desktop (WPF/WinForms) | machine | **sim** | CONFIRMAR |
| 9 | .NET Desktop Runtime 9 | `Microsoft.DotNet.DesktopRuntime.9` | winget | .NET 9 desktop | machine | **sim** | CONFIRMAR |
| 10 | PowerToys | `Microsoft.PowerToys` | winget | Utilitários oficiais MS (FancyZones, Run, Awake) | machine | **sim** | CONFIRMAR |
| 11 | Git | `Git.Git` | winget | Ferramenta base | user | não | CONFIRMAR |
| 12 | Windows Terminal | `Microsoft.WindowsTerminal` | msstore/winget | Console moderno | user | não | CONFIRMAR |
| 13 | Sysinternals Suite | `Microsoft.Sysinternals.Suite` | winget | Autoruns/ProcExp/TCPView/RAMMap de uma vez | user | não | CONFIRMAR |
| 14 | CrystalDiskInfo | `CrystalDewWorld.CrystalDiskInfo` | winget | SMART/temperatura por disco | user | não | CONFIRMAR |
| 15 | LatencyMon | `Resplendence.LatencyMon` | winget | DPC/ISR (áudio, stutter) | user | não | CONFIRMAR |
| 16 | AV1 Video Extension | `9MVZQVXJBQ9V` | msstore | Codec para gravação/stream | user | não | CONFIRMAR |

**Backlog do catálogo** (verificados, para as próximas ondas): `CPUID.CPU-Z`, `TechPowerUp.GPU-Z`, `REALiX.HWiNFO`, `CrystalDewWorld.CrystalDiskMark`, `Microsoft.Sysinternals.ProcessExplorer`, `Microsoft.Sysinternals.TCPView`, `Microsoft.Sysinternals.ProcessMonitor`, `Microsoft.Sysinternals.RAMMap`, `Microsoft.Sysinternals.Sigcheck`, `Microsoft.DirectX.CapsViewer`, `Microsoft.WindowsAppRuntime.1.6`, `Microsoft.VisualStudioCode`, `voidtools.Everything`, `AntibodySoftware.WizTree`, `JAMSoftware.TreeSize`, `EclipseFoundation.SUMO`, `Devolutions.UniGetUI`, `Henry++.simplewall`, `Guru3D.Afterburner`, `Guru3D.RTSS`, `CXWorld.CapFrameX`, `Microsoft.VCRedist.2008.x64/.x86`, `Microsoft.VCRedist.2005.x64/.x86`, `Microsoft.VCRedist.2012.x64/.x86`, `Microsoft.OpenSSH.Preview`, `9PMMSR1CGPWG` (HEIF), `9N4D0MSMP0PT` (VP9), `9WZDNCRFJ3PT` (Media Player).

---

## 5. Roadmap em lotes

### Lote 1 — “Componentes” (entrega o pedido do usuário) — esforço M

1. **`core::winget`**: `detect()` (versão, fontes, políticas), catálogo curado, runner com timeout.
2. **`components_snapshot()`**: para cada item do catálogo → {detectado, instalado?, versão instalada, versão disponível, atualizável, origem, erro}.
3. **`components_install(id, confirmation)` / `components_upgrade(id, confirmation)`**: `CONFIRMAR` no core, `--exact --source`, log, recibo, tabela de exit codes.
4. **Tela React “Componentes”**: cards com status, botão instalar/atualizar, badge “atualizado”, item “não verificável pelo winget”, link “verificar no site do fabricante”.
5. **`components_upgrade_all(confirmation)`** separado e visualmente distinto.
6. **Testes**: mock do runner (sem winget real, sem rede), parser de exit code, catálogo (IDs únicos, todos com fonte válida), confirmação inválida → erro.

### Lote 2 — Diagnóstico de hardware/energia/boot — esforço M

7. `storage_reliability()` (contadores SMART/NVMe por disco) → aba **Windows**.
8. `power_reports(kind)` para `/batteryreport`, `/sleepstudy`, `/energy`, `/requests`, `/lastwake` → grava em `data/reports/` e abre com o navegador padrão.
9. `boot_time()` via `Kernel-Boot`/Performance logs → card “Tempo de boot”.
10. `nvidia_smi()` (utilização/VRAM/temperatura) → aba **Jogos** e **Windows**.
11. `reliability(days)` via `Win32_ReliabilityRecords` → aba **Proteção**.

### Lote 3 — Rede — esforço M

12. `net::connections()` (TCP/UDP + processo dono) e `net::ip_config()` (DHCP/lease/gateway) → aba **Windows**.
13. `net::path_diagnostics(target)` (ping/tracert/MTU) com alvo digitado pelo usuário e limite de taxa.
14. `net::set_dns(adapter, servers)` com recibo do valor anterior.
15. `net::neighbors()` (ARP/ND).

### Lote 4 — Sistema / inicialização — esforço M

16. `autoruns::scan()` cobrindo **tarefas agendadas, serviços, drivers, WMI, Winlogon, AppInit, BHO** — leitura via CIM/schtasks, mostrado em **categorias** (não tentar “desabilitar tudo”).
17. `drivers::store()` via `pnputil /enum-drivers` (leitura) na aba **Windows**.
18. `features::list()` via `Get-WindowsOptionalFeature -Online` + enable/disable com `CONFIRMAR` + admin.

### Lote 5 — Booster: o que é seguro — esforço P

19. Ultimate Performance (com aviso de consumo) e preset de core parking com recibo.
20. Leitura da **resolução de timer atual** (`NtQueryTimerResolution`) e texto educativo (o ajuste por processo do Win10 2004+).
21. Prioridade de processo do jogo em execução (sem `REALTIME`), com aviso e reversão automática ao sair.
22. Botões que **abrem** as páginas oficiais de HAGS / Fullscreen optimizations / Game Bar (em vez de editar registro não documentado).

### Lote 6 — Ferramentas de terceiros (instalar, não reimplementar) — esforço P

23. Cartão “Ferramentas recomendadas” com os utilitários da §3.6, cada um com **por que serve**, **link oficial** e botão “Instalar via winget” (mesmo pipeline do Lote 1, com `CONFIRMAR`).
24. Integration real: **overlay de FPS via RTSS** na aba Jogos (API pública do RTSS) — evita reimplementar contador de FPS.

### Lote 7 — Rede avançado / extras (baixo valor, alto custo) — esforço G

25. Editor de `hosts` com backup e validação.
26. Regras do Windows Firewall do próprio app com recibo.
27. Detecção de pacotes desatualizados fora do winget (leitura).

### O que **evitar** (mito/perigo/fora de escopo)

| Item | Motivo |
|---|---|
| `Registry` tweaks de “FPS booster” (`SystemResponsiveness=0`, `NetworkThrottlingIndex`, `Win32PrioritySeparation` alterar) | Valores coercidos pela Microsoft; medições mostram **pior** latência DPC; quebram QoS do sistema |
| Timer resolution global / `GlobalTimerResolutionRequests` | Não documentado, desde o Win10 2004 é por processo; só custa energia |
| Esvaziar working sets automaticamente | Re-paging; piora latência |
| ISLC/standby cleaner em modo “sempre ligado” | Efeito não demonstrado no Win11; purga é efêmera |
| Editar `HwSchMode`/`HwSchTreatExperimentalAsStable` por registro | Sem contrato público; o valor existe ≠ HAGS ativo |
| `netsh int tcp set global autotuninglevel=normal` | Já é o padrão |
| “DNS mais rápido = ping menor no jogo” | Não afeta latência até o servidor do jogo |
| `bcdedit /set useplatformclock`, `disabledynamictick` | Mito, unstable, afeta hypervisor/segurança |
| Chocolatey como fonte primária | `Trusted` pula revisão humana; `allowEmptyChecksumsSecure` ligado por padrão |
| DDU / NVCleanstall executados pelo app | Risco de tela preta; **só linkar** |
| `winget source add` de fonte REST arbitrária | Muda acesso do usuário; exige admin; superfície de supply chain |
| Instalar/atualizar em `--scope machine` sem admin e sem confirmação | Quebra a regra de admin bloqueado na origem |
| Auto-`--silent` sem consentimento | Instalador pode fechar algo importante sem o usuário ver |
| `msiexec /i` direto de MSI baixado pelo app | Duplica o que o winget já faz com hash validado |

---

## 6. Plano de integração técnico (resumido)

### 6.1 Novos módulos `src/core/`

| Módulo | Responsabilidade | Funções públicas (sugestão) | Testes |
|---|---|---|---|
| `core/winget.rs` | Detecção, catálogo, status, install/upgrade, exit codes, log | `detect()`, `catalog()`, `status(&[CuratedComponent])`, `install(&CuratedComponent, &TaskCtx)`, `upgrade(...)`, `upgrade_all(...)`, `export(path)`, `import(path)`, `parse_winget_error(code)`, `parse_export_json(&str)` | runner mock; catálogo sem IDs duplicados; IDs com fonte válida; exit code → mensagem; JSON do export; confirmação inválida |
| `core/diag.rs` | SMART por disco, energia, boot, reliability, GPU, WinSAT, latência | `storage_reliability()`, `power_report(kind)`, `boot_time()`, `reliability(days)`, `nvidia_smi()`, `winsat(kind)`, `timer_resolution()` | parsers puros com fixtures XML/JSON |
| `core/net.rs` | Conexões, config IP/DHCP, traceroute, DNS, hosts, firewall | `connections()`, `ip_config()`, `path_diagnostics(target)`, `set_dns(...)`, `neighbors()`, `hosts_read()/hosts_write()` | parsers de `Get-NetTCPConnection`; validação de linha de hosts; recibo de DNS |
| `core/autoruns.rs` | Tarefas, serviços, drivers, WMI, Winlogon, AppInit | `scan()`, `scheduled_tasks()`, `services()`, `drivers()` | parsers de CIM/schtasks com fixtures |
| `core/features.rs` | Recursos opcionais do Windows | `list()`, `enable(name)`, `disable(name)` | parser de `Get-WindowsOptionalFeature` |

**Regras de código (do `01-arquitetura-codigo.md`):** lógica pura testável no core; UI fina; erros curtos; sem `unwrap()` em I/O; parsers separados da execução (`parse_*` puro + `*` que executa). Reusar `proc::run_ps_json`, `proc::run_command`, `proc::run_streaming` (todos já criam `CREATE_NO_WINDOW`).

### 6.2 Comandos Tauri / DTO / mapping / IPC

```rust
// src-tauri/src/commands.rs
#[tauri::command] pub async fn components_snapshot() -> CmdResult<ComponentsSnapshot>;
#[tauri::command] pub async fn components_install(id: String, confirmation: String) -> CmdResult<ActionResult>;
#[tauri::command] pub async fn components_upgrade(id: String, confirmation: String) -> CmdResult<ActionResult>;
#[tauri::command] pub async fn components_upgrade_all(confirmation: String) -> CmdResult<ActionResult>;
#[tauri::command] pub async fn components_export() -> CmdResult<ExportResult>;   // grava em data/reports
#[tauri::command] pub async fn components_import(path: String, confirmation: String) -> CmdResult<ActionResult>;
#[tauri::command] pub async fn diag_snapshot() -> CmdResult<DiagSnapshot>;
#[tauri::command] pub async fn net_snapshot() -> CmdResult<NetSnapshot>;
#[tauri::command] pub async fn autoruns_snapshot() -> CmdResult<AutorunsSnapshot>;
```

- **DTO** (`src-tauri/src/dto.rs`): `ComponentsSnapshot { winget: WingetInfo, items: Vec<ComponentItem> }`, `ComponentItem { id, nome, descricao, fonte, instalado, versao_instalada, versao_disponivel, atualizavel, verificavel, requer_admin, observacao }`, `WingetInfo { disponivel, versao, fontes: Vec<String>, politicas: Vec<String>, log_dir }`. Contrato em **camelCase**, igual ao `apps/desktop/web/src/lib/ipc.ts`.
- **Mapping** (`src-tauri/src/mapping.rs`): tradução core → DTO, sem campos de segredo (nada de VT aqui).
- **IPC** (`apps/desktop/web/src/lib/ipc.ts`): `invoke('components_snapshot')`, etc. **Nenhuma lógica de segurança no frontend** — a confirmação é validada no Rust.
- **Tela**: `apps/desktop/web/src/features/components/ComponentsScreen.tsx` + rota no nav (`Protação, Tron, Windows, Booster, Jogos, Atualizações, Aplicativos, **Componentes**, Configurações`). Reusar `TaskSlot`, `ConfirmState`, `badge`, `primary_button`, `danger_button` do design system; tokens de `docs/design-system/tokens.css`.
- **egui (fallback)**: `src/ui/components_view.rs` espelhando, para manter paridade enquanto a React é a interface principal.

> ⚠️ Os arquivos `src-tauri/src/{dto,mapping,commands,lib}.rs`, `apps/desktop/web/src/lib/ipc.ts` e `apps/desktop/web/src/features/{games,updates}/**` estão em edição concorrente pelo agente principal. **Esta pesquisa não os tocou**; a implementação deve ser coordinateada (ideal: uma branch dedicada depois que o agente principal liberar esses arquivos).

### 6.3 Invariantes de segurança a preservar (checklist)

- [ ] `CONFIRMAR` digitado no **core** para instalar/atualizar; `APAGAR` para remoções futuras.
- [ ] Ações que exigem admin **desabilitadas na origem** quando `!admin`, com tooltip (não falhar depois do clique).
- [ ] Catálogo **curado e imutável**: nenhum ID/URL vindo do usuário ou da rede.
- [ ] Nenhuma URL arbitrária; apenas `winget`/`msstore`; fontes de terceiros proibidas.
- [ ] Recibo em `data/backups` para toda mudança reversível; switch bloqueado sem recibo.
- [ ] `winget --silent` só após consentimento; log registra o modo.
- [ ] Timeout + cancelamento em toda execução; `proc::kill_all_children` no fechamento (Tron **nunca** é morto).
- [ ] Log em `data/logs` sem caminhos pessoais/segredos; relatório versionado usa `C:\…`.
- [ ] Testes **não** tocam registro real, rede real, winget real, arquivos pessoais → mock do runner + fixtures.
- [ ] Erros curtos em pt-BR; nada de colar a saída bruta do console.
- [ ] Nunca reiniciar o PC sozinho por causa de reboot pendente — apenas avisar.

### 6.4 Atualização documental (obrigatória junto com a implementação)

- `docs/agents-wiki/01-arquitetura-codigo.md` → novos módulos em `src/core/`.
- `docs/agents-wiki/03-seguranca-regras.md` → nova seção “Gerenciamento de componentes (winget)” com as invariantes acima.
- `docs/agents-wiki/04-integracoes.md` → winget, fontes, códigos de saída, log.
- `docs/agents-wiki/06-estado-atual` / `relatorios/` → relatório de entrega com evidências.
- `docs/design-preview/index.html` + `docs/design-system/icon-map.md` → nova tela/ícones.

---

## 7. Referências

**Windows Package Manager (Microsoft Learn)**
- Visão geral e comandos — https://learn.microsoft.com/en-us/windows/package-manager/winget/
- `install` — https://learn.microsoft.com/en-us/windows/package-manager/winget/install
- `upgrade` — https://learn.microsoft.com/en-us/windows/package-manager/winget/upgrade
- `list` — https://learn.microsoft.com/en-us/windows/package-manager/winget/list
- `search` / `show` — https://learn.microsoft.com/en-us/windows/package-manager/winget/search · https://learn.microsoft.com/en-us/windows/package-manager/winget/show
- `source` — https://learn.microsoft.com/en-us/windows/package-manager/winget/source
- `export` / `import` — https://learn.microsoft.com/en-us/windows/package-manager/winget/export · https://learn.microsoft.com/en-us/windows/package-manager/winget/import
- `configure` (DSC) — https://learn.microsoft.com/en-us/windows/package-manager/winget/configure
- `pinning` — https://learn.microsoft.com/en-us/windows/package-manager/winget/pinning
- `settings` — https://learn.microsoft.com/en-us/windows/package-manager/winget/settings
- Troubleshooting / logs / exit codes — https://learn.microsoft.com/en-us/windows/package-manager/winget/troubleshooting
- **Tabela de códigos de saída** — https://github.com/microsoft/winget-cli/blob/master/doc/windows/package-manager/winget/returnCodes.md
- Repositório comunitário (manifestos) — https://github.com/microsoft/winget-pkgs
- Validação de pacotes (10 etapas) — https://github.com/microsoft/winget-pkgs/blob/master/doc/Validation.md
- Políticas (PUA) — https://github.com/microsoft/winget-pkgs/blob/master/doc/Policies.md
- Cliente (CLI, módulo PS, API COM) — https://github.com/microsoft/winget-cli
- Módulo PowerShell `Microsoft.WinGet.Client` — https://www.powershellgallery.com/packages/Microsoft.WinGet.Client/
- Schema do export — https://aka.ms/winget-packages.schema.2.0.json

**Microsoft Learn (sistema, energia, rede)**
- Sysinternals (índice) — https://learn.microsoft.com/en-us/sysinternals/
- Autoruns — https://learn.microsoft.com/en-us/sysinternals/downloads/autoruns
- Process Explorer — https://learn.microsoft.com/en-us/sysinternals/downloads/process-explorer
- TCPView — https://learn.microsoft.com/en-us/sysinternals/downloads/tcpview
- RAMMap — https://learn.microsoft.com/en-us/sysinternals/downloads/rammap
- `powercfg` (batteryreport/sleepstudy/energy/requests) — https://learn.microsoft.com/en-us/windows-hardware/design/device-experiences/powercfg-command-line-options
- `powercfg` (SleepStudy) — https://learn.microsoft.com/en-us/windows-hardware/design/device-experiences/modern-standby-sleepstudy
- WinSAT — https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/winsat-mem
- DISM features — https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/enable-or-disable-windows-features-using-dism
- Driver store — https://learn.microsoft.com/en-us/windows-hardware/drivers/install/driver-store
- Reliability Monitor — https://learn.microsoft.com/en-us/troubleshoot/windows-server/other-tools/use-reliability-monitor
- `Get-StorageReliabilityCounter` — https://learn.microsoft.com/en-us/powershell/module/storage/get-storagereliabilitycounter
- hosts — https://learn.microsoft.com/en-us/hosts
- NRPT — https://learn.microsoft.com/en-us/windows-server/networking/nrpt
- Kernel-Boot (eventos) — https://learn.microsoft.com/en-us/windows/win32/perfctrs/kernel-boot-event
- Working set — https://learn.microsoft.com/en-us/windows/win32/memory/working-set
- Prioridades de processo — https://learn.microsoft.com/en-us/windows/win32/procthread/priority-classes
- Throttling de processador — https://learn.microsoft.com/en-us/windows/win32/procthread/processor-throttling-and-performance-mode
- Planos de energia (GUIDs) — https://learn.microsoft.com/en-us/windows-hardware/drivers/power/well-known-power-scheme-guids
- Game Mode — https://learn.microsoft.com/en-us/gaming/gaming-services/game-mode
- Timer resolution — https://learn.microsoft.com/en-us/windows/win32/multimedia/timer-resolution
- `timeBeginPeriod` (regra do Win11) — https://learn.microsoft.com/en-us/windows/win32/api/timeapi/nf-timeapi-timebeginperiod
- `SetProcessInformation` (timer por processo) — https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-setprocessinformation
- HAGS (DirectX blog) — https://devblogs.microsoft.com/directx/hardware-accelerated-gpu-scheduling/
- Fullscreen optimizations — https://devblogs.microsoft.com/directx/optimizing-games-and-background-applications-with-fullscreen-optimizations-in-windows-10/
- MSI mode — https://learn.microsoft.com/en-us/windows-hardware/drivers/display/msi-mode
- MRT (Malware Removal Tool) — https://www.microsoft.com/en-us/download/details.aspx?id=10836

**Fabricantes / terceiros (sites oficiais)**
- NVIDIA System Management Interface — https://docs.nvidia.com/deploy/nvidia-smi/index.html
- LatencyMon (Resplendence) — https://www.resplendence.com/latencymon
- CrystalDiskInfo / CrystalDiskMark — https://crystalmark.info/en/software/crystaldiskinfo/
- HWiNFO — https://www.hwinfo.com/
- CPU-Z (CPUID) — https://www.cpuid.com/softwares/cpu-z.html
- GPU-Z (TechPowerUp) — https://www.techpowerup.com/gpuz/
- SUMO (Eclipse Foundation) — https://eclipse.dev/sumo/
- NVCleanstall (TechPowerUp) — https://www.techpowerup.com/download/nvcleanstall/
- DDU (Wagnardsoft) — https://www.wagnardsoft.com/display-driver-uninstaller-DDU-/
- ISLC (Wagnardsoft) — https://www.stairway.com/islc/
- simplewall — https://github.com/henrypp/simplewall
- Everything — https://www.voidtools.com/
- TreeSize — https://www.jam-software.com/treesize
- WizTree — https://antibodysoftware.com/wiztree/
- UniGetUI (Devolutions) — https://devolutions.net/unigetui/
- System Informer — https://systeminformer.com/
- NirSoft (CurrPorts, HostsMan) — https://www.nirsoft.net/
- Sysinternals Live — https://live.sysinternals.com/
- Chocolatey (segurança) — https://docs.chocolatey.org/en-us/information/security

---

*Relatório gerado em 2026-12-22 por subagente de pesquisa. Nenhum arquivo do repositório foi alterado além deste arquivo; nenhum comando de instalação, atualização, elevação ou remoção foi executado. Todos os IDs winget citados foram verificados por `winget show --id <ID> --exact --source winget` em 2026-12-22 com `winget v1.30.320`.*
