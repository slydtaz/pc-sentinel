# 2026-12-22 — Pesquisa: funcionalidades de apps de segurança/otimização que o PC Sentinel não tem

> **Escopo desta pesquisa:** Levantamento amplo, somente leitura, do que suítes e utilitários
> de segurança/otimização/limpeza/desinstalação do Windows oferecem e o PC Sentinel **não** tem.
> Nenhum código foi alterado. Nenhum commit/push/release.
>
> **Arquivos-fonte do estado atual do PC Sentinel** (somente leitura, verificados por `grep`/`Read`):
> `src/core/*`, `src-tauri/src/{commands,dto,mapping,lib}.rs`, `src/ui/*`, `apps/desktop/web/src/*`.

---

## 1. Resumo executivo e metodologia

### 1.1 Resumo executivo

O PC Sentinel é hoje um app **local-first, de ação sob demanda, com foco em dois eixos verticais**:
(1) limpeza de temporários do Windows + ferramentas de reparo nativas (DISM/SFC/CHKDSK/Winsock/Defender),
(2) Trio de terceiros (TronScript / Hydra / VirusTotal) e ajustes de performance **reversíveis por recibo**.

Contra o conjunto de suítes analisadas, a maior parte das lacunas **não é de algoritmo**, é de
**superfície**: o `core` já possui várias capacidades que **nunca foram expostas na ponte Tauri/React**
(análise de disco, benchmark/flush de DNS, configuração de rede, criação de ponto de restauração,
CHKDSK, otimização de volume/TRIM). Ou seja, existe um bloco de trabalho **"de graça"** (paridade
React ↔ egui) que entrega valor imediato sem tocar nas invariantes de segurança.

As lacunas **estruturais** (exigem módulo novo) são:

| # | Lacuna estrutural | Peso |
|---|---|---|
| L1 | **Desinstalação com varredura de restos + quarentena restaurável** (o inventário Win32 existe, mas é estritamente leitura; `UninstallString` nunca é lido) | **Alto** |
| L2 | **Inicialização & Execução**: tarefas agendadas, serviços do Windows, drivers, plugins/menu de contexto, extensões de shell, itens de inicialização de terceiros (Autoruns) — hoje só `Run`/`RunOnce`/pastas | **Alto** |
| L3 | **Rede & Firewall**: conexões ativas por processo, portas em escuta, regras de firewall, editor de `hosts`, ping/traceroute, consumo de dados | **Alto** |
| L4 | **Limpeza Ampliada**: caches de navegador, logs, WER, Delivery Optimization, `Windows.old`, clipboard, histórico de execução, notificações, limpeza agendada | **Alto** |
| L5 | **Privacidade & Políticas**: rastreadores/telemetria, cookies/sessões de navegador, extensões, verificação de patches de programas | **Médio** |
| L6 | **Análise de Disco**: maiores arquivos, duplicados por hash, árvore de diretórios, arquivos antigos | **Médio** |
| L7 | **Sistema & Hardware**: CPU/GPU/RAM/placa-mãe/BIOS, bateria/energia, recursos opcionais, `winget` | **Médio** |
| L8 | **Adware/PUP/hijacker** (AdwCleaner): varredura dedicada de adware, extensões e sequestro de navegador | **Médio** |

### 1.2 Metodologia

1. **Inspeção do estado atual** — leitura integral de `src/core/{uninstaller,windows_tools,startup,booster,safety,dangerous,hydra_cleanup,health_snapshots,protection,updates,scanners}.rs`,
   `src-tauri/src/{commands,mapping,lib}.rs`, `src/ui/{windows_view,booster_view,uninstaller_view}.rs` e
   `apps/desktop/web/src/{features/*,lib/ipc.ts,components/*}`. Todas as afirmações "tem/não tem" da
   seção 2 têm referência `arquivo:linha` verificável.
2. **Pesquisa web em fontes primárias** — páginas oficiais de produto, documentação oficial da
   Microsoft/Sysinternals, manuais oficiais e changelogs (as URLs estão no texto e na seção 7).
   Fontes secundárias (reviews) foram usadas apenas para confirmar precificação/posição de recurso,
   sempre contra a fonte oficial.
3. **Mapeamento de recursos → APIs do Windows** — cada recurso concorrente foi decomposto nas APIs
   do Windows que o implementam (registro, WMI/CIM, PowerShell cmdlets, `schtasks`, `netsh`,
   `powercfg`, `dism`, `winget`, `Win32_*`), e então confrontado com o `core` existente.
4. **Classificação de risco** — todo candidato foi classificado por: risco, reversibilidade, exigência de
   `CONFIRMAR`/`APAGAR`, exigência de admin e esforço (P/M/G), conforme as invariantes de
   `docs/agents-wiki/03-seguranca-regras.md`.

### 1.3 Ressalva de escopo

Este relatório **não** propõe desligar ou enfraquecer nenhuma invariante. Onde a concorrência é
"agressiva" (limpeza de registro em massa, `defrag` do registro, desligar `WSearch`, `/ResetBase`,
remoção automática de todos os restos), a recomendação é **não implementar** ou implementar **com
recebido + confirmação digitada + lista de exclusão**, conforme detalhado na seção 5.2.

---

## 2. Matriz "PC Sentinel tem × não tem"

Legenda: **T** = tem · **P** = parcial · **—** = não tem.
Referências `arquivo:linha` apontam para o que existe hoje.

### 2.1 Proteção / Ameaças

| Recurso | Concorrentes | PC Sentinel | Referência |
|---|---|---|---|
| Status do Defender + assinaturas + ameaças | todos | **T** | `src/core/windows_tools.rs:447` (`defender_status`), `:478` (`defender_threats`), `:528` (`defender_update_signatures`) |
| Scan rápido/completo do Defender | todos | **T** | `src/core/windows_tools.rs:662` (`defender_scan`); UI React `apps/desktop/web/src/features/windows/WindowsScreen.tsx:152-157` |
| Remoção de ameaças | Malwarebytes, MS PC Manager | **T** | `src/core/windows_tools.rs:730` (`defender_remove_threat`) |
| Varredura de **adware / PUP / browser hijacker** | AdwCleaner | **—** | — |
| Quarentena/restauração de itens removidos (fora de jogos) | AdwCleaner, Revo | **P** | existe `src/core/dangerous.rs:197` (`quarantine_files`) e `:269` (`restore_manifest`), mas **só** para achados de jogos (`dangerous.rs:147`) |
| Extensões de navegador / sequestro de página inicial | AdwCleaner, HiBit, CCleaner | **—** | — |
| Bloqueio de anúncios/telemetria em runtime | CCleaner Privacy Guard, IObit Browser Protection | **—** | — |
| Bloqueio de DNS / anti-hijack | IObit DNS Protector | **—** | — |
| Verificação de arquivo único / hash no VT (fora de jogos) | Process Explorer, System Informer | **P** | `src/core/scanners.rs:151` (`sha256_file`), `src/core/virustotal.rs` (`scan_hashes`) — acoplados ao scan de jogos, sem comando "verificar este arquivo" |
| "Safe folder" anti-ransomware | IObit | **—** | — |
| Painel agregado de proteção | — | **T** | `src/core/protection.rs:114` (`collect_snapshot`); UI `apps/desktop/web/src/components/shell/AppShell.tsx:281-301` |

### 2.2 Desinstalação e restos de aplicativos

| Recurso | Concorrentes | PC Sentinel | Referência |
|---|---|---|---|
| Inventário de aplicativos Win32 (HKCU/HKLM, 32/64 bits) | Revo, HiBit, CCleaner | **T** | `src/core/uninstaller.rs:88` (`inventory`), `:57` (`parse_registry_fixtures` com testes) |
| Leitura de `UninstallString` / execução do desinstalador | Revo, HiBit | **— (proibido hoje)** | `src/core/uninstaller.rs:1-4` (doc: "O inventário não executa `UninstallString` nem altera registro/arquivos"); `docs/agents-wiki/03-seguranca-regras.md:65-68` |
| Varredura de **restos** (pastas, registro, serviços, tarefas, atalhos) | Revo (Safe/Moderate/Advanced), HiBit, CCleaner, MS PC Manager | **—** | — (existe `hydra_cleanup.rs:500` `scan_cleanup`, mas restrito a jogos/Hydra) |
| Modo "Forced Uninstall" (app sem entrada de registro) | Revo, HiBit | **—** | — |
| Desinstalação em **lote** | HiBit, Glary, Patch My PC | **—** | — |
| Monitor de instalação (rastrear o que o instalador criou) | Revo (Trace Log), HiBit | **—** | — |
| Backup de registro antes de desinstalar + restauração item a item | Revo, HiBit, Wise Care 365 | **P** | `src/core/safety.rs:646` (`export_reg_in`), `:861` (`revert_in`) — infraestrutura existe, fluxo de desinstalação não |
| Ponto de restauração do sistema antes da ação | Revo, HiBit, Wise | **T (core) / — (React)** | `src/core/windows_tools.rs:789` (`create_restore_point`) — **não exposto** em `src-tauri/src/mapping.rs:344` (catálogo Tauri tem só `sig/quick/full/dism/sfc/winsock`) |
| Desinstalar apps da Microsoft Store (UWP/Appx) | Revo, HiBit, MS PC Manager | **—** | — (hint explícito em `apps/desktop/web/src/features/apps/AppsScreen.tsx:47-51`) |
| Remover extensões de navegador | HiBit | **—** | — |
| UI de desinstalação | — | **— (leitura)** | `apps/desktop/web/src/features/apps/AppsScreen.tsx:39` ("Nenhuma alteração será feita nesta tela") |

### 2.3 Limpeza de disco

| Recurso | Concorrentes | PC Sentinel | Referência |
|---|---|---|---|
| Temporários do usuário / Windows / Prefetch | todos | **T** | `src/core/windows_tools.rs:58-84` |
| Cache de miniaturas | CCleaner, BleachBit, Wise | **T** | `src/core/windows_tools.rs:85-93` (`thumbcache`) |
| Cache do Windows Update (`SoftwareDistribution\Download`) | todos | **T** | `src/core/windows_tools.rs:94-104` (`wu_cache`) |
| Dumps de falha (`CrashDumps`, `Minidump`) | BleachBit, Wise | **T** | `src/core/windows_tools.rs:114-125` (`crash_dumps`) |
| Lixeira | todos | **T** | `src/core/windows_tools.rs:126-134` (`recycle_bin`) |
| Cache DirectX (`D3DSCache`) | IObit, Wise | **T** | `src/core/windows_tools.rs:135-143` (`dx_cache`) |
| Cache de Internet (`INetCache`) | — | **T** | `src/core/windows_tools.rs:105-113` (`inet_cache`) |
| **Caches de navegador (Edge/Chrome/Firefox)** | CCleaner, BleachBit, Wise | **—** | — |
| **Logs do Windows / WER / relatórios de erro** | BleachBit, Wise, IObit | **—** | — |
| **Delivery Optimization / arquivos de atualização** | Wise | **—** | — |
| **`Windows.old` (instalação anterior)** | Microsoft PC Manager, Storage Sense | **—** | — |
| **Clipboard / área de transferência** | BleachBit | **—** | — |
| **Histórico de execução (`RunMRU`/Documentos recentes)** | BleachBit, Wise, CCleaner | **—** | — |
| **Notificações / databases de apps** | BleachBit, Wise | **—** | — |
| **Downloads antigos / instaladores obsoletos** | IObit, Wise | **—** | — |
| **Limpeza agendada (diária/semanal/aoircular)** | Wise Care 365, Glary Pro, CCleaner Pro | **—** | — |
| Preview item-a-item antes de apagar | BleachBit | **P** | limpeza é **por categoria** (`WindowsScreen.tsx:99-114`), sem lista de arquivos |
| Limpeza de componente (`WinSxS`) | — | **T** | `src/core/windows_tools.rs:829` (`dism_component_cleanup`) — exposto como tool `dism` no React (`mapping.rs:368`) |
| Limpar cache DNS | todos | **T (egui) / — (React)** | `src/core/windows_tools.rs:896` (`dns_flush`); usado em `src/ui/windows_view.rs:951`, ausente na ponte Tauri |

### 2.4 Análise de disco

| Recurso | Concorrentes | PC Sentinel | Referência |
|---|---|---|---|
| Maiores arquivos + maiores pastas de 1º nível | Glary, IObit, MS PC Manager, HiBit | **P (core) / — (React)** | `src/core/windows_tools.rs:361` (`analyze_disk` → `DiskReport{total_bytes,top_dirs,top_files}`); usado **apenas** em `src/ui/windows_view.rs:1105`; **não** exposto em `src-tauri/src/commands.rs` |
| Uso por pasta / árvore de diretórios | MS PC Manager, HiBit (tree view) | **—** | — |
| Duplicados por conteúdo (hash) | Glary, IObit, HiBit, Everything | **—** | — |
| Filtros: arquivos grandes (>N MB), antigos (>N dias) | MS PC Manager, IObit, Wise | **—** | — |
| Espaço livre / saúde de volume | todos | **P** | `src/core/windows_tools.rs:1105` (`disk_health` → SMART/temperatura/desgaste); livre aparece em `src/core/booster.rs:1499` (`health`) |
| SMART, temperatura, desgaste | — | **T** | `src/core/windows_tools.rs:984` (`DiskHealth`), `:1105`; UI `WindowsScreen.tsx:162-180` |

### 2.5 Inicialização e execução

| Recurso | Concorrentes | PC Sentinel | Referência |
|---|---|---|---|
| Itens `Run`/`RunOnce` (HKCU+HKLM) + `StartupApproved` + pastas de inicialização | CCleaner, Glary, Wise | **T** | `src/core/startup.rs:248` (`list`), `:328` (`set_enabled`); chaves em `:126-135` |
| Toggle **reversível** de inicialização (nunca apaga o valor original) | — (diferencial do PC Sentinel) | **T** | `src/core/startup.rs:324-327` (doc: "**Nunca apaga o valor `Run`**"), recibo em `src/core/safety.rs:129` |
| **Impacto de inicialização (Alto/Médio/Baixo)** | Microsoft, Autoruns, Task Manager | **—** | — |
| **Tarefas agendadas** (Task Scheduler) | Autoruns, HiBit, Wise | **—** | — |
| **Serviços do Windows** (com descrição) | Autoruns, HiBit, System Informer, Wise | **P** | `src/core/booster.rs:61` — 8 tweaks de serviço (`svc(...)`) alternam serviço por nome; **não há listagem** de serviços |
| **Drivers** | Autoruns, System Informer | **—** | — |
| **Plugins de navegador / menu de contexto (shell extensions)** | Autoruns, HiBit, Glary | **—** | — |
| **Item hijacks / AppInit / Winlogon / WMI / Boot Execute / Winsock LSP** | Autoruns | **—** | — |
| Fila de inicialização | Glary, Wise | **—** | — |
| Relatório de "o que roda sozinho" | Autoruns | **—** | — |

### 2.6 Sistema / Hardware

| Recurso | Concorrentes | PC Sentinel | Referência |
|---|---|---|---|
| CPU / GPU / RAM / placa-mãe / BIOS | Wise, Glary, PC Manager | **—** | — |
| Temperatura de CPU | — | **P (disco)** | `src/core/windows_tools.rs:984` — temperatura só de disco; CPU via `MSAcpi_ThermalZoneTemperature` ausente |
| Relatório de bateria / saúde da bateria | Wise, Microsoft | **—** | — (`powercfg /batteryreport` — https://learn.microsoft.com/en-us/windows-hardware/design/device-experiences/powercfg-command-line-options) |
| Consumo de energia / planos de energia | — | **P** | `src/core/booster.rs:340` (plano Alto Desempenho), `:350` (hibernação) |
| Tempo de boot | Autoruns, Task Manager | **—** | — |
| Eventos críticos / confiabilidade | — | **T** | `src/core/windows_tools.rs:1114` (`SystemEvent`), `:1194` (`recent_critical_events` 14d); UI `WindowsScreen.tsx:183-200` |
| Motivos de reinício pendente | — | **T** | `src/core/windows_tools.rs:1273` (`pending_reboot_reasons`) — **não exposto no React** |
| Ponto de restauração do sistema (criar) | Revo, HiBit, Wise | **T (core) / — (React)** | `src/core/windows_tools.rs:789` |
| Gerenciador de pontos de restauração (listar/excluir) | HiBit, Wise | **—** | — |
| Recursos opcionais do Windows | — | **—** | — (`Get-WindowsOptionalFeature -Online` — https://learn.microsoft.com/en-us/powershell/module/dism/get-windowsoptionalfeature) |
| Atualizações do Windows (status/build/EOL) | todos | **T** | `src/core/updates.rs:527` (item `windows`), `:467` (`evaluate_windows_build`) |
| Instalar/atualizar programas (winget) | Patch My PC, SUMo, CCleaner Software Updater | **—** | — |
| Monitor de processos / recursos em tempo real | System Informer, MS PC Manager | **—** | — |

### 2.7 Rede

| Recurso | Concorrentes | PC Sentinel | Referência |
|---|---|---|---|
| Adaptadores, IP, DNS, velocidade do link | Glary, Wise | **P (egui) / — (React)** | `src/core/windows_tools.rs:1252` (`net_config`); usado em `src/ui/windows_view.rs:961` |
| Benchmark de DNS + servidores | — | **T (egui) / — (React)** | `src/core/windows_tools.rs:1205` (`DnsProbe`), `:1224` (`dns_benchmark`); `src/ui/windows_view.rs:956` |
| Flush de DNS | todos | **T (egui) / — (React)** | `src/core/windows_tools.rs:896` |
| Reset de Winsock (reparo de rede) | todos | **T** | `src/core/windows_tools.rs:1266`; tool `winsock` em `mapping.rs:382` |
| **Conexões ativas por processo / portas em escuta** | System Informer, TCPView, Glary | **—** | — (`Get-NetTCPConnection` — https://learn.microsoft.com/en-us/powershell/module/nettcpip/get-nettcpconnection) |
| **Regras de firewall (leitura/edição)** | — | **—** | — (`Get-NetFirewallRule` — https://learn.microsoft.com/en-us/powershell/module/netsecurity/get-netfirewallrule) |
| **Editor do arquivo `hosts`** | — | **—** | — |
| Ping / traceroute / teste de velocidade | MS PC Manager, Wise | **—** | — |
| Consumo de dados por adaptador | — | **—** | — (`Get-NetAdapterStatistics` — https://learn.microsoft.com/en-us/powershell/module/netadapter/get-netadapterstatistics) |

### 2.8 Privacidade

| Recurso | Concorrentes | PC Sentinel | Referência |
|---|---|---|---|
| Telemetria/DiagTrack desligado (tweak) | Wise, IObit | **T** | `src/core/booster.rs:380` (categoria "Rede") e demais tweaks; wizard de Privacy já existe |
| Cookies / histórico / senhas salvas de navegador | CCleaner, BleachBit, Wise | **—** | — |
| Rastreadores / telemetría de apps | BleachBit, CCleaner | **—** | — |
| Extensões de navegador (gerenciador) | HiBit, AdwCleaner | **—** | — |
| Verificação de **patches de programas instalados** | Patch My PC, SUMo, CCleaner, IObit | **—** | — (o `updates.rs` cobre apenas componentes conhecidos: Tron, Defender, VT, Rust, PowerShell, PC Sentinel — `src/core/updates.rs:527-1021`) |
| Bloqueio de anúncios / anti-tracking em runtime | CCleaner, IObit | **—** | — |

### 2.9 Manutenção / ferramentas

| Recurso | Concorrentes | PC Sentinel | Referência |
|---|---|---|---|
| Desfragmentação / TRIM de volume | Wise, Glary, IObit | **T (egui) / — (React)** | `src/core/windows_tools.rs:872` (`optimize_volume` = `-ReTrim -Defrag`); `src/ui/windows_view.rs:1208` |
| Teste de disco (CHKDSK) | Glary, Wise | **T (egui) / — (React)** | `src/core/windows_tools.rs:849` (`chkdsk_readonly` = `/scan`); `src/ui/windows_view.rs:1200` |
| Reparo de imagem (DISM) / SFC | todos | **T** | `src/core/windows_tools.rs:829`, `:845`; exposto no React (`mapping.rs:368`, `:375`) |
| **Limpeza de registro** | HiBit, Wise, IObit, Glary, CCleaner | **—** | — (recomendação: **não implementar** — ver 5.2) |
| **Defrag de registro** | Wise | **—** | — (**não implementar**) |
| Atualização de drivers | CCleaner Driver Updater, IObit Hardware Accelerator, DUMo | **—** | — (recomendação: **não implementar** — ver 5.2) |
| Backup/restauração de configurações | Revo, Wise | **P** | `src/core/safety.rs:129` (recibos), `:923` (`list_receipts`), `:949` (`revert_all_in`); export/import em `src-tauri/src/commands.rs` (`backup_export`/`backup_import`) |
| Agendador de tarefas próprio | Wise, CCleaner, Glary | **—** | — |
| **Monitor de processos / recursos** | System Informer, MS PC Manager | **—** | — |
| **File shredder** (apagamento seguro) | BleachBit, HiBit, Glary, IObit | **—** | — |
| **Arquivos temporários do sistema / arquivos antigos** | IObit, Wise, HiBit | **—** | — |
| **Gerenciador de associações de arquivo** | — | **—** | — |
| **Editor de variáveis de ambiente / PATH** | — | **—** | — |
| **Gerenciador de extensões de shell / menu de contexto** | HiBit, Glary | **—** | — |
| **Recuperação de arquivos apagados** | Glary | **—** | — (recomendação: **não implementar**) |
| **Busca instantânea de arquivos (tipo Everything)** | Everything | **—** | — |
| Monitor de energia / "Smart Boost" | MS PC Manager, IObit | **—** | — |
| Relatório comparativo de saúde | — | **T (diferencial)** | `src/core/health_snapshots.rs:43` (`from_health_json`), `:72` (`compare_markdown`) |

### 2.10 Telas e navegação (React)

| Tela atual | Conteúdo | Referência |
|---|---|---|
| **Proteção** (barra global) | 5 pills agregadas | `AppShell.tsx:281-301`; `src/core/protection.rs:114` |
| **Tron** | opções, perfis, execução, log | `apps/desktop/web/src/features/tron/TronScreen.tsx` |
| **Windows** | 6 blocos: temporários, Defender+discos, eventos, ferramentas | `WindowsScreen.tsx:91`, `:137`, `:183`, `:202` |
| **Booster** | saúde, tweaks (34) por categoria, inicialização, resumo/recibos | `BoosterScreen.tsx:112`, `:129`, `:154`, `:209`, `:218`; catálogo `src/core/booster.rs:43-644` (34 itens: 16 `reg` + 8 `svc` + 10 literais) |
| **Jogos** | Hydra, scans, FPs | `apps/desktop/web/src/features/games/GamesScreen.tsx` |
| **Atualizações** | componentes, detalhes | `UpdatesScreen.tsx:72`, `:82`, `:118`, `:141` |
| **Aplicativos** | inventário Win32 somente leitura | `AppsScreen.tsx:53` |
| **Configurações** | VT, dados, sons, updates | `apps/desktop/web/src/features/settings/SettingsScreen.tsx` |
| **Navegação** | 7 abas, `Ctrl+1..7`, paleta `Ctrl+K` | `AppShell.tsx:42` (`TabId`), `:44-52` (`NAV_ITEMS`), `:110-113`, `:121-174` |

### 2.11 Ponte Tauri disponível (superfície de comandos)

Comandos registrados em `src-tauri/src/lib.rs:36-81`:
`app_info`, `protection_snapshot`, `settings_get/save`, `vt_*`, `backup_export/import`, `apps_inventory`,
`tron_*`, `windows_snapshot`, `windows_temp_analyze`, `windows_temp_clean`, `windows_run_tool`,
`booster_*`, `games_*`, `updates_*`, `tron_update_install`, `app_update_apply`, `startup_set_enabled`,
`app_elevate/close/open_data_dir/open_reports_dir`, `app_play_sound`.

**Ausentes na ponte (embora existam no `core`)**: análise de disco, DNS flush/benchmark, config de rede,
criar ponto de restauração, CHKDSK, otimizar volume, motivos de reinício pendente, listar/gerenciar
serviços e tarefas agendadas.

---

## 3. Catálogo de funcionalidades candidatas

Legenda de risco: **B** baixo · **M** médio · **A** alto.
Reversível: **Sim** (com recibo) · **Não** (sob demanda) · **Parcial**.
Esforço: **P** pequeno (< 1 sprint) · **M** médio · **G** grande.

### 3.1 Desinstalação e restos

| # | Nome | Problema que resolve | Concorrentes | Dados/APIs do Windows | Reuso do `core` | Risco | Revers. | Confirmação | Admin | Esforço | Tela |
|---|---|---|---|---|---|---|---|---|---|---|---|
| C-01 | **Desinstalador nativo (executar `UninstallString`)** | apps ficam quebrados quando o desinstalador nativo não roda | Revo, HiBit, CCleaner | `HKCU/HKLM\...\Uninstall\{QuietUninstallString, UninstallString}`; `ShellExecute`/`cmd /c` | `uninstaller.rs:88` (leitura de metadados) | **M** | Não | `CONFIRMAR` | Sim (HKLM) | **M** | Aplicativos |
| C-02 | **Varredura de restos (pastas + registro)** | restos ocupam disco e causam conflitos | Revo (3 níveis), HiBit, MS PC Manager | busca por nome/editor em `%ProgramFiles%`, `%AppData%`, `%LocalAppData%`, `%ProgramData%`, `HKCU\Software\<Editor>`, `HKLM\SOFTWARE\<Editor>` | `hydra_cleanup.rs:500` (`scan_cleanup`), `:1234` (`validate_with`), `dangerous.rs:94` (`is_reparse_point`) | **A** | Sim (quarentena) | `APAGAR` | Sim | **G** | Aplicativos (nova sub-aba "Restos") |
| C-03 | **Varredura de serviços/tarefas/atalhos do app** | serviços órfãos quebram desinstalação e-waste | HiBit, Revo | `Get-CimInstance Win32_Service`, `schtasks /query`, `*.lnk` em `Shell Folders` | `safety.rs:186` (`parse_root`), `proc.rs` (execução) | **A** | Sim | `APAGAR` | Sim | **G** | Aplicativos |
| C-04 | **Forced Uninstall** (app sem entrada de registro) | instalar manualmente deixa app invisível ao Windows | Revo, HiBit | varredura por `InstallLocation`/`DisplayIcon` + desinstalador do próprio app | `uninstaller.rs:104-131` | **A** | Não | `APAGAR` | Sim | **M** | Aplicativos |
| C-05 | **Desinstalação em lote** | remover 10 apps um a um é inviável | HiBit, Glary, Patch My PC | orquestração de C-01/C-02 | `tasks.rs:spawn_task` | **M** | Não | `APAGAR` | Sim | **M** | Aplicativos |
| C-06 | **Monitor de instalação (rastreio)** | permite remover exatamente o que o instalador criou | Revo (Trace Log) | `ReadDirectoryChangesW` + `RegNotifyChangeKeyValue` (ou polling de USN Journal) | **novo** | **M** | Sim (log) | — | Sim | **G** | Aplicativos |
| C-07 | **Backup de registro pré-desinstalação + restauração item a item** | permite desfazer a remoção de chaves | Revo, HiBit, Wise | `reg export` / `RegSaveKey` | `safety.rs:646` (`export_reg_in`), `:861` (`revert_in`) | **B** | Sim | — | Sim | **P** | Aplicativos |
| C-08 | **Desinstalar apps da Microsoft Store (Appx)** | Store apps não aparecem no inventário Win32 | Revo, HiBit, MS PC Manager | `Get-AppxPackage` / `Remove-AppxPackage` | — | **M** | Não | `APAGAR` | Não (usuário) | **M** | Aplicativos |
| C-09 | **Remover extensões de navegador** | extensões residuals mantêm rastreamento | HiBit, AdwCleaner | `HKCU\Software\Microsoft\Windows\CurrentVersion\Extension`; Policies | — | **M** | Não | `APAGAR` | Não | **M** | Privacidade |
| C-10 | **Remover pré-instalado do fabricante (bloatware OEM)** | ocupa GB e gera adware pré-instalado | AdwCleaner, MS PC Manager | inventário Appx por `Publisher` | — | **M** | Sim (quarentena) | `APAGAR` | Sim | **M** | Privacidade / Aplicativos |

### 3.2 Limpeza

| # | Nome | Problema | Concorrentes | Dados/APIs | Reuso | Risco | Revers. | Conf. | Admin | Esforço | Tela |
|---|---|---|---|---|---|---|---|---|---|---|---|
| C-11 | **Cache de navegador (Edge/Chrome/Firefox/Brave)** | caches de 3 navegadores chegam a GB | CCleaner, BleachBit, Wise | `%LOCALAPPDATA%\Google\Chrome\User Data\*\Cache`, `Microsoft\Edge\User Data\*\Cache`, `Mozilla\Firefox\Profiles\*\cache2` | `windows_tools.rs:53` (modelo `TempCategory`), `:215` (`clean_paths`) | **B** | Não | `APAGAR` | Não | **P** | Limpeza (nova aba) |
| C-12 | **Cookies, histórico e sessões de navegador (seletivo)** | privacidade + Libera espaço, mas desloga | CCleaner, BleachBit, Wise | `Cookies`, `History`, `Login Data` (SQLite), `Network\Cookies` | `scanners.rs:151` (hash) | **M** | Não (backup local opcional) | `APAGAR` | Não | **M** | Privacidade |
| C-13 | **Logs do Windows, WER e relatórios de erro** | ocupam espaço e escondem diagnóstico | BleachBit, Wise, IObit | `%ProgramData%\Microsoft\Windows\WER`, `C:\Windows\Logs`, `C:\Windows\Debug` | `windows_tools.rs:53` | **B** | Não | `APAGAR` | Sim | **P** | Limpeza |
| C-14 | **Delivery Optimization / cache de atualização** | 10+ GB em updates já instalados | Wise, MS PC Manager | `C:\Windows\SoftwareDistribution\DeliveryOptimization`, `C:\ProgramData\Microsoft\Windows\DeliveryOptimization` | `windows_tools.rs:94` (modelo) | **B** | Não | `APAGAR` | Sim | **P** | Limpeza |
| C-15 | **`Windows.old` (instalação anterior)** | 15–40 GB após upgrade | MS PC Manager, Storage Sense | `C:\Windows.old` + `DISM /Set-OSUninstallWindow` | — | **A** | **Não (perde rollback)** | `APAGAR` + aviso explícito | Sim | **M** | Limpeza |
| C-16 | **Clipboard / área de transferência** | histórico de conteúdo sensível | BleachBit | `HKCU\Software\Microsoft\Clipboard` | `safety.rs:368` (`reg_read`) | **B** | Não | `APAGAR` | Não | **P** | Privacidade |
| C-17 | **Histórico de execução / documentos recentes** | rastrea uso | BleachBit, Wise, CCleaner | `HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU`, `RecentDocs`, `TypedPaths` | `safety.rs:368` | **B** | Não | `APAGAR` | Não | **P** | Privacidade |
| C-18 | **Notificações e databases de apps** | rastros de atividade | Wise | `NotificationCache`, `%APPDATA%\Microsoft\Windows\Notifications` | — | **B** | Não | `APAGAR` | Não | **P** | Privacidade |
| C-19 | **Cache de fontes / shaders / ícones** | perda de performance ao limpar | IObit | `%LOCALAPPDATA%\FontCache`, `D3DSCache` (já tem), `IconCache.db` | `windows_tools.rs:135` | **B** | Não | `APAGAR` | Não | **P** | Limpeza |
| C-20 | **Downloads antigos / instaladores obsoletos** | pasta Downloads cresce sem limite | IObit, Wise | `Downloads`, `*.exe/.msi/.iso` com idade > N dias | `windows_tools.rs:361` (`analyze_disk`) | **M** | Não | `APAGAR` | Não | **M** | Limpeza |
| C-21 | **Limpeza agendada** | usuário não lembra de limpar | Wise Care 365, Glary Pro, CCleaner Pro | Agendador de Tarefas do Windows (`schtasks /create`) | `tasks.rs`, `proc.rs` | **M** | Sim (excluir a tarefa) | `CONFIRMAR` | Sim | **M** | Limpeza / Configurações |
| C-22 | **Preview item-a-item antes de apagar** | transparência: o usuário vê exatamente o que será removido | BleachBit | lista detalhada por padrão | `windows_tools.rs:278` (`scan_temp`) | **B** | — | — | Não | **P** | Limpeza |

### 3.3 Análise de disco

| # | Nome | Problema | Concorrentes | Dados/APIs | Reuso | Risco | Revers. | Conf. | Admin | Esforço | Tela |
|---|---|---|---|---|---|---|---|---|---|---|---|
| C-23 | **Painel "Espaço em disco" (exposição do `analyze_disk`)** | o core já calcula e a UI React não mostra | MS PC Manager, Glary | `WalkDir` | `windows_tools.rs:361` | **B** | — | — | Não | **P** | Nova aba "Espaço" |
| C-24 | **Maiores arquivos com filtro por tamanho/idade/extensão** | achar as 5 maiores e poder excluir por regra | MS PC Manager, IObit | varredura recursiva + metadados NTFS | `windows_tools.rs:361` | **B** | — | — | Não | **M** | Espaço |
| C-25 | **Duplicados por hash (SHA-256)** | cópias idênticas desperdiçam GB | Glary, IObit, HiBit, Everything | `sha256_file` em blocos | `scanners.rs:151` (`sha256_file`) | **B** | Não | `APAGAR` | Não | **M** | Espaço |
| C-26 | **Árvore de diretórios interativa** | localizar pastas aninhadas | HiBit (tree view), MS PC Manager | idem C-23 | `windows_tools.rs:361` | **B** | — | — | Não | **M** | Espaço |
| C-27 | **Arquivos antigos / não usados há N meses** | arquivar em vez de apagar | Wise, IObit | `LastAccessTime`/`LastWriteTime` | `windows_tools.rs:361` | **B** | — | — | Não | **M** | Espaço |
| C-28 | **Limpar cache de thumbnail/shader/pipeline** | reclaim imediato | IObit | ver C-19 | `windows_tools.rs:85` | **B** | Não | `APAGAR` | Não | **P** | Espaço |

### 3.4 Inicialização e execução

| # | Nome | Problema | Concorrentes | Dados/APIs | Reuso | Risco | Revers. | Conf. | Admin | Esforço | Tela |
|---|---|---|---|---|---|---|---|---|---|---|---|
| C-29 | **Impacto de inicialização (Alto/Médio/Baixo)** | usuário não sabe o que desligar | Microsoft, Autoruns, Task Manager | `StartupApproved` + telemetria `StartupTask`/ADK | `startup.rs:248` | **B** | — | — | Não | **M** | Nova aba "Inicialização" |
| C-30 | **Gerenciador de tarefas agendadas** | tarefas de terceiros reiniciam apps removidos | Autoruns, HiBit, Wise | `schtasks /query /fo csv /v`, `Get-ScheduledTask` | `proc.rs` | **B** (leitura) / **A** (escrita) | Sim (recibo) | `CONFIRMAR` (escrita) | Sim (escrita) | **M** | Inicialização |
| C-31 | **Gerenciador de serviços do Windows (listar + descrição)** | serviços de terceiros consome RAM no boot | Autoruns, System Informer, HiBit | `Win32_Service` (Name, DisplayName, Description, StartMode, State, PathName) | `booster.rs:59` (svc), `safety.rs:368` | **B** (leitura) | — | — | Não | **M** | Inicialização |
| C-32 | **Drivers em inicialização** | drivers legados causam instabilidade | Autoruns, System Informer | `Win32_SystemDriver` | — | **B** (leitura) | — | — | Não | **M** | Inicialização |
| C-33 | **Extensões de shell / menu de contexto** | clique direito lento por extensões de terceiros | Autoruns, HiBit, Glary | `HKCR\CLSID\{...}\InprocServer32`, `ShellEx\ShellFolderView` | `safety.rs:368` | **B** (leitura) / **M** (escrita) | Sim | `CONFIRMAR` | Não | **M** | Inicialização |
| C-34 | **Persistence audit: image hijacks, AppInit, Winlogon, WMI, Boot Execute** |persistência maliciosa silenciosa | Autoruns | chaves `IFEO`, `AppInit_DLLs`, `Winlogon`, `WMI\Subscription` | `safety.rs:368` | **B** (leitura) | — | — | Não | **M** | Proteção |
| C-35 | **Fila de inicialização (delay)** | antecipar apps pesados | Glary, Wise | `StartupApproved` + `Run` order | `startup.rs:328` | **M** | Sim | `CONFIRMAR` | Não | **M** | Inicialização |
| C-36 | **Monitor de processos em tempo real** | ver quem consome CPU/RAM | System Informer, MS PC Manager | `Win32_PerfFormattedData`, `Get-Process`, `Get-NetTCPConnection` por PID | `game_deps.rs` (`monitor_network`) | **B** | — | — | Não | **M** | Nova aba "Processos" |

### 3.5 Rede

| # | Nome | Problema | Concorrentes | Dados/APIs | Reuso | Risco | Revers. | Conf. | Admin | Esforço | Tela |
|---|---|---|---|---|---|---|---|---|---|---|---|
| C-37 | **Conexões ativas por processo** | descobrir app que fala com servidor estranho | System Informer, Glary | `Get-NetTCPConnection` + `Get-Process` (map PID→nome) | `windows_tools.rs:1252` | **B** | — | — | Não | **M** | Nova aba "Rede" |
| C-38 | **Portas em escuta + regra de firewall associada** | porta aberta sem regra | System Informer | `Get-NetTCPConnection -State Listen`, `Get-NetFirewallPortFilter` | — | **B** | — | — | Não | **M** | Rede |
| C-39 | **Leitura de regras de firewall** | auditar portas expostas | — | `Get-NetFirewallRule` + filtros | — | **B** | — | — | Não | **M** | Rede |
| C-40 | **Editor do arquivo `hosts`** | redirecionamento local de domínios | — | `%SystemRoot%\System32\drivers\etc\hosts` | `safety.rs:614` (`backup_file_in`) | **M** | Sim (backup) | `CONFIRMAR` | Sim | **P** | Rede |
| C-41 | **Ping / traceroute / teste de velocidade** | diagnosticar lentidão | MS PC Manager, Wise | `ping.exe`, `tracert.exe`, `curl`/`Invoke-WebRequest` (download de teste) | `proc.rs` | **B** | — | — | Não | **P** | Rede |
| C-42 | **Consumo de dados por adaptador** | roaming/teto de dados | — | `Get-NetAdapterStatistics` | `windows_tools.rs:1252` | **B** | — | — | Não | **P** | Rede |
| C-43 | **Diagnóstico de rede "tudo em um clique"** | reparo em cascata | todos | flush DNS + reset Winsock + renew DHCP + `ipconfig /release` | `windows_tools.rs:896`, `:1266` | **M** | Não | `CONFIRMAR` | Sim | **M** | Rede |

### 3.6 Sistema / Hardware

| # | Nome | Problema | Concorrentes | Dados/APIs | Reuso | Risco | Revers. | Conf. | Admin | Esforço | Tela |
|---|---|---|---|---|---|---|---|---|---|---|---|
| C-44 | **Inventário de hardware (CPU/GPU/RAM/placa-mãe/BIOS)** | inventário para suporte/diagnóstico | Wise, Glary | `Get-CimInstance Win32_Processor / Win32_VideoController / Win32_PhysicalMemory / Win32_BaseBoard / Win32_BIOS` | `windows_tools.rs:1105` (mesmo padrão de `run_ps_json`) | **B** | — | — | Não | **P** | Nova aba "Sistema" |
| C-45 | **Saúde e capacidade da bateria** | notebook que não dura o dia | Microsoft | `powercfg /batteryreport /output <relatorio>`; `Win32_Battery` | `proc.rs` | **B** | — | — | Não | **M** | Sistema |
| C-46 | **Relatório de energia/planos** | entender consumo | — | `powercfg /energy` (requer admin), `powercfg /list` | `booster.rs:340` | **B** | — | — | Sim (energy) | **P** | Sistema |
| C-47 | **Recursos opcionais do Windows** | debloatar com segurança e reversibilidade | Windows | `Get-WindowsOptionalFeature -Online`, `Enable/Disable-WindowsOptionalFeature` | `booster.rs` (modelo de tweak reversível) | **M** | Sim (via recibo) | `CONFIRMAR` | Sim | **M** | Booster / Sistema |
| C-48 | **Gerenciador de pontos de restauração** | pontos antigos ocupam GB; preciso antes de mexer | HiBit, Wise | `Get-ComputerRestorePoint`, `Remove-ComputerRestorePoint` | `windows_tools.rs:789` | **M** | Não | `CONFIRMAR` | Sim | **M** | Sistema |
| C-49 | **Tempo de boot (eventos de boot/perf)** | lentidão no início | Autoruns, Task Manager | `Win32_OperatingSystem.LastBootUpTime`, eventos `Diagnostics-Performance` (ID 100) | `windows_tools.rs:1194` (parser de eventos) | **B** | — | — | Não | **M** | Sistema |
| C-50 | **Atualização de drivers** | drivers velhos causam crash | CCleaner, IObit, DUMo | WMI `Win32_PnPSignedDriver` + origem do driver | — | **A** | — | `CONFIRMAR` | Sim | **G** | **não implementar** (5.2) |
| C-51 | **Atualização de programas via `winget`** | 1 comando atualiza tudo | Patch My PC, SUMo, CCleaner | `winget list --upgrade-available`, `winget upgrade --id ...` | `updates.rs:1074` (padrão de checkers), `proc.rs` | **B** (leitura) / **M** (execução) | Não | `CONFIRMAR` | Às vezes | **M** | Nova aba "Componentes" |
| C-52 | **Atualização de programas por base própria (tipo SUMo)** | apps fora do winget ficam parados | SUMo, Patch My PC | base de padrões URL por editor + scraping | `updates.rs` (parsing de releases GitHub já pronto) | **M** | Não | `CONFIRMAR` | Não | **G** | Atualizações (extensão) |
| C-53 | **Teste de memória RAM** | memória faulty causa crash | Glary, PC Doctor | `mdsched.exe` (agenda teste na próxima reinicialização) | `proc.rs` | **M** | Não | `CONFIRMAR` | Sim | **P** | Sistema |

### 3.7 Privacidade

| # | Nome | Problema | Concorrentes | Dados/APIs | Reuso | Risco | Revers. | Conf. | Admin | Esforço | Tela |
|---|---|---|---|---|---|---|---|---|---|---|---|
| C-54 | **Auditoria de rastreadores/telemetria de apps** | saber o queinstalled coleta | BleachBit, CCleaner | inventário de apps + chaves de telemetria conhecidas | `booster.rs` (catálogo de tweaks) | **B** (leitura) | — | — | Não | **M** | Nova aba "Privacidade" |
| C-55 | **Bloqueio de telemetria em nível de política/app** | reduzir coleta sem quebrar | Wise, IObit | `AllowTelemetry` (Intune), `DisableTelemetry`, políticas de app | `booster.rs:59` (svc), `:44` (reg) | **M** | Sim (recibo) | `CONFIRMAR` | Sim | **M** | Privacidade |
| C-56 | **Limpeza de cookies/sessões (seletivo)** | privacidade sem deslogar de tudo | CCleaner, BleachBit | ver C-12 | — | **M** | Não | `APAGAR` | Não | **M** | Privacidade |
| C-57 | **Localizador de senhas/arquivos sensíveis** | achar credenciais expostas em disco | CCleaner (Privacy Protection) | varredura por nome/extensão (`.kdbx`, `.pem`, `*.env`, `id_rsa`) | `windows_tools.rs:361` | **B** | — | — | Não | **M** | Privacidade |
| C-58 | **Verificar um arquivo avulso no VirusTotal** | dúvida sobre um .exe isolado | Process Explorer, System Informer | `sha256_file` + `VTClient::scan_hashes` | `scanners.rs:151`, `virustotal.rs` | **B** | — | — | Não | **P** | Proteção (a aba Jogos pode reaproveitar) |
| C-59 | **Detecção de adware/PUP/hijacker** | pop-ups e sequestro de navegador | AdwCleaner | assinaturas de adware: proxy WINSOCK, `StartupApproved` suspeito, extensões, política de proxy, `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings` | `safety.rs:368`, `scanners.rs` (heurísticas) | **M** | Sim (quarentena) | `APAGAR` | Sim | **G** | Proteção (nova sub-aba) |
| C-60 | **Verificação de patches de programas instalados** | app desatualizado = risco | Patch My PC, SUMo, CCleaner | ver C-51/C-52 | `updates.rs` | **M** | Não | `CONFIRMAR` | Não | **G** | Atualizações |

### 3.8 Ferramentas diversas

| # | Nome | Problema | Concorrentes | Dados/APIs | Reuso | Risco | Revers. | Conf. | Admin | Esforço | Tela |
|---|---|---|---|---|---|---|---|---|---|---|---|
| C-61 | **File shredder (apagamento seguro)** | arquivo deletado ainda recuperável | BleachBit, HiBit, Glary, IObit | sobrescrita do arquivo + `fsutil`/cipher | `dangerous.rs:197` (quarentena) | **M** | **Não** | `APAGAR` | Não | **M** | Espaço / Privacidade |
| C-62 | **Busca instantânea de arquivos (tipo Everything)** | `Everything` é imbatível nisso; replicar é caro | Everything | índice NTFS (USN Journal) | — | **M** | — | — | Não | **G** | **não implementar** (5.2) |
| C-63 | **Editor de variáveis de ambiente / PATH** | PATH bagunçado quebra installs | — | HKLM/HKCU `Environment` | `safety.rs:417` (`reg_set`), `:524` (`apply_reg_set`) | **M** | Sim (recibo) | `CONFIRMAR` | Sim | **P** | Booster / Sistema |
| C-64 | **Gerenciador de associações de arquivo** | extensões associated ao app errado | — | `HKCR\.<ext>` → `UserChoice` | `safety.rs:368` | **M** | Sim | `CONFIRMAR` | Não | **M** | Sistema |
| C-65 | **Recuperação de arquivos apagados** | recuperar foto deletada por engano | Glary, Wise | leitura de clusters NTFS | — | **M** | — | — | Não | **G** | **não implementar** (5.2) |
| C-66 | **Monitor de energia ("Smart Boost")** | liberar RAM sob demanda | MS PC Manager, IObit | `Get-Process` + `EmptyWorkingSet` | `booster.rs:1499` (`health`) | **M** | Não | `CONFIRMAR` | Não | **M** | Booster |
| C-67 | **Backup/restauração de configurações do sistema** | snapshot antes de mexer | Revo, Wise | `Export-WindowsSystemConfig` (não nativo) ou recibo por operação | `safety.rs:129` (recibos) | **B** | Sim | — | Sim | **P** | Booster (já tem resumo) |
| C-68 | **Agendador de tarefas do próprio app** | limpeza/verificação periódica | Wise, CCleaner | `schtasks /create` | `tasks.rs` | **M** | Sim | `CONFIRMAR` | Sim | **M** | Configurações |

---

## 4. Propostas de novas abas inteiras

> Todas as abas seguem o padrão já existente: `PageHeader` + `Card`/`CardHeader` + `Table`/`ListBox` +
> `StatusPill`/`Badge` + `ConfirmDialog` com confirmação digitada, e `useLoader`/`useAsync` para carga
> em background. Componentes disponíveis em `apps/desktop/web/src/components/ui/primitives.tsx`:
> `Card`, `CardHeader`, `Section`, `PageHeader`, `StatusPill`, `Badge`, `Stat`, `Switch`, `Checkbox`,
> `TextField`, `PasswordField`, `SearchField`, `SegmentedControl`, `ProgressBar`, `Spinner`,
> `SkeletonStack`, `Tabs/TabsList/TabsTrigger/TabsContent`, `InfoPopover`, `Tooltip`, `Select`,
> `KeyValue`, `KeyValueList`, `CodeBlock`, `Hint`, `Table`, `ListBox`, `EmptyState`, `ErrorState`,
> `Button`, `IconButton`; e em `overlays.tsx`: `Dialog`, `ConfirmDialog`, `Sheet`, `Toaster`, `useToast`,
> `TaskPopover`, `CommandPalette`, `SpinnerButton`.

### 4.1 "Espaço em disco" (nova aba)

**Abas internas:** `Visão geral` · `Maiores arquivos` · `Duplicados` · `Arquivos antigos` · `Limpeza`

| Item | Detalhe |
|---|---|
| Visão geral | `Stat` de espaço livre/total + `Table` de maiores pastas (`analyze_disk`) + barra de `ProgressBar` por volume |
| Maiores arquivos | `Table` com caminho, tamanho, data; `SearchField` + `SegmentedControl` (maior/menor/antigo) |
| Duplicados | lista por hash SHA-256 com seleção múltipla; ação "remover selecionados" com `APAGAR` |
| Arquivos antigos | filtro por idade (`> 30/90/365` dias) e por tipo |
| Limpeza | reuse do modelo `TempCategory` + novas categorias de C-11…C-20 |

**Comandos Tauri:** `disk_snapshot(path, top)` · `disk_duplicates(paths)` · `disk_large_files(path, min_mb, older_than_days)` · `disk_clean(ids, confirmation)`
**DTO:** `DiskSnapshot { totalBytes, freeBytes, topDirs[], topFiles[], volume }` · `DuplicateGroup { hash, sizeBytes, paths[] }`
**IPC (`ipc.ts`):** `ipc.diskSnapshot()`, `ipc.diskDuplicates()`, `ipc.diskLargeFiles()`, `ipc.diskClean()`
**Núcleo reutilizável:** `windows_tools::analyze_disk` (`src/core/windows_tools.rs:361`), `scanners::sha256_file` (`src/core/scanners.rs:151`), `windows_tools::clean_paths` (`:215`), `dangerous::validate_target` (`:114`)

---

### 4.2 "Inicialização & Serviços" (nova aba)

**Abas internas:** `Programas` · `Tarefas agendadas` · `Serviços` · `Drivers` · `Extensões de shell` · `Impacto`

| Item | Detalhe |
|---|---|
| Programas | item atual do Booster, elevado: impacto (Alto/Médio/Baixo), toggle reversível com recibo, "abrir local", "pesquisar" |
| Tarefas agendadas | `Table` de `TaskPath/TaskName/State/NextRun/LastResult/Actions`; filtro por "não-Microsoft"; ação desabilitar (com recibo) |
| Serviços | `Table` de `Name/DisplayName/Description/StartMode/State/PathName`; badge de third-party vs. Microsoft; ação iniciar/parar/desabilitar |
| Drivers | `Table` de `Name/DisplayName/State/StartMode` (leitura) |
| Extensões de shell | `Table` de CLSID + descrição; ação "remover" (registro → recibo) |
| Impacto | explicação de "Alto/Médio/Baixo" conforme limiares da Microsoft (>1 s CPU ou >3 MB I/O = Alto) |

**Comandos Tauri:** `startup_snapshot()` · `tasks_snapshot()` · `services_snapshot()` · `drivers_snapshot()` · `shellext_snapshot()` · `startup_set_enabled(id, enabled)` (já existe, `commands.rs:1556`) · `task_set_enabled(id, enabled)` · `service_set_start_mode(name, mode)`
**DTO:** `StartupItemInfo` (já mapeada em `mapping::startup_infos`) · `ScheduledTaskInfo` · `ServiceInfo` · `DriverInfo` · `ShellExtInfo`
**Núcleo reutilizável:** `startup.rs:248`/`:328`, `safety.rs:368/417/524` (registro com recibo), `booster.rs:59` (catálogo de serviços)

---

### 4.3 "Rede & Firewall" (nova aba)

**Abas internas:** `Conexões` · `Portas` · `Firewall` · `DNS` · `Diagnóstico` · `Hosts`

| Item | Detalhe |
|---|---|
| Conexões | `Table` de processo, PID, endereço local/remoto, porta, estado; `StatusPill` colorido por estado |
| Portas | `Table` de portas em escuta → PID → nome do processo + badge "regra de firewall?" |
| Firewall | `Table` de `DisplayName/Direction/Action/Enabled/Profile` + filtros; leitura inicial; edição exige `CONFIRMAR` + admin |
| DNS | `Stat` de servidores configurados + benchmark (`dns_benchmark`) + botão "limpar cache" (`dns_flush`) |
| Diagnóstico | sequência de ações (flush DNS, renew DHCP, reset Winsock) com `CONFIRMAR` e aviso de reinício |
| Hosts | editor de texto com backup (`safety::backup_file_in`) e restauração por recibo; `CONFIRMAR` + admin |

**Comandos Tauri:** `net_snapshot()` · `net_connections()` · `net_ports()` · `firewall_snapshot()` · `net_dns_benchmark()` · `net_dns_flush()` · `net_repair(confirmation)` · `hosts_read()` · `hosts_write(content, confirmation)`
**DTO:** `NetSnapshot { adapters[], dnsServers[], dnsProbes[] }` · `ConnectionInfo { pid, process, localAddr, localPort, remoteAddr, remotePort, state }` · `FirewallRuleInfo` · `DnsProbeInfo`
**Núcleo reutilizável:** `windows_tools::net_config` (`:1252`), `dns_benchmark` (`:1224`), `dns_flush` (`:896`), `reset_winsock` (`:1266`), `proc::run_ps_json`

---

### 4.4 "Desinstalar" (evolução da aba Aplicativos)

**Abas internas:** `Inventário` · `Restos` · `Quarentena` · `Lote`

| Item | Detalhe |
|---|---|
| Inventário | lista atual + colunas novas: "tamanho real", "data de instalação", "atualizações" |
| Restos | após desinstalar, `Table` de restos candidatos (caminho, tipo, tamanho, origem), com seleção explícita; default desmarcado |
| Quarentena | lista de itens em quarentena com botão "restaurar" (reutiliza `dangerous::restore_manifest`) |
| Lote | multi-seleção + execução sequencial com barra de progresso e log |

**Comandos Tauri:** `apps_inventory()` (existe) · `apps_uninstall(id, confirmation)` · `apps_scan_leftovers(id)` · `apps_quarantine_leftovers(paths, confirmation)` · `apps_restore(manifest)`
**DTO:** `InstalledAppInfo` (existe) · `LeftoverCandidate { path, kind, sizeBytes, reason }` · `UninstallOutcome`
**Regras invioláveis:** `UninstallString` só é lido após confirmação explícita; execute sempre via `cmd /c` **com aspas** e sem shell concatenado; restos **nunca** são removidos sem `APAGAR`; nunca remover diretórios genéricos (`Program Files`, `AppData`) sem vínculo inequívoco; canonicalização + rejeição de reparse point (`dangerous.rs:94`); HKLM exige `CONFIRMAR` + admin; recibo por operação (`safety.rs:129`).

---

### 4.5 "Privacidade & Políticas" (nova aba)

**Abas internas:** `Telemetria` · `Navegadores` · `Extensões` · `Rastros` · `Verificação de patches`

| Item | Detalhe |
|---|---|
| Telemetria | leitura do estado atual (DiagTrack, AppCompat, `AllowTelemetry`) + link para os tweaks existentes do Booster |
| Navegadores | `Table` por navegador: cookies, histórico, cache, senhas salvas — com tamanho e contagem; limpeza seletiva (`APAGAR`) |
| Extensões | extensões instaladas por navegador (Edge/Chrome) + `StartupApproved` de extensões |
| Rastros | clipboard, `RunMRU`, documentos recentes, notificações |
| Verificação de patches | `winget list --upgrade-available` (C-51) + item de terceiros (C-52) |

**Comandos Tauri:** `privacy_snapshot()` · `privacy_browser_data(browser, kind, size)` · `privacy_clean_traces(ids, confirmation)` · `privacy_extensions()` · `software_updates_available()`
**DTO:** `PrivacySnapshot { telemetry[], browsers[], traces[] }` · `BrowserDataInfo { browser, kind, sizeBytes, count }` · `ExtensionInfo { browser, id, name, version, enabled }`

---

### 4.6 "Sistema & Hardware" (nova aba)

**Abas internas:** `Hardware` · `Bateria` · `Armazenamento` · `Recursos` · `Eventos`

| Item | Detalhe |
|---|---|
| Hardware | `KeyValueList` de CPU, GPU, RAM (módulos), placa-mãe, BIOS, SO, uptime |
| Bateria | capacidade de carga vs. de projeto (%), ciclos, `powercfg /batteryreport` com link para abrir o HTML |
| Armazenamento | tabela de volumes com espaço livre, tipo, SMART (reaproveita `disk_health`), botão "otimizar" (TRIM) e "verificar" (CHKDSK) — ambos hoje só na UI egui |
| Recursos | `Get-WindowsOptionalFeature -Online` com toggle reversível via recibo |
| Eventos | hoje em `WindowsScreen.tsx:183`; mover/duplicar aqui + eventos de boot/perf |

**Comandos Tauri:** `system_snapshot()` · `system_battery()` · `system_optional_features()` · `system_optimize_volume(drive, confirmation)` · `system_chkdsk(drive, confirmation)` · `system_restore_point(confirmation)`
**DTO:** `SystemSnapshot { cpu, gpu, ram[], motherboard, bios, os, uptime, volumes[] }` · `BatteryInfo { designMwh, fullMwh, healthPct, cycleCount }` · `OptionalFeatureInfo { name, state, restartRequired }`

---

### 4.7 "Componentes & Programas" (nova aba) — `winget`

**Abas internas:** `Instalados` · `Atualizações` · `Buscar/instalar`

| Item | Detalhe |
|---|---|
| Instalados | apps com versão do `winget list` + o `winget` id de origem + origem (`winget`/`msstore`) |
| Atualizações | `winget list --upgrade-available` → tabela "aplicativo, atual, disponível" |
| Buscar/instalar | `winget search` com `SearchField`; instalar exige `CONFIRMAR` (o instalador pode pedir elevação) |

**Comandos Tauri:** `winget_available()` · `winget_search(query)` · `winget_install(id, confirmation)` · `winget_upgrade(id, confirmation)`
**DTO:** `WingetPackage { id, name, version, available, source }`
**Observação:** `winget` usa rede — respeitar a regra "rede só quando necessária" e nunca registrar saída completa em log.

---

## 5. Roadmap priorizado

### 5.1 Top 12 itens por valor / esforço / risco

| # | Item | Valor | Esforço | Risco | Revers. | Confirmação | Admin | Onde |
|---|---|---|---|---|---|---|---|---|
| 1 | **Paridade React ↔ egui** (expor `analyze_disk`, `dns_flush`, `dns_benchmark`, `net_config`, `create_restore_point`, `chkdsk_readonly`, `optimize_volume`, `pending_reboot_reasons` na ponte Tauri) | **Alto** | **P** | B | — | — | Alguns | Windows (novas sub-abas) |
| 2 | **C-11 caches de navegador** (Edge/Chrome/Firefox/Brave) na matriz de temporários | **Alto** | **P** | B | Não | `APAGAR` | Não | Limpeza |
| 3 | **C-22 preview item-a-item** na limpeza (de "por categoria" para "por item") | **Alto** | **M** | B | — | — | Não | Limpeza |
| 4 | **C-30 + C-31 tarefas agendadas e serviços (leitura)** | **Alto** | **M** | B | — | — | Não | Inicialização |
| 5 | **C-37 + C-38 conexões ativas e portas em escuta** | **Alto** | **M** | B | — | — | Não | Rede |
| 6 | **C-23/C-24 "Espaço em disco" com maiores arquivos e filtros** | **Alto** | **M** | B | — | — | Não | Espaço |
| 7 | **C-02 varredura de restos em modo somente-leitura** (dry-run, mostra candidatos, **não** remove) | **Alto** | **M** | B | — | — | Sim | Aplicativos |
| 8 | **C-51 `winget` — listar atualizações disponíveis (leitura)** | **Médio** | **P** | B | — | — | Não | Componentes |
| 9 | **C-44 + C-45 inventário de hardware e bateria** | **Médio** | **P** | B | — | — | Não | Sistema |
| 10 | **C-13 + C-14 + C-19 logs, WER, Delivery Optimization, cache de fontes** | **Médio** | **P** | B | Não | `APAGAR` | Parcial | Limpeza |
| 11 | **C-01 + C-02 + C-07 desinstalador nativo + restos com backup de registro e recibo** | **Alto** | **G** | **A** | Sim | `CONFIRMAR`/`APAGAR` | Sim | Aplicativos |
| 12 | **C-40 editor de `hosts` com backup** | **Baixo-Médio** | **P** | M | Sim | `CONFIRMAR` | Sim | Rede |

**Sequência sugerida (3 ondas):**
- **Onda 1 (P, sem risco):** 1, 2, 8, 9, 10 → entrega imediata de valor sem tocar em invariantes.
- **Onda 2 (M, leitura + confirmação simples):** 3, 4, 5, 6, 12 → novas abas com 90% de leitura.
- **Onda 3 (G, exige revisão de segurança dedicada):** 7 (dry-run), depois 11 (remoção real) — só após PR com revisão explícita de cada candidato, conforme `03-seguranca-regras.md:65-68`.

### 5.2 O que evitar ou exigir cuidado extremo

| Item | Motivo | Recomendação |
|---|---|---|
| **Limpeza de registro em massa** (Wise, IObit, Glary, HiBit, CCleaner) | a Microsoft não suporta "registry cleaner"; chaves órfãs são inofensivas; limpeza automática é risco puro. O próprio CCleaner **moveu** o Registry Cleaner para "ferramentas avançadas" e a sua documentação recomenda usar só para um problema específico (fonte: https://www.itechguides.com/ccleaner-review-2026-is-it-safe-worth-the-price) | **Não implementar limpeza automática.** Se implementar: somente leitura, lista revisada, backup + recibo, `CONFIRMAR`, nunca em lote. |
| **`/ResetBase` no DISM** | torna as atualizações instaladas não-desinstaláveis | **Nunca** expor como toggle; no máximo via `CONFIRMAR` + aviso explícito e fora do caminho padrão |
| **Remoção de `Windows.old`** | elimina a possibilidade de voltar à versão anterior do Windows | Exigir `APAGAR` + aviso destacado; nunca automático; nunca em limpeza agendada |
| **Atualização de drivers** (CCleaner Driver Updater, IObit Hardware Accelerator) | driver errado causa crash/perda de hardware; o rollback cobre apenas os drivers instalados pela própria ferramenta | **Não implementar.** Se o usuário pedir, apenas *listar* drivers desatualizados (somente leitura), sem instalar |
| **Defrag de registro** | sem ganho comprovado, com risco de corromper | **Não implementar** |
| **`defrag` agressivo / desfragmentação de SSD** | desgaste desnecessário | Só `Optimize-Volume -ReTrim` (já existente em `windows_tools.rs:872`); nunca `defrag` completo em SSD |
| **Limpeza de registro do Windows com "otimização"** | a Microsoft não suporta "registry cleaner"; ganho não comprovado e risco real | **Não implementar** |
| **Desinstalação automática de restos sem revisão** | risco de remover dados de outros programas | Sempre default **desmarcado**; `APAGAR`; canonicalização; rejeitar reparse points; nada de diretórios genéricos |
| **Desinstalação em lote de apps do sistema** | `SystemComponent=1` pode indicar componente do SO | Bloquear `system_component` e itens do Windows por padrão |
| **Execução de `UninstallString` sem quoting** | injeção de comando via nome do app | Executar via `cmd.exe /c "<string>"` com o valor como argumento único, nunca concatenado; validar prefixo de caminho; nunca `cmd /c` com metacaracteres sem aspas |
| **Execução de `winget install` a partir de fonte não oficial** | risco de execução de binário arbitrário | Usar apenas a fonte `winget`/`msstore`; exibir `Id`, `Versão` e **hash do instalador**; `CONFIRMAR`; nunca `--silent` sem aviso |
| **Upload de arquivo para VirusTotal** | exfiltra dados do usuário | Manter opt-in explícito e limite de 32 MB já existentes (`src/core/virustotal.rs`); a feature de "verificar arquivo" deve ser **só por hash**, sem upload |
| **Bloqueio de ads/telemetria em runtime (estilo CCleaner Privacy Guard)** | exige extensão de navegador/injeção, muda a experiência e é frágil | **Não implementar.** No máximo, *relatar* o que está habilitado |
| **Recuperação de arquivos apagados (estilo Glary)** | leitura de clusters NTFS é frágil e pode corromper | **Não implementar** |
| **Replicar o "Everything"** | índice USN Journal é trabalho de meses e exige serviço | **Não implementar.** No máximo, busca por nome dentro das pastas já indexadas pelo `analyze_disk` |
| **Alterar `hosts` silenciosamente** | redirecionamento de domínio é comportamento de malware | Exigir `CONFIRMAR` + admin + backup com recibo |
| **Limpeza de `%TEMP%` de outro usuário / `C:\Windows\Temp` sem admin** | falha silenciosa | Manter o padrão de `needs_admin` já existente (`windows_tools.rs:10-19`) |
| **Gravar no LevelDB do Hydra / alterar banco de jogos** | proibido pela wiki | Manter intocado (já garantido em `hydra.rs`) |
| **"Boost"/"Turbo Boost" automático que encerra processos** | encerra trabalho do usuário | Só oferecer *lista* de processos e encerramento **manual**, item a item, com aviso |

---

## 6. Plano de integração técnico

### 6.1 Fluxo (core → React)

```
src/core/<módulo>.rs          ← lógica pura, testável, sem UI
   ↓ (funções pub, tipos serde)
src-tauri/src/commands.rs     ← #[tauri::command], spawn_blocking, validações de confirmação/admin
   ↓ (DTO camelCase)
src-tauri/src/dto.rs          ← structs de contrato (nunca segredos)
   ↓
src-tauri/src/mapping.rs      ← core → DTO (parse de JSON do PowerShell → tipos)
   ↓ (invoke_handler)
src-tauri/src/lib.rs          ← registra os novos comandos
   ↓ (invoke)
apps/desktop/web/src/lib/ipc.ts   ← tipos TS + façade ipc.* + ramo demo
   ↓
apps/desktop/web/src/features/<area>/<Area>Screen.tsx
   ↓
apps/desktop/web/src/components/shell/AppShell.tsx   ← NAV_ITEMS / TabId / Ctrl+1..N
```

### 6.2 Regras por etapa

1. **`core` (Rust)** — toda lógica nova entra em `src/core/<nome>.rs` com:
   - funções puras para parsing/classificação (testáveis sem Windows);
   - uma função `#[cfg(windows)]` que executa o comando real;
   - `#[cfg(test)]` inline com **fixtures**, nunca registro/rede/arquivos reais
     (o padrão já existe em `src/core/windows_tools.rs:1308-1360` e `src/core/uninstaller.rs:143-179`).
   - Nenhum `unwrap()` em I/O (convenção de `01-arquitetura-codigo.md:50`).
2. **`commands.rs`** — cada comando novo:
   - valida a confirmação digitada **no backend**, não só na UI (padrão de `windows_temp_clean`, `commands.rs:566-602`);
   - checa `proc::is_admin()` e devolve erro explícito quando a ação exige elevação (padrão de `commands.rs:579-591`);
   - roda trabalho pesado em `spawn_blocking` (`blocking(...)`);
   - mensagem de erro curta e amigável, sem ANSI e sem segredo.
3. **`dto.rs` / `mapping.rs`** — contrato `camelCase` idêntico ao `ipc.ts`; **segredos nunca atravessam**
   (`01-arquitetura-codigo.md:45`).
4. **`ipc.ts`** — adicionar tipo + método na fachada `ipc` (`ipc.ts:856-902`) **e** um ramo no `demoCall`
   (`ipc.ts:604-852`) para a prévia não quebrar (`isTauriRuntime()` cai no demo quando não há Tauri).
5. **Tela React** — `useLoader`/`useAsync` para carga; `useTasks`/`startTask` para ações longas
   (o `TaskPopover` global já existe, `AppShell.tsx:249-266`); `ConfirmDialog` com `confirmation="APAGAR"|"CONFIRMAR"`;
   `toast.ok/err` para resultado; `Badge`/`StatusPill` para tom.
6. **Navegação** — nova aba exige: `TabId` (`AppShell.tsx:42`), entrada em `NAV_ITEMS` (`:44-52`),
   `Ctrl+1..N` (`:110-113` — **ajustar o regex de 1..7 para 1..N**), e item da paleta de comandos
   (gerado de `NAV_ITEMS`, `:121-129`, então é automático).
7. **Testes** —
   - Rust: `cargo test --lib` com fixtures em `std::env::temp_dir()` (nunca `%USERPROFILE%` real);
   - React: testes em `apps/desktop/web/src/features/*/*.test.tsx` (padrão de `AppsScreen.test.tsx`, `BoosterScreen.test.tsx`);
   - **nunca** tocar registro real, rede real, segredos ou arquivos pessoais.

### 6.3 Invariantes de segurança a respeitar (checklist por PR)

| Invariante | Como verificar no PR |
|---|---|
| Confirmações `CONFIRMAR`/`APAGAR` não podem ser puladas | o backend revalida a string (`commands.rs:573`), e a UI mostra o `ConfirmDialog` com texto digitado |
| Admin desabilitado **na origem** quando `!admin` | o item aparece desabilitado com tooltip; o backend também rejeita |
| Recibos/reversibilidade | ação reversível grava recibo (`safety::journal_begin`, `safety.rs:129`) e tem caminho de `revert` (`:861`); ação irreversível **não** promete reversão |
| Inicialização nunca apaga o valor `Run` | só grava `StartupApproved` (12 bytes) — `startup.rs:324-327` |
| Limpeza nunca sai das raízes permitidas | canonicalização + `dangerous::validate_target` (`:114`) + rejeição de reparse (`:94`) |
| SHA-256 obrigatório em download | `selfupdate.rs`/`tron_update.rs` já exigem; qualquer URL nova precisa do mesmo |
| URL oficial validada (host + esquema) | idem |
| Segredos só em DPAPI | nunca entrar em DTO, log, toast ou relatório |
| VT: rate limit, orçamento, upload opt-in | reaproveitar `virustotal.rs`; nada de upload implícito |
| Sem rede sem necessidade | scans/updates/VT só; `winget` é leitura por padrão e execução só com `CONFIRMAR` |
| Nenhum segredo/caminho pessoal em relatório versionado | usar `C:\…` genérico |

### 6.4 Documentação a atualizar junto

- `docs/agents-wiki/01-arquitetura-codigo.md` (novos módulos do `core`),
- `docs/agents-wiki/04-integracoes.md` (novas pontes/APIs),
- `docs/agents-wiki/03-seguranca-regras.md` **se** qualquer regra nova de confirmação for criada,
- `docs/agents-wiki/relatorios/<data>-<slug>.md` (relatório do PR),
- `docs/design-preview/index.html` **se** o padrão visual mudar (nova aba = mudança visual).

---

## 7. Fontes consultadas

### Produtos concorrentes (sites oficiais, manuais e changelogs)
- Revo Uninstaller Pro — https://www.revouninstaller.com/products/revo-uninstaller-pro · https://www.revouninstaller.com/online-manual · https://www.revouninstaller.com/online-manual/uninstaller · https://www.revouninstaller.com/online-manual/options · https://www.revouninstaller.com/how-to/use-forced-uninstall
- HiBit Uninstaller — http://hibitsoft.ir/Uninstaller.html · https://www.softpedia.com/progChangelog/HiBit-Uninstaller-Changelog-258065.html · https://hibit-uninstaller.com/glossary.html · https://hibit-uninstaller.com/guides/remove-leftover-files-registry.html
- CCleaner — https://www.ccleaner.com/legal/products-policy · https://www.ccleaner.com/ccleaner/performance-optimizer · https://support.ccleaner.com/articles/en_US/Master_Article/what-is-driver-updater · https://www.ccleaner.com/ccleaner/upgrade · https://www.itechguides.com/ccleaner-review-2026-is-it-safe-worth-the-price
- BleachBit — https://www.bleachbit.org/features · https://docs.bleachbit.org/doc/shred-files-and-wipe-disks · https://docs.bleachbit.org/doc/preferences · https://docs.bleachbit.org/doc/winapp2ini/ · https://github.com/bleachbit/bleachbit/releases
- Glary Utilities — http://www.glarysoft.com/glary-utilities · https://www.glarysoft.com/glary-utilities/download · https://www.glarysoft.com/downloads · https://www.techspot.com/downloads/2217-glary-utilities.html
- IObit Advanced SystemCare — https://www.iobit.com/product-manuals/asc-help · https://www.iobit.com/en/advancedsystemcarefree.php · https://www.iobit.com/en/pressroom-advanced-systemcare-20-released--less-junk.-fewer-glitches.-more-space.--794.php
- Microsoft PC Manager — https://pcmanager.microsoft.com/en-us · https://pcmanager.microsoft.com/en-us/termsofservice · https://learn.larely.com/software/microsoft-pc-manager-windows-11-what-it-does · https://www.zdnet.com/article/microsoft-pc-manager-free-windows-cleanup-tool-test · https://www.pcmag.com/explainers/a-one-click-fix-for-slow-pcs-i-put-microsofts-free-app-to-the-test
- Wise Care 365 — https://www.wisecleaner.com/help/wisecare365/overview/feature.html · http://www.wisecleaner.com/help/wisecare365/wisecare365.pdf · https://www.wisecleaner.com/wise-care-365.html · https://www.itechguides.com/products/wise-care-365
- AdwCleaner (Malwarebytes) — https://help.malwarebytes.com/hc/en-us/articles/31589287849371-Overview-of-AdwCleaner-features · https://help.malwarebytes.com/hc/en-us/articles/31589297480987-AdwCleaner-delete-or-restore-quarantined-items · https://www.malwarebytes.com/adwcleaner
- Sysinternals Autoruns — https://learn.microsoft.com/en-us/sysinternals/downloads/autoruns · https://learn.microsoft.com/en-us/sysinternals/downloads
- System Informer — https://getsysteminformer.com/en/ · https://github.com/winsiderss/systeminformer · https://systeminformer.sourceforge.io/
- Process Explorer — https://learn.microsoft.com/en-us/sysinternals/downloads/process-explorer
- Patch My PC / SUMo — https://patchmypc.com/product/home-updater · https://patchmypc.com/supported-products · https://www.techspot.com/downloads/6687-patch-my-pc.html · https://www.techspot.com/downloads/4754-sumo.html
- Everything (voidtools) — https://www.voidtools.com/support/everything/using_everything · https://www.voidtools.com/support/everything/search_functions · https://www.voidtools.com/support/everything/everything_service

### Documentação oficial do Windows (APIs citadas)
- WinGet — https://learn.microsoft.com/en-us/windows/package-manager/winget · https://learn.microsoft.com/en-us/windows/package-manager/winget/list · https://learn.microsoft.com/en-us/windows/package-manager/winget/upgrade
- Tarefas agendadas — https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/schtasks-query · https://learn.microsoft.com/en-us/powershell/module/scheduledtasks/get-scheduledtask
- Firewall — https://learn.microsoft.com/en-us/powershell/module/netsecurity/get-netfirewallrule · https://learn.microsoft.com/en-us/powershell/module/netsecurity/new-netfirewallrule · https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/windows-firewall/configure-with-command-line
- Conexões/adaptadores — https://learn.microsoft.com/en-us/powershell/module/nettcpip/get-nettcpconnection · https://learn.microsoft.com/en-us/powershell/module/netadapter/get-netadapter · https://learn.microsoft.com/en-us/powershell/module/netadapter/get-netadapterstatistics
- Inicialização — https://learn.microsoft.com/en-us/windows/win32/cimwin32prov/win32-startupcommand · https://learn.microsoft.com/en-us/windows/win32/setupapi/run-and-runonce-registry-keys · https://learn.microsoft.com/en-us/windows/compatibility/startup-apps · https://support.microsoft.com/en-us/windows/experience/startup-boot/configure-startup-applications-in-windows
- Hardware — https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.management/get-computerinfo · https://learn.microsoft.com/en-us/windows/win32/cimwin32prov/win32-processor · https://learn.microsoft.com/en-us/windows/win32/cimwin32prov/win32-videocontroller
- Energia — https://learn.microsoft.com/en-us/windows-hardware/design/device-experiences/powercfg-command-line-options
- Recursos opcionais — https://learn.microsoft.com/en-us/powershell/module/dism/get-windowsoptionalfeature
- WinSxS / Storage Sense — https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/clean-up-the-winsxs-folder · https://support.microsoft.com/en-us/help/5000679

### Wiki interna do PC Sentinel
- `AGENTS.md` · `docs/agents-wiki/README.md` · `01-arquitetura-codigo.md` · `02-design-ui.md` · `03-seguranca-regras.md` · `04-integracoes.md`

---

**Status: aprovado — revisado por subagente de pesquisa em 2026-12-22.**
*Revisão: todas as referências `arquivo:linha` foram verificadas por leitura direta dos arquivos citados;
as URLs foram obtidas por pesquisa web em fontes primárias. Nenhum arquivo de código foi alterado.*
