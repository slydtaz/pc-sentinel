# Análise + brainstorming — PC Sentinel v1.1 (prévia)

> Relatório do subagente analista (somente leitura), base: `C:\Users\MARY\PC-Sentinel-preview` (v1.0.0, commit `adee483`), código real lido, screenshots `uitest2–6`, `tron_settings.bat`/`tron.bat` v12.0.8 reais da máquina e changelog público do Tron v13.0.0 (2026-10-30). Nada foi editado pelo analista.
>
> **Atualização do controlador (2026-12-19):** o endpoint `/repos/hydralauncher/hydra/releases/latest` retorna `v4.4.3`, mas `/releases?per_page=8` traz `v5.0.3` (19/12/2026), `v5.0.2`, `v5.0.1` e `v4.4.3`. Ou seja, o repo hoje publica Hydra 4 e Hydra 5 (Neo), e o `updates.rs` precisa escolher a maior versão semver estável da lista (por flavor) em vez de confiar em `/releases/latest`. O app instalado tem Hydra Neo 5.0.2 → há atualização real para 5.0.3.

---

## 1. Erros/bugs reais encontrados (priorizados)

### Alto

**A1. Tooltips das opções do Tron mostram o texto cru em inglês do `tron_settings.bat`.**
`src/ui/tron_view.rs:1164-1183` — `option_tip()` usa `opt.desc` como primeira linha do tooltip, e `desc` vem diretamente da linha `:: SKIP_* (-sw) = descrição` do settings (parse em `tron.rs:222-238`). Resultado: o usuário vê "Set to yes to skip de-bloat section (OEM bloat removal). Implies -m" dentro de um app pt-BR. Exatamente a reclamação central do usuário. Correção: dicionário pt-BR próprio (seção 4) como fonte primária, com o texto original do Tron como "original (EN)" secundário.

**A2. Metade das opções não tem título pt-BR — cai no fallback humanizado em inglês.**
`tron_view.rs:1116-1161` — `option_title()` mapeia só 19 variáveis (SKIP_* + AUTORUN + NO_PAUSE). O `tron.bat` real v12 expõe mais 14 flags gerais que **não** estão no dicionário: `AUTORUN_IN_SAFE_MODE (-asm)`, `DRY_RUN (-d)`, `DEV_MODE (-dev)`, `EULA_ACCEPTED (-e)`, `EMAIL_REPORT (-er)`, `PRESERVE_METRO_APPS (-m)`, `AUTO_SHUTDOWN (-o)`, `PRESERVE_POWER_SCHEME (-p)`, `PRESERVE_MALWAREBYTES (-pmb)`, `AUTO_REBOOT_DELAY (-r)`, `UPLOAD_DEBUG_LOGS (-udl)`, `UNICORN_POWER_MODE (-upm)`, `VERBOSE (-v)`, `SELF_DESTRUCT (-x)`. Elas aparecem como "Dry Run", "Eula Accepted", "Self Destruct", "Unicorn Power Mode" etc. — inglês cru na tela. (`UNICORN_POWER_MODE` nem tem linha `::` no settings, então o tooltip fica sem descrição nenhuma.)

**A3. "Build: 2025-01-09" rotula a data do Tron como build.**
`tron_view.rs:210` — `widgets::kv(ui, "Build:", &info.date)`. `TRON_DATE` é a data do pacote, não um build. Trocar o rótulo para "Pacote:" / "Data do pacote:".

**A4. Central de Atualizações e Hydra 5 (Neo) / Hydra 4 (Electron).**
`updates.rs:751-760` — `check_hydra` usa `check_github_version` → `/releases/latest` (que hoje devolve `v4.4.3`), comparando com o Hydra 5.0.2 do Neo. Precisa separar itens por flavor e buscar a maior versão estável da **lista** de releases (`/releases?per_page=30`): `hydralauncher/hydra` publica 4.x e 5.x no mesmo repo; comparar cada flavor com a maior versão da mesma linhagem (Neo ≥ 5; Electron 4.x; se não houver, usar a maior estável geral) e nunca exibir "ok" enganoso.

**A5. Assinaturas do Defender com 5 dias não recebem destaque no cartão.**
Screenshot `uitest6/win-defender.png`: o card mostra "Dias desde a atualização: 5 dia(s)" em texto neutro, mas a Central (`updates.rs:428+`, regra > 3 dias = "desatualizado") considera ruim. Aplicar o mesmo limiar com badge WARN. Também trocar `dia(s)` por plural correto.

### Médio

**M1. `AUTO_REBOOT_DELAY (-r)` é tratado como toggle booleano sem mostrar o valor.**
`tron.rs:627-637` (`build_args` empurra só `-r`) e o `tron.bat` real faz `set AUTO_REBOOT_DELAY=15` quando `-r`. A UI não mostra "15 s" nem permite outro valor. Se mantido como switch, tooltip/badge devem dizer "-r = reinicia automaticamente após 15 s (desligado = sem reinício)"; idealmente seletor de valor. Badge "padrão: 0" não é traduzido.

**M2. Atribuição de etapa por "primeira ocorrência" pode errar de estágio.**
`tron.rs:256-292` — o estágio de uma `SKIP_*` é o primeiro arquivo/label em que o identificador aparece. Vars referenciadas em vários estágios (ex.: `SKIP_WINDOWS_UPDATES`) ficam no primeiro; aceitável mas documentar.

**M3. Detecção do Hydra é mono-instalação e oculta o Hydra 4.**
`hydra.rs:151-175` — `detect()` tem ordem de preferência "Hydra Neo primeiro" e devolve **um** `HydraInstall`. Se os dois estiverem instalados (máquina real: Neo 5.0.2 em `%LOCALAPPDATA%\Programs\Hydra Neo` e Hydra 4.4.3 em `%ProgramFiles%\Hydra`), o Hydra 4 fica invisível em toda a UI. Não há detecção de instaladores portáteis.

**M4. `refresh_if_changed` do Tron dispara recarga a cada mudança do log.**
`tron_view.rs:114-139` — a assinatura inclui `file_stamp` do log do Tron (`C:\logs\tron\tron.log`), que muda durante uma execução. O log não deveria entrar na assinatura (o acompanhamento já usa `tail_log`); recarregar só por binário/settings/perfis.

**M5. `reload()` + `profiles_load()` duplicados.**
`tron_view.rs:90-96` — `refresh_if_changed` chama `reload(cfg)` (que já faz `profiles_load`, `tron_view.rs:926`) e depois refaz. Remover redundância.

**M6. Sobrevivência de sessão: fechar o app durante o Tron perde o acompanhamento.**
O histórico (`tron_runs.json`) guarda `pid`, `log_path`, `args`, mas ao reabrir o card "Execução do Tron" fica em "Nenhuma execução em acompanhamento". Re-atachar a partir da última entrada do histórico (`is_running(pid)` + `tail_log`).

### Baixo

**B1. `presets()`: código morto** — `tron.rs:585-593`: `padrao.entry("AUTORUN").or_insert(true)` após já ter inserido; remover.

**B2. Tooltip sobre texto da sidebar no Booster** (cosmético; se simples, limitar largura/posição ou ignorar).

**B3. Badge "padrão: 0" para `AUTO_REBOOT_DELAY`** — traduzir para "desligado"/"15 s".

**B4. Timestamp RFC3339 cru na aba Atualizações** — "Verificado em: 2026-12-19T09:31:42.695704100-03:00"; formatar para data/hora local curta.

**B5. Plural fixo "dia(s)"** — usar "1 dia" / "N dias".

---

## 2. Brainstorming de novas funcionalidades

### Fase divergente (24 ideias)
Tron: pré-voo; resumo do último log; linha do tempo de execuções; comparação de perfis; simulação; tradução de etapas/ferramentas; aviso de reinício pendente; re-atachar run; estimativa de duração; notificar fim do Tron.
Windows/Defender: dashboard de proteção único; quarentena/restore; saúde do disco (SMART); agendamento; eventos críticos recentes; histórico de BSOD; gerenciador de inicialização com toggle; relatório de saúde semanal; pendências de reinício detalhadas.
Jogos/Hydra: Hydra 4 + Neo em paralelo; re-scan com um clique no histórico; alerta de jogo na rede; pastas de launchers detectadas por registro.
Booster: antes/depois da saúde.
Atualizações: EOL por produto; fontes editáveis.
UX/segurança: ajuda embutida "o que é o Tron?"; modo reduzido; exportar relatório consolidado da máquina.

### Finalistas (convergentes)
| # | Nome | Problema que resolve | Impacto | Esforço | Risco | Como implementar | Onde entra |
|---|---|---|---|---|---|---|---|
| F1 | **Pré-voo do Tron** | Falta espaço/bateria/restore point descoberta tarde | Alto | M | Baixo | `Get-PSDrive` (≥10 GB livre), `Win32_Battery` (se laptop: exigir AC), `Get-ComputerRestorePoint` (ponto em 7 dias), checar Tron rodando | Novo card "Pré-voo" entre Plano e Ações |
| F2 | **Resumo do último log do Tron** | Log gigante em inglês | Alto | M | Baixo | `parse_last_run_summary(log_text)`: `TRON_VERSION`, estágios, `ERROR`/`CRITICAL`, `Elapsed time`, reinício; testes com fixture | Card "Última execução" na aba Tron |
| F3 | **Modo simulação (DRY_RUN) em um clique** | Testar sem executar de verdade | Médio | P | Baixo | Botão "Simulação (-d)" chama o fluxo de run com `-d`, confirm diz "nada será alterado" | Card Ações |
| F4 | **Linha do tempo de execuções** | Histórico cru sem desfecho | Médio | M | Baixo | `tron_runs.json` + parse de log por run | Card Histórico |
| F5 | **Hydra multi-flavor (4 + Neo + portátil)** | Hydra 4 invisível; portáteis não detectados | Alto | M | Médio | `detect_all() -> Vec<HydraInstall>` + `flavor`; banco por flavor; merge dedup por `shop:object_id`; UI mostra todos | Jogos + Atualizações |
| F6 | **Gerenciador de inicialização com toggle** | Itens de inicialização só contam no Booster | Alto | M | Médio | Ler `Run` (HKCU/HKLM), `StartupApproved\Run`, pastas Startup; toggle grava só `StartupApproved` e cria recibo reversível via `safety` | Booster: card "Programas de inicialização" |
| F7 | **Saúde do disco (SMART)** | Falha de SSD/HDD não aparece | Médio | P | Baixo | `Get-PhysicalDisk` + `Get-StorageReliabilityCounter` | Windows: card "Discos físicos" |
| F8 | **Agendamento de manutenção** | Depende de lembrar de abrir o app | Médio | M | Médio | Task Scheduler + CLI nova | Fora desta onda (precisa CLI) |
| F9 | **Eventos críticos recentes (Event Viewer)** | BSOD/erros de disco silenciosos | Médio | M | Baixo | `Get-WinEvent -FilterHashtable @{LogName='System'; Level=1,2; StartTime=...}` | Windows: card "Eventos críticos recentes" |
| F10 | **Re-atachar execução do Tron** | Fechar o app perde acompanhamento | Médio | P | Baixo | `initial_load`: última entrada do histórico com PID vivo → popular run/tracking | Card Execução |
| F11 | **Dashboard de proteção** | 6 abas sem visão "como está meu PC agora" | Alto | M | Baixo | Agregador read-only: Defender ativo/assinaturas, último veredito de scan, Tron rodando/último run, atualizações pendentes, SO/EOL, reinício | Topo do shell ou da aba Tron |
| F12 | **Antes/depois do Booster** | Provar que tweak fez algo | Médio | M | Baixo | Snapshot `health` + histórico | Card Saúde do Booster |

Descartadas: quarentena/restore do Defender, estimativa de duração por estágio, multi-idioma, reputação automática de URL.

---

## 3. Escopo proposto (base; ver `2026-12-19-escopo-v1.1.md` para decisões finais)

6 frentes novas + correções:
1. Redesign completo da aba Tron (dicionário pt-BR para todas as variáveis, tooltips reais, textos ao lado, cards) + F1/F2/F3/F10 + comparação de perfis + aviso de reinício + Tron v12/v13.
2. Hydra multi-flavor (F5) + itens separados na Central de Atualizações + `cargo update`.
3. Gerenciador de inicialização reversível (F6).
4. Diagnóstico Windows: SMART (F7) + eventos críticos (F9).
5. Dashboard de proteção (F11) + badge de assinaturas desatualizadas (A5).
6. Correções A1–A5, M1–M6, B1–B5.
Extras pedidos depois pelo usuário: múltiplas análises simultâneas + pop-up flutuante de tarefas entre abas; múltiplas chaves VT com throughput real; relatórios salvos sempre; atualizar dependências/integrações o que for possível. Ver escopo/plano.

---

## 4. Aba Tron — dicionário pt-BR (~33 opções v12 + flags gerais)

Estrutura sugerida em `src/core/tron.rs`:

```rust
pub struct TronVarHelp {
    pub var: &'static str,
    pub title: &'static str,
    pub what: &'static str,           // tooltip: o que faz de verdade (pt-BR)
    pub caution: Option<&'static str>, // efeito colateral/aviso
    pub default_on: Option<bool>,      // padrão do Tron quando conhecido
}
pub fn var_help(var: &str) -> Option<TronVarHelp>; // normaliza grafias/typos; fallback = descrição original rotulada
```

| Variável | Switch | Título curto | Explicação real (tooltip) |
|---|---|---|---|
| AUTORUN | `-a` | Execução automática | Roda o Tron sem a tela de boas-vindas nem perguntas. Implica aceitar a EULA (`-e`). Combina com `-np` para ir até o fim sem parar. |
| AUTORUN_IN_SAFE_MODE | `-asm` | Automático em Modo de Segurança | Igual ao `-a`, mas reinicia o PC e reexecuta o Tron em Modo de Segurança antes de rodar (comportamento legado). Use só se suspeitar de malware ativo que o impeça no modo normal. |
| DRY_RUN | `-d` | Simulação | Percorre o script inteiro **sem executar ações** — modo de teste para ver o que o Tron faria. |
| DEV_MODE | `-dev` | Modo desenvolvedor | Ignora a detecção de SO e deixa rodar em Windows não suportado. Perigoso em SO incompatível. |
| EULA_ACCEPTED | `-e` | Aceitar EULA | Suprime a tela de aceite do disclaimer. O `-a` já implica isso. |
| EMAIL_REPORT | `-er` | Enviar relatório por e-mail | Envia o relatório pós-execução com o log via SwithMail — exige configurar `SwithMailSettings.xml` antes. Ação que sai da máquina: só ligue se quiser isso. |
| PRESERVE_METRO_APPS | `-m` | Preservar apps OEM (Metro) | Não remove apps pré-instalados de fabricante durante o debloat. O `-sdb` implica `-m`. |
| NO_PAUSE | `-np` | Sem pausa no fim | Pula a pausa do script ao terminar (bom para deixar rodando sozinho). |
| AUTO_SHUTDOWN | `-o` | Desligar ao terminar | Desliga o PC ao final. Sobrepõe o reinício automático (`-r`). |
| PRESERVE_POWER_SCHEME | `-p` | Preservar plano de energia | Por padrão o Tron **reseta** o plano de energia para o padrão do Windows no fim; `-p` preserva o seu plano atual. |
| PRESERVE_MALWAREBYTES | `-pmb` | Preservar Malwarebytes | Não desinstala o Malwarebytes que o próprio Tron instalou, ao terminar. |
| AUTO_REBOOT_DELAY | `-r` | Reinício automático (15 s) | Reinicia o PC ao final; com `-r` o delay fica em 15 s. Desligado = sem reinício automático. Idealmente seletor de valor no app. |
| SKIP_ANTIVIRUS_SCANS | `-sa` | Pular todos os scans de antivírus | Pula AdwCleaner, KVRT, Malwarebytes e SAV de uma vez. Os switches individuais (`-sac`, `-sk`, `-sm`) permitem escolher por scanner. |
| SKIP_ADWCLEANER_SCAN | `-sac` | Pular AdwCleaner | Pula o scan do AdwCleaner (adware/barras de navegador). |
| SKIP_KASPERSKY_SCAN | `-sk` | Pular Kaspersky (KVRT) | Pula o scan do Kaspersky Virus Removal Tool. (No settings v12 há o typo `SKIP_KASKPERSKY_SCAN`; normalizar as duas grafias.) |
| SKIP_MBAM_INSTALL | `-sm` | Pular Malwarebytes | Pula a instalação/execução do Malwarebytes. |
| SKIP_APP_PATCHES | `-sap` | Pular patch de apps | Não aplica patches em aplicativos (hoje: atualização do 7-Zip embutido). |
| SKIP_COOKIE_CLEANUP | `-scc` | Preservar cookies | Pula a limpeza de cookies (preserva logins). O Tron já preserva a maioria dos cookies de login comuns; `-scc` preserva TODOS. |
| SKIP_CUSTOM_SCRIPTS | `-scs` | Pular scripts customizados | Não executa os `.bat` que existirem na pasta do Tron (Etapa 8), existam ou não. |
| SKIP_DEFRAG | `-sd` | Pular desfragmentação | Força pular a desfragmentação mesmo em HDD (o padrão é pular automaticamente em SSD). |
| SKIP_DEBLOAT | `-sdb` | Pular debloat | Pula a remoção de bloatware OEM. Implica `-m`. |
| SKIP_DEBLOAT_UPDATE | `-sdu` | Pular atualização do debloat | Impede o Tron de baixar as listas novas de debloat antes da Etapa 0 (evita rede/delays). |
| SKIP_DISM_CLEANUP | `-sdc` | Pular DISM | Pula o `DISM /StartComponentCleanup` (desincha o WinSxS; demora muito). |
| SKIP_EVENT_LOG_CLEAR | `-se` | Pular limpeza de logs de eventos | Não faz backup nem limpa os logs de eventos do Windows. |
| SKIP_ONEDRIVE_REMOVAL | `-sor` | Pular remoção do OneDrive | Não desinstala/desvincula o OneDrive, esteja em uso ou não. |
| SKIP_PAGEFILE_RESET | `-spr` | Pular reset do pagefile | Não redefine o arquivo de paginação para "Windows gerencia". |
| SKIP_TELEMETRY_REMOVAL | `-str` | Só desligar telemetria | Em vez de remover os componentes de telemetria, apenas desliga (menos agressivo). |
| SKIP_WINDOWS_UPDATES | `-swu` | Pular Windows Update | Pula as atualizações do Windows (offline e online). |
| SKIP_WSUS_OFFLINE | `-swo` | Pular WSUS offline | Não usa o pacote WSUS Offline que existir na pasta (updates online ainda tentados). |
| UPLOAD_DEBUG_LOGS | `-udl` | Enviar logs ao autor do Tron | Envia `tron.log` + dump do GUID de sistema ao desenvolvedor do Tron. **Sai dados da máquina** — só ligue se quiser ajudar o projeto. |
| UNICORN_POWER_MODE | `-upm` | Modo Unicórnio (easter egg) | Modo "turbina" do Tron: roda mais agressivo/mais verbose em partes do script. Curiosidade do autor; sem efeito garantido. |
| VERBOSE | `-v` | Saída detalhada | Mostra o máximo de saída dos programas chamados (AdwCleaner, KVRT…). Bem mais lento. |
| SELF_DESTRUCT | `-x` | Autodestruição | O Tron apaga a si mesmo (a pasta) ao terminar. Os logs ficam. Cuidado: depois disso o app perde a instalação detectada. |

**Layout de cada linha:** `switch + título pt-BR curto + badge skip/valor padrão`; tooltip = explicação real da tabela + "Variável/switch" + efeito de ligar/desligar + padrão + `cautela` + "Original (EN): <desc do settings>" (quando existir). Texto ao lado: título curto; nada de inglês. Opções informativas sem switch: mesma linha curta + tooltip.

**Cobertura mínima do dicionário:** todas as opções de `FULL_SWITCHES` que o parser reconhece, incluindo as 14 flags gerais acima, + normalização de typos (`SKIP_KASKPERSKY_SCAN`). Teste unitário varrendo o catálogo/fixture garante que nenhuma variável conhecida cai no fallback humanizado.

---

## 5. Compatibilidade Tron v12/v13, Hydra e dependências

### Tron v12 → v13.0.0 (2026-10-30, changelog público)
- WMIC substituído (funciona em Windows 11 sem WMIC); **CCleaner → BleachBit** (com whitelist de cookies); remoção de apps multiusuário com timeout/retries; detecção SSD/NVMe/SMART melhorada; pula defrag em VMs Hyper-V/Azure; debloat com retries; Language Experience Packs e apps explicitamente instalados (Bitwarden/Dropbox/iCloud/Power BI) fora dos alvos; relatório/diagnóstico com informações de PowerShell.
- Impacto no app: parser é dinâmico (lê `.bat` instalados) → novas `SKIP_*`/switches do v13 aparecem sozinhas; o dicionário pt-BR precisa de fallback rotulado `(descrição original)` para opções desconhecidas. `TOOL_HINTS` (`tron.rs:14-31`): **adicionar `bleachbit`** (e variantes). Adicionar fixture sintética v13 (estágios podem mudar) e teste de opção desconhecida tolerada; manter v11/v12.

### Hydra 4 + Hydra 5 (Neo) + portátil
- `hydra::detect_all(...) -> Vec<HydraInstall>` com `flavor: HydraFlavor { Neo, Electron, Portable }`. Manter `detect()` compatível ou atualizar chamadores.
- Candidatos Neo: `%LOCALAPPDATA%\Programs\Hydra Neo`, `%LOCALAPPDATA%\Hydra Neo`, `%ProgramFiles%\Hydra Neo`; Electron: `%ProgramFiles%\Hydra`, `%LOCALAPPDATA%\Programs\Hydra`, `%LOCALAPPDATA%\Hydra`; + entradas de desinstalação do registro do Windows (`Uninstall` HKLM/HKCU 64/32 bits, DisplayName/InstallLocation/DisplayIcon contendo "Hydra") e + caminho manual/portátil configurável em `hydra_manual_path` (Configurações) ou equivalente; exe por flavor (`Hydra Neo.exe` vs `Hydra.exe`).
- Bancos: Neo → `%APPDATA%\hydralauncher-native\hydra-db`; Electron → `%APPDATA%\hydralauncher\hydra-db`; fallback legado quando o preferido não existe. `read_library` lê o banco do flavor; merge das bibliotecas com dedup por `key` (`shop:object_id`), preferindo entrada instalada/mais rica. Nunca escrever no LevelDB.
- `hydra_cleanup`: aceitar todos os installs/flavors, bloquear exclusão se **qualquer** Hydra estiver rodando; whitelist/reparse checks intactos.
- Jogos: cartão de status mostra cada Hydra detectado (flavor, versão, caminho, banco, jogos). Fingerprint inclui os dois bancos.
- Atualizações: itens separados "Hydra Launcher (Electron)" e "Hydra Neo (nativo)"; buscar lista de releases (`/repos/hydralauncher/hydra/releases?per_page=30`) e escolher a maior versão semver estável da linhagem (Neo ≥ 5.x; Electron 4.x; se não houver 4.x, informar que a linha 4 pode ter sido substituída). Com dados de 2026-12-19: Neo 5.0.2 → disponível 5.0.3; Electron 4.4.3 → em dia. Sem fonte específica, nunca comparar 5.x com 4.x como se fossem o mesmo release.

### Dependências Rust / integrações
- `cargo update` semver-safe é permitido (não subir `eframe`/`egui` 0.31 → 0.32+ nesta onda; não fixar `rust-toolchain.toml`). `Cargo.toml` continua `rust-version = "1.80"`.
- Ação no repo: bump da versão do pacote para `1.1.0` nesta prévia; atualizar lock com `cargo update` (sem trocar majors do `Cargo.toml`). Rodar `cargo test --lib`, `cargo clippy --all-targets`, `cargo build --release` como gate.
- Não instalar terceiros no sistema (nada de Rust 1.100.1/PowerShell 7.7.1/Tron v13/Hydra 5.0.3); a Central só informa e aponta links.

---

## 6. Riscos e critérios de aceite

**Riscos**
1. Dicionário desatualiza com v13 → fallback rotulado + teste de cobertura + nunca inventar opção.
2. Merge de bancos Hydra 4+5 duplicando jogos → dedup por `shop:object_id` com teste; nunca escrever no LevelDB.
3. Toggle de inicialização apagando entradas → gravar só `StartupApproved`, nunca apagar `Run`; recibo reversível via `safety`; `CONFIRMAR` em HKLM; testes sem tocar registro real.
4. `-d` mal compreendido → confirm diz explicitamente "nada será alterado".
5. Pré-voo bloqueando por engano → avisos podem ser ignorados/soft; só bloqueios duros claros (pouco espaço/Tron rodando).
6. `cargo update` mudando comportamento → gate de build+testes+smoke visual.
7. Varredura/processos extras travando a UI → tarefas em background com timeout curto e fallback amigável; nunca bloquear o frame.

**Critérios de aceite**
- [ ] Nenhuma opção do Tron com texto em inglês cru; tooltip de 100% das opções com switch contém explicação pt-BR + variável/switch + efeito + padrão; teste automatizado.
- [ ] Pré-voo mostra disco, bateria (se houver), ponto de restauração e Tron rodando; botão de simulação `-d` com confirm próprio.
- [ ] `parse_last_run_summary` extrai versão, estágios, erros e duração de fixture; card "Última execução".
- [ ] Re-atachar Tron após reabrir app se PID do histórico estiver vivo; fingerprint não depende do log.
- [ ] Com Hydra Neo **e** Hydra 4 instalados, ambos aparecem; biblioteca mergeada sem duplicatas; Atualizações mostra os dois itens corretos (Neo 5.0.2→5.0.3; Electron 4.4.3 em dia) com fonte de lista de releases.
- [ ] Windows: SMART de cada disco visível; eventos críticos recentes visíveis; badge WARN de assinaturas > 3 dias; sem erros PowerShell/ANSI; UI não trava.
- [ ] Booster: programas de inicialização listados com toggle reversível por recibo (HKCU sem typed confirm; HKLM com `CONFIRMAR`).
- [ ] Dashboard de proteção agregado sem bloquear; abas continuam funcionais.
- [ ] Múltiplas análises simultâneas (pelo menos múltiplos scans de jogos + tarefas de abas diferentes) com progresso/cancelar individuais; pop-up flutuante de tarefas permanece visível ao trocar de aba, pode ser fixado/minimizado e cancela tarefas.
- [ ] Múltiplas chaves VT realmente multiplicam o throughput do scan (não parar ao encher a janela de todas as chaves; esperar o próximo slot livre com cancelamento); UI/Config explica 4 req/min por chave e mostra total; testes cobrem.
- [ ] Scan/report: informações salvas sempre em relatório (não perder dados); relatórios das 6 abas continuam em `data/reports`/`scans.db`.
- [ ] `cargo update` aplicado, `cargo test --lib` verde, clippy ok, `cargo build --release` ok; screenshots novos das 6 abas; app do usuário intocado.
