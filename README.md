# PC Sentinel

Cockpit local em **pt-BR** para **Windows 10/11 x64**. Um app desktop (Rust + egui) que
reúne em uma única interface:

1. **Controle do TronScript instalado** — switches reais, presets, prévia do plano, log ao
   vivo, perfis e overlay com backup.
2. **Ferramentas do Windows** — limpeza de temporários, análise de disco, Microsoft Defender
   (status, scan, remoção de ameaças com confirmação), ponto de restauração, DISM, SFC,
   CHKDSK em modo leitura, otimização de volume, benchmark/flush de DNS, diagnóstico de
   rede e reset do Winsock.
3. **Booster reversível** — ajustes de registro, serviços, energia e debloat UWP, sempre com
   *recibo* gravado em `data/backups` e opção de reverter.
4. **Verificação de jogos do Hydra** — inventário + SHA-256, Authenticode, heurísticas
   locais, consulta ao VirusTotal por hash (com cache e cota), análise de dependências PE,
   detecção de ativadores/scripts e monitoramento de rede do jogo em execução.
5. **Central de atualizações** — Tron, Hydra, Defender, fim de suporte do Windows por build,
   VirusTotal, Rust, PowerShell e o próprio PC Sentinel, com relatório em Markdown.

Projeto independente, sem afiliação com o TronScript, com o Hydra ou com a Microsoft.
Os componentes de terceiros continuam sendo usados sob as próprias licenças.

---

## Aviso de segurança (leia antes de usar)

Este app mexe em partes sensíveis do Windows. Ele foi escrito para ser **transparente e
reversível**, mas você é responsável por aquilo que executa.

- **Nada é instalado por download.** O PC Sentinel **não baixa nem instala** o TronScript ou
  o Hydra. Ele apenas *detecta* e *controla* o que já está instalado no seu PC. Sem o Tron
  instalado, a frente do Tron simplesmente fica indisponível.
- **Ações destrutivas pedem confirmação.** Remoção de ameaças do Defender, limpeza de
  temporários, otimização de volume, reset de Winsock e criação de ponto de restauração
  exigem confirmação explícita na interface.
- **Tweaks do booster são reversíveis por recibo.** Cada alteração registra o valor anterior
  em `data/backups/<recibo>/journal.json`. A reversão é feita a partir desse registro.
  *Exceção:* a remoção de pacotes UWP (debloat) **não** é reversível pelo recibo — por isso
  o item está marcado como tal na interface.
- **Ações de administrador bloqueadas na origem.** Sem elevação, botões que exigem admin (scans/remoção do Defender, atualizar assinaturas, DISM, SFC, otimizar volume, reset Winsock, ponto de restauração) ficam desabilitados com explicação, em vez de falhar depois do clique; erros do PowerShell são exibidos curtos e sem códigos ANSI. UWP (`Get-AppxPackage`) usa o módulo Appx compatível com PowerShell 7.
- **Proteção contra cliques impulsivos (anti-burrice).** Ações críticas e difíceis de desfazer (iniciar o
  Tron, aplicar tweak UWP ou de risco alto, remover ameaças do Defender, DISM, SFC, otimizar volume,
  resetar o Winsock, escanear jogo com remediação do Defender ligada) exigem digitar `CONFIRMAR` no
  diálogo — `Ctrl+Enter` só confirma depois que o texto confere; `Enter`/`Esc` cancelam. Por padrão, a
  limpeza de temporários não marca a Lixeira nem categorias que exigem administrador. O monitor de rede
  abre o jogo pelo shell do usuário (`explorer.exe`), **sem** os privilégios de administrador do app, e o
  Tron se recusa a iniciar se já existir outro `cmd.exe` executando `tron.bat`.
- **Falsos positivos de crack são tratados como informativos.** Arquivos com assinatura
  típica de crack/ativador que o VirusTotal sinaliza com **3 engines ou menos** são
  classificados com severidade *informativa*, não como ameaça. Crack é comum em jogos
  piratas e gera falso positivo com frequência.
- **O veredito depende da cobertura.** O resultado "Limpo" só é emitido quando houve
  cobertura suficiente (Defender executado **ou** consulta ao VirusTotal concluída sem
  pendências). Sem cobertura o veredito é **"Inconclusivo"** — isso é intencional.
- **O TronScript não escaneia uma pasta específica.** O Tron trabalha no sistema inteiro;
  não existe "escanear esta pasta" no PC Sentinel. A verificação por pasta é a frente de
  jogos, que é outra coisa.
- **O PC Sentinel não remove cracks.** Ele informa, classifica e mostra a evidência. A
  remoção de arquivos é decisão sua.
- **Segredos ficam na sua máquina.** A chave do VirusTotal é gravada protegida por DPAPI
  (ligada à sua conta Windows). Nada é enviado a nenhum servidor sem ação explícita sua —
  a única saída de dados possível é a consulta por hash ao VirusTotal e, somente com
  *opt-in* explícito, o envio de um arquivo (limitado a 32 MB).

---

## Recursos por área

### TronScript

| Recurso | O que faz |
|---|---|
| Detecção | Localiza a instalação do Tron (`tron.bat`) em pastas padrão, em `Downloads` e no caminho configurado em **Configurações → Caminho do Tron**. |
| Switches reais | Lê as opções reais do `tron.bat` instalado e monta a linha de comando a partir delas — nada de lista fixa. |
| Presets | `padrão`, `só_antivirus` e `só_limpeza`, com os `SKIP_*` correspondentes pré-marcados. |
| Prévia do plano | Mostra, etapa por etapa, o que será executado e o que será **pulado**, antes de rodar qualquer coisa. |
| Log ao vivo | Acompanha o log do Tron durante a execução e permite cancelar. |
| Perfis | Salva combinações de switches com nome (`data/tron_profiles.json`) e reaproveita depois. |
| Overlay com backup | Aplica ajustes de settings do Tron em uma cópia de backup (`*.bak-<timestamp>`) e permite restaurar o arquivo original. |
| Histórico | Registro das execuções em `data/tron_runs.json`. |

### Ferramentas do Windows

| Ferramenta | Detalhes |
|---|---|
| Limpeza de temporários | Varre `%TEMP%`, miniaturas, `INetCache`, `CrashDumps`, cache do DirectX e afins. Tem modo *dry-run* (simulação) antes de apagar. |
| Análise de disco | Lista os maiores arquivos/pastas de um caminho, para achar o que está ocupando espaço. |
| Microsoft Defender | Status (proteção em tempo real, versão do engine, idade das assinaturas), lista de ameaças, atualização de assinaturas (`Update-MpSignature`), scan rápido/completo/pasta e **remoção de ameaças com confirmação**. O modo *somente detectar* (`-DisableRemediation`) só é aceito pelo MpCmdRun em scan de pasta; rápido/completo podem remediar. |
| Ponto de restauração | Cria um ponto de restauração do sistema antes de operações arriscadas. |
| DISM | Limpeza de componentes (`/StartComponentCleanup`). |
| SFC | `sfc /scannow`. |
| CHKDSK | Apenas **leitura** (`/scan`): o app não agenda verificações nem marca volumes. |
| Otimização de volume | `defrag`/`Optimize-Volume` por unidade. |
| DNS | Benchmark de resolvedores, `ipconfig /flushdns` e leitura da configuração de rede. |
| Winsock | Reset do Winsock (`netsh winsock reset`) — reinicia a conexão. |

### Booster

Catálogo de ajustes com detecção de estado ao vivo. Cada tweak reversível usa um **interruptor**: ligar aplica (com confirmação), desligar **restaura o estado anterior** pelo recibo ativo em `data/backups` — se o tweak foi aplicado fora do app (sem recibo), o interruptor fica bloqueado com aviso. UWP (irreversível) e ações sob demanda (limpar temporários/cache DNS) continuam com botão próprio, e a lista de recibos mantém o botão **Reverter**. Também há switches nas opções do Tron (agrupadas por etapa, com tooltips) e nas configurações.

| Categoria | Exemplos |
|---|---|
| Interface | Menu de contexto instantâneo, mostrar extensões de arquivo, barra de tarefas à esquerda (Win11). |
| Jogos | Desligar aceleração do mouse, Modo Jogo, desligar Game DVR e captura em segundo plano, desligar Power Throttling. |
| Sistema | Caminhos longos (>260 caracteres), CompactOS. |
| Energia | Plano Alto Desempenho, desligar hibernação. |
| Rede | Limpar cache DNS. |
| Limpeza | Limpar temporários do usuário. |
| Privacidade | Desligar ID de publicidade, solicitações de feedback, telemetria no mínimo. |
| Serviços | Desligar `DiagTrack`, `SysMain`, `WSearch`, `dmwappushservice`, `MapsBroker`, `Fax`, `RemoteRegistry`, `RetailDemo`. |
| Debloat UWP | Remover Clima, Solitaire, Get Help, Hub de Feedback, Filmes e TV (não reversível por recibo). |

### Central de atualizações

Verifica em paralelo e gera um relatório Markdown (com diff em relação à última verificação):

| Item | Como é verificado |
|---|---|
| Windows | Build/UBR do registro + tabela embutida de fim de suporte e ESU. |
| Microsoft Defender | Versão do engine, idade das assinaturas, proteção em tempo real. |
| VirusTotal | Valida a chave configurada (`/users/current`). |
| TronScript | Versão instalada (quando detectada) x último release no GitHub. |
| Hydra | Versão instalada (quando detectada) x último release no GitHub. |
| Rust | Versão do `rustc` local x `endoflife.date`. |
| PowerShell | Versão local x último release do PowerShell no GitHub. |
| PC Sentinel | Versão local x último release deste repositório. |

O resultado é salvo em `data/updates_last.json` e o relatório Markdown pode ser exportado.

---

## Como funciona a verificação de jogos

A frente de jogos é um pipeline local que produz um veredito e um relatório. Ela **não
depende** do Hydra instalado: basta apontar para a pasta do jogo.

### Etapas

1. **Inventário** — percorre a pasta do jogo, conta arquivos, separa PE, scripts e arquivos
   compactados, calcula **SHA-256** em streaming e consulta o **Authenticode** em lote.
2. **Heurísticas locais** — regras próprias, sem rede:
   - dupla extensão (`foto.jpg.exe`);
   - executável PE com extensão não-executável;
   - atalho `.lnk` que aponta para interpretador de comandos (`powershell`, `cmd.exe`,
     `wscript`, `mshta`, `rundll32`, …) ou para alvo externo;
   - executável não assinado fora de pastas de runtime conhecidas;
   - nomes de ferramentas maliciosas conhecidas;
   - artefatos de crack/ativador/trainer (severidade **informativa**).
3. **VirusTotal por hash** — consulta o SHA-256 de cada arquivo de risco, com **cache local
   em SQLite** (7 dias; 24 h para "não encontrado"), limite de 4 requisições por minuto e
   **orçamento diário** configurável. O consumo é cobrado do orçamento só em consulta real:
   item no cache não gasta cota.
4. **Dependências PE** — parser de imports **PE32/PE32+** (sem executar nada), lista de DLLs
   que não foram encontradas no sistema e resolvedores por basename local.
5. **Ativação / evasão / exfiltração** — regras de texto sobre o conteúdo dos arquivos
   (PowerShell, download, persistência, evasão de defender, exfiltração) e heurísticas para
   instaladores, *redist*, ativadores e scripts.
6. **Rede em execução (opcional, com consentimento)** — anexa aos processos do jogo que já estão
   rodando (ou inicia o jogo, se você marcar) e observa as conexões TCP da árvore do jogo
   com DNS reverso *best-effort*. O relatório de rede é exibido na hora; ele **não** é
   anexado automaticamente ao veredito do scan.
7. **Defender (opcional)** — `MpCmdRun -Scan -ScanType 3 -File <pasta>` no caminho do jogo,
   por padrão com `-DisableRemediation` (somente detectar). Detecções pesam no veredito;
   falha de uso, cancelamento ou tempo esgotado **não** contam como cobertura. A remoção de
   ameaças pela tela do Windows exige confirmação.
8. **Veredito + relatório** — `Limpo`, `Suspeito`, `Ameaça` ou `Inconclusivo`, com o motivo
   escrito. O relatório é gravado em JSON e Markdown em `data/reports/` e o histórico fica
   em `data/scans.db`.

### Progresso e cancelamento do scan

Durante o scan de um jogo, a aba **Jogos** mostra um painel fixo no topo com barra de progresso, tempo, etapa atual detalhada (inventário, assinaturas Authenticode arquivo X de Y, VirusTotal, dependências, Defender, relatório) e botão **Cancelar** — que interrompe a tarefa, encerra o processo auxiliar em andamento e não salva relatório parcial. O cancelamento também funciona no monitoramento de rede e nos scans do Defender na aba Windows.

### Regra de cobertura (por que aparece "Inconclusivo")

| Situação | Veredito |
|---|---|
| Defender detectou ameaça **ou** VirusTotal marcou arquivo como malicioso | **Ameaça** |
| Achado de severidade alta (ativação, evasão, downloader, dependência) ou média | **Suspeito** |
| Nenhum achado, **com** cobertura (Defender rodado **ou** VT concluído sem pendência de cota) | **Limpo** |
| Sem cobertura suficiente, ou scan parcial por cota | **Inconclusivo** |

Achados que você aceitou como falso positivo (por hash ou por caminho) são removidos do
cálculo e o veredito é recalculado automaticamente.

### O que essa frente **NÃO** faz

- Não remove arquivos, cracks ou qualquer outra coisa — só informa.
- Não contorna DRM, não ativa jogos e não burla proteção.
- Não garante que um jogo "pirata" seja seguro: a ausência de detecção **não** é prova de
  inocência, e o veredito é sempre limitado à cobertura disponível no momento.
- Não envia o jogo inteiro para o VirusTotal: a consulta padrão é **por hash**. O envio de
  arquivo só acontece com *opt-in* explícito e arquivo de até 32 MB.

---

## Requisitos

| Item | Requisito |
|---|---|
| Sistema | Windows 10 (1809+) ou Windows 11, **x64**. |
| PowerShell | 5.1 ou superior (o app usa `pwsh` quando existe, senão `powershell`). |
| Rust (só para compilar) | Edition 2021, MSRV 1.80. |
| Toolchain de build | MSVC no Windows; em ambiente sem linker MSVC, use o toolchain **GNU** com `gcc` disponível. |
| TronScript | **Opcional.** Precisa estar instalado para a frente do Tron funcionar. |
| Hydra | **Opcional.** A verificação de jogos funciona pela pasta do jogo, com ou sem o Hydra. |
| Microsoft Defender | **Opcional.** Sem ele, a cobertura depende do VirusTotal. |
| VirusTotal | **Opcional.** Sem chave, o scan de jogos roda só com heurísticas locais. A chave gratuita serve para consulta por hash. |

O app **não** instala nenhum desses componentes.

---

## Compilação e execução

```powershell
# 1. clonar
git clone https://github.com/slydtaz/pc-sentinel.git
cd pc-sentinel

# 2. compilar (release)
cargo build --release

# 3. executar
.\target\release\pc-sentinel.exe
```

Ou, em modo de desenvolvimento:

```powershell
cargo run --release
```

> Em máquina sem Visual Studio Build Tools, use o toolchain GNU:
> `rustup toolchain install stable-x86_64-pc-windows-gnu` e
> `cargo +stable-x86_64-pc-windows-gnu build --release`.

### Instalação no Windows (atalhos + ícone + SHA-256)

```powershell
powershell -ExecutionPolicy Bypass -File scripts\install.ps1
```

O instalador copia `target\release\pc-sentinel.exe` e o ícone (`assets\logo.ico`) para
`%LOCALAPPDATA%\Programs\PCSentinel`, preserva a pasta `data\` (configurações, recibos,
histórico — na primeira instalação migra a `data\` do repositório), cria os atalhos **PC Sentinel**
na Área de Trabalho e no Menu Iniciar com o ícone do app e grava `SHA256SUMS.txt` com o hash
SHA-256 do executável e do ícone. Para conferir manualmente:

```powershell
Get-FileHash "$env:LOCALAPPDATA\Programs\PCSentinel\pc-sentinel.exe" -Algorithm SHA256
Get-Content "$env:LOCALAPPDATA\Programs\PCSentinel\SHA256SUMS.txt"
```

`scripts\install-shortcut.ps1` continua disponível para criar só o atalho apontando para
`target\release\pc-sentinel.exe` (ou passe `-Exe <caminho>`). Ao abrir, o app pede
elevação (UAC) automaticamente, a menos que `auto_elevate` esteja desligado nas
Configurações ou a variável `PCSENTINEL_NO_ELEVATE=1` esteja definida.

### Testes

```powershell
cargo test --lib
```

São testes unitários inline (`#[cfg(test)]`), sem rede externa: quando precisam de HTTP,
usam um servidor local de mentira na porta de loopback. Os testes de registro usam
exclusivamente a chave `HKCU\Software\PCSentinelTest` e limpam tudo ao final.

### Estrutura do projeto

```
src/
  main.rs            # executável (pc-sentinel)
  lib.rs             # biblioteca + ponto de entrada da UI (eframe/egui)
  core/
    tron.rs          # motor do TronScript: parser de switches, plano, overlay, execução
    windows_tools.rs # temporários, disco, Defender, DISM/SFC/CHKDSK, DNS, rede
    booster.rs       # catálogo de tweaks + detecção ao vivo
    safety.rs        # recibos (journal.json) e reversão
    scanners.rs      # inventário, heurísticas, veredito, relatórios
    game_deps.rs     # imports PE, regras de ativação, monitoramento de rede
    hydra.rs         # detecção do Hydra e leitura da biblioteca (LevelDB)
    hydra_cleanup.rs # restos/downloads incompletos, AppData/caches e desinstalação segura
    virustotal.rs    # cliente VT v3: cota, rate limit, cache SQLite
    updates.rs       # central de atualizações
    config.rs        # configuração + segredos com DPAPI
    paths.rs         # caminhos de dados e da app
    proc.rs          # execução de processos/PowerShell
    tasks.rs         # tarefas canceláveis
    log.rs           # log em arquivo com redação de segredos
```

### Dados gerados

Tudo fica ao lado do executável, na pasta `data/` (ou em `PCSENTINEL_DATA_DIR`):

| Caminho | Conteúdo |
|---|---|
| `data/config.json` | Configurações (chaves do VirusTotal protegidas por DPAPI, em texto cifrado). |
| `data/scans.db` | SQLite: cache do VirusTotal, histórico de scans e falsos positivos aceitos. |
| `data/backups/<recibo>/journal.json` | Recibo de cada tweak aplicado (base da reversão). |
| `data/reports/` | Relatórios de scan em `.json` e `.md`. |
| `data/logs/sentinel.log` | Log da aplicação, com segredos redigidos. |
| `data/tron_profiles.json`, `data/tron_runs.json` | Perfis e histórico do Tron. |
| `data/vt_usage.json` | Consumo do orçamento diário e cooldowns do VirusTotal, por chave (schema 2). |
| `data/updates_last.json` | Última verificação da central de atualizações. |

Variáveis de ambiente úteis: `PCSENTINEL_ROOT` (raiz da app) e `PCSENTINEL_DATA_DIR`
(pasta de dados).

---

## Configuração

Tudo é ajustável dentro do app, em **Configurações**. O arquivo equivalente é
`data/config.json`.

| Chave | Padrão | O que faz |
|---|---|---|
| `tron_path` | autodetectado | Caminho da instalação do TronScript. |
| `hydra_games_dirs` | `[]` | Pastas extras de jogos a varrer. |
| `vt_keys` + `secrets.vt_key_<id>` *(segredo)* | vazio | Lista de até 8 chaves do VirusTotal (`id`, `label`, `enabled`); cada segredo é gravado com **DPAPI** em `secrets.vt_key_<id>`. Compatível com a chave única antiga `vt_api_key`, migrada automaticamente para a primeira chave. Sem chave habilitada, não há consulta por hash. |
| `vt_daily_budget` | `450` | Consultas ao VirusTotal por dia **por chave** (cada chave tem a própria cota). |
| `vt_scan_cap` | `250` | Teto de arquivos enviados para consulta em um scan. |
| `vt_allow_upload` | `false` | Permite enviar o arquivo (até 32 MB) quando o hash não é encontrado. **Mantenha `false` se não quiser enviar nada.** |
| `vt_include_all_files` | `false` | Inclui no envio todos os arquivos, não só os de risco. |
| `auto_remediate_games` | `false` | Remoção automática após detecção. **Desligado por padrão** — a remoção exige confirmação. |
| `auto_elevate` | `true` | Pedir elevação (UAC) quando a ação exigir administrador. |
| `tron_profile` | `padrão` | Perfil do Tron usado por padrão. |
| `auto_check_updates` | `true` | Na abertura do app e ao abrir Atualizações, refaz a verificação online se o último relatório tiver mais de 10 min (ou não existir). Coloque `false` para desligar. |

### Chaves do VirusTotal (múltiplas com fallback)

1. Crie uma conta em <https://www.virustotal.com> e gere uma chave gratuita
   (a cota pública permite 4 consultas/minuto e 500/dia — o app aplica os próprios
   limites, 4/min e o orçamento diário configurável, para não estourar a cota).
2. Em **Configurações → VirusTotal**, adicione uma ou mais chaves (até 8), com um rótulo
   para identificar cada uma (ex.: "principal", "reserva"). Cada chave tem sua própria
   cota diária e janela de 4/min.
3. O app testa cada chave em `/users/current` (botões **Testar**, **Testar todas**) e
   mostra o estado: válida, inválida, sem chave ou erro.
4. **Fallback automático:** durante um scan, se a chave atual for rejeitada (401/403),
   atingir o limite de requisições (429 + `Retry-After`), estourar a cota diária ou
   falhar por rede, o app marca o estado (cooldown/inválida) e tenta a próxima chave
   disponível na mesma consulta — sem repetir a chave em cooldown e sem martelar o
   servidor. Se **todas** falharem, o scan para de forma limpa com `pending_quota` e o
   veredito fica coerente (Inconclusivo). Resultados em cache não gastam cota nem usam
   chave.
5. Cada chave é cifrada com **DPAPI** — só é recuperável na sua conta Windows, no seu
   usuário. Ela nunca é gravada em texto puro e nunca aparece em log/relatório (a redação
   de segredos cobre `x-apikey`, `api_key`, tokens e hashes SHA-256 de 64 caracteres;
   mensagens e relatórios citam apenas rótulo/id da chave).

---

## Restos do Hydra (limpeza e desinstalação)

Na aba **Jogos**, o cartão **Biblioteca e restos** separa os jogos realmente instalados das entradas
que só existem no banco do Hydra (downloads incompletos, pastas órfãs ou registros sem arquivos).
A varredura é somente leitura e mostra tamanho, caminhos e o estado de cada entrada:

- **Apagar restos** — remove pastas/arquivos de entradas não instaladas dentro das pastas de jogos
  conhecidas (`Downloads\hydra games`, `hydra_games_dirs` ou o `downloadPath` do registro quando
  dentro de uma raiz permitida). Só apaga itens listados na análise; nada vem marcado por padrão.
- **Desinstalar jogo** — apaga a pasta de instalação de um jogo instalado (mantém saves/configs em
  AppData/Documents). A entrada continua no banco do Hydra (v1 não escreve no LevelDB); ela reaparece
  como resto e pode ser removida pelo próprio Hydra.
- **Restos fora dos jogos** — caches seguros do Hydra em `%APPDATA%\hydralauncher-native` /
  `%APPDATA%\hydralauncher` e pastas em AppData/Temp cujo nome coincide com jogos **não instalados**.
  Dados em AppData/Documents de jogos instalados são preservados.

Toda exclusão exige digitar `APAGAR` e é bloqueada se o Hydra estiver aberto; caminhos são
revalidados (canonicalização, whitelist, sem junctions/symlinks, nunca raiz de unidade, `hydra-db`,
`Assets`, `CommonRedist`, etc.). O relatório mostra bytes liberados e falhas.

---

## Privacidade e segurança

- **Local-first.** O app roda 100% na sua máquina. Nenhuma telemetria, nenhum crash
  report, nenhuma sincronização.
- **Processos auxiliares ocultos.** PowerShell, MpCmdRun, netsh, taskkill e demais comandos
  auxiliares rodam com `CREATE_NO_WINDOW` (nenhuma janela de console pisca). O console do Tron, quando
  você inicia o Tron, continua visível de propósito.
- **Fechamento seguro.** Fechar a janela (X/Alt+F4) pede confirmação; ao confirmar, o app encerra
  as árvores de processos auxiliares registradas. O Tron, se estiver rodando em outra janela, não é
  morto — apenas o acompanhamento termina.
- **Auto-carregamento e revalidação.** Ao abrir, o app já começa a carregar Tron, Defender,
  temporários, Booster, biblioteca do Hydra + restos e atualizações (se velhas). Ao abrir cada aba,
  os dados são revalidados (mtime/banco/cooldowns) e recarregados se mudaram.
- **Rede só quando você usa (com auto-verificação opcional).** As únicas chamadas externas
  são: verificação de atualizações (GitHub, `endoflife.date`, documentação da Microsoft),
  validação das chaves do VirusTotal e a consulta por hash ao VirusTotal. Nada do seu PC é
  enviado sem ação explícita. A verificação de atualizações roda sozinha na abertura/ao abrir
  a aba Atualizações quando o último relatório tem mais de 10 min (pode ser desligada com
  `auto_check_updates: false` em `data/config.json`).
- **Chaves protegidas por DPAPI.** Cada chave do VirusTotal é cifrada com a `CryptProtectData` do
  Windows, vinculada ao seu usuário; ids de uso são aleatórios e nunca derivados do segredo.
- **Log com redação.** Chaves, tokens e hashes são mascarados antes de gravar.
- **Escalonamento via UAC.** Ações que exigem administrador passam pelo UAC do Windows;
  o app não burla nem contorna o UAC.
- **Isolamento nos testes.** A suíte toca apenas `HKCU\Software\PCSentinelTest` e
  diretórios temporários.
- **Código aberto.** MIT: leia o [LICENSE](LICENSE) e o código-fonte completo.

---

## Limitações conhecidas

- O app **não instala** Tron nem Hydra, e **não** faz download de nenhum componente.
- O veredito é tão confiável quanto a cobertura: sem Defender e sem VirusTotal, o
  resultado é "Inconclusivo", e isso é preferível a um falso "Limpo".
- A detecção de dependências PE é estática: não executa o jogo para ver o que ele faz.
- O monitoramento de rede observa o processo do jogo em execução; tráfego de outros
  programas ou de processos que não descendem do jogo fica de fora.
- A tabela de fim de suporte do Windows é **embutida** no binário: builds muito novos
  podem aparecer como "informativo" até a próxima atualização do app.
- A remoção de pacotes UWP (debloat) não é reversível pelo recibo.
- Ausência de assinatura Authenticode válida **não** prova malware, e assinatura válida
  **não** prova inocência.
- O projeto está em **1.x**: a estrutura interna pode mudar entre versões.

---

## Contribuição

Leia [CONTRIBUTING.md](CONTRIBUTING.md). Resumo: abra issue antes de PR grande, use
Conventional Commits, rode `cargo test --lib` e mantenha o diff pequeno e revisável.
Questões de segurança: [SECURITY.md](SECURITY.md). Código de conduta:
[CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

## Licença

[MIT](LICENSE) © 2026 slydtaz.
