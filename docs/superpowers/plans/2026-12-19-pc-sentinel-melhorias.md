# PC Sentinel — Plano de melhorias (2026-12-19)

Status: aprovado - revisado pelo agente principal em 2026-12-19 contra o código real (commit `ceb00e1`); nenhuma alteração de código foi feita nesta etapa.

Escopo: **somente planejamento**. Cobre todos os pedidos novos:

1. Restos da biblioteca Hydra (14 entradas com só 4 instalados): apagar restos/downloads incompletos, desinstalar e limpar restos em AppData/caches.
2. Mais explicações em ações/botões + tooltips (hover) em tudo.
3. Parar de abrir janelas de PowerShell: processos auxiliares 100% em background oculto.
4. Fechar a janela: pedir confirmação e encerrar todos os processos filhos corretamente.
5. Auto-carregar tudo ao abrir e, ao abrir cada aba, verificar se mudou e recarregar.
6. Múltiplas chaves de API (VirusTotal) com fallback automático quando uma falha.

> "línguas" no pedido foi interpretado como textos/dicas em pt-BR. Se significar suporte a
> outros idiomas (EN/ES), vira um item separado de i18n (fora deste plano; decidir depois).

---

## 0. Estado atual relevante (verificado no código)

- **VirusTotal**: `Config` guarda UMA chave em `secrets.vt_api_key` (DPAPI). `VTClient` (`src/core/virustotal.rs:629`) tem `api_key: String` e faz `set("x-apikey", &self.api_key)` em cada request. `RateLimiter` já tem estado compartilhado por processo/arquivo de uso (`vt_usage.json`, schema atual com dia, contador, timestamps, cooldown), mas é 1 por caminho. `scan_hashes` para no primeiro 429/Quota. `has_vt_key(cfg)` olha a chave única. `updates::check_vt` também. UI: `settings_view.rs` tem campo único (Salvar/Testar/Remover).
- **Hydra**: `hydra::read_library` lê o LevelDB (`%APPDATA%\hydralauncher-native\hydra-db`, fallback legado) e devolve `HydraGame` com `installed`, `install_dir`, `folder_name`, `download_path`, `size_bytes`, `exe_candidates`. A UI só lista "Total na biblioteca / Instalados" e deixa selecionar para scan; não há classificação de restos nem ação de apagar/desinstalar. Entradas não instaladas (10 no caso real) vêm da lista de downloads/histórico do banco.
- **PowerShell/console**: `proc::run_command_stdin` e `proc::run_streaming_stdin` usam `std::process::Command` sem `CREATE_NO_WINDOW`; por isso cada `pwsh`/`powershell`/`MpCmdRun`/`netsh`/etc. pode piscar janela de console. Não existe registro central de PIDs filhos nem kill em massa. `tron::start_run` usa `CREATE_NEW_CONSOLE` de propósito (console do Tron deve aparecer).
- **Fechar janela**: `App::update` não intercepta `close_requested`; fechar mata o processo direto, sem confirmação e sem encerrar árvores de processos filhas.
- **Auto-load/frescor**: cada view carrega só na primeira vez que sua aba é desenhada (`loaded` local). Nada recarrega ao reabrir a aba; nenhuma view inicia carga antes de ser aberta (exceto `UpdatesView::new` que lê `updates_last.json` do disco).
- **Tooltips**: existem alguns (`on_hover_text` em poucos pontos), mas a maioria dos botões/checkboxes não explica o que faz, se precisa de admin/rede, se é reversível ou se pede `CONFIRMAR`.
- **Anti-burrice já entregue**: `ConfirmState::typed("CONFIRMAR")`, `widgets::confirm`, defaults seguros na limpeza de temporários, jogo aberto via `explorer.exe`, guarda de Tron duplicado.

---

## 1. Processos auxiliares ocultos + registro/kill de filhos (`src/core/proc.rs`)

**Objetivo:** nenhuma janela de console aparece para PowerShell/ferramentas auxiliares, e o app
sabe quais PIDs criou.

1. Helper `fn hide_console(cmd: &mut Command)` com
   `#[cfg(windows)] cmd.creation_flags(0x0800_0000 /* CREATE_NO_WINDOW */)`.
   Aplicar em `run_command_stdin`, `run_streaming_stdin` e em `kill_tree` (taskkill também é
   console e hoje pode piscar).
2. `static CHILDREN: OnceLock<Mutex<HashMap<u32, Instant>>>` (ou `HashSet<u32>`):
   - `register_child(pid)` logo após `spawn`; `unregister_child(pid)` após `wait`/kill/timeout
     (em todos os caminhos de saída).
   - `pub fn kill_all_children()`: clona os PIDs sob lock, chama `kill_tree(pid)` para cada um,
     limpa a lista. Nunca mata o próprio processo.
   - `pub fn live_children() -> usize` (para a UI mostrar "N processos auxiliares").
3. Não aplicar `CREATE_NO_WINDOW` a: Tron (`start_run` mantém `CREATE_NEW_CONSOLE`), `explorer.exe`
   (abrir pasta/jogo, GUI) e ao próprio jogo. Todos os outros passam por `proc::run_*`.
4. Também vale para processos lançados por `run_command` indireto (`booster`, `safety`,
   `updates`, `windows_tools`, `hydra` version, `scanners`, `game_deps`) — todos usam `proc`.
5. Testes: pid entra/sai do registro; `kill_all_children()` encerra um `powershell -Command Start-Sleep 60`
   criado via `proc` (rodar com timeout curto, sem janela); `tron` continua com console próprio.
6. Verificação real: abrir o app e enumerar janelas visíveis de console (conhost/Windows Terminal)
   durante o prefetch — não pode surgir nenhuma; `pwsh`/`powershell` filhos devem existir só como
   processos ocultos.

---

## 2. Fechar janela: confirmação + encerrar filhos (`src/ui/mod.rs`, `widgets.rs`)

1. `widgets`: extrair `pub fn confirm_with_id(ctx, state, id: &'static str)`; `confirm` vira
   wrapper com `"pc-sentinel-confirm"`. O fechamento usa `"pc-sentinel-close-confirm"` para não
   colidir com um diálogo de view aberto.
2. `App` ganha `close_confirm: Option<ConfirmState>`, `allow_close: bool`.
3. Em `App::update`:
   - `if ctx.input(|i| i.viewport().close_requested()) && !self.allow_close`:
     `ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose)`; se `close_confirm` é None,
     abrir `ConfirmState::new("Fechar o PC Sentinel?", corpo, "Fechar", busy)`.
   - Corpo conforme estado: se `any_busy()` avisa que as tarefas em andamento serão interrompidas
     e lista quais views estão ocupadas; explica que processos auxiliares (PowerShell, comandos
     auxiliares) serão encerrados; avisa que uma janela do TronScript já aberta **continua
     rodando** (é independente; o app só para de acompanhar) e que nada é apagado/alterado pelos
     helpers ao encerrar. Se ocioso: texto curto "Nenhuma tarefa em andamento. Fechar o app?".
   - `Confirmed` → `proc::kill_all_children(); self.allow_close = true;
     ctx.send_viewport_cmd(ViewportCommand::Close)`.
   - `Cancelled`/Esc → fecha só o diálogo e continua aberto.
4. Garantir que `Esc`/`Enter` do confirm de fechamento não conflitem com o confirm de view
   (ids diferentes, um modal por id).
5. Testes reais de UI: mandar `WM_CLOSE` (botão X) → modal aparece, app continua; `Esc` → modal
   some, app continua; X → `Fechar` → processo termina com código 0 e nenhum `pwsh`/`powershell`
   filho do app sobra (comparar PIDs antes/depois; disparar fechamento durante o prefetch do
   Booster para exercitar tarefa ativa).

---

## 3. Auto-load inicial + revalidação ao abrir cada aba

**Padrão:** cada view ganha `pub fn preload(&mut self, cfg: &Config)` (chamado em `App::new`
depois de construir cfg/views) e `pub fn refresh_if_changed(&mut self, cfg: &Config)` (chamado
pelo App quando a aba passa a ser a ativa; se houver tarefa rodando, guardar flag e repetir
quando terminar). Tudo em `TaskSlot`; nada bloqueia a UI.

| View | preload ao abrir o app | verificação ao abrir a aba | recarrega se mudou |
|---|---|---|---|
| **Tron** | `discover` + perfis + `run_history` (local, rápido) | fingerprint: `tron.bat`, `initialize_environment.bat`, `tron_settings.bat` (mtime+tamanho) + `data/tron_runs.json` + versão | se fingerprint mudou: refaz `discover`/perfis/histórico; mantém seleção atual se ainda válida |
| **Windows** | `pending_reboot_reasons` (rápido) + refresh Defender (status+ameaças) + análise de temporários em background | pending reboot (leitura de registro, instantâneo); Defender se último refresh > 30 s; temporários se última análise > 2 min | atualiza campos em lugar; compara JSON antigo/novo e mostra toast discreto se mudou; seleção da limpeza é refeita com defaults seguros |
| **Booster** | detecção de todos os tweaks + `health` + recibos (background, já existe a tarefa Refresh) | se último refresh > 45 s (ou após aplicar/reverter): re-dispara Refresh silencioso | sobrescreve `detect_map`/`health`/recibos; toasts só em mudanças relevantes |
| **Jogos** | `hydra::detect` + `read_library` + histórico/cache de scans + FPs aceitos + varredura de restos (seção 4) | fingerprint de `hydra-db` (`.ldb/.log`: mtime+tamanho), `scans.db`, `data/hydra_profiles` nada | se mudou: recarrega biblioteca/histórico/FPs/restos mantendo `selected_key` |
| **Atualizações** | lê `updates_last.json`; se não existe ou idade > 10 min **e** `auto_check_updates` (novo config, default true) → `check_all` em background | se arquivo `updates_last.json` mudou externamente, recarrega; se idade > 10 min → auto-check em background | atualiza grade/resumo; se `changed` não vazio, toast "N itens mudaram" |
| **Configurações** | carrega campos de `cfg` (já é síncrono no `new`) | mtime de `config.json` mudou desde a carga? | recarrega campos (menos o campo de texto de chave que estiver sendo digitado) |

**Fingerprint:** helper em `core` (ex.: `paths::file_stamp(path) -> Option<(u64,u64)>` +
`hydra::data_fingerprint()`, `tron::data_fingerprint()`), puro/testável. Nunca chamar
PowerShell para calcular fingerprint (usar só metadados do filesystem/registro).

**Regras:** cooldowns (30 s Defender, 45 s Booster, 2 min temp, 10 min updates) para não
spammar; nunca duas tarefas na mesma view; erros de background não fecham nada (toast/vazio);
preferências novas em `config.rs` (`auto_check_updates` default true; opcional
`auto_preload` default true para quem quiser abrir sem tráfego de rede).

> Observação de privacidade: com `auto_check_updates=true`, o app faz GETs de verificação
> (GitHub/endoflife/VT/Windows), sem enviar dados do usuário; documentar no README e permitir
> desligar em Configurações.

---

## 4. Múltiplas chaves API com fallback automático (VirusTotal)

### 4.1 Dados e segredos
- `config.rs`:
  - `secrets` continua mapa nome→token DPAPI. Cada chave vira `secrets["vt_key_<id>"]` (DPAPI).
  - Nova lista `vt_keys`: `[{ "id": "a1b2c3d4", "label": "conta principal", "enabled": true }]`.
  - Migração: se existe `secrets.vt_api_key` e `vt_keys` vazia → cria id `k1`, grava
    `vt_key_k1`, apaga `vt_api_key` (ou mantém cópia até o primeiro save; escolher apagar).
  - Compatibilidade: `get_secret("vt_api_key")` devolve a primeira chave habilitada (código
    legado); `has_vt_key(cfg)` = existe ao menos uma chave habilitada não vazia.
  - Limite prático: até 8 chaves; label até 40 chars; sem logar chave.
- `vt_usage.json` schema 2:
  `{ "schema": 2, "keys": { "<id>": { "day": "...", "used": N, "recent": [...], "cooldown_until": N } } }`.
  Ids são aleatórios (não derivados do segredo). Migração do schema 1: atribui estado atual à
  primeira chave (`k1`). Estado compartilhado do `RateLimiter` passa a ser chaveado por
  `(usage_path, key_id)`; orçamento diário (`vt_daily_budget`, default 450) é **por chave**
  (a API do VT tem cota por chave); `vt_scan_cap` continua por scan.

### 4.2 Pool e rotação (`virustotal.rs`)
- `KeySlot { id, label, secret, limiter }`; `KeyPool` imutável/clonável com `Arc`/indices.
- Novo construtor `VTClient::from_config(cfg, db_path)` (ou `KeyPool::from_config`) usado por
  `scanners` e `updates`; `VTClient::new` atual continua para 1 chave (testes/compat).
- Regras de aquisição por requisição HTTP:
  1. Cache hit não usa chave nem cota (ordem atual mantida).
  2. Escolher chave habilitada disponível: prefere a última que funcionou; alterna round-robin
     entre as disponíveis; "disponível" = sem cooldown ativo e com orçamento/janela local OK.
  3. Se o servidor responder **401/403** → marcar slot `auth_invalid` (persistido em
     `vt_usage.json` com timestamp; só volta a ser tentado após "Testar" manual ou 24 h),
     registrar (sem segredo) e tentar a próxima chave na mesma requisição.
  4. **429** → registrar `Retry-After`/cooldown no slot e tentar próxima chave; se todas em
     cooldown/limite → devolver `VTError::RateLimited`/`Quota` como hoje (scan para com
     `pending_quota`, veredito Inconclusivo; nunca martela).
  5. **Sem cota local** (orçamento diário esgotado/janela 4/min) → próxima chave; se nenhuma
     disponível → erro tipado atual.
  6. Erros de rede/5xx: não invalidam chave; tentar próxima (até N=chaves, uma vez cada).
  7. Sucesso → `report_ok(slot)` (contabiliza consumo e "última boa").
- Limite de tentativas por requisição: no máximo `keys.len()` + 1 (sem loop); retries de
  upload só se o arquivo ainda corresponder ao hash (já implementado).
- `verify_key` vira `verify_all(&self) -> Vec<KeyCheck { id,label,status,detalhe,ok }>` (cada
  chave testada 1x em `/users/current`, sem consumir orçamento de scan? definir: teste manual
  não conta no orçamento diário, mas conta rate limit? Simples: teste manual ignora orçamento
  diário, respeita 4/min por chave ou usa cooldown curto). `verify_key()` mantém wrapper na
  primeira chave para compat.
- `scan_hashes`: continua igual; quando `VTClient` devolver `Quota/RateLimited` é porque
  **todas** as chaves acabaram → `pending_quota` + erro claro ("todas as N chaves
  esgotadas/em cooldown; próxima janela …"). Em `vt_errors` nunca incluir chave, só id/label.
- Logs: registrar só `key_id`/label e motivo ("chave 2 em cooldown 60s"); nunca o valor.

### 4.3 UI (Configurações → VirusTotal)
- Lista de chaves: `label` (ou "Chave 1"), máscara `abcd…wxyz` (já existe `mask_secret`), badge
  de estado (válida / inválida / cooldown / cota esgotada hoje / não testada), botões
  **Testar** e **Remover** por linha.
- Campo para adicionar nova chave (password) + "Adicionar"; "Testar todas"; "Remover todas".
- Limite de 8; validação de formato (64 hex? a API aceita 64 hex; não bloquear se o servidor
  aceitar outro formato — só trim).
- Texto explica cota por chave e fallback; tooltip em cada botão.
- `settings_view` passa a operar na lista; `SettingsView` recarrega ao ativar (seção 3).
- `updates::check_vt`: `UpdateItem` detalhe "3 de 4 chaves válidas; 1 inválida, 0 em cooldown"
  (sem fragmento); status ok se ≥1 válida, erro se todas inválidas, nao_configurado se vazia.

### 4.4 Testes (mock HTTP local já usado no módulo)
- 2 chaves: A 401 → B 200 (scan conclui; A marcada inválida persistida).
- A 429 com Retry-After → B 200; próxima requisição não tenta A antes do cooldown.
- Orçamento de A esgotado → usa B; ambos esgotados → `pending_quota` e mensagem.
- 3 chaves, todas 429 → para no 1º 429 total (não martela), erro claro.
- Cache hit não consome nenhuma chave; upload com fallback; re-hash continua.
- Migração config/usage v1→v2; 2 `VTClient` concorrentes compartilham estado por chave.
- Nenhum teste/log/relatório contém fragmento de chave (varredura string).

---

## 5. Hydra: restos, downloads incompletos, AppData e desinstalação

### 5.1 Diagnóstico (primeiro passo de implementação, sem apagar nada)
- Dump real das 14 entradas (`title`, `shop`, `object_id`, `folder_name`, `download_path`,
  `installed`, `install_dir`, `size_bytes`), das pastas em `C:\Users\MARY\Downloads\hydra games`
  e de `%APPDATA%\hydralauncher-native` / `%APPDATA%\hydralauncher` (Hydra 5 usa
  `hydralauncher-native`; `Cache`, `CommonRedist`, `epic-sessions-db`, `hydra-db`, `logs`,
  `updater`; `downloadPath` do banco) para saber onde estão os restos reais.
- Confirmar em qual aba do Hydra as 10 entradas aparecem (Library? Downloads?) e como o Hydra 5
  marca "instalado" (exe/folderName) — sem alterar o banco.

### 5.2 Novo módulo `src/core/hydra_cleanup.rs`
- Tipos:
  - `enum EntryState { Installed, Incomplete, LeftoverDir, Ghost }` (Incomplete = pasta existe
    com arquivos mas sem executável válido; LeftoverDir = pasta vazia/órfã; Ghost = só registro
    no banco, nada em disco).
  - `CleanupItem { path: PathBuf, bytes: u64, kind: ItemKind (GameDir, PartialDir, CacheDir,
    AppDataDir, TempDir), safe: bool, reason: String, entry_key: Option<String> }`.
  - `CleanupReport { entries: Vec<EntryReport>, items: Vec<CleanupItem>, total_leftover_bytes,
    total_cache_bytes, installed_bytes, hydra_running: bool }`.
- `scan_cleanup(hydra, games, cfg) -> CleanupReport` (somente leitura):
  1. Para cada jogo: recalcular `installed` no disco (dir existe + exe candidato dentro).
     `Incomplete`: dir existe, tem arquivos, sem exe válido. `LeftoverDir`: dir existe e está
     vazio. `Ghost`: nenhum dir correspondente em nenhuma raiz.
  2. Localizar restos do jogo (apenas para `!installed`/`Incomplete`/`LeftoverDir`):
     - pasta em cada raiz de jogos (`hydra.default_games_dir`, `cfg.hydra_games_dirs`) cujo nome
       case-insensitive coincide com `folder_name`, título normalizado ou `object_id`;
     - `download_path` do registro, **se** canonicalizado estiver dentro de uma raiz de jogos
       conhecida;
     - caches de download do Hydra em `hydra.user_data`/Temp que sejam atribuíveis ao jogo
       (mapear no diagnóstico 5.1; não chutar).
  3. Restos fora dos jogos (AppData etc.), **somente**:
     - caches seguros do Hydra em `%APPDATA%\hydralauncher-native` e `%APPDATA%\hydralauncher`
       (`Cache`, `GPUCache`, `Code Cache`, `Dawn*Cache`, caches de update/logs antigos — nunca
       `hydra-db`, `Assets`, `CommonRedist`, `epic-sessions-db`, `updater` em uso);
     - em `%APPDATA%`, `%LOCALAPPDATA%`, `%LOCALAPPDATA%\Temp`, `%USERPROFILE%\Saved Games`:
       pastas cujo nome coincide (normalizado) com o título/folder_name/objectId de entradas
       **não instaladas** (provável resto), ou com prefixo "hydra" conhecido;
     - **nunca** classificar como resto pastas em AppData/Documents/Saved Games associadas a
       jogos instalados (são saves/configs) — mostrar só como "preservado".
  4. Toda exclusão exige caminho canônico dentro de uma raiz permitida (lista branca:
     raízes de jogos + subpastas de cache explicitamente aprovadas de `hydra.user_data` +
     `%TEMP%`); rejeitar raiz de unidade, home, pasta de jogos inteira, `hydra-db`, `Assets`,
     documentos/saves; rejeitar se o item ou algum descendente for symlink/junction/reparse
     point; deduplicar itens aninhados (não listar filho e pai).
- `delete_items(hydra, roots_whitelist, &[PathBuf]) -> DeleteReport { removed, failed, freed_bytes, details }`:
  revalida cada caminho no momento da exclusão (não confia na UI), recusa se Hydra estiver
  rodando, apaga arquivo/pasta permanente, devolve relatório. Nada de lixeira (usuário pediu
  apagar; pode-se avaliar mover para Reciclagem via `SHFileOperation` como opção, mas o padrão
  do pedido é apagar).
- `uninstall_game(hydra, game)`: valida `install_dir` sob raiz permitida, não é raiz/home,
  jogo não está rodando (checar processos cujo exe esteja sob `install_dir`), apaga
  `install_dir`; **não** toca AppData/Documents; devolve `UninstallReport`. Sobre a entrada no
  Hydra: v1 **não escreve no LevelDB** (risco de corrupção com Hydra aberto). Documentar que a
  entrada vira "sem instalação/resto" e o usuário pode removê-la no Hydra. Fase opcional
  (somente se validável com backup + Hydra fechado): remover a entrada da biblioteca via
  LevelDB com dependência `rusty-leveldb` ou orientar. Não prometer na v1.
- `hydra_running()`: checar processos `Hydra Neo.exe`/`Hydra.exe`/`hydra` via
  `Get-Process`/CIM read-only (oculto); bloqueia exclusão enquanto aberto (evita locks e
  conflito com o banco).
- Testes unitários com diretórios temporários: classificação dos 4 estados; detecção em
  AppData só de não instalados e caches; preservação de saves de instalados; whitelist recusa
  caminho fora/raiz/junction; delete só itens listados; uninstall apaga dir do jogo e preserva
  AppData; relatório de bytes.

### 5.3 UI (aba Jogos)
- Cartão "Biblioteca e restos":
  - resumo: 4 instalados (X GB), 10 sem instalação (Y GB em restos, Z entradas só no registro).
  - lista por estado com tamanho, caminhos (truncados com hover) e ações:
    - **"Apagar restos"** (por entrada não instalada com arquivos) e **"Apagar todos os restos
      selecionados"** (checkboxes, **nada marcado por padrão**);
    - **"Desinstalar jogo"** (apenas `Installed`, botão vermelho) → digitar `APAGAR`;
    - `Incomplete`/`LeftoverDir`: "Apagar restos"; `Ghost`: sem arquivos, só informativo
      ("só registro no Hydra; sem arquivos no disco").
- Cartão "Restos fora dos jogos (AppData e caches)": itens encontrados com tipo, tamanho,
  motivo (ex.: "cache do Hydra", "nome coincide com jogo não instalado"), checkboxes (nada
  marcado por padrão), botão "Apagar selecionados" e "Analisar novamente".
- Confirmações: toda exclusão desinstalação usa diálogo com lista exata de caminhos e tamanho
  e exige digitar `APAGAR`; se Hydra estiver aberto, botões desabilitados + aviso "feche o
  Hydra". Nada é apagado ao analisar.
- Re-scan automático depois de apagar/desinstalar; abrir pasta do jogo/resto; toast com bytes
  liberados.
- Testes reais: varredura na máquina do usuário (somente leitura) deve mostrar as 10 entradas
  não instaladas e restos em AppData; exclusão real só em fixture temporária; nunca apagar
  jogos/saves reais nos testes automatizados.

---

## 6. Explicações e tooltips (hover) em ações/botões

- `widgets`: helper `pub fn tip(resp: Response, texto: impl Into<String>) -> Response` e
  `info_icon(ui, texto)` (ícone "(?)" com hover), padronizando `.on_hover_ui` com título +
  descrição (o mesmo texto em tooltip e em `hint` quando curto).
- Inventário: **todo botão, checkbox, combo, campo e coluna de tabela** ganha tooltip
  explicando: o que faz, se altera o sistema, se precisa de administrador, se usa internet,
  se é reversível por recibo e se exige confirmação (normal ou `CONFIRMAR`/`APAGAR`).
- Textos extras onde hoje é seco: Orçamento/teto VT (cota por chave, cache não gasta),
  "só detectar" (só Custom), upload opt-in (≤32 MB, conteúdo sai da máquina), monitor de rede
  (só lê TCP/DNS; jogo abre sem admin), perfis do Tron (o que cada preset pula), estágios do
  Tron, "limpar temporários" (o que cada categoria apaga; Lixeira é permanente), DIAGNÓSTICO
  de restos, chaves VT múltiplas, botões de fechar/atualizar.
- Truncamentos: qualquer texto cortado com `…` deve ter hover com o conteúdo completo (já
  feito em `mono`/`kv`; estender a `badge`, colunas e caminhos).
- "línguas": se for idiomas, planejar `settings.language` + dicionário `pt-BR`/`en` (fora
  deste plano imediato; decidir com o usuário).

---

## 7. Ordem de execução sugerida (commits pequenos, cada um com testes/CI)

1. **Base invisível**: `proc.rs` (`CREATE_NO_WINDOW`, registro de filhos, `kill_all_children`,
   `live_children`) + testes. Sem mudar UI ainda.
2. **Fechamento seguro**: `confirm_with_id` + interceptação de `close_requested` + kill filhos;
   testes de UI reais (X/Esc/Fechar).
3. **Múltiplas chaves VT**: config/migração + usage v2 + `KeyPool`/`VTClient` rotação +
   `scanners`/`updates` + UI Configurações + testes mock; documentar no README (segurança/cota).
4. **Hydra cleanup**: fase de diagnóstico real (dump sem apagar), `hydra_cleanup.rs` + testes
   com fixtures, UI na aba Jogos + confirmação `APAGAR`, verificação real read-only.
5. **Auto-load/revalidação**: fingerprints em core, `preload`/`refresh_if_changed` nas 6 views
   + `App`, `auto_check_updates`, testes de funções puras e teste real de troca de aba/arquivo.
6. **Tooltips/explicações** em todas as views + textos; revisão visual com screenshots.
7. Docs (spec/plano/README) + release + CI.

Ordem alternativa: 1→2→4 (mais crítico ao usuário) →3→5→6. As frentes 1/3/4 são independentes
e podem ir em paralelo por arquivos diferentes (proc, virustotal/config/settings,
hydra_cleanup/games_view); 2 e 5 tocam `mod.rs`/views — fazer 2 antes de 5.

---

## 8. Riscos e mitigações

| Risco | Mitigação |
|---|---|
| Apagar arquivo/save errado | Whitelist de raízes + canonicalização + rejeitar reparse points + nunca raiz/home/hydra-db/Assets + só casar AppData com jogos **não instalados/caches Hydra** + lista exata + `APAGAR` digitado + nada pré-marcado + Hydra fechado |
| Corromper biblioteca Hydra | v1 não escreve no LevelDB; só apaga arquivos/pastas; fase futura com backup e Hydra fechado |
| Chave API vazar em log/relatório | DPAPI por chave; logs só id/label; `updates` não usa `mask_secret`; testes que varrem strings; ids aleatórios |
| Fallback em loop/429 | cada chave tenta 1x; cooldowns persistidos; sem cota → parar com `pending_quota`/Inconclusivo; nunca martelar |
| Migração quebrar config/uso antigos | leitura compatível v1/v2 + testes com arquivos legados; backup em `config.json.corrompido` |
| PowerShell ainda piscar | `CREATE_NO_WINDOW` em todo spawn oculto + teste real enumerando janelas; Tron continua visível de propósito |
| Fechar app deixar processo órfão | registro de PIDs + `kill_tree` no fechamento; teste real com tarefa longa; Tron/explorer/jogo fora do registro |
| Auto-refresh em excesso/travar UI | cooldowns, fingerprints baratos (sem PowerShell no fingerprint), uma tarefa por view, tudo em `TaskSlot` |
| Perda de dados de jogos instalados | nunca apagar AppData/Documents de instalados; desinstalar só `install_dir` do jogo |
| CI/Windows diferente | testes de UI não vão para CI (só unitários com HTTP mock/tempdirs); `cargo fmt/clippy/test/build --release` |

---

## 9. Critérios de aceite

- [ ] Nenhuma janela de console visível abre durante prefetch/refresh/análises (exceto console do Tron quando o usuário inicia).
- [ ] X/Esc/Fechar: sempre pede confirmação; confirmar encerra o app e todos os filhos auxiliares (0 `pwsh`/`powershell` órfãos do app); Tron em execução não é morto e é avisado.
- [ ] ≥2 chaves VT: chave A inválida/429/cota → scan usa B automaticamente; todas ruins → mensagem clara e veredito coerente; cota por chave; cache não gasta cota; nenhum segredo/fragmento em log/relatório.
- [ ] Jogos: biblioteca separada em instalados × restos; restos em pasta de jogos, AppData e caches Hydra listados com tamanho e motivo; apagar restos/desinstalar só após `APAGAR`, bloqueado com Hydra aberto, com relatório de bytes; saves de instalados preservados; estado recarrega após apagar.
- [ ] Ao abrir o app, todas as views já iniciam seus carregamentos em background; ao abrir cada aba, os dados são revalidados e recarregados se mudaram (sem spam).
- [ ] Todo botão/toggle/coluna relevante tem tooltip explicativo (o que faz, admin?, rede?, reversível?, confirmação?); textos mais explicativos nas áreas citadas.
- [ ] `cargo test --lib` com os testes antigos + novos verdes; CI e build release ok; README/spec atualizados; testes reais com screenshots registrados.
