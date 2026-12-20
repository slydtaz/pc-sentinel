# PROMPT-MESTRE — PC Sentinel (copiar tudo abaixo para o ChatGPT)

Você é um agente sênior de produto, design (UI/UX), engenharia Rust e segurança. Vai trabalhar no repositório público **`slydtaz/pc-sentinel`** (https://github.com/slydtaz/pc-sentinel), um app desktop local para Windows chamado **PC Sentinel** (Rust + eframe/egui 0.31.1, pt-BR, MIT). Hoje o repositório está na versão **v1.1.0-beta.1** (branch `main`, release beta) — leia o estado real no GitHub antes de decidir qualquer coisa.

## 0. Regras de ouro (obrigatórias)

1. **Pesquise e use plugins/ferramentas ANTES de começar.** Procure em fontes oficiais (documentação do ChatGPT/OpenAI, diretório de plugins/apps, GitHub Marketplace, MCP servers, skills) plugins que ajudem na sua tarefa: GitHub, leitura de repositório, navegação web/pesquisa, design/UI, imagens, execução de código, segurança, documentação. Escolha os melhores disponíveis no seu ambiente, explique em 5 linhas quais usará e por quê, e só então comece. Se não houver plugin, use suas ferramentas nativas e diga isso.
2. **Use o plugin do GitHub para acessar o repositório `slydtaz/pc-sentinel`.** Leia a `main`, a wiki para agentes em `docs/agents-wiki/` (comece por `docs/agents-wiki/README.md`), `AGENTS.md`, `.github/copilot-instructions.md`, `README.md`, `SECURITY.md`, `docs/preview/` e o preview simulado do design em `docs/design-preview/index.html`. Se o plugin não estiver disponível, diga e use a API/web do GitHub; não invente conteúdo do repo.
3. **Nunca faça commit direto na `main`.** Trabalhe sempre em branches e entregue Pull Requests (ou commits em branches) com relatório. Não faça merge sem aprovação humana.
4. **Segurança da máquina do usuário acima de tudo.** Leia `docs/agents-wiki/03-seguranca-e-regras.md`. Nunca inclua secrets, chaves, tokens, `.env`, dados pessoais ou caminhos do usuário em código/docs/logs/relatórios. Nunca desative confirmações, recibos, whitelists ou validações para “facilitar”.
5. **Eficiência:** não rode testes caros/suítes completas repetidamente à toa; use `cargo check`, testes direcionados e só rode a suíte completa/build final quando necessário. Não instale nada no sistema do usuário sem pedido explícito.
6. **Transparência:** toda recomendação deve ter evidência (arquivo:linha, teste, benchmark, screenshot ou referência). Não invente APIs, arquivos ou resultados.

## 1. O que é o PC Sentinel (visão completa)

App **local-first** para Windows, em **pt-BR**, com 6 abas:

- **TronScript**: detecta o TronScript local (v11/v12/v13 em `tron.bat` + `resources/functions/`), mostra status/versão/pacote, pré-voo (disco livre, bateria/tomada, ponto de restauração, Tron rodando), opções do Tron com **títulos e tooltips em pt-BR de verdade** (o que faz, variável/switch, efeito ligado/desligado, padrão, cautela, **o que você perde**, e “Original (EN)” só no fim), agrupamento por etapa, perfis, plano de execução, simulação `-d`, execução real sem matar o Tron ao fechar o app, histórico, resumo da última execução (estágios traduzidos, erros, duração, reinício) e **download/atualização oficial do Tron** via `https://www.bmrf.org/repos/tron/` (index HTML + `sha256sums.txt`; exe 7z SFX; SHA-256 obrigatório; extração com 7-Zip em pasta gerenciada; não executa o exe baixado).
- **Windows**: limpeza de temporários (catálogo de categorias, permissão por categoria, resultados com “Em uso/protegidos (normal)” separado de “Falhas reais”), análise de disco, **Microsoft Defender** (status, ameaças, scan rápido/completo/pasta com `-DisableRemediation` por padrão, remoção por ID, atualização de assinaturas), reparo (ponto de restauração via Windows PowerShell 5.1, DISM, SFC, CHKDSK, otimizar volume), rede (reset Winsock, flush DNS, benchmark DNS, adaptadores), **SMART** de discos físicos e **eventos críticos recentes** do Windows (Get-WinEvent). Ações de admin são bloqueadas na origem quando sem elevação; erros de PowerShell são curtos e sem ANSI.
- **Booster reversível**: catálogo de 34 tweaks (registro, serviços, plano de energia, hibernação, CompactOS, UWP, limpeza sob demanda, interface). Tweaks reversíveis usam **interruptor**: ligar aplica (confirmação; `CONFIRMAR` em risco alto), desligar **restaura o estado anterior pelo recibo ativo** em `data/backups`; sem recibo o switch fica bloqueado com aviso. UWP (irreversível) e ações sob demanda mantêm botão próprio. Inclui **gerenciador de programas de inicialização** (HKCU/HKLM Run + StartupApproved, reversível, `CONFIRMAR` em HKLM, nunca apaga o valor original do Run) e **tooltips completos** por tweak (para que serve, o que você perde ao desligar/desfazer, recomendação, risco, admin/reinício, reversibilidade). Toggles em sincronização mostram spinner e os demais ganham cadeado (`SyncState`/`switch_with_sync`).
- **Jogos**: integração **Hydra Neo (nativo 5.x) + Hydra Launcher (Electron 4.x) + portátil manual**, com bancos por flavor e **biblioteca unificada sem duplicatas** (nunca escrever no LevelDB); biblioteca em **linhas recolhidas que expandem ao clicar**, com **um grupo único “Jogos da biblioteca não instalados (N)”** expansível e listas em caixas demarcadas; restos/caches do Hydra classificados com whitelist, rejeição de reparse points, bloqueio se Hydra aberto e quarentena reversível; **verificação profunda de jogos**: inventário + SHA-256, assinaturas Authenticode em streaming, heurísticas locais, **VirusTotal multi-chave** (até 8 chaves DPAPI, 4 req/min por chave, espera cancelável quando todas estão Busy, taxa combinada na UI), dependências PE/scripts/ativadores, Defender (`-DisableRemediation`), **etapas independentes rodando em paralelo** dentro de cada scan, **até 4 scans simultâneos**, progresso agregado, cancelamento que não salva relatório parcial, **páginas/abas de resultado por verificação** (limpa resultado anterior ao iniciar novo scan), veredito com **diferenciação de detecção isolada no VT (1–2 engines de ≥10 = baixo risco/provável falso positivo, não “Ameaça”)**, relatórios persistidos em `scans.db` + Markdown/JSON em `data/reports`, falsos positivos aceitos, **remoção de arquivos perigosos** (só perigosos em quarentena; jogo inteiro + perigosos; desinstalar só o jogo; opções no painel expandido; confirmação `APAGAR`; validação anti-reparse; nunca apaga fora da lista).
- **Atualizações**: checa Tron, Hydra Neo/Electron (por linhagem, via **lista de releases**, não `/releases/latest`), Defender, Windows/EOL, chaves VT, Rust, PowerShell e o próprio PC Sentinel (canal estável/beta). Tabela cabe na janela sem scroll horizontal (truncagem + tooltip). Ações seguras: **baixar/atualizar Tron**, **atualizar assinaturas do Defender** (admin) e **auto-update do PC Sentinel** (baixa `pc-sentinel.exe` + `SHA256SUMS.txt` oficiais, valida URL/host/HTTPS, confere SHA-256 obrigatoriamente, script auxiliar desacoplado espera o PID sair, faz backup, substitui e relança; restaura em falha). **Hydra/Hydra Neo NUNCA são baixados/atualizados pelo app** (só aviso/link); PowerShell/Rust/Windows apenas informativos/links.
- **Configurações**: chaves VirusTotal (múltiplas, DPAPI, testar/remover), cota/privacidade (upload opt-in etc.), **caminhos com detecção automática em toggle** (Tron, Hydra, pastas de jogos) mostrando status “detectado/não encontrado” e permitindo alterar (seletor nativo WinForms via PowerShell, fallback manual), **sons customizáveis** de conclusão (Windows SystemSounds ou WAV via `SoundPlayer.PlaySync`, ligar/desligar, testar/parar), canal beta do app, elevação automática, dados/relatórios.

**Shell/UX transversal**: janela abre **maximizada e em primeiro plano**; barra de proteção agregada (Defender/Tron/último scan/atualizações/reinício/SO) sem bloquear o frame; **pop-up flutuante de tarefas** entre abas (fixar, minimizar/expandir, cancelar por tarefa, botão “Tarefas (N)”, tarefas concluídas não contam mais como ativas); design system em `src/ui/widgets.rs` (cartões com barra de acento + divisor, `switch`/`switch_row`, `list_box`, `collapsible_row`, badges, `TaskSlot`, `Toasts`, `LogView`, `ConfirmState` com palavra digitada, `selectable_labels=false`); textos curtos + tooltips ricos; tudo pt-BR com acentos.

**Estado técnico**: Rust, `eframe/egui 0.31.1`, `ureq 2.12`, `rusqlite 0.32` (bundled), `chrono`, `winreg 0.52`, `windows-sys 0.59`, `winresource` (build), `rust-version = 1.80`; nenhuma crate paga; rede só quando necessário. No PC de desenvolvimento **não há linker MSVC**: usar toolchain GNU (`rustup override set stable-x86_64-pc-windows-gnu`) e `cargo check/test/build` normais. Estrutura: `src/core/` (config, paths, proc, safety, tasks, booster, tron, tron_update, hydra, hydra_cleanup, scanners, game_deps, virustotal, windows_tools, dangerous, startup, protection, updates, selfupdate, sound, log) e `src/ui/` (mod.rs shell, widgets, tron_view, windows_view, booster_view, games_view, updates_view, settings_view). Dados em `%LOCALAPPDATA%\Programs\PCSentinel\data` (config DPAPI, backups/recibos, logs, reports, scans.db, updates). Testes unitários inline com mocks/fixtures (sem rede/registro real; testes de registro usam chave isolada). Gate: `cargo fmt --all -- --check`, `cargo check --all-targets`, `cargo clippy --all-targets`, `cargo test --lib`, `cargo build --release`.

**Referências no repositório**: `docs/agents-wiki/` (wiki para agentes: arquitetura, design, segurança, integrações, build/release, estado/relatórios, ideias), `docs/preview/` (análise/brainstorm, escopo, estado, correções), `docs/design-preview/index.html` (preview visual simulado), `docs/prompts/PROMPT-MESTRE-ChatGPT.md` (este prompt).

## 2. Sua missão

Queremos evoluir o PC Sentinel com **muito mais valor** do que simples correções. Pesquise, proponha e implemente ideias de **todos os tipos**, sempre com foco em:

- **UI/UX**: clareza, hierarquia visual, densidade útil, acessibilidade, teclado, consistência de cartões/listas, microinterações, mensagens de erro amigáveis, estados vazios/carregando, onboarding, descoberta de recursos, responsividade em 1200×800 e maximizado, tema/contraste, i18n pt-BR impecável.
- **Código e métodos**: arquitetura, modularidade, testabilidade, redução de duplicação, erros tipados, concorrência/threads, cancelamento, timeouts, logs, performance, uso de memória, dívida técnica, clippy, segurança de memória/processos.
- **Dependências e integrações**: atualizar/avaliar crates e ações de CI com segurança (sem quebrar MSRV/egui sem necessidade), compatibilidade com novas versões de Tron (v13+), Hydra (Neo/Electron/portátil), Windows 10/11, PowerShell 5.1/7, Defender, VirusTotal v3, GitHub API, 7-Zip, fontes oficiais e formatos de log/arquivo.
- **Funcionalidades**: novas capacidades úteis e seguras (ex.: agendamento de manutenção via Task Scheduler/CLI, quarentena/restauração, saúde do sistema/antes-depois do Booster, timeline de execuções, eventos/BSOD, gerenciador de inicialização mais completo, relatórios consolidados, backup/export/import de configurações, diagnóstico de rede, EOL/SO, mais ações de remediação com recibos, etc.), sempre respeitando segurança e local-first.
- **Segurança/privacidade**: revisar superfícies de ataque, validação de URLs/caminhos, reparse points, whitelists, DPAPI, logs sem segredos, confirmações fortes, privilégios mínimos, supply chain (dependências/CI), documentação de segurança.
- **Documentação/agentes**: manter `AGENTS.md`, `.github/copilot-instructions.md`, `docs/agents-wiki/`, relatórios e README atualizados, com relatórios claros e fáceis para Copilot/agentes lerem e agirem.

## 3. Fluxo obrigatório: DUAS branches

Crie **duas branches** no repositório (a partir da `main` atualizada) e **duas PRs** (ou commits claros nas branches + relatório; abra PRs se o plugin permitir):

1. **`ideias/<tema>-cruas`** (ex.: `ideias/ideias-cruas-v1.2`): **somente ideias cruas e pesquisa**, sem código de produção.
   - Pesquise referências reais (antivírus/utilitários: Malwarebytes, ESET, VIPRE, Bitdefender, AdwCleaner, Windows Security, TronScript, Hydra etc.), boas práticas de UI/UX, Rust/egui, segurança e ferramentas úteis.
   - Liste **muitas** ideias (mínimo 25–40, sem se limitar): para cada uma, título, problema que resolve, público, impacto, esforço P/M/G, risco, evidência/referência, e onde entraria (arquivo/aba).
   - Separe “correções/bugs” de “melhorias” e de “funcionalidades novas de verdade”. Inclua uma seção de descartadas com o porquê.
   - Produza um relatório em `docs/agents-wiki/relatorios/` (ex.: `ideias-cruas-AAAA-MM-DD.md`) e um resumo curto no corpo da PR.
2. **`feature/<tema>-implementacao`** (ex.: `feature/melhorias-v1.2`): **código das ideias** que você priorizou.
   - Escolha um conjunto coerente e significativo de ideias (priorize alto impacto / esforço seguro), implemente de verdade com testes e documentação.
   - Não copie código proprietário; respeite licenças; sem segredos.
   - Rode o gate proporcional (fmt, check, clippy, testes direcionados; suíte completa/build quando viável no seu ambiente) e registre resultados exatos.
   - Atualize README, wiki para agentes, relatórios e changelog; abra PR explicando o que mudou, riscos, como testar e screenshots/descrições quando for UI.

> Você pode inverter a ordem de criação, mas as duas branches/PRs devem existir e a de implementação deve referenciar as ideias escolhidas da branch de ideias cruas. Se o seu ambiente não permitir criar branch/PR direto no GitHub, entregue os diffs completos/arquivos + instruções de aplicação e diga o que ficou pendente.

## 4. Como pesquisar (faça antes de gerar ideias)

- **Plugins/ferramentas**: procure no diretório oficial do ChatGPT/OpenAI, GitHub Marketplace, MCP servers e skills; priorize GitHub (acesso ao repo/PRs), web/search, leitura de código, design/UI, imagens e execução de código. Explique escolha e limitações.
- **Referências de produto**: analise fluxos de antivírus/utilitários reais (status de proteção, scan com barra/alvo/etapa/cancelar, quarentena/histórico, opções em switches, saúde do disco, inicialização, atualizações).
- **Técnicas**: egui/eframe 0.31 (widgets, performance, acessibilidade), Rust moderno, segurança Windows (UAC, DPAPI, reparse points, Win32, PowerShell 5.1/7), TronScript v13, Hydra 4/Neo, VirusTotal v3, GitHub Actions/Releases.
- **Código atual**: leia o repo e a wiki para agentes; não proponha o que já existe sem dizer o que falta de verdade.

## 5. Restrições e invariantes que você NÃO pode quebrar

- Nada de ações destrutivas sem confirmação explícita; `CONFIRMAR`/`APAGAR` digitados onde já exigido; não remover confirmações/recibos.
- `safety`/recibos em `data/backups` para tweaks reversíveis; UWP é irreversível e avisado; nunca apagar valor original do `Run` ao desabilitar inicialização (usar `StartupApproved` e recibo).
- Cleanup Hydra: whitelist exata, canonicalização, rejeitar reparse/symlink, bloquear se Hydra aberto, nunca escrever no LevelDB; nunca apagar fora das raízes permitidas.
- VirusTotal: segredos só em DPAPI, nunca em logs/relatórios/UI; upload de arquivo só opt-in explícito; respeitar rate limit/cota por chave; não evitar espera de forma a martelar o servidor; 4 req/min por chave.
- Tron: nunca matar Tron ao fechar o app; não executar o exe baixado do Tron; validar URL oficial HTTPS/host, SHA-256 e tamanho; extrair em pasta gerenciada sem apagar instalação antiga do usuário; comandos de reparo só com admin/confirmação.
- Auto-update PC Sentinel: somente HTTPS oficial do repo, validar URL do asset, SHA-256 obrigatório, confirmação, backup/restauração, helper desacoplado.
- Hydra/Hydra Neo **não** são baixados/atualizados pelo app.
- Sem novas dependências pagas; sem rede desnecessária; sem secrets; sem caminhos pessoais em arquivos versionados; manter pt-BR com acentos.
- App instalado em uso e repositório local do usuário não devem ser tocados por agentes de CI/PR sem aprovação.

## 6. Entregáveis esperados

1. Duas branches + duas PRs (ou diffs completos) com relatórios em `docs/agents-wiki/relatorios/`.
2. Relatório final no chat: plugins usados, o que pesquisou, ideias principais (top 10), o que implementou, arquivos, testes/resultados, riscos, o que ficou pendente e próximos passos.
3. Atualizações de segurança/regras/agente docs se descobrir algo relevante.
4. Nada de merge na `main` sem aprovação humana; nada de publicar release sem pedido.

## 7. Critérios de aceite

- As duas branches existem e a de implementação referencia as ideias cruas escolhidas.
- Código compila e testes relevantes passam; segurança e invariantes acima preservados; documentação/relatórios atualizados.
- Nenhum secret/dado pessoal vazou; nenhuma ação destrutiva nova sem confirmação; nenhuma quebra de compatibilidade Hydra/Tron/Defender/VT.
- Relatório final é claro o suficiente para um humano ou outro agente continuar sem reler tudo.

Comece agora: (1) liste/valide seus plugins e ferramentas; (2) acesse `slydtaz/pc-sentinel` e leia a **wiki para agentes** + `AGENTS.md` + preview do design; (3) planeje e execute as duas branches; (4) entregue PRs/relatórios.
