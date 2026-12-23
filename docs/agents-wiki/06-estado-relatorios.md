# 06 — Estado atual, relatórios e preview (20/12/2026)

## Versão
- **Shell desktop React + Tauri 2** (`feature/desktop-react-ui-v1.4.0-beta.1`): `v1.4.0-beta.3` publicado como pré-release em 21/12/2026; **`v1.4.0-beta.4` publicado como pré-release em 23/12/2026** (CI `51409245945` success, SHA-256 do `pc-sentinel.exe` `d2de5a2a85c03a7ebe2dd9535ba894e21056a10894884d8d7a80b755ae247cae`, instalado localmente com backup da beta.3) — scan de jogos com progresso/erros/FP, ações de atualização, catálogo Booster com 59 itens.
- Beta anterior: `feature/scanner-fp-v1.3.0-beta.2`, PR #4 draft; CI Windows passou no SHA `5aefe58ad6c21fab2bbff1bf47ae3fe429363623`.
- Próximo candidato local: `feature/persistencia-vt-v1.3.0-beta.3`, `1.3.0-beta.3`; persistência/migração de dados e recuperação de chaves VT em implementação, ainda sem CI/PR.
- Branch de implementação proposto: `feature/overhaul-revo-v1.3`, versão `1.3.0-beta.1` (não publicada).
- **v1.1.0-beta.1** no GitHub (`main`, prerelease).
- Versão estável anterior: v1.0.0 (`adee483`). Preview branch histórica: `preview/melhorias-1.1` (mesmo conteúdo, merge fast-forward na `main`).

## O que está pronto (resumo)
- Tron: dicionário pt-BR completo + “O que você perde” + tooltip com descrição original no fim; pré-voo; simulação `-d`; resumo da última execução com estágios traduzidos; reatar execução; correções de fingerprint; suporte v12/v13; **download/atualização oficial** (bmrf.org, SHA-256, 7-Zip, pasta gerenciada, progresso/cancelar).
- Hydra: Neo + Electron + portátil; bancos por flavor; biblioteca unificada sem duplicatas; biblioteca em linhas expansíveis + grupo “Jogos da biblioteca não instalados (N)”; listas em caixas (`list_box`).
- Jogos/scan: até 4 scans simultâneos; etapas independentes em paralelo; progresso agregado; cancelamento sem relatório parcial; páginas/abas de resultado por verificação; resultado anterior limpo ao iniciar scan; VT Sim/Não explícito; **detecção isolada do VT = baixo risco/provável FP**; remoção de arquivos perigosos (quarentena, jogo+perigosos, desinstalar); relatórios sempre em `scans.db` + `data/reports`.
- VT: multi-chave (até 8, DPAPI), 4/min por chave, espera cancelável quando todas Busy, fallback 401/403/429/rede, taxa combinada na UI, orçamento por chave.
- Booster: switches reversíveis com recibo; **catálogo com 59 itens** (lotes de privacidade, debloat, interface/Explorer, jogos, políticas do Windows e desempenho); **tooltips ricos** (`tweak_help`: para que serve, o que perde, recomendação, risco, admin, reboot, reversível); gerenciador de inicialização reversível com busca por nome/comando/escopo/origem, filtro de estado, contagem e estado vazio distinto; sync/cadeado nos toggles; UWP em lote. O cartão de saúde também salva referência local e gera comparação Markdown antes/depois; campos ausentes permanecem indisponíveis e falhas de consulta ao Defender não são mostradas como proteção desligada.
- Jogos no shell Tauri: relatório completo do scan (achados com chave de FP, inventário, VT, Defender, dependências, rede, arquivos), scans em andamento com progresso via polling leve (`games_scan_status`), falhas persistidas e dispensáveis, aceitar/remover falso positivo com recibo em `scans.db` e recomputo de veredito, opções de scan persistidas em `config.json` (merge parcial) e ações reais na Central de Atualizações (Tron, assinaturas do Defender, auto-update do app).
- Windows: limpeza com classificação “em uso/protegidos (normal)” x “falhas reais”; SMART; eventos críticos; Defender com badge >3 dias, ações admin bloqueadas sem elevação, erros curtos sem ANSI.
- Central: tabela que cabe na largura; itens Hydra por linhagem (Neo 5.x / Electron 4.x) via lista de releases; auto-update do PC Sentinel (release/beta, SHA-256, backup/restart); card “Atualizar componentes” (Tron + assinaturas Defender; Hydra excluído).
- Configurações: caminhos com detecção automática em toggle + status detectado/não encontrado + seletor nativo (fallback manual); sons customizáveis (Windows/WAV) corrigidos; canal beta.
- Shell: janela maximizada e em primeiro plano; painel de proteção em background; pop-up flutuante de tarefas entre abas (fixar/minimizar/cancelar; tarefas concluídas não contam mais como ativas); fechamento seguro; modal com palavra digitada.
- Design preview: `docs/design-preview/index.html`.

## Limitações / pendências conhecidas
- O PR #2 inclui comparação de saúde e busca/filtros locais no gerenciador de inicialização. A validação de CI deve ser consultada para o SHA mais recente da branch antes de declarar os gates aprovados.
- Validação visual humana das últimas mudanças (comparação de saúde, filtro de inicialização, páginas de resultado, grupo de não instalados, maximizar/foreground e seletor de caminhos) ainda é recomendada.
- Download real do Tron pelo app (~431 MB) não foi exercitado ponta a ponta no app (core e extração 7-Zip validados por fora; rede até bmrf.org pode ser lenta).
- Seletor nativo WinForms não foi aberto em teste automatizado (só parse/planejamento); teste manual recomendado.
- Auto-update do PC Sentinel só pode ser testado ponta a ponta com release publicado com assets `pc-sentinel.exe` + `SHA256SUMS.txt` (beta atual já serve para teste real em outra máquina/versão).
- Painel de proteção: “Sistema” (reinício pendente) fica “não verificado” por não chamar PowerShell pesado no frame.
- Ideias ainda não implementadas: agendamento via Task Scheduler/CLI, histórico/restauração da quarentena nativa do Defender, timeline gráfica de execuções, EOL por produto extra, etc. O comparador local de saúde do Booster saiu do backlog e está incluído nesta implementação.

## Relatórios
- `relatorios/2026-12-23-scan-jogos-acoes-updates-booster.md` — beta.4: scan de jogos funcional no React/Tauri (polling leve, progresso, relatório, FP, opções), ações de atualização/instalação de componentes, Booster com 59 itens, pesquisas, gates, CI, release e instalação local com backup.
- `relatorios/2026-12-20-persistencia-vt-beta-1.3.0-beta.3.md` — caminho estável de dados, preservação/migração de configurações e segredos, UX de estado DPAPI e validação.
- `relatorios/2026-12-20-scanner-fp-ui-ux-beta-1.3.0-beta.2.md` — correções do scanner e da hierarquia dos resultados; validações registradas ao concluir.
- `relatorios/2026-12-20-beta-v1.1.0.md` — relatório de release beta (o que entrou, hash, limitações).
- `relatorios/2026-12-20-overhaul-v1.3-beta.1.md` — escopo real desta proposta, segurança, pesquisa, validação e pendências.
- `docs/preview/2026-12-19-analise-brainstorm-v1.1.md` — análise/brainstorm original (bugs + 24 ideias).
- `docs/preview/2026-12-19-escopo-v1.1.md` — escopo/decisões.
- `docs/preview/2026-12-20-estado-implementacao-v1.1.md` — estado pós-implementação.
- `docs/preview/2026-12-20-correcoes-revisor.md` — correções do revisor.
- `docs/prompts/PROMPT-MESTRE-ChatGPT.md` — prompt para missões amplas no ChatGPT.

