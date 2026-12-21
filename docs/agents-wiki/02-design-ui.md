# 02 — Design system e UI (pt-BR)

## Identidade visual (app real e `docs/design-preview/index.html`)
- Tema escuro: fundo `BG` ~#0b1118, painéis/sidebar `PANEL` ~#101821, cartões `CARD`/`CARD_HI`, borda `BORDER` ~#243446, texto `TEXT`/`TEXT_SEC`, muted `MUTED`.
- Acento azul `ACCENT` ~#2f6fed; status `OK` verde, `WARN` âmbar, `ERR` vermelho. Fontes padrão do egui; texto de apoio a partir de 12,5 px (títulos 20).
- Layout 1200×800 (min 980×640); janela abre maximizada com controles do Windows e foco (`ViewportBuilder::with_maximized` + foco Win32 em `src/core/focus.rs`/`lib.rs`). F11 alterna tela cheia a pedido do usuário.
- Barra superior: logo/versão, “Tarefas (N)”, botão “Elevar agora” ou badge Administrador/Sem elevação.
- Barra de proteção (TopBottomPanel): badges compactos Defender/Tron/Jogos/Atualizações/Sistema; coleta em background (nunca PowerShell na thread da UI; cooldown 60 s; placeholder “verificando…”).
- Sidebar 204 px com 7 abas e ícones vetoriais; bolinha azul só quando a view tem tarefa **rodando**.
- Rodapé de status: aviso “Ações destrutivas pedem confirmação” e “tarefa em andamento…”.

## Componentes (`src/ui/widgets.rs`)
- `card(ui, título, |ui| …)`: caixa com **barra de acento** à esquerda e **divisor** sob o título — todo bloco é demarcado.
- `list_box` / `list_box_scrolled`: caixa de lista com borda/fundo/padding, cabeçalho com contagem e separadores entre linhas — deixa claro onde a lista começa/termina.
- `collapsible_row`: linha inteira clicável (não só a setinha) para expandir/recolher; usado na biblioteca de jogos e “Mais opções”.
- `switch` (40×22 animado) / `switch_row(título, descrição curta, &mut bool, tooltip)`: opções booleanas; textos longos vão em tooltip.
- `SyncState` + `switch_with_sync`: enquanto uma opção aplica/sincroniza, o toggle dela mostra spinner + “sincronizando…”; os demais toggles mostram cadeado/bloqueio com tooltip. Usado no Booster (aplicar/reverter) e em Configurações (auto-detecção etc.).
- `badge`/`badge_sized`, `primary_button`, `danger_button`, `hint`, `kv`, `mono`.
- `ConfirmState` + `confirm`/`confirm_with_id`: modal de confirmação; `.typed("CONFIRMAR"/"APAGAR")` exige digitar a palavra para liberar ações críticas.
- `TaskSlot<T>`: tarefa em background com `label`, `ctx`, `progress`, `poll`, `cancel`, `running()` (`!ctx.is_done()`). `task_panel` mostra spinner/tempo/barra/etapa/Cancelar.
- `TaskSummary` + pop-up global em `ui/mod.rs`: tarefas de todas as views; arrastável, fixável (“manter na tela”), minimizar/expandir, Cancelar por tarefa; botão “Tarefas (N)” no topo.
- `Toasts` (ok/err; tocam som de conclusão via `sound::play_completion`), `LogView` (monospace, limite de linhas).
- Aplicativos: busca por nome/editor/versão, lista rolável com contagem e painel de detalhes; rótulo visível de “somente leitura” enquanto não existir fluxo de desinstalação/quarentena validado.
- Configurações: agrupar os cartões sob “Integrações”, “Atualizações”, “Aparência e sons” e “Dados locais”; exibir caminhos em fonte monoespaçada truncada com tooltip para o caminho integral. Backup omite segredos por padrão; qualquer opção de incluir DPAPI deve dizer que só pode ser decifrada pelo mesmo usuário Windows e pela mesma máquina.
- Programa de inicialização: busca sem rótulo redundante (nome acessível mantido), filtros com alvo mínimo de 32 px e um único aviso âmbar, sem hint duplicado, quando não há itens legíveis.
- Preview: a barra superior e linhas de entrada devem quebrar; largura mínima de 980 px; não usar alturas mágicas calculadas. Manter foco visível, campos escuros e texto de apoio >=12,5 px. Resultados de scans usam abas/pílulas com seleção clara, veredito em badge e ações fora dos detalhes recolhíveis.
- `selectable_labels=false` global: textos estáticos não são selecionáveis/interativos.

## Padrões de conteúdo
- Textos curtos na tela; explicação completa em **tooltips** (sem paredes de texto).
- Tooltips ricos:
  - **Booster**: descrição + “Para que serve” + “O que você perde ao desligar/desfazer” + “Recomendação” + risco + admin/reinício + reversibilidade (`booster::tweak_help`).
  - **Tron**: o que faz, variável/switch, efeito ligado/desligado, padrão, cautela, **“O que você perde”** (`tron::var_loss`), e “Original (EN)” só no final.
  - **Jogos (scan)**: o que a etapa faz e “Se desligar: você perde…” (Defender, somente detectar, VT Sim/Não, dependências, Authenticode).
- Nunca exibir texto cru em inglês como rótulo principal; opção desconhecida do Tron = “Opção do Tron (não traduzida)” + nome da variável + descrição original rotulada.
- Mensagens de erro: curtas, sem ANSI/verbose de PowerShell, com dica de admin quando aplicável.
- Falhas esperadas de limpeza (arquivo em uso/acesso negado) = “Em uso/protegidos (normal): N”; só falhas reais aparecem como “Falhas reais”.

## Aba Jogos (padrões específicos)
- Biblioteca: jogos instalados em linhas recolhidas por padrão que **expandem ao clicar em qualquer lugar da linha**; **um único grupo** “Jogos da biblioteca não instalados (N)” expansível (não listar cada não instalado solto).
- Expandido mostra detalhes/ações inline: Selecionar, Abrir pasta, Escanear de novo, Ver último relatório, restos, e “Mais opções” (remover arquivos perigosos, jogo + perigosos, desinstalar jogo).
- Resultados: resumo de veredito, cobertura e contagem visível primeiro; achados permanecem abertos e evidências detalhadas (inventário, VT, Defender, dependências, rede e arquivos) ficam em grupos recolhíveis. “Resultados das verificações” usa páginas por scan (jogo + veredito + hora); scans simultâneos (até 4) ganham páginas independentes.
- Painéis de tarefas dos scans ficam fixos acima da rolagem, com barra/etapa/tempo/Cancelar; pop-up global replica.
- Preview simulado: `docs/design-preview/index.html` (manter atualizado quando o design mudar).
- Aplicativos: não oferecer botões de remoção até o fluxo incluir revisão de candidatos, validação anti-reparse, recibos/quarentena e confirmação digitada.

## Acessibilidade/ergonomia
- Alvos de clique confortáveis; contraste alto; foco visível do egui; evitar tooltips que cubram controles; estados vazios claros; não esconder ações importantes em paredes de texto.
- Preferir `hint`/tooltip a blocos longos; `CollapsingState`/`collapsible_row` para grupos.

