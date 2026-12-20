# PC Sentinel v1.1 — correções e revisões do revisor final (20/12/2026)

> Worktree: `C:\Users\MARY\PC-Sentinel-preview` (branch `preview/melhorias-1.1`).
> **Nada commitado, nada pushado, nada instalado.** O repo principal
> (`C:\Users\MARY\PC-Sentinel`) e o app instalado seguem intocados.

## 1. Bugs originais (1–9) — concluídos

| # | Correção | Arquivos |
|---|---|---|
| 1 | **Painel de proteção não bloqueia mais o frame.** `update()` nunca roda PowerShell: a coleta (Defender + "Tron rodando" + último scan) vai para uma `TaskSlot` em background, com cooldown de 60 s, placeholder "Proteção: verificando…" na 1ª carga e revalidação quando a Central de Atualizações termina (antes ficava "não verificado" por 60 s). | `src/core/protection.rs`, `src/ui/mod.rs` |
| 2 | **Versão do app dinâmica**: `APP_VERSION = env!("CARGO_PKG_VERSION")` (era `"1.0.0"` hardcoded — a Central mostrava e offered versão errada). | `src/core/paths.rs` |
| 3 | **Detecção de caminhos na abertura**: `SettingsView::preload()` roda em background no `App::new`; refaz ao salvar caminho, escolher no seletor, alternar toggles e em "Verificar agora"; spinner "Verificando…" e resultado por item. | `src/ui/settings_view.rs`, `src/ui/mod.rs` |
| 4 | **Campos manuais respeitam o toggle**: com "Detecção automática" LIGADO o campo/botões do Tron e do Hydra portátil ficam desabilitados (tooltip "Desligue a detecção automática para informar um caminho manual") e o rótulo perdeu o "se vazio"; com OFF eles são habilitados e o status mostra "Não encontrado — informe o caminho manualmente". | `src/ui/settings_view.rs` |
| 5 | **Linha da biblioteca clicável inteira**: novo `widgets::collapsible_row` (setinha + linha toda clicável, cursor de mão e barra de acento no hover). | `src/ui/widgets.rs`, `src/ui/games_view.rs` |
| 6 | **Tabela da Central de Atualizações cabe em 1200 px**: larguras fixas por coluna, truncagem com `Label::truncate()` e tooltip do valor completo, selo de status em largura fixa e coluna "Link" ("abrir") visível — sem scroll horizontal. | `src/ui/updates_view.rs`, `src/ui/widgets.rs` |
| 7 | **Pop-up de tarefas**: "Minimizar/Expandir" sempre habilitado (antes só funcionava sem tarefas), altura calculada pelo número de tarefas (sem corte da lista) e abertura automática quando começa uma tarefa nova (sem cobrir a tela na abertura do app). | `src/ui/mod.rs` |
| 8 | **Booster mais rápido**: a detecção UWP passou de 5 chamadas ao PowerShell (~25 s) para **uma** consulta em lote (`UwpIndex`), reutilizada no ciclo de verificação. | `src/core/booster.rs`, `src/ui/booster_view.rs` |
| 9 | **Estágios do Tron em pt-BR**: `stage_0_prep` → "Preparação", `stage_1_tempclean` → "Limpeza de temporários", `stage_2_de-bloat` → "Debloat", `stage_3_disinfect` → "Desinfecção", `stage_4_repair` → "Reparo", `stage_5_patch` → "Patches", `stage_6_optimize` → "Otimização", `stage_7_wrap-up` → "Finalização", `stage_9_manual_tools` → "Ferramentas manuais" (nome cru no tooltip; estágio desconhecido mostra o texto cru). | `src/core/tron.rs`, `src/ui/tron_view.rs` |

## 2. Novos pedidos do usuário — concluídos

| Pedido | O que foi feito | Arquivos |
|---|---|---|
| Biblioteca agrupada + caixas de lista | "Jogos instalados" em caixa própria (linha expansível por jogo) e **um** grupo expansível "Jogos da biblioteca não instalados (N)" (recolhido por padrão, com rolagem). Novo helper `widgets::list_box` / `list_box_scrolled` / `list_separator` (fundo, borda, cabeçalho com contagem, divisor e separadores). | `src/ui/games_view.rs`, `src/ui/widgets.rs` |
| Janela maximizada e à frente | `ViewportBuilder::with_maximized(true)` + `with_active(true)` e thread curta que espera a janela do PID e aplica `ShowWindow(SW_MAXIMIZE)` + `SetForegroundWindow`/`BringWindowToTop` (via `windows-sys`, sem crate novo). | `src/lib.rs`, `src/core/focus.rs` (novo) |
| VirusTotal Sim/Não explícito | Switch "Verificar arquivos no VirusTotal (Sim/Não)" e linha explícita no modal ("VirusTotal: SIM (consulta hashes, consome cota)" / "VirusTotal: NÃO (etapa desativada)"). O veredito **não** pede mais "configure a chave do VirusTotal" quando o usuário desligou o VT (novo campo `vt_enabled` no relatório + parâmetro no `compute_verdict`). | `src/ui/games_view.rs`, `src/core/scanners.rs` |
| Resultado em páginas + limpar anterior | Ao iniciar um scan o resultado exibido é **limpo** (o antigo não aparece como se fosse do scan atual) e cada verificação concluída vira uma **página/aba** em "Resultados das verificações" (máx. 12, dedup por id, seleção por clique, "Limpar resultado" fecha a página ativa). Relatórios do histórico abrem/selecionam a página sem duplicar; aceitar FP recalcula o veredito da página. | `src/core/scan_pages.rs` (novo), `src/ui/games_view.rs` |
| Baixar o Tron da internet | **Core completo e testado**: parse do índice oficial (`bmrf.org/repos/tron/`), parse do `sha256sums.txt` (hashdeep), URL oficial validada (só HTTPS no host oficial), download em streaming com SHA-256 calculado durante a escrita + tamanho conferido + cancelamento, extração com `7z.exe x` (o `.exe` **nunca** é executado), instalação em pasta gerenciada (`data\tron`) guardando a versão anterior (`tron.old`). **UI na aba Tron**: "Verificar versão oficial" + "Instalar/Atualizar Tron vX.Y.Z" com modal, progresso real e Cancelar. | `src/core/tron_update.rs` (novo), `src/ui/tron_view.rs` |
| `tron::discover` correto | Detecção automática DESLIGADA só respeita o caminho manual (antes vazava a busca automática); LIGADA, um caminho manual inválido não impede a busca automática; a instalação **gerenciada** (`tron_managed_path`) tem prioridade. | `src/core/tron.rs` |

## 3. Pendências (não concluídas)

1. **Central de Atualizações — integração dos componentes atualizáveis**: o botão
   "Baixar e atualizar" no item *TronScript*, o botão "Atualizar assinaturas" no item
   *Defender* e a seção "componentes que o app pode atualizar" (Tron + Defender +
   PC Sentinel; **Hydra fora**, só informativo) **não foram implementados** — a edição
   foi desfeita para não deixar o arquivo pela metade. O núcleo (`core/tron_update.rs`)
   e a UI da aba Tron já prontos; falta só expor na Central.
2. **Suíte de testes não reexecutada** após as últimas edições de UI (aba Tron +
   `tron::discover`): o último resultado completo verde foi **260 testes**; depois
   disso rodaram `cargo check --all-targets` (limpo, sem warning) e
   `cargo build --release` (OK). Convém reexecutar `cargo test --lib` e `clippy`.
3. **Não houve validação visual** das mudanças de UI (maximizar/primeiro plano,
   linhas expansíveis, abas de resultado, tabela da Central, pop-up de tarefas).
4. **Tron baixado de verdade**: o fluxo foi validado só por unidade (parse/URL/hashdeep/
   staging/backup). O download real dos ~431 MB e a extração com o 7-Zip **não** foram
   executados pelo app (o 7-Zip foi encontrado em `C:\Program Files\7-Zip\7z.exe`).
5. `clips` do item "Mais opções" e demais listas soltas das outras abas não receberam
   `list_box` (apenas a aba Jogos e a lista de não instalados).

## 4. Comandos executados (nesta rodada)

| Comando | Resultado |
|---|---|
| `cargo fmt --all` | OK (formatou o que foi tocado) |
| `cargo check --all-targets` | **OK — 0 erros, 0 warnings** |
| `cargo build --release` | **OK** — `target\release\pc-sentinel.exe` (11.826.176 bytes, 20/12 11:55) |
| `cargo test --lib` | 260 testes verdes (rodada anterior às últimas edições de UI; **não** reexecutado depois) |

**Nada foi commitado, pushado, instalado ou publicado.** O worktree ficou com as
mudanças no índice de trabalho, pronto para revisão do controlador.
