# Relatório de implementação — saúde comparativa do Booster

**Data:** 20/12/2026  
**Repositório:** `slydtaz/pc-sentinel`  
**Branch:** `feature/saude-comparativa-v1.2`  
**PR:** [#2 — Booster: comparação local de saúde do sistema](https://github.com/slydtaz/pc-sentinel/pull/2)  
**Proposta de origem:** [I01/N01 e B02/B03 no relatório de ideias cruas](https://github.com/slydtaz/pc-sentinel/blob/ideias/ideias-cruas-v1.2/docs/agents-wiki/relatorios/ideias-cruas-2026-12-20-v1.2.md)

## 1. Resumo

Foi implementada uma referência local da saúde do sistema e uma comparação posterior em Markdown na aba Booster. A função é observacional: mostra mudanças entre coletas, mas não afirma que o Booster causou essas mudanças.

A coleta permanece local e somente leitura. Nenhum tweak é aplicado ou revertido automaticamente. Não foram adicionadas dependências, rede, telemetria ou novos segredos.

## 2. Alterações de código

| Arquivo | Alteração |
|---|---|
| `src/core/health_snapshots.rs` | Novo modelo versionado de snapshot, parser, comparação Markdown, persistência da referência e criação de relatórios com nome único. |
| `src/core/mod.rs` | Registra o módulo `health_snapshots`. |
| `src/core/booster.rs` | Defender passa a ser true/false/null; erros na consulta não viram proteção desligada. Falhas de coleta de inicialização e disco também permanecem indisponíveis, não zero. |
| `src/ui/booster_view.rs` | Cartão de saúde com estados indisponíveis, registro/atualização explícita da referência e comparação em tarefas de background. |

A referência é salva em `data/reports/booster-reference.json`. Cada comparação gera um novo arquivo `booster-comparacao-*.md` no mesmo diretório. A substituição da referência acontece somente após o usuário clicar em “Registrar referência” ou “Atualizar referência”; a gravação usa arquivo temporário e renomeação.

Métricas consideradas: RAM total/livre, espaço livre/usado na unidade do sistema, número de entradas de inicialização, estado da proteção em tempo real do Defender, reinício pendente e tempo ligado. Campos ausentes são representados como indisponíveis.

## 3. UX e documentação

- Os botões de coleta e comparação usam `TaskSlot`, sem bloquear o frame da interface.
- “Comparar com agora” fica desabilitado enquanto não há referência válida.
- Uma referência corrompida ou com versão não suportada gera aviso recuperável; não é convertida em métricas zeradas.
- O relatório mostra valores anteriores, atuais e diferenças, além de nota sobre limitações de causalidade.
- README, wiki de estado, backlog e preview simulado foram atualizados. O preview identifica explicitamente dados fictícios e não é uma screenshot da aplicação compilada.

## 4. Segurança e privacidade

- Sem conexão de rede, telemetria ou upload de métricas.
- Sem incluir hostname, usuário, número de série ou caminhos pessoais no snapshot/relatório.
- Sem executar PowerShell de remediação; a coleta de saúde é somente leitura.
- Sem aplicar tweaks, alterar serviços, editar registro ou reiniciar o sistema.
- Não altera as regras de recibos, confirmações ou integração Hydra/Tron.
- Nenhuma dependência nova foi adicionada.

## 5. Validação executada

### Workflow Windows

Execução GitHub Actions **50647698927**, no commit **efd47dd2e4cdabf2e84435a213fa31f97a1690fb**, concluída com sucesso:

| Gate | Resultado |
|---|---|
| `cargo fmt --all -- --check` | Aprovado |
| `cargo check --all-targets` | Aprovado |
| `cargo clippy --all-targets` | Aprovado |
| `cargo test --lib` | **264 aprovados, 0 falhas** |
| `cargo build --release` | Aprovado |

[Ver execução completa do CI](https://github.com/slydtaz/pc-sentinel/actions/runs/50647698927).

Durante TDD, uma primeira execução encontrou uma asserção case-sensitive no teste do schema: a mensagem começava com “Versão” maiúscula, enquanto o teste procurava “versão”. A asserção foi corrigida e a suíte seguinte passou integralmente.

O workflow agora executa `cargo check --all-targets` como gate separado, além de fmt, clippy, testes e build release. Todos passaram na execução acima.

### Limitações que permanecem

- O ambiente de trabalho não possui toolchain Rust local; a validação foi feita pelo runner Windows do GitHub Actions.
- A execução de CI não substitui um teste manual da aplicação instalada em Windows.
- Ainda falta validação visual humana em 1200×800 e maximizado, com screenshot/runtime real; o preview atualizado é apenas uma simulação estática.
- Não foi criado teste automatizado de interação egui para os novos botões. O contrato de domínio, parsing, estados ausentes, deltas e persistência está coberto pelos testes unitários.
- A execução validada usou a toolchain stable atual do runner, não uma matriz específica com Rust 1.80/MSRV. Não afirmar que MSRV 1.80 foi testado por este CI.

## 6. Arquivos de documentação atualizados

- `README.md`
- `docs/agents-wiki/06-estado-relatorios.md`
- `docs/agents-wiki/07-ideias-backlog.md`
- `docs/design-preview/index.html`
- `docs/superpowers/plans/2026-12-20-saude-comparativa.md`

## 7. Estado de entrega

PR #2 está aberta em rascunho para revisão humana. Não foi feito merge, não houve alteração direta em `main` e nenhuma release foi publicada.


## 8. Extensão de UX no gerenciador de inicialização

Além da comparação de saúde, esta revisão implementa a fatia de baixo risco I13/I14 do backlog: busca por nome, comando, escopo e origem; filtro de habilitados/desabilitados; contagens; e estado vazio explícito quando não há correspondências. A lógica de filtragem é pura e tem teste unitário para cada campo, estado e consulta com espaços.

A tela só filtra os itens apresentados. As ações de habilitar/desabilitar continuam nos controles existentes, preservando o comportamento de confirmação e recibo. O valor `Run` não é apagado; itens de máquina continuam exigindo admin e a palavra `CONFIRMAR`. O mock visual em `docs/design-preview/index.html` foi alinhado para mostrar os novos controles.

O relatório de ideias foi ampliado com oito melhorias e oito funcionalidades futuras (I13–I20, N19–N26). Itens ainda não implementados estão identificados como backlog, com esforço, risco e evidência, e não são apresentados como parte do PR.

### CI para a revisão atual

O workflow Windows do commit `8d20ac775662fe356785baf034a1ee9d8f312393` é o run [50649309965](https://github.com/slydtaz/pc-sentinel/actions/runs/50649309965), concluído com sucesso. `cargo fmt --all -- --check`, `cargo check --all-targets`, `cargo clippy --all-targets`, testes unitários e `cargo build --release` passaram. Este run validou a busca/filtros e as alterações de código até esse SHA. A atualização documental corrente deste relatório não altera código Rust.
