# 07 — Ideias e backlog (para agentes explorarem)

> Ponto de partida; pesquise e amplie (mínimo 25–40 ideias na branch de ideias cruas). Priorize segurança, utilidade real e esforço.

## Alta prioridade / impacto
- Agendamento de manutenção (Task Scheduler + CLI `pc-sentinel.exe --task ...`) com tarefa reversível e confirmação.
- Quarentena/restauração pela UI (lista manifestos, restaurar arquivo, abrir pasta).
- Timeline/histórico visual de execuções do Tron e scans com desfecho, duração e filtros.
- (Implementado no PR #2 em andamento) Antes/depois do Booster: snapshot local + comparação honesta da saúde do sistema.
- Relatório consolidado da máquina (Markdown/JSON com Defender, discos, inicialização, Tron, scans, updates, sons/config — sem segredos).
- Validação de atualização do Tron e auto-update do PC Sentinel ponta a ponta + rollback testado.
- Testes de UI/smoke automatizados (captura/simulação) e ampliação de testes para novas funções.

## Implementado nesta rodada
- Comparação local da saúde do Booster: referência persistida, coleta posterior e relatório Markdown com diferenças observadas e aviso explícito de não causalidade.
- Estado tri-state do Defender e métricas ausentes como indisponíveis, sem converter falha de consulta em falso “desativado”.
- Busca e filtro somente leitura no gerenciador de inicialização; valores Run e fluxos de confirmação/recibo permanecem intactos.
- Expansão do backlog: múltiplos snapshots, pacote de diagnóstico com prévia, timeline local, modo somente leitura no core, publisher Authenticode e exportação redigida — detalhes e riscos no relatório v1.2.

## UX/UI
- Onboarding curto na primeira execução; dicas contextuais; atalhos de teclado (F5, Esc, Ctrl+Tab, Ctrl+F); tema claro/escuro; escala de fonte.
- (Implementado no PR #2) Busca/filtros de inicialização por nome, comando, escopo, origem e estado, com contagem e estado vazio distinto; testar labels/foco e navegação por teclado em revisão visual.
- Melhorar acessibilidade (labels de foco, contraste, navegação por teclado), estados de erro com “tentar de novo”, filtros/busca na biblioteca e no histórico de scans.
- Página de detalhes do scan com seções colapsáveis e destaque para “provável falso positivo”.
- Ajuda embutida “o que é o Tron?”, “o que é o Hydra?”, “o que o scan faz”, links oficiais.

## Código / arquitetura / performance
- Reduzir duplicação entre views (padrão de tarefa/polling/resultado), erros tipados (`thiserror`? avaliar), timeouts configuráveis, cache de status do Defender.
- Paralelizar/otimizar inventário e hashing; benchmark de scan em pastas grandes; limitar uso de CPU/IO.
- Robustez de parsing (hydra LevelDB, logs Tron v13/v14, saída Defender PowerShell 5.1/7, JSON singular/array).
- Migrações de config/schema e compatibilidade retroativa; testes de regressão.

## Segurança / privacidade
- Revisão de superfície de ataque (URLs, caminhos, reparse, corrida de arquivos, TOCTOU), testes de segurança e fuzzing leve de parsers.
- Auditoria de logs/relatórios para garantir ausência de segredos; opção de exportar relatório redigido.
- Verificação de assinatura/checksum de componentes baixados (Tron, app) e pinning de hosts oficiais.
- Proteção contra execução acidental e modo somente leitura global.

## Integrações / funcionalidades
- Suporte a novas versões Tron (fixtures v13/v14), Hydra (novos flavors/portáteis), PowerShell 7.x, Windows 11 25H2+ e tabela EOL.
- Monitoramento de rede de jogos com histórico/diff entre sessões; pastas de launchers (Steam/Epic) somente leitura.
- Gerenciador de inicialização com mais escopos e exportação; gerenciador de serviços do Windows (somente leitura + ações seguras).
- Saúde do disco com histórico SMART, temperatura e alertas; eventos críticos com filtros e exportação.
- Novas integrações somente se seguras/local-first e sem custo.

## Processo
- Toda ideia deve ter problema, impacto, esforço, risco, evidência e local de implementação. Ideias descartadas também documentadas.
