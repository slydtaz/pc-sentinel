# Saúde comparativa do Booster Implementation Plan

> **For agentic workers:** execute as tarefas na ordem, mantendo testes antes do código e usando os passos de verificação abaixo.

**Goal:** permitir salvar uma referência local da saúde do sistema antes de alterações e gerar um relatório Markdown comparando uma coleta posterior, sem atribuir causalidade aos tweaks.

**Architecture:** um módulo puro de domínio converte o JSON já produzido pelo Booster em um snapshot tipado, persiste a referência em data/reports e renderiza diferenças entre duas coletas. A UI do Booster oferece dois botões que executam a coleta e gravação em TaskSlot, sem I/O demorado no frame.

**Tech Stack:** Rust 2021, serde/serde_json, chrono, eframe/egui 0.31.1; sem novas crates.

**Spec:** docs/agents-wiki/relatorios/ideias-cruas-2026-12-20-v1.2.md, ideias I01/N01 e bugs B02/B03.

## Global Constraints

- Manter Rust MSRV 1.80 e eframe/egui 0.31.1.
- Não adicionar dependências.
- Não transmitir métricas, logs ou caminhos para a rede.
- Não incluir nome de usuário, hostname, números de série ou caminhos do sistema nos relatórios.
- Não inferir proteção desligada quando a consulta ao Defender falha.
- Captura e comparação são somente leitura; nenhum tweak é aplicado automaticamente.
- Armazenar apenas uma referência local em data/reports e nunca sobrescrever silenciosamente: o botão deve indicar claramente que atualiza/substitui a referência.
- Não mudar a main nem publicar release.

## Review Focus

- JSON de saúde retorna error: a captura deve falhar de modo explícito, sem criar snapshot vazio.
- Campo numérico/booleano está ausente: mostrar “Não disponível”, nunca 0 ou false inventados.
- Get-MpComputerStatus falha/Defender não está instalado: status unknown/null, não “desativado”.
- Arquivo de referência está corrompido ou tem schema desconhecido: informar erro legível e não sobrescrever no carregamento.
- Diretório de relatórios não pode ser criado/escrito: preservar o erro e não apresentar sucesso.

---

### Task 1: Contrato e testes do snapshot

**Files:**
- Create: src/core/health_snapshots.rs
- Modify: src/core/mod.rs
- Test: testes unitários inline em src/core/health_snapshots.rs

**Interfaces:**
- HealthSnapshot: schema_version, captured_at e métricas opcionais recolhidas por booster::health.
- from_health_json(value, captured_at) -> Result<HealthSnapshot, String>.
- compare_markdown(before, after) -> String.
- save_reference(path, snapshot) -> Result<(), String>.
- load_reference(path) -> Result<HealthSnapshot, String>.

- [x] Escrever primeiro testes para: erro de coleta é recusado; métrica ausente permanece None; comparação inclui deltas quando valores existem; comparação indica “Não disponível” quando falta uma das amostras; save/load preserva os dados; JSON inválido/schema desconhecido retorna erro.
- [x] Validar os casos no cargo test --lib (os quatro testes de health_snapshots passaram na suíte completa).
- [x] Implementar o tipo e as funções públicas com serde_json, sem dependência nova.
- [x] Repetir a suíte de testes e confirmar aprovação.

### Task 2: Defender desconhecido e métricas opcionais

**Files:**
- Modify: src/core/booster.rs
- Modify: src/ui/booster_view.rs
- Test: teste de parsing e teste de renderização/formatadores de estado quando possível

**Interfaces:**
- A saída de booster::health deve serializar defender_on como true, false ou null.
- HealthSnapshot preserva campos opcionais; ausência de dado é apresentada como “Não disponível”.

- [x] Ajustar a coleta do Defender para retornar null em erro, sem confundir exceção com false.
- [x] Atualizar health_card para exibir métrica desconhecida como indisponível.
- [x] Fazer a coleta de startup e disco preservar indisponibilidade em vez de inventar 0.
- [x] Cobrir parsing e comparação do estado desconhecido nos testes de health_snapshots.
- [ ] Teste automatizado isolado da UI/PowerShell; permanece validação manual recomendada.

### Task 3: Fluxo de captura e comparação na aba Booster

**Files:**
- Modify: src/ui/booster_view.rs
- Reuse: src/core/tasks.rs, src/ui/widgets.rs, src/core/paths.rs

**Interfaces:**
- “Registrar referência” / “Atualizar referência” captura a saúde atual e salva data/reports/booster-reference.json.
- “Comparar com agora” exige uma referência salva, captura novos dados e salva um Markdown novo em data/reports.
- Ações rodam em TaskSlot; não bloqueiam o frame.
- A comparação exibe variações numéricas e mudanças booleanas sem declarar que o Booster causou a mudança.

- [x] Cobrir funções puras de comparação e renderização dos valores.
- [x] Acrescentar estado de referência/último relatório à BoosterView e carregar referência existente.
- [x] Acrescentar intenções de UI e resultados de tarefa para captura/comparação.
- [x] Mostrar horário da referência, botões com estado desabilitado correto e nome do último relatório.
- [x] Tratar referência inválida como erro recuperável, não como referência zerada.

### Task 4: Documentação e preview

**Files:**
- Modify: README.md
- Modify: docs/agents-wiki/06-estado-relatorios.md
- Modify: docs/agents-wiki/07-ideias-backlog.md
- Modify: docs/design-preview/index.html
- Create: docs/agents-wiki/relatorios/implementacao-saude-comparativa-2026-12-20.md

- [x] Documentar comportamento, local de armazenamento, campos coletados e limitação causal.
- [x] Documentar explicitamente que não há rede nem telemetria na captura/comparação.
- [x] Atualizar preview simulado e rotulá-lo como estático/dados fictícios.
- [x] Registrar implementação e resultados da validação no relatório.

### Task 5: Verificação final

- [x] cargo fmt --all -- --check — aprovado no run 50647144418.
- [ ] cargo check --all-targets — adicionado ao workflow neste commit; aguardando execução.
- [x] cargo clippy --all-targets — aprovado no run 50647144418.
- [x] cargo test --lib — 264 passaram, 0 falharam no run 50647144418.
- [x] cargo build --release — aprovado no run 50647144418.
- [x] Verificar a execução do workflow Windows e registrar gates exatos.
- [x] Revisar invariantes: sem secret/caminho pessoal, sem rede, sem ação destrutiva, sem alteração da main; PR aberta sem merge.
- [ ] Revisão visual manual do app Windows real; preview é simulado e não substitui screenshot/runtime real.
