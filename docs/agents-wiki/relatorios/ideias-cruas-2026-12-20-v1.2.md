# Ideias cruas para PC Sentinel v1.2

**Data da pesquisa:** 20/12/2026  
**Base examinada:** main em 38f29047750c86e0df8f2b8640f57287f3e1558f  
**Branch:** ideias/ideias-cruas-v1.2  
**Escopo:** pesquisa, diagnóstico e propostas. Este branch não altera código de produção.

## 1. Resumo executivo

A v1.1 já tem cobertura funcional ampla: Tron, Defender, reparo Windows, Booster reversível, startup, Hydra, varredura de jogos, relatórios, quarentena própria, atualizações e proteção agregada. Repetir essas capacidades como “novas ideias” seria inflar o backlog. As propostas abaixo procuram lacunas adjacentes, problemas observáveis no código/CI e evoluções que ainda não estão no produto.

**Achado de CI que merece prioridade imediata:** o run mais recente da main (run 50645153226, commit 38f2904) falhou no primeiro gate, cargo fmt --all -- --check. O log identifica diferenças de rustfmt em src/core/scanners.rs, src/ui/settings_view.rs, src/ui/tron_view.rs, src/ui/updates_view.rs e src/ui/windows_view.rs. Clippy, testes e build foram ignorados após a falha de formatação. Isto não prova uma falha de compilação, mas significa que o commit atual não tem validação verde no pipeline.

**Lacuna de precisão confirmada no Booster:** em src/core/booster.rs, health() inicializa a proteção do Defender como false e engole a exceção de Get-MpComputerStatus. Uma consulta indisponível pode, portanto, ser apresentada como proteção desligada. Em src/ui/booster_view.rs, health_card() também usa valores padrão zero para alguns campos ausentes. A interface deve distinguir “desativado”, “não disponível” e “erro de leitura”, em vez de transformar ausência de dado em um estado real.

## 2. Correções e bugs / qualidade de entrega

Legenda: impacto e risco são estimativas qualitativas para priorização; esforço P/M/G é uma estimativa de engenharia, não um prazo.

| ID | Proposta e problema | Público / impacto | Esforço / risco | Evidência e localização |
|---|---|---|---|---|
| B01 | Corrigir as diferenças de rustfmt que quebram o primeiro gate do CI. | Todos; bloqueia a validação dos demais gates. | P / baixo | Run 50645153226; log do job 156274160882; src/core/scanners.rs, src/ui/settings_view.rs, src/ui/tron_view.rs, src/ui/updates_view.rs, src/ui/windows_view.rs. |
| B02 | Tornar o status do Defender tri-state: ativo, inativo ou desconhecido/indisponível. | Usuário que consulta a saúde; evita falso alerta de proteção desligada. | P / médio | src/core/booster.rs, função health(): $def = $false e catch {} em torno de Get-MpComputerStatus. |
| B03 | Não converter métrica ausente em zero no cartão de saúde; exibir “Não disponível” e motivo. | Todos; reduz conclusões incorretas de RAM, disco e inicialização. | P / baixo | src/ui/booster_view.rs, health_card(), leituras unwrap_or(0). |
| B04 | Reexecutar o gate completo depois das últimas mudanças de UI e guardar resultados por SHA. | Maintainers; evita declarar qualidade com base em testes de commits anteriores. | P / baixo | docs/agents-wiki/relatorios/2026-12-20-beta-v1.1.0.md; o próprio relatório registra clippy/testes pendentes após mudanças posteriores. |
| B05 | Fazer verificação visual manual de 1200×800 e janela maximizada, incluindo estados vazios, carregamento e diálogos. | Usuários em monitores menores; evita clipping e sobreposição. | M / baixo | docs/agents-wiki/02-design-ui.md define alvo de layout; docs/preview/2026-12-20-correcoes-revisor.md registra validação visual pendente. |
| B06 | Harmonizar o README sobre downloads: a descrição de limitações diz que nenhum componente é baixado, mas o fluxo de atualização do Tron baixa o pacote oficial para extração gerenciada. Distinguir “download verificado do Tron” de “instalar/atualizar Hydra”. | Usuários e mantenedores; evita documentação contraditória. | P / baixo | README.md em “Limitações conhecidas”; src/ui/updates_view.rs, src/core/tron_update.rs; regra de segurança correspondente em docs/agents-wiki/03-seguranca-regras.md. |

## 3. Melhorias de produto e UX

| ID | Proposta e problema | Público / impacto | Esforço / risco | Evidência e localização |
|---|---|---|---|---|
| I01 | Adicionar captura de referência da saúde do sistema e comparação “antes/depois” do Booster, sem afirmar causalidade. | Quem aplica tweaks; evidencia variações de RAM, espaço livre, inicialização e estado de proteção. | M / baixo | booster::health() já recolhe parte das métricas; BoosterView já tem o cartão “Saúde do sistema”; backlog docs/agents-wiki/07-ideias-backlog.md. |
| I02 | Adicionar busca e filtros no gerenciador de inicialização (nome, escopo, ativo/desativado, comando), mantendo o modo de leitura explícito. | Usuários com muitos itens; acelera encontrar entradas relevantes. | M / baixo | src/core/startup.rs e card “Programas de inicialização” em src/ui/booster_view.rs. |
| I03 | Adicionar “Como foi calculado?” nos estados da proteção agregada: origem, última atualização e limitação do detector. | Usuários menos técnicos; melhora confiança sem esconder incerteza. | M / baixo | src/core/protection.rs e shell em src/ui/mod.rs; a barra agrega vários subsistemas. |
| I04 | Definir atalhos de teclado para mudar de aba, atualizar a aba atual, abrir ajuda e fechar diálogos; não interceptar atalhos quando um campo de texto está em foco. | Usuários avançados e navegação sem mouse; ganho de velocidade e acessibilidade. | M / médio | src/ui/mod.rs, src/ui/widgets.rs; egui possui APIs de input/shortcuts, mas devem ser usadas com foco em edição respeitado. |
| I05 | Fazer auditoria AccessKit de todos os controles customizados e dar nomes acessíveis a botões somente com ícone. | Usuários de leitor de tela e teclado; melhora acesso às ações críticas. | M / baixo | src/ui/widgets.rs; referência oficial egui AccessKit: https://github.com/emilk/egui/blob/0.31.1/docs/accessibility.md |
| I06 | Criar testes de interação para os componentes mais sensíveis (switch, confirmação digitada, linhas expansíveis, cancelamento). | Maintainers; detecta regressões de UX antes do release. | M / médio | src/ui/widgets.rs; egui_kittest documenta Harness, interação e checagem de nome acessível: https://github.com/emilk/egui/blob/0.31.1/crates/egui_kittest/README.md |
| I07 | Introduzir escala de interface (compacta, padrão, confortável) e tamanho de fonte, sem alterar a densidade padrão. | Usuários com resoluções/DPI diferentes; melhora legibilidade e aproveitamento de espaço. | M / médio | src/ui/widgets.rs, src/ui/mod.rs; design define janela mínima e componentes densos. |
| I08 | Adicionar filtro por período, tipo e resultado aos históricos já existentes, sem duplicar armazenamento. | Usuários que investigam problemas; reduz tempo para encontrar uma execução. | M / baixo | Histórico Tron em src/core/tron.rs; scans em src/core/scan_pages.rs e scans.db; relatórios em src/core/scanners.rs. |
| I09 | Padronizar textos de estado vazio/erro: diferença entre zero resultados, fonte indisponível, falta de permissão e falha real. | Todos; evita interpretar erro como ausência de ameaças ou de itens. | M / baixo | Views de src/ui/; exemplos concretos no cartão de saúde e nas ferramentas Windows. |
| I10 | Mostrar horário e idade dos dados em cada bloco de status, com ação “Atualizar agora” por origem. | Usuários que deixam a janela aberta; diminui decisões usando dados obsoletos. | M / baixo | src/ui/mod.rs, src/ui/booster_view.rs, src/ui/updates_view.rs; refreshs possuem cooldowns. |
| I11 | Adicionar onboarding curto e ignorável que explique primeiro scan, pré-voo do Tron, recibos, confirmação e opt-in do VirusTotal. | Usuários novos; reduz erro de operação e dúvidas sobre privacidade. | M / médio | src/ui/mod.rs, src/ui/widgets.rs, README.md; a aplicação tem múltiplas ações com riscos diferentes. |
| I12 | Criar uma página “Diagnóstico” somente leitura que reúna as fontes, permissões e capacidades detectadas, sem misturar isso com remediação. | Suporte e usuários que querem entender por que algo não funciona. | M / baixo | src/core/protection.rs, src/core/windows_tools.rs, src/ui/mod.rs; reaproveitar resultados sem rodar consultas duplicadas. |

## 4. Funcionalidades novas de verdade

| ID | Proposta e problema | Público / impacto | Esforço / risco | Evidência e localização |
|---|---|---|---|---|
| N01 | Histórico de saúde do sistema com snapshots locais e comparação entre duas datas, incluindo exportação Markdown. | Usuários que acompanham o efeito de mudanças; transforma métricas instantâneas em evidência longitudinal. | M / baixo | booster::health() e paths::reports_dir() já existem; referência externa deve ser claramente rotulada como observação, não benchmark causal. |
| N02 | Pacote de diagnóstico exportável com versão do app, versão do Windows, estado das integrações e erros selecionados, com prévia e redação de segredos/caminhos. | Suporte e contribuidores; facilita reproduzir bugs sem pedir logs soltos. | G / alto | src/core/log.rs já redige alguns padrões, mas não substitui revisão de privacidade; Malwarebytes e ESET oferecem histórico/export de relatórios. |
| N03 | Agendador local de manutenção usando Task Scheduler, com tarefas permitidas, desativado por padrão, opção de pausar/remover e recibo da tarefa. | Usuários que fazem manutenção recorrente; reduz esquecimento. | G / alto | Register-ScheduledTask registra ações, mas a documentação avisa que o cmdlet não valida compatibilidade do executável. Exige allowlist rígida e revisão de privilégios: https://learn.microsoft.com/powershell/module/scheduledtasks/register-scheduledtask |
| N04 | Leitor de histórico do Microsoft Defender, com filtro por gravidade, estado de remediação e link para abrir a página oficial. | Usuários que investigam alertas; centraliza eventos sem substituir o Defender. | M / médio | Windows Security mantém Protection History, mostra estados diferentes e retém o histórico por duas semanas: https://support.microsoft.com/en-us/windows/security/windows-security/protection-history-in-the-windows-security-app |
| N05 | Visualizador de quarentena do Defender com restaurar/remover por item, revisão do item e confirmação explícita; nenhuma restauração automática. | Usuários com falsos positivos; simplifica a recuperação segura. | G / alto | Defender oferece restore/removal de item em quarentena; restauração pode reintroduzir ameaça: https://learn.microsoft.com/defender-endpoint/restore-quarantined-files-microsoft-defender-antivirus |
| N06 | Histórico SMART/Storage Reliability por disco, com tendência de temperatura, erros, desgaste e horas ligadas, quando o provedor suportar. | Usuários que querem detectar degradação antes de falha. | G / médio | Windows documenta Get-PhysicalDisk e Get-StorageReliabilityCounter; o provider pode não expor todos os campos: https://learn.microsoft.com/powershell/module/storage/get-storagereliabilitycounter |
| N07 | Verificação de assinatura Authenticode e publisher de programas de inicialização, com hash e caminho canônico, sem bloquear/remover automaticamente. | Usuários que investigam software desconhecido; acrescenta contexto verificável ao startup manager. | G / médio | src/core/startup.rs já lista entradas e comandos; windows-sys/PowerShell podem fornecer assinatura, mas caminhos devem ser tratados contra reparse points e TOCTOU. |
| N08 | Timeline de eventos críticos e reinicializações inesperadas, relacionando evento, origem, horário e relatório exportável. | Usuários com travamentos/BSOD; melhora diagnóstico após reinício. | G / médio | Get-WinEvent já é usado para eventos críticos; src/core/windows_tools.rs; não prometer causa raiz apenas por correlação temporal. |
| N09 | Backup e restauração seletiva de configuração (perfis Tron, preferências e listas), com opção de excluir segredos e sem exportar DPAPI cifrado como se fosse portátil. | Usuários que reinstalam o PC ou migram perfil. | M / médio | src/core/config.rs, src/core/paths.rs; chaves VirusTotal dependem do usuário Windows/DPAPI. |
| N10 | Inventário de pontos de restauração: listar data, descrição e estado, sem apagar nem restaurar automaticamente. | Usuários preparando reparos; dá visibilidade antes de ações arriscadas. | M / alto | Integração de ponto de restauração já existe via Windows PowerShell 5.1; src/core/windows_tools.rs. |
| N11 | Diagnóstico de rede estruturado: gateway, DNS, adaptadores, resolução e conectividade por etapas, com resultados separados por causa provável. | Usuários com problemas de rede; troca “tente resetar tudo” por diagnóstico. | M / médio | src/core/windows_tools.rs já contém adaptadores, DNS e flush; testes de conectividade precisam timeout e não enviar dados do usuário. |
| N12 | Relatório de capacidade de disco com evolução de espaço livre e alertas locais configuráveis. | Usuários com SSD pequeno; evita surpresas de falta de espaço. | M / baixo | booster::health() já lê espaço da unidade do sistema; persistência local em data/reports. |
| N13 | Verificação de proveniência do próprio release (assinatura Authenticode e/ou atestação de build), além de SHA-256. | Usuários que baixam autoatualizações; reduz dependência de checksum publicado junto ao mesmo release. | G / alto | src/core/selfupdate.rs; SHA-256 comprova integridade relativa ao checksum, não identidade do publicador. GitHub documenta proveniência/controle de workflows e ações imutáveis: https://docs.github.com/en/actions/reference/security/secure-use |
| N14 | Modo CLI documentado para diagnóstico somente leitura e saída JSON estável, sem ações destrutivas ou bypass de confirmação. | Usuários avançados e automação pessoal; abre integração com scripts locais. | G / médio | src/main.rs hoje apenas chama pc_sentinel::run(); src/core/proc.rs já centraliza PowerShell com timeout. |
| N15 | Perfil de manutenção “somente leitura” que bloqueia todos os botões de remediação enquanto o usuário audita a máquina. | Técnicos que querem diagnosticar antes de alterar; reduz cliques acidentais. | M / alto | Ações estão distribuídas por src/ui/ e src/core/; o bloqueio precisa ser imposto no core, não só escondido na UI. |
| N16 | Catálogo de serviços do Windows com descrição, dependências e estado, inicialmente apenas leitura. | Usuários avançados; explica consumo e dependências antes de qualquer tweak. | G / alto | Booster já altera alguns serviços; ampliar para catálogo requer fonte confiável e política conservadora, não recomendações genéricas de “desativar”. |
| N17 | Comparador de versões e componentes instalados (Rust, PowerShell, Defender, Windows, Tron/Hydra) com compatibilidade por faixa conhecida. | Usuários que combinam versões distintas; detecta incompatibilidades reais em vez de apenas informar versão. | G / médio | src/core/updates.rs, src/core/hydra.rs, src/core/tron.rs; matrizes devem vir de fontes oficiais e expirar com data. |
| N18 | Relatório de manutenção com hash encadeado ou assinatura local opcional para comprovar que o arquivo exportado não foi alterado depois de gerado. | Técnicos e suporte; melhora integridade do diagnóstico exportado. | G / médio | src/core/log.rs, src/core/paths.rs, sha2 já consta no Cargo.toml; não é assinatura de identidade sem chave confiável. |

## 5. As dez propostas de maior valor

1. **B01 – Corrigir rustfmt e recuperar o pipeline.** É a primeira prioridade porque o CI atual para antes de validar o restante.
2. **B02 – Defender tri-state.** Uma falha de consulta não pode virar “proteção desligada”.
3. **I01/N01 – Referência e comparação de saúde.** Alto valor, baixo risco e reaproveita a coleta já existente.
4. **B03 – Métricas ausentes como indisponíveis.** Evita que zero seja interpretado como medição real.
5. **N02 – Pacote de diagnóstico com redação e prévia.** Útil para suporte, mas exige auditoria de privacidade forte.
6. **N03 – Agendamento local de manutenção.** Conveniente, porém exige limites e remoção segura das tarefas.
7. **N04/N05 – Histórico e quarentena do Defender.** Melhora o fluxo sem criar um antivírus paralelo.
8. **N06 – Tendência SMART.** Complementa o estado pontual de disco com evolução temporal.
9. **I05/I06 – Acessibilidade e testes de UI.** Diminui regressão de teclado/leitor de tela.
10. **N13 – Proveniência do auto-update.** Aumenta a defesa da cadeia de atualização além do hash.

## 6. O que já existe e não deve ser reimplementado

- Scans de jogos paralelos, progresso, cancelamento, histórico SQLite, relatórios JSON/Markdown e quarentena reversível: já descritos em src/core/scanners.rs, src/core/scan_pages.rs, src/ui/games_view.rs e README.
- Tarefas globais com progresso, log, cancelamento e som de conclusão: src/core/tasks.rs, src/ui/widgets.rs e shell.
- Booster com recibos/reversão e gerenciador de inicialização: src/core/booster.rs, src/core/safety.rs, src/core/startup.rs, src/ui/booster_view.rs.
- SMART pontual, eventos críticos recentes, DNS, adaptadores, Defender e reparo Windows: src/core/windows_tools.rs e src/ui/windows_view.rs.
- Estado de atualizações para Windows, Rust, PowerShell, Defender, Tron, Hydra e PC Sentinel: src/core/updates.rs e src/ui/updates_view.rs.
- A proposta N06 é histórico/tendência SMART, não uma segunda leitura pontual.
- A proposta N04/N05 é histórico/quarentena nativos do Defender, não a quarentena de arquivos dos scans de jogos que já existe.

## 7. Ideias descartadas ou explicitamente não recomendadas

| Ideia | Motivo para descartar |
|---|---|
| “Antivírus próprio” que substitui Microsoft Defender | Escopo inviável, risco de falsa segurança e manutenção de assinaturas/engine fora do objetivo do projeto. |
| Restaurar/permitir automaticamente qualquer falso positivo do Defender ou VirusTotal | Pode devolver malware ao sistema; exige decisão informada por item. |
| Tratar 1–2 detecções isoladas no VirusTotal como ameaça confirmada | Contraria a regra atual de confiança e aumenta falsos positivos. |
| Enviar automaticamente todos os arquivos para VirusTotal | Viola local-first, privacidade e o opt-in explícito; não deve ser padrão. |
| “Game booster” que mata processos/serviços indiscriminadamente | Pode perder dados, quebrar software e não prova ganho de FPS. |
| Escrever no LevelDB do Hydra ou limpar sem quarentena | Quebra uma invariante de segurança e pode corromper biblioteca. |
| Download/autoatualização de Hydra pelo PC Sentinel | Fora do escopo seguro e explicitamente proibido no projeto. |
| Executar o instalador/EXE baixado do Tron automaticamente | A regra atual exige download verificado e extração gerenciada, nunca executar o arquivo baixado. |
| Desativar Defender/UAC/Windows Update para “otimizar” | Reduz a segurança do usuário e é incompatível com o produto. |
| Fazer “limpeza de RAM” e prometer FPS | Benefício geralmente não demonstrado; adicionar botão sem evidência piora a confiança. |
| Telemetria ou upload automático de relatórios | Contraria local-first e introduz risco de privacidade sem necessidade demonstrada. |
| Otimizar todos os serviços por uma lista fixa da internet | Configuração depende da edição, drivers e uso; risco elevado de regressões. |

## 8. Referências pesquisadas

### Código e decisões atuais do projeto
- [README](https://github.com/slydtaz/pc-sentinel/blob/main/README.md)
- [Wiki de arquitetura](https://github.com/slydtaz/pc-sentinel/blob/main/docs/agents-wiki/01-arquitetura-codigo.md)
- [Wiki de design](https://github.com/slydtaz/pc-sentinel/blob/main/docs/agents-wiki/02-design-ui.md)
- [Regras de segurança](https://github.com/slydtaz/pc-sentinel/blob/main/docs/agents-wiki/03-seguranca-regras.md)
- [Backlog existente](https://github.com/slydtaz/pc-sentinel/blob/main/docs/agents-wiki/07-ideias-backlog.md)
- [Preview de correções/revisor](https://github.com/slydtaz/pc-sentinel/blob/main/docs/preview/2026-12-20-correcoes-revisor.md)
- [Relatório beta v1.1.0](https://github.com/slydtaz/pc-sentinel/blob/main/docs/agents-wiki/relatorios/2026-12-20-beta-v1.1.0.md)

### Referências externas oficiais
- Microsoft: [Protection History](https://support.microsoft.com/en-us/windows/security/windows-security/protection-history-in-the-windows-security-app) — estados de ameaça, expansão de detalhes, ações de quarentena/restauração e retenção de duas semanas.
- Microsoft Learn: [Restaurar arquivos em quarentena do Defender](https://learn.microsoft.com/defender-endpoint/restore-quarantined-files-microsoft-defender-antivirus) — alerta explícito de que restaurar recoloca o arquivo no dispositivo.
- Malwarebytes: [Detection History e exportação TXT](https://help.malwarebytes.com/hc/en-us/articles/47154312344475-View-Detection-History-reports-in-Malwarebytes-for-Windows) — histórico de detecções e exportação de relatório.
- Malwarebytes: [Gerenciar itens em quarentena](https://help.malwarebytes.com/hc/en-us/articles/31589479169179-Manage-quarantined-items-in-Windows-and-Mac) — visualização, restauração e remoção de itens isolados.
- ESET: [Restaurar arquivo em quarentena](https://support.eset.com/pt/kb3195-restaurar-um-arquivo-colocado-em-quarentena-nos-produtos-eset-para-pequenas-empresas-e-residencias-para-windows) — restauração é explícita e exclusão de varredura futura é uma ação separada.
- ESET: [Exportar logs de scan](https://support.eset.com/en/kb3233-scan-your-computer-and-export-scan-logs-in-eset-windows-home-products) — resumo, logs detalhados, pausa/cancelamento e exportação.
- Microsoft Learn: [Get-PhysicalDisk](https://learn.microsoft.com/powershell/module/storage/get-physicaldisk) e [Get-StorageReliabilityCounter](https://learn.microsoft.com/powershell/module/storage/get-storagereliabilitycounter) — disponibilidade de atributos físicos e contadores de confiabilidade.
- Microsoft Learn: [Register-ScheduledTask](https://learn.microsoft.com/powershell/module/scheduledtasks/register-scheduledtask) — registro de tarefas; o cmdlet não verifica sozinho compatibilidade do executável.
- egui 0.31.1: [Acessibilidade/AccessKit](https://github.com/emilk/egui/blob/0.31.1/docs/accessibility.md) e [egui_kittest](https://github.com/emilk/egui/blob/0.31.1/crates/egui_kittest/README.md) — nomes acessíveis e testes de interação.
- GitHub Docs: [Secure use de GitHub Actions](https://docs.github.com/en/actions/reference/security/secure-use) — recomenda pinning por SHA completo e auditoria de ações de terceiros.

## 9. Priorização proposta para o próximo branch

O branch de implementação correspondente será feature/saude-comparativa-v1.2, criado diretamente do mesmo commit base da main. O escopo inicial recomendado é:

1. B01: formatar os cinco arquivos que quebram CI, sem alteração comportamental.
2. B02/B03: ajustar o modelo de saúde para preservar estados desconhecidos, caso os testes direcionados permitam fazê-lo isoladamente.
3. I01/N01: capturar referência local da saúde e gerar comparação Markdown com os indicadores já coletados.
4. Atualizar README, wiki de agentes, backlog e preview simulado.
5. Executar o pipeline Windows da PR. Sem ambiente local de Windows/Rust, nenhum resultado de build ou teste será declarado aprovado antes de vir do CI.

**Limites:** sem novas crates; sem telemetria; sem rede na captura/comparação; sem caminhos pessoais no relatório; sem alterar main, fazer merge ou publicar release.
