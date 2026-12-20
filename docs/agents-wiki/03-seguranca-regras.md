# 03 — Segurança e regras obrigatórias

> Estas regras são **invariantes**. PRs que as enfraqueçam devem ser rejeitadas.

## Confirmações e ações destrutivas
- Nada destrutivo roda sem clique + confirmação; ações críticas exigem digitar `CONFIRMAR` ou `APAGAR` (`ConfirmState::typed`).
- Exemplos com `APAGAR`: desinstalar jogo, apagar restos do Hydra, remover arquivos perigosos. Exemplos com `CONFIRMAR`: tweaks de risco alto, Defender sem `-DisableRemediation`, DISM/SFC/reparos, remover ameaças.
- Não adicionar atalhos que pulem confirmação nem “auto-confirmar”.
- Fechar o app: intercepta o X, mostra modal; confirmar encerra **apenas filhos auxiliares** (`proc::kill_all_children`), **nunca mata o TronScript** (janela própria). Tarefas em andamento são listadas.

## Privilégios
- Ações que exigem admin (Tron, DISM, SFC, otimizar volume, reset Winsock, Defender scans/remoção/assinaturas, ponto de restauração, tweaks `needs_admin`) ficam **desabilitadas na origem** quando `!admin`, com tooltip/explicação; não deixar falhar depois do clique.
- Elevação só via UAC (`Elevar agora` ou `auto_elevate` opcional; `PCSENTINEL_NO_ELEVATE=1` desliga em testes).
- Processos auxiliares rodam com `CREATE_NO_WINDOW`; Tron usa console próprio de propósito.

## Recibos / reversibilidade (`safety`)
- Tweaks reversíveis gravam recibo/journal em `data/backups`; desligar restaura o estado anterior via recibo ativo. Sem recibo: switch bloqueado com aviso (não fingir reversão).
- UWP é irreversível pelo app (reinstalar pela Store) — avisado no tooltip/confirmação.
- Ações sob demanda (limpar temporários/DNS) não têm estado a desfazer — não prometer reversão.
- Inicialização: jamais apagar o valor original de `Run`; gravar apenas `StartupApproved` (12 bytes; 03=desligado, 02=ligado) com recibo; HKLM exige `CONFIRMAR`.
- Overlay do Tron: backup único de `tron_settings.bat`, lock de escrita, validação de nome/valor de variável, restauração.

## Hydra
- **Nunca escrever no LevelDB do Hydra**. Leitura só via snapshot em cache.
- Cleanup: whitelist exata + canonicalização, rejeitar reparse points/symlinks, bloquear exclusão se **qualquer** Hydra estiver rodando; nunca apagar fora das raízes permitidas; saves de jogos instalados não são tocados.
- **Hydra/Hydra Neo não são baixados nem atualizados pelo app** (apenas status/link; atualize pelo launcher).
- Jogos: nada é executado durante scan; remoção de perigosos só para achados High/Critical não aceitos com caminho real validado; quarentena reversível com manifesto; nunca apagar fora da lista.

## VirusTotal / segredos
- Chaves só em DPAPI (`secrets["vt_key_<id>"]`, até 8); nunca em `config.json` puro, logs, relatórios, toasts ou UI. UI mostra só rótulo/estado.
- Migração de config deve preservar o mapa inteiro `secrets`, inclusive entradas desconhecidas; merge de diretórios conserva a união e deixa vencer o arquivo mais recente em IDs conflitantes. Blob DPAPI ilegível permanece guardado e aparece como “ilegível — re-digite”; reentrar substitui o mesmo ID sem zerar a cota em `vt_usage.json`.
- Backup exportado não inclui segredos DPAPI por padrão. Um blob DPAPI só é recuperável no mesmo usuário Windows e máquina; importação em outro contexto pede que a chave seja digitada novamente.
- Máscara/redação em erros; nada de imprimir segredo.
- Consulta por hash SHA-256; upload de arquivo (≤32 MB) só com opt-in explícito e confirmação; nunca enviar conteúdo sem isso.
- Respeitar rate limit (4 req/min por chave), orçamento diário por chave, teto por scan, `Retry-After`/429, 401/403 e fallback de chaves. Com várias chaves, esperar slot livre de forma **cancelável**; não martelar o servidor.
- Detecção isolada (1–2 engines maliciosos de ≥10) = achado **Low / provável falso positivo**, não “Ameaça”; “Ameaça” exige Defender ou VT com mais engines. Nunca esconder achados: eles aparecem com explicação.

## Classificação do scanner de jogos
- Nomes pontuados comuns (`Newtonsoft.Json.dll`, `System.Xml.dll`, `foo.bar.baz`) não são dupla extensão só por terem vários pontos. A heurística exige extensão de isca seguida por extensão executável/script; controles bidi suspeitos são mantidos como sinal.
- PE com extensão incomum permanece visível. Sem Authenticode válido confirmado, a regra pode ser alta; com cadeia válida verificada pelo Windows, o achado isolado é baixo. O estado assinado não neutraliza Defender/VT, comportamento malicioso independente ou outras evidências.
- `persist_runkey` e `remote_exec_chain` continuam visíveis. Só em PE com status Authenticode `Valid` essas duas heurísticas genéricas passam a informativas; regras fortes (ex.: PowerShell codificado) e sinais de arquivos sem assinatura válida mantêm severidade normal.
- Nunca confiar apenas no nome do editor. `Valid` é o resultado da validação Authenticode do Windows; ausência, erro, `NotTrusted` ou `HashMismatch` não contam como confiança.

## TronScript / download
- Fonte oficial: `https://www.bmrf.org/repos/tron/` (HTTPS). Validar host/esquema; exigir `sha256sums.txt` (hashdeep) e SHA-256/tamanho do exe; rejeitar divergência.
- Baixar em streaming com progresso/cancelamento; apagar parcial em erro/cancel; **nunca executar o exe baixado**; extrair com 7-Zip para staging e mover a pasta que contém `tron.bat` para pasta gerenciada, preservando backup; não apagar a instalação antiga do usuário.
- `tron_settings.bat` fica em `resources/functions/` (v12/v13). Opções desconhecidas: não inventar comportamento; mostrar fallback rotulado.
- Execução real: `tron.bat` em console próprio; nunca matar Tron ao fechar app; pré-voo só bloqueia por espaço baixo/Tron rodando (avisos de bateria/restore point são soft).

## Auto-update do PC Sentinel
- Releases via GitHub API (`slydtaz/pc-sentinel`); estável/beta por SemVer (incluindo pré-release no canal beta; drafts ignorados).
- Assets `pc-sentinel.exe` + `SHA256SUMS.txt`; validar URL `https://github.com/slydtaz/pc-sentinel/releases/download/...`, limite de tamanho, HTTPS; **SHA-256 obrigatório**; mismatch descarta.
- Modo manual: confirmação explícita. Auto-atualização é desligada por padrão e só fica ativa depois de o usuário habilitar o interruptor em Configurações; versões existentes sem esse consentimento explícito permanecem no modo manual. O modo opt-in baixa e aplica sozinho depois de validar URL/HTTPS e SHA-256, com progresso visível; o usuário escolhe o canal estável/beta. Helper desacoplado dos filhos; espera PID sair; backup do exe atual; substitui e relança; restaura backup em falha; nunca aplicar em teste.

## Rede, privacidade e dados
- Rede só quando necessária (checagens/updates/VT); sem telemetria própria; sons são locais.
- Não logar segredos/caminhos pessoais em relatórios versionados; docs/reports usam caminhos genéricos (`C:\…`).
- `AGENTS`/PRs: nunca commitar tokens, `.env`, credenciais, dados de usuário; testes não tocam registro/rede/arquivos reais (exceto `HKCU\Software\PCSentinelTest` isolado já existente).

## Cadeia de suprimentos / CI
- `ci.yml`: fmt check, clippy, testes lib, build release em Windows. Dependabot ativo (`.github/dependabot.yml`).
- Não subir major/minor de egui/eframe sem PR dedicada; avaliar atualizações semver-safe com testes; sem crates pagas.
- Mudanças de segurança devem atualizar esta wiki e o relatório em `docs/agents-wiki/relatorios/`.

## Desinstalador
- O inventário lê apenas os metadados de exibição nas chaves de desinstalação HKCU/HKLM em visões de registro 32/64 bits; não lê nem executa `UninstallString`.
- A view atual é somente leitura. Não adicione remoção de aplicativo/restos sem revisão explícita de cada candidato, canonicalização, rejeição de reparse points, quarentena/recibo restaurável e confirmação digitada (`APAGAR` para exclusão permanente; `CONFIRMAR` e admin para HKLM).
- Não trate `EstimatedSize`, nome, publisher ou `InstallLocation` como prova isolada de propriedade de um arquivo. Não remova diretórios genéricos, caminhos de sistema ou itens que possam pertencer a outros programas.

