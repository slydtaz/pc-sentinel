# Persistência de dados e VirusTotal — beta 1.3.0-beta.3

Estado: PR draft #5 aberto, sem merge; head `26ce09f`. CI Windows e artifact beta concluídos com sucesso.

## Mudanças

- Dados novos usam `%LOCALAPPDATA%\PCSentinel\data`; `PCSENTINEL_DATA_DIR` continua substituindo o caminho e desativa migração automática, protegendo diretórios temporários de teste.
- Na inicialização, copia recursivamente apenas `data/` sob `app_root()` (pasta do executável em produção; raiz do projeto em builds de desenvolvimento). Não segue symlinks, não remove origens, valida JSON, preserva inválidos como `.corrompido` e guarda cópia datada antes de substituir.
- `config.json` usa schema 2 aditivo, preserva entradas desconhecidas de `secrets` e mescla IDs de ambos os locais. `vt_usage.json` mantém uso/cooldowns indexados pelo ID das chaves.
- Perfis Tron escrevem schema 1 e continuam lendo o formato antigo; `scans.db` registra schema SQLite em `user_version` sem recriar tabelas nem apagar histórico.
- Falha de DPAPI deixa o blob no config, mostra “ilegível — re-digite” e permite gravar nova chave no mesmo ID, mantendo a cota. Chave legada inválida também vira item recuperável.
- Backup de configuração exporta sem segredos por padrão. A opção explícita inclui apenas blobs cifrados DPAPI; a UI avisa que dependem do mesmo usuário Windows e da mesma máquina. Importação preserva os segredos locais quando o backup não os contém.
- A lista de tarefas não abre automaticamente por preloads. Lista de inicialização vazia agora mostra um único aviso âmbar com os limites das fontes lidas. Configurações foram agrupadas por seção, caminhos são monospace/truncados com tooltip e a barra superior aceita quebra de linha.
- O preview acompanha o fluxo de backup/importação, opção explícita para blobs DPAPI, estados de sucesso/erro/vazio, estado ilegível do VirusTotal e resultados paginados dos scans.

## Testes adicionados

- Migração de `data/` temporário, incluindo recibos em subpastas, merge de `secrets` e de quotas por ID, preservação da origem e JSON inválido; testes sem acesso aos dados pessoais, com diretórios temporários.
- Upgrade de config schema 1 com múltiplas chaves habilitadas/desabilitadas, configurações de app, segredos desconhecidos e round-trip.
- DPAPI inválido (inclusive chave legada), reentrada mantendo ID, chave/cota após migração de `data/` legado, backup padrão sem segredo e backup DPAPI cifrado.
- Migração SQLite idempotente preservando linha de histórico; parser Tron para formato legado e versionado, incluindo perfis nomeados `profiles` e `schema`.

## Evidências finais

- Gates locais no Windows (toolchain GNU): `cargo fmt --all -- --check`, `git diff --check`, `cargo check --all-targets`, `cargo clippy --all-targets`, `cargo test --lib --no-fail-fast` e `cargo build --release` passaram. Suíte: **280 passaram, 0 falharam**. Clippy saiu com código 0; avisos de estilo preexistentes permanecem.
- Testes exigidos confirmados:
  - Migração: `core::paths::tests::migra_arquivos_legados_mescla_secrets_e_cotas_sem_apagar_origens`, `core::paths::tests::json_corrompido_na_origem_e_preservado_com_sufixo`, `core::config::tests::chave_vt_e_cota_fazem_roundtrip_ao_migrar_data_legado`.
  - Merge de segredos e schema 1→2: `core::config::tests::upgrade_schema_preserva_multiplas_chaves_e_todos_os_secrets` (inclui segredo desconhecido).
  - Cotas VT: `cota_e_por_chave`, `cota_esgotada_da_primeira_chave_usa_a_segunda`, `migra_uso_v1_para_v2_sem_zerar_o_dia`, `dois_clientes_compartilham_a_cota_da_mesma_chave`, `sem_cota_o_scan_nao_espera`, `proximo_slot_calcula_a_janela_e_recusa_sem_cota`.
  - DPAPI: `segredo_dpapi_ilegivel_permanece_recuperavel_sem_trocar_id`, `chave_legada_com_dpapi_invalido_vira_item_recuperavel_sem_descartar_blob`, `dpapi_roundtrip_and_secret_not_plaintext`.
  - Backup: `backup_padrao_omite_segredos_e_importacao_preserva_secrets_locais`, `backup_com_dpapi_inclui_somente_blob_cifrado`.
  - Schemas: `profiles_parse_aceita_formato_legado_e_versionado`, `profiles_save_grava_custom_e_ignora_embutidos`, `core::scanners::tests::migracao_sqlite_versionada_preserva_historico_e_e_idempotente`.
- PR: https://github.com/slydtaz/pc-sentinel/pull/5 (draft), baseado em `feature/scanner-fp-v1.3.0-beta.2`.
- CI Windows: https://github.com/slydtaz/pc-sentinel/actions/runs/50700647609 — fmt, check, clippy, testes (280/0), release build e upload do artifact passaram. A execução foi acionada pelo push da branch.
- Artifact `pc-sentinel-v1.3.0-beta.3` (download na página do run acima; retenção de 14 dias) contém `pc-sentinel.exe`, `assets/logo.ico`, `scripts/install.ps1`, `SHA256SUMS.txt` e este README:
  - `pc-sentinel.exe`: `f63268d0640164b7a4f6b3450f095fcce377c92fac083f5e17ac69664cd58c3a`
  - `assets/logo.ico`: `e3e9469dd8690c0a1a245543588ee10667e62ad64cc7cfc9b8c923f07ee9dec8`
- Os hashes e os arquivos do artifact baixado foram verificados localmente. `scripts/install.ps1` mantém a instalação em `%LOCALAPPDATA%\Programs\PCSentinel`, preserva `data/` e substitui o executável; a primeira execução migra `data/` ao lado do executável para `%LOCALAPPDATA%\PCSentinel\data` sem apagar a origem.
- O backup implementado cobre `config.json`; não exporta histórico, recibos, relatórios nem outros arquivos do diretório de dados.
- Não houve merge, criação de release ou instalação local.

