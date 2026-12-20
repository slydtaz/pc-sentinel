# Persistência de dados e VirusTotal — beta 1.3.0-beta.3

Estado: PR draft #5 aberto; ainda sem execução de GitHub Actions registrada.

## Mudanças

- Dados novos usam `%LOCALAPPDATA%\PCSentinel\data`; `PCSENTINEL_DATA_DIR` continua substituindo o caminho e desativa migração automática, protegendo diretórios temporários de teste.
- Na inicialização, copia recursivamente `data/` legado do diretório do executável e do projeto. Não segue symlinks, não remove origens, valida JSON, preserva inválidos como `.corrompido` e guarda cópia datada antes de substituir.
- `config.json` usa schema 2 aditivo, preserva entradas desconhecidas de `secrets` e mescla IDs de ambos os locais. `vt_usage.json` mantém uso/cooldowns indexados pelo ID das chaves.
- Perfis Tron escrevem schema 1 e continuam lendo o formato antigo; `scans.db` registra schema SQLite em `user_version` sem recriar tabelas nem apagar histórico.
- Falha de DPAPI deixa o blob no config, mostra “ilegível — re-digite” e permite gravar nova chave no mesmo ID, mantendo a cota. Chave legada inválida também vira item recuperável.
- Backup de configuração exporta sem segredos por padrão. A opção explícita inclui apenas blobs cifrados DPAPI; a UI avisa que dependem do mesmo usuário Windows e da mesma máquina. Importação preserva os segredos locais quando o backup não os contém.
- A lista de tarefas não abre automaticamente por preloads. Lista de inicialização vazia agora informa o limite das fontes lidas, em vez de afirmar que não há itens no Windows.

## Testes adicionados

- Migração de `data/` temporário, incluindo recibos em subpastas, merge de `secrets` e de quotas por ID, preservação da origem e JSON inválido.
- Upgrade de config schema 1 com múltiplas chaves habilitadas/desabilitadas, configurações de app, segredos desconhecidos e round-trip.
- DPAPI inválido (inclusive chave legada), reentrada mantendo ID, chave/cota após migração de `data/` legado, backup padrão sem segredo e backup DPAPI cifrado.
- Migração SQLite idempotente preservando linha de histórico; round-trip de perfil Tron no formato versionado.

## Evidência e limites

- `cargo fmt --all -- --check` e `git diff --check`: passaram localmente.
- PR: https://github.com/slydtaz/pc-sentinel/pull/5 (draft), baseado em `feature/scanner-fp-v1.3.0-beta.2`.
- No momento da atualização deste relatório, o GitHub não retornou workflow runs para o commit do PR.
- `cargo test --lib` MSVC não iniciou porque falta `link.exe`; a tentativa GNU parou no build da dependência `ring` porque falta `gcc.exe`. Nenhum teste de Rust chegou a executar neste ambiente. Check, Clippy e release build aguardam CI Windows.
- A auditoria visual mencionada no prompt não está presente na pasta `work/ui-audit/screenshots/` deste clone. Não foram refeitas capturas nem tocado no app instalado/dados reais.
- O backup implementado cobre `config.json`; não exporta histórico, recibos, relatórios nem outros arquivos do diretório de dados.
- Não houve criação de release ou instalação local.

