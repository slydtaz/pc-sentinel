# Scanner e UI/UX — PC Sentinel 1.3.0-beta.2

Data: 20/12/2026 · branch: `feature/scanner-fp-v1.3.0-beta.2` · base: `feature/overhaul-revo-v1.3` em `f106186083d0256f5893cfe6a7a165c7edcb8995`.

## Causa e ajuste

- `double_ext` contava extensões de bibliotecas .NET (`.Json.dll`, `.Xml.dll`) como iscas. Agora só reconhece extensões de documento/mídia/arquivo comum antes de PE/script; nomes pontuados genéricos ficam limpos. Controles bidi continuam sinalizados.
- `pe_hidden_ext` era sempre alto. Continua visível, mas cai para baixo quando o Windows confirma Authenticode `Valid`; sem validação válida continua alto. Outros achados não são suprimidos.
- `persist_runkey` e `remote_exec_chain` em PE com Authenticode validado continuam no relatório como informativos, com o motivo. Sem assinatura válida, ou para regras fortes como PowerShell codificado, a severidade original permanece.
- O painel de resultado prioriza veredito e cobertura. Inventário, VT, Defender, dependências, rede e arquivos do relatório passam a ser recolhíveis, com todos os dados ainda acessíveis.
- O app abre maximizado com a barra e os controles do Windows; F11 continua disponível para tela cheia. Corrigidos o tooltip quebrado de tarefas e o ícone repetido de Aplicativos.

## Segurança

- A classificação contextual depende do status `Valid` devolvido por `Get-AuthenticodeSignature`; não confia apenas em nome de editor.
- Achados e evidências não são removidos. Defender e detecções relevantes do VirusTotal continuam prevalecendo no veredito.
- Alterações restritas ao scanner local, interface, documentação e CI. Nenhuma execução de jogo, acesso a registro real, upload ou alteração de dados Hydra.

## Validação

CI Windows passou no [workflow #64](https://github.com/slydtaz/pc-sentinel/actions/runs/50672204901), SHA `19c54292c93336470eb58e070322a44828a4f8d2`:

- `cargo fmt --all -- --check`: passou.
- `cargo check --all-targets`: passou.
- `cargo clippy --all-targets`: passou; reportou 39 avisos na lib e 57 nos testes, incluindo avisos repetidos já existentes.
- `cargo test --lib`: passou, **270 passed; 0 failed**.
- `cargo build --release`: passou.
- `git diff --check`: passou localmente.
- O ambiente local não tem `link.exe` nem `gcc.exe`; por isso os gates de compilação foram validados no runner Windows, não localmente.
- Auditoria visual: leitura do preview e do código fonte. Captura pelo navegador local foi recusada pela política para URLs `file:`; não foi contornada. A revisão visual final da janela em execução continua pendente.

## Próximos passos

Revisar a aparência em execução antes de gerar qualquer artefato beta. O PR continua draft e não há artifact de teste para baixar nesta branch. Não foi feito merge, release nem instalação local.

