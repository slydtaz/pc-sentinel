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

- `cargo fmt --all -- --check`: passou.
- `git diff --check`: passou.
- `cargo check --all-targets`: bloqueado antes de compilar o projeto: MSVC sem `link.exe`; tentativa GNU também bloqueada porque `ring` não encontra `gcc.exe`.
- `cargo test --lib`: iniciado, bloqueado pelo mesmo linker ausente antes da execução dos testes.
- `cargo clippy --all-targets` e `cargo build --release`: ainda pendentes neste registro; validar no CI Windows antes de considerar a beta pronta.
- Auditoria visual: leitura do preview e do código fonte. Captura pelo navegador local foi recusada pela política para URLs `file:`; não foi contornada. A revisão final de aparência em execução continua pendente.

## Próximos passos

Esperar os gates da CI Windows no SHA da branch/PR e revisar a aparência em execução antes de gerar qualquer artefato beta. Não foi feito merge, release nem instalação local.
