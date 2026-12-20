# AGENTS.md — regras para agentes de IA (PC Sentinel)

Este repositório é o **PC Sentinel**, app desktop Windows local-first em **Rust + eframe/egui 0.31.1**, pt-BR, licença MIT.

## Leia antes de alterar qualquer coisa
1. `docs/agents-wiki/README.md` — **wiki para agentes** (índice).
2. `docs/agents-wiki/03-seguranca-regras.md` — invariantes de segurança (obrigatórias).
3. `docs/agents-wiki/01-arquitetura-codigo.md`, `02-design-ui.md`, `04-integracoes.md`.
4. `docs/preview/` — análise/brainstorm, escopo, estado e correções da v1.1.
5. `docs/design-preview/index.html` — preview visual simulado do design atual.

## Regras práticas
- Idiomas: código/identificadores em inglês ou português consistentes com o módulo; **UI, tooltips, mensagens e docs em pt-BR com acentos**.
- Build local: `cargo fmt --all -- --check`, `cargo check --all-targets`, `cargo clippy --all-targets`, `cargo test --lib`, `cargo build --release`. Em Windows sem linker MSVC, use a toolchain GNU: `rustup override set stable-x86_64-pc-windows-gnu`.
- Não adicione crates pagas; avalie novas dependências com cuidado; mantenha `eframe = 0.31.1` e `rust-version = "1.80"` salvo decisão explícita.
- Testes não podem tocar o registro real do usuário, rede real, segredos ou arquivos pessoais: use mocks/fixtures/diretórios temporários (testes de registro usam `HKCU\Software\PCSentinelTest` isolado).
- Nunca faça commit/push direto na `main`; trabalhe em branch e abra PR. Nunca publique release nem instale localmente sem pedido explícito.
- Não commite secrets, tokens, chaves, `.env`, caminhos pessoais ou dados de usuários. Segredos do app ficam em DPAPI e nunca em logs/relatórios.
- Não enfraqueça confirmações (`CONFIRMAR`/`APAGAR`), recibos, whitelists, validações de URL/hash ou bloqueios de admin para “facilitar”.
- Mudou UI? Atualize `docs/design-preview/index.html` e a wiki se o padrão visual mudar. Mudou comportamento/segurança/integração? Atualize a wiki e crie/atualize um relatório em `docs/agents-wiki/relatorios/`.
- Relatórios para agentes devem ser curtos, objetivos e com evidências (arquivo:linha, testes, hash, screenshots sem dados pessoais).

## Prompt mestre
Para uma missão ampla de evolução (pesquisa + duas branches, uma de ideias cruas e outra de implementação), use `docs/prompts/PROMPT-MESTRE-ChatGPT.md`.
Frase padrão do usuário: **“leia a wiki para agentes e faça PRs com as alterações que eu estou para pedir”**.
