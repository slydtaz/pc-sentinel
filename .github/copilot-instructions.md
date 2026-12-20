# Instruções para o GitHub Copilot (e agentes)

Leia primeiro a **wiki para agentes** em `docs/agents-wiki/README.md` e as regras em `AGENTS.md`.

Resumo do essencial:
- Projeto: PC Sentinel — app desktop Windows local-first, Rust + eframe/egui 0.31.1, pt-BR, MIT.
- UI/mensagens/tooltips/docs em **pt-BR com acentos**; segurança acima de conveniência.
- Nunca commite secrets/chaves/caminhos pessoais; DPAPI é o único lugar para chaves VT.
- Nunca remova confirmações (`CONFIRMAR`/`APAGAR`), recibos (`data/backups`), whitelist/reparse checks do cleanup Hydra, bloqueio de admin, validação de URL/SHA-256 ou o bloqueio de Hydra aberto.
- **Nunca escreva no LevelDB do Hydra**; **nunca execute o exe baixado do Tron**; **Hydra/Hydra Neo não são baixados/atualizados pelo app**.
- Trabalhe em branch + PR; não faça merge/push na `main` sem aprovação; não instale localmente nem publique release sem pedido.
- Testes: use mocks/fixtures/temp; não toque registro/arquivos/rede reais (exceto o padrão isolado de teste de registro já existente). Rode `cargo fmt --all -- --check`, `cargo check --all-targets`, `cargo test --lib` e, se possível, `cargo build --release`.
- Em Windows sem MSVC, toolchain GNU (`rustup override set stable-x86_64-pc-windows-gnu`).
- Atualize `docs/design-preview/index.html` quando o design mudar e registre relatórios em `docs/agents-wiki/relatorios/`.
- Missão ampla? Siga `docs/prompts/PROMPT-MESTRE-ChatGPT.md` (pesquisa, duas branches: ideias cruas + implementação, PRs).
