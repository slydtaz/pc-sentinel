# Wiki para Agentes — PC Sentinel

> **Frase padrão:** “leia a wiki para agentes e faça PRs com as alterações que eu estou para pedir.”
> Comece por `AGENTS.md` (raiz) e pelas regras de segurança em `03-seguranca-regras.md`.

## Índice
1. [01 — Arquitetura e código](01-arquitetura-codigo.md)
2. [02 — Design system e UI](02-design-ui.md)
3. [03 — Segurança e regras obrigatórias](03-seguranca-regras.md)
4. [04 — Integrações: Tron, Hydra, Defender, VT, updater, sons](04-integracoes.md)
5. [05 — Build, testes, CI e release](05-build-testes-release.md)
6. [06 — Estado atual, relatórios e preview](06-estado-relatorios.md)
7. [07 — Ideias e backlog](07-ideias-backlog.md)
8. [Relatórios](relatorios/) — notas de estado/ideias/correções para agentes e humanos.
9. [Prompt mestre para ChatGPT](../prompts/PROMPT-MESTRE-ChatGPT.md)
10. [Preview simulado do design](../design-preview/index.html)

## Como um agente deve trabalhar
1. Leia a wiki + `AGENTS.md` + `docs/preview/` (estado real).
2. Pesquise referências e ferramentas/plugins antes de propor (ver prompt mestre).
3. Crie branch(es) e PR(s); nunca commite direto na `main` sem pedido.
4. Preserve as invariantes de segurança; escreva testes com mocks/fixtures/temp.
5. Rode o gate proporcional (fmt, check, clippy, testes; build release quando viável).
6. Atualize docs, preview de design (se UI mudar) e um relatório em `relatorios/`.
7. Relate evidências, riscos e pendências; nada de segredos/caminhos pessoais.

## Versão atual
- Branch de trabalho: `feature/desktop-react-ui-v1.4.0-beta.1`; shell desktop `1.4.0-beta.4` publicado como pré-release (`v1.4.0-beta.4`, 23/12/2026, CI success) e instalado localmente com backup. Crate raiz `pc-sentinel` permanece `1.3.0-beta.3`.
- **v1.4.0-beta.3** e **v1.1.0-beta.1** também são pré-releases no GitHub; versão estável anterior: v1.0.0 (tag/commit histórico).
- Preview visual: `docs/design-preview/index.html` (GitHub Pages se habilitado em `/docs`, ou htmlpreview).

