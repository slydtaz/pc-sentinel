# Migração de UI React — registro inicial

**Data:** 2026-12-20  
**Branch:** `feature/desktop-react-ui-v1.4.0-beta.1`  
**Base:** `a9b35f6`

## Implementado nesta etapa

- Criada a estrutura inicial Vite + React 19 + TypeScript estrito + Tailwind 4.
- Criados tokens semânticos, tema claro/escuro, mapa de ícones, guia de composição e catálogo React inicial.
- Adicionado ESLint com bloqueios para cores hexadecimais em código TS e imports diretos de Radix fora de `components/ui`.
- Atualizados o preview estático e a wiki de design.
- `src/core` e a build padrão egui não foram alterados.

## Verificações

- `cargo fmt --all -- --check`: passou.
- `git diff --check`: passou.
- `cargo check --all-targets`: passou; aviso preexistente de `unused_mut` em teste de `src/core/sound.rs`.
- `cargo clippy --all-targets`: passou com avisos preexistentes do core/UI atual.
- `cargo test --lib --no-fail-fast`: passou, 280 testes.
- Gates Node/Vite/TypeScript, Tauri, screenshots, CI e artifact ainda não executados. Dependências frontend não estão presentes e não foram instaladas, conforme restrição do pedido.

## Estado

Esta etapa é uma base visual inicial, não conclui a Fase 0 completa nem inicia a Fase 1. Faltam biblioteca de componentes com estados completos, catálogo de todas as variantes e áreas, testes frontend, shell Tauri, bridge IPC, implementação de Configurações com dados reais, paridade funcional e demais entregáveis do plano. Não há PR ou artifact beta nesta etapa.
