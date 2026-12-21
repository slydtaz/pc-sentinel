# 02 — Design system e UI (migração v1.4)

## Direção atual

A nova apresentação está em `apps/desktop/web`, separada da implementação egui. A especificação visual e tokens canônicos vivem em `docs/design-system/README.md` e `apps/desktop/web/src/design/tokens.css`. Consulte também `docs/design-system/icon-map.md`. A galeria React inicial é `apps/desktop/web/src/ui/Gallery.tsx` e deve crescer antes das telas de produto.

## Regras para a migração

- A UI egui continua como build padrão até haver paridade funcional verificada nas sete áreas.
- `src/core` permanece fonte da verdade. React só apresenta e chama a bridge Rust tipada.
- Não recriar confirmação, validação, regras de risco ou segurança no frontend.
- Cor/medidas semânticas devem usar tokens; hex literal fica restrito ao arquivo de tokens.
- Usar lucide-react e seguir `docs/design-system/icon-map.md`.
- Respeitar tema claro/escuro, teclado, foco visível, leitores de tela e movimento reduzido.
- Atualizar `docs/design-preview/index.html` conforme cada entrega visual consolidada.
