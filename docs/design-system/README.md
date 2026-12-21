# Sistema de design PC Sentinel

## Direção visual

A interface trata a segurança do computador como um painel operacional: fundo de grafite azulado, superfícies sobrepostas com contraste controlado e azul de instrumentação para ação. Verde, âmbar e vermelho têm significado consistente e aparecem junto de texto e ícone. O catálogo dá prioridade à leitura rápida e deixa confirmações e riscos visíveis.

## Tokens

Os tokens vivem em `apps/desktop/web/src/design/tokens.css`. Componentes devem usar variáveis semânticas; não introduza cores, medidas, raios, sombras ou tempos arbitrários em componentes. A escala de espaçamento avança em múltiplos de 4 px. Texto auxiliar começa em 12,5 px. O tema padrão é escuro; `[data-theme="light"]` ativa o claro. A aplicação final deve sincronizar a escolha inicial com o tema do sistema.

## Tipografia e composição

Use Segoe UI Variable do Windows e fallbacks locais. A escala vai de 12,5 a 28 px. Rótulos curtos e dados técnicos podem usar peso maior, mas não dependem de caixa alta para hierarquia. Prefira superfície de seção para agrupar uma tarefa e lista para itens repetidos; evite transformar cada linha em cartão.

## Componentes e estados

O catálogo vivo está em `apps/desktop/web/src/ui/Gallery.tsx` e é aberto em desenvolvimento com `?gallery=1`. Ele é o lugar para consultar o tom visual. Componentes de produção ficam em `src/components/ui` e devem cobrir default, hover, active, focus-visible, disabled, loading e error. Todo conteúdo assíncrono precisa de loading, vazio e erro. Não represente estado só por cor.

Primitivos a cobrir: Button, IconButton, Card, Stat, Badge/StatusPill, Switch, Checkbox, SegmentedControl, Tabs, Select/Combobox, TextField/SearchField/PasswordField, ProgressBar, Spinner, Skeleton, Tooltip/InfoPopover, Dialog/ConfirmDialog, Sheet/Drawer, Toast, CommandPalette, ListBox expansível, EmptyState, ErrorState, PageHeader, Section, KeyValue, CodeBlock, Table, TaskPill e TaskPopover.

## Movimento e acessibilidade

Use Motion com transições entre 160 e 240 ms; animação deve explicar uma mudança iniciada pela pessoa. Respeite `prefers-reduced-motion`. Controles precisam de foco visível, nome acessível, operação por teclado e alvo confortável. Diálogos mantêm foco, Escape fecha somente quando seguro e confirmações digitadas nunca podem ser omitidas por atalho.

## Ícones

Use somente lucide-react para ícones de interface. O mapa fixo por área e ação está em `icon-map.md`. Emoji não substitui ícone estrutural. SVG próprio está reservado ao logo.

## Guardrails

Hex só pode aparecer nos arquivos de tokens. Imports diretos de Radix são restritos a `src/components/ui`. TypeScript estrito e `tsc --noEmit` são obrigatórios. Mudanças devem manter os fluxos de segurança no Rust e usar a bridge em `src/lib/ipc.ts`.
