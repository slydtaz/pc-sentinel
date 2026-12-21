# Sistema de design PC Sentinel (UI React)

## Direção visual
Superfície de trabalho escura (padrão) com tema claro opcional, azul de instrumentação para ação, verde/âmbar/vermelho com significado semântico e movimento curto (160–260 ms) que explica mudanças de estado. A interface é reconstruída do zero em React 19 + TypeScript + Tailwind CSS v4 + Radix (via shadcn/ui) + Motion + lucide-react, dentro de um shell Tauri 2. O núcleo Rust continua sendo a única fonte de verdade de negócio e segurança.

## Onde fica cada coisa
- Tokens: `apps/desktop/web/src/design/tokens.css` (único lugar com hex).
- Estilos de componentes, shell e telas: `apps/desktop/web/src/design/theme.css`.
- Primitivos e overlays: `apps/desktop/web/src/components/ui/{primitives,overlays}.tsx` (único lugar que pode importar `@radix-ui/*`).
- Shell: `apps/desktop/web/src/components/shell/AppShell.tsx`.
- Telas: `apps/desktop/web/src/features/{tron,windows,booster,games,updates,apps,settings}/`.
- Bridge IPC tipada: `apps/desktop/web/src/lib/ipc.ts` (comandos Tauri quando em runtime Tauri; dados de demonstração no navegador, sinalizados por banner “Dados de demonstração”).
- Catálogo vivo: `apps/desktop/web/src/features/gallery/Gallery.tsx`, aberto em `?gallery=1`.

## Tokens e regras
- Use apenas variáveis semânticas (`--surface-*`, `--text-*`, `--border-*`, `--accent-*`, `--status-*`, `--space-*`, `--radius-*`, `--duration-*`, `--size-*`). ESLint bloqueia hex em TS/TSX e imports diretos de Radix fora de `components/ui`.
- Espaçamento em grade de 4 px. Texto auxiliar nunca abaixo de 12,5 px. Fonte: Segoe UI Variable + fallbacks locais; mono para caminhos, comandos e hashes.
- Profundidade por camadas de superfície; cartões têm uma única linha de destaque no topo e nenhuma barra decorativa lateral.

## Componentes
`Button`, `IconButton`, `Card`/`CardHeader`, `Section`, `PageHeader`, `StatusPill`, `Badge`, `Stat`, `Switch`, `Checkbox`, `SegmentedControl`, `Tabs`, `Select`, `TextField`/`PasswordField`/`SearchField`, `ProgressBar`, `Spinner`, `Skeleton`/`SkeletonStack`, `Tooltip`, `InfoPopover`, `Dialog`, `ConfirmDialog` (digitação `CONFIRMAR`/`APAGAR`), `Sheet`, `ToastProvider`/`Toaster`, `CommandPalette` (Ctrl+K), `ListBox`, `EmptyState`, `ErrorState`, `KeyValueList`, `CodeBlock`, `Hint`, `Table`, `TaskPopover`.

Todo componente tem variantes e estados (default, hover, active, focus-visible, disabled, loading, error). Toda tela cobre loading (skeleton/spinner), erro (com retry) e vazio (com explicação e ação).

## Movimento e acessibilidade
- `motion/react` para transição de área (`AnimatePresence`), indicador ativo da sidebar (`layoutId`), toasts e popovers; CSS para hover, switch, shimmer, progresso e diálogos.
- `prefers-reduced-motion` zera animações.
- Foco visível (`:focus-visible`), rótulos `htmlFor`, `aria-label` em ícones e buscas, alvos ≥ 28–32 px, contraste AA nos dois temas.

## Camada de dados
`src/lib/ipc.ts` define o contrato tipado (`AppInfo`, `ProtectionItem`, `SettingsSnapshot`, `VtKey`, `TronSnapshot`, `WindowsSnapshot`, `BoosterSnapshot`, `GamesSnapshot`, `UpdatesSnapshot`, `InstalledApp`). Em runtime Tauri chama `invoke`; fora dele usa o adaptador de demonstração. Segredos nunca trafegam para o frontend: apenas máscara (`masked`) e estado (`readable|unreadable|missing`).

## Como adicionar/alterar UI
1. Reutilize componentes de `components/ui` antes de criar qualquer markup novo.
2. Se precisar de variante nova, adicione ao componente e registre no catálogo (`?gallery=1`).
3. Nada de hex/px mágicos: use tokens.
4. Rode `npm run typecheck`, `npm run lint`, `npm test`, `npm run build` em `apps/desktop/web` e os gates Rust da raiz.

## Limitações atuais
- O shell Tauri 2 e os comandos Rust reais ainda não foram ligados nesta branch; o frontend roda em modo de prévia com dados de demonstração. O próximo passo é o adaptador `src-tauri` chamando `src/core` e substituindo o adaptador demo.
- O tema é salvo em `localStorage` no navegador; será sincronizado com `config.json` quando o backend estiver conectado.
- As ações de exemplo disparam tarefas simuladas/toasts no modo demo.
