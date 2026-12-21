# UI React — continuação da Fase 0 e telas (prévia)

**Data:** 2026-12-21
**Branch:** `feature/desktop-react-ui-v1.4.0-beta.1` (base `a9b35f6` / PR #5)
**Escopo:** somente camada de apresentação. `src/core`, `src/ui` egui, build padrão e testes Rust não foram alterados.

## O que foi feito
- Sistema de design completo em `apps/desktop/web/src/design/{tokens,theme}.css`: temas claro/escuro, superfícies, status, tipografia, espaçamento 4 px, movimento e estilos de todos os componentes, shell e telas.
- Biblioteca de componentes em `src/components/ui/{primitives,overlays}.tsx` (+ `index.ts`): botões, ícones, cards, stats, pills, badges, switch, checkbox, segmented, tabs, select, campos, progresso, spinner, skeleton, tooltip, info popover, dialog, confirmação digitada (`CONFIRMAR`/`APAGAR`), sheet, toasts, paleta de comandos, listbox expansível, tabela, key-value, code block, hints, estados vazio/erro, task popover e task pill.
- Shell em `src/components/shell/AppShell.tsx`: sidebar colapsável com indicador animado (`motion` layoutId), topbar com busca/atalho, tema, tarefas, elevação, barra de proteção, banner de dados de demonstração, rodapé de status, atalhos Ctrl+K e Ctrl+1..7.
- Telas novas (do zero, sem portar o layout egui): Tron, Windows, Booster, Jogos, Atualizações, Aplicativos (somente leitura) e Configurações (VirusTotal com redigitação de chave ilegível, backup/importação, DPAPI, sons, canal beta, dados).
- Bridge tipada em `src/lib/ipc.ts`: contrato completo; em runtime Tauri chama `invoke`, fora dele usa adaptador de demonstração (banner visível). Segredos nunca trafegam para o frontend (apenas máscara/estado).
- Catálogo vivo em `src/features/gallery/Gallery.tsx` (`?gallery=1`) com tokens, componentes, variantes, estados e exemplos.
- Testes Vitest + Testing Library: `ConfirmDialog` (digitação), `ToastProvider`, `SettingsScreen` (redigitação de chave VT) e `AppsScreen` (busca + estado vazio).

## Gates desta etapa (frontend)
- `npm run typecheck` (`tsc --noEmit`): passou.
- `npm run lint` (`eslint .`): 0 erros; 5 avisos de react-refresh (contextos/export em providers).
- `npm test` (`vitest run`): 4 testes passaram em 3 arquivos.
- `npx vite build`: passou (dist ~642 kB JS / 55 kB CSS; aviso de chunk >500 kB).

## O que ainda falta
- **Shell Tauri 2 e comandos Rust reais** (`src-tauri` + capabilities + empacotamento): não implementado nesta etapa. O frontend roda em modo de prévia com dados de demonstração; nenhuma chamada real ao `src/core` foi ligada ainda.
- Sincronizar tema/configurações com `config.json` via backend.
- Paridade funcional real de todas as áreas, testes Playwright/snapshots, job de CI para Node/Tauri e artifact beta instalável (1.4.0-beta.1).
- Remoção da UI egui da build padrão (mantida intacta como fallback).
- Backlog registrado para depois: funcionalidades estilo Revo Uninstaller (desinstalação completa, restos/órfãos, quarentena reversível), feitas pelo próprio app e não por integração.
