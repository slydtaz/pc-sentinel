import { AnimatePresence, motion } from 'motion/react';
import {
  ChevronLeft,
  ChevronRight,
  Command,
  Gamepad2,
  Gauge,
  Info,
  KeyRound,
  ListTodo,
  Monitor,
  MonitorCog,
  Moon,
  PanelsTopLeft,
  RefreshCw,
  Search,
  Settings2,
  ShieldCheck,
  Sun,
  Terminal,
} from 'lucide-react';
import { useCallback, useEffect, useMemo, useState, type ReactNode } from 'react';
import { listen } from '@tauri-apps/api/event';
import { cn } from '../../lib/cn';
import { ipc, isTauriRuntime, type AppInfo, type ProtectionItem } from '../../lib/ipc';
import {
  Badge,
  Button,
  CommandPalette,
  ConfirmDialog,
  IconButton,
  TaskPopover,
  Tooltip,
  useToast,
  type CommandItem,
} from '../ui';
import { useTasks, useTheme, type ThemePreference } from '../../app/state';

/** Evento emitido pelo backend quando o usuario fecha a janela. */
const CLOSE_REQUEST_EVENT = 'pc-sentinel://close-requested';

export type TabId = 'tron' | 'windows' | 'booster' | 'games' | 'updates' | 'apps' | 'settings';

export const NAV_ITEMS: Array<{ id: TabId; label: string; icon: ReactNode; hint: string }> = [
  { id: 'tron', label: 'Tron', icon: <Terminal />, hint: 'TronScript: status, opções e execução' },
  { id: 'windows', label: 'Windows', icon: <MonitorCog />, hint: 'Limpeza, Defender, discos e eventos' },
  { id: 'booster', label: 'Booster', icon: <Gauge />, hint: 'Saúde, tweaks reversíveis e inicialização' },
  { id: 'games', label: 'Jogos', icon: <Gamepad2 />, hint: 'Biblioteca Hydra e scans' },
  { id: 'updates', label: 'Atualizações', icon: <RefreshCw />, hint: 'Componentes e ferramentas' },
  { id: 'apps', label: 'Aplicativos', icon: <PanelsTopLeft />, hint: 'Inventário de aplicativos Win32' },
  { id: 'settings', label: 'Configurações', icon: <Settings2 />, hint: 'VirusTotal, dados, sons e atualizações' },
];

export function AppShell({
  tab,
  onTabChange,
  appInfo,
  protection,
  children,
}: {
  tab: TabId;
  onTabChange: (tab: TabId) => void;
  appInfo: AppInfo | null;
  protection: ProtectionItem[];
  children: ReactNode;
}) {
  const { tasks, startTask } = useTasks();
  const { preference, setPreference } = useTheme();
  const toast = useToast();
  const [collapsed, setCollapsed] = useState(() => window.localStorage.getItem('pcs.sidebar') === 'collapsed');
  const [tasksOpen, setTasksOpen] = useState(false);
  const [commandOpen, setCommandOpen] = useState(false);
  const [closeRequested, setCloseRequested] = useState(false);

  /** Reabre o app elevado via UAC (o backend chama o proprio executavel). */
  const elevate = useCallback(async () => {
    try {
      await ipc.elevate();
      toast.push({ title: 'Elevação pedida', description: 'O Windows vai abrir o UAC para reabrir o app como administrador.', tone: 'info' });
    } catch (cause) {
      toast.err('Não foi possível elevar o app', cause instanceof Error ? cause.message : String(cause));
    }
  }, [toast]);

  // Fechar a janela pede confirmacao (mesma regra do app egui).
  useEffect(() => {
    if (!isTauriRuntime()) return;
    let dispose: (() => void) | undefined;
    void listen(CLOSE_REQUEST_EVENT, () => setCloseRequested(true)).then((unlisten) => {
      dispose = unlisten;
    });
    return () => dispose?.();
  }, []);

  useEffect(() => {
    window.localStorage.setItem('pcs.sidebar', collapsed ? 'collapsed' : 'expanded');
  }, [collapsed]);

  useEffect(() => {
    document.getElementById('content-scroll')?.scrollTo({ top: 0, behavior: 'auto' });
  }, [tab]);

  const activeItem = NAV_ITEMS.find((item) => item.id === tab) ?? NAV_ITEMS[0];

  useEffect(() => {
    const handler = (event: KeyboardEvent) => {
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'k') {
        event.preventDefault();
        setCommandOpen((open) => !open);
        return;
      }
      if (event.ctrlKey && /^[1-7]$/.test(event.key)) {
        event.preventDefault();
        onTabChange(NAV_ITEMS[Number(event.key) - 1].id);
      }
    };
    window.addEventListener('keydown', handler);
    return () => window.removeEventListener('keydown', handler);
  }, [onTabChange]);

  const commandItems = useMemo<CommandItem[]>(() => {
    const nav: CommandItem[] = NAV_ITEMS.map((item, index) => ({
      id: `nav-${item.id}`,
      label: `Ir para ${item.label}`,
      group: 'Navegação',
      hint: `Ctrl+${index + 1}`,
      icon: item.icon,
      onSelect: () => onTabChange(item.id),
    }));
    const actions: CommandItem[] = [
      {
        id: 'toggle-theme',
        label: 'Alternar tema claro/escuro',
        group: 'Aparência',
        icon: preference === 'light' ? <Moon /> : <Sun />,
        onSelect: () => setPreference(preference === 'light' ? 'dark' : 'light'),
      },
      {
        id: 'tasks',
        label: 'Abrir tarefas em andamento',
        group: 'Ações',
        icon: <ListTodo />,
        onSelect: () => setTasksOpen(true),
      },
      {
        id: 'demo-task',
        label: 'Simular tarefa em andamento',
        group: 'Ações',
        icon: <ListTodo />,
        hint: 'demonstração',
        onSelect: () =>
          startTask({
            label: 'Analisando temporários do Windows…',
            area: 'Windows',
            step: 'Varrendo %TEMP% e pastas do sistema',
            durationMs: 6000,
            doneTitle: 'Análise de temporários concluída',
            doneDescription: '761 MB encontrados em 5 categorias.',
          }),
      },
    ];
    if (appInfo && !appInfo.admin) {
      actions.push({
        id: 'elevate',
        label: 'Elevar agora (administrador)',
        group: 'Ações',
        icon: <KeyRound />,
        hint: 'UAC',
        onSelect: () => void elevate(),
      });
    }
    const visibleActions = appInfo?.isDemo ? actions : actions.filter((item) => item.id !== 'demo-task');
    return [...nav, ...visibleActions];
  }, [appInfo, elevate, onTabChange, preference, setPreference, startTask]);

  return (
    <div className={cn('app-shell', collapsed && 'is-collapsed')}>
      <aside className="sidebar" aria-label="Navegação principal">
        <div className="sidebar-brand">
          <span className="brand-mark" aria-hidden="true">
            <ShieldCheck />
          </span>
          {!collapsed && (
            <span className="brand-copy">
              <strong>PC Sentinel</strong>
              <small>v{appInfo?.version ?? '1.4.0-beta.1'}</small>
            </span>
          )}
        </div>
        {!collapsed && <p className="sidebar-label">ÁREAS</p>}
        <nav className="nav" aria-label="Áreas do aplicativo">
          {NAV_ITEMS.map((item) => {
            const active = tab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                className="nav-item"
                aria-current={active ? 'page' : undefined}
                aria-label={collapsed ? item.label : undefined}
                onClick={() => onTabChange(item.id)}
                title={collapsed ? item.label : undefined}
              >
                {active && (
                  <motion.span
                    layoutId="nav-indicator"
                    className="nav-indicator"
                    transition={{ type: 'spring', stiffness: 420, damping: 34 }}
                  />
                )}
                {item.icon}
                {!collapsed && <span className="nav-label">{item.label}</span>}
              </button>
            );
          })}
        </nav>
        <div className="sidebar-spacer" />
        <div className="sidebar-footer">
          {!collapsed ? (
            <Badge tone={appInfo?.isDemo ? 'warn' : 'ok'}>{appInfo?.isDemo ? 'Prévia local' : 'Backend conectado'}</Badge>
          ) : null}
          <button type="button" className="collapse-button" onClick={() => setCollapsed((value) => !value)} aria-label={collapsed ? 'Expandir menu' : 'Recolher menu'}>
            {collapsed ? <ChevronRight size={16} /> : <ChevronLeft size={16} />}
            <span>Recolher menu</span>
          </button>
        </div>
      </aside>

      <div className="main-area">
        <header className="topbar">
          <div className="topbar-title">
            <strong>{activeItem.label}</strong>
            <small>{activeItem.hint}</small>
          </div>
          <div className="topbar-spacer" />
          <button type="button" className="ui-search topbar-search" onClick={() => setCommandOpen(true)} aria-label="Abrir paleta de comandos">
            <Search aria-hidden="true" />
            <span className="ui-input" style={{ display: 'flex', alignItems: 'center', color: 'var(--text-tertiary)', fontSize: 'var(--text-xs)' }}>
              Buscar áreas e ações…
            </span>
            <kbd>Ctrl K</kbd>
          </button>
          <Tooltip content="Paleta de comandos (Ctrl+K)">
            <IconButton label="Abrir paleta de comandos" variant="secondary" onClick={() => setCommandOpen(true)}>
              <Command />
            </IconButton>
          </Tooltip>
          <ThemeSwitch preference={preference} onChange={setPreference} />
          <div className="topbar-icon">
            <TaskPopover
              open={tasksOpen}
              onOpenChange={setTasksOpen}
              tasks={tasks}
              trigger={
                <button
                  type="button"
                  className={cn('ui-task-pill', tasks.length > 0 && 'is-active')}
                  aria-expanded={tasksOpen}
                  aria-label={`Tarefas (${tasks.length})`}
                >
                  <ListTodo size={15} aria-hidden="true" />
                  Tarefas
                  <span className="ui-task-count">{tasks.length}</span>
                </button>
              }
            />
          </div>
          {appInfo?.admin ? (
            <Badge tone="ok">
              <ShieldCheck aria-hidden="true" /> Administrador
            </Badge>
          ) : (
            <Tooltip content="Abre o app novamente pedindo permissão de administrador (UAC).">
              <Button size="sm" variant="secondary" onClick={() => void elevate()}>
                <KeyRound /> Elevar agora
              </Button>
            </Tooltip>
          )}
        </header>

        <div className="protection-bar" aria-label="Barra de proteção">
          <span className="protection-label">Proteção</span>
          {protection.map((item) => (
            <button
              key={item.id}
              type="button"
              className={`protection-pill tone-${item.status}`}
              onClick={() => toast.push({ title: item.label, description: item.detail, tone: item.status === 'neutral' ? 'info' : item.status })}
              title={item.detail}
            >
              <i aria-hidden="true" />
              {item.label}
            </button>
          ))}
          <div className="topbar-spacer" />
          {appInfo?.isDemo && (
            <Badge tone="warn">
              <Info aria-hidden="true" /> Dados de demonstração — UI React em prévia
            </Badge>
          )}
        </div>

        <div className="content-scroll" id="content-scroll">
          <main className="content">
            <AnimatePresence mode="wait" initial={false}>
              <motion.div
                key={tab}
                className="page-enter"
                initial={{ opacity: 0, y: 8 }}
                animate={{ opacity: 1, y: 0 }}
                exit={{ opacity: 0, y: -6 }}
                transition={{ duration: 0.2, ease: [0.2, 0.7, 0.2, 1] }}
              >
                {children}
              </motion.div>
            </AnimatePresence>
          </main>
        </div>

        <footer className="status-footer">
          <span>Ações destrutivas pedem confirmação.</span>
          <span className="live">
            <i aria-hidden="true" />
            {tasks.length > 0 ? `${tasks.length} tarefa(s) em andamento` : 'Tudo pronto'}
          </span>
        </footer>
      </div>

      <CommandPalette open={commandOpen} onOpenChange={setCommandOpen} items={commandItems} />

      <ConfirmDialog
        open={closeRequested}
        onOpenChange={(open) => setCloseRequested(open)}
        title="Fechar o PC Sentinel?"
        description="Fechar encerra apenas os processos auxiliares do app (nunca o TronScript, que tem janela própria). Tarefas em andamento são listadas no popup de tarefas."
        confirmLabel="Fechar o app"
        tone="danger"
        onConfirm={() => {
          setCloseRequested(false);
          void (async () => {
            try {
              await ipc.close();
            } catch (cause) {
              toast.err('Não foi possível fechar o app', cause instanceof Error ? cause.message : String(cause));
            }
          })();
        }}
      />
    </div>
  );
}

function ThemeSwitch({ preference, onChange }: { preference: ThemePreference; onChange: (value: ThemePreference) => void }) {
  const options: Array<{ value: ThemePreference; label: string; icon: ReactNode }> = [
    { value: 'light', label: 'Tema claro', icon: <Sun /> },
    { value: 'dark', label: 'Tema escuro', icon: <Moon /> },
    { value: 'system', label: 'Seguir sistema', icon: <Monitor /> },
  ];
  return (
    <div className="theme-toggle" role="group" aria-label="Tema">
      {options.map((option) => (
        <Tooltip key={option.value} content={option.label}>
          <button type="button" aria-label={option.label} aria-pressed={preference === option.value} onClick={() => onChange(option.value)}>
            {option.icon}
          </button>
        </Tooltip>
      ))}
    </div>
  );
}
