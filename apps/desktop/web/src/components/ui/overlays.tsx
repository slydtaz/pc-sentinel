import * as DialogPrimitive from '@radix-ui/react-dialog';
import * as PopoverPrimitive from '@radix-ui/react-popover';
import { AnimatePresence, motion } from 'motion/react';
import {
  AlertTriangle,
  CheckCircle2,
  CircleAlert,
  Command,
  Info,
  Search,
  X,
} from 'lucide-react';
import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useId,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from 'react';
import { cn } from '../../lib/cn';
import { Button, IconButton, ProgressBar, Spinner, TextField } from './primitives';

/* ------------------------------ Dialog / Sheet ------------------------------ */

export function Dialog({
  title,
  description,
  open,
  onOpenChange,
  children,
  footer,
}: {
  title: string;
  description?: string;
  open: boolean;
  onOpenChange: (open: boolean) => void;
  children?: ReactNode;
  footer?: ReactNode;
}) {
  return (
    <DialogPrimitive.Root open={open} onOpenChange={onOpenChange}>
      <DialogPrimitive.Portal>
        <DialogPrimitive.Overlay className="ui-dialog-overlay" />
        <DialogPrimitive.Content className="ui-dialog">
          <DialogPrimitive.Title>{title}</DialogPrimitive.Title>
          {description && <DialogPrimitive.Description>{description}</DialogPrimitive.Description>}
          {children}
          {footer && <div className="ui-dialog-actions">{footer}</div>}
        </DialogPrimitive.Content>
      </DialogPrimitive.Portal>
    </DialogPrimitive.Root>
  );
}

export function ConfirmDialog({
  open,
  onOpenChange,
  title,
  description,
  confirmLabel = 'Confirmar ação',
  confirmation,
  tone = 'danger',
  onConfirm,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  title: string;
  description: string;
  confirmLabel?: string;
  confirmation?: 'CONFIRMAR' | 'APAGAR';
  tone?: 'primary' | 'danger';
  onConfirm: () => void;
}) {
  const [typed, setTyped] = useState('');
  useEffect(() => {
    if (!open) setTyped('');
  }, [open]);
  const allowed = !confirmation || typed.trim() === confirmation;
  return (
    <Dialog
      title={title}
      description={description}
      open={open}
      onOpenChange={(value) => {
        if (!value) setTyped('');
        onOpenChange(value);
      }}
      footer={
        <>
          <Button onClick={() => onOpenChange(false)}>Cancelar</Button>
          <Button
            variant={tone === 'danger' ? 'danger' : 'primary'}
            disabled={!allowed}
            onClick={() => {
              if (!allowed) return;
              onConfirm();
              onOpenChange(false);
            }}
          >
            {confirmLabel}
          </Button>
        </>
      }
    >
      {confirmation && (
        <div className="ui-dialog-body">
          <TextField
            label={`Digite ${confirmation} para continuar`}
            value={typed}
            onChange={(event) => setTyped(event.target.value)}
            autoComplete="off"
            placeholder={confirmation}
            hint="A ação só é liberada com a palavra exata."
          />
        </div>
      )}
    </Dialog>
  );
}

export function Sheet({
  open,
  onOpenChange,
  title,
  description,
  children,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  title: string;
  description?: string;
  children: ReactNode;
}) {
  return (
    <DialogPrimitive.Root open={open} onOpenChange={onOpenChange}>
      <DialogPrimitive.Portal>
        <DialogPrimitive.Overlay className="ui-dialog-overlay" />
        <DialogPrimitive.Content className="ui-sheet">
          <div className="row-between">
            <div>
              <DialogPrimitive.Title asChild>
                <h2>{title}</h2>
              </DialogPrimitive.Title>
              {description && <DialogPrimitive.Description className="muted">{description}</DialogPrimitive.Description>}
            </div>
            <DialogPrimitive.Close asChild>
              <IconButton label="Fechar">
                <X />
              </IconButton>
            </DialogPrimitive.Close>
          </div>
          <div className="ui-sheet-body">{children}</div>
        </DialogPrimitive.Content>
      </DialogPrimitive.Portal>
    </DialogPrimitive.Root>
  );
}

/* --------------------------------- Toasts --------------------------------- */

export type ToastTone = 'ok' | 'warn' | 'error' | 'info';
export type ToastItem = { id: number; title: string; description?: string; tone: ToastTone };

type ToastContextValue = {
  push: (toast: { title: string; description?: string; tone?: ToastTone }) => void;
  ok: (title: string, description?: string) => void;
  err: (title: string, description?: string) => void;
};

const ToastContext = createContext<ToastContextValue | null>(null);

export function ToastProvider({ children }: { children: ReactNode }) {
  const [toasts, setToasts] = useState<ToastItem[]>([]);
  const idRef = useRef(1);

  const dismiss = useCallback((id: number) => {
    setToasts((current) => current.filter((toast) => toast.id !== id));
  }, []);

  const push = useCallback(
    (toast: { title: string; description?: string; tone?: ToastTone }) => {
      const id = idRef.current++;
      const tone = toast.tone ?? 'info';
      setToasts((current) => [...current.slice(-3), { id, tone, title: toast.title, description: toast.description }]);
      window.setTimeout(() => dismiss(id), tone === 'error' ? 10000 : 6000);
    },
    [dismiss],
  );

  const value = useMemo<ToastContextValue>(
    () => ({
      push,
      ok: (title, description) => push({ title, description, tone: 'ok' }),
      err: (title, description) => push({ title, description, tone: 'error' }),
    }),
    [push],
  );

  return (
    <ToastContext.Provider value={value}>
      {children}
      <Toaster toasts={toasts} onDismiss={dismiss} />
    </ToastContext.Provider>
  );
}

export function useToast() {
  const context = useContext(ToastContext);
  if (!context) throw new Error('useToast precisa estar dentro de ToastProvider');
  return context;
}

function ToastIcon({ tone }: { tone: ToastTone }) {
  if (tone === 'ok') return <CheckCircle2 aria-hidden="true" />;
  if (tone === 'error') return <CircleAlert aria-hidden="true" />;
  if (tone === 'warn') return <AlertTriangle aria-hidden="true" />;
  return <Info aria-hidden="true" />;
}

export function Toaster({ toasts, onDismiss }: { toasts: ToastItem[]; onDismiss: (id: number) => void }) {
  return (
    <div className="ui-toaster" aria-live="polite" aria-relevant="additions">
      <AnimatePresence>
        {toasts.map((toast) => (
          <motion.div
            key={toast.id}
            layout
            initial={{ opacity: 0, y: 12, scale: 0.96 }}
            animate={{ opacity: 1, y: 0, scale: 1 }}
            exit={{ opacity: 0, x: 24, scale: 0.96 }}
            transition={{ duration: 0.22, ease: [0.2, 0.7, 0.2, 1] }}
            className={cn('ui-toast', `ui-toast-${toast.tone}`)}
            role="status"
          >
            <ToastIcon tone={toast.tone} />
            <div className="grow">
              <strong>{toast.title}</strong>
              {toast.description && <p>{toast.description}</p>}
            </div>
            <button type="button" className="ui-toast-close" aria-label="Fechar aviso" onClick={() => onDismiss(toast.id)}>
              <X size={16} aria-hidden="true" />
            </button>
          </motion.div>
        ))}
      </AnimatePresence>
    </div>
  );
}

export function ToastPreview({ title, description, tone = 'info' }: { title: string; description?: string; tone?: ToastTone }) {
  return (
    <div className={cn('ui-toast', `ui-toast-${tone}`)} role="status">
      <ToastIcon tone={tone} />
      <div>
        <strong>{title}</strong>
        {description && <p>{description}</p>}
      </div>
    </div>
  );
}

/* ------------------------------ Task popover ------------------------------ */

export type TaskInfo = {
  id: string;
  label: string;
  step: string;
  area: string;
  progress?: number;
  elapsedSec?: number;
  onCancel?: () => void;
};

export function TaskPopover({
  open,
  onOpenChange,
  tasks,
  trigger,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  tasks: TaskInfo[];
  trigger?: ReactNode;
}) {
  return (
    <PopoverPrimitive.Root open={open} onOpenChange={onOpenChange}>
      {trigger && <PopoverPrimitive.Trigger asChild>{trigger}</PopoverPrimitive.Trigger>}
      <PopoverPrimitive.Portal>
        <PopoverPrimitive.Content className="ui-task-popover" align="end" sideOffset={8} collisionPadding={12}>
          <div className="ui-task-popover-head">
            <strong>Tarefas em andamento</strong>
            <span className="ui-task-count">{tasks.length}</span>
          </div>
          {tasks.length === 0 ? (
            <p className="muted">Nenhuma tarefa ativa. Tarefas aparecem aqui somente quando você inicia uma ação.</p>
          ) : (
            tasks.map((task) => (
              <div className="ui-task" key={task.id}>
                <div className="ui-task-head">
                  <span>{task.label}</span>
                  <small>
                    {task.area}
                    {task.elapsedSec !== undefined ? ` · ${task.elapsedSec}s` : ''}
                  </small>
                </div>
                <small>{task.step}</small>
                {task.progress !== undefined ? (
                  <ProgressBar value={task.progress} label={`Progresso de ${task.label}`} />
                ) : (
                  <ProgressBar label={`Progresso de ${task.label}`} indeterminate />
                )}
                {task.onCancel && (
                  <div className="row" style={{ justifyContent: 'flex-end' }}>
                    <Button size="sm" variant="ghost" onClick={task.onCancel}>
                      Cancelar
                    </Button>
                  </div>
                )}
              </div>
            ))
          )}
        </PopoverPrimitive.Content>
      </PopoverPrimitive.Portal>
    </PopoverPrimitive.Root>
  );
}

/* ----------------------------- Command palette ----------------------------- */

export type CommandItem = {
  id: string;
  label: string;
  group: string;
  hint?: string;
  icon?: ReactNode;
  onSelect: () => void;
};

function getFocusable(container: HTMLElement | null): HTMLElement[] {
  if (!container) return [];
  return Array.from(
    container.querySelectorAll<HTMLElement>(
      'button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])',
    ),
  ).filter((el) => !el.hasAttribute('disabled') && el.getAttribute('aria-hidden') !== 'true');
}

export function CommandPalette({
  open,
  onOpenChange,
  items,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  items: CommandItem[];
}) {
  const [query, setQuery] = useState('');
  const [activeIndex, setActiveIndex] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);
  const dialogRef = useRef<HTMLDivElement>(null);
  const restoreFocusRef = useRef<HTMLElement | null>(null);
  const listId = useId();

  const filtered = useMemo(() => {
    const term = query.trim().toLowerCase();
    if (!term) return items;
    return items.filter((item) => `${item.label} ${item.group} ${item.hint ?? ''}`.toLowerCase().includes(term));
  }, [items, query]);

  useEffect(() => {
    if (!open) {
      setQuery('');
      setActiveIndex(0);
      const previous = restoreFocusRef.current;
      restoreFocusRef.current = null;
      if (previous && typeof previous.focus === 'function') previous.focus();
      return;
    }
    restoreFocusRef.current = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    const timer = window.setTimeout(() => inputRef.current?.focus(), 30);
    return () => window.clearTimeout(timer);
  }, [open]);

  useEffect(() => {
    setActiveIndex(0);
  }, [query]);

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        event.preventDefault();
        onOpenChange(false);
        return;
      }
      if (event.key !== 'Tab') return;
      const focusable = getFocusable(dialogRef.current);
      if (focusable.length === 0) return;
      const first = focusable[0];
      const last = focusable[focusable.length - 1];
      const active = document.activeElement as HTMLElement | null;
      if (event.shiftKey) {
        if (!active || active === first || !dialogRef.current?.contains(active)) {
          event.preventDefault();
          last.focus();
        }
      } else if (active === last) {
        event.preventDefault();
        first.focus();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [open, onOpenChange]);

  useEffect(() => {
    if (!open) return;
    const id = `${listId}-item-${activeIndex}`;
    const el = document.getElementById(id);
    el?.scrollIntoView?.({ block: 'nearest' });
  }, [activeIndex, listId, open]);

  if (!open) return null;

  const groups = Array.from(new Set(filtered.map((item) => item.group)));
  const activeId = filtered[activeIndex] ? `${listId}-item-${activeIndex}` : undefined;

  return (
    <div
      className="ui-command-overlay"
      role="dialog"
      aria-modal="true"
      aria-label="Paleta de comandos"
      onMouseDown={(event) => {
        if (event.target === event.currentTarget) onOpenChange(false);
      }}
    >
      <div className="ui-command" ref={dialogRef}>
        <div className="ui-command-input">
          <Search aria-hidden="true" />
          <input
            ref={inputRef}
            value={query}
            onChange={(event) => setQuery(event.target.value)}
            placeholder="Buscar áreas, ações e configurações…"
            aria-label="Buscar comandos"
            role="combobox"
            aria-expanded="true"
            aria-controls={`${listId}-listbox`}
            aria-activedescendant={activeId}
            onKeyDown={(event) => {
              if (event.key === 'Escape') {
                event.preventDefault();
                onOpenChange(false);
              } else if (event.key === 'ArrowDown') {
                event.preventDefault();
                setActiveIndex((index) => Math.min(filtered.length - 1, index + 1));
              } else if (event.key === 'ArrowUp') {
                event.preventDefault();
                setActiveIndex((index) => Math.max(0, index - 1));
              } else if (event.key === 'Enter' && filtered[activeIndex]) {
                event.preventDefault();
                filtered[activeIndex].onSelect();
                onOpenChange(false);
              } else if (event.key === 'Tab') {
                // handled by global trap while open
              }
            }}
          />
          <kbd>Esc</kbd>
        </div>
        <div className="ui-command-list" role="listbox" aria-label="Comandos" id={`${listId}-listbox`}>
          {filtered.length === 0 && <div className="ui-command-empty">Nenhum comando corresponde à busca.</div>}
          {groups.map((group) => (
            <div key={group}>
              <div className="ui-command-group">{group}</div>
              {filtered
                .filter((item) => item.group === group)
                .map((item) => {
                  const index = filtered.indexOf(item);
                  const optionId = `${listId}-item-${index}`;
                  return (
                    <button
                      id={optionId}
                      key={item.id}
                      type="button"
                      role="option"
                      aria-selected={index === activeIndex}
                      data-active={index === activeIndex}
                      className="ui-command-item"
                      onMouseEnter={() => setActiveIndex(index)}
                      onClick={() => {
                        item.onSelect();
                        onOpenChange(false);
                      }}
                    >
                      {item.icon ?? <Command aria-hidden="true" />}
                      <span>{item.label}</span>
                      {item.hint && <small>{item.hint}</small>}
                    </button>
                  );
                })}
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}

export function SpinnerButton({ label }: { label: string }) {
  return (
    <span className="row">
      <Spinner label={label} />
      {label}
    </span>
  );
}
