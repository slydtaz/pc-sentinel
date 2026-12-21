import * as CheckboxPrimitive from '@radix-ui/react-checkbox';
import * as DialogPrimitive from '@radix-ui/react-dialog';
import * as PopoverPrimitive from '@radix-ui/react-popover';
import * as SelectPrimitive from '@radix-ui/react-select';
import * as SwitchPrimitive from '@radix-ui/react-switch';
import * as TabsPrimitive from '@radix-ui/react-tabs';
import * as TooltipPrimitive from '@radix-ui/react-tooltip';
import { cva, type VariantProps } from 'class-variance-authority';
import { Check, ChevronDown, CircleHelp, LoaderCircle } from 'lucide-react';
import { useState, type ButtonHTMLAttributes, type InputHTMLAttributes, type ReactNode } from 'react';
import { cn } from '../../lib/cn';

const buttonStyles = cva('ui-button', {
  variants: {
    variant: { primary: 'ui-button-primary', secondary: 'ui-button-secondary', danger: 'ui-button-danger', ghost: 'ui-button-ghost' },
    size: { sm: 'ui-button-sm', md: 'ui-button-md', lg: 'ui-button-lg' },
  },
  defaultVariants: { variant: 'secondary', size: 'md' },
});

export type ButtonProps = ButtonHTMLAttributes<HTMLButtonElement> & VariantProps<typeof buttonStyles> & { loading?: boolean };

export function Button({ className, variant, size, loading = false, disabled, children, ...props }: ButtonProps) {
  return <button className={cn(buttonStyles({ variant, size }), className)} disabled={disabled || loading} aria-busy={loading || undefined} {...props}>{loading && <Spinner label="Carregando" />}{children}</button>;
}

export function IconButton({ label, className, children, ...props }: ButtonHTMLAttributes<HTMLButtonElement> & { label: string }) {
  return <Button className={cn('ui-icon-button', className)} aria-label={label} title={label} {...props}>{children}</Button>;
}

export function Card({ className, children }: { className?: string; children: ReactNode }) {
  return <section className={cn('ui-card', className)}>{children}</section>;
}

export function Section({ title, description, action, children, className }: { title: string; description?: string; action?: ReactNode; children: ReactNode; className?: string }) {
  return <section className={cn('ui-section', className)}><header className="ui-section-header"><div><h2>{title}</h2>{description && <p>{description}</p>}</div>{action}</header>{children}</section>;
}

export function PageHeader({ title, description, actions }: { title: string; description?: string; actions?: ReactNode }) {
  return <header className="ui-page-header"><div><h1>{title}</h1>{description && <p>{description}</p>}</div>{actions && <div className="ui-page-actions">{actions}</div>}</header>;
}

export function StatusPill({ tone = 'neutral', children }: { tone?: 'ok' | 'warn' | 'error' | 'info' | 'neutral'; children: ReactNode }) {
  return <span className={`ui-status ui-status-${tone}`}><i aria-hidden="true" />{children}</span>;
}

export function Stat({ label, value, detail, tone = 'neutral' }: { label: string; value: ReactNode; detail?: string; tone?: 'ok' | 'warn' | 'error' | 'info' | 'neutral' }) {
  return <div className="ui-stat"><span>{label}</span><strong className={`ui-stat-${tone}`}>{value}</strong>{detail && <small>{detail}</small>}</div>;
}

export function Switch({ checked, onCheckedChange, label, disabled = false }: { checked: boolean; onCheckedChange: (checked: boolean) => void; label: string; disabled?: boolean }) {
  return <SwitchPrimitive.Root className="ui-switch" checked={checked} onCheckedChange={onCheckedChange} disabled={disabled} aria-label={label}><SwitchPrimitive.Thumb className="ui-switch-thumb" /></SwitchPrimitive.Root>;
}

export function Checkbox({ checked, onCheckedChange, label, disabled = false }: { checked: boolean; onCheckedChange: (checked: boolean) => void; label: string; disabled?: boolean }) {
  return <label className={cn('ui-checkbox-row', disabled && 'is-disabled')}><CheckboxPrimitive.Root className="ui-checkbox" checked={checked} onCheckedChange={value => onCheckedChange(value === true)} disabled={disabled} aria-label={label}><CheckboxPrimitive.Indicator><Check aria-hidden="true" /></CheckboxPrimitive.Indicator></CheckboxPrimitive.Root><span>{label}</span></label>;
}

export function TextField({ label, hint, error, className, id, ...props }: InputHTMLAttributes<HTMLInputElement> & { label: string; hint?: string; error?: string }) {
  const fieldId = id ?? `field-${label.toLowerCase().replace(/[^a-z0-9]+/g, '-')}`;
  const hintId = `${fieldId}-hint`;
  return <div className="ui-field"><label htmlFor={fieldId}>{label}</label><input id={fieldId} className={cn('ui-input', error && 'is-error', className)} aria-invalid={Boolean(error)} aria-describedby={(hint || error) ? hintId : undefined} {...props} />{(hint || error) && <small id={hintId} className={error ? 'ui-field-error' : undefined}>{error ?? hint}</small>}</div>;
}

export function ProgressBar({ value, label }: { value: number; label: string }) {
  const safeValue = Math.max(0, Math.min(100, value));
  return <div className="ui-progress" role="progressbar" aria-label={label} aria-valuemin={0} aria-valuemax={100} aria-valuenow={safeValue}><span style={{ transform: `scaleX(${safeValue / 100})` }} /></div>;
}

export function Spinner({ label }: { label: string }) {
  return <LoaderCircle className="ui-spinner" aria-label={label} role="status" />;
}

export function Skeleton({ className }: { className?: string }) {
  return <span className={cn('ui-skeleton', className)} aria-hidden="true" />;
}

export const Tabs = TabsPrimitive.Root;
export function TabsList({ className, ...props }: TabsPrimitive.TabsListProps) { return <TabsPrimitive.List className={cn('ui-tabs-list', className)} {...props} />; }
export function TabsTrigger({ className, ...props }: TabsPrimitive.TabsTriggerProps) { return <TabsPrimitive.Trigger className={cn('ui-tabs-trigger', className)} {...props} />; }
export function TabsContent({ className, ...props }: TabsPrimitive.TabsContentProps) { return <TabsPrimitive.Content className={cn('ui-tabs-content', className)} {...props} />; }

export function InfoPopover({ title, description, whatYouLose, recommendation }: { title: string; description: string; whatYouLose?: string; recommendation?: string }) {
  return <PopoverPrimitive.Root><PopoverPrimitive.Trigger asChild><IconButton label={`Informações: ${title}`}><CircleHelp aria-hidden="true" /></IconButton></PopoverPrimitive.Trigger><PopoverPrimitive.Portal><PopoverPrimitive.Content className="ui-popover" sideOffset={8}><strong>{title}</strong><p>{description}</p>{whatYouLose && <p><b>O que você perde:</b> {whatYouLose}</p>}{recommendation && <p><b>Recomendação:</b> {recommendation}</p>}<PopoverPrimitive.Arrow className="ui-popover-arrow" /></PopoverPrimitive.Content></PopoverPrimitive.Portal></PopoverPrimitive.Root>;
}

export function Tooltip({ content, children }: { content: string; children: ReactNode }) {
  return <TooltipPrimitive.Provider delayDuration={350}><TooltipPrimitive.Root><TooltipPrimitive.Trigger asChild>{children}</TooltipPrimitive.Trigger><TooltipPrimitive.Portal><TooltipPrimitive.Content className="ui-tooltip" sideOffset={6}>{content}<TooltipPrimitive.Arrow className="ui-tooltip-arrow" /></TooltipPrimitive.Content></TooltipPrimitive.Portal></TooltipPrimitive.Root></TooltipPrimitive.Provider>;
}

export function Select({ label, value, onValueChange, options }: { label: string; value: string; onValueChange: (value: string) => void; options: Array<{ value: string; label: string }> }) {
  return <SelectPrimitive.Root value={value} onValueChange={onValueChange}><SelectPrimitive.Trigger className="ui-select" aria-label={label}><SelectPrimitive.Value /><SelectPrimitive.Icon aria-hidden="true"><ChevronDown /></SelectPrimitive.Icon></SelectPrimitive.Trigger><SelectPrimitive.Portal><SelectPrimitive.Content className="ui-select-content" position="popper"><SelectPrimitive.Viewport>{options.map(option => <SelectPrimitive.Item className="ui-select-item" value={option.value} key={option.value}><SelectPrimitive.ItemText>{option.label}</SelectPrimitive.ItemText><SelectPrimitive.ItemIndicator><Check aria-hidden="true" /></SelectPrimitive.ItemIndicator></SelectPrimitive.Item>)}</SelectPrimitive.Viewport></SelectPrimitive.Content></SelectPrimitive.Portal></SelectPrimitive.Root>;
}

export function Dialog({ title, description, open, onOpenChange, children }: { title: string; description?: string; open: boolean; onOpenChange: (open: boolean) => void; children: ReactNode }) {
  return <DialogPrimitive.Root open={open} onOpenChange={onOpenChange}><DialogPrimitive.Portal><DialogPrimitive.Overlay className="ui-dialog-overlay" /><DialogPrimitive.Content className="ui-dialog"><DialogPrimitive.Title>{title}</DialogPrimitive.Title>{description && <DialogPrimitive.Description>{description}</DialogPrimitive.Description>}{children}</DialogPrimitive.Content></DialogPrimitive.Portal></DialogPrimitive.Root>;
}

export function ConfirmDialog({ open, onOpenChange, title, description, confirmation, onConfirm }: { open: boolean; onOpenChange: (open: boolean) => void; title: string; description: string; confirmation?: 'CONFIRMAR' | 'APAGAR'; onConfirm: () => void }) {
  const [typed, setTyped] = useState('');
  const allowed = !confirmation || typed === confirmation;
  return <Dialog title={title} description={description} open={open} onOpenChange={value => { if (!value) setTyped(''); onOpenChange(value); }}><div className="ui-dialog-body">{confirmation && <TextField label={`Digite ${confirmation} para continuar`} value={typed} onChange={event => setTyped(event.target.value)} autoComplete="off" />}</div><div className="ui-dialog-actions"><Button onClick={() => onOpenChange(false)}>Cancelar</Button><Button variant="danger" disabled={!allowed} onClick={() => { if (allowed) { onConfirm(); onOpenChange(false); } }}>Confirmar ação</Button></div></Dialog>;
}

export function Sheet({ open, onOpenChange, title, children }: { open: boolean; onOpenChange: (open: boolean) => void; title: string; children: ReactNode }) {
  return <Dialog title={title} open={open} onOpenChange={onOpenChange}><div className="ui-sheet-body">{children}</div></Dialog>;
}

export function KeyValue({ label, value }: { label: string; value: ReactNode }) {
  return <div className="ui-key-value"><dt>{label}</dt><dd>{value}</dd></div>;
}

export function CodeBlock({ children, label }: { children: string; label: string }) {
  return <pre className="ui-code"><span>{label}</span><code>{children}</code></pre>;
}

export function Table({ headers, rows, label }: { headers: string[]; rows: ReactNode[][]; label: string }) {
  return <div className="ui-table-scroll"><table className="ui-table"><caption className="sr-only">{label}</caption><thead><tr>{headers.map(header => <th scope="col" key={header}>{header}</th>)}</tr></thead><tbody>{rows.map((row, index) => <tr key={index}>{row.map((cell, cellIndex) => <td key={`${index}-${cellIndex}`}>{cell}</td>)}</tr>)}</tbody></table></div>;
}

export function ListBox({ title, items }: { title: string; items: Array<{ id: string; label: string; detail?: ReactNode }> }) {
  const [expanded, setExpanded] = useState<string | null>(null);
  return <section className="ui-listbox" aria-label={title}><header>{title}<span>{items.length}</span></header>{items.map(item => <div className="ui-list-item" key={item.id}><button type="button" aria-expanded={expanded === item.id} onClick={() => setExpanded(expanded === item.id ? null : item.id)}>{item.label}<span aria-hidden="true">{expanded === item.id ? '−' : '+'}</span></button>{expanded === item.id && item.detail && <div className="ui-list-detail">{item.detail}</div>}</div>)}</section>;
}

export function TaskPill({ label, running }: { label: string; running: boolean }) {
  return <span className="ui-task-pill">{running && <Spinner label="Tarefa em andamento" />}{label}</span>;
}

export function TaskPopover({ open, onOpenChange, tasks }: { open: boolean; onOpenChange: (open: boolean) => void; tasks: Array<{ id: string; label: string; step: string; progress?: number }> }) {
  return <PopoverPrimitive.Root open={open} onOpenChange={onOpenChange}><PopoverPrimitive.Trigger asChild><Button aria-expanded={open}>Tarefas <span className="ui-task-count">{tasks.length}</span></Button></PopoverPrimitive.Trigger><PopoverPrimitive.Portal><PopoverPrimitive.Content className="ui-task-popover" side="bottom" align="end"><strong>Tarefas em andamento</strong>{tasks.length === 0 ? <p>Nenhuma tarefa ativa.</p> : tasks.map(task => <div className="ui-task" key={task.id}><span>{task.label}</span><small>{task.step}</small>{task.progress !== undefined && <ProgressBar value={task.progress} label={`Progresso de ${task.label}`} />}</div>)}</PopoverPrimitive.Content></PopoverPrimitive.Portal></PopoverPrimitive.Root>;
}

export function Toast({ title, description, tone = 'info' }: { title: string; description?: string; tone?: 'ok' | 'warn' | 'error' | 'info' }) {
  return <div className={`ui-toast ui-toast-${tone}`} role={tone === 'error' ? 'alert' : 'status'}><strong>{title}</strong>{description && <p>{description}</p>}</div>;
}

export function EmptyState({ title, description, action }: { title: string; description: string; action?: ReactNode }) {
  return <div className="ui-empty"><span aria-hidden="true">—</span><h2>{title}</h2><p>{description}</p>{action}</div>;
}

export function ErrorState({ title = 'Não foi possível carregar', description, onRetry }: { title?: string; description: string; onRetry?: () => void }) {
  return <div className="ui-error" role="alert"><h2>{title}</h2><p>{description}</p>{onRetry && <Button onClick={onRetry}>Tentar novamente</Button>}</div>;
}
