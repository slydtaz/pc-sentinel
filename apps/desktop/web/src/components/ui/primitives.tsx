import * as CheckboxPrimitive from '@radix-ui/react-checkbox';
import * as PopoverPrimitive from '@radix-ui/react-popover';
import * as SelectPrimitive from '@radix-ui/react-select';
import * as SwitchPrimitive from '@radix-ui/react-switch';
import * as TabsPrimitive from '@radix-ui/react-tabs';
import * as TooltipPrimitive from '@radix-ui/react-tooltip';
import { cva, type VariantProps } from 'class-variance-authority';
import { Check, ChevronDown, ChevronRight, CircleHelp, LoaderCircle } from 'lucide-react';
import {
  useId,
  useState,
  type ButtonHTMLAttributes,
  type HTMLAttributes,
  type InputHTMLAttributes,
  type KeyboardEventHandler,
  type ReactNode,
} from 'react';
import { cn } from '../../lib/cn';

const buttonStyles = cva('ui-button', {
  variants: {
    variant: {
      primary: 'ui-button-primary',
      secondary: 'ui-button-secondary',
      danger: 'ui-button-danger',
      ghost: 'ui-button-ghost',
    },
    size: { sm: 'ui-button-sm', md: 'ui-button-md', lg: 'ui-button-lg' },
  },
  defaultVariants: { variant: 'secondary', size: 'md' },
});

export type ButtonProps = ButtonHTMLAttributes<HTMLButtonElement> &
  VariantProps<typeof buttonStyles> & { loading?: boolean };

export function Button({
  className,
  variant,
  size,
  loading = false,
  disabled,
  children,
  type = 'button',
  ...props
}: ButtonProps) {
  return (
    <button
      type={type}
      className={cn(buttonStyles({ variant, size }), loading && 'is-loading', className)}
      disabled={disabled || loading}
      aria-busy={loading || undefined}
      {...props}
    >
      {loading && (
        <span aria-hidden="true">
          <Spinner label="" />
        </span>
      )}
      {children}
    </button>
  );
}

export function IconButton({
  label,
  className,
  children,
  variant = 'ghost',
  ...props
}: ButtonHTMLAttributes<HTMLButtonElement> & {
  label: string;
  variant?: 'primary' | 'secondary' | 'danger' | 'ghost';
}) {
  return (
    <Button
      className={cn('ui-icon-button', className)}
      aria-label={label}
      title={label}
      variant={variant}
      size="md"
      {...props}
    >
      {children}
    </Button>
  );
}

export function Card({
  className,
  children,
  variant = 'default',
  ...props
}: HTMLAttributes<HTMLElement> & {
  children: ReactNode;
  variant?: 'default' | 'flat' | 'hero';
}) {
  return (
    <section
      className={cn('ui-card', variant === 'flat' && 'ui-card-flat', variant === 'hero' && 'ui-card-hero', className)}
      {...props}
    >
      {children}
    </section>
  );
}

export function CardHeader({
  title,
  icon,
  subtitle,
  action,
  headingLevel = 'h3',
}: {
  title: string;
  icon?: ReactNode;
  subtitle?: string;
  action?: ReactNode;
  headingLevel?: 'h2' | 'h3' | 'h4';
}) {
  const Heading = headingLevel;
  return (
    <header className="ui-card-header">
      <div>
        <Heading className="ui-card-title">
          {icon}
          {title}
        </Heading>
        {subtitle && <p className="ui-card-subtitle">{subtitle}</p>}
      </div>
      {action && <div className="row">{action}</div>}
    </header>
  );
}

export function Section({
  title,
  description,
  action,
  children,
  className,
}: {
  title: string;
  description?: string;
  action?: ReactNode;
  children: ReactNode;
  className?: string;
}) {
  return (
    <section className={cn('ui-section', className)}>
      <header className="ui-section-header">
        <div>
          <h2>{title}</h2>
          {description && <p>{description}</p>}
        </div>
        {action}
      </header>
      {children}
    </section>
  );
}

export function PageHeader({ title, description, actions }: { title: string; description?: string; actions?: ReactNode }) {
  return (
    <header className="ui-page-header">
      <div>
        <h1>{title}</h1>
        {description && <p>{description}</p>}
      </div>
      {actions && <div className="ui-page-actions">{actions}</div>}
    </header>
  );
}

export type Tone = 'ok' | 'warn' | 'error' | 'info' | 'neutral';

export function StatusPill({ tone = 'neutral', pulse, children }: { tone?: Tone; pulse?: boolean; children: ReactNode }) {
  return (
    <span className={cn('ui-status', `ui-status-${tone}`, pulse && 'ui-status-pulse')}>
      <i aria-hidden="true" />
      {children}
    </span>
  );
}

export function Badge({ tone = 'neutral', children }: { tone?: Tone; children: ReactNode }) {
  return <span className={cn('ui-badge', tone !== 'neutral' && `ui-badge-${tone}`)}>{children}</span>;
}

export function Stat({ label, value, detail, tone = 'neutral' }: { label: string; value: ReactNode; detail?: string; tone?: Tone }) {
  return (
    <div className="ui-stat">
      <span>{label}</span>
      <strong className={`ui-stat-${tone}`}>{value}</strong>
      {detail && <small>{detail}</small>}
    </div>
  );
}

export function Switch({
  checked,
  onCheckedChange,
  label,
  disabled = false,
}: {
  checked: boolean;
  onCheckedChange: (checked: boolean) => void;
  label: string;
  disabled?: boolean;
}) {
  return (
    <SwitchPrimitive.Root
      className="ui-switch"
      checked={checked}
      onCheckedChange={onCheckedChange}
      disabled={disabled}
      aria-label={label}
    >
      <SwitchPrimitive.Thumb className="ui-switch-thumb" />
    </SwitchPrimitive.Root>
  );
}

export function Checkbox({
  checked,
  onCheckedChange,
  label,
  disabled = false,
}: {
  checked: boolean;
  onCheckedChange: (checked: boolean) => void;
  label: string;
  disabled?: boolean;
}) {
  return (
    <label className={cn('ui-checkbox-row', disabled && 'is-disabled')}>
      <CheckboxPrimitive.Root
        className="ui-checkbox"
        checked={checked}
        onCheckedChange={(value) => onCheckedChange(value === true)}
        disabled={disabled}
        aria-label={label}
      >
        <CheckboxPrimitive.Indicator>
          <Check aria-hidden="true" />
        </CheckboxPrimitive.Indicator>
      </CheckboxPrimitive.Root>
      <span>{label}</span>
    </label>
  );
}

export function TextField({
  label,
  hint,
  error,
  className,
  id,
  type = 'text',
  ...props
}: InputHTMLAttributes<HTMLInputElement> & { label: string; hint?: string; error?: string }) {
  const generatedId = useId();
  const fieldId = id ?? generatedId;
  const hintId = `${fieldId}-hint`;
  return (
    <div className="ui-field">
      <label htmlFor={fieldId}>{label}</label>
      <input
        id={fieldId}
        type={type}
        className={cn('ui-input', error && 'is-error', className)}
        aria-invalid={Boolean(error)}
        aria-describedby={hint || error ? hintId : undefined}
        {...props}
      />
      {(hint || error) && (
        <small id={hintId} className={error ? 'ui-field-error' : undefined}>
          {error ?? hint}
        </small>
      )}
    </div>
  );
}

export function PasswordField(props: InputHTMLAttributes<HTMLInputElement> & { label: string; hint?: string; error?: string }) {
  return <TextField {...props} type="password" autoComplete="off" />;
}

export function SearchField({
  label,
  value,
  onChange,
  placeholder,
  shortcut,
  className,
  onKeyDown,
}: {
  label: string;
  value: string;
  onChange: (value: string) => void;
  placeholder?: string;
  shortcut?: string;
  className?: string;
  onKeyDown?: KeyboardEventHandler<HTMLInputElement>;
}) {
  const id = useId();
  return (
    <div className={cn('ui-search', className)}>
      <label htmlFor={id} className="sr-only">
        {label}
      </label>
      <SearchIcon />
      <input
        id={id}
        type="search"
        className="ui-input"
        value={value}
        onChange={(event) => onChange(event.target.value)}
        placeholder={placeholder}
        onKeyDown={onKeyDown}
      />
      {shortcut && <kbd>{shortcut}</kbd>}
    </div>
  );
}

function SearchIcon() {
  return (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" aria-hidden="true">
      <circle cx="11" cy="11" r="7" />
      <path d="m20 20-3.2-3.2" />
    </svg>
  );
}

export function SegmentedControl<T extends string>({
  label,
  value,
  onChange,
  options,
}: {
  label: string;
  value: T;
  onChange: (value: T) => void;
  options: Array<{ value: T; label: string }>;
}) {
  return (
    <div className="ui-segmented" role="group" aria-label={label}>
      {options.map((option) => (
        <button
          key={option.value}
          type="button"
          aria-pressed={value === option.value}
          onClick={() => onChange(option.value)}
        >
          {option.label}
        </button>
      ))}
    </div>
  );
}

export function ProgressBar({ value, label, indeterminate = false }: { value?: number; label: string; indeterminate?: boolean }) {
  if (indeterminate) {
    return (
      <div className="ui-progress ui-progress-indeterminate" role="progressbar" aria-label={label}>
        <span />
      </div>
    );
  }
  const safeValue = Math.max(0, Math.min(100, value ?? 0));
  return (
    <div
      className="ui-progress"
      role="progressbar"
      aria-label={label}
      aria-valuemin={0}
      aria-valuemax={100}
      aria-valuenow={Math.round(safeValue)}
    >
      <span style={{ transform: `scaleX(${safeValue / 100})` }} />
    </div>
  );
}

export function Spinner({ label }: { label: string }) {
  return <LoaderCircle className="ui-spinner" aria-label={label} role="status" />;
}

export function Skeleton({ className }: { className?: string }) {
  return <span className={cn('ui-skeleton', className)} aria-hidden="true" />;
}

export function SkeletonStack({ rows = 3 }: { rows?: number }) {
  return (
    <div className="stack-sm" aria-hidden="true">
      {Array.from({ length: rows }, (_, index) => (
        <Skeleton key={index} />
      ))}
    </div>
  );
}

export const Tabs = TabsPrimitive.Root;
export function TabsList({ className, ...props }: TabsPrimitive.TabsListProps) {
  return <TabsPrimitive.List className={cn('ui-tabs-list', className)} {...props} />;
}
export function TabsTrigger({ className, ...props }: TabsPrimitive.TabsTriggerProps) {
  return <TabsPrimitive.Trigger className={cn('ui-tabs-trigger', className)} {...props} />;
}
export function TabsContent({ className, ...props }: TabsPrimitive.TabsContentProps) {
  return <TabsPrimitive.Content className={cn('ui-tabs-content', className)} {...props} />;
}

export function InfoPopover({
  title,
  description,
  whatYouLose,
  recommendation,
}: {
  title: string;
  description: string;
  whatYouLose?: string;
  recommendation?: string;
}) {
  return (
    <PopoverPrimitive.Root>
      <PopoverPrimitive.Trigger asChild>
        <button type="button" className="ui-info" aria-label={`InformaÃ§Ãµes: ${title}`}>
          <CircleHelp aria-hidden="true" />
        </button>
      </PopoverPrimitive.Trigger>
      <PopoverPrimitive.Portal>
        <PopoverPrimitive.Content className="ui-popover" sideOffset={8} collisionPadding={12}>
          <strong>{title}</strong>
          <p>{description}</p>
          {whatYouLose && (
            <p>
              <b>O que vocÃª perde:</b> {whatYouLose}
            </p>
          )}
          {recommendation && (
            <p>
              <b>RecomendaÃ§Ã£o:</b> {recommendation}
            </p>
          )}
          <PopoverPrimitive.Arrow className="ui-popover-arrow" />
        </PopoverPrimitive.Content>
      </PopoverPrimitive.Portal>
    </PopoverPrimitive.Root>
  );
}

export function TooltipProvider({ children }: { children: ReactNode }) {
  return <TooltipPrimitive.Provider delayDuration={350}>{children}</TooltipPrimitive.Provider>;
}

export function Tooltip({ content, children }: { content: string; children: ReactNode }) {
  return (
    <TooltipPrimitive.Root>
      <TooltipPrimitive.Trigger asChild>{children}</TooltipPrimitive.Trigger>
      <TooltipPrimitive.Portal>
        <TooltipPrimitive.Content className="ui-tooltip" sideOffset={6} collisionPadding={10}>
          {content}
          <TooltipPrimitive.Arrow className="ui-tooltip-arrow" />
        </TooltipPrimitive.Content>
      </TooltipPrimitive.Portal>
    </TooltipPrimitive.Root>
  );
}

export function Select({
  label,
  value,
  onValueChange,
  options,
}: {
  label: string;
  value: string;
  onValueChange: (value: string) => void;
  options: Array<{ value: string; label: string }>;
}) {
  return (
    <SelectPrimitive.Root value={value} onValueChange={onValueChange}>
      <SelectPrimitive.Trigger className="ui-select" aria-label={label}>
        <SelectPrimitive.Value />
        <SelectPrimitive.Icon aria-hidden="true">
          <ChevronDown />
        </SelectPrimitive.Icon>
      </SelectPrimitive.Trigger>
      <SelectPrimitive.Portal>
        <SelectPrimitive.Content className="ui-select-content" position="popper" sideOffset={6}>
          <SelectPrimitive.Viewport>
            {options.map((option) => (
              <SelectPrimitive.Item className="ui-select-item" value={option.value} key={option.value}>
                <SelectPrimitive.ItemText>{option.label}</SelectPrimitive.ItemText>
                <SelectPrimitive.ItemIndicator>
                  <Check aria-hidden="true" />
                </SelectPrimitive.ItemIndicator>
              </SelectPrimitive.Item>
            ))}
          </SelectPrimitive.Viewport>
        </SelectPrimitive.Content>
      </SelectPrimitive.Portal>
    </SelectPrimitive.Root>
  );
}

export function KeyValue({ label, value }: { label: string; value: ReactNode }) {
  return (
    <div className="ui-key-value">
      <dt>{label}</dt>
      <dd>{value}</dd>
    </div>
  );
}

export function KeyValueList({ children }: { children: ReactNode }) {
  return <dl className="ui-kv">{children}</dl>;
}

export function CodeBlock({ children, label }: { children: string; label: string }) {
  return (
    <pre className="ui-code">
      <span>{label}</span>
      <code>{children}</code>
    </pre>
  );
}

export function Hint({
  children,
  tone = 'info',
}: {
  children: ReactNode;
  tone?: 'info' | 'warn' | 'error';
}) {
  return (
    <div className={cn('ui-hint', tone === 'warn' && 'ui-hint-warn', tone === 'error' && 'ui-hint-error')}>
      <CircleHelp aria-hidden="true" />
      <div>{children}</div>
    </div>
  );
}

export function Table({
  headers,
  rows,
  label,
  className,
}: {
  headers: string[];
  rows: ReactNode[][];
  label: string;
  className?: string;
}) {
  return (
    <div className={cn('ui-table-scroll', className)}>
      <table className="ui-table">
        <caption className="sr-only">{label}</caption>
        <thead>
          <tr>
            {headers.map((header) => (
              <th scope="col" key={header}>
                {header}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((row, index) => (
            <tr key={index}>
              {row.map((cell, cellIndex) => (
                <td key={`${index}-${cellIndex}`}>{cell}</td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export type ListItem = {
  id: string;
  label: ReactNode;
  meta?: ReactNode;
  side?: ReactNode;
  detail?: ReactNode;
};

export function ListBox({
  title,
  items,
  countLabel,
  expandedId,
  onExpandedChange,
}: {
  title: string;
  items: ListItem[];
  countLabel?: ReactNode;
  expandedId?: string | null;
  onExpandedChange?: (id: string | null) => void;
}) {
  const [internalExpanded, setInternalExpanded] = useState<string | null>(null);
  const expanded = expandedId === undefined ? internalExpanded : expandedId;
  const setExpanded = (id: string | null) => {
    if (onExpandedChange) onExpandedChange(id);
    else setInternalExpanded(id);
  };
  return (
    <section className="ui-listbox" aria-label={title}>
      <header>
        <span>{title}</span>
        <span>{countLabel ?? items.length}</span>
      </header>
      {items.map((item) => {
        const isOpen = expanded === item.id;
        return (
          <div className="ui-list-item" key={item.id}>
            {item.detail ? (
              <button
                type="button"
                aria-expanded={isOpen}
                onClick={() => setExpanded(isOpen ? null : item.id)}
              >
                <span className="ui-list-main">{item.label}</span>
                <span className="ui-list-side">
                  {item.side}
                  <ChevronRight className="ui-list-caret" aria-hidden="true" />
                </span>
              </button>
            ) : (
              <div className="ui-list-row">
                <span className="ui-list-main">{item.label}</span>
                <span className="ui-list-side">{item.side}</span>
              </div>
            )}
            {isOpen && item.detail && <div className="ui-list-detail">{item.detail}</div>}
          </div>
        );
      })}
    </section>
  );
}

export function EmptyState({
  title,
  description,
  action,
  icon,
  headingLevel = 'h2',
}: {
  title: string;
  description: string;
  action?: ReactNode;
  icon?: ReactNode;
  headingLevel?: 'h2' | 'h3' | 'h4';
}) {
  const Heading = headingLevel;
  return (
    <div className="ui-empty">
      <span aria-hidden="true">{icon ?? <CircleHelp />}</span>
      <Heading>{title}</Heading>
      <p>{description}</p>
      {action}
    </div>
  );
}

export function ErrorState({
  title = 'NÃ£o foi possÃ­vel carregar',
  description,
  onRetry,
  headingLevel = 'h2',
}: {
  title?: string;
  description: string;
  onRetry?: () => void;
  headingLevel?: 'h2' | 'h3' | 'h4';
}) {
  const Heading = headingLevel;
  return (
    <div className="ui-error" role="alert">
      <span aria-hidden="true">
        <CircleHelp />
      </span>
      <Heading>{title}</Heading>
      <p>{description}</p>
      {onRetry && <Button onClick={onRetry}>Tentar novamente</Button>}
    </div>
  );
}

