import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import { useToast } from '../components/ui';
import { ipc, isTauriRuntime, type SettingsPatch, type SettingsSnapshot } from '../lib/ipc';
import type { TaskInfo } from '../components/ui';

/* --------------------------------- Theme --------------------------------- */

export type ThemePreference = 'dark' | 'light' | 'system';

type ThemeContextValue = {
  preference: ThemePreference;
  resolved: 'dark' | 'light';
  setPreference: (value: ThemePreference) => void;
};

const ThemeContext = createContext<ThemeContextValue | null>(null);

function systemPrefersDark() {
  return typeof window !== 'undefined' && window.matchMedia('(prefers-color-scheme: dark)').matches;
}

function isTheme(value: unknown): value is ThemePreference {
  return value === 'light' || value === 'dark' || value === 'system';
}

export function ThemeProvider({ children }: { children: ReactNode }) {
  const [preference, setPreference] = useState<ThemePreference>(() => {
    const stored = typeof window !== 'undefined' ? window.localStorage.getItem('pcs.theme') : null;
    return isTheme(stored) ? stored : 'system';
  });
  const [systemDark, setSystemDark] = useState(systemPrefersDark);
  const userChanged = useRef(false);

  // No runtime Tauri o `config.json` e a fonte de verdade (o localStorage so
  // serve para pintar o tema antes da primeira leitura do backend).
  useEffect(() => {
    if (!isTauriRuntime()) return;
    let alive = true;
    void ipc
      .getSettings()
      .then((snapshot) => {
        if (!alive || userChanged.current || !isTheme(snapshot.theme)) return;
        setPreference(snapshot.theme);
        window.localStorage.setItem('pcs.theme', snapshot.theme);
      })
      .catch(() => {
        // Sem configuracao legivel, mantem o ultimo tema local sem inventar outro.
      });
    return () => {
      alive = false;
    };
  }, []);

  useEffect(() => {
    const media = window.matchMedia('(prefers-color-scheme: dark)');
    const listener = (event: MediaQueryListEvent) => setSystemDark(event.matches);
    media.addEventListener('change', listener);
    return () => media.removeEventListener('change', listener);
  }, []);

  const resolved: 'dark' | 'light' = preference === 'system' ? (systemDark ? 'dark' : 'light') : preference;

  useEffect(() => {
    document.documentElement.dataset.theme = resolved;
  }, [resolved]);

  const setPreferenceAndStore = useCallback((value: ThemePreference) => {
    userChanged.current = true;
    setPreference(value);
    window.localStorage.setItem('pcs.theme', value);
    if (isTauriRuntime()) {
      void ipc.saveSettings({ theme: value }).catch(() => {
        // O tema local ja foi aplicado; uma falha de escrita nao troca a interface.
      });
    }
  }, []);

  const value = useMemo(
    () => ({ preference, resolved, setPreference: setPreferenceAndStore }),
    [preference, resolved, setPreferenceAndStore],
  );
  return <ThemeContext.Provider value={value}>{children}</ThemeContext.Provider>;
}

export function useTheme() {
  const context = useContext(ThemeContext);
  if (!context) throw new Error('useTheme precisa estar dentro de ThemeProvider');
  return context;
}

/* --------------------------------- Tasks --------------------------------- */

export type StartTaskInput = {
  label: string;
  area: string;
  step: string;
  durationMs?: number;
  tone?: 'ok' | 'warn';
  doneTitle?: string;
  doneDescription?: string;
};

type TasksContextValue = {
  tasks: TaskInfo[];
  startTask: (input: StartTaskInput) => string;
  cancelTask: (id: string) => void;
};

const TasksContext = createContext<TasksContextValue | null>(null);

export function TasksProvider({ children }: { children: ReactNode }) {
  const toast = useToast();
  const [tasks, setTasks] = useState<TaskInfo[]>([]);
  const nextId = useRef(1);
  const timers = useRef(new Map<string, number>());
  const tasksRef = useRef<TaskInfo[]>([]);
  tasksRef.current = tasks;

  useEffect(
    () => () => {
      timers.current.forEach((timer) => window.clearInterval(timer));
    },
    [],
  );

  const cancelTask = useCallback(
    (id: string) => {
      const timer = timers.current.get(id);
      if (timer) window.clearInterval(timer);
      timers.current.delete(id);
      setTasks((current) => current.filter((task) => task.id !== id));
      toast.push({ title: 'Tarefa cancelada', tone: 'warn' });
    },
    [toast],
  );

  const startTask = useCallback(
    (input: StartTaskInput) => {
      const id = `task-${nextId.current++}`;
      const duration = input.durationMs ?? 5200;
      const started = Date.now();
      const task: TaskInfo = {
        id,
        label: input.label,
        area: input.area,
        step: input.step,
        progress: 4,
        elapsedSec: 0,
      };
      task.onCancel = () => cancelTask(id);
      setTasks((current) => [...current, task]);
      const timer = window.setInterval(() => {
        const elapsed = Date.now() - started;
        const ratio = Math.min(1, elapsed / duration);
        if (ratio >= 1) {
          window.clearInterval(timer);
          timers.current.delete(id);
          setTasks((current) => current.filter((item) => item.id !== id));
          toast.push({
            title: input.doneTitle ?? `${input.label} concluída`,
            description: input.doneDescription,
            tone: input.tone ?? 'ok',
          });
          return;
        }
        setTasks((current) =>
          current.map((item) =>
            item.id === id
              ? {
                  ...item,
                  progress: Math.round(ratio * 100),
                  elapsedSec: Math.floor(elapsed / 1000),
                  step: ratio > 0.65 ? `${input.step} · finalizando` : input.step,
                }
              : item,
          ),
        );
      }, 240);
      timers.current.set(id, timer);
      return id;
    },
    [cancelTask, toast],
  );

  const value = useMemo(() => ({ tasks, startTask, cancelTask }), [tasks, startTask, cancelTask]);
  return <TasksContext.Provider value={value}>{children}</TasksContext.Provider>;
}

export function useTasks() {
  const context = useContext(TasksContext);
  if (!context) throw new Error('useTasks precisa estar dentro de TasksProvider');
  return context;
}

/* -------------------------------- Settings -------------------------------- */

type SettingsContextValue = {
  settings: SettingsSnapshot | null;
  loading: boolean;
  error: string | null;
  reload: () => void;
  update: (partial: SettingsPatch) => Promise<void>;
};

const SettingsContext = createContext<SettingsContextValue | null>(null);

export function SettingsProvider({ children }: { children: ReactNode }) {
  const toast = useToast();
  const [settings, setSettings] = useState<SettingsSnapshot | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [reloadKey, setReloadKey] = useState(0);

  useEffect(() => {
    let alive = true;
    setLoading(true);
    setError(null);
    ipc
      .getSettings()
      .then((snapshot) => {
        if (alive) setSettings(snapshot);
      })
      .catch((cause: unknown) => {
        if (alive) setError(cause instanceof Error ? cause.message : String(cause));
      })
      .finally(() => {
        if (alive) setLoading(false);
      });
    return () => {
      alive = false;
    };
  }, [reloadKey]);

  const update = useCallback(
    async (partial: SettingsPatch) => {
      try {
        const saved = await ipc.saveSettings(partial);
        setSettings(saved);
        toast.ok('Configuração salva');
      } catch (cause) {
        toast.err('Não foi possível salvar', cause instanceof Error ? cause.message : String(cause));
      }
    },
    [toast],
  );

  const reload = useCallback(() => setReloadKey((key) => key + 1), []);

  const value = useMemo(() => ({ settings, loading, error, reload, update }), [settings, loading, error, reload, update]);
  return <SettingsContext.Provider value={value}>{children}</SettingsContext.Provider>;
}

export function useSettings() {
  const context = useContext(SettingsContext);
  if (!context) throw new Error('useSettings precisa estar dentro de SettingsProvider');
  return context;
}
