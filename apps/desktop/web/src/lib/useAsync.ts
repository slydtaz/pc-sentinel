import { useCallback, useEffect, useState } from 'react';

type AsyncState<T> = { data: T | null; loading: boolean; error: string | null };

export function useAsync<T>(loader: () => Promise<T>) {
  const [state, setState] = useState<AsyncState<T>>({ data: null, loading: true, error: null });
  const [tick, setTick] = useState(0);

  useEffect(() => {
    let alive = true;
    setState((current) => ({ ...current, loading: true, error: null }));
    loader()
      .then((data) => {
        if (alive) setState({ data, loading: false, error: null });
      })
      .catch((cause: unknown) => {
        if (alive) setState((current) => ({ data: current.data, loading: false, error: cause instanceof Error ? cause.message : String(cause) }));
      });
    return () => {
      alive = false;
    };
  }, [loader, tick]);

  const reload = useCallback(() => setTick((value) => value + 1), []);
  const setData = useCallback((updater: T | ((current: T) => T)) => {
    setState((current) => {
      if (current.data === null) return current;
      const next = typeof updater === 'function' ? (updater as (value: T) => T)(current.data) : updater;
      return { ...current, data: next };
    });
  }, []);

  return { ...state, reload, setData };
}
