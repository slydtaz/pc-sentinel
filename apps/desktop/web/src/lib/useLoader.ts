import { useCallback, useEffect, useRef, useState } from 'react';

export type LoaderState<T> = {
  data: T | null;
  loading: boolean;
  error: string | null;
  reload: () => void;
  setData: (updater: T | ((current: T) => T)) => void;
};

export function useLoader<T>(loader: () => Promise<T>): LoaderState<T> {
  const loaderRef = useRef(loader);
  loaderRef.current = loader;
  const [data, setDataState] = useState<T | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [reloadKey, setReloadKey] = useState(0);

  useEffect(() => {
    let alive = true;
    setLoading(true);
    setError(null);
    loaderRef
      .current()
      .then((value) => {
        if (alive) setDataState(value);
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

  const reload = useCallback(() => setReloadKey((key) => key + 1), []);
  const setData = useCallback((updater: T | ((current: T) => T)) => {
    setDataState((current) => {
      if (typeof updater === 'function') {
        return (updater as (value: T) => T)(current as T);
      }
      return updater;
    });
  }, []);

  return { data, loading, error, reload, setData };
}
