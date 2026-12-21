import { useCallback, useEffect, useState } from 'react';
import { MotionConfig } from 'motion/react';
import { ToastProvider, TooltipProvider } from '../components/ui';
import { AppShell, type TabId } from '../components/shell/AppShell';
import { SettingsProvider, TasksProvider, ThemeProvider } from './state';
import { useAsync } from '../lib/useAsync';
import { ipc, type AppInfo, type ProtectionItem } from '../lib/ipc';
import { TronScreen } from '../features/tron/TronScreen';
import { WindowsScreen } from '../features/windows/WindowsScreen';
import { BoosterScreen } from '../features/booster/BoosterScreen';
import { GamesScreen } from '../features/games/GamesScreen';
import { UpdatesScreen } from '../features/updates/UpdatesScreen';
import { AppsScreen } from '../features/apps/AppsScreen';
import { SettingsScreen } from '../features/settings/SettingsScreen';
import { Gallery } from '../features/gallery/Gallery';

const TABS: TabId[] = ['tron', 'windows', 'booster', 'games', 'updates', 'apps', 'settings'];

function initialTab(): TabId {
  const stored = window.localStorage.getItem('pcs.tab');
  return stored && TABS.includes(stored as TabId) ? (stored as TabId) : 'tron';
}

function SentinelApp() {
  const [tab, setTab] = useState<TabId>(initialTab);
  const appInfo = useAsync<AppInfo>(useCallback(() => ipc.appInfo(), []));
  const protection = useAsync<ProtectionItem[]>(useCallback(() => ipc.protection(), []));

  useEffect(() => {
    window.localStorage.setItem('pcs.tab', tab);
  }, [tab]);

  const admin = Boolean(appInfo.data?.admin);

  return (
    <AppShell tab={tab} onTabChange={setTab} appInfo={appInfo.data} protection={protection.data ?? []}>
      {tab === 'tron' && <TronScreen admin={admin} />}
      {tab === 'windows' && <WindowsScreen admin={admin} />}
      {tab === 'booster' && <BoosterScreen admin={admin} />}
      {tab === 'games' && <GamesScreen />}
      {tab === 'updates' && <UpdatesScreen admin={admin} />}
      {tab === 'apps' && <AppsScreen />}
      {tab === 'settings' && <SettingsScreen appInfo={appInfo.data} />}
    </AppShell>
  );
}

export function App() {
  const isGallery = typeof window !== 'undefined' && new URLSearchParams(window.location.search).get('gallery') === '1';
  return (
    <ThemeProvider>
      <MotionConfig reducedMotion="user">
      <ToastProvider>
        <TooltipProvider>
          {isGallery ? (
            <Gallery />
          ) : (
            <TasksProvider>
              <SettingsProvider>
                <SentinelApp />
              </SettingsProvider>
            </TasksProvider>
          )}
        </TooltipProvider>
      </ToastProvider>
      </MotionConfig>
    </ThemeProvider>
  );
}
