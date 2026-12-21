import { invoke as tauriInvoke } from '@tauri-apps/api/core';

export type Tone = 'ok' | 'warn' | 'error' | 'info' | 'neutral';

export function isTauriRuntime(): boolean {
  return typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window;
}

async function call<T>(command: string, args?: Record<string, unknown>): Promise<T> {
  if (!isTauriRuntime()) {
    return demoCall<T>(command, args);
  }
  return tauriInvoke<T>(command, args);
}

/* --------------------------------- Types --------------------------------- */

export type ProtectionItem = {
  id: 'defender' | 'tron' | 'jogos' | 'updates' | 'system';
  label: string;
  detail: string;
  status: Tone;
};

export type AppInfo = {
  version: string;
  admin: boolean;
  dataDir: string;
  configPath: string;
  migrationStatus: string;
  isDemo: boolean;
};

export type VtKeyState = 'readable' | 'unreadable' | 'missing';

export type VtKey = {
  id: string;
  label: string;
  enabled: boolean;
  state: VtKeyState;
  masked: string;
  usageToday: number;
  dailyBudget: number;
};

/** Interruptores do scan de jogos, persistidos em `config.json` (`scan_options`). */
export type ScanOptionsMap = Record<string, boolean>;

export type SettingsSnapshot = {
  tronAutoDetect: boolean;
  tronPath: string;
  tronDetected: boolean;
  tronDetectedVersion: string;
  hydraAutoDetect: boolean;
  hydraNeo: string;
  hydraElectron: string;
  hydraDirs: string[];
  vtDailyBudget: number;
  vtScanCap: number;
  vtAllowUpload: boolean;
  vtKeys: VtKey[];
  soundEnabled: boolean;
  soundSuccess: string;
  soundError: string;
  soundWav: string;
  autoCheckUpdates: boolean;
  autoUpdateApp: boolean;
  betaChannel: boolean;
  theme: 'dark' | 'light' | 'system';
};

export type TronOption = {
  id: string;
  label: string;
  flag: string;
  description: string;
  defaultOn: boolean;
  value: boolean;
  loses: string;
  warning?: boolean;
  group: string;
  /** `true` quando a opcao nao pode ser alternada pelo app (switch de linha de comando). */
  readOnly?: boolean;
};

export type TronSnapshot = {
  detected: boolean;
  version: string;
  packageDate: string;
  scriptVersion: string;
  folder: string;
  logPath: string;
  updateAvailable?: string;
  profiles: Array<{ id: string; name: string; builtin: boolean }>;
  activeProfile: string;
  options: TronOption[];
  lastRun?: { startedAt: string; duration: string; result: string; logExcerpt: string[] };
  history: Array<{ id: string; startedAt: string; profile: string; duration: string; result: string; tone: Tone }>;
};

export type WindowsSnapshot = {
  temp: {
    categories: Array<{ id: string; label: string; sizeMb: number; files: number; selected: boolean; needsAdmin: boolean }>;
    totalMb: number;
    lastRun?: { freedMb: number; deletedFiles: number; inUse: number; failures: number };
  };
  disks: Array<{ id: string; model: string; type: string; health: string; temperature: number; wear: number }>;
  events: Array<{ time: string; source: string; id: number; level: 'critical' | 'error'; summary: string }>;
  defender: { signaturesDays: number; activeThreats: number; status: string };
  tools: Array<{ id: string; name: string; description: string; requiresAdmin: boolean; danger?: boolean }>;
};

export type Tweak = {
  id: string;
  category: string;
  title: string;
  short: string;
  purpose: string;
  loses: string;
  risk: 'baixo' | 'medio' | 'alto';
  requiresAdmin: boolean;
  applied: boolean;
  receipt?: string;
};

export type BoosterSnapshot = {
  health: { ramFreeMb: number; diskFreeGb: number; startupItems: number; defender: string };
  referenceAt: string;
  tweaks: Tweak[];
  startup: Array<{ id: string; name: string; command: string; source: string; enabled: boolean }>;
  startupWarning?: string;
};

export type Game = {
  id: string;
  title: string;
  sizeGb?: number;
  path?: string;
  installed: boolean;
};

export type GameScanResult = {
  id: string;
  title: string;
  verdict: string;
  tone: Tone;
  finishedAt: string;
  files: number;
  hashes: number;
  vtCovered: number;
  defenderRan: boolean;
  findings: number;
  summary: string[];
};

export type GamesSnapshot = {
  library: { installed: Game[]; orphans: Array<{ id: string; title: string; sizeGb: number; reason: string }>; notInstalled: number };
  scanOptions: Array<{ id: string; label: string; short: string; description: string; loses: string; defaultOn: boolean }>;
  results: GameScanResult[];
  history: Array<{ id: string; game: string; startedAt: string; verdict: string; tone: Tone }>;
  falsePositives: Array<{ id: string; game: string; rule: string; acceptedAt: string }>;
};

export type UpdatesSnapshot = {
  lastCheck: string;
  components: Array<{ id: string; name: string; current: string; latest: string; status: string; tone: Tone; action?: string; note?: string }>;
  details: Array<{ id: string; name: string; detail: string; status: Tone }>;
};

export type InstalledApp = {
  id: string;
  name: string;
  publisher: string;
  version: string;
  scope: 'Usuário' | 'Máquina';
  sizeMb?: number;
};

export type BackupResult = { path: string };

/** Resultado de uma acao do backend (booster, ferramentas do Windows). */
export type ActionResult = { ok: boolean; title: string; description: string };

/** Resultado do teste de uma chave do VirusTotal. */
export type KeyTestResult = { ok: boolean; detail: string };

/** Chave do VirusTotal com o estado da cota e da mascara (nunca o segredo). */
export type StartupToggleResult = { enabled: boolean; receiptId: string };

/** Execucao do Tron iniciada pelo app. */
export type TronStartResult = { pid: number; profile: string; dryRun: boolean; logPath: string };

/** Linhas novas do log do Tron (somente leitura, com cursor de byte). */
export type TronLogTail = { lines: string[]; offset: number; running: boolean };

/** Patch parcial de configuracao (inclui os interruptores do scan de jogos). */
export type SettingsPatch = Partial<SettingsSnapshot> & { scanOptions?: ScanOptionsMap };

/* --------------------------------- Demo data --------------------------------- */

const demoProtection: ProtectionItem[] = [
  { id: 'defender', label: 'Defender', detail: 'Assinaturas atualizadas há 1 dia', status: 'ok' },
  { id: 'tron', label: 'Tron', detail: 'TronScript v12.0.8 detectado', status: 'ok' },
  { id: 'jogos', label: 'Jogos', detail: 'Último scan: Limpo', status: 'ok' },
  { id: 'updates', label: 'Atualizações', detail: '2 componentes com atualização', status: 'warn' },
  { id: 'system', label: 'Sistema', detail: 'Nenhum evento crítico em 14 dias', status: 'ok' },
];

let demoSettings: SettingsSnapshot = {
  tronAutoDetect: true,
  tronPath: 'C:\\Ferramentas\\tron',
  tronDetected: true,
  tronDetectedVersion: '12.0.8',
  hydraAutoDetect: true,
  hydraNeo: 'C:\\Users\\MARY\\AppData\\Local\\Hydra\\Neo',
  hydraElectron: 'C:\\Users\\MARY\\AppData\\Local\\Programs\\Hydra Launcher',
  hydraDirs: ['D:\\Jogos', 'C:\\Games'],
  vtDailyBudget: 450,
  vtScanCap: 250,
  vtAllowUpload: false,
  vtKeys: [
    { id: 'k1', label: 'Conta principal', enabled: true, state: 'readable', masked: 'ab12••••••••••9f3c', usageToday: 42, dailyBudget: 450 },
    { id: 'k2', label: 'Conta reserva', enabled: true, state: 'unreadable', masked: '—', usageToday: 18, dailyBudget: 450 },
    { id: 'k3', label: 'Chave antiga', enabled: false, state: 'missing', masked: '—', usageToday: 0, dailyBudget: 450 },
  ],
  soundEnabled: true,
  soundSuccess: 'Asterisk',
  soundError: 'Exclamation',
  soundWav: '',
  autoCheckUpdates: true,
  autoUpdateApp: false,
  betaChannel: true,
  theme: 'dark',
};

const demoApps: InstalledApp[] = [
  { id: '7zip', name: '7-Zip 24.09 (x64)', publisher: 'Igor Pavlov', version: '24.09', scope: 'Máquina', sizeMb: 6 },
  { id: 'steam', name: 'Steam', publisher: 'Valve Corporation', version: '2.10.91.91', scope: 'Máquina', sizeMb: 1280 },
  { id: 'hydra', name: 'Hydra Launcher', publisher: 'Los Broxas', version: '4.4.3', scope: 'Usuário', sizeMb: 312 },
  { id: 'vscode', name: 'Microsoft Visual Studio Code', publisher: 'Microsoft Corporation', version: '1.99.0', scope: 'Usuário', sizeMb: 420 },
  { id: 'git', name: 'Git', publisher: 'The Git Development Community', version: '2.48.1', scope: 'Máquina', sizeMb: 318 },
  { id: 'firefox', name: 'Mozilla Firefox', publisher: 'Mozilla', version: '134.0', scope: 'Máquina', sizeMb: 210 },
  { id: 'vlc', name: 'VLC media player', publisher: 'VideoLAN', version: '3.0.21', scope: 'Máquina', sizeMb: 172 },
  { id: 'node', name: 'Node.js', publisher: 'OpenJS Foundation', version: '24.19.0', scope: 'Máquina', sizeMb: 98 },
];

const demoTron: TronSnapshot = {
  detected: true,
  version: '12.0.8',
  packageDate: '2025-01-09',
  scriptVersion: '1.2.3',
  folder: 'C:\\Ferramentas\\tron',
  logPath: 'C:\\logs\\tron\\tron.log',
  updateAvailable: '13.0.0',
  profiles: [
    { id: 'padrão', name: 'Padrão', builtin: true },
    { id: 'agressivo', name: 'Agressivo', builtin: true },
    { id: 'meu', name: 'Meu perfil', builtin: false },
  ],
  activeProfile: 'padrão',
  options: [
    { id: 'auto', label: 'Execução automática', flag: '-a', description: 'Roda o Tron sem tela de boas-vindas/perguntas; implica aceitar a EULA.', defaultOn: false, value: true, loses: 'só precisa confirmar na tela.', group: 'Execução' },
    { id: 'reboot', label: 'Reinício automático (15 s)', flag: '-r', description: 'Reinicia o PC ao final da execução.', defaultOn: false, value: false, loses: 'o reinício automático, nada mais.', group: 'Execução' },
    { id: 'debloat', label: 'Pular debloat', flag: '-sdb', description: 'Pula a remoção de bloatware OEM; implica preservar apps Metro.', defaultOn: false, value: false, loses: 'a remoção dos apps de fábrica.', warning: true, group: 'Limpeza' },
    { id: 'skipupdates', label: 'Pular atualizações do Windows', flag: '-sdu', description: 'Não instala atualizações do Windows durante o Tron.', defaultOn: false, value: false, loses: 'a atualização automática do Windows no pacote.', warning: true, group: 'Limpeza' },
    { id: 'nodefender', label: 'Não mexer no Defender', flag: '-sdd', description: 'Evita alterar configurações do Microsoft Defender.', defaultOn: false, value: true, loses: 'nada; apenas mantém o Defender como está.', group: 'Segurança' },
    { id: 'network', label: 'Reparar rede', flag: '-snp', description: 'Executa reset de Winsock e limpeza de cache DNS.', defaultOn: true, value: true, loses: 'o reset de rede; faça backup de perfis de VPN.', group: 'Rede' },
  ],
  lastRun: {
    startedAt: '20/12/2026 09:12',
    duration: '21 min 44 s',
    result: 'Concluído com 3 avisos',
    logExcerpt: ['[OK] Estágio 1 - Rede finalizada', '[WARN] Estágio 3 - 2 apps protegidos não removidos', '[OK] Estágio 7 - Limpeza concluída'],
  },
  history: [
    { id: '1', startedAt: '20/12/2026 09:12', profile: 'Padrão', duration: '21 min', result: 'Concluído', tone: 'ok' },
    { id: '2', startedAt: '12/12/2026 22:40', profile: 'Meu perfil', duration: '18 min', result: 'Cancelado pelo usuário', tone: 'warn' },
    { id: '3', startedAt: '28/11/2026 08:03', profile: 'Agressivo', duration: '32 min', result: 'Concluído com avisos', tone: 'warn' },
  ],
};

const demoWindows: WindowsSnapshot = {
  temp: {
    categories: [
      { id: 'user-temp', label: 'Temporários do usuário (%TEMP%)', sizeMb: 612.4, files: 4820, selected: true, needsAdmin: false },
      { id: 'win-temp', label: 'Temporários do Windows', sizeMb: 104.8, files: 1203, selected: true, needsAdmin: true },
      { id: 'thumb', label: 'Cache de miniaturas', sizeMb: 28.2, files: 144, selected: false, needsAdmin: false },
      { id: 'crash', label: 'Relatórios de falhas (WER)', sizeMb: 11.6, files: 38, selected: true, needsAdmin: false },
      { id: 'prefetch', label: 'Prefetch', sizeMb: 4.1, files: 96, selected: false, needsAdmin: true },
    ],
    totalMb: 761.1,
    lastRun: { freedMb: 3720, deletedFiles: 16603, inUse: 17, failures: 0 },
  },
  disks: [
    { id: 'nvme0', model: 'SSD NVMe 1 TB', type: 'NVMe', health: 'OK', temperature: 38, wear: 3 },
    { id: 'hdd1', model: 'HDD Seagate 2 TB', type: 'HDD', health: 'OK', temperature: 34, wear: 0 },
  ],
  events: [
    { time: '20/12 08:41', source: 'Service Control Manager', id: 7031, level: 'error', summary: 'O serviço Windows Search terminou inesperadamente (1ª vez).' },
    { time: '19/12 23:02', source: 'Kernel-Power', id: 41, level: 'critical', summary: 'O sistema reiniciou sem desligamento correto.' },
    { time: '18/12 14:10', source: 'Disk', id: 153, level: 'error', summary: 'Operação de E/S foi repetida em disco lógico.' },
  ],
  defender: { signaturesDays: 1, activeThreats: 0, status: 'Ativo e atualizado' },
  tools: [
    { id: 'sig', name: 'Atualizar assinaturas do Defender', description: 'Baixa definições novas pelo MpCmdRun.', requiresAdmin: true },
    { id: 'quick', name: 'Scan rápido', description: 'Verifica áreas de inicialização e memória.', requiresAdmin: true },
    { id: 'full', name: 'Scan completo', description: 'Verifica todos os discos fixos.', requiresAdmin: true },
    { id: 'dism', name: 'Reparar imagem (DISM)', description: 'Restaura a saúde da imagem do Windows.', requiresAdmin: true, danger: true },
    { id: 'sfc', name: 'Verificar arquivos do sistema (SFC)', description: 'Compara arquivos protegidos com o cache.', requiresAdmin: true, danger: true },
    { id: 'winsock', name: 'Resetar Winsock', description: 'Reinicia a pilha de rede; exige reinício.', requiresAdmin: true, danger: true },
  ],
};

const demoBooster: BoosterSnapshot = {
  health: { ramFreeMb: 6144, diskFreeGb: 84.2, startupItems: 9, defender: 'Ativo' },
  referenceAt: '20/12/2026 18:20',
  tweaks: [
    { id: 'transparency', category: 'Interface', title: 'Desativar transparência', short: 'Remove o efeito acrílico do Windows', purpose: 'Desliga a transparência para reduzir composição na GPU.', loses: 'apenas o efeito visual translúcido.', risk: 'baixo', requiresAdmin: false, applied: true, receipt: '20261220-181900-transparency' },
    { id: 'animations', category: 'Interface', title: 'Reduzir animações do sistema', short: 'Menos transições na barra de tarefas e janelas', purpose: 'Diminui animações de janelas.', loses: 'suavidade visual nas janelas.', risk: 'baixo', requiresAdmin: false, applied: false },
    { id: 'telemetry', category: 'Privacidade', title: 'Desligar DiagTrack', short: 'Telemetria de diagnóstico', purpose: 'Desliga o serviço de dados de diagnóstico.', loses: 'telemetria e alguns insights; jogos e updates seguem normais.', risk: 'baixo', requiresAdmin: true, applied: true, receipt: '20261219-215314-svc_dmwappush' },
    { id: 'throttling', category: 'Rede', title: 'Remover limite de rede (reservável)', short: 'Libera a reserva de 20% do QoS', purpose: 'Remove a reserva de banda do Agendador de Pacotes.', loses: 'nada comprovado em uso doméstico.', risk: 'medio', requiresAdmin: true, applied: false },
    { id: 'hibernation', category: 'Energia', title: 'Desligar hibernação', short: 'Remove hiberfil.sys e libera disco', purpose: 'Desativa hibernação e início rápido.', loses: 'hibernar e o início rápido.', risk: 'medio', requiresAdmin: true, applied: false },
    { id: 'search', category: 'Serviços', title: 'Desligar Windows Search', short: 'Indexação lenta ao desligar', purpose: 'Desliga o serviço WSearch.', loses: 'busca rápida no Explorador, Iniciar e Outlook.', risk: 'alto', requiresAdmin: true, applied: false },
  ],
  startup: [
    { id: 'onedrive', name: 'OneDrive', command: 'C:\\Program Files\\Microsoft OneDrive\\OneDrive.exe /background', source: 'HKCU Run', enabled: true },
    { id: 'steam', name: 'Steam', command: 'C:\\Program Files (x86)\\Steam\\steam.exe -silent', source: 'HKCU Run', enabled: true },
    { id: 'discord', name: 'Discord', command: 'C:\\Users\\MARY\\AppData\\Local\\Discord\\Update.exe --processStart', source: 'HKCU Run', enabled: false },
    { id: 'security', name: 'Windows Security notification', command: 'SecurityHealthSystray.exe', source: 'HKLM Run', enabled: true },
  ],
};

const demoGames: GamesSnapshot = {
  library: {
    installed: [
      { id: 'plague', title: 'Plague Inc: Evolved', sizeGb: 1.51, path: 'D:\\Jogos\\Plague Inc Evolved', installed: true },
      { id: 'ultrakill', title: 'ULTRAKILL', sizeGb: 3.66, path: 'D:\\Jogos\\ULTRAKILL', installed: true },
      { id: 'undertale', title: 'Undertale', sizeGb: 0.21, path: 'D:\\Jogos\\Undertale', installed: true },
    ],
    orphans: [
      { id: 'orphan1', title: 'Hades (restos)', sizeGb: 0.84, reason: 'Pasta de saves sem executável correspondente' },
      { id: 'orphan2', title: 'Cuphead (restos)', sizeGb: 0.12, reason: 'Cache de shaders em AppData' },
    ],
    notInstalled: 20,
  },
  scanOptions: [
    { id: 'vt', label: 'Verificar arquivos no VirusTotal', short: 'Sim = consulta hashes; Não = pula', description: 'Consulta os hashes SHA-256 dos arquivos no VirusTotal.', loses: 'a reputação na nuvem e detecções que o Defender local não conhece.', defaultOn: true },
    { id: 'defender', label: 'Microsoft Defender (MpCmdRun)', short: 'Somente detectar (sem remediar)', description: 'Roda MpCmdRun -Scan -ScanType 3 na pasta do jogo.', loses: 'a varredura local do Defender.', defaultOn: true },
    { id: 'deps', label: 'Dependências e ativação', short: 'Imports, DLLs, URLs e scripts', description: 'Analisa imports, dependências e indicadores de ativação.', loses: 'o mapa de dependências e DLLs suspeitas.', defaultOn: true },
    { id: 'authenticode', label: 'Assinatura Authenticode', short: 'Valida assinatura de executáveis', description: 'Verifica assinaturas digitais dos binários.', loses: 'a checagem de assinatura.', defaultOn: true },
  ],
  results: [
    {
      id: 'r1', title: 'Plague Inc: Evolved', verdict: 'Limpo', tone: 'ok', finishedAt: '20/12/2026 16:16', files: 188, hashes: 188, vtCovered: 188, defenderRan: true, findings: 0,
      summary: ['Nenhum indicador de risco encontrado.', 'Todos os hashes consultados no VirusTotal sem detecções.', 'Dependências de runtime estão presentes.'],
    },
    {
      id: 'r2', title: 'ULTRAKILL', verdict: 'Informativo', tone: 'warn', finishedAt: '20/12/2026 16:05', files: 204, hashes: 204, vtCovered: 196, defenderRan: true, findings: 4,
      summary: ['DLLs pontuadas não são dupla extensão.', 'PE com assinatura válida e extensão incomum: baixo risco.', 'Regras de persistência e execução remota de binários assinados: informativas.'],
    },
  ],
  history: [
    { id: 'h1', game: 'Plague Inc: Evolved', startedAt: '20/12/2026 16:05', verdict: 'Limpo', tone: 'ok' },
    { id: 'h2', game: 'ULTRAKILL', startedAt: '20/12/2026 15:58', verdict: 'Informativo', tone: 'warn' },
    { id: 'h3', game: 'Undertale', startedAt: '19/12/2026 21:02', verdict: 'Limpo', tone: 'ok' },
  ],
  falsePositives: [{ id: 'fp1', game: 'ULTRAKILL', rule: 'assinado_extensao_incomum', acceptedAt: '20/12/2026 16:10' }],
};

const demoUpdates: UpdatesSnapshot = {
  lastCheck: '20/12/2026 18:45',
  components: [
    { id: 'tron', name: 'TronScript', current: '12.0.8', latest: '13.0.0', status: 'Atualização disponível', tone: 'warn', note: 'A aplicação de atualizações ainda não está conectada nesta build.' },
    { id: 'pc_sentinel', name: 'PC Sentinel (este app)', current: '1.4.0-beta.1', latest: '1.4.0-beta.2', status: 'Atualização disponível', tone: 'warn', note: 'Prévia: a atualização real funciona apenas no app desktop.' },
    { id: 'defender', name: 'Definições do Defender', current: '1.427.0', latest: '1.427.0', status: 'Em dia', tone: 'ok' },
    { id: 'hydra-neo', name: 'Hydra Neo (nativo)', current: '5.0.2', latest: '5.0.3', status: 'Atualização disponível', tone: 'warn', note: 'Atualize pelo próprio launcher.' },
    { id: 'hydra-electron', name: 'Hydra Launcher (Electron)', current: '4.4.3', latest: '4.4.3', status: 'Em dia', tone: 'ok', note: 'Atualize pelo próprio launcher.' },
    { id: 'windows', name: 'Windows 11 23H2', current: '22631', latest: 'Suporte até 2025-11', status: 'Informativo', tone: 'info', note: 'Consulte o ciclo de vida no site da Microsoft.' },
  ],
  details: [
    { id: 'd1', name: 'TronScript', detail: 'Pacote 2025-01-09 · script 1.2.3 · atualização v13.0.0 disponível', status: 'warn' },
    { id: 'd2', name: 'Defender', detail: 'Assinaturas de 20/12/2026 · versão 1.427.0', status: 'ok' },
    { id: 'd3', name: 'Rust / PowerShell', detail: 'Rust 1.99.1 · PowerShell 7.5.0', status: 'info' },
    { id: 'd4', name: 'PC Sentinel', detail: 'Versão atual 1.4.0-beta.1 · canal beta ativado', status: 'info' },
  ],
};

/* ------------------------------ Demo dispatch ------------------------------ */

const demoAppsCopy = [...demoApps];
let demoTaskSeed = 1;
let demoOptions: TronOption[] = [...demoTron.options];

function demoCall<T>(command: string, args?: Record<string, unknown>): Promise<T> {
  const value = (() => {
    switch (command) {
      case 'app_info':
        return {
          version: '1.4.0-beta.1',
          admin: false,
          dataDir: '%LOCALAPPDATA%\\PCSentinel\\data',
          configPath: '%LOCALAPPDATA%\\PCSentinel\\data\\config.json',
          migrationStatus: 'Migração concluída: 26 arquivo(s) copiado(s)/mesclado(s).',
          isDemo: true,
        } satisfies AppInfo;
      case 'protection_snapshot':
        return demoProtection;
      case 'settings_get':
        return demoSettings;
      case 'settings_save':
        demoSettings = { ...demoSettings, ...(args?.settings as Partial<SettingsSnapshot>) };
        return demoSettings;
      case 'vt_replace_key': {
        const id = String(args?.id ?? '');
        const secret = String(args?.secret ?? '').trim();
        if (!secret) throw new Error('A chave não pode ficar vazia.');
        demoSettings = {
          ...demoSettings,
          vtKeys: demoSettings.vtKeys.map((key) =>
            key.id === id
              ? { ...key, state: 'readable', masked: `${secret.slice(0, 2)}••••••••${secret.slice(-4)}` }
              : key,
          ),
        };
        return true;
      }
      case 'vt_add_key': {
        const label = String(args?.label ?? 'Nova chave');
        const secret = String(args?.secret ?? '').trim();
        if (!secret) throw new Error('Informe a chave de API.');
        const id = `k${demoSettings.vtKeys.length + 1}`;
        demoSettings = {
          ...demoSettings,
          vtKeys: [...demoSettings.vtKeys, { id, label, enabled: true, state: 'readable', masked: `${secret.slice(0, 2)}••••••••`, usageToday: 0, dailyBudget: demoSettings.vtDailyBudget }],
        };
        return id;
      }
      case 'vt_remove_key':
        demoSettings = { ...demoSettings, vtKeys: demoSettings.vtKeys.filter((key) => key.id !== args?.id) };
        return true;
      case 'vt_set_key_enabled':
        demoSettings = {
          ...demoSettings,
          vtKeys: demoSettings.vtKeys.map((key) => (key.id === args?.id ? { ...key, enabled: Boolean(args?.enabled) } : key)),
        };
        return true;
      case 'vt_test_key': {
        const key = demoSettings.vtKeys.find((item) => item.id === args?.id);
        if (!key || key.state !== 'readable') throw new Error('Chave ilegível — re-digite antes de testar.');
        return { ok: true, detail: 'Conta válida · quota restante estimada: 408' };
      }
      case 'backup_export': {
        const include = Boolean(args?.includeSecrets);
        return { path: `%LOCALAPPDATA%\\PCSentinel\\backup-demo-${Date.now()}.json (${include ? 'com blobs DPAPI' : 'sem segredos'})` } satisfies BackupResult;
      }
      case 'backup_import':
        return demoSettings;
      case 'tron_snapshot':
        return { ...demoTron, options: demoOptions };
      case 'tron_save_option': {
        const id = String(args?.id ?? '');
        demoOptions = demoOptions.map((option) => (option.id === id ? { ...option, value: !option.value } : option));
        return { ...demoTron, options: demoOptions };
      }
      case 'windows_snapshot':
        return demoWindows;
      case 'windows_temp_analyze':
        return demoWindows.temp;
      case 'windows_temp_clean':
        return { freedMb: demoWindows.temp.categories.filter((category) => category.selected).reduce((sum, category) => sum + category.sizeMb, 0), deletedFiles: 5800, inUse: 17, failures: 0 };
      case 'booster_snapshot':
        return demoBooster;
      case 'booster_apply':
        return { ok: true, title: 'Tweak registrado', description: `Recibo criado em data/backups para ${String(args?.id)}.` };
      case 'booster_revert':
        return { ok: true, title: 'Tweak revertido', description: 'Estado anterior restaurado a partir do recibo.' };
      case 'games_snapshot':
        return demoGames;
      case 'games_scan_start': {
        const game = demoGames.library.installed.find((item) => item.id === args?.gameId);
        return { taskId: `scan-${demoTaskSeed++}`, label: `Verificando ${game?.title ?? 'jogo'}…` };
      }
      case 'updates_snapshot':
        return demoUpdates;
      case 'updates_check':
        return { ...demoUpdates, lastCheck: new Date().toLocaleString('pt-BR') };
      case 'apps_inventory':
        return demoAppsCopy;
      case 'windows_run_tool':
        return { ok: true, title: 'Ferramenta concluída', description: 'Executado no app desktop (prévia).' };
      case 'startup_set_enabled':
        return { enabled: Boolean(args?.enabled), receiptId: 'demo-receipt' };
      case 'app_elevate':
        return true;
      case 'app_close':
        return true;
      case 'tron_start':
        return { pid: 4242, profile: String(args?.profile ?? 'padrão'), dryRun: Boolean(args?.dryRun), logPath: 'C:\\logs\\tron\\tron.log' };
      case 'tron_log_tail':
        return { lines: [], offset: Number(args?.offset ?? 0), running: false };
      case 'games_open_folder':
      case 'app_open_reports_dir':
        return true;
      case 'tron_save_profile': {
        const name = String(args?.profile ?? '');
        demoOptions = [...demoTron.options];
        return { ...demoTron, activeProfile: name, options: demoOptions };
      }
      case 'booster_save_reference':
        return { ok: true, title: 'Referência salva', description: 'Snapshot salvo em data/reports.' };
      case 'booster_compare_reference':
        return { ok: true, title: 'Comparação concluída', description: 'Relatório Markdown salvo em data/reports.' };
      case 'app_open_data_dir':
        return true;
      case 'app_play_sound':
        return true;
      case 'tron_update_install':
        return { ok: true, title: 'Prévia indisponível', description: 'A instalação do Tron só está disponível no app desktop.' };
      case 'app_update_apply':
        return { ok: true, title: 'Prévia indisponível', description: 'A atualização do app só está disponível no app desktop.' };
      case 'tron_open_folder':
        return true;
      case 'system_ready':
        return true;
      default:
        throw new Error(`Comando de prévia não implementado: ${command}`);
    }
  })();
  return Promise.resolve(value as T);
}

/* --------------------------------- Facade --------------------------------- */

export const ipc = {
  appInfo: () => call<AppInfo>('app_info'),
  protection: () => call<ProtectionItem[]>('protection_snapshot'),
  getSettings: () => call<SettingsSnapshot>('settings_get'),
  saveSettings: (settings: SettingsPatch) => call<SettingsSnapshot>('settings_save', { settings }),
  vtReplaceKey: (id: string, secret: string) => call<boolean>('vt_replace_key', { id, secret }),
  vtAddKey: (label: string, secret: string) => call<string>('vt_add_key', { label, secret }),
  vtRemoveKey: (id: string) => call<boolean>('vt_remove_key', { id }),
  vtSetKeyEnabled: (id: string, enabled: boolean) => call<boolean>('vt_set_key_enabled', { id, enabled }),
  vtTestKey: (id: string) => call<KeyTestResult>('vt_test_key', { id }),
  backupExport: (includeSecrets: boolean) => call<BackupResult>('backup_export', { includeSecrets }),
  backupImport: () => call<SettingsSnapshot>('backup_import'),
  tron: () => call<TronSnapshot>('tron_snapshot'),
  tronToggleOption: (id: string) => call<TronSnapshot>('tron_save_option', { id }),
  tronStart: (profile: string, dryRun: boolean) => call<TronStartResult>('tron_start', { profile, dryRun }),
  tronLogTail: (offset: number) => call<TronLogTail>('tron_log_tail', { offset }),
  tronSaveProfile: (profile: string, selection: ScanOptionsMap) => call<TronSnapshot>('tron_save_profile', { profile, selection }),
  tronOpenFolder: () => call<boolean>('tron_open_folder'),
  tronUpdateInstall: (confirmation: string) => call<ActionResult>('tron_update_install', { confirmation }),
  appUpdateApply: (confirmation: string) => call<ActionResult>('app_update_apply', { confirmation }),
  gamesOpenFolder: (gameId: string) => call<boolean>('games_open_folder', { gameId }),
  appOpenReportsDir: () => call<boolean>('app_open_reports_dir'),
  windows: () => call<WindowsSnapshot>('windows_snapshot'),
  windowsTempAnalyze: () => call<WindowsSnapshot['temp']>('windows_temp_analyze'),
  windowsTempClean: (categoryIds: string[], confirmation: string) => call<NonNullable<WindowsSnapshot['temp']['lastRun']>>('windows_temp_clean', { categoryIds, confirmation }),
  windowsRunTool: (id: string, confirmation?: string) => call<ActionResult>('windows_run_tool', { id, confirmation }),
  booster: () => call<BoosterSnapshot>('booster_snapshot'),
  boosterApply: (id: string) => call<ActionResult>('booster_apply', { id }),
  boosterRevert: (id: string) => call<ActionResult>('booster_revert', { id }),
  boosterSaveReference: () => call<ActionResult>('booster_save_reference'),
  boosterCompareReference: () => call<ActionResult>('booster_compare_reference'),
  startupSetEnabled: (id: string, enabled: boolean) => call<StartupToggleResult>('startup_set_enabled', { id, enabled }),
  games: () => call<GamesSnapshot>('games_snapshot'),
  gamesScanStart: (gameId: string, options?: ScanOptionsMap) => call<{ taskId: string; label: string }>('games_scan_start', { gameId, options }),
  updates: () => call<UpdatesSnapshot>('updates_snapshot'),
  updatesCheck: () => call<UpdatesSnapshot>('updates_check'),
  apps: () => call<InstalledApp[]>('apps_inventory'),
  appsRefresh: () => call<InstalledApp[]>('apps_inventory'),
  elevate: () => call<boolean>('app_elevate'),
  close: () => call<boolean>('app_close'),
  openDataDir: () => call<boolean>('app_open_data_dir'),
  playSound: () => call<boolean>('app_play_sound'),
};
