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
  /** Achados ainda efetivos (falsos positivos aceitos não contam). */
  findings: number;
  acceptedFindings: number;
  summary: string[];
};

export type RunningScan = {
  id: string;
  gameId: string;
  title: string;
  startedAt: string;
  label: string;
  stage: number;
  totalStages: number;
  progressMessage: string;
};

export type ScanFailure = {
  id: string;
  gameId: string;
  title: string;
  message: string;
  at: string;
};

export type ScanFindingDetail = {
  category: string;
  severity: string;
  severityLabel: string;
  title: string;
  detail: string;
  path?: string;
  hash?: string;
  rule: string;
  accepted: boolean;
  fpKey?: string;
};

export type ScanInventoryDetail = {
  totalFiles: number;
  totalBytes: number;
  hashedFiles: number;
  skippedLarge: number;
  peFiles: number;
  riskFiles: number;
  vtQueueFiles: number;
  scripts: number;
  archives: number;
  signedValid: number;
  signedInvalid: number;
  unsigned: number;
};

export type ScanVtResult = {
  id: string;
  status: string;
  malicious: number;
  suspicious: number;
  undetected: number;
  harmless: number;
  engines: number;
  fetchedAt: string;
  fromCache: boolean;
};

export type ScanVtDetail = {
  enabled: boolean;
  keyPresent: boolean;
  checked: number;
  queue: number;
  pendingQuota: number;
  errors: string[];
  results: ScanVtResult[];
};

export type ScanDefenderDetail = {
  ran: boolean;
  detectOnly: boolean;
  exitCode: number;
  detections: string[];
  canceled: boolean;
  notes: string[];
};

export type ScanDllImport = {
  name: string;
  kind: string;
  foundPath?: string;
};

export type ScanExeDeps = {
  relPath: string;
  arch: string;
  imports: ScanDllImport[];
  error?: string;
};

export type ScanImportsSummary = {
  executables: number;
  importsTotal: number;
  system: number;
  local: number;
  absent: number;
};

export type ScanDepsDetail = {
  generatedAt: string;
  scannedPe: number;
  parseErrors: number;
  importsSummary: ScanImportsSummary;
  executables: ScanExeDeps[];
  scriptFilesScanned: number;
  installers: string[];
  activators: string[];
  urls: string[];
  ips: string[];
  notes: string[];
};

export type ScanNetworkEvent = {
  pid: number;
  process: string;
  remoteIp: string;
  remotePort: number;
  protocol: string;
  state: string;
  hostname?: string;
  firstSeen: string;
  lastSeen: string;
  suspicious: boolean;
  reasons: string[];
};

export type ScanNetworkDetail = {
  mode: string;
  durationSecs: number;
  suspiciousCount: number;
  events: ScanNetworkEvent[];
  notes: string[];
};

/** Relatório completo de um scan (sem o `raw` gigante do VirusTotal). */
export type GameScanReportDetail = {
  id: string;
  title: string;
  targetPath: string;
  kind: string;
  startedAt: string;
  finishedAt: string;
  durationMs: number;
  verdict: string;
  tone: Tone;
  verdictReason: string;
  inventory: ScanInventoryDetail;
  findings: ScanFindingDetail[];
  vt: ScanVtDetail;
  defender?: ScanDefenderDetail;
  dependencies?: ScanDepsDetail;
  network?: ScanNetworkDetail;
  notes: string[];
  reportJsonPath?: string;
  reportMarkdownPath?: string;
};

export type GamesSnapshot = {
  library: { installed: Game[]; orphans: Array<{ id: string; title: string; sizeGb: number; reason: string }>; notInstalled: number };
  scanOptions: Array<{ id: string; label: string; short: string; description: string; loses: string; defaultOn: boolean }>;
  results: GameScanResult[];
  history: Array<{ id: string; game: string; startedAt: string; verdict: string; tone: Tone }>;
  falsePositives: Array<{ id: string; game: string; rule: string; acceptedAt: string }>;
  runningScans: RunningScan[];
  scanErrors: ScanFailure[];
};

/** Estado leve consultado durante o polling dos scans em andamento. */
export type GamesScanStatus = {
  runningScans: RunningScan[];
  scanErrors: ScanFailure[];
};

export type UpdateComponent = {
  id: string;
  name: string;
  current: string;
  latest: string;
  status: string;
  tone: Tone;
  action?: string;
  actionId?: string;
  actionLabel?: string;
  url?: string;
  note?: string;
};

export type UpdatesSnapshot = {
  lastCheck: string;
  components: UpdateComponent[];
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
    { id: 'fx_transparency_off', category: 'Interface', title: 'Desligar transparência (efeitos acrílicos)', short: 'Define EnableTransparency=0 em Personalize (HKCU). Reduz o custo de composição do DWM; a barra de tarefas fica opaca. Pode exigir logoff para o efeito completo em algumas builds.', purpose: 'Desliga transparência/efeitos acrílicos (EnableTransparency=0).', loses: 'Ao desfazer, a transparência volta: visual mais bonito e um pouco mais de uso de GPU.', risk: 'baixo', requiresAdmin: false, applied: true, receipt: '20261220-181900-fx_transparency_off' },
    { id: 'menu_delay', category: 'Interface', title: 'Menu de contexto instantâneo', short: 'Define MenuShowDelay=0 (abre menus sem atraso).', purpose: 'Define o atraso (em ms) para menus de contexto aparecerem; 0 = imediato.', loses: 'Volta o pequeno atraso padrão dos menus; nenhuma função é perdida.', risk: 'baixo', requiresAdmin: false, applied: true, receipt: '20261219-215314-menu_delay' },
    { id: 'fx_widgets_taskbar_off', category: 'Interface', title: 'Ocultar o botão de Widgets na barra de tarefas', short: 'TaskbarDa=0 em Explorer\\Advanced (HKCU). Esconde o botão de clima/widgets do Windows 11; o painel de widgets continua acessível por Win+W.', purpose: 'Esconde o botão de clima/widgets da barra de tarefas do Windows 11.', loses: 'O botão volta a aparecer; o painel de widgets continua acessível por Win+W (só o botão é ocultado).', risk: 'baixo', requiresAdmin: false, applied: false },
    { id: 'game_mode', category: 'Jogos', title: 'Modo Jogo do Windows', short: 'AutoGameModeEnabled=1.', purpose: 'Liga o Modo Jogo do Windows: prioriza o jogo e reduz interrupções em segundo plano.', loses: 'O Windows deixa de aplicar prioridades do Modo Jogo; jogos podem sofrer mais com atualizações/gravações em segundo plano.', risk: 'baixo', requiresAdmin: false, applied: false },
    { id: 'game_dvr_off', category: 'Jogos', title: 'Desligar Game DVR', short: 'GameDVR_Enabled=0 (menos overhead de captura).', purpose: 'Desliga a gravação de clipes do Game DVR (Xbox Game Bar).', loses: 'A gravação em segundo plano volta a consumir CPU/GPU; você perde gravar clipes pelo Game Bar (use OBS se precisar).', risk: 'baixo', requiresAdmin: false, applied: false },
    { id: 'priv_tailored_experiences_off', category: 'Privacidade', title: 'Desligar experiências adaptativas', short: 'TailoredExperiencesWithDiagnosticDataEnabled=0 em Privacy (HKCU). O Windows deixa de usar dados de diagnóstico para personalizar dicas, anúncios e ofertas.', purpose: 'Desliga as experiências adaptativas: o Windows não usa mais os dados de diagnóstico para personalizar dicas, anúncios e ofertas.', loses: 'As ofertas e dicas personalizadas voltam; a coleta de dados de diagnóstico em si não é alterada por este ajuste.', risk: 'baixo', requiresAdmin: false, applied: true, receipt: '20261220-181901-priv_tailored_experiences_off' },
    { id: 'priv_search_web_off', category: 'Privacidade', title: 'Desligar as sugestões da web na busca', short: 'DisableSearchBoxSuggestions=1 na política do Explorador (HKCU). Tira da busca do Windows e do Explorador os resultados da web e as sugestões salvas.', purpose: 'Desliga as sugestões da web na caixa de busca do Windows e do Explorador.', loses: 'As sugestões e resultados da web voltam a aparecer na busca.', risk: 'medio', requiresAdmin: false, applied: false },
    { id: 'deb_tips_suggestions_off', category: 'Debloat', title: 'Desligar dicas e sugestões do Windows', short: 'SubscribedContent-338389Enabled=0 em ContentDeliveryManager (HKCU). O Windows para de exibir dicas, truques e sugestões do sistema.', purpose: 'Desliga as dicas, truques e sugestões do Windows exibidas durante o uso do sistema.', loses: 'As dicas e sugestões voltam a aparecer no Windows e em alguns aplicativos.', risk: 'baixo', requiresAdmin: false, applied: false },
    { id: 'perf_thumbnails_off', category: 'Desempenho', title: 'Desligar as miniaturas do Explorador', short: 'DisableThumbnails=1 na política do Explorador (HKCU). Mostra só ícones, sem miniaturas; poupa memória e disco usados pelo cache de miniaturas.', purpose: 'Faz o Explorador mostrar apenas ícones, sem miniaturas de imagens e vídeos.', loses: 'As miniaturas voltam a aparecer; a pré-visualização de imagens e vídeos no Explorador deixa de ser imediata.', risk: 'baixo', requiresAdmin: false, applied: false },
    { id: 'svc_diagtrack', category: 'Serviços', title: 'Desligar DiagTrack (telemetria)', short: 'Serviço Connected User Experiences and Telemetry.', purpose: 'DiagTrack (Connected User Experiences and Telemetry): envia dados de diagnóstico/uso à Microsoft e alimenta recursos de experiência.', loses: 'Deixa de enviar telemetria básica; você perde alguns recursos ligados a insights/experiência; jogos, rede e atualizações continuam normais.', risk: 'medio', requiresAdmin: true, applied: false },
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
      id: 'r1', title: 'Plague Inc: Evolved', verdict: 'Limpo', tone: 'ok', finishedAt: '20/12/2026 16:16', files: 188, hashes: 188, vtCovered: 188, defenderRan: true, findings: 0, acceptedFindings: 0,
      summary: ['Nenhum indicador de risco encontrado.', 'Todos os hashes consultados no VirusTotal sem detecções.', 'Dependências de runtime estão presentes.'],
    },
    {
      id: 'r2', title: 'ULTRAKILL', verdict: 'Suspeito', tone: 'warn', finishedAt: '20/12/2026 16:05', files: 204, hashes: 204, vtCovered: 196, defenderRan: true, findings: 2, acceptedFindings: 1,
      summary: ['Achados de baixo risco: assinatura válida com extensão incomum.', 'DLLs pontuadas não são dupla extensão.', 'Regras de persistência e execução remota de binários assinados: informativas.'],
    },
  ],
  history: [
    { id: 'h1', game: 'Plague Inc: Evolved', startedAt: '20/12/2026 16:05', verdict: 'Limpo', tone: 'ok' },
    { id: 'h2', game: 'ULTRAKILL', startedAt: '20/12/2026 15:58', verdict: 'Suspeito', tone: 'warn' },
    { id: 'h3', game: 'Undertale', startedAt: '19/12/2026 21:02', verdict: 'Limpo', tone: 'ok' },
  ],
  falsePositives: [{ id: 'rule:assinado_extensao_incomum:d:\\jogos\\ultrakill\\ultrakill.exe', game: 'aceito pela UI — ULTRAKILL', rule: 'rule:assinado_extensao_incomum:d:\\jogos\\ultrakill\\ultrakill.exe', acceptedAt: '20/12/2026 16:10' }],
  runningScans: [],
  scanErrors: [],
};

const demoReports: Record<string, GameScanReportDetail> = {
  r1: {
    id: 'r1', title: 'Plague Inc: Evolved', targetPath: 'D:\\Jogos\\Plague Inc Evolved', kind: 'pasta', startedAt: '20/12/2026 16:15', finishedAt: '20/12/2026 16:16', durationMs: 41200,
    verdict: 'Limpo', tone: 'ok', verdictReason: 'Nenhum indicador de risco encontrado.',
    inventory: { totalFiles: 188, totalBytes: 1620000000, hashedFiles: 188, skippedLarge: 0, peFiles: 4, riskFiles: 0, vtQueueFiles: 4, scripts: 0, archives: 2, signedValid: 4, signedInvalid: 0, unsigned: 0 },
    findings: [],
    vt: { enabled: true, keyPresent: true, checked: 188, queue: 0, pendingQuota: 0, errors: [], results: [{ id: 'a1b2c3', status: 'limpo', malicious: 0, suspicious: 0, undetected: 60, harmless: 8, engines: 68, fetchedAt: '20/12/2026 16:16', fromCache: true }] },
    defender: { ran: true, detectOnly: true, exitCode: 0, detections: [], canceled: false, notes: ['MpCmdRun executado em modo somente detecção.'] },
    dependencies: { generatedAt: '20/12/2026 16:16', scannedPe: 4, parseErrors: 0, importsSummary: { executables: 1, importsTotal: 42, system: 38, local: 4, absent: 0 }, executables: [{ relPath: 'PlagueIncEvolved.exe', arch: 'x64', imports: [{ name: 'KERNEL32.dll', kind: 'sistema', foundPath: 'C:\\Windows\\System32\\KERNEL32.dll' }] }], scriptFilesScanned: 0, installers: [], activators: [], urls: [], ips: [], notes: [] },
    network: { mode: 'observação', durationSecs: 0, suspiciousCount: 0, events: [], notes: ['Análise de rede não coletou eventos.'] },
    notes: ['Relatório de demonstração da interface.'],
    reportJsonPath: 'data\\reports\\r1.json', reportMarkdownPath: 'data\\reports\\r1.md',
  },
  r2: {
    id: 'r2', title: 'ULTRAKILL', targetPath: 'D:\\Jogos\\ULTRAKILL', kind: 'pasta', startedAt: '20/12/2026 16:03', finishedAt: '20/12/2026 16:05', durationMs: 97400,
    verdict: 'Suspeito', tone: 'warn', verdictReason: 'Achados de baixo risco merecem revisão.',
    inventory: { totalFiles: 204, totalBytes: 3930000000, hashedFiles: 204, skippedLarge: 0, peFiles: 6, riskFiles: 3, vtQueueFiles: 6, scripts: 1, archives: 3, signedValid: 4, signedInvalid: 0, unsigned: 2 },
    findings: [
      { category: 'assinatura', severity: 'low', severityLabel: 'Baixo', title: 'PE assinado com extensão incomum', detail: 'Binário tem assinatura válida e extensão diferente de .exe/.dll.', path: 'D:\\Jogos\\ULTRAKILL\\ULTRAKILL.exe', hash: '9f2c1b7a4e5d', rule: 'assinado_extensao_incomum', accepted: true, fpKey: 'rule:assinado_extensao_incomum:d:\\jogos\\ultrakill\\ultrakill.exe' },
      { category: 'heuristica', severity: 'info', severityLabel: 'Informativo', title: 'Regra de persistência em binário assinado', detail: 'String de inicialização encontrada em binário com assinatura válida.', path: 'D:\\Jogos\\ULTRAKILL\\tools\\helper.exe', hash: '77aa88bb99cc', rule: 'persistencia_assinada', accepted: false, fpKey: 'rule:persistencia_assinada:d:\\jogos\\ultrakill\\tools\\helper.exe' },
    ],
    vt: { enabled: true, keyPresent: true, checked: 196, queue: 8, pendingQuota: 8, errors: ['Cota diária atingida: 8 arquivo(s) ficaram na fila.'], results: [{ id: 'deadbeef01', status: 'suspeito', malicious: 1, suspicious: 2, undetected: 61, harmless: 4, engines: 68, fetchedAt: '20/12/2026 16:05', fromCache: false }] },
    defender: { ran: true, detectOnly: true, exitCode: 0, detections: [], canceled: false, notes: ['MpCmdRun executado em modo somente detecção.', 'Nenhuma detecção local.'] },
    dependencies: { generatedAt: '20/12/2026 16:05', scannedPe: 6, parseErrors: 1, importsSummary: { executables: 5, importsTotal: 180, system: 150, local: 24, absent: 6 }, executables: [{ relPath: 'ULTRAKILL.exe', arch: 'x64', imports: [{ name: 'KERNEL32.dll', kind: 'sistema', foundPath: 'C:\\Windows\\System32\\KERNEL32.dll' }, { name: 'UnityPlayer.dll', kind: 'local', foundPath: 'D:\\Jogos\\ULTRAKILL\\UnityPlayer.dll' }] }, { relPath: 'tools\\helper.exe', arch: 'x86', imports: [], error: 'PE inválido ou empacotado.' }], scriptFilesScanned: 1, installers: [], activators: ['KMS_VL_ALL (indício em string)'], urls: ['https://example.invalid/patch'], ips: ['203.0.113.10'], notes: ['1 PE não pôde ser analisado.'] },
    network: { mode: 'observação', durationSecs: 30, suspiciousCount: 1, events: [{ pid: 4242, process: 'helper.exe', remoteIp: '203.0.113.10', remotePort: 443, protocol: 'TCP', state: 'Established', hostname: undefined, firstSeen: '20/12/2026 16:04', lastSeen: '20/12/2026 16:04', suspicious: true, reasons: ['IP em lista de exemplo', 'Processo sem assinatura'] }], notes: ['1 evento suspeito observado durante o scan.'] },
    notes: ['Relatório de demonstração da interface.', 'Um PE empacotado não pôde ser analisado.'],
    reportJsonPath: 'data\\reports\\r2.json', reportMarkdownPath: 'data\\reports\\r2.md',
  },
};

const demoUpdates: UpdatesSnapshot = {
  lastCheck: '20/12/2026 18:45',
  components: [
    { id: 'tron', name: 'TronScript', current: '12.0.8', latest: '13.0.0', status: 'Atualização disponível', tone: 'warn', action: 'aplicação disponível', actionId: 'tron_update_install', actionLabel: 'Atualizar Tron', note: 'Instalação oficial com verificação SHA-256 e backup da versão gerenciada.' },
    { id: 'pc_sentinel', name: 'PC Sentinel (este app)', current: '1.4.0-beta.4', latest: '1.4.0-beta.5', status: 'Atualização disponível', tone: 'warn', action: 'aplicação disponível', actionId: 'app_update_apply', actionLabel: 'Atualizar app', note: 'Prévia: a atualização real funciona apenas no app desktop.' },
    { id: 'defender', name: 'Definições do Defender', current: '1.427.0', latest: '1.427.0', status: 'Em dia', tone: 'ok', action: 'aplicação disponível', actionId: 'defender_update', actionLabel: 'Atualizar assinaturas', note: 'Assinaturas em dia; o botão força uma atualização pelo app (requer administrador).' },
    { id: 'hydra-neo', name: 'Hydra Neo (nativo)', current: '5.0.2', latest: '5.0.3', status: 'Atualização disponível', tone: 'warn', note: 'Atualize pelo próprio launcher.' },
    { id: 'hydra-electron', name: 'Hydra Launcher (Electron)', current: '4.4.3', latest: '4.4.3', status: 'Em dia', tone: 'ok', note: 'Atualize pelo próprio launcher.' },
    { id: 'windows', name: 'Windows 11 23H2', current: '22631', latest: 'Suporte até 2025-11', status: 'Informativo', tone: 'info', note: 'Consulte o ciclo de vida no site da Microsoft.' },
  ],
  details: [
    { id: 'd1', name: 'TronScript', detail: 'Pacote 2025-01-09 · script 1.2.3 · atualização v13.0.0 disponível', status: 'warn' },
    { id: 'd2', name: 'Defender', detail: 'Assinaturas de 20/12/2026 · versão 1.427.0', status: 'ok' },
    { id: 'd3', name: 'Rust / PowerShell', detail: 'Rust 1.99.1 · PowerShell 7.5.0', status: 'info' },
    { id: 'd4', name: 'PC Sentinel', detail: 'Versão atual 1.4.0-beta.4 · canal beta ativado', status: 'info' },
  ],
};

/* ------------------------------ Demo dispatch ------------------------------ */

const demoAppsCopy = [...demoApps];
let demoTaskSeed = 1;
let demoOptions: TronOption[] = [...demoTron.options];
const demoRunningScans: RunningScan[] = [];
const demoScanErrors: ScanFailure[] = [];

/** Avanca os scans de demonstração (mesma lógica para snapshot e status). */
function advanceDemoScans() {
  for (let index = demoRunningScans.length - 1; index >= 0; index -= 1) {
    const run = demoRunningScans[index];
    run.stage = Math.min(run.totalStages, run.stage + 2);
    run.progressMessage = run.stage >= run.totalStages ? 'Concluído' : `Etapa ${run.stage} de ${run.totalStages}…`;
    if (run.stage >= run.totalStages) {
      demoRunningScans.splice(index, 1);
      const reportId = `demo-${run.id}`;
      const base = demoReports.r2;
      const finishedAt = new Date().toLocaleString('pt-BR');
      demoReports[reportId] = {
        ...base,
        id: reportId,
        title: run.title,
        targetPath: 'D:\\Jogos\\demo',
        startedAt: run.startedAt,
        finishedAt,
        verdict: 'Limpo',
        tone: 'ok',
        verdictReason: 'Nenhum indicador de risco encontrado.',
        findings: [],
        vt: { ...base.vt, checked: base.inventory.hashedFiles, queue: 0, pendingQuota: 0, errors: [], results: [] },
        network: { mode: 'observação', durationSecs: 0, suspiciousCount: 0, events: [], notes: [] },
        notes: ['Scan de demonstração concluído.'],
      };
      demoGames.results = [
        {
          id: reportId, title: run.title, verdict: 'Limpo', tone: 'ok', finishedAt,
          files: base.inventory.totalFiles, hashes: base.inventory.hashedFiles, vtCovered: base.inventory.hashedFiles,
          defenderRan: true, findings: 0, acceptedFindings: 0, summary: ['Scan de demonstração concluído.'],
        },
        ...demoGames.results,
      ];
      demoGames.history = [
        { id: reportId, game: run.title, startedAt: run.startedAt, verdict: 'Limpo', tone: 'ok' },
        ...demoGames.history,
      ];
    }
  }
}

function demoCall<T>(command: string, args?: Record<string, unknown>): Promise<T> {
  const value = (() => {
    switch (command) {
      case 'app_info':
        return {
          version: '1.4.0-beta.4',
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
      case 'games_snapshot': {
        // Simula o andamento dos scans de demonstração a cada consulta.
        advanceDemoScans();
        return { ...demoGames, runningScans: [...demoRunningScans], scanErrors: [...demoScanErrors] } satisfies GamesSnapshot;
      }
      case 'games_scan_status': {
        advanceDemoScans();
        return { runningScans: [...demoRunningScans], scanErrors: [...demoScanErrors] } satisfies GamesScanStatus;
      }
      case 'games_scan_start': {
        const game = demoGames.library.installed.find((item) => item.id === args?.gameId);
        const id = `scan-${demoTaskSeed++}`;
        const label = `Verificando ${game?.title ?? 'jogo'}…`;
        demoRunningScans.push({
          id, gameId: String(args?.gameId ?? ''), title: game?.title ?? 'Jogo', startedAt: new Date().toLocaleString('pt-BR'),
          label, stage: 0, totalStages: 8, progressMessage: 'Aguardando início...',
        });
        return { taskId: id, label };
      }
      case 'games_scan_report': {
        const report = demoReports[String(args?.id ?? '')];
        if (!report) throw new Error('Relatório de demonstração não encontrado.');
        return report satisfies GameScanReportDetail;
      }
      case 'games_accept_fp': {
        const scanId = String(args?.scanId ?? '');
        const key = String(args?.fpKey ?? '').trim().toLowerCase();
        const report = demoReports[scanId];
        if (!report) throw new Error('Relatório de demonstração não encontrado.');
        let matched = false;
        const findings = report.findings.map((finding) => {
          if ((finding.fpKey ?? '').toLowerCase() === key) {
            matched = true;
            return { ...finding, accepted: true };
          }
          return finding;
        });
        if (!matched) throw new Error('Achado não encontrado neste relatório.');
        const remaining = findings.filter((finding) => !finding.accepted).length;
        const adjusted: GameScanReportDetail = {
          ...report,
          findings,
          verdict: remaining === 0 ? 'Limpo' : report.verdict,
          tone: remaining === 0 ? 'ok' : report.tone,
          verdictReason: remaining === 0 ? 'Nenhum indicador de risco encontrado.' : report.verdictReason,
        };
        demoReports[scanId] = adjusted;
        if (!demoGames.falsePositives.some((fp) => fp.rule.toLowerCase() === key)) {
          demoGames.falsePositives = [
            ...demoGames.falsePositives,
            { id: key, game: `aceito pela UI — ${report.title}`, rule: key, acceptedAt: new Date().toLocaleString('pt-BR') },
          ];
        }
        demoGames.results = demoGames.results.map((result) => result.id === scanId
          ? {
            ...result,
            verdict: adjusted.verdict,
            tone: adjusted.tone,
            findings: remaining,
            acceptedFindings: findings.length - remaining,
          }
          : result);
        return adjusted;
      }
      case 'games_remove_fp': {
        const key = String(args?.fpKey ?? '').trim().toLowerCase();
        for (const report of Object.values(demoReports)) {
          const has = report.findings.some((finding) => (finding.fpKey ?? '').toLowerCase() === key && finding.accepted);
          if (!has) continue;
          const findings = report.findings.map((finding) => ((finding.fpKey ?? '').toLowerCase() === key ? { ...finding, accepted: false } : finding));
          demoReports[report.id] = { ...report, findings };
        }
        demoGames.falsePositives = demoGames.falsePositives.filter((fp) => fp.rule.toLowerCase() !== key);
        return true;
      }
      case 'games_dismiss_error': {
        const errorId = args?.errorId == null ? '' : String(args.errorId);
        if (errorId) {
          const index = demoScanErrors.findIndex((item) => item.id === errorId);
          if (index >= 0) demoScanErrors.splice(index, 1);
        } else {
          demoScanErrors.splice(0, demoScanErrors.length);
        }
        return true;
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
  gamesScanStatus: () => call<GamesScanStatus>('games_scan_status'),
  gamesScanStart: (gameId: string, options?: ScanOptionsMap) => call<{ taskId: string; label: string }>('games_scan_start', { gameId, options }),
  gamesScanReport: (id: string) => call<GameScanReportDetail>('games_scan_report', { id }),
  gamesAcceptFp: (scanId: string, fpKey: string) => call<GameScanReportDetail>('games_accept_fp', { scanId, fpKey }),
  gamesRemoveFp: (fpKey: string) => call<boolean>('games_remove_fp', { fpKey }),
  gamesDismissError: (errorId?: string) => call<boolean>('games_dismiss_error', { errorId }),
  updates: () => call<UpdatesSnapshot>('updates_snapshot'),
  updatesCheck: () => call<UpdatesSnapshot>('updates_check'),
  apps: () => call<InstalledApp[]>('apps_inventory'),
  appsRefresh: () => call<InstalledApp[]>('apps_inventory'),
  elevate: () => call<boolean>('app_elevate'),
  close: () => call<boolean>('app_close'),
  openDataDir: () => call<boolean>('app_open_data_dir'),
  playSound: () => call<boolean>('app_play_sound'),
};
