import {
  Bell,
  Database,
  Download,
  FolderOpen,
  KeyRound,
  Palette,
  RefreshCw,
  Save,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  Upload,
  Volume2,
} from 'lucide-react';
import { useEffect, useRef, useState } from 'react';
import {
  Badge,
  Button,
  Card,
  CardHeader,
  Checkbox,
  ConfirmDialog,
  ErrorState,
  Hint,
  InfoPopover,
  KeyValue,
  KeyValueList,
  PageHeader,
  PasswordField,
  ProgressBar,
  SegmentedControl,
  Select,
  SkeletonStack,
  StatusPill,
  Switch,
  TextField,
  useToast,
} from '../../components/ui';
import { ipc, type AppInfo, type VtKey } from '../../lib/ipc';
import { useSettings, useTheme, type ThemePreference } from '../../app/state';

const SOUND_OPTIONS = [
  { value: 'Asterisk', label: 'Asterisk' },
  { value: 'Beep', label: 'Beep' },
  { value: 'Exclamation', label: 'Exclamation' },
  { value: 'Hand', label: 'Hand' },
  { value: 'Question', label: 'Question' },
];

export function SettingsScreen({ appInfo }: { appInfo: AppInfo | null }) {
  const { settings, loading, error, reload, update } = useSettings();
  const { preference, setPreference } = useTheme();
  const toast = useToast();

  const [budget, setBudget] = useState('');
  const [cap, setCap] = useState('');
  const [tronPath, setTronPath] = useState('');
  const [includeDpapi, setIncludeDpapi] = useState(false);
  const [importOpen, setImportOpen] = useState(false);
  const [pendingRemove, setPendingRemove] = useState<VtKey | null>(null);
  const [newLabel, setNewLabel] = useState('');
  const [newSecret, setNewSecret] = useState('');
  const [testingId, setTestingId] = useState<string | null>(null);
  const initialized = useRef(false);

  useEffect(() => {
    if (!settings || initialized.current) return;
    initialized.current = true;
    setBudget(String(settings.vtDailyBudget));
    setCap(String(settings.vtScanCap));
    setTronPath(settings.tronPath);
  }, [settings]);

  const toggleKey = async (id: string, enabled: boolean) => {
    try {
      await ipc.vtSetKeyEnabled(id, enabled);
      reload();
    } catch (cause) {
      toast.err('Não foi possível atualizar a chave', cause instanceof Error ? cause.message : String(cause));
    }
  };

  const saveNumbers = async () => {
    const parsedBudget = Number.parseInt(budget, 10);
    const parsedCap = Number.parseInt(cap, 10);
    if (!Number.isFinite(parsedBudget) || parsedBudget < 1 || !Number.isFinite(parsedCap) || parsedCap < 1) {
      toast.err('Valores inválidos', 'Cota diária e limite por scan precisam ser números positivos.');
      return;
    }
    await update({ vtDailyBudget: parsedBudget, vtScanCap: parsedCap });
  };

  const exportBackup = async () => {
    try {
      const result = await ipc.backupExport(includeDpapi);
      toast.ok('Backup exportado', result.path);
    } catch (cause) {
      toast.err('Falha ao exportar backup', cause instanceof Error ? cause.message : String(cause));
    }
  };

  const importBackup = async () => {
    try {
      await ipc.backupImport();
      reload();
      toast.ok('Configuração restaurada', 'Confira a situação das chaves do VirusTotal.');
    } catch (cause) {
      toast.err('Não foi possível importar o backup', cause instanceof Error ? cause.message : String(cause));
    }
  };

  const testKey = async (key: VtKey) => {
    setTestingId(key.id);
    try {
      const result = await ipc.vtTestKey(key.id);
      toast.ok('Chave válida', result.detail);
    } catch (cause) {
      toast.err('Teste da chave falhou', cause instanceof Error ? cause.message : String(cause));
    } finally {
      setTestingId(null);
    }
  };

  const removeKey = async () => {
    if (!pendingRemove) return;
    try {
      await ipc.vtRemoveKey(pendingRemove.id);
      reload();
      toast.ok('Chave removida', pendingRemove.label);
    } catch (cause) {
      toast.err('Falha ao remover a chave', cause instanceof Error ? cause.message : String(cause));
    } finally {
      setPendingRemove(null);
    }
  };

  const addKey = async () => {
    try {
      await ipc.vtAddKey(newLabel.trim() || 'Nova chave', newSecret);
      setNewLabel('');
      setNewSecret('');
      reload();
      toast.ok('Chave adicionada', 'O segredo foi protegido com DPAPI no backend.');
    } catch (cause) {
      toast.err('Não foi possível adicionar a chave', cause instanceof Error ? cause.message : String(cause));
    }
  };

  if (loading && !settings) {
    return (
      <div className="stack">
        <PageHeader title="Configurações" description="Tudo fica nesta máquina. Segredos protegidos com DPAPI; nada é enviado sem ação explícita." />
        <Card>
          <SkeletonStack rows={5} />
        </Card>
        <Card>
          <SkeletonStack rows={4} />
        </Card>
      </div>
    );
  }

  if (error || !settings) {
    return (
      <ErrorState
        title="Não foi possível carregar as configurações"
        description={error ?? 'Configuração indisponível.'}
        onRetry={reload}
      />
    );
  }

  return (
    <div className="stack-lg">
      <PageHeader
        title="Configurações"
        description="Tudo fica nesta máquina. Segredos protegidos com DPAPI; nada é enviado sem ação explícita."
        actions={
          <Badge tone="info">
            <Database aria-hidden="true" /> Dados locais
          </Badge>
        }
      />

      <div className="grid-2">
        <Card>
          <CardHeader
            title="Aparência"
            icon={<Palette aria-hidden="true" />}
            subtitle="O tema claro e escuro usa os mesmos tokens semânticos do sistema de design."
          />
          <SegmentedControl<ThemePreference>
            label="Tema da interface"
            value={preference}
            onChange={setPreference}
            options={[
              { value: 'system', label: 'Sistema' },
              { value: 'light', label: 'Claro' },
              { value: 'dark', label: 'Escuro' },
            ]}
          />
          <p className="ui-card-subtitle" style={{ marginTop: 'var(--space-3)' }}>
            A preferência de tema fica salva neste navegador/perfil; será sincronizada com o app desktop na próxima fase.
          </p>
        </Card>

        <Card>
          <CardHeader
            title="Caminhos e detecção"
            icon={<FolderOpen aria-hidden="true" />}
            subtitle="O Tron é detectado nas pastas padrão; Hydra Neo e Hydra Launcher são lidos sem alterar seus dados."
          />
          <div className="stack-sm">
            <div className="option-row">
              <div className="option-copy">
                <strong>Detecção automática do TronScript</strong>
                <small>{settings.tronDetected ? `Detectado: v${settings.tronDetectedVersion}` : 'Não detectado nas pastas padrão'}</small>
              </div>
              <Switch
                checked={settings.tronAutoDetect}
                onCheckedChange={(value) => void update({ tronAutoDetect: value })}
                label="Detecção automática do TronScript"
              />
            </div>
            <TextField
              label="Caminho do TronScript"
              value={tronPath}
              onChange={(event) => setTronPath(event.target.value)}
              disabled={settings.tronAutoDetect}
              hint={settings.tronAutoDetect ? 'Desligue a detecção automática para informar um caminho manual.' : 'Caminho fino até a pasta que contém tron.bat.'}
            />
            <div className="row" style={{ justifyContent: 'flex-end' }}>
              <Button disabled={settings.tronAutoDetect} onClick={() => void update({ tronPath })}>
                <Save /> Salvar caminho
              </Button>
            </div>
            <hr className="divider" />
            <div className="option-row">
              <div className="option-copy">
                <strong>Detecção automática do Hydra</strong>
                <small>Neo: {settings.hydraNeo}</small>
                <small>Electron: {settings.hydraElectron}</small>
              </div>
              <Switch
                checked={settings.hydraAutoDetect}
                onCheckedChange={(value) => void update({ hydraAutoDetect: value })}
                label="Detecção automática do Hydra"
              />
            </div>
            <div className="row">
              {settings.hydraDirs.length === 0 ? (
                <span className="muted">Nenhuma pasta manual de jogos adicionada.</span>
              ) : (
                settings.hydraDirs.map((dir) => (
                  <span className="chip mono" key={dir}>
                    {dir}
                  </span>
                ))
              )}
            </div>
          </div>
        </Card>
      </div>

      <Card>
        <CardHeader
          title="VirusTotal"
          icon={<ShieldCheck aria-hidden="true" />}
          subtitle="A cota é por chave: quando uma acaba, é rejeitada ou entra em cooldown, o app usa a próxima automaticamente."
          action={
            <InfoPopover
              title="Chaves do VirusTotal"
              description="As chaves são cifradas com DPAPI e ficam somente no Rust. A interface recebe apenas a máscara e o estado."
              whatYouLose="Se o blob DPAPI ficar ilegível (outro usuário Windows ou máquina), a chave continua listada, mas precisa ser digitada novamente."
              recommendation="Mantenha pelo menos duas chaves habilitadas para não interromper scans longos."
            />
          }
        />
        <div className="stack">
          <div className="grid-2">
            <TextField
              label="Cota diária por chave"
              type="number"
              min={1}
              value={budget}
              onChange={(event) => setBudget(event.target.value)}
              hint="Padrão recomendado: 450 consultas por dia."
            />
            <TextField
              label="Limite por scan"
              type="number"
              min={1}
              value={cap}
              onChange={(event) => setCap(event.target.value)}
              hint="Máximo de hashes consultados em um único scan."
            />
          </div>
          <div className="row">
            <Button onClick={() => void saveNumbers()}>
              <Save /> Salvar cotas
            </Button>
            <Checkbox
              checked={settings.vtAllowUpload}
              onCheckedChange={(value) => void update({ vtAllowUpload: value })}
              label="Permitir envio de arquivos desconhecidos ao VirusTotal (opt-in explícito)"
            />
          </div>

          <hr className="divider" />

          {settings.vtKeys.length === 0 ? (
            <Hint>Nenhuma chave configurada. O scan de jogos ignora o VirusTotal até você adicionar uma chave.</Hint>
          ) : (
            <div className="keys-list">
              {settings.vtKeys.map((key) => (
                <KeyCard
                  key={key.id}
                  vtKey={key}
                  maskedLimit={settings.vtDailyBudget}
                  testing={testingId === key.id}
                  onTest={() => void testKey(key)}
                  onToggle={(enabled) => void toggleKey(key.id, enabled)}
                  onRemove={() => setPendingRemove(key)}
                  onReplaced={reload}
                />
              ))}
            </div>
          )}

          <Hint>
            Chaves ilegíveis permanecem listadas até serem substituídas ou removidas. O id e o estado de cota são preservados ao
            digitar a chave novamente.
          </Hint>

          <hr className="divider" />
          <div className="grid-2">
            <TextField label="Nome da nova chave" placeholder="Ex.: Conta reserva" value={newLabel} onChange={(event) => setNewLabel(event.target.value)} />
            <PasswordField label="Chave de API do VirusTotal" placeholder="Cole a chave aqui" value={newSecret} onChange={(event) => setNewSecret(event.target.value)} />
          </div>
          <div className="row">
            <Button variant="primary" disabled={!newSecret.trim()} onClick={() => void addKey()}>
              <KeyRound /> Adicionar chave
            </Button>
          </div>
        </div>
      </Card>

      <div className="grid-2">
        <Card>
          <CardHeader
            title="Backup da configuração"
            icon={<Download aria-hidden="true" />}
            subtitle="Exporta e importa o config.json. Histórico, recibos e relatórios continuam no diretório de dados."
          />
          <div className="stack">
            <Checkbox
              checked={includeDpapi}
              onCheckedChange={setIncludeDpapi}
              label="Incluir blobs DPAPI cifrados no backup"
            />
            {includeDpapi ? (
              <Hint tone="warn">
                Os blobs permanecem cifrados e só podem ser decifrados no mesmo usuário Windows e na mesma máquina. Nunca
                exportamos a chave em texto claro.
              </Hint>
            ) : (
              <Hint>Por padrão, o backup omite as chaves do VirusTotal. Configurações e metadados de chaves são exportados.</Hint>
            )}
            <div className="row">
              <Button onClick={() => void exportBackup()}>
                <Download /> Exportar backup
              </Button>
              <Button onClick={() => setImportOpen(true)}>
                <Upload /> Importar backup
              </Button>
            </div>
          </div>
        </Card>

        <Card>
          <CardHeader
            title="Dados e relatórios"
            icon={<Database aria-hidden="true" />}
            subtitle={appInfo?.migrationStatus ?? 'Verificando status da migração…'}
          />
          <KeyValueList>
            <KeyValue label="Dados" value={<span className="mono">{appInfo?.dataDir ?? '—'}</span>} />
            <KeyValue label="Config" value={<span className="mono">{appInfo?.configPath ?? '—'}</span>} />
            <KeyValue
              label="Migração"
              value={
                <StatusPill
                  tone={
                    /falha|erro/i.test(appInfo?.migrationStatus ?? '')
                      ? 'error'
                      : /pendente/i.test(appInfo?.migrationStatus ?? '')
                        ? 'warn'
                        : appInfo?.migrationStatus
                          ? 'ok'
                          : 'neutral'
                  }
                >
                  {!appInfo?.migrationStatus
                    ? 'Verificando…'
                    : /falha|erro/i.test(appInfo.migrationStatus)
                      ? 'Falha'
                      : /pendente/i.test(appInfo.migrationStatus)
                        ? 'Pendente'
                        : 'Concluída'}
                </StatusPill>
              }
            />
          </KeyValueList>
          <div className="row" style={{ marginTop: 'var(--space-4)' }}>
            <Button
              variant="secondary"
              onClick={() =>
                void (async () => {
                  try {
                    await ipc.openDataDir();
                    toast.ok('Pasta de dados aberta', 'O Explorador mostrou o diretório local do app.');
                  } catch (cause) {
                    toast.err('Não foi possível abrir a pasta de dados', cause instanceof Error ? cause.message : String(cause));
                  }
                })()
              }
            >
              <FolderOpen /> Abrir dados
            </Button>
          </div>
        </Card>
      </div>

      <div className="grid-2">
        <Card>
          <CardHeader title="Sons" icon={<Volume2 aria-hidden="true" />} subtitle="Aviso sonoro no fim de tarefas e ações." />
          <div className="stack-sm">
            <div className="option-row">
              <div className="option-copy">
                <strong>Tocar som ao concluir ações</strong>
                <small>Usa sons do Windows ou um arquivo WAV escolhido por você.</small>
              </div>
              <Switch checked={settings.soundEnabled} onCheckedChange={(value) => void update({ soundEnabled: value })} label="Tocar som ao concluir ações" />
            </div>
            <div className="grid-2">
              <Select
                label="Som de sucesso"
                value={settings.soundSuccess}
                onValueChange={(value) => void update({ soundSuccess: value })}
                options={SOUND_OPTIONS}
              />
              <Select
                label="Som de erro"
                value={settings.soundError}
                onValueChange={(value) => void update({ soundError: value })}
                options={SOUND_OPTIONS}
              />
            </div>
            <div className="row">
              <Button
                size="sm"
                variant="secondary"
                onClick={() =>
                  void (async () => {
                    try {
                      await ipc.playSound();
                      toast.ok('Som testado', `Tocando ${settings.soundSuccess}.`);
                    } catch (cause) {
                      toast.err('Não foi possível tocar o som', cause instanceof Error ? cause.message : String(cause));
                    }
                  })()
                }
              >
                <Volume2 /> Testar som
              </Button>
              <span className="muted">WAV opcional: {settings.soundWav || '(nenhum)'}</span>
            </div>
          </div>
        </Card>

        <Card>
          <CardHeader title="Atualizações do app" icon={<Bell aria-hidden="true" />} subtitle="Canal de atualização do próprio PC Sentinel." />
          <div className="stack-sm">
            <div className="option-row">
              <div className="option-copy">
                <strong>Verificar atualizações automaticamente</strong>
                <small>Consulta a lista de releases do repositório oficial.</small>
              </div>
              <Switch checked={settings.autoCheckUpdates} onCheckedChange={(value) => void update({ autoCheckUpdates: value })} label="Verificar atualizações automaticamente" />
            </div>
            <div className="option-row">
              <div className="option-copy">
                <strong>Incluir versões beta (pré-lançamentos)</strong>
                <small>Recebe builds beta como esta antes do canal estável.</small>
              </div>
              <Switch checked={settings.betaChannel} onCheckedChange={(value) => void update({ betaChannel: value })} label="Incluir versões beta" />
            </div>
            <div className="option-row">
              <div className="option-copy">
                <strong>Baixar e aplicar atualizações do app</strong>
                <small>Pede confirmação e valida SHA-256 antes de substituir o executável.</small>
              </div>
              <Switch checked={settings.autoUpdateApp} onCheckedChange={(value) => void update({ autoUpdateApp: value })} label="Baixar e aplicar atualizações do app" />
            </div>
            <Hint tone="warn">
              <RefreshCw size={14} style={{ display: 'inline', marginRight: 6, verticalAlign: '-2px' }} />
              O canal beta não publica release estável; esta build é 1.4.0-beta.1 (UI React).
            </Hint>
          </div>
        </Card>
      </div>

      <ConfirmDialog
        open={importOpen}
        onOpenChange={setImportOpen}
        title="Importar backup da configuração?"
        description="As configurações atuais serão substituídas pelo conteúdo do backup. Segredos locais são preservados se o backup não os contiver."
        confirmLabel="Importar backup"
        tone="primary"
        onConfirm={() => void importBackup()}
      />
      <ConfirmDialog
        open={pendingRemove !== null}
        onOpenChange={(open) => {
          if (!open) setPendingRemove(null);
        }}
        title={`Remover a chave "${pendingRemove?.label ?? ''}"?`}
        description="O segredo protegido é apagado do config.json. As outras chaves não são afetadas."
        confirmLabel="Remover chave"
        onConfirm={() => void removeKey()}
      />
    </div>
  );
}

function KeyCard({
  vtKey,
  testing,
  onTest,
  onToggle,
  onRemove,
  onReplaced,
}: {
  vtKey: VtKey;
  maskedLimit: number;
  testing: boolean;
  onTest: () => void;
  onToggle: (enabled: boolean) => void;
  onRemove: () => void;
  onReplaced: () => void;
}) {
  const [input, setInput] = useState('');
  const [saving, setSaving] = useState(false);
  const toast = useToast();

  const replace = async () => {
    if (!input.trim()) return;
    setSaving(true);
    try {
      await ipc.vtReplaceKey(vtKey.id, input);
      setInput('');
      onReplaced();
      toast.ok('Chave protegida novamente', 'ID e cota preservados.');
    } catch (cause) {
      toast.err('Falha ao salvar a chave', cause instanceof Error ? cause.message : String(cause));
    } finally {
      setSaving(false);
    }
  };

  const tone = vtKey.state === 'readable' ? 'ok' : vtKey.state === 'unreadable' ? 'error' : 'warn';
  const stateLabel = vtKey.state === 'readable' ? 'legível' : vtKey.state === 'unreadable' ? 'ilegível — re-digite' : 'sem valor';
  const percent = vtKey.dailyBudget > 0 ? (vtKey.usageToday / vtKey.dailyBudget) * 100 : 0;

  return (
    <div className={`key-card ${vtKey.state !== 'readable' ? 'is-error' : ''}`}>
      <div className="row-between">
        <div className="key-card-head">
          <strong>{vtKey.label}</strong>
          <StatusPill tone={tone}>{stateLabel}</StatusPill>
          {!vtKey.enabled && <Badge>desabilitada</Badge>}
          <span className="key-secret">{vtKey.state === 'readable' ? vtKey.masked : '—'}</span>
        </div>
        <div className="row">
          <Button size="sm" variant="secondary" disabled={testing || vtKey.state !== 'readable'} loading={testing} onClick={onTest}>
            Testar
          </Button>
          <Switch checked={vtKey.enabled} onCheckedChange={onToggle} label={`Habilitar ${vtKey.label}`} />
          <Button size="sm" variant="ghost" onClick={onRemove} aria-label={`Remover ${vtKey.label}`}>
            <Trash2 /> Remover
          </Button>
        </div>
      </div>

      <div className="progress-item">
        <header>
          <span>
            Cota de hoje: {vtKey.usageToday} / {vtKey.dailyBudget}
          </span>
          <span>{Math.round(percent)}%</span>
        </header>
        <ProgressBar value={percent} label={`Uso da cota de ${vtKey.label}`} />
      </div>

      {vtKey.state !== 'readable' && (
        <div className="stack-sm">
          <div className="row">
            <div className="grow">
              <PasswordField
                label="Digite novamente a chave"
                placeholder={vtKey.state === 'unreadable' ? 'Blob DPAPI ilegível neste usuário/máquina' : 'Esta chave está sem valor'}
                value={input}
                onChange={(event) => setInput(event.target.value)}
              />
            </div>
            <Button variant="primary" disabled={!input.trim() || saving} loading={saving} onClick={() => void replace()}>
              <ShieldAlert /> Salvar chave novamente
            </Button>
          </div>
          <small className="muted">ID e cota são preservados; o blob DPAPI só abre no mesmo usuário Windows e máquina.</small>
        </div>
      )}
    </div>
  );
}
