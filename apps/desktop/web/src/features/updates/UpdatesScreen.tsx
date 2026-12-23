import { CheckCircle2, Download, FileSearch, RefreshCw, ShieldCheck, Wrench } from 'lucide-react';
import { useCallback, useState } from 'react';
import {
  Badge,
  Button,
  Card,
  CardHeader,
  ConfirmDialog,
  ErrorState,
  Hint,
  ListBox,
  PageHeader,
  SkeletonStack,
  StatusPill,
  Table,
  useToast,
} from '../../components/ui';
import { ipc, type UpdateComponent, type UpdatesSnapshot } from '../../lib/ipc';
import { useAsync } from '../../lib/useAsync';

type PendingUpdate = 'tron' | 'pc_sentinel';

const ADMIN_ACTIONS = new Set(['tron_update_install', 'defender_update']);

export function UpdatesScreen({ admin }: { admin: boolean }) {
  const { data, error, reload } = useAsync<UpdatesSnapshot>(useCallback(() => ipc.updates(), []));
  const toast = useToast();
  const [checking, setChecking] = useState(false);
  const [applying, setApplying] = useState(false);
  const [pendingUpdate, setPendingUpdate] = useState<PendingUpdate | null>(null);
  const [runningAction, setRunningAction] = useState<string | null>(null);

  if (error) return <ErrorState description={error} onRetry={reload} />;
  if (!data) {
    return (
      <div className="stack-lg">
        <PageHeader title="Atualizações" description="Verificando Tron, Hydra, Defender, Windows, VirusTotal, Rust, PowerShell e o PC Sentinel…" />
        <Card><SkeletonStack rows={4} /></Card>
        <Card><SkeletonStack rows={5} /></Card>
      </div>
    );
  }

  const check = async () => {
    setChecking(true);
    try {
      await ipc.updatesCheck();
      toast.ok('Verificação concluída', 'Última verificação atualizada; nenhuma alteração foi aplicada.');
      reload();
    } catch (cause) {
      toast.err('Falha ao verificar atualizações', cause instanceof Error ? cause.message : String(cause));
    } finally {
      setChecking(false);
    }
  };

  // Reexecuta a verificação depois de aplicar algo, sem toast extra de "verificação".
  const refreshAfterChange = async () => {
    try {
      await ipc.updatesCheck();
    } catch {
      // Mantém o último snapshot; o usuário ainda pode usar "Verificar agora".
    }
    reload();
  };

  const runAction = async (component: UpdateComponent) => {
    switch (component.actionId) {
      case 'tron_update_install':
        setPendingUpdate('tron');
        break;
      case 'app_update_apply':
        setPendingUpdate('pc_sentinel');
        break;
      case 'defender_update': {
        if (!admin) {
          toast.err('Ação exige administrador', 'Eleve o app pelo botão no topo para atualizar as assinaturas do Defender.');
          break;
        }
        setRunningAction('defender_update');
        try {
          const result = await ipc.windowsRunTool('sig');
          toast.ok(result.title || 'Assinaturas atualizadas', result.description || 'O Defender recebeu as definições mais recentes.');
          await refreshAfterChange();
        } catch (cause) {
          toast.err('Falha ao atualizar as assinaturas do Defender', cause instanceof Error ? cause.message : String(cause));
        } finally {
          setRunningAction(null);
        }
        break;
      }
      default:
        break;
    }
  };

  const apply = async () => {
    if (!pendingUpdate) return;
    const target = pendingUpdate;
    setApplying(true);
    try {
      const result = target === 'tron'
        ? await ipc.tronUpdateInstall('CONFIRMAR')
        : await ipc.appUpdateApply('CONFIRMAR');
      toast.ok(result.title, result.description);
      setPendingUpdate(null);
      if (target === 'tron') await refreshAfterChange();
    } catch (cause) {
      toast.err('Falha ao aplicar atualização', cause instanceof Error ? cause.message : String(cause));
    } finally {
      setApplying(false);
    }
  };

  const tronComponent = data.components.find((component) => component.id === 'tron');
  // O backend tambem trata current vazio ou "?" como Tron ausente.
  const currentTron = tronComponent?.current.trim() ?? '';
  const tronMissing = !tronComponent || !currentTron || currentTron === '?';
  const updatesCount = data.components.filter((item) => item.tone === 'warn').length;

  const actionLabel = (component: UpdateComponent) => {
    if (component.actionLabel) return component.actionLabel;
    switch (component.actionId) {
      case 'tron_update_install':
        return tronMissing ? 'Instalar Tron' : 'Atualizar Tron';
      case 'app_update_apply':
        return 'Atualizar app';
      case 'defender_update':
        return 'Atualizar assinaturas';
      default:
        return 'Aplicar';
    }
  };

  return (
    <div className="stack-lg">
      <PageHeader
        title="Atualizações"
        description="Verifica Tron, Hydra, Defender, Windows, VirusTotal, Rust, PowerShell e o PC Sentinel — e aplica atualizações oficiais com segurança."
        actions={
          <Button variant="primary" loading={checking} onClick={() => void check()}>
            <RefreshCw /> Verificar agora
          </Button>
        }
      />

      <Card>
        <CardHeader
          title="Atualizar componentes"
          icon={<Download />}
          subtitle={`Última verificação: ${data.lastCheck}`}
          action={<Badge tone={updatesCount > 0 ? 'warn' : 'ok'}>{updatesCount} atualização(ões)</Badge>}
        />
        <div className="stack-sm">
          {data.components.map((component) => {
            const needsAdmin = component.actionId ? ADMIN_ACTIONS.has(component.actionId) : false;
            const disabledByAdmin = needsAdmin && !admin;
            const isDefender = component.actionId === 'defender_update';
            return (
              <div className="ui-list-row" key={component.id} style={{ cursor: 'default', alignItems: 'flex-start' }}>
                <div className="ui-list-main" style={{ whiteSpace: 'normal' }}>
                  <strong>{component.name}</strong>
                  <small>
                    {component.current || 'não detectado'}
                    {component.latest && component.latest !== component.current ? ` → ${component.latest}` : ''}
                  </small>
                  {component.note && <small className="muted" style={{ whiteSpace: 'normal' }}>{component.note}</small>}
                </div>
                <div className="row" style={{ flex: 'none' }}>
                  <StatusPill tone={component.tone}>{component.status}</StatusPill>
                  {component.actionId === 'tron_update_install' && (
                    <Button
                      size="sm"
                      variant="primary"
                      disabled={disabledByAdmin || applying}
                      title={disabledByAdmin ? 'Requer administrador — eleve o app pelo botão no topo.' : undefined}
                      onClick={() => void runAction(component)}
                    >
                      {actionLabel(component)}
                    </Button>
                  )}
                  {component.actionId === 'app_update_apply' && (
                    <Button
                      size="sm"
                      variant="primary"
                      disabled={applying}
                      onClick={() => void runAction(component)}
                    >
                      {actionLabel(component)}
                    </Button>
                  )}
                  {isDefender && (
                    <Button
                      size="sm"
                      variant="secondary"
                      loading={runningAction === 'defender_update'}
                      disabled={disabledByAdmin || runningAction !== null}
                      title={disabledByAdmin ? 'Requer administrador — eleve o app pelo botão no topo.' : 'Executa o MpCmdRun para baixar as definições mais recentes.'}
                      onClick={() => void runAction(component)}
                    >
                      <ShieldCheck /> {actionLabel(component)}
                    </Button>
                  )}
                  {!component.actionId && <Badge tone="neutral">{component.action ?? 'sem aplicação disponível'}</Badge>}
                </div>
              </div>
            );
          })}
        </div>
        <div style={{ marginTop: 'var(--space-4)' }} className="stack-sm">
          <Hint>
            Hydra/Hydra Neo <b>não</b> são baixados/atualizados pelo app — atualize pelo próprio launcher. PowerShell/Rust/Windows são informativos/links.
          </Hint>
          {!admin && (
            <Hint tone="warn">
              Ações que exigem administrador (Tron e assinaturas do Defender) ficam desabilitadas até elevar o app pelo botão no topo.
            </Hint>
          )}
        </div>
      </Card>

      <div className="grid-2">
        <Card>
          <CardHeader title="Ferramentas e integrações" icon={<Wrench />} subtitle="Versões detectadas e situação de cada componente." />
          <ListBox
            title="Ferramentas"
            countLabel={`${data.components.length} itens`}
            items={data.components.map((component) => ({
              id: component.id,
              label: (
                <>
                  <strong>{component.name}</strong>
                  <small>{component.current}{component.current !== component.latest ? ` → ${component.latest}` : ''}</small>
                </>
              ),
              side: <StatusPill tone={component.tone}>{component.status}</StatusPill>,
              detail: (
                <p className="muted" style={{ margin: 0, fontSize: 'var(--text-xs)' }}>
                  {component.note ?? `Versão instalada: ${component.current || 'não detectado'}. ${component.latest !== component.current ? `Última conhecida: ${component.latest}.` : 'Sem atualização disponível.'}`}
                </p>
              ),
            }))}
          />
        </Card>

        <Card>
          <CardHeader title="Detalhes da verificação" icon={<FileSearch />} subtitle="Resultado por linhagem, sem alterar nada no sistema." />
          <Table
            label="Detalhes da verificação de atualizações"
            headers={['Componente', 'Detalhe', 'Estado']}
            rows={data.details.map((detail) => [
              <strong key={`${detail.id}-name`}>{detail.name}</strong>,
              detail.detail,
              <StatusPill key={`${detail.id}-status`} tone={detail.status}>{detail.status === 'ok' ? 'Em dia' : detail.status === 'warn' ? 'Atenção' : 'Informativo'}</StatusPill>,
            ])}
          />
          <div className="row" style={{ marginTop: 'var(--space-4)' }}>
            <Badge tone="ok"><CheckCircle2 aria-hidden="true" /> Nada foi alterado</Badge>
            <span className="muted" style={{ fontSize: 'var(--text-xs)' }}>
              Tron e PC Sentinel usam seus fluxos oficiais com SHA-256 e confirmação digitada. Assinaturas do Defender são atualizadas pelo MpCmdRun oficial. Hydra é atualizado pelo próprio launcher; os demais itens são informativos.
            </span>
          </div>
        </Card>
      </div>

      <ConfirmDialog
        open={pendingUpdate !== null}
        onOpenChange={(open) => !open && setPendingUpdate(null)}
        title={pendingUpdate === 'tron'
          ? (tronMissing ? 'Instalar TronScript?' : 'Atualizar TronScript?')
          : 'Atualizar PC Sentinel?'}
        description={pendingUpdate === 'tron'
          ? (tronMissing
            ? 'O pacote será baixado da fonte oficial, validado por SHA-256 e extraído para a pasta gerenciada do app. O Tron será detectado automaticamente depois.'
            : 'O pacote será baixado da fonte oficial, validado por SHA-256 e instalado na pasta gerenciada. A instalação anterior será preservada como backup.')
          : 'O executável será baixado do repositório oficial e validado por SHA-256. O app será fechado, substituído com backup e reaberto.'}
        confirmation="CONFIRMAR"
        confirmLabel={applying ? 'Aplicando…' : (pendingUpdate === 'tron' && tronMissing ? 'Baixar e instalar' : 'Baixar e aplicar')}
        onConfirm={() => void apply()}
      />
    </div>
  );
}
