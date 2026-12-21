import { CheckCircle2, Download, FileSearch, RefreshCw, Wrench } from 'lucide-react';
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
import { ipc, type UpdatesSnapshot } from '../../lib/ipc';
import { useAsync } from '../../lib/useAsync';

export function UpdatesScreen({ admin }: { admin: boolean }) {
  const { data, error, reload } = useAsync<UpdatesSnapshot>(useCallback(() => ipc.updates(), []));
  const toast = useToast();
  const [checking, setChecking] = useState(false);
  const [applying, setApplying] = useState(false);
  const [pendingUpdate, setPendingUpdate] = useState<'tron' | 'pc_sentinel' | null>(null);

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
      if (target === 'tron') reload();
    } catch (cause) {
      toast.err('Falha ao aplicar atualização', cause instanceof Error ? cause.message : String(cause));
    } finally {
      setApplying(false);
    }
  };

  return (
    <div className="stack-lg">
      <PageHeader
        title="Atualizações"
        description="Verifica Tron, Hydra, Defender, Windows, VirusTotal, Rust, PowerShell e o PC Sentinel."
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
          action={<Badge tone="warn">{data.components.filter((item) => item.tone === 'warn').length} atualização(ões)</Badge>}
        />
        <div className="stack-sm">
          {data.components.map((component) => (
            <div className="ui-list-row" key={component.id}>
              <div className="ui-list-main">
                <strong>{component.name}</strong>
                <small>{component.current} → {component.latest}</small>
                {component.note && <small className="muted">{component.note}</small>}
              </div>
              <div className="row">
                <StatusPill tone={component.tone}>{component.status}</StatusPill>
                {component.tone === 'warn' && component.latest !== '' && component.latest !== component.current && component.id === 'tron' && (
                  <Button size="sm" variant="primary" disabled={!admin || applying} onClick={() => setPendingUpdate('tron')}>Atualizar Tron</Button>
                )}
                {component.tone === 'warn' && component.latest !== '' && component.latest !== component.current && component.id === 'pc_sentinel' && (
                  <Button size="sm" variant="primary" disabled={applying} onClick={() => setPendingUpdate('pc_sentinel')}>Atualizar app</Button>
                )}
                {component.id !== 'tron' && component.id !== 'pc_sentinel' && <Badge tone="neutral">{component.action ?? 'sem aplicação disponível'}</Badge>}
              </div>
            </div>
          ))}
        </div>
        <div style={{ marginTop: 'var(--space-4)' }}>
          <Hint>
            Hydra/Hydra Neo <b>não</b> são baixados/atualizados pelo app — atualize pelo próprio launcher. PowerShell/Rust/Windows são informativos/links.
          </Hint>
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
                  {component.note ?? `Versão instalada: ${component.current}. ${component.latest !== component.current ? `Última conhecida: ${component.latest}.` : 'Sem atualização disponível.'}`}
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
            <span className="muted" style={{ fontSize: 'var(--text-xs)' }}>Tron e PC Sentinel usam seus fluxos oficiais com SHA-256 e confirmação digitada. Hydra é atualizado pelo próprio launcher; os demais itens são informativos.</span>
          </div>
        </Card>
      </div>
      <ConfirmDialog
        open={pendingUpdate !== null}
        onOpenChange={(open) => !open && setPendingUpdate(null)}
        title={pendingUpdate === 'tron' ? 'Atualizar TronScript?' : 'Atualizar PC Sentinel?'}
        description={pendingUpdate === 'tron'
          ? 'O pacote será baixado da fonte oficial, validado por SHA-256 e instalado na pasta gerenciada. A instalação anterior será preservada como backup.'
          : 'O executável será baixado do repositório oficial e validado por SHA-256. O app será fechado, substituído com backup e reaberto.'}
        confirmation="CONFIRMAR"
        confirmLabel={applying ? 'Aplicando…' : 'Baixar e aplicar'}
        onConfirm={() => void apply()}
      />
    </div>
  );
}
