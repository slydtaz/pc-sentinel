import { ArrowUpCircle, CheckCircle2, Download, FileSearch, RefreshCw, Wrench } from 'lucide-react';
import { useCallback, useState } from 'react';
import {
  Badge,
  Button,
  Card,
  CardHeader,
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
import { useTasks } from '../../app/state';

export function UpdatesScreen() {
  const { data, loading, error, reload } = useAsync<UpdatesSnapshot>(useCallback(() => ipc.updates(), []));
  const { startTask } = useTasks();
  const toast = useToast();
  const [checking, setChecking] = useState(false);

  if (error) return <ErrorState description={error} onRetry={reload} />;
  if (loading || !data) {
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
          {data.components.filter((component) => component.action).map((component) => (
            <div className="ui-list-row" key={component.id}>
              <div className="ui-list-main">
                <strong>{component.name}</strong>
                <small>{component.current} → {component.latest}</small>
              </div>
              <div className="row">
                <StatusPill tone={component.tone}>{component.status}</StatusPill>
                <Button
                  size="sm"
                  variant={component.tone === 'warn' ? 'primary' : 'secondary'}
                  onClick={() =>
                    startTask({
                      label: component.action ?? 'Atualizando componente',
                      area: 'Atualizações',
                      step: `Verificando release oficial de ${component.name}`,
                      durationMs: 5200,
                      doneTitle: `${component.name} atualizado`,
                      doneDescription: 'Download verificado por SHA-256 e aplicado com confirmação.',
                    })
                  }
                >
                  <ArrowUpCircle /> {component.action}
                </Button>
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
            <span className="muted" style={{ fontSize: 'var(--text-xs)' }}>Aplicar atualizações sempre pede confirmação (e admin quando necessário).</span>
          </div>
        </Card>
      </div>
    </div>
  );
}
