import { Activity, Eraser, HardDrive, ListChecks, RefreshCw, ShieldCheck, Wrench } from 'lucide-react';
import { useCallback, useState } from 'react';
import {
  Badge,
  Button,
  Card,
  CardHeader,
  Checkbox,
  ConfirmDialog,
  EmptyState,
  ErrorState,
  Hint,
  PageHeader,
  ProgressBar,
  SkeletonStack,
  Stat,
  StatusPill,
  Table,
  useToast,
} from '../../components/ui';
import { ipc, type WindowsSnapshot } from '../../lib/ipc';
import { useLoader } from '../../lib/useLoader';

export function WindowsScreen({ admin }: { admin: boolean }) {
  const loader = useCallback(() => ipc.windows(), []);
  const { data, error, reload, setData } = useLoader<WindowsSnapshot>(loader);
  const toast = useToast();
  const [selected, setSelected] = useState<Record<string, boolean>>({});
  const [confirmClean, setConfirmClean] = useState(false);
  const [confirmTool, setConfirmTool] = useState<WindowsSnapshot['tools'][number] | null>(null);
  const [busy, setBusy] = useState(false);

  if (error) return <ErrorState description={error} onRetry={reload} />;
  if (!data) {
    return (
      <div className="stack-lg">
        <PageHeader title="Ferramentas do Windows" description="Carregando análise de temporários, Defender e discos…" />
        <Card><SkeletonStack rows={5} /></Card>
        <div className="grid-2"><Card><SkeletonStack rows={3} /></Card><Card><SkeletonStack rows={3} /></Card></div>
      </div>
    );
  }

  const categories = data.temp.categories.map((category) => ({
    ...category,
    selected: selected[category.id] ?? category.selected,
  }));
  const selectedTotal = categories.filter((category) => category.selected && (admin || !category.needsAdmin)).reduce((sum, category) => sum + category.sizeMb, 0);
  const selectedCount = categories.filter((category) => category.selected && (admin || !category.needsAdmin)).length;

  const analyze = async () => {
    setBusy(true);
    try {
      const temp = await ipc.windowsTempAnalyze();
      setData((current) => ({ ...current, temp: { ...temp, lastRun: current.temp.lastRun } }));
      toast.ok('Análise de temporários concluída', `${temp.totalMb.toFixed(1)} MB em ${temp.categories.length} categorias.`);
    } catch (cause) {
      toast.err('Falha ao analisar os temporários', cause instanceof Error ? cause.message : String(cause));
    } finally {
      setBusy(false);
    }
  };

  const runTool = async (id: string, label: string) => {
    setBusy(true);
    try {
      const result = await ipc.windowsRunTool(id, ['dism', 'sfc', 'winsock'].includes(id) ? 'CONFIRMAR' : undefined);
      toast.ok(result.title, result.description);
      reload();
    } catch (cause) {
      toast.err(`Falha em "${label}"`, cause instanceof Error ? cause.message : String(cause));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="stack-lg">
      <PageHeader
        title="Ferramentas do Windows"
        description="Ações reais pedem confirmação e executam comandos nativos; nada roda em segundo plano sem você pedir."
        actions={
          <Button variant="secondary" loading={busy} onClick={() => void analyze()}>
            <RefreshCw /> Analisar temporários
          </Button>
        }
      />

      {!admin && <Hint tone="warn">Você está sem elevação. Scans do Defender, reparo de imagem e reset de rede ficam desabilitados com explicação.</Hint>}

      <Card>
        <CardHeader
          title="Limpeza de temporários"
          icon={<Eraser />}
          subtitle="Marque as categorias que deseja incluir. A confirmação exige digitar APAGAR."
          action={<Badge tone={selectedCount > 0 ? 'info' : 'neutral'}>{selectedCount} selecionada(s) · {selectedTotal.toFixed(1)} MB</Badge>}
        />
        <div className="stack-sm">
          {categories.map((category) => (
            <div className="option-row" key={category.id}>
              <Checkbox
                checked={admin || !category.needsAdmin ? category.selected : false}
                disabled={!admin && category.needsAdmin}
                onCheckedChange={(checked) => setSelected((current) => ({ ...current, [category.id]: checked }))}
                label={category.label}
              />
              <div className="row">
                <Badge>{category.files.toLocaleString('pt-BR')} arq.</Badge>
                <strong style={{ fontSize: 'var(--text-sm)' }}>{category.sizeMb.toFixed(1)} MB</strong>
              </div>
              {!admin && category.needsAdmin && <small className="muted">Exige administrador</small>}
            </div>
          ))}
        </div>
        <div className="row-between" style={{ marginTop: 'var(--space-5)' }}>
          <span className="muted" style={{ fontSize: 'var(--text-xs)' }}>Total encontrado na última análise: <b>{data.temp.totalMb.toFixed(1)} MB</b></span>
          <div className="row">
            <Button variant="secondary" loading={busy} onClick={() => void analyze()}><ListChecks /> Analisar novamente</Button>
            <Button variant="danger" disabled={selectedCount === 0 || busy} onClick={() => setConfirmClean(true)}><Eraser /> Limpar selecionados</Button>
          </div>
        </div>
        {data.temp.lastRun && (
          <>
            <hr className="divider" />
            <div className="grid-3">
              <Stat label="Liberados na última limpeza" value={`${(data.temp.lastRun.freedMb / 1024).toFixed(2)} GB`} detail={`${data.temp.lastRun.freedMb} MB`} tone="ok" />
              <Stat label="Arquivos apagados" value={data.temp.lastRun.deletedFiles.toLocaleString('pt-BR')} detail="Itens removidos com sucesso" />
              <Stat label="Em uso / protegidos (normal)" value={data.temp.lastRun.inUse} detail={`Falhas reais: ${data.temp.lastRun.failures}`} tone={data.temp.lastRun.failures > 0 ? 'error' : 'neutral'} />
            </div>
            <p className="muted" style={{ fontSize: 'var(--text-xs)', marginTop: 'var(--space-3)' }}>
              Arquivos abertos por outros programas ou protegidos pelo sistema não foram apagados — isso é normal. Falhas reais só aparecem se realmente houver.
            </p>
          </>
        )}
      </Card>

      <div className="grid-2">
        <Card>
          <CardHeader title="Microsoft Defender" icon={<ShieldCheck />} subtitle="Proteção em tempo real e assinaturas" action={<StatusPill tone={data.defender.signaturesDays <= 3 ? 'ok' : 'warn'}>{data.defender.status}</StatusPill>} />
          <div className="grid-2">
            <Stat label="Assinaturas" value={`${data.defender.signaturesDays} dia(s)`} detail="Recomendado até 3 dias" tone={data.defender.signaturesDays <= 3 ? 'ok' : 'warn'} />
            <Stat label="Ameaças ativas" value={data.defender.activeThreats} detail={data.defender.activeThreats === 0 ? 'Nenhuma ameaça detectada' : 'Verifique o histórico do Defender'} tone={data.defender.activeThreats === 0 ? 'ok' : 'error'} />
          </div>
          <div className="row" style={{ marginTop: 'var(--space-4)' }}>
            <Button
              variant="primary"
              disabled={!admin || busy}
              onClick={() => void runTool('sig', 'Atualizar assinaturas')}
            >
              Atualizar assinaturas
            </Button>
            <Button variant="secondary" disabled={!admin || busy} onClick={() => void runTool('quick', 'Scan rápido')}>
              Scan rápido
            </Button>
            <Button variant="secondary" disabled={!admin || busy} onClick={() => void runTool('full', 'Scan completo')}>
              Scan completo
            </Button>
          </div>
          {!admin && <p className="muted" style={{ fontSize: 'var(--text-xs)', margin: 'var(--space-3) 0 0' }}>Ações de admin ficam desabilitadas sem elevação, com explicação.</p>}
        </Card>

        <Card>
          <CardHeader title="Saúde dos discos" icon={<HardDrive />} subtitle="SMART lido diretamente do sistema" />
          <div className="stack-sm">
            {data.disks.map((disk) => (
              <div className="ui-stat" key={disk.id}>
                <div className="row-between">
                  <strong style={{ fontSize: 'var(--text-sm)' }}>{disk.model}</strong>
                  <StatusPill tone={disk.health === 'OK' ? 'ok' : 'error'}>{disk.health}</StatusPill>
                </div>
                <div className="row row-between" style={{ gap: 'var(--space-4)' }}>
                  <small className="muted">{disk.type} · {disk.temperature} °C · desgaste {disk.wear}%</small>
                  <div className="grow" style={{ minWidth: 'var(--size-120)' }}>
                    <ProgressBar value={100 - disk.wear} label={`Saúde de ${disk.model}`} />
                  </div>
                </div>
              </div>
            ))}
          </div>
        </Card>
      </div>

      <Card>
        <CardHeader title="Eventos críticos recentes (14 dias)" icon={<Activity />} subtitle="A tabela rola dentro do próprio bloco, sem prender a rolagem da página" action={<Badge tone={data.events.length > 0 ? 'warn' : 'ok'}>{data.events.length} evento(s)</Badge>} />
        {data.events.length === 0 ? (
          <EmptyState title="Nenhum evento crítico" description="Nenhum erro crítico foi registrado nos últimos 14 dias." />
        ) : (
          <Table
            label="Eventos críticos recentes"
            headers={['Quando', 'Origem', 'ID', 'Nível', 'Resumo']}
            rows={data.events.map((event) => [
              event.time,
              event.source,
              <span className="mono" key={`${event.id}-id`}>{event.id}</span>,
              <StatusPill key={`${event.id}-lvl`} tone={event.level === 'critical' ? 'error' : 'warn'}>{event.level === 'critical' ? 'Crítico' : 'Erro'}</StatusPill>,
              event.summary,
            ])}
          />
        )}
      </Card>

      <Card>
        <CardHeader title="Scans, reparo e rede" icon={<Wrench />} subtitle="Ferramentas nativas do Windows com explicação antes de executar" />
        {!admin && <div style={{ marginBottom: 'var(--space-3)' }}><Hint tone="warn">Estas ferramentas exigem administrador. Eleve pelo botão no topo para habilitá-las.</Hint></div>}
        <div className="ui-listbox">
          {data.tools.map((tool) => (
            <div className="ui-list-row" key={tool.id}>
              <div className="ui-list-main">
                <strong>{tool.name}</strong>
                <small>{tool.description}</small>
              </div>
              <div className="row">
                {tool.danger && <Badge tone="error">exige confirmação</Badge>}
                <Button size="sm" variant={tool.danger ? 'danger' : 'secondary'} disabled={!admin} onClick={() => setConfirmTool(tool)}>
                  Executar
                </Button>
              </div>
            </div>
          ))}
        </div>
      </Card>

      <ConfirmDialog
        open={confirmClean}
        onOpenChange={setConfirmClean}
        title="Limpar temporários selecionados?"
        description={`${selectedCount} categoria(s), ${selectedTotal.toFixed(1)} MB. Arquivos em uso serão preservados e contabilizados como normais. Esta ação não pode ser desfeita.`}
        confirmation="APAGAR"
        confirmLabel="Apagar temporários"
        onConfirm={() => {
          void (async () => {
            const ids = categories.filter((category) => category.selected).map((category) => category.id);
            try {
              const result = await ipc.windowsTempClean(ids, 'APAGAR');
              setData((current) => ({
                ...current,
                temp: { ...current.temp, lastRun: result },
              }));
              toast.ok(
                'Limpeza concluída',
                `${result.freedMb.toFixed(1)} MB liberados; ${result.deletedFiles} arquivo(s) removido(s); ${result.failures} falha(s).`,
              );
            } catch (cause) {
              toast.err('Falha na limpeza de temporários', cause instanceof Error ? cause.message : String(cause));
            }
          })();
        }}
      />

      <ConfirmDialog
        open={confirmTool !== null}
        onOpenChange={(open) => !open && setConfirmTool(null)}
        title={confirmTool?.name ?? ''}
        description={`${confirmTool?.description ?? ''} Esta ferramenta altera o sistema e pode exigir reinicialização.`}
        confirmation={confirmTool?.danger ? 'CONFIRMAR' : undefined}
        confirmLabel="Executar ferramenta"
        onConfirm={() => {
          if (!confirmTool) return;
          const tool = confirmTool;
          setConfirmTool(null);
          void runTool(tool.id, tool.name);
        }}
      />
    </div>
  );
}
