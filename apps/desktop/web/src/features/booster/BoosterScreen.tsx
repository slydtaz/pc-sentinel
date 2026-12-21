import { ArrowLeftRight, History, ListChecks, Power, RefreshCw, RotateCcw, Search, ShieldCheck, Sparkles } from 'lucide-react';
import { useCallback, useMemo, useState } from 'react';
import {
  Badge,
  Button,
  Card,
  CardHeader,
  ConfirmDialog,
  EmptyState,
  ErrorState,
  Hint,
  InfoPopover,
  PageHeader,
  SearchField,
  SegmentedControl,
  SkeletonStack,
  Stat,
  StatusPill,
  Switch,
  useToast,
} from '../../components/ui';
import { ipc, type BoosterSnapshot, type Tweak } from '../../lib/ipc';
import { useAsync } from '../../lib/useAsync';
import { useTasks } from '../../app/state';

type StartupFilter = 'all' | 'enabled' | 'disabled';

export function BoosterScreen({ admin }: { admin: boolean }) {
  const { data, loading, error, reload } = useAsync<BoosterSnapshot>(useCallback(() => ipc.booster(), []));
  const toast = useToast();
  const { startTask } = useTasks();
  const [query, setQuery] = useState('');
  const [filter, setFilter] = useState<StartupFilter>('all');
  const [pending, setPending] = useState<{ tweak: Tweak; action: 'apply' | 'revert' } | null>(null);
  const [startupState, setStartupState] = useState<Record<string, boolean>>({});

  const filteredStartup = useMemo(() => {
    if (!data) return [];
    const term = query.trim().toLowerCase();
    return data.startup.filter((item) => {
      const state = startupState[item.id] ?? item.enabled;
      if (filter === 'enabled' && !state) return false;
      if (filter === 'disabled' && state) return false;
      if (!term) return true;
      return `${item.name} ${item.command} ${item.source}`.toLowerCase().includes(term);
    });
  }, [data, filter, query, startupState]);

  if (error) return <ErrorState description={error} onRetry={reload} />;
  if (loading || !data) {
    return (
      <div className="stack-lg">
        <PageHeader title="Booster reversível" description="Carregando saúde do sistema, tweaks e inicialização…" />
        <div className="grid-3"><Card><SkeletonStack rows={3} /></Card><Card><SkeletonStack rows={3} /></Card><Card><SkeletonStack rows={3} /></Card></div>
        <Card><SkeletonStack rows={5} /></Card>
      </div>
    );
  }

  const appliedCount = data.tweaks.filter((tweak) => tweak.applied).length;
  const categories = Array.from(new Set(data.tweaks.map((tweak) => tweak.category)));

  const runTweak = async () => {
    if (!pending) return;
    const { tweak, action } = pending;
    try {
      const result = action === 'apply' ? await ipc.boosterApply(tweak.id) : await ipc.boosterRevert(tweak.id);
      toast.ok(result.title, result.description);
    } catch (cause) {
      toast.err('Falha ao executar o tweak', cause instanceof Error ? cause.message : String(cause));
    }
  };

  return (
    <div className="stack-lg">
      <PageHeader
        title="Booster reversível"
        description="Tweaks gravam recibo em data/backups. Desligar restaura o estado anterior; sem recibo fica bloqueado com aviso."
        actions={
          <Button
            variant="secondary"
            onClick={() =>
              startTask({
                label: 'Atualizando saúde do sistema…',
                area: 'Booster',
                step: 'Coletando RAM, disco, inicialização e Defender',
                durationMs: 2600,
                doneTitle: 'Saúde atualizada',
                doneDescription: 'Snapshot local somente leitura concluído.',
              })
            }
          >
            <RefreshCw /> Atualizar saúde
          </Button>
        }
      />

      <div className="grid-auto">
        <Stat label="RAM livre" value={`${data.health.ramFreeMb.toLocaleString('pt-BR')} MB`} detail="Memória disponível agora" tone="ok" />
        <Stat label="Disco livre" value={`${data.health.diskFreeGb.toFixed(1)} GB`} detail="Volume do sistema" />
        <Stat label="Itens de inicialização" value={data.health.startupItems} detail="Run + pastas de Inicialização" />
        <Stat label="Microsoft Defender" value={data.health.defender} detail="Proteção em tempo real" tone="ok" />
      </div>

      <Card>
        <CardHeader
          title="Referência local"
          icon={<History />}
          subtitle={`Última referência salva em ${data.referenceAt} · data/reports`}
          action={
            <div className="row">
              <Button
                variant="secondary"
                onClick={() =>
                  startTask({
                    label: 'Salvando referência local…',
                    area: 'Booster',
                    step: 'Gravando snapshot em data/reports',
                    doneTitle: 'Referência atualizada',
                    doneDescription: 'Snapshot salvo em data/reports.',
                  })
                }
              >
                Atualizar referência
              </Button>
              <Button
                variant="primary"
                onClick={() =>
                  startTask({
                    label: 'Comparando com a referência…',
                    area: 'Booster',
                    step: 'Gerando relatório Markdown com deltas',
                    doneTitle: 'Comparação concluída',
                    doneDescription: 'Relatório Markdown salvo em data/reports.',
                  })
                }
              >
                <ArrowLeftRight /> Comparar com agora
              </Button>
            </div>
          }
        />
        <Hint tone="info">
          As diferenças observadas não provam que uma alteração foi causada pelo Booster. A captura é local e somente leitura.
        </Hint>
      </Card>

      <div className="grid-3">
        {categories.map((category) => {
          const list = data.tweaks.filter((tweak) => tweak.category === category);
          return (
            <Card key={category}>
              <CardHeader
                title={category}
                icon={<Sparkles />}
                subtitle={`${list.length} ajuste(s) · ${list.filter((tweak) => tweak.applied).length} aplicado(s)`}
              />
              <div className="stack-sm">
                {list.map((tweak) => {
                  const blocked = tweak.requiresAdmin && !admin;
                  return (
                    <div className="ui-task" key={tweak.id}>
                      <div className="row-between">
                        <div className="option-copy">
                          <strong>
                            {tweak.title}
                            <InfoPopover title={tweak.title} description={tweak.purpose} whatYouLose={tweak.loses} />
                          </strong>
                          <small>{tweak.short}</small>
                        </div>
                        <Switch
                          checked={tweak.applied}
                          disabled={blocked}
                          onCheckedChange={() => {
                            if (blocked) {
                              toast.push({ title: 'Requer administrador', description: 'Eleve o app para aplicar ou reverter este tweak.', tone: 'warn' });
                              return;
                            }
                            setPending({ tweak, action: tweak.applied ? 'revert' : 'apply' });
                          }}
                          label={tweak.applied ? `Reverter ${tweak.title}` : `Aplicar ${tweak.title}`}
                        />
                      </div>
                      <div className="pill-row">
                        <Badge tone={tweak.risk === 'alto' ? 'error' : tweak.risk === 'medio' ? 'warn' : 'ok'}>risco {tweak.risk}</Badge>
                        {tweak.requiresAdmin && <Badge>admin</Badge>}
                        {tweak.receipt && <Badge tone="info">recibo {tweak.receipt}</Badge>}
                      </div>
                      {tweak.applied && (
                        <Button size="sm" variant="ghost" disabled={blocked} onClick={() => setPending({ tweak, action: 'revert' })}>
                          <RotateCcw /> Reverter usando o recibo
                        </Button>
                      )}
                    </div>
                  );
                })}
              </div>
            </Card>
          );
        })}
        <Card>
          <CardHeader title="Resumo" icon={<ShieldCheck />} subtitle="Tudo que foi aplicado pode ser revertido pelo recibo." />
          <div className="stack-sm">
            <Stat label="Tweaks aplicados" value={`${appliedCount} de ${data.tweaks.length}`} detail="Cada um tem recibo em data/backups" tone="ok" />
            {!admin && <Hint tone="warn">Itens marcados como “admin” ficam bloqueados enquanto você estiver sem elevação.</Hint>}
          </div>
        </Card>
      </div>

      <Card>
        <CardHeader
          title="Programas de inicialização"
          icon={<Power />}
          subtitle="A busca só filtra a lista; nenhuma alteração é feita até você usar um controle de estado."
          action={<Badge>{filteredStartup.length} de {data.startup.length} itens</Badge>}
        />
        {data.startup.length === 0 ? (
          <EmptyState
            icon={<ListChecks />}
            title="Nenhum item foi lido nas fontes Run e pastas de Inicialização acessíveis"
            description="A lista não inclui todas as tarefas agendadas ou serviços. Se o Windows negar acesso, o resultado pode ficar incompleto; um estado vazio não confirma que o sistema não tenha programas de inicialização."
          />
        ) : (
          <div className="stack-sm">
            <div className="row-between">
              <SearchField
                label="Buscar programas de inicialização"
                value={query}
                onChange={setQuery}
                placeholder="Nome, comando ou local"
                className="grow"
              />
              <SegmentedControl<StartupFilter>
                label="Filtrar estado dos itens de inicialização"
                value={filter}
                onChange={setFilter}
                options={[
                  { value: 'all', label: `Todos (${data.startup.length})` },
                  { value: 'enabled', label: 'Habilitados' },
                  { value: 'disabled', label: 'Desabilitados' },
                ]}
              />
            </div>
            {filteredStartup.length === 0 ? (
              <div className="ui-empty">
                <span aria-hidden="true"><Search /></span>
                <h2>Nenhum item corresponde ao filtro</h2>
                <p>Limpe a busca ou troque o filtro de estado para ver os demais programas.</p>
                <Button size="sm" variant="secondary" onClick={() => { setQuery(''); setFilter('all'); }}>Limpar filtros</Button>
              </div>
            ) : (
              <div className="ui-listbox">
                <header>
                  <span>Itens de inicialização</span>
                  <span>HKCU/HKLM · reversível</span>
                </header>
                {filteredStartup.map((item) => {
                  const enabled = startupState[item.id] ?? item.enabled;
                  return (
                    <div className="ui-list-row" key={item.id}>
                      <div className="ui-list-main">
                        <strong>{item.name}</strong>
                        <small className="mono">{item.command}</small>
                      </div>
                      <div className="row">
                        <Badge>{item.source}</Badge>
                        <StatusPill tone={enabled ? 'ok' : 'neutral'}>{enabled ? 'Habilitado' : 'Desabilitado'}</StatusPill>
                        <Switch
                          checked={enabled}
                          onCheckedChange={(value) => {
                            setStartupState((current) => ({ ...current, [item.id]: value }));
                            toast.ok('Estado de inicialização atualizado', `${item.name}: ${value ? 'habilitado' : 'desabilitado'} (grava StartupApproved; nada foi desinstalado).`);
                          }}
                          label={`${enabled ? 'Desabilitar' : 'Habilitar'} ${item.name}`}
                        />
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        )}
      </Card>

      <ConfirmDialog
        open={pending !== null}
        onOpenChange={(open) => !open && setPending(null)}
        title={pending?.action === 'revert' ? `Reverter "${pending.tweak.title}"?` : `Aplicar "${pending?.tweak.title}"?`}
        description={
          pending?.action === 'revert'
            ? `O estado anterior será restaurado a partir do recibo ${pending.tweak.receipt ?? 'salvo'}.`
            : `${pending?.tweak.purpose ?? ''} O que você perde: ${pending?.tweak.loses ?? ''} Um recibo reversível será gravado em data/backups.`
        }
        confirmation={pending?.tweak.risk === 'alto' ? 'CONFIRMAR' : undefined}
        confirmLabel={pending?.action === 'revert' ? 'Reverter' : 'Aplicar tweak'}
        tone={pending?.action === 'revert' ? 'primary' : 'danger'}
        onConfirm={() => void runTweak()}
      />
    </div>
  );
}
