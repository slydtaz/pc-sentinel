import { AppWindow, ExternalLink, Info, PanelsTopLeft, RefreshCw, Search, ShieldCheck } from 'lucide-react';
import { useCallback, useMemo, useState } from 'react';
import {
  Badge,
  Button,
  Card,
  CardHeader,
  EmptyState,
  ErrorState,
  Hint,
  KeyValue,
  KeyValueList,
  PageHeader,
  SearchField,
  Sheet,
  SkeletonStack,
} from '../../components/ui';
import { ipc, type InstalledApp } from '../../lib/ipc';
import { useAsync } from '../../lib/useAsync';
import { useTasks } from '../../app/state';

export function AppsScreen() {
  const { data, loading, error, reload } = useAsync<InstalledApp[]>(useCallback(() => ipc.apps(), []));
  const { startTask } = useTasks();
  const [query, setQuery] = useState('');
  const [selected, setSelected] = useState<InstalledApp | null>(null);

  const filtered = useMemo(() => {
    if (!data) return [];
    const term = query.trim().toLowerCase();
    if (!term) return data;
    return data.filter((app) => `${app.name} ${app.publisher} ${app.version}`.toLowerCase().includes(term));
  }, [data, query]);

  if (error) return <ErrorState description={error} onRetry={reload} />;

  return (
    <div className="stack-lg">
      <PageHeader
        title="Aplicativos"
        description="Inventário de aplicativos Win32 registrados. Nenhuma alteração será feita nesta tela."
        actions={
          <Button
            variant="secondary"
            onClick={() =>
              startTask({
                label: 'Atualizando inventário de aplicativos…',
                area: 'Aplicativos',
                step: 'Lendo chaves Uninstall de HKCU/HKLM (32/64 bits)',
                durationMs: 2600,
                doneTitle: 'Inventário atualizado',
                doneDescription: 'Lista de aplicativos Win32 recarregada.',
              })
            }
          >
            <RefreshCw /> Atualizar inventário
          </Button>
        }
      />

      <Hint>
        <Info size={14} style={{ marginRight: 6, verticalAlign: '-2px' }} />
        O inventário não inclui apps da Microsoft Store. Desinstalação, análise de restos e quarentena reversível ainda não estão
        disponíveis nesta tela — a interface é somente leitura.
      </Hint>

      <Card>
        <CardHeader
          title="Aplicativos instalados"
          icon={<PanelsTopLeft />}
          subtitle={`${filtered.length} de ${data?.length ?? 0} itens Win32`}
          action={<Badge><ShieldCheck aria-hidden="true" /> somente leitura</Badge>}
        />
        <div className="row" style={{ marginBottom: 'var(--space-4)' }}>
          <SearchField
            label="Buscar aplicativos por nome, editor ou versão"
            value={query}
            onChange={setQuery}
            placeholder="Buscar nome, editor ou versão"
            className="grow"
          />
        </div>
        {loading ? (
          <SkeletonStack rows={6} />
        ) : filtered.length === 0 ? (
          <EmptyState
            icon={<Search />}
            title="Nenhum aplicativo corresponde à busca"
            description="Tente outro nome, editor ou versão. Se o inventário estiver vazio, nenhum item Win32 foi encontrado."
            action={<Button size="sm" variant="secondary" onClick={() => setQuery('')}>Limpar busca</Button>}
          />
        ) : (
          <div className="ui-listbox">
            <header>
              <span>Resultados</span>
              <span>{filtered.length} itens · HKCU / HKLM · 32/64 bits</span>
            </header>
            <div style={{ maxHeight: 'var(--size-560)', overflowY: 'auto', overscrollBehavior: 'contain' }}>
              {filtered.map((app) => (
                <div className="ui-list-item" key={app.id}>
                  <button type="button" onClick={() => setSelected(app)}>
                    <span className="ui-list-main">
                      <strong>{app.name}</strong>
                      <small>{app.publisher} · versão {app.version}</small>
                    </span>
                    <span className="ui-list-side">
                      {app.sizeMb !== undefined && <Badge tone="info">{app.sizeMb} MB</Badge>}
                      <Badge>{app.scope}</Badge>
                      <AppWindow size={15} aria-hidden="true" />
                    </span>
                  </button>
                </div>
              ))}
            </div>
          </div>
        )}
      </Card>

      <Sheet open={selected !== null} onOpenChange={(open) => !open && setSelected(null)} title={selected?.name ?? ''} description="Detalhes do aplicativo no inventário Win32">
        {selected && (
          <div className="stack">
            <KeyValueList>
              <KeyValue label="Editor" value={selected.publisher} />
              <KeyValue label="Versão" value={selected.version} />
              <KeyValue label="Escopo" value={selected.scope} />
              <KeyValue label="Tamanho estimado" value={selected.sizeMb !== undefined ? `${selected.sizeMb} MB` : 'não informado'} />
              <KeyValue label="ID" value={<span className="mono">{selected.id}</span>} />
              <KeyValue label="Desinstalador registrado" value={selected.uninstall ? <span className="mono">{selected.uninstall}</span> : 'não informado'} />
            </KeyValueList>
            <Hint tone="warn">
              O inventário nunca executa o desinstalador. Desinstalação completa e remoção de restos entram em uma fase futura com
              confirmação, recibos e quarentena reversível.
            </Hint>
            <Button variant="secondary" onClick={() => setSelected(null)}>
              <ExternalLink /> Fechar detalhes
            </Button>
          </div>
        )}
      </Sheet>
    </div>
  );
}
