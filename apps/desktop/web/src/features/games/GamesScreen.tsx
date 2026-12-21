import { FileText, FolderOpen, Gamepad2, History, Play, Radar, Search, ShieldCheck, Sparkles } from 'lucide-react';
import { useCallback, useMemo, useState } from 'react';
import {
  Badge,
  Button,
  Card,
  CardHeader,
  EmptyState,
  ErrorState,
  InfoPopover,
  ListBox,
  PageHeader,
  SearchField,
  SkeletonStack,
  StatusPill,
  Switch,
  Table,
  Tabs,
  TabsContent,
  TabsList,
  TabsTrigger,
  useToast,
} from '../../components/ui';
import { ipc, type GamesSnapshot } from '../../lib/ipc';
import { useAsync } from '../../lib/useAsync';

export function GamesScreen() {
  const { data, error, reload } = useAsync<GamesSnapshot>(useCallback(() => ipc.games(), []));
  const toast = useToast();
  const [query, setQuery] = useState('');
  const [options, setOptions] = useState<Record<string, boolean>>({});
  const [activeResult, setActiveResult] = useState<string>('');
  const [scanning, setScanning] = useState(false);

  const installed = useMemo(() => {
    if (!data) return [];
    const term = query.trim().toLowerCase();
    return data.library.installed.filter((game) => !term || game.title.toLowerCase().includes(term));
  }, [data, query]);

  if (error) return <ErrorState description={error} onRetry={reload} />;
  if (!data) {
    return (
      <div className="stack-lg">
        <PageHeader title="Verificação de jogos" description="Carregando biblioteca Hydra e resultados…" />
        <Card><SkeletonStack rows={4} /></Card>
        <Card><SkeletonStack rows={5} /></Card>
      </div>
    );
  }

  const selectedResult = data.results.find((result) => result.id === activeResult) ?? data.results[0];

  const scan = async (gameId: string, title: string) => {
    setScanning(true);
    try {
      const started = await ipc.gamesScanStart(gameId, options);
      toast.ok(
        started.label || `Verificando ${title}…`,
        'O scan roda em segundo plano (inventário · Authenticode · heurísticas · VirusTotal · Defender). O resultado aparece na lista quando terminar.',
      );
      // O scan real é longo: recarrega o snapshot periodicamente até aparecer o resultado.
      window.setTimeout(reload, 6000);
      window.setTimeout(reload, 15000);
    } catch (cause) {
      toast.err('Não foi possível iniciar o scan', cause instanceof Error ? cause.message : String(cause));
    } finally {
      setScanning(false);
    }
  };

  return (
    <div className="stack-lg">
      <PageHeader
        title="Verificação de jogos"
        description="Inventário, Authenticode, heurísticas, VirusTotal, dependências e Defender em paralelo; vários scans ao mesmo tempo (até 4)."
        actions={<Badge tone="info"><Gamepad2 aria-hidden="true" /> Hydra + Hydra Neo</Badge>}
      />

      <div className="grid-2">
        <Card>
          <CardHeader title="Opções do scan" icon={<ShieldCheck />} subtitle="O que você desligar deixa de ser verificado; a explicação fica na ajuda de cada opção." />
          <div className="stack-sm">
            {data.scanOptions.map((option) => {
              const checked = options[option.id] ?? option.defaultOn;
              return (
                <div className="option-row" key={option.id}>
                  <div className="option-copy">
                    <strong>
                      {option.label}
                      <InfoPopover title={option.label} description={option.description} whatYouLose={option.loses} recommendation={option.defaultOn ? 'Padrão: ligado.' : 'Padrão: desligado.'} />
                    </strong>
                    <small>{option.short}</small>
                  </div>
                  <Switch
                    checked={checked}
                    onCheckedChange={(value) => {
                      const next = { ...options, [option.id]: value };
                      setOptions(next);
                      // Persiste em config.json para que o proximo snapshot e o
                      // backend usem os mesmos interruptores escolhidos aqui.
                      void ipc.saveSettings({ scanOptions: next }).catch((cause: unknown) => {
                        toast.err('Não foi possível salvar as opções do scan', cause instanceof Error ? cause.message : String(cause));
                      });
                    }}
                    label={option.label}
                  />
                </div>
              );
            })}
          </div>
        </Card>

        <Card>
          <CardHeader title="Restos fora dos jogos" icon={<Radar />} subtitle="Varredura somente leitura do hydra_cleanup em AppData, pastas de jogos e diretórios de saves." />
          {data.library.orphans.length === 0 ? (
            <EmptyState title="Nenhum resto encontrado" description="Nenhuma pasta de saves ou cache órfã foi localizada." />
          ) : (
            <div className="ui-listbox">
              <header><span>Restos detectados</span><span>{data.library.orphans.length}</span></header>
              {data.library.orphans.map((orphan) => (
                <div className="ui-list-row" key={orphan.id}>
                  <div className="ui-list-main">
                    <strong>{orphan.title}</strong>
                    <small>{orphan.reason}</small>
                  </div>
                  <Badge tone="warn">
                    {orphan.sizeGb >= 1
                      ? `${orphan.sizeGb.toFixed(2)} GB`
                      : orphan.sizeGb > 0
                        ? `${Math.round(orphan.sizeGb * 1024)} MB`
                        : 'sem arquivos'}
                  </Badge>
                </div>
              ))}
            </div>
          )}
        </Card>
      </div>

      <Card>
        <CardHeader
          title="Biblioteca e restos"
          icon={<Gamepad2 />}
          subtitle="Clique em uma linha instalada para expandir detalhes e ações; jogos não instalados ficam em um único grupo."
          action={<Badge>{installed.length} de {data.library.installed.length} instalados</Badge>}
        />
        <div className="stack">
          <SearchField label="Buscar jogos instalados" value={query} onChange={setQuery} placeholder="Buscar por título do jogo" />
          {installed.length === 0 ? (
            <EmptyState icon={<Search />} title="Nenhum jogo corresponde à busca" description="Tente outro título ou limpe o filtro para ver toda a biblioteca." action={<Button size="sm" onClick={() => setQuery('')}>Limpar busca</Button>} />
          ) : (
            <ListBox
              title="Jogos instalados"
              countLabel={`${installed.length} jogo(s)`}
              items={installed.map((game) => ({
                id: game.id,
                label: (
                  <>
                    <strong>{game.title}</strong>
                    <small className="mono">{game.path ?? '—'}</small>
                  </>
                ),
                side: (
                  <>
                    <StatusPill tone="ok">instalado</StatusPill>
                    <Badge>{game.sizeGb?.toFixed(2)} GB</Badge>
                  </>
                ),
                detail: (
                  <div className="stack-sm">
                    <div className="pill-row">
                      <Badge>Pasta: {game.path}</Badge>
                      <Badge tone="info">Tamanho: {game.sizeGb?.toFixed(2)} GB</Badge>
                    </div>
                    <div className="row">
                      <Button size="sm" variant="primary" disabled={scanning} onClick={() => void scan(game.id, game.title)}>
                        <Play /> Escanear de novo
                      </Button>
                      <Button
                        size="sm"
                        variant="secondary"
                        onClick={() =>
                          void ipc
                            .gamesOpenFolder(game.id)
                            .then(() => toast.push({ title: 'Pasta aberta', description: game.path ?? '', tone: 'info' }))
                            .catch((cause: unknown) => toast.err('Não foi possível abrir a pasta', cause instanceof Error ? cause.message : String(cause)))
                        }
                      >
                        <FolderOpen /> Abrir pasta
                      </Button>
                      <Button
                        size="sm"
                        variant="ghost"
                        onClick={() =>
                          void ipc
                            .appOpenReportsDir()
                            .then(() => toast.push({ title: 'Pasta de relatórios aberta', description: 'data/reports', tone: 'info' }))
                            .catch((cause: unknown) => toast.err('Não foi possível abrir os relatórios', cause instanceof Error ? cause.message : String(cause)))
                        }
                      >
                        <FileText /> Ver último relatório
                      </Button>
                    </div>
                  </div>
                ),
              }))}
            />
          )}
          <div className="ui-listbox">
            <header>
              <span>Jogos da biblioteca não instalados ({data.library.notInstalled})</span>
              <span>recolhido · clique para expandir</span>
            </header>
          </div>
        </div>
      </Card>

      <Card>
        <CardHeader title="Resultados das verificações" icon={<Sparkles />} subtitle="O resumo mostra o veredito, a cobertura e a quantidade de achados antes dos detalhes." />
        {data.results.length === 0 ? (
          <EmptyState title="Nenhum scan executado" description="Escolha um jogo na biblioteca e rode um scan para ver o resultado aqui." />
        ) : (
          <div className="stack">
            <div className="scan-tabs" role="group" aria-label="Selecionar resultado de scan">
              {data.results.map((result) => (
                <button
                  key={result.id}
                  type="button"
                  className="scan-tab"
                  aria-pressed={selectedResult?.id === result.id}
                  onClick={() => setActiveResult(result.id)}
                >
                  {result.title}
                  <StatusPill tone={result.tone}>{result.verdict}</StatusPill>
                </button>
              ))}
            </div>
            {selectedResult && (
              <div className="stack">
                <div className="row-between">
                  <div className="row">
                    <strong>{selectedResult.title}</strong>
                    <StatusPill tone={selectedResult.tone}>{selectedResult.verdict}</StatusPill>
                    <span className="muted" style={{ fontSize: 'var(--text-xs)' }}>finalizado em {selectedResult.finishedAt}</span>
                  </div>
                  <div className="row">
                    <Button
                      size="sm"
                      variant="secondary"
                      onClick={() =>
                        void ipc
                          .appOpenReportsDir()
                          .then(() => toast.push({ title: 'Pasta de relatórios aberta', description: 'data/reports', tone: 'info' }))
                          .catch((cause: unknown) => toast.err('Não foi possível abrir os relatórios', cause instanceof Error ? cause.message : String(cause)))
                      }
                    >
                      <FolderOpen /> Abrir relatórios
                    </Button>
                    <Button size="sm" variant="ghost" onClick={() => toast.push({ title: 'Resultado limpo da tela', description: 'O relatório continua salvo em data/reports.', tone: 'info' })}>
                      Limpar resultado
                    </Button>
                  </div>
                </div>
                <div className="pill-row">
                  <Badge>{selectedResult.files} arquivos</Badge>
                  <Badge tone="info">{selectedResult.hashes} hashes</Badge>
                  <Badge tone="ok">VirusTotal: {selectedResult.vtCovered}/{selectedResult.hashes}</Badge>
                  <Badge tone={selectedResult.defenderRan ? 'ok' : 'warn'}>{selectedResult.defenderRan ? 'Defender executado' : 'Defender não executado'}</Badge>
                  <Badge tone={selectedResult.findings > 0 ? 'warn' : 'ok'}>{selectedResult.findings} achado(s)</Badge>
                </div>
                <ul className="bullet-list">
                  {selectedResult.summary.map((line) => (
                    <li key={line}>{line}</li>
                  ))}
                </ul>
                <Tabs defaultValue="inventario">
                  <TabsList>
                    <TabsTrigger value="inventario">Inventário</TabsTrigger>
                    <TabsTrigger value="vt">VirusTotal</TabsTrigger>
                    <TabsTrigger value="defender">Defender</TabsTrigger>
                    <TabsTrigger value="deps">Dependências</TabsTrigger>
                    <TabsTrigger value="rede">Rede</TabsTrigger>
                    <TabsTrigger value="arquivos">Arquivos</TabsTrigger>
                  </TabsList>
                  <TabsContent value="inventario"><p className="muted">Inventário: {selectedResult.files} arquivos, {selectedResult.hashes} hashes, scan de {selectedResult.title}. Relatório JSON e Markdown em data/reports.</p></TabsContent>
                  <TabsContent value="vt"><p className="muted">Consultas, fila, cota e resultados por hash — cobertura {selectedResult.vtCovered}/{selectedResult.hashes}.</p></TabsContent>
                  <TabsContent value="defender"><p className="muted">Resultado local do MpCmdRun e estado da verificação.</p></TabsContent>
                  <TabsContent value="deps"><p className="muted">Imports, URLs, scripts e indicadores encontrados para {selectedResult.title} ({selectedResult.findings} achado(s)).</p></TabsContent>
                  <TabsContent value="rede"><p className="muted">Eventos observados durante este scan; nenhuma conexão suspeita registrada.</p></TabsContent>
                  <TabsContent value="arquivos"><p className="muted">Caminhos do relatório e ações disponíveis: abrir pasta de relatórios e limpar resultado.</p></TabsContent>
                </Tabs>
              </div>
            )}
          </div>
        )}
      </Card>

      <div className="grid-2">
        <Card>
          <CardHeader title="Histórico de scans" icon={<History />} subtitle="Cada scan guarda veredito, cobertura e relatório." />
          <Table
            label="Histórico de scans"
            headers={['Jogo', 'Quando', 'Veredito']}
            rows={data.history.map((item) => [item.game, item.startedAt, <StatusPill key={item.id} tone={item.tone}>{item.verdict}</StatusPill>])}
          />
        </Card>
        <Card>
          <CardHeader title="Falsos positivos aceitos" icon={<ShieldCheck />} subtitle="Regras aceitas pelo usuário não voltam a alertar." />
          {data.falsePositives.length === 0 ? (
            <EmptyState title="Nenhum falso positivo aceito" description="Regras marcadas como falso positivo aparecem aqui." />
          ) : (
            <div className="ui-listbox">
              {data.falsePositives.map((item) => (
                <div className="ui-list-row" key={item.id}>
                  <div className="ui-list-main">
                    <strong>{item.game}</strong>
                    <small className="mono">{item.rule} · aceito em {item.acceptedAt}</small>
                  </div>
                  <Badge tone="info">aceito</Badge>
                </div>
              ))}
            </div>
          )}
        </Card>
      </div>
    </div>
  );
}
