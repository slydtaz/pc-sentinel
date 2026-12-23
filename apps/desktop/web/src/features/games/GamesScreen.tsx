import {
  AlertTriangle,
  CheckCircle2,
  FileText,
  FolderOpen,
  Gamepad2,
  History,
  Play,
  Radar,
  Search,
  ShieldCheck,
  Sparkles,
  X,
} from 'lucide-react';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Badge,
  Button,
  Card,
  CardHeader,
  EmptyState,
  ErrorState,
  Hint,
  InfoPopover,
  KeyValue,
  KeyValueList,
  ListBox,
  PageHeader,
  ProgressBar,
  SearchField,
  SkeletonStack,
  Stat,
  StatusPill,
  Switch,
  Table,
  Tabs,
  TabsContent,
  TabsList,
  TabsTrigger,
  useToast,
} from '../../components/ui';
import {
  ipc,
  type GameScanReportDetail,
  type GamesSnapshot,
  type ScanFindingDetail,
  type Tone,
} from '../../lib/ipc';
import { useAsync } from '../../lib/useAsync';

function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  const exponent = Math.min(units.length - 1, Math.floor(Math.log(bytes) / Math.log(1024)));
  const value = bytes / 1024 ** exponent;
  const digits = exponent === 0 || value >= 100 ? 0 : 2;
  return `${value.toLocaleString('pt-BR', { maximumFractionDigits: digits })} ${units[exponent]}`;
}

function formatDuration(ms: number): string {
  if (!Number.isFinite(ms) || ms <= 0) return '—';
  const totalSeconds = Math.round(ms / 1000);
  const minutes = Math.floor(totalSeconds / 60);
  const seconds = totalSeconds % 60;
  if (minutes === 0) return `${seconds} s`;
  return `${minutes} min ${seconds} s`;
}

function severityTone(severity: string): Tone {
  switch (severity) {
    case 'critical':
    case 'high':
      return 'error';
    case 'medium':
      return 'warn';
    case 'low':
      return 'info';
    default:
      return 'neutral';
  }
}

function importKindTone(kind: string): Tone {
  if (kind === 'ausente') return 'warn';
  if (kind === 'local') return 'info';
  return 'neutral';
}

function FindingRow({
  finding,
  actingKey,
  onAccept,
  onRemove,
}: {
  finding: ScanFindingDetail;
  actingKey: string | null;
  onAccept: (fpKey: string) => void;
  onRemove: (fpKey: string) => void;
}) {
  return (
    <div className="option-row">
      <div style={{ display: 'grid', gap: 'var(--space-1)', minWidth: 0 }}>
        <div className="row">
          <Badge tone={severityTone(finding.severity)}>{finding.severityLabel}</Badge>
          <strong style={{ overflowWrap: 'anywhere' }}>{finding.title}</strong>
          {finding.accepted && <StatusPill tone="ok">falso positivo aceito</StatusPill>}
        </div>
        <p className="muted" style={{ margin: 0, fontSize: 'var(--text-sm)' }}>
          {finding.detail}
        </p>
        {finding.path && (
          <small className="mono muted" style={{ overflowWrap: 'anywhere' }}>
            {finding.path}
          </small>
        )}
        <div className="row">
          {finding.category && <Badge>{finding.category}</Badge>}
          {finding.rule && <Badge>regra: {finding.rule}</Badge>}
          {finding.hash && <Badge tone="neutral">hash: {finding.hash}</Badge>}
        </div>
      </div>
      <div className="row" style={{ flex: 'none' }}>
        {finding.accepted ? (
          finding.fpKey ? (
            <Button
              size="sm"
              variant="secondary"
              loading={actingKey === finding.fpKey}
              onClick={() => onRemove(finding.fpKey as string)}
            >
              Remover FP
            </Button>
          ) : (
            <Badge tone="neutral">sem chave</Badge>
          )
        ) : finding.fpKey ? (
          <Button
            size="sm"
            variant="secondary"
            loading={actingKey === finding.fpKey}
            onClick={() => onAccept(finding.fpKey as string)}
          >
            <CheckCircle2 /> Aceitar como falso positivo
          </Button>
        ) : (
          <Badge tone="neutral">sem chave para FP</Badge>
        )}
      </div>
    </div>
  );
}

function StringList({ title, items }: { title: string; items: string[] }) {
  if (items.length === 0) return null;
  return (
    <div className="ui-listbox">
      <header>
        <span>{title}</span>
        <span>{items.length}</span>
      </header>
      {items.map((item, index) => (
        <div className="ui-list-row" key={`${item}-${index}`} style={{ cursor: 'default' }}>
          <span className="mono" style={{ overflowWrap: 'anywhere' }}>
            {item}
          </span>
        </div>
      ))}
    </div>
  );
}

export function GamesScreen() {
  const { data, error, reload, setData } = useAsync<GamesSnapshot>(useCallback(() => ipc.games(), []));
  const toast = useToast();
  const [query, setQuery] = useState('');
  const [options, setOptions] = useState<Record<string, boolean>>({});
  const [activeResult, setActiveResult] = useState<string>('');
  const [startingId, setStartingId] = useState<string | null>(null);
  const [report, setReport] = useState<GameScanReportDetail | null>(null);
  const [reportError, setReportError] = useState<string | null>(null);
  const [reportLoading, setReportLoading] = useState(false);
  const [reportVersion, setReportVersion] = useState(0);
  const [actingKey, setActingKey] = useState<string | null>(null);
  const [dismissingError, setDismissingError] = useState<string | null>(null);

  const installed = useMemo(() => {
    if (!data) return [];
    const term = query.trim().toLowerCase();
    return data.library.installed.filter((game) => !term || game.title.toLowerCase().includes(term));
  }, [data, query]);

  const runningScans = data?.runningScans ?? [];
  const runningCount = runningScans.length;
  const previousRunningCount = useRef(runningCount);

  // Quando um scan termina (a contagem de ativos diminui), recarrega o snapshot
  // completo para trazer resultado, historico e falsos positivos atualizados.
  useEffect(() => {
    if (runningCount < previousRunningCount.current) reload();
    previousRunningCount.current = runningCount;
  }, [runningCount, reload]);

  // Enquanto houver scan em segundo plano, consulta somente o estado leve
  // (`games_scan_status`). O snapshot completo (biblioteca Hydra, relatorios e
  // restos) so e recarregado quando a contagem de scans ativos muda.
  useEffect(() => {
    if (runningCount === 0) return;
    let alive = true;
    const timer = window.setInterval(() => {
      ipc
        .gamesScanStatus()
        .then((status) => {
          if (!alive) return;
          setData((current) => ({
            ...current,
            runningScans: status.runningScans,
            scanErrors: status.scanErrors,
          }));
        })
        .catch(() => {
          // Falha transitoria: a proxima rodada tenta de novo e o reload no fim corrige.
        });
    }, 1000);
    return () => {
      alive = false;
      window.clearInterval(timer);
    };
  }, [runningCount, setData]);

  const selectedResult = data
    ? data.results.find((result) => result.id === activeResult) ?? data.results[0]
    : undefined;
  const selectedId = selectedResult?.id ?? '';

  useEffect(() => {
    if (!selectedId) {
      setReport(null);
      setReportError(null);
      setReportLoading(false);
      return;
    }
    let alive = true;
    setReportLoading(true);
    setReportError(null);
    ipc
      .gamesScanReport(selectedId)
      .then((detail) => {
        if (alive) setReport(detail);
      })
      .catch((cause: unknown) => {
        if (alive) {
          setReport(null);
          setReportError(cause instanceof Error ? cause.message : String(cause));
        }
      })
      .finally(() => {
        if (alive) setReportLoading(false);
      });
    return () => {
      alive = false;
    };
  }, [selectedId, reportVersion]);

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

  const runningByGame = new Map(runningScans.map((scan) => [scan.gameId, scan]));

  const scan = async (gameId: string, title: string) => {
    setStartingId(gameId);
    try {
      const started = await ipc.gamesScanStart(gameId, options);
      toast.ok(
        started.label || `Verificando ${title}…`,
        'O scan roda em segundo plano (inventário · Authenticode · heurísticas · VirusTotal · Defender). O progresso aparece acima e o resultado entra na lista quando terminar.',
      );
      // O snapshot passa a mostrar o scan em andamento; o polling assume daí.
      reload();
    } catch (cause) {
      toast.err('Não foi possível iniciar o scan', cause instanceof Error ? cause.message : String(cause));
    } finally {
      setStartingId(null);
    }
  };

  const openReports = () => {
    void ipc
      .appOpenReportsDir()
      .then(() => toast.push({ title: 'Pasta de relatórios aberta', description: 'data/reports', tone: 'info' }))
      .catch((cause: unknown) => toast.err('Não foi possível abrir os relatórios', cause instanceof Error ? cause.message : String(cause)));
  };

  const openGameFolder = (gameId: string, path?: string) => {
    void ipc
      .gamesOpenFolder(gameId)
      .then(() => toast.push({ title: 'Pasta aberta', description: path ?? '', tone: 'info' }))
      .catch((cause: unknown) => toast.err('Não foi possível abrir a pasta', cause instanceof Error ? cause.message : String(cause)));
  };

  const acceptFinding = async (fpKey: string) => {
    if (!selectedResult) return;
    setActingKey(fpKey);
    try {
      const updated = await ipc.gamesAcceptFp(selectedResult.id, fpKey);
      setReport(updated);
      toast.ok('Falso positivo aceito', 'O achado deixa de contar no veredito deste scan e dos próximos.');
      reload();
    } catch (cause) {
      toast.err('Não foi possível aceitar o falso positivo', cause instanceof Error ? cause.message : String(cause));
    } finally {
      setActingKey(null);
    }
  };

  const removeFp = async (fpKey: string) => {
    setActingKey(fpKey);
    try {
      await ipc.gamesRemoveFp(fpKey);
      toast.ok('Falso positivo removido', 'O achado volta a contar no veredito deste e dos próximos scans.');
      setReportVersion((value) => value + 1);
      reload();
    } catch (cause) {
      toast.err('Não foi possível remover o falso positivo', cause instanceof Error ? cause.message : String(cause));
    } finally {
      setActingKey(null);
    }
  };

  const dismissError = async (errorId: string) => {
    setDismissingError(errorId);
    try {
      await ipc.gamesDismissError(errorId);
      reload();
    } catch (cause) {
      toast.err('Não foi possível dispensar a falha', cause instanceof Error ? cause.message : String(cause));
    } finally {
      setDismissingError(null);
    }
  };

  const reportReady = report !== null && report.id === selectedResult?.id;
  const effectiveFindings = reportReady
    ? report.findings.filter((finding) => !finding.accepted).length
    : selectedResult?.findings ?? 0;
  const acceptedCount = reportReady
    ? report.findings.filter((finding) => finding.accepted).length
    : selectedResult?.acceptedFindings ?? 0;
  const libraryGame = selectedResult
    ? data.library.installed.find((game) => game.title === selectedResult.title)
    : undefined;

  return (
    <div className="stack-lg">
      <PageHeader
        title="Verificação de jogos"
        description="Inventário, Authenticode, heurísticas, VirusTotal, dependências e Defender em paralelo; vários scans ao mesmo tempo (até 4)."
        actions={<Badge tone="info"><Gamepad2 aria-hidden="true" /> Hydra + Hydra Neo</Badge>}
      />

      {runningScans.length > 0 && (
        <Card>
          <CardHeader
            title="Scans em andamento"
            icon={<Radar />}
            subtitle="Os scans rodam em segundo plano; esta lista e os resultados atualizam sozinhos enquanto houver scan ativo."
            action={<Badge tone="info">{runningScans.length} rodando</Badge>}
          />
          <div className="stack">
            {runningScans.map((scan) => {
              const total = scan.totalStages > 0 ? scan.totalStages : 8;
              const percent = Math.max(0, Math.min(100, (scan.stage / total) * 100));
              return (
                <div className="stack-sm" key={scan.id}>
                  <div className="row-between">
                    <div className="row">
                      <strong>{scan.title}</strong>
                      <StatusPill tone="info" pulse>em andamento</StatusPill>
                      <span className="muted" style={{ fontSize: 'var(--text-xs)' }}>
                        etapa {Math.min(scan.stage + (scan.stage < total ? 1 : 0), total)} de {total}
                      </span>
                    </div>
                    <span className="muted" style={{ fontSize: 'var(--text-xs)' }}>{scan.progressMessage || scan.label}</span>
                  </div>
                  <ProgressBar value={percent} label={`Progresso do scan de ${scan.title}`} />
                </div>
              );
            })}
          </div>
        </Card>
      )}

      {data.scanErrors.length > 0 && (
        <Card>
          <CardHeader
            title="Falhas de scan"
            icon={<AlertTriangle />}
            subtitle="Erros ao executar ou salvar um scan em segundo plano; nada é escondido no log."
            action={(
              <Button
                size="sm"
                variant="ghost"
                loading={dismissingError === '*'}
                onClick={() => {
                  setDismissingError('*');
                  void ipc
                    .gamesDismissError()
                    .then(() => reload())
                    .catch((cause: unknown) => toast.err('Não foi possível dispensar as falhas', cause instanceof Error ? cause.message : String(cause)))
                    .finally(() => setDismissingError(null));
                }}
              >
                Dispensar todas
              </Button>
            )}
          />
          <div className="ui-listbox">
            <header>
              <span>Falhas registradas</span>
              <span>{data.scanErrors.length}</span>
            </header>
            {data.scanErrors.map((failure) => (
              <div className="ui-list-row" key={failure.id} style={{ cursor: 'default', alignItems: 'flex-start' }}>
                <div className="ui-list-main" style={{ whiteSpace: 'normal' }}>
                  <strong>{failure.title}</strong>
                  <small style={{ whiteSpace: 'normal', overflowWrap: 'anywhere', color: 'var(--tone-error, inherit)' }}>{failure.message}</small>
                  <small>{failure.at}</small>
                </div>
                <Button
                  size="sm"
                  variant="ghost"
                  loading={dismissingError === failure.id}
                  onClick={() => void dismissError(failure.id)}
                >
                  <X /> Dispensar
                </Button>
              </div>
            ))}
          </div>
        </Card>
      )}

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
              items={installed.map((game) => {
                const running = runningByGame.get(game.id);
                const busy = startingId === game.id || running !== undefined;
                return {
                  id: game.id,
                  label: (
                    <>
                      <strong>{game.title}</strong>
                      <small className="mono">{game.path ?? '—'}</small>
                    </>
                  ),
                  side: (
                    <>
                      {running ? <StatusPill tone="info" pulse>escan…</StatusPill> : <StatusPill tone="ok">instalado</StatusPill>}
                      <Badge>{game.sizeGb != null ? `${game.sizeGb.toFixed(2)} GB` : 'tamanho ?'}</Badge>
                    </>
                  ),
                  detail: (
                    <div className="stack-sm">
                      <div className="pill-row">
                        <Badge>Pasta: {game.path ?? '—'}</Badge>
                        <Badge tone="info">Tamanho: {game.sizeGb != null ? `${game.sizeGb.toFixed(2)} GB` : 'não informado'}</Badge>
                        {running && <Badge tone="info">{running.progressMessage || running.label}</Badge>}
                      </div>
                      <div className="row">
                        <Button
                          size="sm"
                          variant="primary"
                          loading={busy}
                          disabled={busy}
                          onClick={() => void scan(game.id, game.title)}
                        >
                          <Play /> {running ? 'Escaneando…' : 'Escanear de novo'}
                        </Button>
                        <Button
                          size="sm"
                          variant="secondary"
                          onClick={() => openGameFolder(game.id, game.path)}
                        >
                          <FolderOpen /> Abrir pasta
                        </Button>
                        <Button size="sm" variant="ghost" onClick={openReports}>
                          <FileText /> Ver último relatório
                        </Button>
                      </div>
                    </div>
                  ),
                };
              })}
            />
          )}
          {data.library.notInstalled > 0 && (
            <Hint>
              {data.library.notInstalled} jogo(s) da biblioteca do Hydra não estão instalados nesta máquina e por isso não podem ser escaneados.
            </Hint>
          )}
        </div>
      </Card>

      <Card>
        <CardHeader
          title="Resultados das verificações"
          icon={<Sparkles />}
          subtitle="Escolha um scan para ver achados, inventário, VirusTotal, Defender, dependências, rede e arquivos do relatório."
        />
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
                    <Button size="sm" variant="secondary" onClick={openReports}>
                      <FolderOpen /> Abrir relatórios
                    </Button>
                  </div>
                </div>
                <div className="pill-row">
                  <Badge>{selectedResult.files} arquivos</Badge>
                  <Badge tone="info">{selectedResult.hashes} hashes</Badge>
                  <Badge tone="ok">VirusTotal: {selectedResult.vtCovered}/{selectedResult.hashes}</Badge>
                  <Badge tone={selectedResult.defenderRan ? 'ok' : 'warn'}>{selectedResult.defenderRan ? 'Defender executado' : 'Defender não executado'}</Badge>
                  <Badge tone={effectiveFindings > 0 ? 'warn' : 'ok'}>{effectiveFindings} achado(s) efetivo(s)</Badge>
                  {acceptedCount > 0 && <Badge tone="ok">{acceptedCount} aceito(s) como falso positivo</Badge>}
                </div>
                {selectedResult.summary.length > 0 && (
                  <ul className="bullet-list">
                    {selectedResult.summary.map((line, index) => (
                      <li key={`${line}-${index}`}>{line}</li>
                    ))}
                  </ul>
                )}

                {reportError && report?.id !== selectedResult.id ? (
                  <Hint tone="error">
                    Não foi possível carregar o relatório completo deste scan: {reportError}.{' '}
                    <Button size="sm" variant="secondary" onClick={() => setReportVersion((value) => value + 1)}>
                      Tentar novamente
                    </Button>
                  </Hint>
                ) : null}

                {(!reportReady && (reportLoading || reportError === null)) ? (
                  <Card><SkeletonStack rows={5} /></Card>
                ) : reportReady ? (
                  <Tabs key={selectedResult.id} defaultValue={report.findings.length > 0 ? 'achados' : 'inventario'}>
                    <TabsList>
                      <TabsTrigger value="achados">Achados ({effectiveFindings})</TabsTrigger>
                      <TabsTrigger value="inventario">Inventário</TabsTrigger>
                      <TabsTrigger value="vt">VirusTotal</TabsTrigger>
                      <TabsTrigger value="defender">Defender</TabsTrigger>
                      <TabsTrigger value="deps">Dependências</TabsTrigger>
                      <TabsTrigger value="rede">Rede</TabsTrigger>
                      <TabsTrigger value="arquivos">Arquivos</TabsTrigger>
                    </TabsList>

                    <TabsContent value="achados">
                      <div className="stack">
                        <div className="row-between">
                          <div className="pill-row">
                            <Badge tone={effectiveFindings > 0 ? 'warn' : 'ok'}>{effectiveFindings} efetivo(s)</Badge>
                            {acceptedCount > 0 && <Badge tone="ok">{acceptedCount} aceito(s) como falso positivo</Badge>}
                          </div>
                          {report.verdictReason && (
                            <span className="muted" style={{ fontSize: 'var(--text-xs)' }}>{report.verdictReason}</span>
                          )}
                        </div>
                        {report.findings.length === 0 ? (
                          <EmptyState
                            headingLevel="h3"
                            title="Nenhum achado neste scan"
                            description="O relatório não registrou nenhum indicador de risco para este jogo."
                          />
                        ) : (
                          <div className="ui-listbox" style={{ padding: '0 var(--space-2)' }}>
                            {report.findings.map((finding, index) => (
                              <FindingRow
                                key={`${finding.rule}-${finding.path ?? finding.hash ?? index}`}
                                finding={finding}
                                actingKey={actingKey}
                                onAccept={(key) => void acceptFinding(key)}
                                onRemove={(key) => void removeFp(key)}
                              />
                            ))}
                          </div>
                        )}
                        <Hint>
                          Aceitar como falso positivo não apaga nem altera nenhum arquivo: o achado deixa de contar no veredito deste e dos próximos scans. Você pode remover o aceite a qualquer momento na lista de falsos positivos aceitos.
                        </Hint>
                      </div>
                    </TabsContent>

                    <TabsContent value="inventario">
                      <div className="stack">
                        <div className="grid-3">
                          <Stat label="Arquivos inventariados" value={report.inventory.totalFiles} detail={`${formatBytes(report.inventory.totalBytes)} no total`} />
                          <Stat label="Hashes calculados" value={report.inventory.hashedFiles} detail={`${report.inventory.skippedLarge} grande(s) ignorado(s)`} />
                          <Stat label="Executáveis (PE)" value={report.inventory.peFiles} detail={`${report.inventory.riskFiles} com indicador de risco`} tone={report.inventory.riskFiles > 0 ? 'warn' : 'neutral'} />
                          <Stat label="Assinaturas válidas" value={report.inventory.signedValid} detail={`${report.inventory.signedInvalid} inválida(s) · ${report.inventory.unsigned} sem assinatura`} tone={report.inventory.signedInvalid > 0 ? 'warn' : 'neutral'} />
                          <Stat label="Scripts / compactados" value={`${report.inventory.scripts} / ${report.inventory.archives}`} detail="scripts · arquivos compactados" />
                          <Stat label="Fila do VirusTotal" value={report.inventory.vtQueueFiles} detail={`${report.vt.checked} consultado(s)`} />
                        </div>
                        <KeyValueList>
                          <KeyValue label="Jogo" value={report.title} />
                          <KeyValue label="Caminho" value={<span className="mono">{report.targetPath}</span>} />
                          <KeyValue label="Tipo" value={report.kind} />
                          <KeyValue label="Início" value={report.startedAt} />
                          <KeyValue label="Fim" value={report.finishedAt} />
                          <KeyValue label="Duração" value={formatDuration(report.durationMs)} />
                        </KeyValueList>
                      </div>
                    </TabsContent>

                    <TabsContent value="vt">
                      <div className="stack">
                        <div className="pill-row">
                          <Badge tone={report.vt.enabled ? 'ok' : 'neutral'}>{report.vt.enabled ? 'Consulta habilitada' : 'Consulta desabilitada'}</Badge>
                          <Badge tone={report.vt.keyPresent ? 'ok' : 'warn'}>{report.vt.keyPresent ? 'Chave configurada' : 'Sem chave'}</Badge>
                          <Badge tone="info">{report.vt.checked} consulta(s)</Badge>
                          {report.vt.queue > 0 && <Badge tone="warn">{report.vt.queue} na fila</Badge>}
                          {report.vt.pendingQuota > 0 && <Badge tone="warn">{report.vt.pendingQuota} aguardando cota</Badge>}
                        </div>
                        {report.vt.errors.length > 0 && (
                          <div className="stack-sm">
                            {report.vt.errors.map((message, index) => (
                              <Hint key={`${message}-${index}`} tone="warn">{message}</Hint>
                            ))}
                          </div>
                        )}
                        {report.vt.results.length === 0 ? (
                          <EmptyState
                            headingLevel="h3"
                            title="Nenhum resultado do VirusTotal"
                            description={report.vt.enabled ? 'Nenhum hash foi consultado neste scan.' : 'A consulta ao VirusTotal está desligada nas opções do scan.'}
                          />
                        ) : (
                          <Table
                            label="Resultados do VirusTotal"
                            headers={['Hash / arquivo', 'Status', 'Malicioso', 'Suspeito', 'Indetectado', 'Harmless', 'Motores', 'Consultado', 'Cache']}
                            rows={report.vt.results.map((result) => [
                              <span key={`${result.id}-id`} className="mono">{result.id}</span>,
                              <StatusPill
                                key={`${result.id}-status`}
                                tone={result.malicious > 0 ? 'error' : result.suspicious > 0 ? 'warn' : 'ok'}
                              >
                                {result.status}
                              </StatusPill>,
                              result.malicious,
                              result.suspicious,
                              result.undetected,
                              result.harmless,
                              result.engines,
                              result.fetchedAt,
                              result.fromCache ? 'sim' : 'não',
                            ])}
                          />
                        )}
                        <Hint>As consultas usam apenas o hash SHA-256 dos arquivos; nenhum arquivo do jogo é enviado ao VirusTotal.</Hint>
                      </div>
                    </TabsContent>

                    <TabsContent value="defender">
                      {report.defender ? (
                        <div className="stack">
                          <div className="pill-row">
                            <Badge tone={report.defender.ran ? 'ok' : 'neutral'}>{report.defender.ran ? 'MpCmdRun executado' : 'Não executado'}</Badge>
                            <Badge tone={report.defender.detectOnly ? 'info' : 'warn'}>{report.defender.detectOnly ? 'Somente detectar' : 'Com remediação'}</Badge>
                            <Badge tone={report.defender.exitCode === 0 ? 'ok' : 'warn'}>código de saída {report.defender.exitCode}</Badge>
                            {report.defender.canceled && <Badge tone="warn">cancelado</Badge>}
                            <Badge tone={report.defender.detections.length > 0 ? 'error' : 'ok'}>
                              {report.defender.detections.length} detecção(ões)
                            </Badge>
                          </div>
                          {report.defender.detections.length > 0 ? (
                            <StringList title="Detecções do Defender" items={report.defender.detections} />
                          ) : (
                            <p className="muted" style={{ margin: 0 }}>Nenhuma detecção local registrada pelo Defender.</p>
                          )}
                          {report.defender.notes.length > 0 && (
                            <ul className="bullet-list">
                              {report.defender.notes.map((note, index) => (
                                <li key={`${note}-${index}`}>{note}</li>
                              ))}
                            </ul>
                          )}
                        </div>
                      ) : (
                        <EmptyState
                          headingLevel="h3"
                          title="Defender não executado"
                          description="Este scan não contém resultado do MpCmdRun (a opção pode estar desligada ou o scan não coletou essa etapa)."
                        />
                      )}
                    </TabsContent>

                    <TabsContent value="deps">
                      {report.dependencies ? (
                        <div className="stack">
                          <div className="pill-row">
                            <Badge>{report.dependencies.scannedPe} PE escaneado(s)</Badge>
                            <Badge tone={report.dependencies.parseErrors > 0 ? 'warn' : 'neutral'}>{report.dependencies.parseErrors} erro(s) de leitura</Badge>
                            <Badge>{report.dependencies.scriptFilesScanned} script(s) analisado(s)</Badge>
                            <Badge tone="neutral">gerado em {report.dependencies.generatedAt}</Badge>
                          </div>
                          <div className="grid-3">
                            <Stat label="Executáveis com imports" value={report.dependencies.importsSummary.executables} detail={`${report.dependencies.importsSummary.importsTotal} imports no total`} />
                            <Stat label="Imports do sistema" value={report.dependencies.importsSummary.system} detail="DLLs do Windows" />
                            <Stat
                              label="Imports locais / ausentes"
                              value={`${report.dependencies.importsSummary.local} / ${report.dependencies.importsSummary.absent}`}
                              detail="DLLs na pasta do jogo · não encontradas"
                              tone={report.dependencies.importsSummary.absent > 0 ? 'warn' : 'neutral'}
                            />
                          </div>
                          {report.dependencies.executables.length > 0 && (
                            <div className="ui-listbox">
                              <header>
                                <span>Executáveis e imports</span>
                                <span>{report.dependencies.executables.length}</span>
                              </header>
                              {report.dependencies.executables.map((exe) => (
                                <div
                                  className="ui-list-row"
                                  key={exe.relPath}
                                  style={{ cursor: 'default', flexDirection: 'column', alignItems: 'flex-start', gap: 'var(--space-2)' }}
                                >
                                  <div className="row-between" style={{ width: '100%' }}>
                                    <strong className="mono" style={{ overflowWrap: 'anywhere' }}>{exe.relPath}</strong>
                                    <Badge>{exe.arch || 'arquitetura ?'}</Badge>
                                  </div>
                                  {exe.error && <Hint tone="warn">{exe.error}</Hint>}
                                  {exe.imports.length > 0 && (
                                    <div className="pill-row">
                                      {exe.imports.map((imp, index) => (
                                        <Badge key={`${imp.name}-${index}`} tone={importKindTone(imp.kind)}>
                                          {imp.name}
                                          {imp.kind === 'ausente' ? ' (ausente)' : ''}
                                        </Badge>
                                      ))}
                                    </div>
                                  )}
                                </div>
                              ))}
                            </div>
                          )}
                          <StringList title="Activators / indícios de ativação" items={report.dependencies.activators} />
                          <StringList title="Instaladores encontrados" items={report.dependencies.installers} />
                          <StringList title="URLs encontradas" items={report.dependencies.urls} />
                          <StringList title="IPs encontrados" items={report.dependencies.ips} />
                          {report.dependencies.notes.length > 0 && (
                            <ul className="bullet-list">
                              {report.dependencies.notes.map((note, index) => (
                                <li key={`${note}-${index}`}>{note}</li>
                              ))}
                            </ul>
                          )}
                        </div>
                      ) : (
                        <EmptyState
                          headingLevel="h3"
                          title="Sem análise de dependências"
                          description="Este scan não contém imports, DLLs ou indicadores de ativação (a opção pode estar desligada)."
                        />
                      )}
                    </TabsContent>

                    <TabsContent value="rede">
                      {report.network ? (
                        <div className="stack">
                          <div className="pill-row">
                            <Badge tone="info">modo: {report.network.mode || '—'}</Badge>
                            <Badge>{report.network.durationSecs} s observados</Badge>
                            <Badge tone={report.network.suspiciousCount > 0 ? 'warn' : 'ok'}>
                              {report.network.suspiciousCount} evento(s) suspeito(s)
                            </Badge>
                            <Badge>{report.network.events.length} evento(s)</Badge>
                          </div>
                          {report.network.events.length === 0 ? (
                            <EmptyState
                              headingLevel="h3"
                              title="Nenhum evento de rede"
                              description="Nenhuma conexão foi observada durante o período de análise deste scan."
                            />
                          ) : (
                            <Table
                              label="Eventos de rede observados"
                              headers={['Processo', 'PID', 'Destino', 'Protocolo', 'Estado', 'Host', 'Primeiro / último', 'Suspeito']}
                              rows={report.network.events.map((event, index) => [
                                <span key={`${index}-proc`} className="mono">{event.process}</span>,
                                event.pid,
                                <span key={`${index}-dest`} className="mono">{event.remoteIp}:{event.remotePort}</span>,
                                event.protocol,
                                event.state,
                                event.hostname ?? '—',
                                `${event.firstSeen} → ${event.lastSeen}`,
                                <span key={`${index}-sus`} className="row">
                                  <StatusPill tone={event.suspicious ? 'warn' : 'ok'}>{event.suspicious ? 'suspeito' : 'ok'}</StatusPill>
                                  {event.reasons.length > 0 && <small className="muted">{event.reasons.join('; ')}</small>}
                                </span>,
                              ])}
                            />
                          )}
                          {report.network.notes.length > 0 && (
                            <ul className="bullet-list">
                              {report.network.notes.map((note, index) => (
                                <li key={`${note}-${index}`}>{note}</li>
                              ))}
                            </ul>
                          )}
                        </div>
                      ) : (
                        <EmptyState
                          headingLevel="h3"
                          title="Sem dados de rede neste scan"
                          description="A análise de rede não foi coletada neste scan (a opção pode estar desligada)."
                        />
                      )}
                    </TabsContent>

                    <TabsContent value="arquivos">
                      <div className="stack">
                        <KeyValueList>
                          <KeyValue
                            label="Relatório JSON"
                            value={report.reportJsonPath
                              ? <span className="mono">{report.reportJsonPath}</span>
                              : 'Não gravado em disco (disponível apenas no banco de scans).'}
                          />
                          <KeyValue
                            label="Relatório Markdown"
                            value={report.reportMarkdownPath
                              ? <span className="mono">{report.reportMarkdownPath}</span>
                              : 'Não gravado em disco.'}
                          />
                          <KeyValue label="Pasta do jogo" value={<span className="mono">{report.targetPath}</span>} />
                        </KeyValueList>
                        <div className="row">
                          <Button size="sm" variant="secondary" onClick={openReports}>
                            <FolderOpen /> Abrir pasta de relatórios
                          </Button>
                          {libraryGame && (
                            <Button size="sm" variant="secondary" onClick={() => openGameFolder(libraryGame.id, libraryGame.path)}>
                              <FolderOpen /> Abrir pasta do jogo
                            </Button>
                          )}
                        </div>
                        {report.notes.length > 0 && (
                          <div className="stack-sm">
                            <strong>Notas do relatório</strong>
                            <ul className="bullet-list">
                              {report.notes.map((note, index) => (
                                <li key={`${note}-${index}`}>{note}</li>
                              ))}
                            </ul>
                          </div>
                        )}
                      </div>
                    </TabsContent>
                  </Tabs>
                ) : null}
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
          <CardHeader title="Falsos positivos aceitos" icon={<ShieldCheck />} subtitle="Regras aceitas pelo usuário não voltam a alertar; remova o aceite para voltar a contar." />
          {data.falsePositives.length === 0 ? (
            <EmptyState title="Nenhum falso positivo aceito" description="Regras marcadas como falso positivo aparecem aqui." />
          ) : (
            <div className="ui-listbox">
              {data.falsePositives.map((item) => (
                <div className="ui-list-row" key={item.id} style={{ cursor: 'default' }}>
                  <div className="ui-list-main">
                    <strong>{item.game}</strong>
                    <small className="mono">{item.rule} · aceito em {item.acceptedAt}</small>
                  </div>
                  <Button
                    size="sm"
                    variant="secondary"
                    loading={actingKey === item.rule}
                    onClick={() => void removeFp(item.rule)}
                  >
                    Remover
                  </Button>
                </div>
              ))}
            </div>
          )}
        </Card>
      </div>
    </div>
  );
}
