import {
  CirclePlay,
  FileText,
  FolderOpen,
  History,
  Info,
  Play,
  Save,
  ShieldCheck,
  Terminal,
} from 'lucide-react';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Badge,
  Button,
  Card,
  CardHeader,
  CodeBlock,
  ConfirmDialog,
  EmptyState,
  ErrorState,
  Hint,
  InfoPopover,
  KeyValue,
  KeyValueList,
  PageHeader,
  Select,
  SkeletonStack,
  StatusPill,
  Switch,
  Table,
  useToast,
} from '../../components/ui';
import { ipc, isTauriRuntime, type ScanOptionsMap, type TronSnapshot } from '../../lib/ipc';
import { useLoader } from '../../lib/useLoader';

export function TronScreen({ admin }: { admin: boolean }) {
  const loader = useCallback(() => ipc.tron(), []);
  const { data, loading, error, reload, setData } = useLoader<TronSnapshot>(loader);
  const toast = useToast();
  const [profile, setProfile] = useState<string>('');
  const [search, setSearch] = useState('');
  const [confirmStart, setConfirmStart] = useState(false);
  const [confirmDryRun, setConfirmDryRun] = useState(false);
  const [savedProfiles, setSavedProfiles] = useState(false);
  const [busy, setBusy] = useState(false);
  const [liveLines, setLiveLines] = useState<string[]>([]);
  const [activePid, setActivePid] = useState(0);
  const logOffset = useRef(0);

  const activeProfile = profile || data?.activeProfile || 'padrão';
  const activeBuiltin = data?.profiles.find((item) => item.id === activeProfile)?.builtin ?? false;

  const grouped = useMemo(() => {
    if (!data) return [];
    const term = search.trim().toLowerCase();
    const options = data.options.filter((option) =>
      !term ? true : `${option.label} ${option.flag} ${option.description} ${option.group}`.toLowerCase().includes(term),
    );
    const groups = new Map<string, typeof options>();
    options.forEach((option) => {
      groups.set(option.group, [...(groups.get(option.group) ?? []), option]);
    });
    return Array.from(groups.entries());
  }, [data, search]);

  // Log ao vivo: o backend le o arquivo do Tron com cursor de byte (somente
  // leitura). Enquanto a execucao estiver ativa, buscamos linhas novas e nunca
  // inventamos conteudo quando o log ainda nao tem linha completa.
  useEffect(() => {
    if (!isTauriRuntime() || activePid <= 0) return;
    let alive = true;
    const tick = async () => {
      try {
        const tail = await ipc.tronLogTail(logOffset.current);
        if (!alive) return;
        if (tail.lines.length > 0) {
          setLiveLines((current) => [...current, ...tail.lines].slice(-200));
        }
        logOffset.current = tail.offset;
        // O backend consulta o PID real: so encerramos o acompanhamento quando
        // ele confirmar que o processo terminou.
        if (!tail.running) setActivePid(0);
      } catch {
        // Log pode estar temporariamente indisponivel; nada e simulado.
      }
    };
    void tick();
    const timer = window.setInterval(() => void tick(), 2500);
    return () => {
      alive = false;
      window.clearInterval(timer);
    };
  }, [activePid]);

  if (error) return <ErrorState description={error} onRetry={reload} />;
  if (loading || !data) {
    return (
      <div className="stack-lg">
        <PageHeader title="TronScript" description="Carregando status, perfis e opções…" />
        <Card><SkeletonStack rows={4} /></Card>
        <Card><SkeletonStack rows={5} /></Card>
      </div>
    );
  }

  const command = buildCommand(data.options);

  const toggleOption = async (id: string) => {
    try {
      const updated = await ipc.tronToggleOption(id);
      setData(updated);
    } catch (cause) {
      toast.err('Não foi possível alterar a opção', cause instanceof Error ? cause.message : String(cause));
    }
  };

  const startTron = async (dryRun: boolean) => {
    setBusy(true);
    try {
      const result = await ipc.tronStart(activeProfile, dryRun);
      toast.ok(
        dryRun ? 'Simulação do Tron iniciada' : 'TronScript iniciado',
        `PID ${result.pid} · log em ${result.logPath}`,
      );
      setLiveLines([]);
      logOffset.current = 0;
      setActivePid(result.pid);
      reload();
    } catch (cause) {
      toast.err('Falha ao iniciar o TronScript', cause instanceof Error ? cause.message : String(cause));
    } finally {
      setBusy(false);
    }
  };

  const saveProfile = async () => {
    if (activeBuiltin) {
      toast.err('Perfil embutido', 'Os perfis embutidos não podem ser sobrescritos.');
      return;
    }
    const selection: ScanOptionsMap = {};
    data.options.filter((option) => !option.readOnly).forEach((option) => {
      selection[option.id] = option.value;
    });
    try {
      await ipc.tronSaveProfile(activeProfile, selection);
      setSavedProfiles(true);
      toast.ok('Perfil salvo', `Perfil "${activeProfile}" gravado em tron_profiles.json (schema 1).`);
      reload();
    } catch (cause) {
      toast.err('Não foi possível salvar o perfil', cause instanceof Error ? cause.message : String(cause));
    }
  };

  return (
    <div className="stack-lg">
      <PageHeader
        title="TronScript"
        description="Detecção local, plano e execução. O app também pode baixar/atualizar o Tron oficial com verificação SHA-256 + 7-Zip."
        actions={
          <>
            <Button variant="secondary" onClick={() => toast.push({ title: 'Pasta do Tron', description: data.folder, tone: 'info' })}>
              <FolderOpen /> Mostrar pasta
            </Button>
            <Button variant="primary" disabled={!admin} onClick={() => setConfirmStart(true)}>
              <Play /> Iniciar Tron
            </Button>
          </>
        }
      />

      <Card variant="hero">
        <div className="hero-strip">
          <span className="hero-icon" aria-hidden="true"><Terminal /></span>
          <div className="hero-copy">
            <div className="row">
              <StatusPill tone={data.detected ? 'ok' : 'error'}>{data.detected ? 'TronScript detectado' : 'TronScript não encontrado'}</StatusPill>
              <Badge>versão {data.version}</Badge>
              {data.updateAvailable && <Badge tone="warn">nova versão v{data.updateAvailable}</Badge>}
            </div>
            <h2>Seu plano de limpeza, guiado e reversível</h2>
            <p>
              {data.detected
                ? 'Escolha um perfil, revise as opções e execute com prévia do comando. Nada roda sem sua confirmação.'
                : 'Instale o TronScript ou configure o caminho manual em Configurações para começar.'}
            </p>
          </div>
          {data.updateAvailable && (
            <Button
              variant="primary"
              onClick={() =>
                toast.push({
                  title: 'Atualização do Tron ainda não conectada',
                  description: 'A verificação de release e o SHA-256 ficam para a próxima etapa; nada foi baixado.',
                  tone: 'warn',
                })
              }
            >
              Baixar e atualizar v{data.updateAvailable}
            </Button>
          )}
        </div>
      </Card>

      <div className="grid-3">
        <Card>
          <CardHeader title="Instalação" icon={<ShieldCheck />} subtitle="Pacote e versão do script detectados" />
          <KeyValueList>
            <KeyValue label="Pacote" value={data.packageDate} />
            <KeyValue label="Script" value={data.scriptVersion} />
            <KeyValue label="Pasta" value={<span className="mono">{data.folder}</span>} />
            <KeyValue label="Log" value={<span className="mono">{data.logPath}</span>} />
          </KeyValueList>
        </Card>
        <Card>
          <CardHeader title="Pré-voo" icon={<Info />} subtitle="Coleta em segundo plano; a janela não trava" />
          <div className="pill-row">
            <StatusPill tone={data.detected ? 'ok' : 'error'}>{data.detected ? `Tron detectado (v${data.version})` : 'Tron não encontrado'}</StatusPill>
            <StatusPill tone="neutral">Administrador: {admin ? 'sim' : 'não'}</StatusPill>
            <StatusPill tone="neutral">Opções ativas: {data.options.filter((option) => option.value).length}</StatusPill>
            <StatusPill tone={data.lastRun ? 'info' : 'neutral'}>{data.lastRun ? `Última execução: ${data.lastRun.startedAt}` : 'Nenhuma execução registrada'}</StatusPill>
          </div>
          <div style={{ marginTop: 'var(--space-4)' }}>
            <Hint tone="info">
              Bateria, ponto de restauração e espaço em disco ainda não são coletados por esta tela — os itens acima mostram apenas o que o app leu de verdade.
            </Hint>
          </div>
          {!admin && <div style={{ marginTop: 'var(--space-4)' }}><Hint tone="warn">Algumas ações exigem administrador. Use “Elevar agora” no topo antes de iniciar.</Hint></div>}
        </Card>
        <Card>
          <CardHeader title="Perfil" icon={<Save />} subtitle="Perfis embutidos não podem ser sobrescritos" />
          <div className="row">
            <Select
              label="Perfil do Tron"
              value={activeProfile}
              onValueChange={setProfile}
              options={data.profiles.map((item) => ({ value: item.id, label: item.builtin ? `${item.name} (embutido)` : item.name }))}
            />
            <Button variant="secondary" disabled={activeBuiltin} onClick={() => void saveProfile()}>
              <Save /> Salvar perfil
            </Button>
          </div>
          {activeBuiltin && <p className="muted" style={{ fontSize: 'var(--text-xs)', marginTop: 'var(--space-3)' }}>Perfis embutidos são autoritativos; escolha um perfil customizado para salvar.</p>}
          {savedProfiles && <p className="muted" style={{ fontSize: 'var(--text-xs)', marginTop: 'var(--space-3)' }}>Perfil ativo: {activeProfile}. O formato versionado (schema 1) preserva perfis antigos.</p>}
        </Card>
      </div>

      <Card>
        <CardHeader
          title="Opções do Tron"
          icon={<Terminal />}
          subtitle="Interruptor ligado = o switch entra na linha de comando. Passe o mouse na ajuda para ver o que faz, o que você perde e o texto original."
          action={<Badge>{data.options.filter((option) => option.value).length} ativas</Badge>}
        />
        <div className="row" style={{ marginBottom: 'var(--space-4)' }}>
          <div className="ui-search grow" style={{ maxWidth: 'var(--size-360)' }}>
            <Info aria-hidden="true" />
            <input
              className="ui-input"
              type="search"
              value={search}
              onChange={(event) => setSearch(event.target.value)}
              placeholder="Filtrar opções por nome, flag ou grupo"
              aria-label="Filtrar opções do Tron"
            />
          </div>
        </div>
        {grouped.length === 0 ? (
          <EmptyState title="Nenhuma opção encontrada" description="Nenhuma opção do Tron corresponde ao filtro informado." />
        ) : (
          <div className="stack">
            {grouped.map(([group, options]) => (
              <section key={group} aria-label={group}>
                <h4 style={{ fontSize: 'var(--text-xs)', color: 'var(--text-tertiary)', letterSpacing: '.08em', margin: '0 0 var(--space-1)' }}>{group.toUpperCase()}</h4>
                <div className="ui-listbox">
                  {options.map((option) => (
                    <div className="option-row" key={option.id}>
                      <div className="option-copy">
                        <strong>
                          {option.label}
                          <span className={option.warning ? 'option-meta option-warn' : 'option-meta'}>[{option.flag}]</span>
                        </strong>
                        <small>{option.description}</small>
                      </div>
                      <div className="row">
                        <InfoPopover title={option.label} description={option.description} whatYouLose={option.loses} recommendation={option.defaultOn ? 'Padrão: ligado.' : 'Padrão: desligado.'} />
                        <Switch
                          checked={option.value}
                          disabled={option.readOnly}
                          onCheckedChange={() => void toggleOption(option.id)}
                          label={`Ativar ${option.label}`}
                        />
                      </div>
                    </div>
                  ))}
                </div>
              </section>
            ))}
          </div>
        )}
      </Card>

      <div className="grid-2">
        <Card>
          <CardHeader title="Plano de execução" icon={<CirclePlay />} subtitle="Prévia exata do comando antes de executar" />
          <CodeBlock label="Linha de comando (simulação sem executar)">{command}</CodeBlock>
          <div className="row" style={{ marginTop: 'var(--space-4)' }}>
            <Button variant="secondary" disabled={!admin || busy} onClick={() => setConfirmDryRun(true)}>
              <CirclePlay /> Simulação (-d)
            </Button>
            <Button variant="primary" disabled={!admin || busy} onClick={() => setConfirmStart(true)}>
              <Play /> Iniciar Tron
            </Button>
            {!admin && <span className="muted" style={{ fontSize: 'var(--text-xs)' }}>Requer administrador — eleve pelo topo.</span>}
          </div>
        </Card>
        <Card>
          <CardHeader title="Última execução" icon={<History />} subtitle={data.lastRun ? `${data.lastRun.startedAt} · ${data.lastRun.duration}` : 'Nenhuma execução registrada'} />
          {data.lastRun || activePid > 0 ? (
            <div className="stack-sm">
              <div className="row"><StatusPill tone={activePid > 0 ? 'info' : 'warn'}>{activePid > 0 ? 'em execução' : data.lastRun?.result}</StatusPill><Badge>duração {data.lastRun?.duration ?? '—'}</Badge></div>
              {activePid > 0 ? (
                <CodeBlock label="Log ao vivo (linhas completas)">
                  {liveLines.length > 0 ? liveLines.join('\n') : 'Aguardando o Tron escrever linhas completas no log…'}
                </CodeBlock>
              ) : (
                <CodeBlock label="Trecho final do log">{data.lastRun?.logExcerpt.join('\n') ?? ''}</CodeBlock>
              )}
              <Button variant="ghost" size="sm" onClick={() => toast.push({ title: 'Caminho do log', description: data.logPath, tone: 'info' })}>
                <FileText /> Mostrar caminho do log
              </Button>
            </div>
          ) : (
            <EmptyState title="Nada executado ainda" description="Ao iniciar o Tron, o resultado e o trecho do log aparecem aqui." />
          )}
        </Card>
      </div>

      <Card>
        <CardHeader title="Histórico de execuções" icon={<History />} subtitle="Cada execução guarda perfil, duração e resultado" />
        <Table
          label="Histórico de execuções do Tron"
          headers={['Início', 'Perfil', 'Duração', 'Resultado']}
          rows={data.history.map((run) => [
            run.startedAt,
            run.profile,
            run.duration,
            <StatusPill key={run.id} tone={run.tone}>{run.result}</StatusPill>,
          ])}
        />
      </Card>

      <ConfirmDialog
        open={confirmStart}
        onOpenChange={setConfirmStart}
        title="Iniciar o TronScript agora?"
        description={`Perfil "${activeProfile}" com ${data.options.filter((option) => option.value).length} opções ativas. O Tron faz alterações reais no sistema; feche outros programas antes de continuar.`}
        confirmation="CONFIRMAR"
        confirmLabel="Iniciar Tron"
        onConfirm={() => {
          setConfirmStart(false);
          void startTron(false);
        }}
      />

      <ConfirmDialog
        open={confirmDryRun}
        onOpenChange={setConfirmDryRun}
        title="Simular a execução do TronScript?"
        description="O Tron roda com a flag -d: percorre o script inteiro sem aplicar as correções. É a prévia mais próxima da execução real."
        confirmLabel="Simular (-d)"
        tone="primary"
        onConfirm={() => {
          setConfirmDryRun(false);
          void startTron(true);
        }}
      />
    </div>
  );
}

function buildCommand(options: TronSnapshot['options']): string {
  const flags = options.filter((option) => option.value).map((option) => option.flag);
  return `tron.bat ${flags.join(' ')}`.trim();
}
