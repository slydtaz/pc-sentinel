import {
  Bell,
  Check,
  CircleAlert,
  CircleCheck,
  Gamepad2,
  Gauge,
  Info,
  KeyRound,
  ListTodo,
  MonitorCog,
  Moon,
  PanelsTopLeft,
  RefreshCw,
  Search,
  Settings2,
  ShieldCheck,
  Sun,
  Terminal,
  TriangleAlert,
} from 'lucide-react';
import { useState } from 'react';
import { useTheme } from '../../app/state';
import {
  Badge,
  Button,
  Card,
  CardHeader,
  Checkbox,
  CodeBlock,
  ConfirmDialog,
  Dialog,
  EmptyState,
  ErrorState,
  Hint,
  IconButton,
  InfoPopover,
  KeyValue,
  KeyValueList,
  ListBox,
  PasswordField,
  ProgressBar,
  SearchField,
  Section,
  SegmentedControl,
  Select,
  Sheet,
  Skeleton,
  Spinner,
  Stat,
  StatusPill,
  Switch,
  Table,
  Tabs,
  TabsContent,
  TabsList,
  TabsTrigger,
  TaskPopover,
  TextField,
  ToastPreview,
  Tooltip,
  type TaskInfo,
} from '../../components/ui';

const sections = [
  ['fundamentos', 'Fundamentos'],
  ['acoes', 'Ações'],
  ['dados', 'Dados e listas'],
  ['entradas', 'Entradas'],
  ['feedback', 'Feedback e overlays'],
  ['icones', 'Ícones'],
  ['tarefas', 'Tarefas'],
] as const;

export function Gallery() {
  const { preference, setPreference } = useTheme();
  const [enabled, setEnabled] = useState(true);
  const [checked, setChecked] = useState(true);
  const [search, setSearch] = useState('');
  const [selectValue, setSelectValue] = useState('padrao');
  const [segment, setSegment] = useState<'todos' | 'ativos'>('todos');
  const [dialogOpen, setDialogOpen] = useState(false);
  const [confirmOpen, setConfirmOpen] = useState(false);
  const [sheetOpen, setSheetOpen] = useState(false);
  const [tasksOpen, setTasksOpen] = useState(false);
  const demoTask: TaskInfo = {
    id: 'demo',
    label: 'Verificando jogo…',
    area: 'Jogos',
    step: 'Em paralelo: Assinaturas 50/220 · Heurísticas · VirusTotal · Defender',
    progress: 62,
    elapsedSec: 12,
  };

  return (
    <div className="gallery">
      <header className="gallery-header">
        <span className="brand-mark" aria-hidden="true"><ShieldCheck /></span>
        <div>
          <p className="eyebrow">PC SENTINEL / SISTEMA DE DESIGN</p>
          <h1>Catálogo de componentes</h1>
        </div>
        <span className="version-tag">v1.4.0-beta.1 · prévia estática</span>
      </header>

      <Section title="Como usar" description="Toda tela do app é montada com os componentes abaixo. Não use cores hex, px mágicos ou imports diretos de Radix fora de components/ui. O tema claro/escuro sai dos mesmos tokens semânticos.">
        <div className="row">
          <Button variant="secondary" size="sm" onClick={() => setPreference(preference === 'light' ? 'dark' : 'light')}>
            {preference === 'light' ? <Moon /> : <Sun />} Alternar tema
          </Button>
          <Badge tone="info">Tokens em src/design/tokens.css</Badge>
          <Badge tone="ok">Regras em docs/design-system/README.md</Badge>
        </div>
      </Section>

      <nav className="gallery-nav" aria-label="Seções do catálogo">
        {sections.map(([id, label]) => (
          <a href={`#${id}`} key={id}>{label}</a>
        ))}
      </nav>

      <section className="gallery-section" id="fundamentos">
        <h2>Fundamentos</h2>
        <p>Superfícies em camadas, texto hierárquico e cores semânticas. Hex só existe em tokens.css; componentes consomem variáveis.</p>
        <div className="gallery-grid">
          <div className="gallery-specimen">
            <h3>Superfícies e texto</h3>
            <div className="swatches">
              {[
                ['--surface-canvas', 'canvas'],
                ['--surface-panel', 'panel'],
                ['--surface-raised', 'raised'],
                ['--surface-control', 'control'],
                ['--border-subtle', 'border'],
                ['--text-primary', 'text'],
                ['--text-secondary', 'text 2'],
                ['--text-tertiary', 'text 3'],
              ].map(([token, label]) => (
                <span className="swatch" key={token}>
                  <i style={{ background: `var(${token})` }} />
                  {label}
                </span>
              ))}
            </div>
          </div>
          <div className="gallery-specimen">
            <h3>Semânticas de estado</h3>
            <div className="swatches">
              {[
                ['--status-ok', 'ok'],
                ['--status-warn', 'warn'],
                ['--status-error', 'error'],
                ['--status-info', 'info'],
                ['--accent-solid', 'accent'],
                ['--focus-ring', 'focus'],
              ].map(([token, label]) => (
                <span className="swatch" key={token}>
                  <i style={{ background: `var(${token})` }} />
                  {label}
                </span>
              ))}
            </div>
            <div className="pill-row">
              <StatusPill tone="ok">Protegido</StatusPill>
              <StatusPill tone="warn">Atenção</StatusPill>
              <StatusPill tone="error">Ameaça</StatusPill>
              <StatusPill tone="info">Informativo</StatusPill>
              <StatusPill tone="neutral">Não verificado</StatusPill>
              <StatusPill tone="info" pulse>Verificando…</StatusPill>
            </div>
          </div>
          <div className="gallery-specimen">
            <h3>Escala tipográfica</h3>
            <div className="type-scale">
              <span style={{ fontSize: 'var(--text-2xl)', fontFamily: 'var(--font-display)', fontWeight: 680, letterSpacing: '-.03em' }}>Título de página</span>
              <span style={{ fontSize: 'var(--text-xl)', fontWeight: 650 }}>Título de seção</span>
              <span style={{ fontSize: 'var(--text-md)', fontWeight: 600 }}>Título de cartão</span>
              <span style={{ fontSize: 'var(--text-sm)' }}>Texto padrão de interface</span>
              <span style={{ fontSize: 'var(--text-xs)', color: 'var(--text-secondary)' }}>Texto auxiliar (mínimo 12,5 px)</span>
              <span className="mono" style={{ fontSize: 'var(--text-xs)', color: 'var(--accent-bright)' }}>C:\caminho\monoespaçado</span>
            </div>
          </div>
        </div>
      </section>

      <section className="gallery-section" id="acoes">
        <h2>Ações</h2>
        <p>Uma ação primária por seção; ações destrutivas usam a variante danger e confirmação explícita.</p>
        <div className="gallery-grid">
          <div className="gallery-specimen">
            <h3>Button</h3>
            <div className="row">
              <Button variant="primary"><Check /> Ação primária</Button>
              <Button variant="secondary">Secundária</Button>
              <Button variant="ghost">Fantasma</Button>
              <Button variant="danger"><TriangleAlert /> Destrutiva</Button>
            </div>
            <div className="row">
              <Button size="sm">Pequeno</Button>
              <Button size="md">Médio</Button>
              <Button size="lg">Grande</Button>
              <Button loading>Carregando</Button>
              <Button disabled>Desabilitado</Button>
            </div>
          </div>
          <div className="gallery-specimen">
            <h3>IconButton, Tooltip e InfoPopover</h3>
            <div className="row">
              <Tooltip content="Tooltip curto para reforçar uma ação."><IconButton label="Ajuda" variant="secondary"><Info /></IconButton></Tooltip>
              <IconButton label="Configurações"><Settings2 /></IconButton>
              <IconButton label="Perigo" variant="danger"><TriangleAlert /></IconButton>
              <InfoPopover title="O que faz" description="Explicação completa fica no popover, não na parede de texto da tela." whatYouLose="Descreva exatamente o que o usuário perde ao desligar." recommendation="Padrão recomendado." />
            </div>
          </div>
          <div className="gallery-specimen">
            <h3>Switch, Checkbox e SegmentedControl</h3>
            <div className="row">
              <Switch checked={enabled} onCheckedChange={setEnabled} label="Exemplo de switch" />
              <Checkbox checked={checked} onCheckedChange={setChecked} label="Opção marcável" />
              <Checkbox checked={false} onCheckedChange={() => undefined} label="Desabilitada" disabled />
            </div>
            <SegmentedControl label="Segmentado" value={segment} onChange={setSegment} options={[{ value: 'todos', label: 'Todos' }, { value: 'ativos', label: 'Ativos' }]} />
          </div>
        </div>
      </section>

      <section className="gallery-section" id="dados">
        <h2>Dados e listas</h2>
        <p>Cartões para tarefas, listas para itens repetidos, tabelas com rolagem própria.</p>
        <div className="gallery-grid">
          <div className="gallery-specimen">
            <h3>Card, CardHeader, Stat e Badge</h3>
            <Card>
              <CardHeader title="Card com cabeçalho" icon={<ShieldCheck />} subtitle="Subtítulo curto e informativo" action={<Badge tone="ok">estado</Badge>} />
              <div className="grid-2">
                <Stat label="RAM livre" value="6.144 MB" detail="Coleta local" tone="ok" />
                <Stat label="Avisos" value="2" tone="warn" />
              </div>
            </Card>
          </div>
          <div className="gallery-specimen">
            <h3>ProgressBar, Spinner e Skeleton</h3>
            <div className="stack-sm">
              <ProgressBar value={62} label="Progresso de exemplo" />
              <ProgressBar label="Progresso indeterminado" indeterminate />
              <div className="row"><Spinner label="Carregando" /><span className="muted">Spinner com rótulo acessível</span></div>
              <Skeleton />
            </div>
          </div>
          <div className="gallery-specimen">
            <h3>KeyValueList, CodeBlock e Hint</h3>
            <KeyValueList>
              <KeyValue label="Dados" value={<span className="mono">%LOCALAPPDATA%\PCSentinel\data</span>} />
              <KeyValue label="Schema" value="2 (config.json)" />
            </KeyValueList>
            <CodeBlock label="Prévia do comando">tron.bat -a -sdb</CodeBlock>
            <Hint>Dica informativa com ícone e texto curto.</Hint>
            <Hint tone="warn">Aviso âmbar para limites e riscos.</Hint>
          </div>
          <div className="gallery-specimen">
            <h3>ListBox</h3>
            <ListBox
              title="Itens expansíveis"
              items={[
                { id: '1', label: <><strong>OneDrive</strong><small>HKCU Run</small></>, side: <StatusPill tone="ok">Habilitado</StatusPill>, detail: <p className="muted">Detalhe expandido com ações contextuais.</p> },
                { id: '2', label: <><strong>Steam</strong><small>HKCU Run</small></>, side: <Badge>Desabilitado</Badge> },
              ]}
            />
          </div>
          <div className="gallery-specimen">
            <h3>Table</h3>
            <Table
              label="Tabela de exemplo"
              headers={['Componente', 'Versão', 'Estado']}
              rows={[
                ['TronScript', '12.0.8', <StatusPill key="a" tone="warn">Atualizar</StatusPill>],
                ['Defender', '1.427.0', <StatusPill key="b" tone="ok">Em dia</StatusPill>],
              ]}
            />
          </div>
        </div>
      </section>

      <section className="gallery-section" id="entradas">
        <h2>Entradas</h2>
        <p>Campos sempre com rótulo visível; o placeholder é exemplo, nunca o único rótulo.</p>
        <div className="gallery-grid">
          <div className="gallery-specimen">
            <h3>TextField, PasswordField e SearchField</h3>
            <TextField label="Caminho do TronScript" defaultValue="C:\Ferramentas\tron" hint="Desligue a detecção automática para editar." />
            <PasswordField label="Chave do VirusTotal" placeholder="Cole a chave aqui" />
            <SearchField label="Buscar componentes" value={search} onChange={setSearch} placeholder="Buscar nome, editor ou versão" shortcut="Ctrl K" />
          </div>
          <div className="gallery-specimen">
            <h3>Select</h3>
            <Select
              label="Perfil do Tron"
              value={selectValue}
              onValueChange={setSelectValue}
              options={[{ value: 'padrao', label: 'Padrão (embutido)' }, { value: 'meu', label: 'Meu perfil' }]}
            />
          </div>
        </div>
      </section>

      <section className="gallery-section" id="feedback">
        <h2>Feedback e overlays</h2>
        <p>Toasts, estados vazios/erro, diálogos e confirmação digitada. Nada destrutivo sem confirmação.</p>
        <div className="gallery-grid">
          <div className="gallery-specimen">
            <h3>EmptyState e ErrorState</h3>
            <EmptyState title="Nenhum item corresponde à busca" description="A justificativa fica junto do estado, dentro da lista quando possível." />
            <ErrorState description="Falha ao carregar dados de exemplo. Tente novamente." onRetry={() => undefined} />
          </div>
          <div className="gallery-specimen">
            <h3>Toasts (exemplos visuais)</h3>
            <ToastPreview tone="ok" title="Backup exportado" description="Arquivo salvo com sucesso." />
            <ToastPreview tone="error" title="Falha ao salvar" description="Mensagem curta com a causa." />
            <ToastPreview tone="warn" title="Backup sem segredos" description="As chaves do VirusTotal não foram incluídas." />
            <ToastPreview tone="info" title="Verificação concluída" />
          </div>
          <div className="gallery-specimen">
            <h3>Dialog, ConfirmDialog e Sheet</h3>
            <div className="row">
              <Button onClick={() => setDialogOpen(true)}>Abrir Dialog</Button>
              <Button variant="danger" onClick={() => setConfirmOpen(true)}>Confirmar com digitação</Button>
              <Button onClick={() => setSheetOpen(true)}>Abrir Sheet</Button>
            </div>
            <Dialog open={dialogOpen} onOpenChange={setDialogOpen} title="Diálogo de exemplo" description="Use diálogos para decisões curtas e focadas." footer={<Button onClick={() => setDialogOpen(false)}>Fechar</Button>} />
            <ConfirmDialog open={confirmOpen} onOpenChange={setConfirmOpen} title="Apagar temporários?" description="Digite APAGAR para liberar a ação. Este é um exemplo do catálogo." confirmation="APAGAR" confirmLabel="Apagar" onConfirm={() => undefined} />
            <Sheet open={sheetOpen} onOpenChange={setSheetOpen} title="Detalhes do aplicativo" description="Painel lateral para inspeção sem perder o contexto.">
              <p className="muted">Conteúdo do Sheet. Fecha com Esc ou botão.</p>
            </Sheet>
          </div>
          <div className="gallery-specimen">
            <h3>Tabs</h3>
            <Tabs defaultValue="um">
              <TabsList>
                <TabsTrigger value="um">Inventário</TabsTrigger>
                <TabsTrigger value="dois">VirusTotal</TabsTrigger>
                <TabsTrigger value="tres">Defender</TabsTrigger>
              </TabsList>
              <TabsContent value="um"><p className="muted">Conteúdo da aba Inventário.</p></TabsContent>
              <TabsContent value="dois"><p className="muted">Conteúdo da aba VirusTotal.</p></TabsContent>
              <TabsContent value="tres"><p className="muted">Conteúdo da aba Defender.</p></TabsContent>
            </Tabs>
          </div>
        </div>
      </section>

      <section className="gallery-section" id="icones">
        <h2>Ícones</h2>
        <p>Somente lucide-react; o mapa fixo por área e ação está em docs/design-system/icon-map.md.</p>
        <div className="gallery-specimen">
          <div className="row" style={{ gap: 'var(--space-4)' }}>
            {[
              [Terminal, 'Tron'], [MonitorCog, 'Windows'], [Gauge, 'Booster'], [Gamepad2, 'Jogos'], [RefreshCw, 'Atualizações'],
              [PanelsTopLeft, 'Aplicativos'], [Settings2, 'Configurações'], [ShieldCheck, 'Proteção'], [KeyRound, 'Admin'],
              [ListTodo, 'Tarefas'], [Search, 'Busca'], [Bell, 'Avisos'], [CircleCheck, 'Concluído'], [CircleAlert, 'Erro'],
            ].map(([Icon, label]) => {
              const Component = Icon as typeof Terminal;
              return (
                <span key={String(label)} className="row" style={{ gap: 'var(--space-1)', fontSize: 'var(--text-xs)', color: 'var(--text-secondary)' }}>
                  <Component size={17} aria-hidden="true" /> {String(label)}
                </span>
              );
            })}
          </div>
        </div>
      </section>

      <section className="gallery-section" id="tarefas">
        <h2>Tarefas</h2>
        <p>O popover de tarefas abre só por clique/atalho; nunca sozinho durante preloads.</p>
        <div className="gallery-specimen">
          <div className="row">
            <TaskPopover
              open={tasksOpen}
              onOpenChange={setTasksOpen}
              tasks={[demoTask]}
              trigger={
                <button type="button" className="ui-task-pill is-active" aria-expanded={tasksOpen}>
                  <Spinner label="Tarefa em andamento" /> Tarefas <span className="ui-task-count">1</span>
                </button>
              }
            />
            <span className="muted">Clique para abrir o popover de exemplo.</span>
          </div>
        </div>
      </section>

      <footer className="gallery-footer">
        <span>Previsível · acessível · local · animado com propósito</span>
        <span>Catálogo vivo em ?gallery=1</span>
      </footer>
      <div style={{ height: 'var(--space-10)' }} />
    </div>
  );
}
