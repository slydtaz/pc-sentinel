import { useState } from 'react';
import { Activity, AlertTriangle, Check, ChevronDown, CircleHelp, Search, ShieldCheck, Sparkles } from 'lucide-react';

const variants = ['Padrão', 'Hover', 'Foco', 'Desabilitado', 'Carregando', 'Erro'];

export function Gallery() {
  const [active, setActive] = useState('Botões');
  const [enabled, setEnabled] = useState(true);
  const tabs = ['Botões', 'Dados', 'Entradas', 'Estados'];

  return (
    <main className="gallery">
      <header className="gallery-header">
        <div className="brand-mark"><ShieldCheck size={21} strokeWidth={2.2} /></div>
        <div><p className="eyebrow">PC SENTINEL / LABORATÓRIO</p><h1>Sistema de design</h1></div>
        <span className="version-tag">prévia 0.1</span>
      </header>
      <section className="intro-panel">
        <div className="intro-copy"><span className="live-dot" /> <span>CATÁLOGO DE COMPONENTES</span><h2>Segurança clara.<br />Controle nas suas mãos.</h2><p>Uma linguagem visual feita para decisões importantes do Windows: informação legível, estados explícitos e ações difíceis de confundir.</p></div>
        <div className="intro-visual" aria-hidden="true"><div className="orbit orbit-one"/><div className="orbit orbit-two"/><div className="shield-core"><ShieldCheck size={50}/></div><span className="orbit-node node-one"><Check size={13}/></span><span className="orbit-node node-two"><Activity size={13}/></span></div>
      </section>
      <nav className="gallery-tabs" aria-label="Categorias do catálogo" role="tablist">{tabs.map(tab => <button key={tab} type="button" role="tab" aria-selected={active === tab} className={active === tab ? 'tab active' : 'tab'} onClick={() => setActive(tab)}>{tab}</button>)}</nav>
      {active === 'Botões' ? <div className="catalog-grid">
        <section className="specimen"><div className="specimen-heading"><div><h3>Ações</h3><p>Hierarquia nítida para tarefas do sistema.</p></div><button className="icon-button" aria-label="Ajuda sobre ações"><CircleHelp size={17}/></button></div><div className="button-row"><button className="button primary"><Sparkles size={16}/> Iniciar análise</button><button className="button secondary">Ver detalhes</button><button className="button danger"><AlertTriangle size={16}/> Remover</button></div><div className="variant-list">{variants.map((variant, index) => <span className="variant-chip" key={variant}><i className={`variant-dot variant-${index}`}/>{variant}</span>)}</div></section>
        <section className="specimen"><div className="specimen-heading"><div><h3>Estado da proteção</h3><p>Resumo com significado, sem depender apenas de cor.</p></div><span className="status-pill"><span/>Protegido</span></div><div className="status-stack"><div className="status-row"><ShieldCheck size={18}/><span>Microsoft Defender</span><strong>Ativo</strong><ChevronDown size={15}/></div><div className="status-row warning"><AlertTriangle size={18}/><span>Atualizações</span><strong>Verificar</strong><ChevronDown size={15}/></div></div></section>
        <section className="specimen"><div className="specimen-heading"><div><h3>Preferência</h3><p>Controles com rótulos e estados acessíveis.</p></div></div><button className="setting-row" type="button" role="switch" aria-checked={enabled} onClick={() => setEnabled(!enabled)}><span><strong>Detecção automática</strong><small>Localiza componentes compatíveis neste computador.</small></span><span className={`switch ${enabled ? 'on' : ''}`}><i/></span></button></section>
        <section className="specimen"><div className="specimen-heading"><div><h3>Busca</h3><p>Filtragem contextual para listas extensas.</p></div></div><label className="search-field"><Search size={16}/><span className="sr-only">Buscar componentes</span><input placeholder="Buscar por nome ou editor"/><kbd>Ctrl K</kbd></label></section>
      </div> : <section className="empty-specimen"><span><Sparkles size={18}/></span><h3>{active}</h3><p>Esta família está sendo preparada para o catálogo de componentes.</p></section>}
      <footer className="gallery-footer"><span>Princípios: previsível · acessível · local</span><span><span className="footer-dot"/> sistema visual ativo</span></footer>
    </main>
  );
}
