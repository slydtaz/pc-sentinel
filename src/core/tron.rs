//! Motor do TronScript: descoberta, parser de switches/settings, plano, overlay e execucao.
use chrono::Local;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};

use crate::core::{paths, proc};

pub const TOOL_HINTS: &[(&str, &str)] = &[
    ("kvrt", "Kaspersky Virus Removal Tool (KVRT)"),
    ("kaspersky", "Kaspersky Virus Removal Tool (KVRT)"),
    ("adwcleaner", "AdwCleaner"),
    ("malwarebytes", "Malwarebytes"),
    ("mbam", "Malwarebytes"),
    ("rkill", "Rkill"),
    ("dism", "DISM"),
    ("sfc", "SFC"),
    ("defrag", "Desfragmentação"),
    ("wsus", "WSUS Offline"),
    ("windows update", "Windows Update"),
    // Tron v13 substituiu o CCleaner pelo BleachBit (com whitelist de cookies).
    ("bleachbit", "BleachBit"),
    ("ccleaner", "CCleaner"),
    ("debloat", "Debloat"),
    ("telemetry", "Remoção de telemetria"),
    ("restore point", "Ponto de restauração"),
    ("chkdsk", "CHKDSK"),
];

// ------------------------- Dicionario pt-BR das opcoes -------------------------

/// Ajuda em pt-BR de uma opcao do TronScript (v12/v13).
///
/// Toda opcao reconhecida pelo app tem uma entrada aqui: `title` e o texto
/// curto ao lado do interruptor e o resto vai no tooltip. Opcoes de versoes
/// futuras sem entrada aqui caem no fallback rotulado (nunca inventado).
#[derive(Debug, Clone, Copy)]
pub struct TronVarHelp {
    /// Nome canonico da variavel no settings do Tron.
    pub var: &'static str,
    /// Switch equivalente na linha de comando.
    pub switch: &'static str,
    /// Titulo curto em pt-BR (vai ao lado do interruptor).
    pub title: &'static str,
    /// O que a opcao faz de verdade.
    pub what: &'static str,
    /// Efeito de ligar.
    pub effect_on: &'static str,
    /// Efeito de desligar.
    pub effect_off: &'static str,
    /// Padrao do Tron quando conhecido.
    pub default_on: Option<bool>,
    /// Cautela (dados que saem, reinicio, risco).
    pub caution: Option<&'static str>,
}

/// Catalogo pt-BR das opcoes do TronScript 12.x/13.x.
pub const VAR_HELP: &[TronVarHelp] = &[
    TronVarHelp {
        var: "AUTORUN",
        switch: "-a",
        title: "Execução automática",
        what: "Roda o TronScript sem a tela de boas-vindas e sem as perguntas interativas. Implica aceitar a licença (-e) e combina com -np para seguir até o fim sem parar.",
        effect_on: "O Tron arranca sozinho, em modo não interativo.",
        effect_off: "O Tron abre as perguntas normais antes de começar.",
        default_on: Some(false),
        caution: None,
    },
    TronVarHelp {
        var: "AUTORUN_IN_SAFE_MODE",
        switch: "-asm",
        title: "Automático em Modo de Segurança",
        what: "Reinicia o PC e reexecuta o Tron em Modo de Segurança antes de rodar (comportamento legado). Use só se suspeitar de malware ativo que impeça a execução normal.",
        effect_on: "O PC reinicia em Modo de Segurança e o Tron volta a rodar lá.",
        effect_off: "O Tron roda no Windows normal.",
        default_on: Some(false),
        caution: Some("Reinicia o computador sem avisar. É um recurso legado: o Modo de Segurança não existe em todas as edições do Windows."),
    },
    TronVarHelp {
        var: "DRY_RUN",
        switch: "-d",
        title: "Simulação",
        what: "Percorre o script inteiro sem aplicar as correções: serve para ver o que o Tron faria. Nada é alterado no Windows.",
        effect_on: "Só mostra o que seria feito.",
        effect_off: "Executa as correções de verdade.",
        default_on: Some(false),
        caution: Some("A simulação só é garantida se o script do Tron respeitar o -d; confira o log ao final para conferir."),
    },
    TronVarHelp {
        var: "DEV_MODE",
        switch: "-dev",
        title: "Modo desenvolvedor",
        what: "Ignora a detecção de versão do Windows e deixa o script rodar em sistemas não suportados.",
        effect_on: "O Tron roda mesmo fora dos sistemas suportados.",
        effect_off: "O Tron recusa rodar em um Windows não suportado.",
        default_on: Some(false),
        caution: Some("Perigoso: em um Windows incompatível o script pode deixar o sistema quebrado."),
    },
    TronVarHelp {
        var: "EULA_ACCEPTED",
        switch: "-e",
        title: "Aceitar licença (EULA)",
        what: "Suprime a tela de aceite do aviso de licença do TronScript. A execução automática (-a) já implica esta opção.",
        effect_on: "A tela de licença é pulada.",
        effect_off: "A tela de licença aparece.",
        default_on: Some(false),
        caution: None,
    },
    TronVarHelp {
        var: "EMAIL_REPORT",
        switch: "-er",
        title: "Enviar relatório por e-mail",
        what: "Envia o log e o relatório pós-execução para o e-mail configurado em SwithMailSettings.xml (o arquivo precisa estar configurado antes).",
        effect_on: "O relatório sai da máquina por e-mail.",
        effect_off: "Nada é enviado por e-mail.",
        default_on: Some(false),
        caution: Some("Dados da sua máquina saem para fora. Só ligue se você configurou o destinatário de propósito."),
    },
    TronVarHelp {
        var: "PRESERVE_METRO_APPS",
        switch: "-m",
        title: "Preservar apps pré-instalados",
        what: "Mantém os aplicativos que vieram de fábrica com o Windows/PC durante a remoção de programas.",
        effect_on: "Os apps de fábrica continuam instalados.",
        effect_off: "Os apps de fábrica podem ser removidos.",
        default_on: Some(true),
        caution: Some("A opção de pular o Debloat (-sdb) implica esta."),
    },
    TronVarHelp {
        var: "NO_PAUSE",
        switch: "-np",
        title: "Sem pausa no fim",
        what: "Pula a pausa final do script (a espera para pressionar uma tecla).",
        effect_on: "O script termina e a janela fecha sozinha.",
        effect_off: "O script fica esperando no fim.",
        default_on: Some(false),
        caution: None,
    },
    TronVarHelp {
        var: "AUTO_SHUTDOWN",
        switch: "-o",
        title: "Desligar ao terminar",
        what: "Desliga o PC quando o Tron termina a execução.",
        effect_on: "O PC desliga sozinho ao final.",
        effect_off: "O PC continua ligado.",
        default_on: Some(false),
        caution: Some("Desliga o PC sem pedir confirmação. Salve o que estiver aberto antes."),
    },
    TronVarHelp {
        var: "PRESERVE_POWER_SCHEME",
        switch: "-p",
        title: "Preservar plano de energia",
        what: "Mantém o seu plano de energia. Sem esta opção o Tron redefine o plano de energia para o padrão do Windows no final.",
        effect_on: "Seu plano de energia é mantido.",
        effect_off: "O plano de energia volta ao padrão do Windows.",
        default_on: Some(false),
        caution: None,
    },
    TronVarHelp {
        var: "PRESERVE_MALWAREBYTES",
        switch: "-pmb",
        title: "Preservar Malwarebytes",
        what: "Não desinstala o Malwarebytes que o próprio Tron instalou durante a execução.",
        effect_on: "O Malwarebytes continua instalado.",
        effect_off: "O Malwarebytes instalado pelo Tron é removido no fim.",
        default_on: Some(false),
        caution: None,
    },
    TronVarHelp {
        var: "AUTO_REBOOT_DELAY",
        switch: "-r",
        title: "Reinício automático (15 s)",
        what: "Reinicia o PC ao final da execução. Com esta opção o Tron espera 15 segundos antes de reiniciar.",
        effect_on: "O PC reinicia sozinho ao final.",
        effect_off: "O PC não reinicia ao final.",
        default_on: Some(false),
        caution: Some("Reinicia o computador. Feche e salve tudo antes."),
    },
    TronVarHelp {
        var: "SKIP_ANTIVIRUS_SCANS",
        switch: "-sa",
        title: "Pular todos os scans de antivírus",
        what: "Pula de uma vez o AdwCleaner, o Kaspersky (KVRT), o Malwarebytes e o SAV.",
        effect_on: "Nenhum scanner de antivírus roda.",
        effect_off: "Os scanners rodam normalmente.",
        default_on: Some(false),
        caution: Some("O PC fica sem varredura de malware nesta execução."),
    },
    TronVarHelp {
        var: "SKIP_ADWCLEANER_SCAN",
        switch: "-sac",
        title: "Pular AdwCleaner",
        what: "Pula a varredura do AdwCleaner (adware, extensões de navegador, sequestro de página inicial).",
        effect_on: "O AdwCleaner não roda.",
        effect_off: "O AdwCleaner roda.",
        default_on: Some(false),
        caution: None,
    },
    TronVarHelp {
        var: "SKIP_KASPERSKY_SCAN",
        switch: "-sk",
        title: "Pular Kaspersky (KVRT)",
        what: "Pula a varredura do Kaspersky Virus Removal Tool (remoção de malware).",
        effect_on: "O KVRT não roda.",
        effect_off: "O KVRT roda.",
        default_on: Some(false),
        caution: None,
    },
    TronVarHelp {
        var: "SKIP_MBAM_INSTALL",
        switch: "-sm",
        title: "Pular Malwarebytes",
        what: "Pula a instalação e a execução do Malwarebytes.",
        effect_on: "O Malwarebytes não é instalado.",
        effect_off: "O Malwarebytes é instalado e roda.",
        default_on: Some(false),
        caution: None,
    },
    TronVarHelp {
        var: "SKIP_APP_PATCHES",
        switch: "-sap",
        title: "Pular correções de aplicativos",
        what: "Não aplica correções (patches) em aplicativos instalados — hoje o Tron atualiza o 7-Zip embutido.",
        effect_on: "Nenhuma correção de app é aplicada.",
        effect_off: "As correções de app são aplicadas.",
        default_on: Some(false),
        caution: None,
    },
    TronVarHelp {
        var: "SKIP_COOKIE_CLEANUP",
        switch: "-scc",
        title: "Pular limpeza de cookies",
        what: "Pula a limpeza de cookies do navegador. Sem esta opção o Tron já preserva a maioria dos cookies de login; com ela, TODOS os cookies são preservados.",
        effect_on: "Nenhum cookie é apagado.",
        effect_off: "Cookies de navegação (e alguns de login) são limpos.",
        default_on: Some(false),
        caution: Some("Preserva todos os cookies: alguns sites podem pedir login de novo."),
    },
    TronVarHelp {
        var: "SKIP_CUSTOM_SCRIPTS",
        switch: "-scs",
        title: "Pular scripts customizados",
        what: "Não executa os arquivos .bat que existirem na pasta do Tron (Etapa 9).",
        effect_on: "Os .bat da pasta do Tron não rodam.",
        effect_off: "Os .bat da pasta do Tron rodam.",
        default_on: Some(false),
        caution: None,
    },
    TronVarHelp {
        var: "SKIP_DEFRAG",
        switch: "-sd",
        title: "Pular desfragmentação",
        what: "Força a pular a desfragmentação mesmo em disco de estado sólido (HDD). O padrão é pular automaticamente em SSD.",
        effect_on: "A desfragmentação não roda.",
        effect_off: "A desfragmentação roda (em HDD).",
        default_on: Some(false),
        caution: None,
    },
    TronVarHelp {
        var: "SKIP_DEBLOAT",
        switch: "-sdb",
        title: "Pular Debloat",
        what: "Pula a remoção de programas pré-instalados de fábrica (bloatware).",
        effect_on: "Nenhum app de fábrica é removido.",
        effect_off: "Os apps de fábrica podem ser removidos.",
        default_on: Some(false),
        caution: Some("Esta opção implica preservar os apps pré-instalados (-m)."),
    },
    TronVarHelp {
        var: "SKIP_DEBLOAT_UPDATE",
        switch: "-sdu",
        title: "Pular atualização do Debloat",
        what: "Não baixa as listas novas de programas para remover antes da Etapa 2 (evita uso de rede e demora).",
        effect_on: "O Tron usa a lista de Debloat que já está no PC.",
        effect_off: "O Tron atualiza a lista de Debloat (usa a rede).",
        default_on: Some(false),
        caution: None,
    },
    TronVarHelp {
        var: "SKIP_DISM_CLEANUP",
        switch: "-sdc",
        title: "Pular limpeza com DISM",
        what: "Pula o comando DISM /StartComponentCleanup, que limpa a loja de componentes do Windows (WinSxS).",
        effect_on: "O DISM não roda.",
        effect_off: "O DISM roda (pode demorar bastante).",
        default_on: Some(false),
        caution: None,
    },
    TronVarHelp {
        var: "SKIP_EVENT_LOG_CLEAR",
        switch: "-se",
        title: "Pular limpeza de logs de eventos",
        what: "Não faz backup nem limpa os logs de eventos do Windows (Visualizador de Eventos).",
        effect_on: "Os logs de eventos são preservados.",
        effect_off: "Os logs de eventos são copiados e limpos.",
        default_on: Some(false),
        caution: None,
    },
    TronVarHelp {
        var: "SKIP_ONEDRIVE_REMOVAL",
        switch: "-sor",
        title: "Pular remoção do OneDrive",
        what: "Não desinstala nem desvincula o OneDrive, mesmo que esteja em uso.",
        effect_on: "O OneDrive continua instalado.",
        effect_off: "O OneDrive é removido.",
        default_on: Some(false),
        caution: None,
    },
    TronVarHelp {
        var: "SKIP_PAGEFILE_RESET",
        switch: "-spr",
        title: "Pular reset do arquivo de paginação",
        what: "Não redefine o arquivo de paginação (pagefile.sys) para a opção \"deixar o Windows gerenciar\".",
        effect_on: "O arquivo de paginação continua como está.",
        effect_off: "O arquivo de paginação é redefinido.",
        default_on: Some(false),
        caution: None,
    },
    TronVarHelp {
        var: "SKIP_TELEMETRY_REMOVAL",
        switch: "-str",
        title: "Só desligar telemetria",
        what: "Em vez de remover os componentes de telemetria do Windows, apenas desliga o envio de dados de diagnóstico.",
        effect_on: "A telemetria é desligada, mas os componentes continuam instalados.",
        effect_off: "Os componentes de telemetria são removidos.",
        default_on: Some(false),
        caution: None,
    },
    TronVarHelp {
        var: "SKIP_WINDOWS_UPDATES",
        switch: "-swu",
        title: "Pular Windows Update",
        what: "Pula as atualizações do Windows (as offline e as online).",
        effect_on: "O Windows Update não roda.",
        effect_off: "O Windows Update roda.",
        default_on: Some(false),
        caution: Some("O PC fica sem as correções de segurança do Windows nesta execução."),
    },
    TronVarHelp {
        var: "SKIP_WSUS_OFFLINE",
        switch: "-swo",
        title: "Pular WSUS offline",
        what: "Não usa o pacote WSUS Offline que existir na pasta do Tron (as atualizações online ainda são tentadas).",
        effect_on: "O WSUS Offline não é usado.",
        effect_off: "O WSUS Offline é usado, se estiver na pasta.",
        default_on: Some(false),
        caution: None,
    },
    TronVarHelp {
        var: "UPLOAD_DEBUG_LOGS",
        switch: "-udl",
        title: "Enviar logs ao autor do Tron",
        what: "Envia o tron.log e um identificador do sistema para o desenvolvedor do TronScript.",
        effect_on: "Os logs são enviados para fora da máquina.",
        effect_off: "Nada é enviado.",
        default_on: Some(false),
        caution: Some("Sai dados da sua máquina. Só ligue se quiser ajudar o projeto."),
    },
    TronVarHelp {
        var: "UNICORN_POWER_MODE",
        switch: "-upm",
        title: "Modo Unicórnio",
        what: "Modo \"turbina\" do autor do Tron: roda partes do script de forma mais agressiva e mais verbosa. É uma curtosia do autor, sem efeito garantido.",
        effect_on: "O script roda no modo experimental.",
        effect_off: "O script roda normalmente.",
        default_on: Some(false),
        caution: Some("Modo experimental: o resultado é imprevisível."),
    },
    TronVarHelp {
        var: "VERBOSE",
        switch: "-v",
        title: "Saída detalhada",
        what: "Mostra a saída completa dos programas chamados (AdwCleaner, KVRT, DISM…).",
        effect_on: "O log fica muito maior e a execução mais lenta.",
        effect_off: "O log fica resumido.",
        default_on: Some(false),
        caution: Some("Deixa a execução bem mais lenta em máquinas com muitos arquivos."),
    },
    TronVarHelp {
        var: "SELF_DESTRUCT",
        switch: "-x",
        title: "Autodestruição",
        what: "O Tron apaga a própria pasta de instalação ao terminar. Os logs ficam.",
        effect_on: "A pasta do Tron é apagada depois da execução.",
        effect_off: "A pasta do Tron é mantida.",
        default_on: Some(false),
        caution: Some("Depois disso o app perde a instalação detectada do Tron e o caminho configurado deixa de existir."),
    },
];

/// Grafias alternativas (typos do settings e renomes historicos) -> nome canonico.
fn canonical_var(up: &str) -> &'static str {
    match up {
        "SKIP_KASKPERSKY_SCAN" | "SKIP_KASPERSKY" | "SKIP_KASPERSKY_SCAN" => "SKIP_KASPERSKY_SCAN",
        "SKIP_ADWCLEANER" => "SKIP_ADWCLEANER_SCAN",
        "SKIP_MBAM" => "SKIP_MBAM_INSTALL",
        "SKIP_WU" => "SKIP_WINDOWS_UPDATES",
        "SKIP_ONEDRIVE" => "SKIP_ONEDRIVE_REMOVAL",
        "SKIP_TELEMETRY" => "SKIP_TELEMETRY_REMOVAL",
        "SKIP_PAGEFILE" => "SKIP_PAGEFILE_RESET",
        "SKIP_EVENT_LOG" => "SKIP_EVENT_LOG_CLEAR",
        "SKIP_COOKIES" => "SKIP_COOKIE_CLEANUP",
        "SKIP_DISM" => "SKIP_DISM_CLEANUP",
        "SKIP_CUSTOM" => "SKIP_CUSTOM_SCRIPTS",
        "SKIP_DEBO" => "SKIP_DEBLOAT",
        "SKIP_APP_PATCH" => "SKIP_APP_PATCHES",
        "SKIP_WSUS" => "SKIP_WSUS_OFFLINE",
        "SKIP_ANTIVIRUS" => "SKIP_ANTIVIRUS_SCANS",
        "SKIP_DEFRAGMENTATION" => "SKIP_DEFRAG",
        "UNICORN" => "UNICORN_POWER_MODE",
        "DRYRUN" => "DRY_RUN",
        "AUTORUN_SAFE_MODE" => "AUTORUN_IN_SAFE_MODE",
        "AUTO_REBOOT" => "AUTO_REBOOT_DELAY",
        "AUTO_SHUTDOWN_DELAY" => "AUTO_SHUTDOWN",
        _ => "",
    }
}

/// Normaliza o nome de uma variavel do Tron (maiusculas + correcoes de grafia).
pub fn normalize_var(var: &str) -> String {
    let up = var.trim().to_uppercase();
    let canon = canonical_var(&up);
    if canon.is_empty() {
        up
    } else {
        canon.to_string()
    }
}

/// Ajuda pt-BR de uma variavel do Tron (`None` = opcao desconhecida).
pub fn var_help(var: &str) -> Option<TronVarHelp> {
    let norm = normalize_var(var);
    VAR_HELP.iter().find(|h| h.var == norm).copied()
}

/// Titulo curto em pt-BR de uma opcao do Tron.
///
/// Opcao conhecida: titulo do dicionario. Opcao desconhecida (Tron futuro):
/// rotulo explicito — nunca um nome de variavel em ingles cru.
pub fn option_title(var: &str) -> String {
    match var_help(var) {
        Some(h) => h.title.to_string(),
        None => "Opção do Tron (não traduzida)".to_string(),
    }
}

/// Traduz o valor bruto do settings (`yes`/`no`) para pt-BR.
pub fn default_value_ptbr(default: &str) -> String {
    match default.trim().to_lowercase().as_str() {
        "no" | "false" | "0" | "" => "desligado".to_string(),
        "yes" | "true" | "1" => "ligado".to_string(),
        other => other.to_string(),
    }
}

/// Selo compacto do valor padrao do Tron (traduzido, com caso especial do -r).
pub fn default_badge(var: &str, default: &str) -> String {
    let raw = default.trim().to_lowercase();
    if normalize_var(var) == "AUTO_REBOOT_DELAY" {
        return match raw.as_str() {
            "15" => "padrão: 15 s".to_string(),
            "" | "no" | "false" | "0" => "padrão: desligado".to_string(),
            other => format!("padrão: {other} s"),
        };
    }
    format!("padrão: {}", default_value_ptbr(default))
}

/// Tooltip completo (pt-BR) de uma opcao: o que faz, variavel/switch, efeito,
/// padrao, cautela e — por ultimo — o texto original do Tron.
///
/// O texto original em ingles so aparece na ultima linha, rotulado; nunca e o
/// texto principal (era a reclamacao central do usuario na v1.0).
/// O que o usuário perde ao pular/desligar (ou ao desfazer) cada opção do Tron.
pub fn var_loss(var: &str) -> Option<&'static str> {
    let n = normalize_var(var);
    match n.as_str() {
        "AUTORUN" => Some("Se desligar, nenhum recurso é perdido: só volta a mostrar boas-vindas/perguntas em vez de rodar sozinho."),
        "AUTORUN_IN_SAFE_MODE" => Some("Se desligar, o Tron não reinicia sozinho em Modo de Segurança; você ganha segurança e previsibilidade, sem perder recursos."),
        "DRY_RUN" => Some("Se desligar, o Tron volta a executar as ações de verdade; você perde só o modo de teste/simulação."),
        "DEV_MODE" => Some("Se desligar, o Tron respeita a detecção de SO (mais seguro); só não roda em Windows não suportado."),
        "EULA_ACCEPTED" => Some("Se desligar, só será preciso aceitar o termo de licença manualmente; nenhum recurso é perdido."),
        "EMAIL_REPORT" => Some("Se desligar, o relatório não é enviado por e-mail; o log continua salvo localmente (nada mais é perdido)."),
        "PRESERVE_METRO_APPS" => Some("Se desligar, apps OEM pré-instalados podem ser removidos no debloat; você perde apps de fábrica que talvez use (reinstaláveis pela Store)."),
        "NO_PAUSE" => Some("Se desligar, o Tron para no final esperando uma tecla; você perde apenas a execução 100% automática."),
        "AUTO_SHUTDOWN" => Some("Se desligar, o PC não desliga ao terminar; você mantém o PC ligado para conferir o resultado."),
        "PRESERVE_POWER_SCHEME" => Some("Se desligar, o Tron reseta o plano de energia para o padrão do Windows; você perde seu plano personalizado (pode reaplicar depois)."),
        "PRESERVE_MALWAREBYTES" => Some("Se desligar, o Malwarebytes instalado pelo Tron é removido ao final; você perde esse scanner extra (reinstalável)."),
        "AUTO_REBOOT_DELAY" => Some("Se desligar, o PC não reinicia sozinho ao final; você perde apenas o reinício automático."),
        "SKIP_ANTIVIRUS_SCANS" => Some("Se ligar (pular), você perde as varreduras extras de AdwCleaner, KVRT, Malwarebytes e SAV; o Windows Defender e o restante do Tron continuam."),
        "SKIP_ADWCLEANER_SCAN" => Some("Se ligar, você perde a varredura de adware/barras de navegador do AdwCleaner."),
        "SKIP_KASPERSKY_SCAN" => Some("Se ligar, você perde a varredura do Kaspersky Virus Removal Tool (útil contra malware resistente)."),
        "SKIP_MBAM_INSTALL" => Some("Se ligar, você perde a instalação/varredura extra do Malwarebytes."),
        "SKIP_APP_PATCHES" => Some("Se ligar, programas embutidos (ex.: 7-Zip) não recebem patch/atualização pelo Tron."),
        "SKIP_COOKIE_CLEANUP" => Some("Se ligar, você mantém todos os cookies/logins; perde a limpeza de cookies, mas ganha conveniência."),
        "SKIP_CUSTOM_SCRIPTS" => Some("Se ligar, seus .bat personalizados na pasta do Tron não rodam; você perde automações próprias."),
        "SKIP_DEFRAG" => Some("Se ligar, você perde a desfragmentação/otimização de HDD (em SSD já é pulada automaticamente)."),
        "SKIP_DEBLOAT" => Some("Se ligar, você perde a remoção de bloatware OEM; apps de fábrica continuam ocupando espaço."),
        "SKIP_DEBLOAT_UPDATE" => Some("Se ligar, você perde a atualização das listas de debloat; a remoção usa a lista local e pode ser menos completa."),
        "SKIP_DISM_CLEANUP" => Some("Se ligar, você perde a limpeza do WinSxS (DISM), que costuma liberar vários GB."),
        "SKIP_EVENT_LOG_CLEAR" => Some("Se ligar, você perde o backup/limpeza dos logs de eventos do Windows; eles continuam ocupando espaço."),
        "SKIP_ONEDRIVE_REMOVAL" => Some("Se ligar, você perde a remoção/desvinculação do OneDrive; ele continua instalado."),
        "SKIP_PAGEFILE_RESET" => Some("Se ligar, o pagefile não volta para Windows gerencia; você mantém sua configuração atual."),
        "SKIP_TELEMETRY_REMOVAL" => Some("Se ligar, a telemetria só é desligada (não removida); você perde a remoção mais agressiva dos componentes."),
        "SKIP_WINDOWS_UPDATES" => Some("Se ligar, você perde as atualizações do Windows durante o Tron; é mais rápido, mas o sistema fica menos seguro até atualizar depois."),
        "SKIP_WSUS_OFFLINE" => Some("Se ligar, você perde o pacote WSUS Offline da pasta; as atualizações online continuam sendo tentadas."),
        "UPLOAD_DEBUG_LOGS" => Some("Se desligar, nada é enviado ao autor do Tron (melhor privacidade); você não perde recurso local."),
        "UNICORN_POWER_MODE" => Some("Se desligar, o Tron segue o comportamento normal; ligado é só um easter egg sem ganho garantido."),
        "VERBOSE" => Some("Se desligar, a saída volta ao normal; você perde detalhes extras, mas o Tron fica mais rápido."),
        "SELF_DESTRUCT" => Some("Se desligar, a pasta do Tron permanece após a execução; ligado você perde a instalação do Tron ao final (os logs ficam)."),
        _ => None,
    }
}

pub fn option_tooltip(opt: &TronOption) -> String {
    let mut t = String::new();
    match var_help(&opt.var) {
        Some(h) => {
            t.push_str(h.what);
            t.push_str("\n\n");
            t.push_str(&format!("Variável: {} · switch: {}", h.var, h.switch));
            t.push('\n');
            t.push_str(&format!("Ligado: {}", h.effect_on));
            t.push('\n');
            t.push_str(&format!("Desligado: {}", h.effect_off));
            if let Some(c) = h.caution {
                t.push_str("\n\nCautela: ");
                t.push_str(c);
            }
            if let Some(loss) = var_loss(&opt.var) {
                t.push_str("\n\nO que você perde: ");
                t.push_str(loss);
            }
        }
        None => {
            t.push_str(
                "Opção do Tron ainda não traduzida pelo PC Sentinel (provavelmente uma versão mais nova do TronScript).\n\nO app não descreve o efeito desta opção para não inventar comportamento — confira o texto original do Tron no fim do tooltip.",
            );
            t.push_str(&format!(
                "\n\nVariável: {} · switch: {}",
                opt.var,
                opt.switch.clone().unwrap_or_default()
            ));
        }
    }
    t.push_str(&format!(
        "\nPadrão do Tron: {}",
        default_value_ptbr(&opt.default)
    ));
    if opt.is_skip {
        t.push_str("\nÉ uma opção SKIP: ligada, o Tron pula a etapa correspondente.");
    }
    if !opt.desc.trim().is_empty() {
        t.push_str("\n\nOriginal (EN): ");
        t.push_str(opt.desc.trim());
    }
    t
}

const EXCLUDED_SWITCH_VARS: &[&str] = &["CONFIG_DUMP", "HELP"];
const PRESERVE_VARS: &[&str] = &[
    "PRESERVE_MALWAREBYTES",
    "PRESERVE_POWER_SCHEME",
    "PRESERVE_METRO_APPS",
];

/// Serializa as escritas em disco (historico, perfis, overlay) dentro do processo.
static WRITE_LOCK: OnceLock<Mutex<()>> = OnceLock::new();
/// Contador para nomes de arquivo temporario unicos.
static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn write_lock() -> &'static Mutex<()> {
    WRITE_LOCK.get_or_init(|| Mutex::new(()))
}

/// Remove o prefixo verbatim (`\\?\`) que o `canonicalize` do Windows devolve.
/// `cmd.exe`, `start` e `current_dir` nao lidam bem com esse prefixo.
fn strip_verbatim_prefix(path: &Path) -> PathBuf {
    let raw = path.to_string_lossy();
    let Some(rest) = raw.strip_prefix(r"\\?\") else {
        return path.to_path_buf();
    };
    // `\\?\UNC\servidor\share` volta a ser `\\servidor\share`.
    if let Some(unc) = rest.strip_prefix(r"UNC\") {
        return PathBuf::from(format!(r"\\{unc}"));
    }
    PathBuf::from(rest)
}

/// Caminho absoluto de um binario do System32 (evita binary planting via PATH).
fn system32_binary(name: &str) -> String {
    if let Ok(root) = std::env::var("SystemRoot") {
        if !root.trim().is_empty() {
            let candidate = PathBuf::from(&root).join("System32").join(name);
            if candidate.exists() {
                return candidate.to_string_lossy().into_owned();
            }
        }
    }
    name.to_string()
}

/// Switch aceito na linha de comando do Tron: `-a`, `-sdb`, ...
/// Qualquer outra coisa e recusada (o `cmd.exe` interpretaria metacaracteres).
fn is_safe_switch(arg: &str) -> bool {
    let Some(rest) = arg.strip_prefix('-') else {
        return false;
    };
    !rest.is_empty() && rest.chars().all(|c| c.is_ascii_alphanumeric())
}

/// Regex do nome de variavel aceito no overlay do `tron_settings.bat`.
fn re_var_name() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[A-Z][A-Z0-9_]+$").unwrap())
}

/// Valor aceito no overlay: apenas alfanumericos, espaco e `.:\/-`.
/// Rejeita vazio, quebras de linha e metacaracteres do `cmd` (`&|<>^%!`).
fn is_safe_var_value(value: &str) -> bool {
    if value.is_empty() {
        return false;
    }
    value
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '.' | ':' | '\\' | '/' | '-'))
}

/// Escrita atomica: grava em arquivo temporario e renomeia por cima do destino.
fn write_atomic(path: &Path, data: &[u8]) -> Result<(), String> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."));
    let name = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "arquivo".to_string());
    let seq = TMP_COUNTER.fetch_add(1, Ordering::SeqCst);
    let tmp = parent.join(format!(".{name}.tmp-{}-{seq}", std::process::id()));
    {
        let mut f = std::fs::File::create(&tmp).map_err(|e| e.to_string())?;
        f.write_all(data).map_err(|e| e.to_string())?;
        let _ = f.sync_all();
    }
    match std::fs::rename(&tmp, path) {
        Ok(()) => Ok(()),
        Err(_) => {
            // O destino pode estar aberto por outro processo (o Tron lendo o settings):
            // nesse caso cai para escrita direta em vez de perder a alteracao.
            let _ = std::fs::remove_file(&tmp);
            std::fs::write(path, data).map_err(|e| e.to_string())
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TronOption {
    pub var: String,
    pub switch: Option<String>,
    pub default: String,
    pub desc: String,
    pub stage: String,
    pub kind: String,
    pub is_skip: bool,
}

impl TronOption {
    pub fn label(&self) -> &str {
        if self.desc.is_empty() {
            &self.var
        } else {
            &self.desc
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct TronInfo {
    pub root: PathBuf,
    pub bat: PathBuf,
    pub version: String,
    pub date: String,
    pub script_version: String,
    pub settings_path: Option<PathBuf>,
    pub log_path: Option<PathBuf>,
    pub options: Vec<TronOption>,
    pub stage_tools: BTreeMap<String, Vec<String>>,
    pub unmapped: Vec<String>,
}

impl TronInfo {
    pub fn option(&self, var: &str) -> Option<&TronOption> {
        self.options.iter().find(|o| o.var == var)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlanItem {
    pub text: String,
    pub skipped: bool,
    pub stage: String,
    pub reason: String,
    pub switch: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunHandle {
    pub pid: u32,
    pub log_path: PathBuf,
    pub started_at: String,
    pub args: Vec<String>,
    pub profile: String,
}

fn read_text(path: &Path) -> String {
    std::fs::read(path)
        .map(|b| String::from_utf8_lossy(&b).into_owned())
        .unwrap_or_default()
}

fn expand_bat_path(value: &str) -> String {
    let mut out = value.trim().trim_matches('"').to_string();
    let sd = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
    let cn = std::env::var("COMPUTERNAME").unwrap_or_else(|_| "PC".into());
    let up = std::env::var("USERPROFILE").unwrap_or_default();
    for (k, v) in [
        ("%SystemDrive%", sd.as_str()),
        ("%COMPUTERNAME%", cn.as_str()),
        ("%USERPROFILE%", up.as_str()),
    ] {
        out = out.replace(k, v);
    }
    let re = Regex::new(r"%[A-Za-z_]+%").unwrap();
    re.replace_all(&out, "").into_owned()
}

struct ParsedSettings {
    options: Vec<TronOption>,
    unmapped: Vec<String>,
}

fn parse_settings(
    settings_text: &str,
    tron_bat_text: &str,
    stages_text: &BTreeMap<String, String>,
) -> ParsedSettings {
    let re_desc = Regex::new(r"(?m)^::\s*([A-Z][A-Z0-9_]+)\s+\((-\w+)\)\s*=\s*(.+?)\s*$").unwrap();
    let re_default = Regex::new(r"(?im)^\s*set\s+([A-Z][A-Z0-9_]+)=(.*?)\s*$").unwrap();
    let re_switch = Regex::new(r"(?i)if\s+/i\s+%%i==(-\w+)\s+set\s+([A-Z][A-Z0-9_]+)=").unwrap();
    let re_ident = Regex::new(r"\b([A-Z][A-Z0-9_]{2,})\b").unwrap();
    let re_label = Regex::new(r"^:(stage_\d+_[A-Za-z0-9_-]+)").unwrap();

    let mut desc_by_switch: BTreeMap<String, String> = BTreeMap::new();
    let mut desc_var: BTreeMap<String, (String, String)> = BTreeMap::new();
    for line in settings_text.lines() {
        if let Some(c) = re_desc.captures(line) {
            let var = c[1].to_string();
            let sw = c[2].to_lowercase();
            let desc = c[3].to_string();
            desc_by_switch.insert(sw.clone(), desc.clone());
            desc_var.insert(var, (sw, desc));
        }
    }

    let mut defaults: BTreeMap<String, String> = BTreeMap::new();
    for line in settings_text.lines() {
        if let Some(c) = re_default.captures(line) {
            defaults.insert(c[1].to_uppercase(), c[2].trim().to_string());
        }
    }

    let mut switch_var: BTreeMap<String, String> = BTreeMap::new();
    for c in re_switch.captures_iter(tron_bat_text) {
        switch_var.insert(c[1].to_lowercase(), c[2].to_uppercase());
    }
    let mut var_switch: BTreeMap<String, String> = BTreeMap::new();
    for (sw, var) in &switch_var {
        var_switch.entry(var.clone()).or_insert_with(|| sw.clone());
    }

    let mut stage_file_map: BTreeMap<String, String> = BTreeMap::new();
    for (stage_name, text) in stages_text {
        for line in text.lines() {
            let stripped = line.trim_start();
            let low = stripped.to_lowercase();
            if low.starts_with("::") || low.starts_with("rem ") {
                continue;
            }
            for c in re_ident.captures_iter(line) {
                let name = &c[1];
                if (name.starts_with("SKIP_") || PRESERVE_VARS.contains(&name))
                    && !stage_file_map.contains_key(name)
                {
                    stage_file_map.insert(name.to_string(), stage_name.clone());
                }
            }
        }
    }

    let mut stage_bat_map: BTreeMap<String, String> = BTreeMap::new();
    let mut current_label = String::new();
    for line in tron_bat_text.lines() {
        let stripped = line.trim();
        if let Some(c) = re_label.captures(stripped) {
            current_label = c[1].to_string();
            continue;
        }
        if stripped.starts_with("::") || current_label.is_empty() {
            continue;
        }
        for c in re_ident.captures_iter(line) {
            let name = &c[1];
            if name.starts_with("SKIP_") && !stage_bat_map.contains_key(name) {
                stage_bat_map.insert(name.to_string(), current_label.clone());
            }
        }
    }

    let mut options: Vec<TronOption> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let push_option =
        |var: &str, sw: &str, options: &mut Vec<TronOption>, seen: &mut HashSet<String>| {
            if EXCLUDED_SWITCH_VARS.contains(&var) || seen.contains(var) {
                return;
            }
            let desc = desc_by_switch
                .get(sw)
                .cloned()
                .or_else(|| desc_var.get(var).map(|x| x.1.clone()))
                .unwrap_or_default();
            let is_skip = var.starts_with("SKIP_");
            let stage = stage_file_map
                .get(var)
                .or_else(|| stage_bat_map.get(var))
                .cloned()
                .unwrap_or_default();
            options.push(TronOption {
                var: var.to_string(),
                switch: Some(sw.to_string()),
                default: defaults.get(var).cloned().unwrap_or_else(|| "no".into()),
                desc,
                stage,
                kind: if is_skip {
                    "skip".into()
                } else {
                    "flag".into()
                },
                is_skip,
            });
            seen.insert(var.to_string());
        };

    for var in defaults.keys() {
        if let Some(sw) = var_switch.get(var) {
            push_option(var, sw, &mut options, &mut seen);
        }
    }
    for (sw, var) in &switch_var {
        push_option(var, sw, &mut options, &mut seen);
    }

    let mut unmapped = Vec::new();
    for (var, (sw, _)) in &desc_var {
        if var.starts_with("SKIP_") && !seen.contains(var) && !switch_var.contains_key(sw) {
            unmapped.push(var.clone());
        }
    }
    ParsedSettings { options, unmapped }
}

fn parse_stage_tools(root: &Path) -> BTreeMap<String, Vec<String>> {
    let mut out = BTreeMap::new();
    let res = root.join("resources");
    let Ok(rd) = std::fs::read_dir(&res) else {
        return out;
    };
    let mut dirs: Vec<PathBuf> = rd
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    dirs.sort();
    for d in dirs {
        let name = d
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_string();
        if !name.starts_with("stage_") {
            continue;
        }
        let mut text = String::new();
        if let Ok(files) = std::fs::read_dir(&d) {
            for f in files.flatten() {
                let p = f.path();
                if p.extension()
                    .and_then(|s| s.to_str())
                    .map(|s| s.eq_ignore_ascii_case("bat"))
                    .unwrap_or(false)
                {
                    text.push('\n');
                    text.push_str(&read_text(&p));
                }
            }
        }
        let low = text.to_lowercase();
        let mut tools: Vec<String> = Vec::new();
        for (key, label) in TOOL_HINTS {
            if low.contains(key) && !tools.iter().any(|t| t == label) {
                tools.push((*label).to_string());
            }
        }
        out.insert(name, tools);
    }
    out
}

pub fn parse_tron(root: &Path) -> TronInfo {
    // `canonicalize` no Windows devolve `\\?\C:\...`; esse prefixo quebra o `cmd.exe`
    // e o `current_dir`, entao a raiz guardada fica sempre no formato normal.
    let root = strip_verbatim_prefix(&root.canonicalize().unwrap_or_else(|_| root.to_path_buf()));
    let bat = root.join("tron.bat");
    let tron_bat_text = read_text(&bat);
    let init_text = read_text(
        &root
            .join("resources")
            .join("functions")
            .join("initialize_environment.bat"),
    );
    let settings_path = root
        .join("resources")
        .join("functions")
        .join("tron_settings.bat");
    let settings_text = read_text(&settings_path);

    let mut info = TronInfo {
        root: root.clone(),
        bat,
        version: "?".into(),
        ..Default::default()
    };
    if settings_path.exists() {
        info.settings_path = Some(settings_path);
    }

    let re_ver = Regex::new(r"(?im)^\s*set\s+TRON_VERSION=(.+?)\s*$").unwrap();
    if let Some(c) = re_ver
        .captures(&init_text)
        .or_else(|| re_ver.captures(&tron_bat_text))
    {
        info.version = c[1].trim().to_string();
    }
    let re_date = Regex::new(r"(?im)^\s*set\s+TRON_DATE=(.+?)\s*$").unwrap();
    if let Some(c) = re_date.captures(&init_text) {
        info.date = c[1].trim().to_string();
    }
    let re_script = Regex::new(r"(?im)^\s*set\s+SCRIPT_VERSION=(.+?)\s*$").unwrap();
    if let Some(c) = re_script.captures(&tron_bat_text) {
        info.script_version = c[1].trim().to_string();
    }

    let re_logpath = Regex::new(r"(?im)^\s*set\s+LOGPATH=(.+?)\s*$").unwrap();
    let re_logfile = Regex::new(r"(?im)^\s*set\s+LOGFILE=(.+?)\s*$").unwrap();
    let logpath = re_logpath
        .captures(&settings_text)
        .map(|c| expand_bat_path(&c[1]));
    let logfile = re_logfile
        .captures(&settings_text)
        .map(|c| c[1].trim().trim_matches('"').to_string())
        .unwrap_or_else(|| "tron.log".into());
    if let Some(lp) = logpath {
        info.log_path = Some(PathBuf::from(lp).join(logfile));
    }

    let mut stages_text: BTreeMap<String, String> = BTreeMap::new();
    let res = root.join("resources");
    if let Ok(rd) = std::fs::read_dir(&res) {
        let mut dirs: Vec<PathBuf> = rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_dir())
            .collect();
        dirs.sort();
        for d in dirs {
            let name = d
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_string();
            if !name.starts_with("stage_") {
                continue;
            }
            let mut txt = String::new();
            if let Ok(files) = std::fs::read_dir(&d) {
                for f in files.flatten() {
                    let p = f.path();
                    if p.extension()
                        .and_then(|s| s.to_str())
                        .map(|s| s.eq_ignore_ascii_case("bat"))
                        .unwrap_or(false)
                    {
                        txt.push('\n');
                        txt.push_str(&read_text(&p));
                    }
                }
            }
            stages_text.insert(name, txt);
        }
    }

    let parsed = parse_settings(&settings_text, &tron_bat_text, &stages_text);
    info.options = parsed.options;
    info.unmapped = parsed.unmapped;
    info.stage_tools = parse_stage_tools(&root);
    info
}

/// Normaliza um caminho manual do TronScript: aceita a pasta ou o `tron.bat`.
fn tron_dir_from_path(configured: &str) -> PathBuf {
    let p = PathBuf::from(configured.trim());
    if p.file_name()
        .and_then(|s| s.to_str())
        .map(|s| s.eq_ignore_ascii_case("tron.bat"))
        .unwrap_or(false)
    {
        p.parent().map(|x| x.to_path_buf()).unwrap_or(p.clone())
    } else {
        p
    }
}

/// Procura o TronScript.
///
/// Sem `cfg`, faz a busca automatica. Com `cfg`:
/// - `tron_auto_detect` **desligado**: vale **so** o caminho manual informado
///   (se estiver vazio, nada e detectado — a UI mostra "informe o caminho");
/// - `tron_auto_detect` **ligado**: o caminho manual (se existir) e usado como
///   atalho e, se nao servir, a busca automatica assume.
pub fn discover(cfg: Option<&crate::core::config::Config>) -> Option<TronInfo> {
    if let Some(c) = cfg {
        let auto = c.get_bool("tron_auto_detect");
        let manual = c
            .get_str("tron_path")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        if !auto {
            // So o caminho manual vale.
            let configured = manual?;
            let dir = tron_dir_from_path(&configured);
            return if dir.join("tron.bat").exists() {
                Some(parse_tron(&dir))
            } else {
                None
            };
        }
        // Com deteccao automatica ligada, o caminho manual e um atalho valido.
        if let Some(configured) = &manual {
            let dir = tron_dir_from_path(configured);
            if dir.join("tron.bat").exists() {
                return Some(parse_tron(&dir));
            }
        }
        // A instalacao **gerenciada pelo app** (baixada pelo proprio PC Sentinel)
        // tem prioridade: e a versao que o app instalou e atualizou.
        if let Some(m) = c.get_str("tron_managed_path") {
            let dir = tron_dir_from_path(&m);
            if dir.join("tron.bat").exists() {
                return Some(parse_tron(&dir));
            }
        }
    }
    let home = std::env::var("USERPROFILE")
        .or_else(|_| std::env::var("HOME"))
        .map(PathBuf::from)
        .unwrap_or_else(|_| paths::app_root());
    let mut candidates = vec![
        home.join("Downloads").join("tron cleaner").join("tron"),
        home.join("Downloads").join("tron"),
        home.join("tron"),
        PathBuf::from("C:/Tools/tron"),
        paths::app_root().join("tron"),
    ];
    if let Ok(rd) = std::fs::read_dir(home.join("Downloads")) {
        let mut found: Vec<PathBuf> = rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.is_dir()
                    && p.file_name()
                        .and_then(|s| s.to_str())
                        .map(|s| s.to_lowercase().starts_with("tron"))
                        .unwrap_or(false)
            })
            .collect();
        found.sort();
        for d in found {
            candidates.push(if d.join("tron.bat").exists() {
                d
            } else {
                d.join("tron")
            });
        }
    }
    for c in candidates {
        if c.join("tron.bat").exists() {
            return Some(parse_tron(&c));
        }
    }
    None
}

pub type Selection = BTreeMap<String, bool>;

/// Variaveis `SKIP_*` que existem no TronScript 12.x (catalogo real do `tron.bat`).
/// `so_antivirus` pula todas menos as de antivirus; `so_limpeza` pula as de antivirus
/// e as etapas destrutivas/debloat/otimizacao/rede.
const SKIP_AV: &[&str] = &[
    "SKIP_ANTIVIRUS_SCANS",
    "SKIP_ADWCLEANER_SCAN",
    "SKIP_KASPERSKY_SCAN",
    "SKIP_MBAM_INSTALL",
];

/// Etapas de limpeza/otimizacao/geracao de rede que nao fazem parte de uma limpeza.
const SKIP_NON_CLEANUP: &[&str] = &[
    "SKIP_APP_PATCHES",
    "SKIP_CUSTOM_SCRIPTS",
    "SKIP_DEBLOAT",
    "SKIP_DEBLOAT_UPDATE",
    "SKIP_DEFRAG",
    "SKIP_DISM_CLEANUP",
    "SKIP_EVENT_LOG_CLEAR",
    "SKIP_ONEDRIVE_REMOVAL",
    "SKIP_PAGEFILE_RESET",
    "SKIP_TELEMETRY_REMOVAL",
    "SKIP_WINDOWS_UPDATES",
    "SKIP_WSUS_OFFLINE",
];

/// Limpeza de cookies: faz parte da limpeza, entao so e pulada no preset de antivirus.
const SKIP_COOKIE_CLEANUP: &str = "SKIP_COOKIE_CLEANUP";

pub fn presets() -> Vec<(&'static str, Selection)> {
    let base = || {
        let mut m = Selection::new();
        m.insert("AUTORUN".into(), true);
        m.insert("NO_PAUSE".into(), true);
        m
    };
    let padrao = base();

    // "So antivirus": pula debloat, limpezas, otimizacoes, scripts customizados,
    // rede e Windows Update; deixa ligado apenas os scans de antivirus.
    let mut so_antivirus = base();
    for k in SKIP_NON_CLEANUP
        .iter()
        .chain(std::iter::once(&SKIP_COOKIE_CLEANUP))
    {
        so_antivirus.insert((*k).into(), true);
    }

    // "So limpeza": mantem apenas a etapa de limpeza (temporarios/cookies) e pula
    // antivirus, debloat, telemetria, OneDrive, WU, DISM, scripts e etapas destrutivas.
    let mut so_limpeza = base();
    for k in SKIP_AV.iter().chain(SKIP_NON_CLEANUP.iter()) {
        so_limpeza.insert((*k).into(), true);
    }

    vec![
        ("padrão", padrao),
        ("só_antivirus", so_antivirus),
        ("só_limpeza", so_limpeza),
    ]
}

pub fn preset(name: &str) -> Selection {
    presets()
        .into_iter()
        .find(|(n, _)| *n == name)
        .map(|(_, s)| s)
        .unwrap_or_default()
}

pub fn build_args(info: &TronInfo, selected: &Selection) -> Vec<String> {
    let mut args: Vec<String> = Vec::new();
    for opt in &info.options {
        if let Some(sw) = &opt.switch {
            if selected.get(&opt.var).copied().unwrap_or(false) && !args.contains(sw) {
                args.push(sw.clone());
            }
        }
    }
    args
}

/// Acrescenta o switch de simulacao (`-d`) aos args, sem duplicar.
pub fn with_dry_run(args: &[String]) -> Vec<String> {
    let mut out = args.to_vec();
    if !out.iter().any(|a| a == "-d") {
        out.push("-d".into());
    }
    out
}

/// Os switches atuais pedem reinicio/desligamento no fim da execucao?
///
/// (`-r` reinicia, `-o` desliga, `-asm` reinicia em Modo de Seguraanca.)
pub fn requests_reboot(args: &[String]) -> bool {
    args.iter()
        .any(|a| matches!(a.as_str(), "-r" | "-o" | "-asm"))
}

pub fn preview_plan(info: &TronInfo, selected: &Selection) -> Vec<PlanItem> {
    let mut items = Vec::new();
    for opt in &info.options {
        let Some(sw) = &opt.switch else {
            continue;
        };
        let chosen = selected.get(&opt.var).copied().unwrap_or(false);
        let stage = if opt.stage.is_empty() {
            "geral".to_string()
        } else {
            opt.stage.clone()
        };
        let text = format!("{stage}: {} ({sw})", option_title(&opt.var));
        if opt.is_skip {
            items.push(PlanItem {
                text,
                skipped: chosen,
                stage,
                reason: if chosen {
                    "SERÁ PULADO".into()
                } else {
                    "será executado".into()
                },
                switch: sw.clone(),
            });
        } else {
            items.push(PlanItem {
                text,
                skipped: false,
                stage,
                reason: if chosen {
                    "opção ativada".into()
                } else {
                    "padrão do Tron (desativada)".into()
                },
                switch: sw.clone(),
            });
        }
    }
    items
}

/// Cria um backup unico do arquivo (nunca sobrescreve um backup existente).
fn create_backup(settings: &Path) -> Result<PathBuf, String> {
    let parent = settings.parent().ok_or("caminho de settings invalido")?;
    let file_name = settings
        .file_name()
        .ok_or("nome de settings invalido")?
        .to_string_lossy()
        .into_owned();
    let stamp = Local::now().format("%Y%m%d-%H%M%S").to_string();
    let base = format!("{file_name}.bak-{stamp}");
    let data = std::fs::read(settings).map_err(|e| e.to_string())?;
    // Duas aplicacoes no mesmo segundo geram arquivos distintos (`-1`, `-2`, ...).
    for attempt in 0..1000u32 {
        let name = if attempt == 0 {
            base.clone()
        } else {
            format!("{base}-{attempt}")
        };
        let dest = parent.join(name);
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&dest)
        {
            Ok(mut f) => {
                if let Err(e) = f.write_all(&data) {
                    let _ = std::fs::remove_file(&dest);
                    return Err(e.to_string());
                }
                return Ok(dest);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e.to_string()),
        }
    }
    Err("nao foi possivel criar um backup unico do tron_settings.bat".into())
}

/// Aplica overrides no `tron_settings.bat` do Tron.
///
/// `overrides` aceita apenas variaveis `^[A-Z][A-Z0-9_]+$` e valores com
/// caracteres inofensivos: assim nenhum `.bat` elevado consegue ser injetado
/// com `&`, `|`, `>`, `%`, `^`, `!` ou quebra de linha.
pub fn apply_settings_overlay(
    info: &TronInfo,
    overrides: &BTreeMap<String, String>,
) -> Result<PathBuf, String> {
    let settings = info
        .settings_path
        .as_ref()
        .ok_or("tron_settings.bat nao encontrado")?;
    if !settings.exists() {
        return Err("tron_settings.bat nao encontrado".into());
    }

    // 1) Valida tudo ANTES de tocar no disco.
    let mut wanted: BTreeMap<String, String> = BTreeMap::new();
    for (var, val) in overrides {
        let var_up = var.trim().to_uppercase();
        if !re_var_name().is_match(&var_up) {
            return Err(format!("variavel invalida no overlay: {var}"));
        }
        if !is_safe_var_value(val) {
            return Err(format!(
                "valor invalido para {var_up}: use apenas letras, numeros, espaco e . : \\ / -"
            ));
        }
        wanted.insert(var_up, val.clone());
    }

    // 2) Backup unico antes de qualquer alteracao.
    let backup = create_backup(settings)?;

    // 3) Reescreve o arquivo preservando o estilo de fim de linha original.
    let original = read_text(settings);
    let eol = if original.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    };
    let re_set = Regex::new(r"(?i)^(\s*)set\s+([A-Za-z][A-Za-z0-9_]*)=(.*)$").unwrap();
    let mut out_lines: Vec<String> = Vec::new();
    let mut remaining = wanted.clone();
    for line in original.lines() {
        if let Some(c) = re_set.captures(line) {
            let var_key = c[2].to_uppercase();
            if let Some(val) = wanted.get(&var_key) {
                // Preserva o nome da variavel como esta no arquivo e atualiza
                // TODAS as ocorrencias (no `cmd` a ultima ganha, entao todas
                // precisam ficar iguais).
                let prefix = &c[1];
                let nome = &c[2];
                out_lines.push(format!("{prefix}set {nome}={val}"));
                remaining.remove(&var_key);
                continue;
            }
        }
        out_lines.push(line.to_string());
    }
    // Variaveis que nao existiam no arquivo entram no fim.
    for (var, val) in remaining {
        out_lines.push(format!("set {var}={val}"));
    }
    let mut content = out_lines.join(eol);
    if !content.is_empty() {
        content.push_str(eol);
    }
    write_atomic(settings, content.as_bytes()).map_err(|e| e.to_string())?;
    Ok(backup)
}

pub fn last_backup(info: &TronInfo) -> Option<PathBuf> {
    let settings = info.settings_path.as_ref()?;
    let parent = settings.parent()?;
    let prefix = format!("{}.bak-", settings.file_name()?.to_string_lossy());
    let mut found: Vec<(std::time::SystemTime, PathBuf)> = std::fs::read_dir(parent)
        .ok()?
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|s| s.to_str())
                .map(|s| s.starts_with(&prefix))
                .unwrap_or(false)
        })
        .map(|p| {
            let mtime = p
                .metadata()
                .and_then(|m| m.modified())
                .unwrap_or(std::time::UNIX_EPOCH);
            (mtime, p)
        })
        .collect();
    // Mais recente primeiro; desempate pelo nome (`...-1` > `...`).
    found.sort();
    found.pop().map(|(_, p)| p)
}

pub fn restore_settings(backup: &Path) -> Result<(), String> {
    if !backup.exists() {
        return Err(format!("backup nao encontrado: {}", backup.display()));
    }
    let name = backup.file_name().and_then(|s| s.to_str()).unwrap_or("");
    let orig_name = name.split(".bak-").next().unwrap_or(name);
    let orig = backup.with_file_name(orig_name);
    std::fs::copy(backup, orig)
        .map(|_| ())
        .map_err(|e| e.to_string())
}

pub fn run_history() -> Vec<Value> {
    std::fs::read_to_string(paths::tron_runs_path())
        .ok()
        .and_then(|s| serde_json::from_str::<Vec<Value>>(&s).ok())
        .unwrap_or_default()
}

pub fn record_run(entry: Value) {
    paths::ensure_dirs();
    // Serializa leitura+escrita para nao perder execucoes em chamadas concorrentes.
    let _guard = write_lock().lock().ok();
    let mut hist = run_history();
    hist.insert(0, entry);
    hist.truncate(30);
    if let Ok(json) = serde_json::to_string_pretty(&hist) {
        let _ = write_atomic(&paths::tron_runs_path(), json.as_bytes());
    }
}

pub fn start_run(
    info: &TronInfo,
    args: &[String],
    profile_name: &str,
) -> Result<RunHandle, String> {
    if !proc::is_admin() {
        return Err("O Tron precisa ser executado como administrador".into());
    }
    // Anti-burrice: dois TronScripts simultâneos (outra janela, execução anterior ou manual) alterando
    // o Windows ao mesmo tempo é receita para quebrar o sistema. Bloqueia se já houver um cmd com tron.bat.
    if let Some(pid) = other_tron_running() {
        return Err(format!(
            "já existe uma execução do TronScript em andamento (PID {pid}). Aguarde terminar ou feche a janela do Tron antes de iniciar outro."
        ));
    }
    // So switches simples (`-a`, `-sdb`, ...) chegam ao `cmd.exe`: qualquer outro
    // texto poderia ser interpretado como metacaractere do shell.
    for a in args {
        if !is_safe_switch(a) {
            return Err(format!("switch invalido (recusado por seguranca): {a}"));
        }
    }
    let started = Local::now().to_rfc3339();
    // `cmd.exe /k tron.bat <switches>` direto, sem `start`: o PID devolvido e o do
    // console que hospeda o Tron (com `start` o PID era do `cmd` transitorio e
    // a UI achava que o Tron ja tinha terminado).
    // A pasta vai em `current_dir` (nao na linha de comando) e o `tron.bat` e literal.
    let cmd_exe = system32_binary("cmd.exe");
    let mut cmd_args: Vec<String> = vec!["/k".into(), "tron.bat".into()];
    cmd_args.extend(args.iter().cloned());
    let mut cmd = std::process::Command::new(&cmd_exe);
    cmd.args(&cmd_args).current_dir(&info.root);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x00000010); // CREATE_NEW_CONSOLE
    }
    let child = cmd
        .spawn()
        .map_err(|e| format!("falha ao iniciar Tron: {e}"))?;
    let log_path = info.log_path.clone().unwrap_or_default();
    let handle = RunHandle {
        pid: child.id(),
        log_path: log_path.clone(),
        started_at: started.clone(),
        args: args.to_vec(),
        profile: profile_name.to_string(),
    };
    record_run(json!({
        "started_at": started, "profile": profile_name, "args": args,
        "version": info.version, "log_path": log_path.to_string_lossy(),
        // O PID permite reatachar a execucao depois de fechar/reabrir o app.
        "pid": handle.pid,
    }));
    Ok(handle)
}

/// `OpenProcess` + `GetExitCodeProcess`: `None` quando nao deu para saber.
#[cfg(windows)]
fn process_alive(pid: u32) -> Option<bool> {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Threading::{
        GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    };
    const STILL_ACTIVE: u32 = 259;
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return None;
        }
        let mut code: u32 = 0;
        let ok = GetExitCodeProcess(handle, &mut code);
        CloseHandle(handle);
        if ok == 0 {
            return None;
        }
        Some(code == STILL_ACTIVE)
    }
}

#[cfg(not(windows))]
fn process_alive(_pid: u32) -> Option<bool> {
    None
}

/// Fallback do `is_running`: `tasklist /FI "PID eq N" /FO CSV /NH` comparando
/// o campo PID exato (substring daria falso positivo, ex.: 123 dentro de 1234).
fn tasklist_has_pid(pid: u32) -> bool {
    let filter = format!("PID eq {pid}");
    let out = std::process::Command::new(system32_binary("tasklist.exe"))
        .args(["/FI", &filter, "/FO", "CSV", "/NH"])
        .output();
    let Ok(o) = out else {
        return false;
    };
    let text = String::from_utf8_lossy(&o.stdout);
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty()
            || line.starts_with("INFO")
            || line.starts_with("ERRO")
            || line.starts_with("ERROR")
        {
            continue;
        }
        // Formato CSV: "nome.exe","1234","Sessao","1","12.345 K"
        let inner = line.trim_start_matches('"').trim_end_matches('"');
        let fields: Vec<&str> = inner.split("\",\"").collect();
        if fields.len() >= 2 && fields[1].trim().parse::<u32>() == Ok(pid) {
            return true;
        }
    }
    false
}

/// Confere se o processo do Tron continua vivo.
pub fn is_running(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    if let Some(alive) = process_alive(pid) {
        return alive;
    }
    tasklist_has_pid(pid)
}

/// Le as linhas novas do log do Tron e chama `on_line` para cada uma.
///
/// `offset` e o byte onde a proxima leitura comeca: so linhas completas sao
/// entregadas (uma linha parcial fica para a proxima chamada, evitando linhas
/// duplicadas). `stop` e opcional e interrompe a leitura quando ligada.
pub fn tail_log(
    log_path: &Path,
    offset: &mut u64,
    stop: Option<&AtomicBool>,
    mut on_line: impl FnMut(&str),
) {
    use std::io::{Read, Seek, SeekFrom};
    if let Some(s) = stop {
        if s.load(Ordering::SeqCst) {
            return;
        }
    }
    if let Ok(mut f) = std::fs::File::open(log_path) {
        let size = f.metadata().map(|m| m.len()).unwrap_or(0);
        if size < *offset {
            *offset = 0;
        }
        if size > *offset {
            let _ = f.seek(SeekFrom::Start(*offset));
            let mut buf = Vec::new();
            if f.read_to_end(&mut buf).is_ok() {
                // Corta no ultimo `\n`: o resto (linha parcial) fica para a proxima leitura.
                let completo = buf
                    .iter()
                    .rposition(|b| *b == b'\n')
                    .map(|i| i + 1)
                    .unwrap_or(0);
                let text = String::from_utf8_lossy(&buf[..completo]);
                let mut consumed = 0u64;
                for piece in text.split_inclusive('\n') {
                    if let Some(s) = stop {
                        if s.load(Ordering::SeqCst) {
                            break;
                        }
                    }
                    let linha = piece.trim_end_matches('\n').trim_end_matches('\r');
                    on_line(linha);
                    consumed += piece.len() as u64;
                }
                *offset += consumed;
            }
        }
    }
}

pub fn profiles_path() -> PathBuf {
    paths::ensure_dirs();
    paths::tron_profiles_path()
}

pub fn profiles_load() -> Vec<(String, Selection)> {
    let mut out: Vec<(String, Selection)> = presets()
        .into_iter()
        .map(|(n, s)| (n.to_string(), s))
        .collect();
    if let Ok(text) = std::fs::read_to_string(profiles_path()) {
        if let Some(extra) = profiles_parse(&text) {
            for (k, v) in extra {
                // Perfis embutidos sao autoritativos: um custom com o mesmo nome e ignorado.
                if out.iter().any(|(n, _)| *n == k) {
                    continue;
                }
                out.push((k, v));
            }
        }
    }
    out
}

/// Salva os perfis customizados.
///
/// Perfis embutidos nao sao sobrescreviveis: se vierem alterados, a funcao
/// devolve erro em vez de descartar a edicao silenciosamente.
pub fn profiles_save(profiles: &[(String, Selection)]) -> Result<(), String> {
    let path = profiles_path();
    profiles_save_to(&path, profiles)
}

/// Salva os perfis customizados no arquivo `path` (escrita atomica).
fn profiles_save_to(path: &Path, profiles: &[(String, Selection)]) -> Result<(), String> {
    let defs = presets();
    for (name, sel) in profiles {
        if let Some((_, def)) = defs.iter().find(|(n, _)| *n == name.as_str()) {
            if sel != def {
                return Err(format!(
                    "perfil embutido \"{name}\" nao pode ser sobrescrito"
                ));
            }
        }
    }
    let builtin: HashSet<String> = defs.into_iter().map(|(n, _)| n.to_string()).collect();
    let custom: BTreeMap<String, Selection> = profiles
        .iter()
        .filter(|(n, _)| !builtin.contains(n))
        .map(|(n, s)| (n.clone(), s.clone()))
        .collect();
    let data = serde_json::to_string_pretty(&ProfilesFile {
        schema: 1,
        profiles: custom,
    })
    .map_err(|e| e.to_string())?;
    let _guard = write_lock().lock().ok();
    write_atomic(path, data.as_bytes())
}

#[derive(serde::Serialize, serde::Deserialize)]
struct ProfilesFile {
    #[serde(default = "profiles_schema")]
    schema: u32,
    #[serde(default)]
    profiles: BTreeMap<String, Selection>,
}

fn profiles_schema() -> u32 {
    1
}

/// Le o formato versionado (`{"schema": 1, "profiles": {...}}`) e o legado
/// (mapa plano nome -> Selection). O discriminador e o campo numerico
/// `schema`: no formato legado o usuario podia dar qualquer nome ao perfil.
fn profiles_parse(text: &str) -> Option<BTreeMap<String, Selection>> {
    let value: serde_json::Value = serde_json::from_str(text).ok()?;
    if value.get("schema").and_then(|s| s.as_u64()).is_some() {
        serde_json::from_value::<ProfilesFile>(value)
            .ok()
            .map(|file| file.profiles)
    } else {
        serde_json::from_value::<BTreeMap<String, Selection>>(value).ok()
    }
}

pub fn profile_command_preview(info: &TronInfo, selected: &Selection) -> String {
    let args = build_args(info, selected);
    if args.is_empty() {
        "tron.bat".into()
    } else {
        format!("tron.bat {}", args.join(" "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Pasta do Tron real para testes de integracao local (opcional).
    /// Defina `PCSENTINEL_REAL_TRON` ou tenha uma instalacao em `%USERPROFILE%\Downloads\tron...`.
    fn real_tron() -> PathBuf {
        if let Ok(p) = std::env::var("PCSENTINEL_REAL_TRON") {
            return PathBuf::from(p);
        }
        let home = std::env::var("USERPROFILE")
            .map(PathBuf::from)
            .unwrap_or_else(|_| std::env::temp_dir());
        for c in [
            home.join("Downloads").join("tron cleaner").join("tron"),
            home.join("Downloads").join("tron"),
            home.join("tron"),
        ] {
            if c.join("tron.bat").exists() {
                return c;
            }
        }
        home.join("__pc_sentinel_tron_ausente__")
    }

    fn write(path: &Path, text: &str) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    fn make_fixture(root: &Path) {
        write(
            &root.join("resources/functions/initialize_environment.bat"),
            "set TRON_VERSION=9.9.9\nset TRON_DATE=2030-01-01\n",
        );
        write(&root.join("tron.bat"), "set SCRIPT_VERSION=2.0.0\n:parse_cmdline_args\nfor %%i in (%*) do (\n  if /i %%i==-a set AUTORUN=yes\n  if /i %%i==-sdb set SKIP_DEBLOAT=yes\n  if /i %%i==-sk set SKIP_KASPERSKY_SCAN=yes\n  if /i %%i==-sd set SKIP_DEFRAG=yes\n)\n:stage_2_de-bloat\nif /i %SKIP_DEBLOAT%==no call x.bat\n:stage_3_disinfect\nif /i %SKIP_KASPERSKY_SCAN%==no call y.bat\n:stage_6_optimize\nif /i %SKIP_DEFRAG%==no call z.bat\n");
        write(&root.join("resources/functions/tron_settings.bat"), ":: AUTORUN        (-a)  = Automatic execution\n:: SKIP_DEBLOAT   (-sdb) = Skip de-bloat section\n:: SKIP_KASPERSKY_SCAN (-sk) = Skip Kaspersky scan\n:: SKIP_DEFRAG    (-sd) = Skip defrag\n:: SKIP_MYSTERY   (-smy) = No such switch in tron.bat\nset LOGPATH=%SystemDrive%\\logs\\tron\nset LOGFILE=tron.log\nset AUTORUN=no\nset SKIP_DEBLOAT=no\nset SKIP_KASPERSKY_SCAN=no\nset SKIP_DEFRAG=no\nset SKIP_MYSTERY=no\n");
        write(
            &root.join("resources/stage_3_disinfect/stage_3_disinfect.bat"),
            "if /i %SKIP_KASPERSKY_SCAN%==no call run_kvrt.bat\n",
        );
        write(
            &root.join("resources/stage_6_optimize/stage_6_optimize.bat"),
            "if /i %SKIP_DEFRAG%==no call defrag.bat\n",
        );
    }

    /// Catalogo completo de switches do Tron 12.x (fonte: `tron.bat` real).
    const FULL_SWITCHES: &[(&str, &str)] = &[
        ("-a", "AUTORUN"),
        ("-np", "NO_PAUSE"),
        ("-sa", "SKIP_ANTIVIRUS_SCANS"),
        ("-sac", "SKIP_ADWCLEANER_SCAN"),
        ("-sap", "SKIP_APP_PATCHES"),
        ("-scs", "SKIP_CUSTOM_SCRIPTS"),
        ("-scc", "SKIP_COOKIE_CLEANUP"),
        ("-sd", "SKIP_DEFRAG"),
        ("-sdb", "SKIP_DEBLOAT"),
        ("-sdc", "SKIP_DISM_CLEANUP"),
        ("-sdu", "SKIP_DEBLOAT_UPDATE"),
        ("-se", "SKIP_EVENT_LOG_CLEAR"),
        ("-sk", "SKIP_KASPERSKY_SCAN"),
        ("-sm", "SKIP_MBAM_INSTALL"),
        ("-sor", "SKIP_ONEDRIVE_REMOVAL"),
        ("-spr", "SKIP_PAGEFILE_RESET"),
        ("-str", "SKIP_TELEMETRY_REMOVAL"),
        ("-swu", "SKIP_WINDOWS_UPDATES"),
        ("-swo", "SKIP_WSUS_OFFLINE"),
    ];

    /// Fixture com o catalogo completo de opcoes do Tron.
    fn make_full_fixture(root: &Path) {
        write(
            &root.join("resources/functions/initialize_environment.bat"),
            "set TRON_VERSION=12.0.8\nset TRON_DATE=2025-01-09\n",
        );
        let mut tron =
            String::from("set SCRIPT_VERSION=3.0.0\n:parse_cmdline_args\nfor %%i in (%*) do (\n");
        for (sw, var) in FULL_SWITCHES {
            tron.push_str(&format!("  if /i %%i=={sw} set {var}=yes\n"));
        }
        tron.push_str(")\n");
        write(&root.join("tron.bat"), &tron);
        let mut settings =
            String::from(":: LOG\nset LOGPATH=%SystemDrive%\\logs\\tron\nset LOGFILE=tron.log\n");
        for (_, var) in FULL_SWITCHES {
            settings.push_str(&format!("set {var}=no\n"));
        }
        write(
            &root.join("resources/functions/tron_settings.bat"),
            &settings,
        );
    }

    fn tmp_root(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("pcs-tron-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        p
    }

    #[test]
    fn parse_real_tron_files() {
        let root = real_tron();
        if !root.join("tron.bat").exists() {
            return;
        }
        let info = parse_tron(&root);
        assert_eq!(info.version, "12.0.8");
        assert_eq!(info.date, "2025-01-09");
        assert!(info.options.len() >= 20, "opcoes: {}", info.options.len());
        let by_var = |v: &str| info.option(v).unwrap_or_else(|| panic!("sem {v}")).clone();
        assert_eq!(by_var("SKIP_DEBLOAT").switch.as_deref(), Some("-sdb"));
        assert_eq!(by_var("SKIP_KASPERSKY_SCAN").switch.as_deref(), Some("-sk"));
        assert!(by_var("SKIP_DEBLOAT").is_skip);
        assert_eq!(by_var("SKIP_DEFRAG").stage, "stage_6_optimize");
        assert_eq!(by_var("SKIP_KASPERSKY_SCAN").stage, "stage_3_disinfect");
        assert_eq!(by_var("SKIP_DEBLOAT").stage, "stage_2_de-bloat");
        assert_eq!(by_var("AUTORUN").switch.as_deref(), Some("-a"));
        assert!(!by_var("AUTORUN").is_skip);
        assert!(info.unmapped.is_empty(), "unmapped: {:?}", info.unmapped);
        let lp = info.log_path.unwrap().to_string_lossy().to_lowercase();
        assert!(lp.ends_with(r"logs\tron\tron.log"), "log path: {lp}");
        let tools3 = info
            .stage_tools
            .get("stage_3_disinfect")
            .cloned()
            .unwrap_or_default()
            .join(" ")
            .to_lowercase();
        assert!(
            tools3.contains("kaspersky")
                || tools3.contains("adwcleaner")
                || tools3.contains("malwarebytes")
        );
        for o in &info.options {
            if o.is_skip {
                assert!(!o.stage.is_empty(), "{} sem stage", o.var);
            }
        }
    }

    #[test]
    fn fixture_basic_parse_and_unknown_unmapped() {
        let root = tmp_root("basic");
        make_fixture(&root);
        let info = parse_tron(&root);
        assert_eq!(info.version, "9.9.9");
        assert_eq!(info.script_version, "2.0.0");
        assert!(info.unmapped.contains(&"SKIP_MYSTERY".to_string()));
        assert!(info.option("SKIP_MYSTERY").is_none());
        let mut sel = Selection::new();
        sel.insert("SKIP_MYSTERY".into(), true);
        let args = build_args(&info, &sel);
        assert!(!args.contains(&"-smy".to_string()));
        assert_eq!(
            info.option("SKIP_DEFRAG").unwrap().stage,
            "stage_6_optimize"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn build_args_skip_selected() {
        let root = tmp_root("args");
        make_fixture(&root);
        let info = parse_tron(&root);
        let mut sel = Selection::new();
        sel.insert("SKIP_DEBLOAT".into(), true);
        sel.insert("SKIP_KASPERSKY_SCAN".into(), false);
        sel.insert("AUTORUN".into(), true);
        let args = build_args(&info, &sel);
        assert!(args.contains(&"-sdb".to_string()));
        assert!(args.contains(&"-a".to_string()));
        assert!(!args.contains(&"-sk".to_string()));
        assert!(!args.contains(&"-sd".to_string()));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn preview_plan_marks_skipped() {
        let root = tmp_root("plan");
        make_fixture(&root);
        let info = parse_tron(&root);
        let mut sel = Selection::new();
        sel.insert("SKIP_DEBLOAT".into(), true);
        let items = preview_plan(&info, &sel);
        let sdb = items.iter().find(|i| i.switch == "-sdb").unwrap();
        let sk = items.iter().find(|i| i.switch == "-sk").unwrap();
        assert!(sdb.skipped);
        assert!(!sk.skipped);
        assert!(sdb.text.to_lowercase().contains("de-bloat"));
        assert!(sdb.reason.contains("PULADO"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn overlay_and_restore_roundtrip() {
        let root = tmp_root("overlay");
        make_fixture(&root);
        let info = parse_tron(&root);
        let settings = info.settings_path.clone().unwrap();
        let original = std::fs::read_to_string(&settings).unwrap();
        let mut ov = BTreeMap::new();
        ov.insert("AUTO_REBOOT_DELAY".to_string(), "30".to_string());
        let backup = apply_settings_overlay(&info, &ov).unwrap();
        assert!(backup.exists());
        assert!(std::fs::read_to_string(&settings)
            .unwrap()
            .contains("AUTO_REBOOT_DELAY=30"));
        assert_eq!(last_backup(&info).unwrap(), backup);
        restore_settings(&backup).unwrap();
        assert_eq!(std::fs::read_to_string(&settings).unwrap(), original);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn deteccao_automatica_desligada_usa_so_o_caminho_manual() {
        let root = tmp_root("auto-off");
        make_fixture(&root);
        let cfg_path = root.join("cfg.json");
        let mut cfg = crate::core::config::Config::new(None, Some(cfg_path));
        cfg.set("tron_path", serde_json::json!(root.to_string_lossy()));
        // Automatico LIGADO: encontra pelo caminho configurado.
        cfg.set("tron_auto_detect", serde_json::json!(true));
        assert!(discover(Some(&cfg)).is_some());
        // Automatico DESLIGADO e caminho manual invalido: nao encontra nada
        // (a deteccao automatica nao "vaza" o caminho).
        cfg.set("tron_path", serde_json::json!("C:\\nao\\existe\\tron"));
        cfg.set("tron_auto_detect", serde_json::json!(false));
        assert!(discover(Some(&cfg)).is_none());
        // Com o caminho manual correto, funciona mesmo com o automatico off.
        cfg.set("tron_path", serde_json::json!(root.to_string_lossy()));
        assert!(discover(Some(&cfg)).is_some());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn deteccao_automatica_desligada_sem_caminho_nao_busca_nada() {
        // Sem caminho manual e com o automatico DESLIGADO: nada e detectado
        // (a busca automatica nao "vaza" o caminho).
        let root = tmp_root("auto-off-sem-caminho");
        make_fixture(&root);
        let mut cfg = crate::core::config::Config::new(None, Some(root.join("cfg.json")));
        cfg.set("tron_path", serde_json::Value::Null);
        cfg.set("tron_auto_detect", serde_json::json!(false));
        assert!(
            discover(Some(&cfg)).is_none(),
            "com a deteccao automatica desligada e sem caminho manual, nada deve ser detectado"
        );
        // Ligando a deteccao automatica, a busca volta a funcionar (o resultado
        // depende da maquina; o que nao pode acontecer e devolver o caminho
        // manual invalido).
        cfg.set("tron_auto_detect", serde_json::json!(true));
        if let Some(f) = discover(Some(&cfg)) {
            assert_ne!(
                f.root.to_string_lossy().replace('/', "\\"),
                root.to_string_lossy().replace('/', "\\"),
                "nao devolveu o caminho manual invalido"
            );
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn rotulos_pt_br_dos_estagios() {
        assert_eq!(stage_label("stage_0_prep"), Some("Preparação"));
        assert_eq!(
            stage_label("stage_1_tempclean"),
            Some("Limpeza de temporários")
        );
        assert_eq!(stage_label("stage_2_de-bloat"), Some("Debloat"));
        assert_eq!(stage_label("stage_3_disinfect"), Some("Desinfecção"));
        assert_eq!(stage_label("stage_4_repair"), Some("Reparo"));
        assert_eq!(stage_label("stage_5_patch"), Some("Patches"));
        assert_eq!(stage_label("stage_6_optimize"), Some("Otimização"));
        assert_eq!(stage_label("stage_7_wrap-up"), Some("Finalização"));
        assert_eq!(
            stage_label("stage_9_manual_tools"),
            Some("Ferramentas manuais")
        );
        // Estagio desconhecido: sem invencao.
        assert_eq!(stage_label("stage_42_futuro"), None);
        assert_eq!(stage_label("nao_e_stage"), None);
        // Todo rotulo devolvido e pt-BR (sem "_" nem minusculas de log).
        for s in [
            "stage_0_prep",
            "stage_1_tempclean",
            "stage_2_de-bloat",
            "stage_3_disinfect",
            "stage_4_repair",
            "stage_5_patch",
            "stage_6_optimize",
            "stage_7_wrap-up",
            "stage_9_manual_tools",
        ] {
            let lbl = stage_label(s).unwrap();
            assert!(!lbl.contains('_'), "{lbl} ainda parece nome cru de log");
        }
    }

    #[test]
    fn discover_config_path_and_none() {
        let root = tmp_root("discover");
        make_fixture(&root);
        let mut cfg = crate::core::config::Config::new(None, Some(root.join("cfg.json")));
        cfg.set("tron_path", serde_json::json!(root.to_string_lossy()));
        let found = discover(Some(&cfg)).unwrap();
        // A raiz guardada nunca vem com o prefixo verbatim (`\\?\`) do canonicalize.
        assert_eq!(
            found.root,
            strip_verbatim_prefix(&root.canonicalize().unwrap())
        );
        assert!(!found.root.to_string_lossy().starts_with(r"\\?\"));

        let empty = tmp_root("empty");
        std::fs::create_dir_all(&empty).unwrap();
        let mut cfg2 = crate::core::config::Config::new(None, Some(empty.join("cfg.json")));
        cfg2.set("tron_path", serde_json::json!(empty.to_string_lossy()));
        // Com a deteccao automatica DESLIGADA, um caminho sem `tron.bat` nao
        // encontra nada (so o caminho manual vale).
        cfg2.set("tron_auto_detect", serde_json::json!(false));
        assert!(discover(Some(&cfg2)).is_none());
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&empty);
    }

    #[test]
    fn presets_have_required_keys() {
        let names: Vec<String> = presets().into_iter().map(|(n, _)| n.to_string()).collect();
        for n in ["padrão", "só_antivirus", "só_limpeza"] {
            assert!(names.contains(&n.to_string()), "falta preset {n}");
        }
        let p = preset("padrão");
        assert!(p.get("AUTORUN").copied().unwrap_or(false));
        assert!(!p.get("SKIP_DEBLOAT").copied().unwrap_or(false));
        let av = preset("só_antivirus");
        assert!(av.get("SKIP_DEBLOAT").copied().unwrap_or(false));
        assert!(!av.get("SKIP_ANTIVIRUS_SCANS").copied().unwrap_or(false));
        let lim = preset("só_limpeza");
        assert!(lim.get("SKIP_ANTIVIRUS_SCANS").copied().unwrap_or(false));
        // "so_limpeza" tambem pula debloat: o preset antigo deixava o debloat
        // ligado, que era justamente o bug apontado na revisao.
        assert!(lim.get("SKIP_DEBLOAT").copied().unwrap_or(false));
    }

    #[test]
    fn preset_so_antivirus_pula_tudo_menos_antivirus() {
        let av = preset("só_antivirus");
        // Custom scripts, limpeza de log de eventos e cookies nao podem rodar.
        for k in [
            "SKIP_CUSTOM_SCRIPTS",
            "SKIP_EVENT_LOG_CLEAR",
            "SKIP_COOKIE_CLEANUP",
        ] {
            assert!(
                av.get(k).copied().unwrap_or(false),
                "{k} deveria ser pulado"
            );
        }
        // Debloat, otimizacoes, rede e Windows Update tambem ficam de fora.
        for k in [
            "SKIP_DEBLOAT",
            "SKIP_DEBLOAT_UPDATE",
            "SKIP_APP_PATCHES",
            "SKIP_TELEMETRY_REMOVAL",
            "SKIP_DISM_CLEANUP",
            "SKIP_DEFRAG",
            "SKIP_ONEDRIVE_REMOVAL",
            "SKIP_WINDOWS_UPDATES",
            "SKIP_WSUS_OFFLINE",
            "SKIP_PAGEFILE_RESET",
        ] {
            assert!(
                av.get(k).copied().unwrap_or(false),
                "{k} deveria ser pulado"
            );
        }
        // Os scans de antivirus continuam ligados.
        for k in [
            "SKIP_ANTIVIRUS_SCANS",
            "SKIP_ADWCLEANER_SCAN",
            "SKIP_KASPERSKY_SCAN",
            "SKIP_MBAM_INSTALL",
        ] {
            assert!(
                !av.get(k).copied().unwrap_or(false),
                "{k} nao deveria ser pulado"
            );
        }
    }

    #[test]
    fn preset_so_limpeza_pula_antivirus_e_etapas_destrutivas() {
        let lim = preset("só_limpeza");
        for k in [
            "SKIP_ANTIVIRUS_SCANS",
            "SKIP_ADWCLEANER_SCAN",
            "SKIP_KASPERSKY_SCAN",
            "SKIP_MBAM_INSTALL",
        ] {
            assert!(
                lim.get(k).copied().unwrap_or(false),
                "{k} deveria ser pulado"
            );
        }
        for k in [
            "SKIP_DEBLOAT",
            "SKIP_DEBLOAT_UPDATE",
            "SKIP_TELEMETRY_REMOVAL",
            "SKIP_ONEDRIVE_REMOVAL",
            "SKIP_WINDOWS_UPDATES",
            "SKIP_WSUS_OFFLINE",
            "SKIP_DISM_CLEANUP",
            "SKIP_CUSTOM_SCRIPTS",
            "SKIP_EVENT_LOG_CLEAR",
            "SKIP_APP_PATCHES",
            "SKIP_DEFRAG",
            "SKIP_PAGEFILE_RESET",
        ] {
            assert!(
                lim.get(k).copied().unwrap_or(false),
                "{k} deveria ser pulado"
            );
        }
    }

    #[test]
    fn preset_keys_exist_in_catalogue() {
        let root = tmp_root("catalogo");
        make_full_fixture(&root);
        let info = parse_tron(&root);
        for (name, sel) in presets() {
            for var in sel.keys() {
                assert!(
                    info.option(var).is_some(),
                    "preset {name}: chave {var} nao existe no catalogo"
                );
            }
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn preset_keys_exist_in_real_tron_catalogue() {
        let root = real_tron();
        if !root.join("tron.bat").exists() {
            return;
        }
        let info = parse_tron(&root);
        for (name, sel) in presets() {
            for var in sel.keys() {
                assert!(
                    info.option(var).is_some(),
                    "preset {name}: chave {var} nao existe no catalogo real"
                );
            }
        }
    }

    #[test]
    fn strip_verbatim_prefix_remove_prefixo_windows() {
        assert_eq!(
            strip_verbatim_prefix(Path::new(r"\\?\C:\tron")),
            PathBuf::from(r"C:\tron")
        );
        assert_eq!(
            strip_verbatim_prefix(Path::new(r"\\?\UNC\srv\share")),
            PathBuf::from(r"\\srv\share")
        );
        assert_eq!(
            strip_verbatim_prefix(Path::new(r"C:\tron")),
            PathBuf::from(r"C:\tron")
        );
    }

    #[test]
    fn switches_invalidos_sao_recusados() {
        for ok in ["-a", "-sdb", "-np"] {
            assert!(is_safe_switch(ok), "{ok} deveria ser aceito");
        }
        for ruim in [
            "", "tron.bat", "-a&calc", "-a b", "a", "-", "-a|c", "-a%PATH%", r"-\",
        ] {
            assert!(!is_safe_switch(ruim), "{ruim:?} deveria ser recusado");
        }
    }

    #[test]
    fn overlay_rejeita_overrides_maliciosos() {
        let root = tmp_root("overlay-seg");
        make_fixture(&root);
        let info = parse_tron(&root);
        let settings = info.settings_path.clone().unwrap();
        let before = std::fs::read_to_string(&settings).unwrap();

        // Variavel com metacaractere do cmd.
        let mut ov = BTreeMap::new();
        ov.insert("SKIP_DEBLOAT & calc".to_string(), "no".to_string());
        assert!(
            apply_settings_overlay(&info, &ov).is_err(),
            "variavel maliciosa deveria ser recusada"
        );

        // Variavel invalida (sem maiuscula inicial).
        let mut ov = BTreeMap::new();
        ov.insert("skip debloat".to_string(), "no".to_string());
        assert!(
            apply_settings_overlay(&info, &ov).is_err(),
            "variavel invalida deveria ser recusada"
        );

        // Valor com metacaractere do cmd.
        for ruim in [
            "no & calc.exe",
            "no | calc.exe",
            "no > out.txt",
            "no ^ calc",
            "%PATH%",
            "no!x",
            "a\"b",
            "a=b",
        ] {
            let mut ov = BTreeMap::new();
            ov.insert("SKIP_DEBLOAT".to_string(), ruim.to_string());
            assert!(
                apply_settings_overlay(&info, &ov).is_err(),
                "valor {ruim:?} deveria ser recusado"
            );
        }

        // Valor com quebra de linha (injeta outro comando no .bat).
        let mut ov = BTreeMap::new();
        ov.insert("SKIP_DEBLOAT".to_string(), "no\r\ncalc.exe".to_string());
        assert!(
            apply_settings_overlay(&info, &ov).is_err(),
            "valor com quebra de linha deveria ser recusado"
        );

        // Nada foi alterado no arquivo original.
        assert_eq!(std::fs::read_to_string(&settings).unwrap(), before);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn overlay_gera_backups_unicos_no_mesmo_segundo() {
        let root = tmp_root("overlay-bak");
        make_fixture(&root);
        let info = parse_tron(&root);
        let mut ov = BTreeMap::new();
        ov.insert("SKIP_DEBLOAT".to_string(), "yes".to_string());
        let b1 = apply_settings_overlay(&info, &ov).unwrap();
        let b2 = apply_settings_overlay(&info, &ov).unwrap();
        assert_ne!(
            b1, b2,
            "dois backups no mesmo segundo precisam ser arquivos distintos"
        );
        assert!(b1.exists() && b2.exists());
        let parent = b1.parent().unwrap().to_path_buf();
        let backups = std::fs::read_dir(&parent)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().contains(".bak-"))
            .count();
        assert!(backups >= 2, "backups encontrados: {backups}");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn overlay_atualiza_todas_as_ocorrencias_duplicadas() {
        let root = tmp_root("overlay-dup");
        make_fixture(&root);
        let settings = root.join("resources/functions/tron_settings.bat");
        let mut text = std::fs::read_to_string(&settings).unwrap();
        text.push_str("set SKIP_DEBLOAT=yes\n");
        std::fs::write(&settings, &text).unwrap();
        let info = parse_tron(&root);
        let mut ov = BTreeMap::new();
        ov.insert("SKIP_DEBLOAT".to_string(), "no".to_string());
        apply_settings_overlay(&info, &ov).unwrap();
        let out = std::fs::read_to_string(&settings).unwrap();
        let ocorrencias = out
            .lines()
            .filter(|l| l.trim().eq_ignore_ascii_case("set SKIP_DEBLOAT=no"))
            .count();
        assert_eq!(ocorrencias, 2, "conteudo:\n{out}");
        assert!(
            !out.contains("SKIP_DEBLOAT=yes"),
            "ocorrencia antiga ficou valendo:\n{out}"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn overlay_preserva_fim_de_linha_crlf() {
        let root = tmp_root("overlay-eol");
        make_fixture(&root);
        let settings = root.join("resources/functions/tron_settings.bat");
        let original = std::fs::read_to_string(&settings)
            .unwrap()
            .replace('\n', "\r\n");
        std::fs::write(&settings, &original).unwrap();
        let info = parse_tron(&root);
        let mut ov = BTreeMap::new();
        ov.insert("SKIP_DEBLOAT".to_string(), "yes".to_string());
        apply_settings_overlay(&info, &ov).unwrap();
        let out = std::fs::read_to_string(&settings).unwrap();
        assert!(out.contains("set SKIP_DEBLOAT=yes"));
        for (i, l) in out.split_inclusive('\n').enumerate() {
            assert!(l.ends_with("\r\n"), "linha {i} nao terminou em CRLF: {l:?}");
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn overlay_escreve_yes_no_como_o_tron_espera() {
        let root = tmp_root("overlay-yesno");
        make_fixture(&root);
        let info = parse_tron(&root);
        let mut ov = BTreeMap::new();
        ov.insert("SKIP_DEBLOAT".to_string(), "yes".to_string());
        ov.insert("SKIP_DEFRAG".to_string(), "no".to_string());
        apply_settings_overlay(&info, &ov).unwrap();
        let out = std::fs::read_to_string(info.settings_path.clone().unwrap()).unwrap();
        assert!(out.contains("set SKIP_DEBLOAT=yes"), "conteudo:\n{out}");
        assert!(out.contains("set SKIP_DEFRAG=no"), "conteudo:\n{out}");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn tail_log_le_linhas_novas_uma_vez_so() {
        let root = tmp_root("tail");
        std::fs::create_dir_all(&root).unwrap();
        let log = root.join("tron.log");
        std::fs::write(&log, "linha 1\nlinha 2\n").unwrap();

        let mut offset = 0u64;
        let mut linhas = Vec::new();
        tail_log(&log, &mut offset, None, |l| linhas.push(l.to_string()));
        assert_eq!(linhas, vec!["linha 1", "linha 2"]);

        // Sem novidade: nao repete nada.
        let mut linhas2 = Vec::new();
        tail_log(&log, &mut offset, None, |l| linhas2.push(l.to_string()));
        assert!(linhas2.is_empty(), "repitiu linhas: {linhas2:?}");

        // Linha parcial: nao entrega e nao avanca o offset.
        std::fs::write(&log, "linha 1\nlinha 2\nparci").unwrap();
        let mut linhas3 = Vec::new();
        tail_log(&log, &mut offset, None, |l| linhas3.push(l.to_string()));
        assert!(linhas3.is_empty(), "entregou linha parcial: {linhas3:?}");

        // Linha completada: entra uma vez so.
        let mut f = std::fs::OpenOptions::new().append(true).open(&log).unwrap();
        f.write_all(b"al\n").unwrap();
        drop(f);
        let mut linhas4 = Vec::new();
        tail_log(&log, &mut offset, None, |l| linhas4.push(l.to_string()));
        assert_eq!(linhas4, vec!["parcial"]);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn tail_log_respeita_flag_stop() {
        let root = tmp_root("tail-stop");
        std::fs::create_dir_all(&root).unwrap();
        let log = root.join("tron.log");
        std::fs::write(&log, "linha 1\nlinha 2\n").unwrap();
        let stop = AtomicBool::new(true);
        let mut offset = 0u64;
        let mut linhas = Vec::new();
        tail_log(&log, &mut offset, Some(&stop), |l| {
            linhas.push(l.to_string())
        });
        assert!(linhas.is_empty(), "stop ligado nao deveria ler nada");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn profiles_save_recusa_sobrescrever_perfil_embutido() {
        let mut alterado = preset("padrão");
        alterado.insert("SKIP_DEBLOAT".into(), true);
        let perfis = vec![("padrão".to_string(), alterado)];
        let path = tmp_root("profiles-reject").join("tron_profiles.json");
        let err = profiles_save_to(&path, &perfis).unwrap_err();
        assert!(err.contains("embutido"), "erro inesperado: {err}");

        // Salvar um custom com o nome de um embutido tambem e recusado.
        let mut igual = preset("padrão");
        igual.insert("SKIP_DEBLOAT".into(), true);
        let perfis = vec![
            ("padrão".to_string(), igual),
            ("meu".to_string(), Selection::new()),
        ];
        assert!(profiles_save_to(&path, &perfis).is_err());
    }

    #[test]
    fn profiles_parse_aceita_formato_legado_e_versionado() {
        let legado = r#"{"meu":{"SKIP_DEBLOAT":true},"profiles":{"SKIP_DEBLOAT":false},"schema":{"SKIP_DEBLOAT":true}}"#;
        let perfis = profiles_parse(legado).expect("formato legado deve ser lido");
        assert!(perfis.contains_key("meu"));
        assert!(perfis.contains_key("profiles"));
        assert!(perfis.contains_key("schema"));
        assert_eq!(perfis["meu"].get("SKIP_DEBLOAT"), Some(&true));

        let versionado = serde_json::to_string(&ProfilesFile {
            schema: 1,
            profiles: perfis.clone(),
        })
        .unwrap();
        let relido = profiles_parse(&versionado).expect("formato versionado deve ser lido");
        assert_eq!(relido, perfis);
    }

    #[test]
    fn profiles_save_grava_custom_e_ignora_embutidos() {
        let root = tmp_root("profiles");
        std::fs::create_dir_all(&root).unwrap();
        let arquivo = root.join("tron_profiles.json");
        let mut custom = Selection::new();
        custom.insert("SKIP_DEBLOAT".into(), true);
        let perfis = vec![
            ("padrão".to_string(), preset("padrão")),
            ("meu".to_string(), custom),
        ];
        profiles_save_to(&arquivo, &perfis).unwrap();
        let salvo: ProfilesFile =
            serde_json::from_str(&std::fs::read_to_string(&arquivo).unwrap()).unwrap();
        assert_eq!(salvo.schema, 1);
        assert!(salvo.profiles.contains_key("meu"));
        assert!(
            !salvo.profiles.contains_key("padrão"),
            "perfil embutido nao pode ser gravado"
        );
        // Nenhum arquivo temporario sobrou.
        let sobras: Vec<PathBuf> = std::fs::read_dir(&root)
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .collect();
        assert_eq!(sobras.len(), 1, "sobrou arquivo temporario: {sobras:?}");
        let _ = std::fs::remove_dir_all(&root);
    }

    // ------------------ Dicionario pt-BR das opcoes ------------------

    /// Todas as flags gerais do Tron (v12/v13) tem de estar no dicionario.
    const GENERAL_FLAGS: &[&str] = &[
        "AUTORUN",
        "AUTORUN_IN_SAFE_MODE",
        "DRY_RUN",
        "DEV_MODE",
        "EULA_ACCEPTED",
        "EMAIL_REPORT",
        "PRESERVE_METRO_APPS",
        "NO_PAUSE",
        "AUTO_SHUTDOWN",
        "PRESERVE_POWER_SCHEME",
        "PRESERVE_MALWAREBYTES",
        "AUTO_REBOOT_DELAY",
        "UNICORN_POWER_MODE",
        "UPLOAD_DEBUG_LOGS",
        "VERBOSE",
        "SELF_DESTRUCT",
    ];

    #[test]
    fn dicionario_cobre_todas_as_opcoes_conhecidas() {
        // 1) O catalogo do fixture (v12).
        for (_, var) in FULL_SWITCHES {
            assert!(
                var_help(var).is_some(),
                "variavel do catalogo sem entrada no dicionario: {var}"
            );
        }
        // 2) As flags gerais (v12/v13).
        for var in GENERAL_FLAGS {
            assert!(var_help(var).is_some(), "flag geral sem dicionario: {var}");
        }
        // 3) Todos os SKIP_* do catalogo real do settings.
        for v in VAR_HELP.iter().filter(|h| h.var.starts_with("SKIP_")) {
            assert!(
                v.title.len() > 3 && !v.title.is_empty(),
                "titulo vazio: {}",
                v.var
            );
        }
    }

    #[test]
    fn dicionario_normaliza_typos_e_grafias_historicas() {
        // Typo do settings v12: SKIP_KASKPERSKY_SCAN.
        assert_eq!(normalize_var("SKIP_KASKPERSKY_SCAN"), "SKIP_KASPERSKY_SCAN");
        assert!(var_help("SKIP_KASKPERSKY_SCAN").is_some());
        assert!(var_help("skip_kaskpersky_scan").is_some());
        // Maiusculas/espacos.
        assert_eq!(normalize_var("  skip_debloat "), "SKIP_DEBLOAT");
        // Renomes historicos aceitos.
        for alias in [
            "SKIP_MBAM",
            "SKIP_ADWCLEANER",
            "SKIP_WU",
            "SKIP_ONEDRIVE",
            "UNICORN",
            "DRYRUN",
            "AUTORUN_SAFE_MODE",
        ] {
            assert!(var_help(alias).is_some(), "alias sem dicionario: {alias}");
        }
        // Variavel desconhecida continua desconhecida (sem inventar).
        assert!(var_help("SKIP_INVENTADA_DO_FUTURO").is_none());
    }

    #[test]
    fn titulo_nunca_cai_em_ingles_cru() {
        for h in VAR_HELP {
            let t = option_title(h.var);
            assert_eq!(t, h.title);
            // Nenhum titulo pode ser igual a variavel crua em ingles.
            assert_ne!(t, h.var);
            for proibido in [
                "Dry Run",
                "Eula",
                "Unicorn",
                "Self Destruct",
                "Verbose",
                "Autorun",
                "No Pause",
                "Email Report",
                "Dev Mode",
                "Auto Shutdown",
            ] {
                assert!(
                    !t.contains(proibido),
                    "titulo com ingles cru em {}: {t}",
                    h.var
                );
            }
        }
        // Opcao desconhecida: rotulo explicito, nunca a variavel em ingles.
        let t = option_title("SKIP_FUTURO_QUALQUER");
        assert!(t.contains("não traduzida"), "titulo: {t}");
        assert!(!t.contains("FUTURO_QUALQUER"), "titulo: {t}");
    }

    #[test]
    fn tooltip_tem_explicacao_variavel_efeito_padrao_e_original_no_fim() {
        let opt = TronOption {
            var: "SKIP_DEBLOAT".into(),
            switch: Some("-sdb".into()),
            default: "no".into(),
            desc: "Skip de-bloat section (OEM bloat removal). Implies -m".into(),
            stage: "stage_2_de-bloat".into(),
            kind: "skip".into(),
            is_skip: true,
        };
        let tip = option_tooltip(&opt);
        assert!(tip.contains("Pula a remoção"), "tooltip: {tip}");
        assert!(tip.contains("Variável: SKIP_DEBLOAT"), "tooltip: {tip}");
        assert!(tip.contains("switch: -sdb"), "tooltip: {tip}");
        assert!(tip.contains("Ligado:"), "tooltip: {tip}");
        assert!(tip.contains("Desligado:"), "tooltip: {tip}");
        assert!(tip.contains("Padrão do Tron: desligado"), "tooltip: {tip}");
        // O texto original vem por ultimo e rotulado.
        let pos_en = tip.find("Original (EN):").expect("sem original");
        let pos_pto = tip.find("Pula a remoção").expect("sem pt-BR");
        assert!(pos_en > pos_pto, "original antes do texto pt-BR: {tip}");
        assert!(tip.ends_with("Implies -m"), "tooltip: {tip}");
    }

    #[test]
    fn tooltip_de_opcao_desconhecida_nao_inventa_comportamento() {
        let opt = TronOption {
            var: "SKIP_FUTURO".into(),
            switch: Some("-sfut".into()),
            default: "no".into(),
            desc: "Some brand new switch".into(),
            stage: "stage_3_x".into(),
            kind: "skip".into(),
            is_skip: true,
        };
        let tip = option_tooltip(&opt);
        assert!(tip.contains("não traduzida"), "tooltip: {tip}");
        assert!(tip.contains("Variável: SKIP_FUTURO"), "tooltip: {tip}");
        assert!(tip.ends_with("Some brand new switch"), "tooltip: {tip}");
    }

    #[test]
    fn badge_do_reinicio_automatico_nao_fica_solto() {
        assert_eq!(default_badge("AUTO_REBOOT_DELAY", "0"), "padrão: desligado");
        assert_eq!(
            default_badge("AUTO_REBOOT_DELAY", "no"),
            "padrão: desligado"
        );
        assert_eq!(default_badge("AUTO_REBOOT_DELAY", "15"), "padrão: 15 s");
        assert_eq!(default_badge("SKIP_DEBLOAT", "no"), "padrão: desligado");
        assert_eq!(default_badge("SKIP_DEBLOAT", "yes"), "padrão: ligado");
    }

    #[test]
    fn simulacao_acrescenta_o_switch_d_sem_duplicar() {
        let args = vec!["-a".to_string(), "-np".to_string()];
        let dry = with_dry_run(&args);
        assert!(dry.contains(&"-d".to_string()));
        assert_eq!(dry.iter().filter(|a| *a == "-d").count(), 1);
        let dry2 = with_dry_run(&dry);
        assert_eq!(dry2.iter().filter(|a| *a == "-d").count(), 1);
    }

    #[test]
    fn aviso_de_reinicio_detecta_r_o_e_asm() {
        assert!(requests_reboot(&["-r".to_string()]));
        assert!(requests_reboot(&["-o".to_string()]));
        assert!(requests_reboot(&["-asm".to_string()]));
        assert!(!requests_reboot(&["-a".to_string(), "-np".to_string()]));
        assert!(!requests_reboot(&[]));
    }

    // ------------------ Resumo da ultima execucao ------------------

    const LOG_FIXTURE: &str = r#"2026-12-18 21:00:00 [INFO] TronScript starting
TRON_VERSION=12.0.8
:stage_1_prepare
[INFO] stage_1_prepare done
:stage_2_de-bloat
[ERROR] Could not remove app Foo
[INFO] stage_2_de-bloat done
:stage_3_disinfect
CRITICAL: KVRT failed to start
[INFO] stage_3_disinfect done
Elapsed time: 00:12:34
Rebooting the computer in 15 seconds
"#;

    #[test]
    fn resumo_da_ultima_execucao_extrai_tudo() {
        let s = parse_last_run_summary(LOG_FIXTURE);
        assert_eq!(s.version, "12.0.8");
        assert!(
            s.stages.iter().any(|x| x.contains("stage_2_de-bloat")),
            "{:?}",
            s.stages
        );
        assert!(
            s.stages.iter().any(|x| x.contains("stage_3_disinfect")),
            "{:?}",
            s.stages
        );
        assert_eq!(s.error_count, 1, "erros: {:?}", s.errors);
        assert_eq!(s.critical_count, 1);
        assert_eq!(s.duration_secs, Some(754.0));
        assert!(
            s.reboot_signals.iter().any(|x| x.contains("reinício")),
            "{:?}",
            s.reboot_signals
        );
        assert!(!s.is_empty());
    }

    #[test]
    fn resumo_tolera_log_vazio_ou_parcial() {
        let s = parse_last_run_summary("");
        assert!(s.is_empty());
        assert_eq!(s.lines, 0);
        let s2 = parse_last_run_summary("lixo sem nada\nmais lixo");
        assert!(s2.version.is_empty());
        assert!(s2.duration_secs.is_none());
        assert_eq!(s2.lines, 2);
    }

    /// Fixture sintetica do TronScript **v13**: estagios novos, `BleachBit` no
    /// lugar do CCleaner e opcoes que o app ainda nao conhece.
    fn make_v13_fixture(root: &Path) {
        write(
            &root.join("resources/functions/initialize_environment.bat"),
            "set TRON_VERSION=13.0.0\nset TRON_DATE=2026-10-30\n",
        );
        let mut tron =
            String::from("set SCRIPT_VERSION=4.0.0\n:parse_cmdline_args\nfor %%i in (%*) do (\n");
        for (sw, var) in [
            ("-a", "AUTORUN"),
            ("-d", "DRY_RUN"),
            ("-dev", "DEV_MODE"),
            ("-er", "EMAIL_REPORT"),
            ("-upm", "UNICORN_POWER_MODE"),
            ("-udl", "UPLOAD_DEBUG_LOGS"),
            ("-v", "VERBOSE"),
            ("-x", "SELF_DESTRUCT"),
            ("-sdb", "SKIP_DEBLOAT"),
            ("-sac", "SKIP_ADWCLEANER_SCAN"),
            ("-sk", "SKIP_KASPERSKY_SCAN"),
            ("-sm", "SKIP_MBAM_INSTALL"),
            ("-sap", "SKIP_APP_PATCHES"),
            ("-scc", "SKIP_COOKIE_CLEANUP"),
            ("-scs", "SKIP_CUSTOM_SCRIPTS"),
            ("-sd", "SKIP_DEFRAG"),
            ("-sdc", "SKIP_DISM_CLEANUP"),
            ("-se", "SKIP_EVENT_LOG_CLEAR"),
            ("-sor", "SKIP_ONEDRIVE_REMOVAL"),
            ("-spr", "SKIP_PAGEFILE_RESET"),
            ("-str", "SKIP_TELEMETRY_REMOVAL"),
            ("-swu", "SKIP_WINDOWS_UPDATES"),
            ("-swo", "SKIP_WSUS_OFFLINE"),
            ("-sfuturo", "SKIP_OPCAO_DO_FUTURO"),
        ] {
            tron.push_str(&format!("  if /i %%i=={sw} set {var}=yes\n"));
        }
        tron.push_str(")\n");
        // Estagios do v13 (nomes diferentes dos do v12) com as chaves SKIP.
        tron.push_str(":stage_1_prepare\n");
        tron.push_str(":stage_2_de-bloat\nif /i %SKIP_DEBLOAT%==no call deblob.bat\n");
        tron.push_str(":stage_4_smart_check\n");
        tron.push_str(
            ":stage_5_cleanup\nif /i %SKIP_COOKIE_CLEANUP%==no call bleachbit.exe --clean\n",
        );
        tron.push_str(":stage_7_bloat_removal\n");
        tron.push_str(":stage_9_custom_scripts\nif /i %SKIP_CUSTOM_SCRIPTS%==no call custom.bat\n");
        write(&root.join("tron.bat"), &tron);
        let settings = ":: LOG\nset LOGPATH=%SystemDrive%\\logs\\tron\nset LOGFILE=tron.log\n\
                        :: AUTORUN (-a) = Automatic execution\n\
                        :: SKIP_DEBLOAT (-sdb) = Skip de-bloat section\n\
                        :: SKIP_OPCAO_DO_FUTURO (-sfuturo) = Brand new switch nobody knows\n\
                        set AUTORUN=no\nset DRY_RUN=no\nset DEV_MODE=no\n\
                        set SKIP_DEBLOAT=no\nset SKIP_OPCAO_DO_FUTURO=no\n";
        write(
            &root.join("resources/functions/tron_settings.bat"),
            settings,
        );
        // Etapa v13 com BleachBit (sem CCleaner).
        write(
            &root.join("resources/stage_5_cleanup/stage_5_cleanup.bat"),
            "call bleachbit.exe --clean\n",
        );
        write(
            &root.join("resources/stage_4_smart_check/stage_4_smart_check.bat"),
            "echo SMART check\n",
        );
    }

    #[test]
    fn fixture_v13_e_analisada_sem_quebrar() {
        let root = tmp_root("v13");
        make_v13_fixture(&root);
        let info = parse_tron(&root);
        assert_eq!(info.version, "13.0.0");
        assert_eq!(info.date, "2026-10-30");
        // As opcoes conhecidas continuam mapeadas.
        assert!(info.option("DRY_RUN").is_some(), "DRY_RUN sumiu");
        assert_eq!(
            info.option("DRY_RUN").unwrap().switch.as_deref(),
            Some("-d")
        );
        assert!(info.option("SKIP_DEBLOAT").is_some());
        // A opcao nova (futura) aparece no catalogo, mas sem dicionario.
        let nova = info.option("SKIP_OPCAO_DO_FUTURO");
        assert!(nova.is_some(), "a opcao nova deveria aparecer no catalogo");
        let nova = nova.unwrap();
        assert!(
            var_help(&nova.var).is_none(),
            "ainda nao ha dicionario para ela"
        );
        // ... e o app a trata sem inventar comportamento.
        assert_eq!(option_title(&nova.var), "Opção do Tron (não traduzida)");
        let tip = option_tooltip(&nova);
        assert!(tip.contains("não traduzida"), "tooltip: {tip}");
        assert!(
            tip.ends_with("Brand new switch nobody knows"),
            "tooltip: {tip}"
        );
        // Estagio novo do v13 e reconhecido (atribuicao por `stage_*`).
        assert_eq!(
            info.option("SKIP_DEBLOAT").unwrap().stage,
            "stage_2_de-bloat",
            "o estagio do v13 deveria ser atribuido"
        );
        assert_eq!(
            info.option("SKIP_COOKIE_CLEANUP").unwrap().stage,
            "stage_5_cleanup"
        );
        // BleachBit entra nas ferramentas do estagio (v13 trocou o CCleaner).
        let tools = info
            .stage_tools
            .get("stage_5_cleanup")
            .cloned()
            .unwrap_or_default()
            .join(" ");
        assert!(tools.contains("BleachBit"), "ferramentas: {tools}");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn resumo_aceita_duracao_em_minutos_e_segundos() {
        assert_eq!(parse_duration_secs("00:01:00"), Some(60.0));
        assert_eq!(parse_duration_secs("02:30"), Some(150.0));
        assert_eq!(parse_duration_secs("12m 34s"), Some(754.0));
        assert_eq!(parse_duration_secs("754"), Some(754.0));
        assert_eq!(parse_duration_secs(""), None);
    }

    // ------------------ Pre-voo ------------------

    #[test]
    fn pre_voo_parse_do_json_do_powershell() {
        let v = serde_json::json!({
            "disk": {"drive": "C:", "total": 500_000_000_000u64, "free": 40_000_000_000u64},
            "battery": {"present": true, "charging": false, "percent": 62},
            "restore": {"available": true, "last": "2026-12-18 10:00:00", "error": ""},
            "tron_running": false,
            "tron_running_detail": ""
        });
        let p = parse_preflight(&v);
        assert_eq!(p.disk.drive, "C:");
        assert_eq!(p.disk.free_bytes, 40_000_000_000);
        assert!(p.battery.present && !p.battery.charging);
        assert_eq!(p.battery.percent, Some(62));
        assert!(p.restore.available);
        assert!(p.hard_block().is_none());
        // Bateria fora da tomada = aviso, nao bloqueio.
        assert_eq!(p.soft_warnings().len(), 1);
    }

    #[test]
    fn pre_voo_bloqueia_com_pouco_espaco_ou_tron_rodando() {
        let pouco = parse_preflight(&serde_json::json!({
            "disk": {"drive": "C:", "total": 500_000_000_000u64, "free": 2_000_000_000u64},
            "battery": {"present": false},
            "restore": {"available": true}
        }));
        let b = pouco.hard_block().expect("pouco espaco deveria bloquear");
        assert!(b.contains("Espaço livre"), "bloqueio: {b}");

        let rodando = parse_preflight(&serde_json::json!({
            "disk": {"drive": "C:", "total": 500_000_000_000u64, "free": 400_000_000_000u64},
            "tron_running": true,
            "tron_running_detail": "PID 1234"
        }));
        let b2 = rodando.hard_block().expect("tron rodando deveria bloquear");
        assert!(b2.contains("PID 1234"), "bloqueio: {b2}");
    }

    #[test]
    fn pre_voo_avisa_sem_restore_point() {
        let p = parse_preflight(&serde_json::json!({
            "disk": {"drive": "C:", "free": 400_000_000_000u64},
            "battery": {"present": false},
            "restore": {"available": false, "error": "sem privilégio"}
        }));
        assert!(p.hard_block().is_none());
        let avisos = p.soft_warnings();
        assert_eq!(avisos.len(), 1);
        assert!(avisos[0].contains("restauração"), "aviso: {:?}", avisos);
    }

    // ------------------ Re-atachar execucao ------------------

    #[test]
    fn reatacha_a_execucao_viva_do_historico() {
        let hist = vec![
            serde_json::json!({"pid": 111, "profile": "padrão", "args": ["-a"], "log_path": "C:\\logs\\tron\\tron.log", "started_at": "2026-12-19T10:00:00"}),
            serde_json::json!({"pid": 222, "profile": "padrão", "args": ["-np"], "log_path": "C:\\logs\\tron\\tron.log", "started_at": "2026-12-19T09:00:00"}),
            serde_json::json!({"profile": "antigo", "args": []}),
        ];
        let vivo = |pid: u32| pid == 222;
        let h = pick_live_run(&hist, &vivo).expect("deveria reatachar o PID 222");
        assert_eq!(h.pid, 222);
        assert_eq!(h.profile, "padrão");
        assert_eq!(h.args, vec!["-np".to_string()]);
        // Sem PID vivo: nada e reatachado.
        let nenhum = |_pid: u32| false;
        assert!(pick_live_run(&hist, &nenhum).is_none());
    }
}

/// PID de um `cmd.exe` rodando `tron.bat` (checagem read-only via CIM), se houver.
pub fn other_tron_running() -> Option<u32> {
    let script = r#"
$p = Get-CimInstance Win32_Process -Filter "Name='cmd.exe'" -ErrorAction SilentlyContinue |
  Where-Object { $_.CommandLine -and ($_.CommandLine -match '(?i)tron\.bat') } |
  Select-Object -First 1 -ExpandProperty ProcessId
if ($null -eq $p) { 0 } else { [int]$p }
"#;
    match crate::core::proc::run_ps_json(script, None, 15) {
        Ok(serde_json::Value::Number(n)) => n.as_u64().filter(|v| *v > 0).map(|v| v as u32),
        _ => None,
    }
}

// ------------------------- Resumo da ultima execucao -------------------------

/// Resumo legivel do log de uma execucao do TronScript.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TronRunSummary {
    /// Versao do TronScript detectada no log.
    pub version: String,
    /// Etapas (stage_*) vista no log, na ordem em que aparecem.
    pub stages: Vec<String>,
    /// Quantidade de linhas de erro encontradas.
    pub error_count: usize,
    /// Quantidade de linhas criticas encontradas.
    pub critical_count: usize,
    /// Primeiras linhas de erro (para o tooltip/detalhe).
    pub errors: Vec<String>,
    /// Duracao em segundos (quando o log informa).
    pub duration_secs: Option<f64>,
    /// Texto bruto da duracao ("00:12:34"), quando existir.
    pub duration_text: String,
    /// Sinais de reinicio/desligamento no log.
    pub reboot_signals: Vec<String>,
    /// Motivo de parada reconhecivel ("cancelado", "erro", ...).
    pub stop_reason: String,
    /// Total de linhas lidas (para dizer "log vazio" com precisao).
    pub lines: usize,
}

impl TronRunSummary {
    /// Ha algo a mostrar no card "Ultima execucao"?
    pub fn is_empty(&self) -> bool {
        self.version.is_empty()
            && self.stages.is_empty()
            && self.errors.is_empty()
            && self.duration_secs.is_none()
            && self.stop_reason.is_empty()
    }
}

/// Rotulo **pt-BR** de um estagio do Tron (`stage_N_nome` do log).
///
/// Devolve `None` para estagios desconhecidos (a UI mostra o nome cru, sem
/// inventar comportamento). O nome cru continua disponivel para o tooltip.
pub fn stage_label(stage: &str) -> Option<&'static str> {
    let low = stage.trim().to_ascii_lowercase();
    let rest = low.strip_prefix("stage_")?;
    let nome = rest.split_once('_').map(|(_, r)| r).unwrap_or(rest);
    let nome = nome.trim().trim_end_matches(".bat");
    Some(match nome {
        "prep" | "prepare" | "preparation" => "Preparação",
        "tempclean" | "temp-clean" | "cleantemp" | "temp" => "Limpeza de temporários",
        "de-bloat" | "deblob" | "debloat" => "Debloat",
        "disinfect" | "disinfection" => "Desinfecção",
        "repair" | "fix" => "Reparo",
        "patch" | "patches" | "app-patches" => "Patches",
        "optimize" | "optimise" | "optimization" => "Otimização",
        "wrap-up" | "wrapup" | "final" | "finalize" | "finalization" => "Finalização",
        "manual_tools" | "manual-tools" | "tools" => "Ferramentas manuais",
        "cleanup" => "Limpeza",
        "smart_check" | "smart" => "Verificação SMART",
        "bloat_removal" => "Remoção de bloat",
        "custom_scripts" => "Scripts personalizados",
        _ => return None,
    })
}

/// Converte "HH:MM:SS", "MM:SS", "12m 34s" ou "754.2 s" em segundos.
fn parse_duration_secs(raw: &str) -> Option<f64> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if s.contains(':') {
        let parts: Vec<f64> = s
            .split(':')
            .filter_map(|p| p.trim().parse::<f64>().ok())
            .collect();
        if parts.is_empty() {
            return None;
        }
        let mut total = 0.0;
        for p in parts {
            total = total * 60.0 + p;
        }
        return Some(total);
    }
    // "12m 34s" / "12 min 34 s"
    let mut total = 0.0;
    let mut found = false;
    let mut num = String::new();
    let mut unit = String::new();
    for ch in s.chars() {
        if ch.is_ascii_digit() || ch == '.' {
            if !unit.is_empty() {
                let v: f64 = num.parse().unwrap_or(0.0);
                total += match unit.as_str() {
                    "h" | "hr" | "hrs" | "hora" | "horas" => v * 3600.0,
                    "m" | "min" | "minutos" | "mins" => v * 60.0,
                    _ => v,
                };
                found = true;
                num.clear();
                unit.clear();
            }
            num.push(ch);
        } else if ch.is_ascii_alphabetic() {
            unit.push(ch.to_ascii_lowercase());
        }
    }
    if !unit.is_empty() {
        let v: f64 = num.parse().unwrap_or(0.0);
        total += match unit.as_str() {
            "h" | "hr" | "hrs" | "hora" | "horas" => v * 3600.0,
            "m" | "min" | "minutos" | "mins" => v * 60.0,
            _ => v,
        };
        found = true;
    }
    if found {
        Some(total)
    } else {
        // "754.2" ou "754.2 seconds"
        s.split_whitespace()
            .next()
            .and_then(|n| n.parse::<f64>().ok())
    }
}

/// Extrai o resumo da ultima execucao a partir do texto do log do Tron.
///
/// Tolera log ausente, vazio, parcial e de versoes diferentes (v11/v12/v13).
pub fn parse_last_run_summary(log_text: &str) -> TronRunSummary {
    let mut s = TronRunSummary::default();
    if log_text.trim().is_empty() {
        return s;
    }
    let re_ver = Regex::new(r"(?i)TRON_VERSION\s*[=:]\s*([0-9][0-9A-Za-z.\-]*)").unwrap();
    let re_ver2 = Regex::new(r"(?i)TronScript\s+v?([0-9][0-9A-Za-z.\-]*)").unwrap();
    let re_elapsed =
        Regex::new(r"(?i)Elapsed(?:\s+time)?\s*[::]\s*([0-9][0-9A-Za-z.: ]*)").unwrap();
    let re_stage = Regex::new(r"(?i)(stage[_\-]?\d+[a-z0-9_\-]*)").unwrap();

    for line in log_text.lines() {
        s.lines += 1;
        let low = line.to_lowercase();

        if s.version.is_empty() {
            if let Some(c) = re_ver.captures(line) {
                s.version = c[1].trim().to_string();
            } else if let Some(c) = re_ver2.captures(line) {
                s.version = c[1].trim().to_string();
            }
        }

        // Estagios: rotulos `stage_N_nome` (v12/v13) — sem duplicar.
        if let Some(c) = re_stage.captures(&low) {
            let st = c[1].to_string();
            if !s.stages.contains(&st) {
                s.stages.push(st);
            }
        }

        // Erros: "[ERROR]", "ERROR:", "CRITICAL".
        let is_critical =
            low.contains("critical") || low.contains("[crit]") || low.contains("fatal");
        let is_error = is_critical
            || low.contains("[error]")
            || low.contains("error:")
            || low.contains("erro:")
            || low.contains("failed:")
            || low.contains("exception");
        if is_error {
            if is_critical {
                s.critical_count += 1;
            } else {
                s.error_count += 1;
            }
            if s.errors.len() < 8 {
                s.errors.push(line.trim().to_string());
            }
        }

        // Duracao.
        if s.duration_secs.is_none() {
            if let Some(c) = re_elapsed.captures(line) {
                let raw = c[1].trim().trim_end_matches(['.', ',']).trim().to_string();
                if let Some(secs) = parse_duration_secs(&raw) {
                    s.duration_secs = Some(secs);
                    s.duration_text = raw;
                }
            }
        }

        // Sinais de reinicio/desligamento.
        for (needle, label) in [
            ("rebooting", "reinício"),
            ("reboot requested", "reinício"),
            ("scheduling restart", "reinício"),
            ("shutting down", "desligamento"),
            ("shutdown", "desligamento"),
            ("restarting computer", "reinício"),
        ] {
            if low.contains(needle) && !s.reboot_signals.iter().any(|x| x == label) {
                s.reboot_signals.push(label.to_string());
            }
        }

        // Motivo de parada.
        if s.stop_reason.is_empty() {
            if low.contains("user aborted") || low.contains("aborted by user") {
                s.stop_reason = "Execução abortada pelo usuário".into();
            } else if low.contains("cancelled") || low.contains("canceled") {
                s.stop_reason = "Execução cancelada".into();
            } else if low.contains("fatal error") {
                s.stop_reason = "Erro fatal durante a execução".into();
            }
        }
    }
    s
}

// ------------------------- Pre-voo (disco/bateria/restore point) -------------------------

/// Espaco do disco do Windows.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PreflightDisk {
    pub drive: String,
    pub total_bytes: u64,
    pub free_bytes: u64,
}

/// Estado da bateria (Notebook).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PreflightBattery {
    /// A maquina tem bateria?
    pub present: bool,
    /// Está na tomada?
    pub charging: bool,
    /// Carga em % (quando o Windows informa).
    pub percent: Option<u8>,
}

/// Ultimo ponto de restauracao do Windows.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PreflightRestore {
    /// O sistema tem pontos de restauracao (e o app conseguiu ler)?
    pub available: bool,
    /// Data/hora do ultimo ponto (texto original do PowerShell).
    pub last: String,
    /// Mensagem de erro (ex.: "sem privilégio").
    pub error: String,
}

/// Resultado do pre-voo (curto e honesto: bloqueios duros x avisos).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Preflight {
    pub disk: PreflightDisk,
    pub battery: PreflightBattery,
    pub restore: PreflightRestore,
    /// Ja existe um Tron rodando neste PC?
    pub tron_running: bool,
    /// Detalhe do bloqueio (ex.: "PID 1234").
    pub tron_running_detail: String,
    /// Erro geral da coleta (vazio = tudo certo).
    pub error: String,
}

/// Espaco livre minimo (em bytes) para o pre-voo nao bloquear: 10 GB.
pub const PREFLIGHT_MIN_FREE_BYTES: u64 = 10 * 1024 * 1024 * 1024;

impl Preflight {
    /// Bloqueio duro: o app nao deve deixar iniciar o Tron.
    ///
    /// So bloqueia por poco espaco em disco ou por um Tron ja rodando.
    pub fn hard_block(&self) -> Option<String> {
        if self.tron_running {
            return Some(format!(
                "Já existe uma execução do TronScript em andamento{}.",
                if self.tron_running_detail.is_empty() {
                    String::new()
                } else {
                    format!(" ({})", self.tron_running_detail)
                }
            ));
        }
        if self.disk.free_bytes > 0 && self.disk.free_bytes < PREFLIGHT_MIN_FREE_BYTES {
            return Some(format!(
                "Espaço livre em {} insuficiente ({} de {} necessários).",
                if self.disk.drive.is_empty() {
                    "C:".to_string()
                } else {
                    self.disk.drive.clone()
                },
                human_bytes(self.disk.free_bytes),
                human_bytes(PREFLIGHT_MIN_FREE_BYTES)
            ));
        }
        None
    }

    /// Avisos suaves (nao bloqueiam a execucao).
    pub fn soft_warnings(&self) -> Vec<String> {
        let mut out = Vec::new();
        if self.battery.present && !self.battery.charging {
            out.push("O PC está na bateria: ligue na tomada antes de uma limpeza pesada.".into());
        }
        if !self.restore.available {
            let motivo = if self.restore.error.trim().is_empty() {
                "não foi possível verificar".to_string()
            } else {
                self.restore.error.trim().to_string()
            };
            out.push(format!(
                "Sem ponto de restauração recente confirmado ({}). Crie um antes de mexer no Windows.",
                motivo
            ));
        }
        out
    }
}

/// Formata bytes em pt-BR compacto ("9,4 GB").
pub fn human_bytes(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut v = n as f64;
    let mut i = 0usize;
    while v >= 1024.0 && i + 1 < UNITS.len() {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{n} B")
    } else {
        format!("{:.1} {}", v, UNITS[i]).replace('.', ",")
    }
}

/// Converte o JSON do PowerShell em [`Preflight`] (funcao pura e testavel).
pub fn parse_preflight(v: &Value) -> Preflight {
    let mut p = Preflight::default();
    if let Some(d) = v.get("disk") {
        p.disk.drive = d
            .get("drive")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        p.disk.total_bytes = d.get("total").and_then(|x| x.as_u64()).unwrap_or(0);
        p.disk.free_bytes = d.get("free").and_then(|x| x.as_u64()).unwrap_or(0);
    }
    if let Some(b) = v.get("battery") {
        p.battery.present = b.get("present").and_then(|x| x.as_bool()).unwrap_or(false);
        p.battery.charging = b.get("charging").and_then(|x| x.as_bool()).unwrap_or(false);
        p.battery.percent = b
            .get("percent")
            .and_then(|x| x.as_u64())
            .map(|v| v.min(255) as u8);
    }
    if let Some(r) = v.get("restore") {
        p.restore.available = r
            .get("available")
            .and_then(|x| x.as_bool())
            .unwrap_or(false);
        p.restore.last = r
            .get("last")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        p.restore.error = r
            .get("error")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
    }
    p.tron_running = v
        .get("tron_running")
        .and_then(|x| x.as_bool())
        .unwrap_or(false);
    p.tron_running_detail = v
        .get("tron_running_detail")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string();
    p.error = v
        .get("error")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string();
    p
}

/// Script PowerShell do pre-voo: disco + bateria (uma unica chamada).
const PREFLIGHT_DISK_BATTERY_PS: &str = r#"
$disk = $null
try {
  $d = Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='C:'" -ErrorAction Stop | Select-Object -First 1
  if ($d) { $disk = [pscustomobject]@{ drive = [string]$d.DeviceID; total = [int64]$d.Size; free = [int64]$d.FreeSpace } }
} catch { }
if (-not $disk) {
  try {
    $p = Get-PSDrive -Name C -ErrorAction Stop
    $disk = [pscustomobject]@{ drive = 'C:'; total = [int64]($p.Used + $p.Free); free = [int64]$p.Free }
  } catch { }
}
$bat = [pscustomobject]@{ present = $false; charging = $true; percent = $null }
try {
  $b = Get-CimInstance Win32_Battery -ErrorAction Stop | Select-Object -First 1
  if ($b) {
    $bat = [pscustomobject]@{
      present = $true
      charging = ([int]$b.BatteryStatus -eq 2)
      percent = [int]$b.EstimatedChargeRemaining
    }
  }
} catch { }
[pscustomobject]@{ disk = $disk; battery = $bat }
"#;

/// Script do ponto de restauracao (Windows PowerShell 5.1 tem o cmdlet).
const PREFLIGHT_RESTORE_PS: &str = r#"
try {
  $rp = Get-ComputerRestorePoint -ErrorAction Stop | Sort-Object CreationTime -Descending | Select-Object -First 1
  if ($rp) {
    [pscustomobject]@{ available = $true; last = [string]$rp.CreationTime; error = '' }
  } else {
    [pscustomobject]@{ available = $false; last = ''; error = 'nenhum ponto de restauração encontrado' }
  }
} catch {
  [pscustomobject]@{ available = $false; last = ''; error = $_.Exception.Message }
}
"#;

/// Coleta o pre-voo (disco, bateria, ponto de restauracao e estado do Tron).
///
/// Roda em background: nunca no frame. Falhas viram "indisponivel", nunca erro feio.
pub fn collect_preflight() -> Preflight {
    let mut merged = serde_json::Map::new();

    match proc::run_ps_json(PREFLIGHT_DISK_BATTERY_PS, None, 25) {
        Ok(v) => {
            merged.insert("disk".into(), v.get("disk").cloned().unwrap_or(Value::Null));
            merged.insert(
                "battery".into(),
                v.get("battery").cloned().unwrap_or(Value::Null),
            );
        }
        Err(e) => {
            merged.insert("disk".into(), Value::Null);
            merged.insert("battery".into(), Value::Null);
            merged.insert("error".into(), json!(e));
        }
    }

    // Ponto de restauracao: cmdlets do Windows PowerShell 5.1 (o PS7 nao tem).
    match proc::run_ps_json_with(&proc::winps_exe(), PREFLIGHT_RESTORE_PS, None, 30) {
        Ok(v) => {
            merged.insert("restore".into(), v.get("restore").cloned().unwrap_or(v));
        }
        Err(e) => {
            merged.insert(
                "restore".into(),
                json!({"available": false, "last": "", "error": e}),
            );
        }
    }

    // Estado do Tron: leitura local (historico) — sem PowerShell.
    let running = other_tron_running();
    merged.insert("tron_running".into(), json!(running.is_some()));
    merged.insert(
        "tron_running_detail".into(),
        json!(running.map(|p| format!("PID {p}")).unwrap_or_default()),
    );

    parse_preflight(&Value::Object(merged))
}

// ------------------------- Re-atachar execucao viva -------------------------

/// Converte uma entrada do historico em [`RunHandle`] (None se nao tiver PID).
pub fn run_handle_from_history(entry: &Value) -> Option<RunHandle> {
    let pid = entry.get("pid").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
    if pid == 0 {
        return None;
    }
    let started_at = entry
        .get("started_at")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let profile = entry
        .get("profile")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let args = entry
        .get("args")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str())
                .map(|s| s.to_string())
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let log_path = entry
        .get("log_path")
        .and_then(|v| v.as_str())
        .map(PathBuf::from)
        .unwrap_or_default();
    Some(RunHandle {
        pid,
        log_path,
        started_at,
        args,
        profile,
    })
}

/// Escolhe a entrada mais recente do historico cujo PID ainda esta vivo.
///
/// `is_alive` e injetado para o teste ser puro (nenhum processo e consultado).
pub fn pick_live_run(history: &[Value], is_alive: &dyn Fn(u32) -> bool) -> Option<RunHandle> {
    for entry in history.iter() {
        let Some(handle) = run_handle_from_history(entry) else {
            continue;
        };
        if is_alive(handle.pid) {
            return Some(handle);
        }
    }
    None
}
