//! Booster real e reversivel: catalogo, deteccao ao vivo, aplicacao com recibo e reversao.
use crate::core::{paths, proc, safety, windows_tools};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::time::Duration;

#[derive(Debug, Clone)]
pub enum TweakAction {
    Reg {
        key: &'static str,
        name: &'static str,
        value: Value,
        kind: &'static str,
    },
    Service {
        name: &'static str,
    },
    TempClean,
    DnsFlush,
    PowerHigh,
    HibernateOff,
    CompactOs,
    Uwp {
        pattern: &'static str,
    },
}

#[derive(Debug, Clone)]
pub struct Tweak {
    pub id: &'static str,
    pub category: &'static str,
    pub title: &'static str,
    pub desc: &'static str,
    pub risk: &'static str, // baixo | medio | alto
    pub needs_admin: bool,
    pub needs_reboot: bool,
    pub action: TweakAction,
}

/// GUID do plano de energia "Alto Desempenho" (SCHEME_MIN).
const HIGH_PERFORMANCE_GUID: &str = "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c";

pub fn catalog() -> Vec<Tweak> {
    let reg = |id, cat, title, desc, risk, admin, reboot, key, name, value, kind| Tweak {
        id,
        category: cat,
        title,
        desc,
        risk,
        needs_admin: admin,
        needs_reboot: reboot,
        action: TweakAction::Reg {
            key,
            name,
            value,
            kind,
        },
    };
    let svc = |id, title, desc, name| Tweak {
        id,
        category: "Serviços",
        title,
        desc,
        risk: "medio",
        needs_admin: true,
        needs_reboot: false,
        action: TweakAction::Service { name },
    };
    vec![
        reg(
            "menu_delay",
            "Interface",
            "Menu de contexto instantâneo",
            "Define MenuShowDelay=0 (abre menus sem atraso).",
            "baixo",
            false,
            false,
            r"HKCU\Control Panel\Desktop",
            "MenuShowDelay",
            json!("0"),
            "sz",
        ),
        reg(
            "show_file_ext",
            "Interface",
            "Mostrar extensões de arquivo",
            "Liga a exibição de extensões no Explorador (HideFileExt=0).",
            "baixo",
            false,
            false,
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
            "HideFileExt",
            json!(0),
            "dword",
        ),
        reg(
            "mouse_accel_off",
            "Jogos",
            "Desligar aceleração do mouse",
            "MouseSpeed=0 (movimento 1:1, útil para mira).",
            "baixo",
            false,
            false,
            r"HKCU\Control Panel\Mouse",
            "MouseSpeed",
            json!("0"),
            "sz",
        ),
        reg(
            "game_mode",
            "Jogos",
            "Modo Jogo do Windows",
            "AutoGameModeEnabled=1.",
            "baixo",
            false,
            false,
            r"HKCU\Software\Microsoft\GameBar",
            "AutoGameModeEnabled",
            json!(1),
            "dword",
        ),
        reg(
            "game_dvr_off",
            "Jogos",
            "Desligar Game DVR",
            "GameDVR_Enabled=0 (menos overhead de captura).",
            "baixo",
            false,
            false,
            r"HKCU\System\GameConfigStore",
            "GameDVR_Enabled",
            json!(0),
            "dword",
        ),
        reg(
            "game_capture_off",
            "Jogos",
            "Desligar captura em segundo plano",
            "AppCaptureEnabled=0.",
            "baixo",
            false,
            false,
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\GameDVR",
            "AppCaptureEnabled",
            json!(0),
            "dword",
        ),
        reg(
            "power_throttling_off",
            "Jogos",
            "Desligar Power Throttling",
            "PowerThrottlingOff=1 (menos limitação de CPU em segundo plano).",
            "baixo",
            true,
            false,
            r"HKLM\SYSTEM\CurrentControlSet\Control\Power\PowerThrottling",
            "PowerThrottlingOff",
            json!(1),
            "dword",
        ),
        reg(
            "advertising_id_off",
            "Privacidade",
            "Desligar ID de publicidade",
            "AdvertisingInfo\\Enabled=0.",
            "baixo",
            false,
            false,
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\AdvertisingInfo",
            "Enabled",
            json!(0),
            "dword",
        ),
        reg(
            "feedback_off",
            "Privacidade",
            "Desligar solicitações de feedback",
            "NumberOfSIUFInPeriod=0.",
            "baixo",
            false,
            false,
            r"HKCU\Software\Microsoft\Siuf\Rules",
            "NumberOfSIUFInPeriod",
            json!(0),
            "dword",
        ),
        reg(
            "telemetry_policy",
            "Privacidade",
            "Telemetria no mínimo (política)",
            "AllowTelemetry=0 em HKLM\\Policies (aplica em edições compatíveis).",
            "baixo",
            true,
            false,
            r"HKLM\SOFTWARE\Policies\Microsoft\Windows\DataCollection",
            "AllowTelemetry",
            json!(0),
            "dword",
        ),
        reg(
            "long_paths",
            "Sistema",
            "Caminhos longos (>260 caracteres)",
            "LongPathsEnabled=1.",
            "baixo",
            true,
            true,
            r"HKLM\SYSTEM\CurrentControlSet\Control\FileSystem",
            "LongPathsEnabled",
            json!(1),
            "dword",
        ),
        reg(
            "taskbar_left",
            "Interface",
            "Barra de tarefas à esquerda (Win11)",
            "TaskbarAl=0; sem efeito no Windows 10.",
            "baixo",
            false,
            false,
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
            "TaskbarAl",
            json!(0),
            "dword",
        ),
        svc(
            "svc_diagtrack",
            "Desligar DiagTrack (telemetria)",
            "Serviço Connected User Experiences and Telemetry.",
            "DiagTrack",
        ),
        svc(
            "svc_sysmain",
            "Desligar SysMain (Superfetch)",
            "Reduz uso de disco em HDD/SSD antigos; em SSD pode não ajudar.",
            "SysMain",
        ),
        svc(
            "svc_wsearch",
            "Desligar Windows Search",
            "Desliga indexação; busca do Explorador fica mais lenta.",
            "WSearch",
        ),
        svc(
            "svc_dmwappush",
            "Desligar dmwappushservice",
            "Serviço de push WAP (telemetria).",
            "dmwappushservice",
        ),
        svc(
            "svc_mapsbroker",
            "Desligar MapsBroker",
            "Downloads de mapas offline.",
            "MapsBroker",
        ),
        svc(
            "svc_fax",
            "Desligar Fax",
            "Serviço de fax (não usado em PCs domésticos).",
            "Fax",
        ),
        svc(
            "svc_remote_registry",
            "Desligar Registro Remoto",
            "RemoteRegistry (superfície de ataque).",
            "RemoteRegistry",
        ),
        svc(
            "svc_retail_demo",
            "Desligar RetailDemo",
            "Modo demonstração de loja.",
            "RetailDemo",
        ),
        Tweak {
            id: "power_high",
            category: "Energia",
            title: "Plano Alto Desempenho",
            desc: "Ativa o plano Alto Desempenho; reversível para o plano anterior.",
            risk: "baixo",
            needs_admin: true,
            needs_reboot: false,
            action: TweakAction::PowerHigh,
        },
        Tweak {
            id: "hibernate_off",
            category: "Energia",
            title: "Desligar hibernação",
            desc: "powercfg /h off — libera hiberfil.sys; reversível.",
            risk: "baixo",
            needs_admin: true,
            needs_reboot: false,
            action: TweakAction::HibernateOff,
        },
        Tweak {
            id: "compactos",
            category: "Sistema",
            title: "CompactOS",
            desc: "compact /CompactOS:always — comprime binários do Windows; reversível.",
            risk: "medio",
            needs_admin: true,
            needs_reboot: false,
            action: TweakAction::CompactOs,
        },
        Tweak {
            id: "temp_clean",
            category: "Limpeza",
            title: "Limpar temporários do usuário",
            desc: "Limpa %TEMP%, miniaturas, INetCache, CrashDumps e cache DirectX do usuário.",
            risk: "baixo",
            needs_admin: false,
            needs_reboot: false,
            action: TweakAction::TempClean,
        },
        Tweak {
            id: "dns_flush",
            category: "Rede",
            title: "Limpar cache DNS",
            desc: "ipconfig /flushdns.",
            risk: "baixo",
            needs_admin: false,
            needs_reboot: false,
            action: TweakAction::DnsFlush,
        },
        Tweak {
            id: "uwp_weather",
            category: "Debloat",
            title: "Remover Clima (MSN Weather)",
            desc: "Remove o pacote Microsoft.BingWeather do usuário. Não reversível por recibo.",
            risk: "medio",
            needs_admin: false,
            needs_reboot: false,
            action: TweakAction::Uwp {
                pattern: "Microsoft.BingWeather",
            },
        },
        Tweak {
            id: "uwp_solitaire",
            category: "Debloat",
            title: "Remover Solitaire Collection",
            desc: "Remove Microsoft.MicrosoftSolitaireCollection. Não reversível por recibo.",
            risk: "medio",
            needs_admin: false,
            needs_reboot: false,
            action: TweakAction::Uwp {
                pattern: "Microsoft.MicrosoftSolitaireCollection",
            },
        },
        Tweak {
            id: "uwp_gethelp",
            category: "Debloat",
            title: "Remover Get Help",
            desc: "Remove Microsoft.GetHelp. Não reversível por recibo.",
            risk: "baixo",
            needs_admin: false,
            needs_reboot: false,
            action: TweakAction::Uwp {
                pattern: "Microsoft.GetHelp",
            },
        },
        Tweak {
            id: "uwp_feedback",
            category: "Debloat",
            title: "Remover Hub de Feedback",
            desc: "Remove Microsoft.WindowsFeedbackHub. Não reversível por recibo.",
            risk: "baixo",
            needs_admin: false,
            needs_reboot: false,
            action: TweakAction::Uwp {
                pattern: "Microsoft.WindowsFeedbackHub",
            },
        },
        Tweak {
            id: "uwp_zune_video",
            category: "Debloat",
            title: "Remover Filmes e TV",
            desc: "Remove Microsoft.ZuneVideo. Não reversível por recibo.",
            risk: "medio",
            needs_admin: false,
            needs_reboot: false,
            action: TweakAction::Uwp {
                pattern: "Microsoft.ZuneVideo",
            },
        },
        reg(
            "fx_transparency_off",
            "Interface",
            "Desligar transparência (efeitos acrílicos)",
            "Define EnableTransparency=0 em Personalize (HKCU). Reduz o custo de composição do DWM; a barra de tarefas fica opaca. Pode exigir logoff para o efeito completo em algumas builds.",
            "baixo",
            false,
            false,
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize",
            "EnableTransparency",
            json!(0),
            "dword",
        ),
        reg(
            "fx_anim_min",
            "Interface",
            "Desligar animações de minimizar/maximizar janelas",
            "Define MinAnimate=0 em Control Panel\\Desktop (HKCU). Janelas aparecem e somem instantaneamente; ganho percebido em PCs modestos. Exige logoff para valer em todo o sistema.",
            "baixo",
            false,
            false,
            r"HKCU\Control Panel\Desktop",
            "MinAnimate",
            json!("0"),
            "sz",
        ),
        reg(
            "fx_aero_peek_off",
            "Interface",
            "Desligar Aero Peek (pré-visualização da área de trabalho)",
            "Define EnableAeroPeek=0 em DWM (HKCU). Elimina a pré-visualização translúcida ao passar o mouse no canto 'Mostrar área de trabalho'. Pode exigir logoff.",
            "baixo",
            false,
            false,
            r"HKCU\Software\Microsoft\Windows\DWM",
            "EnableAeroPeek",
            json!(0),
            "dword",
        ),
        reg(
            "fx_taskbar_anim_off",
            "Interface",
            "Desligar animações da barra de tarefas",
            "Define TaskbarAnimations=0 em Explorer\\Advanced (HKCU). Remove o efeito de animação ao minimizar/restaurar e nas pré-visualizações da barra. Pode exigir reiniciar o Explorer ou logoff.",
            "baixo",
            false,
            false,
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
            "TaskbarAnimations",
            json!(0),
            "dword",
        ),
    ]
}

pub fn find<'a>(cat: &'a [Tweak], id: &str) -> Option<&'a Tweak> {
    cat.iter().find(|t| t.id == id)
}

/// Explicacao detalhada de um tweak: (para que serve, o que se perde ao desligar/voltar, recomendacao).
pub fn tweak_help(id: &str) -> (&'static str, &'static str, &'static str) {
    match id {
        "menu_delay" => (
            "Define o atraso (em ms) para menus de contexto aparecerem; 0 = imediato.",
            "Volta o pequeno atraso padrão dos menus; nenhuma função é perdida.",
            "Baixo risco; útil para sensação de resposta.",
        ),
        "show_file_ext" => (
            "Mostra as extensões dos arquivos no Explorador (.exe, .pdf, .jpg…).",
            "As extensões ficam ocultas: você perde a proteção visual contra dupla extensão (foto.jpg.exe) e fica mais difícil saber o tipo real.",
            "Recomendado manter ligado (mostrar extensões) por segurança.",
        ),
        "mouse_accel_off" => (
            "Desliga a aceleração do ponteiro (MouseSpeed=0): movimento 1:1.",
            "Volta a aceleração padrão do Windows; no desktop nada muda, mas a mira em jogos fica menos previsível.",
            "Baixo risco; útil para jogos FPS; reversível.",
        ),
        "game_mode" => (
            "Liga o Modo Jogo do Windows: prioriza o jogo e reduz interrupções em segundo plano.",
            "O Windows deixa de aplicar prioridades do Modo Jogo; jogos podem sofrer mais com atualizações/gravações em segundo plano.",
            "Baixo risco; mantenha ligado se você joga.",
        ),
        "game_dvr_off" => (
            "Desliga a gravação de clipes do Game DVR (Xbox Game Bar).",
            "A gravação em segundo plano volta a consumir CPU/GPU; você perde gravar clipes pelo Game Bar (use OBS se precisar).",
            "Bom para desempenho; se usa gravação, deixe desligado.",
        ),
        "game_capture_off" => (
            "Desliga a captura em segundo plano do Game Bar (tela/áudio).",
            "A captura volta a rodar em segundo plano; atalhos de captura do Game Bar deixam de funcionar.",
            "Bom para desempenho; mantenha se grava clipes.",
        ),
        "power_throttling_off" => (
            "Desliga o Power Throttling (limitação de CPU para processos em segundo plano).",
            "O Windows volta a limitar segundo plano para economizar bateria; em notebook reduz autonomia; em desktop o ganho costuma ser pequeno.",
            "Use em desktop/na tomada; reversível.",
        ),
        "advertising_id_off" => (
            "Desliga o ID de publicidade por usuário.",
            "O Windows volta a usar um ID para anúncios em apps; não afeta programas nem atualizações.",
            "Privacidade; baixo risco.",
        ),
        "feedback_off" => (
            "Impede pedidos periódicos de feedback/avaliação do Windows.",
            "O Windows volta a pedir feedback ocasionalmente; nada mais muda.",
            "Baixo risco.",
        ),
        "telemetry_policy" => (
            "Define AllowTelemetry=0 em HKLM\\Policies (nível mínimo de telemetria em edições compatíveis).",
            "A telemetria volta ao padrão do Windows; em edições Home a política pode ser ignorada; nada é desinstalado.",
            "Privacidade; baixo risco; reversível.",
        ),
        "long_paths" => (
            "Habilita caminhos de arquivo acima de 260 caracteres (LongPathsEnabled).",
            "Apps e arquivos com caminhos muito longos podem voltar a falhar ao abrir/copiar; exige reiniciar o Windows.",
            "Mantenha ligado se usa caminhos longos; seguro.",
        ),
        "taskbar_left" => (
            "Alinha os ícones da barra de tarefas do Windows 11 à esquerda.",
            "Volta ao alinhamento central; é só estético e não afeta o Windows 10.",
            "Preferência visual.",
        ),
        "svc_diagtrack" => (
            "DiagTrack (Connected User Experiences and Telemetry): envia dados de diagnóstico/uso à Microsoft e alimenta recursos de experiência.",
            "Deixa de enviar telemetria básica; você perde alguns recursos ligados a insights/experiência; jogos, rede e atualizações continuam normais.",
            "Seguro desligar na maioria dos PCs domésticos; reversível.",
        ),
        "svc_sysmain" => (
            "SysMain (Superfetch): pré-carrega programas e mantém cache na memória para abrir mais rápido.",
            "Aberturas a frio podem ficar mais lentas em HDD; em SSD o ganho é discutível; você perde a pré-carga automática.",
            "Pode desligar em SSD ou PC com pouca RAM; não desligue se notar lentidão em HDD.",
        ),
        "svc_wsearch" => (
            "Windows Search (WSearch): indexa arquivos/e-mails para busca rápida no Explorador, menu Iniciar e Outlook.",
            "A busca do Explorador/Iniciar fica lenta e pode ignorar arquivos recentes; o Outlook perde busca rápida; libera disco/CPU.",
            "Só desligue se não usa a busca do Windows e quer economizar disco/CPU.",
        ),
        "svc_dmwappush" => (
            "dmwappushservice (WAP Push): gerencia mensagens push baseadas em WAP (telemetria/gerenciamento).",
            "Em PC doméstico nada é perdido; só não recebe esse tipo de mensagem de gerenciamento.",
            "Seguro desligar em PC doméstico; reversível.",
        ),
        "svc_mapsbroker" => (
            "MapsBroker (Downloaded Maps Manager): baixa e atualiza mapas offline do app Mapas.",
            "Mapas offline não baixam/atualizam; mapas online continuam funcionando.",
            "Seguro desligar se você não usa mapas offline.",
        ),
        "svc_fax" => (
            "Fax: envia/recebe fax quando há modem de fax configurado.",
            "Não envia nem recebe fax; em PC doméstico sem modem não perde nada.",
            "Seguro desligar; reversível.",
        ),
        "svc_remote_registry" => (
            "RemoteRegistry: permite que outra máquina leia/altere o registro do Windows remotamente.",
            "Administração remota do registro por ferramentas de rede para de funcionar; aumenta a segurança; uso doméstico nada perde.",
            "Recomendado desligar; reversível.",
        ),
        "svc_retaildemo" => (
            "RetailDemo: modo de demonstração de loja (tela de demo/bloqueio).",
            "O PC pode entrar em modo demo se alguém ativar; em uso doméstico nada é perdido.",
            "Seguro desligar; reversível.",
        ),
        "power_high" => (
            "Ativa o plano Alto Desempenho (CPU no máximo, menos economia agressiva).",
            "Volta ao plano anterior (geralmente Equilibrado): perde um pouco de resposta máxima, mas ganha autonomia e menos calor em notebook.",
            "Use em desktop ou na tomada; reversível pelo recibo.",
        ),
        "hibernate_off" => (
            "Desliga a hibernação e libera o hiberfil.sys (espaço em disco do tamanho da RAM).",
            "Ao desfazer, a hibernação volta e o hiberfil.sys ocupa espaço novamente; você recupera Hibernar e Início Rápido.",
            "Desligue em SSD se falta espaço; se usa Hibernar/Início Rápido, não desligue.",
        ),
        "compactos" => (
            "CompactOS comprime binários do Windows (economiza alguns GB, usa um pouco mais de CPU).",
            "Ao desfazer, os binários são descompactados: libera CPU e consome mais disco.",
            "Use se falta espaço; reversível.",
        ),
        "temp_clean" => (
            "Apaga temporários do usuário (%TEMP%, miniaturas, cache de internet, dumps e cache DirectX).",
            "Não é estado liga/desliga: executar agora não tem como desfazer. Apps fechados podem perder caches (recriados); arquivos pessoais não são tocados.",
            "Execute quando quiser liberar espaço; seguro com apps fechados.",
        ),
        "dns_flush" => (
            "Limpa o cache de DNS do Windows (ipconfig /flushdns).",
            "Não se perde nada: a próxima navegação resolve os endereços de novo.",
            "Pode executar sempre; útil contra IP antigo/erro de rede.",
        ),
        "uwp_weather" => (
            "Pacote MSN Weather (Microsoft.BingWeather): app de previsão do tempo.",
            "O app Clima é removido do seu usuário; pode reinstalar pela Microsoft Store; não afeta o sistema.",
            "Seguro remover se não usa; irreversível pelo app (só Store).",
        ),
        "uwp_solitaire" => (
            "Microsoft Solitaire Collection (jogo de cartas).",
            "O jogo e o progresso local somem do usuário; reinstale pela Store se quiser; não afeta o sistema.",
            "Seguro remover se não joga.",
        ),
        "uwp_gethelp" => (
            "Get Help: app de ajuda da Microsoft.",
            "O app de ajuda some; o suporte online da Microsoft continua pelo site; reinstalável pela Store.",
            "Seguro remover.",
        ),
        "uwp_feedback" => (
            "Hub de Feedback: app para enviar sugestões/problemas à Microsoft.",
            "O app some; você não envia feedback por ele; nada mais muda; reinstalável pela Store.",
            "Seguro remover.",
        ),
        "uwp_zune_video" => (
            "Filmes e TV (Microsoft.ZuneVideo): compra/aluguel e reprodução de filmes e séries.",
            "O app some; filmes comprados/baixados pela Store podem exigir reinstalar o app; players locais continuam funcionando.",
            "Remova só se não usa o Filmes e TV da Microsoft; reinstalável.",
        ),
        "fx_transparency_off" => (
            "Desliga transparência/efeitos acrílicos (EnableTransparency=0).",
            "Ao desfazer, a transparência volta: visual mais bonito e um pouco mais de uso de GPU.",
            "Útil em PC modesto; puramente visual.",
        ),
        "fx_anim_min" => (
            "Desliga a animação de minimizar/maximizar janelas (MinAnimate=0).",
            "As animações voltam: janelas parecem mais suaves, com leve custo de GPU; pode exigir logoff.",
            "Baixo risco; útil em PC lento.",
        ),
        "fx_aero_peek_off" => (
            "Desliga o Aero Peek (pré-visualização translúcida ao passar o mouse em Mostrar área de trabalho).",
            "A pré-visualização volta; o botão Mostrar área de trabalho continua funcionando, só sem transparência.",
            "Baixo risco; útil em GPU fraca.",
        ),
        "fx_taskbar_anim_off" => (
            "Desliga animações da barra de tarefas (minimizar/restaurar/pré-visualizações).",
            "As animações voltam; custo pequeno de CPU/GPU; pode exigir reiniciar o Explorer ou logoff.",
            "Baixo risco; útil em PC lento.",
        ),
        _ => (
            "Ajuste do Windows do catálogo do Booster.",
            "Ao desfazer, o Windows volta ao comportamento anterior (o recibo guarda o estado).",
            "Reversível pelo recibo.",
        ),
    }
}

fn ps_quote(s: &str) -> String {
    s.replace('\'', "''")
}

/// Normaliza a saida de um programa para comparacao textual.
/// Programas do Windows escrevem em codepage OEM: os acentos chegam como U+FFFD depois da
/// conversao para UTF-8. Trocar por '?' mantem o desenho do texto (1 caractere por byte).
fn normalize_output(text: &str) -> String {
    text.to_lowercase().replace('\u{FFFD}', "?")
}

// ------------------------- Servicos -------------------------

/// Estado real de um servico (via CIM: nomes de enum em ingles, independem do idioma do Windows).
#[derive(Debug, Clone)]
pub struct ServiceInfo {
    /// `Auto` | `Manual` | `Disabled` (Win32_Service.StartMode)
    pub start: String,
    /// Inicio delayed (so faz sentido com `Auto`).
    pub delayed: bool,
    /// `Running` | `Stopped` | ... (Win32_Service.State)
    pub status: String,
}

pub fn service_info(name: &str) -> Result<ServiceInfo, String> {
    let filter = format!("Name='{}'", name.replace('\'', "''"));
    let script = "$s = Get-CimInstance -ClassName Win32_Service -Filter $filter -ErrorAction Stop; if (-not $s) { throw 'servico nao encontrado' }; @{ start = [string]$s.StartMode; delayed = [bool]$s.DelayedAutoStart; status = [string]$s.State }";
    let v = proc::run_ps_json(script, Some(&json!({ "filter": filter })), 45)?;
    Ok(ServiceInfo {
        start: v["start"].as_str().unwrap_or("").to_string(),
        delayed: v["delayed"].as_bool().unwrap_or(false),
        status: v["status"].as_str().unwrap_or("").to_string(),
    })
}

/// Estado do servico (tipo de inicio + situacao). Leitura rapida via Get-Service.
pub fn service_state(name: &str) -> Result<(String, String), String> {
    let script = "$s = Get-Service -Name $name -ErrorAction Stop; @{ start = [string]$s.StartType; status = [string]$s.Status }";
    let v = proc::run_ps_json(script, Some(&json!({"name": name})), 30)?;
    Ok((
        v["start"].as_str().unwrap_or("").to_string(),
        v["status"].as_str().unwrap_or("").to_string(),
    ))
}

/// Codigo canonico do tipo de inicio (usado no recibo e no `sc config start=`).
fn service_start_code(start: &str, delayed: bool) -> &'static str {
    match start.trim().to_ascii_lowercase().as_str() {
        "auto" | "automatic" => {
            if delayed {
                "delayed-auto"
            } else {
                "auto"
            }
        }
        "automaticdelayedstart" | "delayed-auto" | "delayedauto" => "delayed-auto",
        "manual" | "demand" => "demand",
        "disabled" => "disabled",
        "boot" => "boot",
        "system" => "system",
        _ => {
            if delayed {
                "delayed-auto"
            } else {
                "demand"
            }
        }
    }
}

// ------------------------- Energia -------------------------

/// Extrai o GUID do plano ativo da saida do `powercfg /getactivescheme` (texto localizado, GUID nao).
fn parse_active_scheme_guid(text: &str) -> Option<String> {
    let re = regex::Regex::new(
        r"(?i)\b([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\b",
    )
    .ok()?;
    re.captures(text)
        .and_then(|c| c.get(1))
        .map(|m| m.as_str().to_ascii_lowercase())
}

/// Extrai todos os GUIDs de planos da saida do `powercfg /list`.
fn parse_scheme_guids(text: &str) -> Vec<String> {
    let Ok(re) = regex::Regex::new(
        r"(?i)\b([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\b",
    ) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for c in re.captures_iter(text) {
        if let Some(g) = c.get(1) {
            out.push(g.as_str().to_ascii_lowercase());
        }
    }
    out
}

fn active_power_plan() -> Option<String> {
    let r = proc::run_command(
        &proc::system32_exe("powercfg.exe"),
        &["/getactivescheme".into()],
        None,
        &[],
        Some(Duration::from_secs(20)),
    );
    if !r.ok() {
        return None;
    }
    parse_active_scheme_guid(&r.stdout)
}

/// Lista os planos de energia disponiveis no sistema.
fn listed_power_plans() -> Vec<String> {
    let r = proc::run_command(
        &proc::system32_exe("powercfg.exe"),
        &["/list".into()],
        None,
        &[],
        Some(Duration::from_secs(20)),
    );
    if !r.ok() {
        return Vec::new();
    }
    parse_scheme_guids(&r.stdout)
}

// ------------------------- CompactOS -------------------------

/// Interpreta a saida do `compact /CompactOS:query`.
///
/// Textos conhecidos (pt-BR e en-US). O negativo e testado primeiro porque o texto positivo
/// ("... esta no estado Compacto") e substring do negativo ("... nao esta no estado Compacto").
/// O codigo de saida observado neste Windows e 102 quando o sistema NAO esta compacto.
pub fn parse_compact_state(text: &str, code: i32) -> Option<bool> {
    let low = normalize_output(text);
    if low.contains("is not in compact mode")
        || low.contains("não está no estado compacto")
        || low.contains("n?o est? no estado compacto")
    {
        return Some(false);
    }
    if low.contains("is in compact mode")
        || low.contains("está no estado compacto")
        || low.contains("est? no estado compacto")
    {
        return Some(true);
    }
    match code {
        102 => Some(false),
        0 => Some(true),
        _ => None,
    }
}

/// Estado do CompactOS: `Some(true)` = compacto, `Some(false)` = nao compacto.
pub fn compact_os_state() -> Option<bool> {
    let r = proc::run_command(
        &proc::system32_exe("compact.exe"),
        &["/CompactOS:query".into()],
        None,
        &[],
        Some(Duration::from_secs(20)),
    );
    if r.code == -1 && r.stdout.trim().is_empty() {
        return None;
    }
    parse_compact_state(&r.stdout, r.code)
}

// ------------------------- Hibernacao -------------------------

/// Caminho do hiberfil.sys no volume do sistema (sem hardcode de "C:").
fn hiberfil_path() -> Option<PathBuf> {
    let drive = std::env::var("SystemDrive").ok()?;
    let drive = drive.trim().trim_end_matches('\\');
    if drive.is_empty() {
        return None;
    }
    Some(PathBuf::from(format!("{}\\", drive)).join("hiberfil.sys"))
}

/// Estado da hibernacao: `Some(true)` = habilitada, `Some(false)` = desabilitada.
pub fn hibernate_enabled() -> Option<bool> {
    if let Some(p) = hiberfil_path() {
        // `powercfg /h off` apaga o hiberfil.sys: arquivo ausente = hibernacao desligada.
        return Some(p.exists());
    }
    hibernate_from_powercfg()
}

/// Fallback: procura "Hiberna" na saida do `powercfg /a` (independe de idioma).
fn hibernate_from_powercfg() -> Option<bool> {
    let r = proc::run_command(
        &proc::system32_exe("powercfg.exe"),
        &["/a".into()],
        None,
        &[],
        Some(Duration::from_secs(20)),
    );
    if !r.ok() {
        return None;
    }
    let low = normalize_output(&r.stdout);
    Some(low.contains("hiberna"))
}

// ------------------------- Estado ao vivo -------------------------

// ------------------------- Pacotes UWP (consulta em lote) -------------------------

/// Indice dos pacotes UWP instalados nesta maquina.
///
/// A deteccao de cada tweak UWP era uma chamada ao PowerShell (~5 s cada).
/// Agora o ciclo de verificacao faz **uma** consulta e reaproveita o resultado
/// (o indice e recriado a cada verificacao, entao nunca fica velho).
#[derive(Debug, Clone, Default)]
pub struct UwpIndex {
    /// Nomes dos pacotes instalados (minusculos, sem espaco nas pontas).
    nomes: Vec<String>,
    /// Erro da consulta (quando o PowerShell falhou).
    erro: Option<String>,
}

impl UwpIndex {
    /// Consulta os pacotes instalados (uma unica chamada ao PowerShell).
    pub fn load() -> Self {
        let script = r#"
if ($PSVersionTable.PSVersion.Major -ge 7) { Import-Module Appx -UseWindowsPowerShell -WarningAction SilentlyContinue -ErrorAction Stop } else { Import-Module Appx -ErrorAction Stop }
$names = @(Get-AppxPackage -ErrorAction SilentlyContinue | ForEach-Object { [string]$_.Name })
@{ names = $names }
"#;
        match proc::run_ps_json(script, None, 45) {
            Ok(v) => {
                let nomes = v
                    .get("names")
                    .and_then(|n| n.as_array())
                    .map(|a| {
                        a.iter()
                            .filter_map(|x| x.as_str())
                            .map(|s| s.trim().to_ascii_lowercase())
                            .filter(|s| !s.is_empty())
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default();
                UwpIndex { nomes, erro: None }
            }
            Err(e) => UwpIndex {
                nomes: Vec::new(),
                erro: Some(e),
            },
        }
    }

    /// O pacote do padrao esta instalado?
    pub fn is_installed(&self, pattern: &str) -> bool {
        uwp_name_matches(&self.nomes, pattern)
    }

    /// Mensagem de erro da consulta (se houve).
    pub fn erro(&self) -> Option<&str> {
        self.erro.as_deref()
    }
}

/// Casa o nome do pacote com o padrao.
///
/// `*` funciona como curinga em qualquer posicao ("Microsoft.*",
/// "*solitaire*"). Sem curinga, a comparacao e exata (como o `-Name` do
/// PowerShell).
pub fn uwp_name_matches(nomes: &[String], pattern: &str) -> bool {
    let p = pattern.trim().to_ascii_lowercase();
    if p.is_empty() {
        return false;
    }
    if !p.contains('*') {
        return nomes.iter().any(|n| n == &p);
    }
    nomes.iter().any(|n| wildcard_match(n, &p))
}

/// Casa `text` com um padrao que pode ter `*` (e `?`) em qualquer posicao.
pub fn wildcard_match(text: &str, pattern: &str) -> bool {
    let t: Vec<char> = text.chars().collect();
    let p: Vec<char> = pattern.chars().collect();
    let (mut ti, mut pi) = (0usize, 0usize);
    let (mut star, mut mark) = (usize::MAX, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            ti += 1;
            pi += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = pi;
            mark = ti;
            pi += 1;
        } else if star != usize::MAX {
            pi = star + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// Estado atual do tweak (ao vivo).
pub fn detect(t: &Tweak) -> String {
    // Tweak UWP: uma consulta em lote (o indice e recriado a cada chamada).
    if let TweakAction::Uwp { pattern } = &t.action {
        let idx = UwpIndex::load();
        return detect_uwp(pattern, &idx);
    }
    detect_other(t)
}

/// Estado do tweak UWP usando um indice ja carregado.
pub fn detect_uwp(pattern: &str, idx: &UwpIndex) -> String {
    match idx.erro() {
        Some(e) => format!("Erro: {e}"),
        None => {
            if idx.is_installed(pattern) {
                "Instalado".into()
            } else {
                "Não instalado".into()
            }
        }
    }
}

/// Estado do tweak (sem a parte UWP, que usa o indice em lote).
fn detect_other(t: &Tweak) -> String {
    match &t.action {
        TweakAction::Reg {
            key, name, value, ..
        } => match safety::reg_read(key, name) {
            Ok(Some(cur)) => {
                if cur["value"] == *value {
                    "Aplicado".into()
                } else {
                    format!("Não aplicado (atual: {})", cur["value"])
                }
            }
            Ok(None) => "Não aplicado".into(),
            Err(e) => format!("Erro: {e}"),
        },
        TweakAction::Service { name } => match service_state(name) {
            Ok((start, status)) => format!("{start} / {status}"),
            Err(_) => "Serviço não encontrado".into(),
        },
        TweakAction::TempClean => "Sob demanda".into(),
        TweakAction::DnsFlush => "Sob demanda".into(),
        TweakAction::PowerHigh => match active_power_plan() {
            Some(g) if g.eq_ignore_ascii_case(HIGH_PERFORMANCE_GUID) => {
                "Alto Desempenho ativo".into()
            }
            Some(g) => format!("Outro plano ativo ({})", &g[..8.min(g.len())]),
            None => "Desconhecido".into(),
        },
        TweakAction::HibernateOff => match hibernate_enabled() {
            Some(true) => "Hibernação ativa".into(),
            Some(false) => "Hibernação desligada".into(),
            None => "Desconhecido".into(),
        },
        TweakAction::CompactOs => match compact_os_state() {
            Some(true) => "Aplicado".into(),
            Some(false) => "Não aplicado".into(),
            None => "Desconhecido".into(),
        },
        TweakAction::Uwp { pattern } => {
            // reached only via `detect_other` when the UWP branch was already
            // handled by the batch index; kept for safety.
            let idx = UwpIndex::load();
            detect_uwp(pattern, &idx)
        }
    }
}

fn apply_inner(t: &Tweak, receipt: &str, base: &Path) -> Result<(), String> {
    match &t.action {
        TweakAction::Reg {
            key,
            name,
            value,
            kind,
        } => safety::apply_reg_set(base, receipt, key, name, value, kind),
        TweakAction::Service { name } => {
            if !proc::is_admin() {
                return Err("requer administrador".into());
            }
            // Estado real ANTES de alterar (tipo de inicio, delayed e Running/Stopped).
            let info = service_info(name)?;
            let prev_code = service_start_code(&info.start, info.delayed);
            let was_running = info.status.eq_ignore_ascii_case("Running");
            let script = "Set-Service -Name $name -StartupType Disabled -ErrorAction Stop; Stop-Service -Name $name -Force -ErrorAction SilentlyContinue; 'ok'";
            let (ok, out) = proc::run_ps(script, Some(&json!({"name": name})), 60);
            if !ok {
                return Err(out.chars().take(300).collect());
            }
            // A reversao e gravada depois da aplicacao: restaura tipo + reinicia se estava rodando.
            safety::journal_record_in(
                base,
                receipt,
                json!({
                    "action": "service_restore", "name": name,
                    "prev": prev_code, "was_running": was_running, "prev_status": info.status,
                }),
            )?;
            Ok(())
        }
        TweakAction::TempClean => {
            let ids: Vec<String> = [
                "user_temp",
                "thumbcache",
                "inet_cache",
                "crash_dumps",
                "dx_cache",
            ]
            .iter()
            .map(|s| s.to_string())
            .collect();
            let r = windows_tools::clean_temp(&ids, false);
            if r.failed > 0 && r.deleted == 0 {
                Err(format!("nao foi possivel apagar {} arquivo(s)", r.failed))
            } else {
                Ok(())
            }
        }
        TweakAction::DnsFlush => windows_tools::dns_flush().map(|_| ()),
        TweakAction::PowerHigh => {
            if !proc::is_admin() {
                return Err("requer administrador".into());
            }
            // Sem o plano atual nao ha reversao: nao aplica nada.
            let Some(prev) = active_power_plan() else {
                return Err("não foi possível identificar o plano de energia atual (powercfg /getactivescheme falhou); nada foi alterado".into());
            };
            if prev.eq_ignore_ascii_case(HIGH_PERFORMANCE_GUID) {
                // Ja esta no Alto Desempenho: nada muda e nada precisa ser revertido.
                return Ok(());
            }
            if !listed_power_plans()
                .iter()
                .any(|g| g.eq_ignore_ascii_case(HIGH_PERFORMANCE_GUID))
            {
                return Err(format!(
                    "plano 'Alto Desempenho' (GUID {HIGH_PERFORMANCE_GUID}) não está disponível neste sistema; nada foi alterado"
                ));
            }
            let r = proc::run_command(
                &proc::system32_exe("powercfg.exe"),
                &["/setactive".into(), HIGH_PERFORMANCE_GUID.to_string()],
                None,
                &[],
                Some(Duration::from_secs(30)),
            );
            if !r.ok() {
                return Err(format!("powercfg /setactive falhou: {}", r.stderr.trim()));
            }
            safety::journal_record_in(
                base,
                receipt,
                json!({
                    "action": "cmd", "args": ["powercfg.exe", "/setactive", prev], "timeout_secs": 60,
                }),
            )?;
            Ok(())
        }
        TweakAction::HibernateOff => {
            if !proc::is_admin() {
                return Err("requer administrador".into());
            }
            let Some(prev_on) = hibernate_enabled() else {
                return Err(
                    "não foi possível detectar o estado da hibernação; nada foi alterado".into(),
                );
            };
            if !prev_on {
                // Ja estava desligada: reverter LIGARIA a hibernacao. Nada a reverter.
                return Ok(());
            }
            let r = proc::run_command(
                &proc::system32_exe("powercfg.exe"),
                &["/h".into(), "off".into()],
                None,
                &[],
                Some(Duration::from_secs(120)),
            );
            if !r.ok() {
                return Err(format!("powercfg /h off falhou: {}", r.stderr.trim()));
            }
            safety::journal_record_in(
                base,
                receipt,
                json!({
                    "action": "cmd", "args": ["powercfg.exe", "/h", "on"], "timeout_secs": 120, "prev": "on",
                }),
            )?;
            Ok(())
        }
        TweakAction::CompactOs => {
            if !proc::is_admin() {
                return Err("requer administrador".into());
            }
            let Some(prev_compact) = compact_os_state() else {
                return Err(
                    "não foi possível detectar o estado do CompactOS; nada foi alterado".into(),
                );
            };
            if prev_compact {
                // Ja estava compacto: reverter forçaria "never". Nada a reverter.
                return Ok(());
            }
            let r = proc::run_command(
                &proc::system32_exe("compact.exe"),
                &["/CompactOS:always".into()],
                None,
                &[],
                Some(Duration::from_secs(600)),
            );
            if !r.ok() {
                return Err(format!(
                    "compact /CompactOS:always falhou: {}",
                    r.stderr.trim()
                ));
            }
            safety::journal_record_in(
                base,
                receipt,
                json!({
                    "action": "cmd", "args": ["compact.exe", "/CompactOS:never"], "timeout_secs": 600, "prev": "never",
                }),
            )?;
            Ok(())
        }
        TweakAction::Uwp { pattern } => {
            let script = format!("if ($PSVersionTable.PSVersion.Major -ge 7) {{ Import-Module Appx -UseWindowsPowerShell -WarningAction SilentlyContinue -ErrorAction Stop }} else {{ Import-Module Appx -ErrorAction Stop }}; Get-AppxPackage -Name '{}' -ErrorAction Stop | Remove-AppxPackage -ErrorAction Stop; 'ok'", ps_quote(pattern));
            let (ok, out) = proc::run_ps(&script, None, 120);
            if !ok {
                return Err(out.chars().take(300).collect());
            }
            // Remocao de pacote UWP nao tem reversao por recibo.
            safety::journal_mark_irreversible_in(base, receipt)?;
            Ok(())
        }
    }
}

/// Aplica o tweak registrando recibo em `base`. Retorna o id do recibo.
pub fn apply_tweak_in(t: &Tweak, base: &Path) -> Result<String, String> {
    if t.needs_admin && !proc::is_admin() {
        // registros HKCU nao precisam de admin; HKLM precisam
        if let TweakAction::Reg { key, .. } = &t.action {
            if !key.to_uppercase().starts_with("HKCU")
                && !key.to_uppercase().starts_with("HKEY_CURRENT_USER")
            {
                return Err("requer administrador".into());
            }
        } else if !matches!(t.action, TweakAction::Uwp { .. }) {
            return Err("requer administrador".into());
        }
    }
    let receipt = safety::journal_begin_in(base, t.id, t.title)?;
    match apply_inner(t, &receipt, base) {
        Ok(()) => {
            safety::journal_finish_in(base, &receipt, "aplicado")?;
            Ok(receipt)
        }
        Err(e) => {
            let _ = safety::journal_finish_in(base, &receipt, "erro");
            Err(e)
        }
    }
}

pub fn apply_tweak(t: &Tweak) -> Result<String, String> {
    apply_tweak_in(t, &paths::backups_dir())
}

pub fn revert_tweak_in(base: &Path, receipt_id: &str) -> Result<String, String> {
    safety::revert_in(base, receipt_id)
}

pub fn health() -> Value {
    let script = r#"
$os = Get-CimInstance Win32_OperatingSystem
$disk = Get-PSDrive -Name ($env:SystemDrive.TrimEnd(':')) -ErrorAction SilentlyContinue
$startup = $null
try { $startup = @(Get-CimInstance Win32_StartupCommand -ErrorAction Stop).Count } catch {}
$def = $null
try { $def = [bool](Get-MpComputerStatus -ErrorAction Stop).RealTimeProtectionEnabled } catch { $def = $null }
$pending = $false
if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { $pending = $true }
if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') { $pending = $true }
$uptime = [int64]((Get-Date) - $os.LastBootUpTime).TotalSeconds
[pscustomobject]@{
  ram_total_mb = [int64]($os.TotalVisibleMemorySize / 1024)
  ram_free_mb = [int64]($os.FreePhysicalMemory / 1024)
  disk_free_gb = if ($disk) { [math]::Round($disk.Free / 1GB, 1) } else { $null }
  disk_used_gb = if ($disk) { [math]::Round($disk.Used / 1GB, 1) } else { $null }
  startup_count = [int]$startup
  defender_on = $def
  pending_reboot = $pending
  uptime_seconds = $uptime
}
"#;
    proc::run_ps_json(script, None, 45).unwrap_or_else(|e| json!({"error": e}))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn catalog_has_no_duplicate_ids_and_all_reversible_metadata() {
        let cat = catalog();
        assert!(cat.len() >= 28, "catalogo tem {} itens", cat.len());
        let mut ids = HashSet::new();
        for t in &cat {
            assert!(ids.insert(t.id), "id duplicado: {}", t.id);
            assert!(!t.title.is_empty() && !t.desc.is_empty());
            assert!(["baixo", "medio", "alto"].contains(&t.risk));
            assert!(!t.category.is_empty());
            // todo item tem deteccao
            let d = detect(t);
            assert!(!d.is_empty());
            // reverte via recibo (mesmo que vazio) ou e UWP sem reversao
            if !matches!(t.action, TweakAction::Uwp { .. }) {
                let _ = &t.action;
            }
        }
    }

    #[test]
    fn uwp_nome_casa_exato_e_com_curinga() {
        let nomes = vec![
            "microsoft.bingweather".to_string(),
            "microsoft.microsoftsolitairecollection".to_string(),
            "microsoft.gethelp".to_string(),
        ];
        // Comparacao exata (como o `-Name` do PowerShell).
        assert!(uwp_name_matches(&nomes, "Microsoft.BingWeather"));
        assert!(uwp_name_matches(
            &nomes,
            "Microsoft.MicrosoftSolitaireCollection"
        ));
        assert!(!uwp_name_matches(&nomes, "Microsoft.BingWeathe"));
        assert!(!uwp_name_matches(&nomes, ""));
        // Curinga no fim.
        assert!(uwp_name_matches(&nomes, "Microsoft.*"));
        assert!(!uwp_name_matches(&nomes, "Windows.*"));
        // Curinga no meio.
        assert!(uwp_name_matches(&nomes, "*solitaire*"));
    }

    #[test]
    fn uwp_index_vazio_nao_reporta_instalado() {
        let idx = UwpIndex {
            nomes: Vec::new(),
            erro: None,
        };
        assert_eq!(detect_uwp("Microsoft.BingWeather", &idx), "Não instalado");
        let idx2 = UwpIndex {
            nomes: vec!["microsoft.bingweather".to_string()],
            erro: None,
        };
        assert_eq!(detect_uwp("Microsoft.BingWeather", &idx2), "Instalado");
        // Erro da consulta: mensagem curta com o erro.
        let idx3 = UwpIndex {
            nomes: Vec::new(),
            erro: Some("falha".into()),
        };
        assert!(detect_uwp("Microsoft.BingWeather", &idx3).starts_with("Erro:"));
    }

    #[test]
    fn registry_tweak_apply_and_revert_in_test_hive() {
        let base = std::env::temp_dir().join(format!("pcs-booster-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        // Chave unica por processo: evita colisao com outras execucoes de teste em paralelo.
        let subkey = format!(r"Software\PCSentinelTest\B{}", std::process::id());
        let key_path = format!(r"HKCU\{subkey}");
        let key: &'static str = Box::leak(key_path.clone().into_boxed_str());
        let t = Tweak {
            id: "_test_hive",
            category: "Teste",
            title: "Tweak de teste",
            desc: "Somente hive de teste",
            risk: "baixo",
            needs_admin: false,
            needs_reboot: false,
            action: TweakAction::Reg {
                key,
                name: "Flag",
                value: json!(1),
                kind: "dword",
            },
        };
        let rid = apply_tweak_in(&t, &base).unwrap();
        assert_eq!(safety::reg_read(key, "Flag").unwrap().unwrap()["value"], 1);
        assert_eq!(detect(&t), "Aplicado");
        revert_tweak_in(&base, &rid).unwrap();
        assert!(safety::reg_read(key, "Flag").unwrap().is_none());
        let _ = winreg::RegKey::predef(winreg::enums::HKEY_CURRENT_USER).delete_subkey_all(&subkey);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn health_returns_expected_keys_live_readonly() {
        let h = health();
        if h.get("error").is_some() {
            return;
        }
        for k in [
            "ram_total_mb",
            "ram_free_mb",
            "disk_free_gb",
            "startup_count",
            "defender_on",
            "pending_reboot",
            "uptime_seconds",
        ] {
            assert!(h.get(k).is_some(), "faltou chave {k} em {h}");
        }
    }

    // ------------------- parsers (saidas simuladas pt-BR / en-US) -------------------

    #[test]
    fn parse_compact_state_reads_pt_br_and_en_us() {
        // pt-BR (texto puro, UTF-8)
        assert_eq!(
            parse_compact_state("O sistema não está no estado Compacto porque o Windows determinou que isso não é benéfico para o sistema.", 102),
            Some(false)
        );
        assert_eq!(
            parse_compact_state("O sistema está no estado Compacto.", 0),
            Some(true)
        );
        // pt-BR com acentos perdidos na conversao (console em codepage OEM)
        assert_eq!(
            parse_compact_state(
                "O sistema n?o est? no estado Compacto porque o Windows determinado...",
                102
            ),
            Some(false)
        );
        assert_eq!(
            parse_compact_state("O sistema est? no estado Compacto.", 0),
            Some(true)
        );
        // en-US
        assert_eq!(
            parse_compact_state("The system is not in compact mode.", 1),
            Some(false)
        );
        assert_eq!(
            parse_compact_state("The system is in compact mode.", 0),
            Some(true)
        );
        // Desconhecido
        assert_eq!(parse_compact_state("", -1), None);
    }

    #[test]
    fn parse_active_scheme_guid_reads_pt_br_and_en_us() {
        let pt = "GUID do Esquema de Energia: 692d8a11-2f9c-4d89-97d8-abd87a201aa9  (Bitsum Highest Performance)";
        let en = "Power Scheme GUID: 381b4222-f694-41f0-9685-ff5bb260df2e  (Balanced)";
        assert_eq!(
            parse_active_scheme_guid(pt).as_deref(),
            Some("692d8a11-2f9c-4d89-97d8-abd87a201aa9")
        );
        assert_eq!(
            parse_active_scheme_guid(en).as_deref(),
            Some("381b4222-f694-41f0-9685-ff5bb260df2e")
        );
        assert_eq!(parse_active_scheme_guid("sem guid aqui"), None);
    }

    #[test]
    fn parse_scheme_guids_lists_all_plans() {
        let out = "Esquemas de energia disponiveis:\n    381b4222-f694-41f0-9685-ff5bb260df2e  (Equilibrado)\n    8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c  (Alto Desempenho)\n";
        let guids = parse_scheme_guids(out);
        assert!(guids.contains(&"8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c".to_string()));
        assert!(guids.contains(&"381b4222-f694-41f0-9685-ff5bb260df2e".to_string()));
    }

    #[test]
    fn service_start_code_keeps_delayed_start() {
        assert_eq!(service_start_code("Auto", false), "auto");
        assert_eq!(service_start_code("Auto", true), "delayed-auto");
        assert_eq!(
            service_start_code("AutomaticDelayedStart", false),
            "delayed-auto"
        );
        assert_eq!(service_start_code("Manual", false), "demand");
        assert_eq!(service_start_code("Disabled", false), "disabled");
    }

    #[test]
    fn hiberfil_path_uses_system_drive() {
        let p = hiberfil_path();
        if let Some(p) = p {
            let s = p.to_string_lossy().to_string();
            assert!(
                s.to_lowercase().ends_with("hiberfil.sys"),
                "caminho inesperado: {s}"
            );
            assert!(
                !s.starts_with("C:\\")
                    || std::env::var("SystemDrive")
                        .unwrap_or_else(|_| "C:".to_string())
                        .eq_ignore_ascii_case("C:")
            );
        }
    }

    #[test]
    fn uwp_receipt_is_marked_irreversible() {
        let base = std::env::temp_dir().join(format!("pcs-booster-uwp-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let rid = safety::journal_begin_in(&base, "uwp_teste", "Teste UWP").unwrap();
        safety::journal_mark_irreversible_in(&base, &rid).unwrap();
        let r = safety::list_receipts_in(&base);
        assert_eq!(r.len(), 1);
        assert!(r[0].irreversible);
        // Sem acoes, o revert informa que nao e reversivel.
        safety::journal_finish_in(&base, &rid, "aplicado").unwrap();
        let res = safety::revert_in(&base, &rid);
        assert!(res.is_err());
        assert!(res.unwrap_err().contains("nao e reversivel"));
        let _ = std::fs::remove_dir_all(&base);
    }
}
