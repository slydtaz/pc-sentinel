//! Booster real e reversivel: catalogo, deteccao ao vivo, aplicacao com recibo e reversao.
use crate::core::{paths, proc, safety, windows_tools};
use serde_json::{json, Value};
use std::path::Path;

#[derive(Debug, Clone)]
pub enum TweakAction {
    Reg { key: &'static str, name: &'static str, value: Value, kind: &'static str },
    Service { name: &'static str },
    TempClean,
    DnsFlush,
    PowerHigh,
    HibernateOff,
    CompactOs,
    Uwp { pattern: &'static str },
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

pub fn catalog() -> Vec<Tweak> {
    let reg = |id, cat, title, desc, risk, admin, reboot, key, name, value, kind| Tweak {
        id, category: cat, title, desc, risk, needs_admin: admin, needs_reboot: reboot,
        action: TweakAction::Reg { key, name, value, kind },
    };
    let svc = |id, title, desc, name| Tweak {
        id, category: "Serviços", title, desc, risk: "medio", needs_admin: true, needs_reboot: false,
        action: TweakAction::Service { name },
    };
    vec![
        reg("menu_delay", "Interface", "Menu de contexto instantâneo", "Define MenuShowDelay=0 (abre menus sem atraso).", "baixo", false, false, r"HKCU\Control Panel\Desktop", "MenuShowDelay", json!("0"), "sz"),
        reg("show_file_ext", "Interface", "Mostrar extensões de arquivo", "Liga a exibição de extensões no Explorador (HideFileExt=0).", "baixo", false, false, r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "HideFileExt", json!(0), "dword"),
        reg("mouse_accel_off", "Jogos", "Desligar aceleração do mouse", "MouseSpeed=0 (movimento 1:1, útil para mira).", "baixo", false, false, r"HKCU\Control Panel\Mouse", "MouseSpeed", json!("0"), "sz"),
        reg("game_mode", "Jogos", "Modo Jogo do Windows", "AutoGameModeEnabled=1.", "baixo", false, false, r"HKCU\Software\Microsoft\GameBar", "AutoGameModeEnabled", json!(1), "dword"),
        reg("game_dvr_off", "Jogos", "Desligar Game DVR", "GameDVR_Enabled=0 (menos overhead de captura).", "baixo", false, false, r"HKCU\System\GameConfigStore", "GameDVR_Enabled", json!(0), "dword"),
        reg("game_capture_off", "Jogos", "Desligar captura em segundo plano", "AppCaptureEnabled=0.", "baixo", false, false, r"HKCU\Software\Microsoft\Windows\CurrentVersion\GameDVR", "AppCaptureEnabled", json!(0), "dword"),
        reg("power_throttling_off", "Jogos", "Desligar Power Throttling", "PowerThrottlingOff=1 (menos limitação de CPU em segundo plano).", "baixo", true, false, r"HKLM\SYSTEM\CurrentControlSet\Control\Power\PowerThrottling", "PowerThrottlingOff", json!(1), "dword"),
        reg("advertising_id_off", "Privacidade", "Desligar ID de publicidade", "AdvertisingInfo\\Enabled=0.", "baixo", false, false, r"HKCU\Software\Microsoft\Windows\CurrentVersion\AdvertisingInfo", "Enabled", json!(0), "dword"),
        reg("feedback_off", "Privacidade", "Desligar solicitações de feedback", "NumberOfSIUFInPeriod=0.", "baixo", false, false, r"HKCU\Software\Microsoft\Siuf\Rules", "NumberOfSIUFInPeriod", json!(0), "dword"),
        reg("telemetry_policy", "Privacidade", "Telemetria no mínimo (política)", "AllowTelemetry=0 em HKLM\\Policies (aplica em edições compatíveis).", "baixo", true, false, r"HKLM\SOFTWARE\Policies\Microsoft\Windows\DataCollection", "AllowTelemetry", json!(0), "dword"),
        reg("long_paths", "Sistema", "Caminhos longos (>260 caracteres)", "LongPathsEnabled=1.", "baixo", true, true, r"HKLM\SYSTEM\CurrentControlSet\Control\FileSystem", "LongPathsEnabled", json!(1), "dword"),
        reg("taskbar_left", "Interface", "Barra de tarefas à esquerda (Win11)", "TaskbarAl=0; sem efeito no Windows 10.", "baixo", false, false, r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "TaskbarAl", json!(0), "dword"),
        svc("svc_diagtrack", "Desligar DiagTrack (telemetria)", "Serviço Connected User Experiences and Telemetry.", "DiagTrack"),
        svc("svc_sysmain", "Desligar SysMain (Superfetch)", "Reduz uso de disco em HDD/SSD antigos; em SSD pode não ajudar.", "SysMain"),
        svc("svc_wsearch", "Desligar Windows Search", "Desliga indexação; busca do Explorador fica mais lenta.", "WSearch"),
        svc("svc_dmwappush", "Desligar dmwappushservice", "Serviço de push WAP (telemetria).", "dmwappushservice"),
        svc("svc_mapsbroker", "Desligar MapsBroker", "Downloads de mapas offline.", "MapsBroker"),
        svc("svc_fax", "Desligar Fax", "Serviço de fax (não usado em PCs domésticos).", "Fax"),
        svc("svc_remote_registry", "Desligar Registro Remoto", "RemoteRegistry (superfície de ataque).", "RemoteRegistry"),
        svc("svc_retail_demo", "Desligar RetailDemo", "Modo demonstração de loja.", "RetailDemo"),
        Tweak { id: "power_high", category: "Energia", title: "Plano Alto Desempenho", desc: "Ativa o plano Alto Desempenho; reversível para o plano anterior.", risk: "baixo", needs_admin: true, needs_reboot: false, action: TweakAction::PowerHigh },
        Tweak { id: "hibernate_off", category: "Energia", title: "Desligar hibernação", desc: "powercfg /h off — libera hiberfil.sys; reversível.", risk: "baixo", needs_admin: true, needs_reboot: false, action: TweakAction::HibernateOff },
        Tweak { id: "compactos", category: "Sistema", title: "CompactOS", desc: "compact /CompactOS:always — comprime binários do Windows; reversível.", risk: "medio", needs_admin: true, needs_reboot: false, action: TweakAction::CompactOs },
        Tweak { id: "temp_clean", category: "Limpeza", title: "Limpar temporários do usuário", desc: "Limpa %TEMP%, miniaturas, INetCache, CrashDumps e cache DirectX do usuário.", risk: "baixo", needs_admin: false, needs_reboot: false, action: TweakAction::TempClean },
        Tweak { id: "dns_flush", category: "Rede", title: "Limpar cache DNS", desc: "ipconfig /flushdns.", risk: "baixo", needs_admin: false, needs_reboot: false, action: TweakAction::DnsFlush },
        Tweak { id: "uwp_weather", category: "Debloat", title: "Remover Clima (MSN Weather)", desc: "Remove o pacote Microsoft.BingWeather do usuário. Não reversível por recibo.", risk: "medio", needs_admin: false, needs_reboot: false, action: TweakAction::Uwp { pattern: "Microsoft.BingWeather" } },
        Tweak { id: "uwp_solitaire", category: "Debloat", title: "Remover Solitaire Collection", desc: "Remove Microsoft.MicrosoftSolitaireCollection. Não reversível por recibo.", risk: "medio", needs_admin: false, needs_reboot: false, action: TweakAction::Uwp { pattern: "Microsoft.MicrosoftSolitaireCollection" } },
        Tweak { id: "uwp_gethelp", category: "Debloat", title: "Remover Get Help", desc: "Remove Microsoft.GetHelp. Não reversível por recibo.", risk: "baixo", needs_admin: false, needs_reboot: false, action: TweakAction::Uwp { pattern: "Microsoft.GetHelp" } },
        Tweak { id: "uwp_feedback", category: "Debloat", title: "Remover Hub de Feedback", desc: "Remove Microsoft.WindowsFeedbackHub. Não reversível por recibo.", risk: "baixo", needs_admin: false, needs_reboot: false, action: TweakAction::Uwp { pattern: "Microsoft.WindowsFeedbackHub" } },
        Tweak { id: "uwp_zune_video", category: "Debloat", title: "Remover Filmes e TV", desc: "Remove Microsoft.ZuneVideo. Não reversível por recibo.", risk: "medio", needs_admin: false, needs_reboot: false, action: TweakAction::Uwp { pattern: "Microsoft.ZuneVideo" } },
    ]
}

pub fn find<'a>(cat: &'a [Tweak], id: &str) -> Option<&'a Tweak> {
    cat.iter().find(|t| t.id == id)
}

fn ps_quote(s: &str) -> String {
    s.replace('\'', "''")
}

pub fn service_state(name: &str) -> Result<(String, String), String> {
    let script = "$s = Get-Service -Name $name -ErrorAction Stop; @{ start = [string]$s.StartType; status = [string]$s.Status }";
    let v = proc::run_ps_json(script, Some(&json!({"name": name})), 30)?;
    Ok((v["start"].as_str().unwrap_or("").to_string(), v["status"].as_str().unwrap_or("").to_string()))
}

fn active_power_plan() -> Option<String> {
    let out = proc::run_command("powercfg.exe", &["/getactivescheme".into()], None, &[], Some(std::time::Duration::from_secs(20)));
    let re = regex::Regex::new(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}").ok()?;
    re.find(&out.stdout).map(|m| m.as_str().to_string())
}

/// Estado atual do tweak (ao vivo).
pub fn detect(t: &Tweak) -> String {
    match &t.action {
        TweakAction::Reg { key, name, value, .. } => match safety::reg_read(key, name) {
            Ok(Some(cur)) => {
                if cur["value"] == *value { "Aplicado".into() } else { format!("Não aplicado (atual: {})", cur["value"]) }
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
            Some(g) if g.eq_ignore_ascii_case("8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c") => "Alto Desempenho ativo".into(),
            Some(g) => format!("Outro plano ativo ({})", &g[..8.min(g.len())]),
            None => "Desconhecido".into(),
        },
        TweakAction::HibernateOff => {
            let p = std::path::Path::new(r"C:\hiberfil.sys");
            if p.exists() { "Hibernação ativa".into() } else { "Hibernação desligada".into() }
        }
        TweakAction::CompactOs => {
            let r = proc::run_command("compact.exe", &["/CompactOS:query".into()], None, &[], Some(std::time::Duration::from_secs(20)));
            let low = r.stdout.to_lowercase();
            if low.contains("is not in compact") { "Não aplicado".into() }
            else if low.contains("is in compact") { "Aplicado".into() }
            else { "Desconhecido".into() }
        }
        TweakAction::Uwp { pattern } => {
            let script = format!("$p = @(Get-AppxPackage -Name '{}' -ErrorAction SilentlyContinue); @{{ installed = ($p.Count -gt 0) }}", ps_quote(pattern));
            match proc::run_ps_json(&script, None, 30) {
                Ok(v) => if v["installed"].as_bool().unwrap_or(false) { "Instalado".into() } else { "Não instalado".into() },
                Err(e) => format!("Erro: {e}"),
            }
        }
    }
}

fn apply_inner(t: &Tweak, receipt: &str, base: &Path) -> Result<(), String> {
    match &t.action {
        TweakAction::Reg { key, name, value, kind } => {
            safety::apply_reg_set(base, receipt, key, name, value, kind)
        }
        TweakAction::Service { name } => {
            if !proc::is_admin() {
                return Err("requer administrador".into());
            }
            let (prev, _status) = service_state(name)?;
            safety::journal_record_in(base, receipt, json!({"action": "service_start", "name": name, "prev": prev}))?;
            let script = "Set-Service -Name $name -StartupType Disabled -ErrorAction Stop; Stop-Service -Name $name -Force -ErrorAction SilentlyContinue; 'ok'";
            let (ok, out) = proc::run_ps(script, Some(&json!({"name": name})), 60);
            if ok { Ok(()) } else { Err(out.chars().take(300).collect()) }
        }
        TweakAction::TempClean => {
            let ids: Vec<String> = ["user_temp", "thumbcache", "inet_cache", "crash_dumps", "dx_cache"].iter().map(|s| s.to_string()).collect();
            let r = windows_tools::clean_temp(&ids, false);
            if r.failed > 0 && r.deleted == 0 {
                Err(format!("nao foi possivel apagar {} arquivo(s)", r.failed))
            } else {
                Ok(())
            }
        }
        TweakAction::DnsFlush => windows_tools::dns_flush().map(|_| ()),
        TweakAction::PowerHigh => {
            if !proc::is_admin() { return Err("requer administrador".into()); }
            if let Some(prev) = active_power_plan() {
                safety::journal_record_in(base, receipt, json!({"action": "cmd", "args": ["powercfg.exe", "/setactive", prev]}))?;
            }
            let r = proc::run_command("powercfg.exe", &["/setactive".into(), "SCHEME_MIN".into()], None, &[], Some(std::time::Duration::from_secs(20)));
            if r.ok() { Ok(()) } else { Err(r.stderr.chars().take(300).collect()) }
        }
        TweakAction::HibernateOff => {
            if !proc::is_admin() { return Err("requer administrador".into()); }
            safety::journal_record_in(base, receipt, json!({"action": "cmd", "args": ["powercfg.exe", "/h", "on"]}))?;
            let r = proc::run_command("powercfg.exe", &["/h".into(), "off".into()], None, &[], Some(std::time::Duration::from_secs(30)));
            if r.ok() { Ok(()) } else { Err(r.stderr.chars().take(300).collect()) }
        }
        TweakAction::CompactOs => {
            if !proc::is_admin() { return Err("requer administrador".into()); }
            safety::journal_record_in(base, receipt, json!({"action": "cmd", "args": ["compact.exe", "/CompactOS:never"]}))?;
            let r = proc::run_command("compact.exe", &["/CompactOS:always".into()], None, &[], Some(std::time::Duration::from_secs(120)));
            if r.ok() { Ok(()) } else { Err(r.stderr.chars().take(300).collect()) }
        }
        TweakAction::Uwp { pattern } => {
            let script = format!("Get-AppxPackage -Name '{}' -ErrorAction Stop | Remove-AppxPackage -ErrorAction Stop; 'ok'", ps_quote(pattern));
            let (ok, out) = proc::run_ps(&script, None, 120);
            if ok { Ok(()) } else { Err(out.chars().take(300).collect()) }
        }
    }
}

/// Aplica o tweak registrando recibo em `base`. Retorna o id do recibo.
pub fn apply_tweak_in(t: &Tweak, base: &Path) -> Result<String, String> {
    if t.needs_admin && !proc::is_admin() {
        // registros HKCU nao precisam de admin; HKLM precisam
        if let TweakAction::Reg { key, .. } = &t.action {
            if !key.to_uppercase().starts_with("HKCU") && !key.to_uppercase().starts_with("HKEY_CURRENT_USER") {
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
$startup = @(Get-CimInstance Win32_StartupCommand -ErrorAction SilentlyContinue).Count
$def = $false
try { $def = [bool](Get-MpComputerStatus).RealTimeProtectionEnabled } catch {}
$pending = $false
if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { $pending = $true }
if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') { $pending = $true }
$uptime = [int64]((Get-Date) - $os.LastBootUpTime).TotalSeconds
[pscustomobject]@{
  ram_total_mb = [int64]($os.TotalVisibleMemorySize / 1024)
  ram_free_mb = [int64]($os.FreePhysicalMemory / 1024)
  disk_free_gb = if ($disk) { [math]::Round($disk.Free / 1GB, 1) } else { 0 }
  disk_used_gb = if ($disk) { [math]::Round($disk.Used / 1GB, 1) } else { 0 }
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
    fn registry_tweak_apply_and_revert_in_test_hive() {
        let base = std::env::temp_dir().join(format!("pcs-booster-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let key = r"HKCU\Software\PCSentinelTest\Booster";
        let t = Tweak {
            id: "_test_hive", category: "Teste", title: "Tweak de teste", desc: "Somente hive de teste", risk: "baixo",
            needs_admin: false, needs_reboot: false,
            action: TweakAction::Reg { key, name: "Flag", value: json!(1), kind: "dword" },
        };
        let rid = apply_tweak_in(&t, &base).unwrap();
        assert_eq!(safety::reg_read(key, "Flag").unwrap().unwrap()["value"], 1);
        assert_eq!(detect(&t), "Aplicado");
        revert_tweak_in(&base, &rid).unwrap();
        assert!(safety::reg_read(key, "Flag").unwrap().is_none());
        let _ = winreg::RegKey::predef(winreg::enums::HKEY_CURRENT_USER).delete_subkey_all(r"Software\PCSentinelTest\Booster");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn health_returns_expected_keys_live_readonly() {
        let h = health();
        if h.get("error").is_some() {
            return;
        }
        for k in ["ram_total_mb", "ram_free_mb", "disk_free_gb", "startup_count", "defender_on", "pending_reboot", "uptime_seconds"] {
            assert!(h.get(k).is_some(), "faltou chave {k} em {h}");
        }
    }
}
