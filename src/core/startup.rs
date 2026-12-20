//! Gerenciador de programas de inicializacao do Windows.
//!
//! Le (somente leitura) as chaves `Run` do usuario e da maquina, o estado
//! `StartupApproved` (habilitado/desabilitado) e as pastas de inicializacao.
//!
//! O **toggle nunca apaga o valor `Run`**: ele grava apenas o valor binario
//! de `StartupApproved` (12 bytes), que e o mecanismo oficial do Windows para
//! desabilitar um item de inicializacao sem desinstalar o programa. Cada
//! alteracao gera um recibo em `safety` (reversivel).
use crate::core::safety;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// Onde o item de inicializacao esta.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum StartupScope {
    /// Somente este usuario (HKCU).
    Usuario,
    /// Todos os usuarios do PC (HKLM) — exige administrador.
    Maquina,
    /// Pasta de inicializacao do usuario/comum.
    Pasta,
}

impl StartupScope {
    /// Rotulo curto em pt-BR.
    pub fn label(&self) -> &'static str {
        match self {
            StartupScope::Usuario => "Usuário",
            StartupScope::Maquina => "Máquina",
            StartupScope::Pasta => "Pasta",
        }
    }
}

/// Um programa que roda na inicializacao.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StartupItem {
    /// Id estavel (ex.: "hkcu:Run:MeuApp").
    pub id: String,
    pub scope: StartupScope,
    /// Nome exibido (o nome do valor no registro ou o arquivo da pasta).
    pub name: String,
    /// Comando completo (como esta no registro).
    pub command: String,
    /// Esta habilitado para iniciar?
    pub enabled: bool,
    /// Caminho da chave de registro (ou da pasta) de origem.
    pub source: String,
    /// Nome do valor no registro (vazio para itens de pasta).
    pub value_name: String,
    /// O item pode ser ligado/desligado pelo app?
    pub can_toggle: bool,
}

/// Valor binario de `StartupApproved` para um item **habilitado** (12 bytes).
pub fn enabled_bytes() -> Vec<u8> {
    let mut v = vec![0u8; 12];
    v[0] = 0x02;
    v
}

/// Valor binario de `StartupApproved` para um item **desabilitado** (12 bytes).
pub fn disabled_bytes() -> Vec<u8> {
    let mut v = vec![0u8; 12];
    v[0] = 0x03;
    v
}

/// O item esta habilitado, dado o valor bruto de `StartupApproved`?
///
/// Heuristica do Windows: o primeiro byte com o bit menos significativo
/// ligado (`& 1`) significa **desabilitado**. Valor ausente = habilitado.
pub fn is_enabled(approved: Option<&[u8]>) -> bool {
    match approved {
        None => true,
        Some(bytes) => match bytes.first() {
            None => true,
            Some(b) => (b & 1) == 0,
        },
    }
}

/// Separa o executavel do comando (ex.: `"C:\App\a.exe" -min`).
///
/// Devolve `(executavel, argumentos)`.
pub fn parse_command_line(cmd: &str) -> (String, String) {
    let t = cmd.trim();
    if t.is_empty() {
        return (String::new(), String::new());
    }
    if let Some(rest) = t.strip_prefix('"') {
        if let Some(pos) = rest.find('"') {
            let exe = format!("\"{}\"", &rest[..pos]);
            let args = rest[pos + 1..].trim().to_string();
            return (exe, args);
        }
    }
    // Sem aspas: corta no primeiro espaço.
    match t.find(' ') {
        Some(pos) => (t[..pos].to_string(), t[pos..].trim().to_string()),
        None => (t.to_string(), String::new()),
    }
}

/// Hexadecimal de um buffer (para gravar via `safety::reg_set`).
pub fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Bytes a partir de hexadecimal.
pub fn from_hex(hex: &str) -> Option<Vec<u8>> {
    let h: String = hex.chars().filter(|c| !c.is_whitespace()).collect();
    if h.len() % 2 != 0 {
        return None;
    }
    (0..h.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&h[i..i + 2], 16).ok())
        .collect()
}

// ------------------------------ Leitura ------------------------------

/// Chave `Run` do usuario.
pub const KEY_RUN_HKCU: &str = r"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run";
/// Chave `Run` da maquina.
pub const KEY_RUN_HKLM: &str = r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
/// Chave `StartupApproved\Run` do usuario.
pub const KEY_APPROVED_HKCU: &str =
    r"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run";
/// Chave `StartupApproved\Run` da maquina.
pub const KEY_APPROVED_HKLM: &str =
    r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run";

/// Pasta de inicializacao do usuario.
pub fn startup_folder_user() -> PathBuf {
    let appdata = std::env::var("APPDATA").unwrap_or_default();
    PathBuf::from(appdata)
        .join("Microsoft")
        .join("Windows")
        .join("Start Menu")
        .join("Programs")
        .join("Startup")
}

/// Pasta de inicializacao comum (todos os usuarios).
pub fn startup_folder_common() -> PathBuf {
    let pd = std::env::var("ProgramData").unwrap_or_default();
    PathBuf::from(pd)
        .join("Microsoft")
        .join("Windows")
        .join("Start Menu")
        .join("Programs")
        .join("Startup")
}

/// Le os valores de uma chave `Run` (somente leitura).
fn read_run_values(key_path: &str) -> Vec<(String, String)> {
    let Ok((root, sub)) = safety::split_key_path(key_path) else {
        return Vec::new();
    };
    let Ok(hkey) = safety::parse_root(&root) else {
        return Vec::new();
    };
    use winreg::enums::*;
    let Ok(key) = hkey.open_subkey_with_flags(&sub, KEY_READ) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (name, value) in key.enum_values().flatten() {
        if value.vtype != REG_SZ {
            continue;
        }
        let Some(s) = decode_utf16(&value.bytes) else {
            continue;
        };
        if s.trim().is_empty() {
            continue;
        }
        out.push((name, s));
    }
    out.sort_by_key(|a| a.0.to_lowercase());
    out
}

/// Decodifica bytes UTF-16 (o `REG_SZ` do Windows) em texto.
fn decode_utf16(bytes: &[u8]) -> Option<String> {
    let mut b = bytes.to_vec();
    while b.len() >= 2 && b[b.len() - 2] == 0 && b[b.len() - 1] == 0 {
        b.truncate(b.len() - 2);
    }
    if b.is_empty() {
        return Some(String::new());
    }
    if b.len() % 2 != 0 {
        return None;
    }
    let units: Vec<u16> = b
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    Some(String::from_utf16_lossy(&units))
}

/// Le o valor bruto de `StartupApproved` (12 bytes).
fn read_approved(key_path: &str, value_name: &str) -> Option<Vec<u8>> {
    let Ok((root, sub)) = safety::split_key_path(key_path) else {
        return None;
    };
    let Ok(hkey) = safety::parse_root(&root) else {
        return None;
    };
    use winreg::enums::*;
    let Ok(key) = hkey.open_subkey_with_flags(&sub, KEY_READ) else {
        return None;
    };
    for (name, value) in key.enum_values().flatten() {
        if name.eq_ignore_ascii_case(value_name) {
            if value.vtype != REG_BINARY {
                return None;
            }
            return Some(value.bytes);
        }
    }
    None
}

/// Verifica se um item corresponde aos filtros locais da lista de inicialização.
pub fn matches_filter(item: &StartupItem, query: &str, enabled: Option<bool>) -> bool {
    if enabled.is_some_and(|state| item.enabled != state) {
        return false;
    }

    let query = query.trim().to_lowercase();
    query.is_empty()
        || [
            item.name.as_str(),
            item.command.as_str(),
            item.scope.label(),
            item.source.as_str(),
        ]
        .iter()
        .any(|field| field.to_lowercase().contains(&query))
}

/// Lista os programas de inicializacao (leitura; nunca escreve).
pub fn list() -> Vec<StartupItem> {
    let mut out: Vec<StartupItem> = Vec::new();

    for (scope, run_key, approved_key, prefix) in [
        (
            StartupScope::Usuario,
            KEY_RUN_HKCU,
            KEY_APPROVED_HKCU,
            "hkcu",
        ),
        (
            StartupScope::Maquina,
            KEY_RUN_HKLM,
            KEY_APPROVED_HKLM,
            "hklm",
        ),
    ] {
        for (name, command) in read_run_values(run_key) {
            let approved = read_approved(approved_key, &name);
            out.push(StartupItem {
                id: format!("{prefix}:Run:{name}"),
                scope,
                name: name.clone(),
                command: command.clone(),
                enabled: is_enabled(approved.as_deref()),
                source: run_key.to_string(),
                value_name: name,
                can_toggle: true,
            });
        }
    }

    // Pastas de inicializacao (apenas listadas: nao ha chave para marcar).
    for (scope, folder) in [
        (StartupScope::Pasta, startup_folder_user()),
        (StartupScope::Pasta, startup_folder_common()),
    ] {
        let Ok(rd) = std::fs::read_dir(&folder) else {
            continue;
        };
        let mut entries: Vec<_> = rd.flatten().collect();
        entries.sort_by_key(|e| e.file_name());
        for e in entries {
            let path = e.path();
            let Some(fname) = path.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if fname.starts_with('.') || fname.eq_ignore_ascii_case("desktop.ini") {
                continue;
            }
            out.push(StartupItem {
                id: format!("pasta:{}:{}", folder.display(), fname),
                scope,
                name: fname.to_string(),
                command: path.display().to_string(),
                enabled: true,
                source: folder.display().to_string(),
                value_name: String::new(),
                can_toggle: false,
            });
        }
    }
    out
}

/// Resultado de uma alteracao de inicializacao.
#[derive(Debug, Clone, Default)]
pub struct ToggleResult {
    /// Habilitado agora?
    pub enabled: bool,
    /// Recibo gerado (para reverter pelo Booster).
    pub receipt_id: String,
    /// Valor anterior (hex) — `None` quando o valor nao existia.
    pub previous: Option<String>,
}

/// Liga ou desliga um item de inicializacao.
///
/// **Nunca apaga o valor `Run`**: grava apenas o `StartupApproved`.
/// A operacao e reversivel (recibo em `safety`).
pub fn set_enabled(item: &StartupItem, enabled: bool) -> Result<ToggleResult, String> {
    if !item.can_toggle {
        return Err("este item não pode ser alterado pelo app".into());
    }
    if item.scope == StartupScope::Maquina && !crate::core::proc::is_admin() {
        return Err("alterar a inicialização da máquina exige administrador".into());
    }
    let approved_key = match item.scope {
        StartupScope::Usuario => KEY_APPROVED_HKCU,
        StartupScope::Maquina => KEY_APPROVED_HKLM,
        StartupScope::Pasta => return Err("itens de pasta não podem ser alterados".into()),
    };
    let anterior = read_approved(approved_key, &item.value_name);
    let novo = if enabled {
        enabled_bytes()
    } else {
        disabled_bytes()
    };
    // Recibo: guarda o valor anterior (ou a ausencia dele) para reverter.
    let receipt_id = safety::journal_begin(
        "startup",
        &format!(
            "{} — {}",
            if enabled { "Habilitar" } else { "Desabilitar" },
            item.name
        ),
    )?;
    let _ = safety::journal_record(
        &receipt_id,
        serde_json::json!({
            "op": "startup_approved",
            "chave": approved_key,
            "valor": item.value_name,
            "anterior_hex": anterior.as_ref().map(|b| to_hex(b)),
            "novo_hex": to_hex(&novo),
            "item": item.command,
        }),
    );
    let r = safety::reg_set(
        approved_key,
        &item.value_name,
        &serde_json::json!(to_hex(&novo)),
        "binary",
    );
    match r {
        Ok(()) => {
            let _ = safety::journal_finish(&receipt_id, "aplicado");
            Ok(ToggleResult {
                enabled,
                receipt_id,
                previous: anterior.map(|b| to_hex(&b)),
            })
        }
        Err(e) => {
            let _ = safety::journal_finish(&receipt_id, "falhou");
            Err(e)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn estado_desligado_e_ligado_pelo_primeiro_byte() {
        // Ausente = habilitado.
        assert!(is_enabled(None));
        // 0x02 (par) = habilitado; 0x03 (impar) = desabilitado.
        assert!(is_enabled(Some(&enabled_bytes())));
        assert!(!is_enabled(Some(&disabled_bytes())));
        // Bit menos significativo = 1 -> desabilitado.
        assert!(!is_enabled(Some(&[0x03, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])));
        assert!(is_enabled(Some(&[0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])));
        // Valor vazio: habilitado (nao ha informacao de bloqueio).
        assert!(is_enabled(Some(&[])));
    }

    #[test]
    fn bytes_de_ligado_e_desliggado_tem_12_bytes() {
        let on = enabled_bytes();
        let off = disabled_bytes();
        assert_eq!(on.len(), 12);
        assert_eq!(off.len(), 12);
        assert_eq!(on[0], 0x02);
        assert_eq!(off[0], 0x03);
        assert!(on[1..].iter().all(|b| *b == 0));
    }

    #[test]
    fn hexadecimal_faz_roundtrip() {
        let b = disabled_bytes();
        let hex = to_hex(&b);
        assert_eq!(hex.len(), 24);
        assert_eq!(from_hex(&hex).unwrap(), b);
        assert!(from_hex("abc").is_none());
    }

    #[test]
    fn separa_executavel_e_argumentos() {
        let (exe, args) = parse_command_line(r#""C:\Program Files\App\app.exe" --minimized"#);
        assert_eq!(exe, r#""C:\Program Files\App\app.exe""#);
        assert_eq!(args, "--minimized");
        let (exe2, args2) = parse_command_line(r"C:\App\app.exe -s");
        assert_eq!(exe2, r"C:\App\app.exe");
        assert_eq!(args2, "-s");
        let (exe3, args3) = parse_command_line("  ");
        assert!(exe3.is_empty());
        assert!(args3.is_empty());
    }

    #[test]
    fn filtro_de_inicializacao_busca_nome_comando_escopo_e_estado() {
        let item = StartupItem {
            id: "hkcu:Run:Editor".into(),
            scope: StartupScope::Usuario,
            name: "Editor".into(),
            command: r#""C:\Apps\Editor\editor.exe" --background"#.into(),
            enabled: true,
            source: KEY_RUN_HKCU.into(),
            value_name: "Editor".into(),
            can_toggle: true,
        };

        assert!(matches_filter(&item, "edit", None));
        assert!(matches_filter(&item, "EDITOR.EXE", Some(true)));
        assert!(matches_filter(&item, "usuário", None));
        assert!(matches_filter(&item, "software\\microsoft\\windows", None));
        assert!(!matches_filter(&item, "editor", Some(false)));
        assert!(matches_filter(&item, "  ", Some(true)));
    }

    #[test]
    fn item_de_pasta_nao_pode_ser_alterado() {
        let item = StartupItem {
            id: "pasta:x:y".into(),
            scope: StartupScope::Pasta,
            name: "y".into(),
            command: "C:\\x".into(),
            enabled: true,
            source: "C:\\x".into(),
            value_name: String::new(),
            can_toggle: false,
        };
        assert!(set_enabled(&item, false).is_err());
    }
}
