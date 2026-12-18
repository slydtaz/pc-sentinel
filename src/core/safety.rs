//! Diario de alteracoes (recibos) e reversao.
use chrono::Local;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, OnceLock};

use crate::core::paths;
use crate::core::proc;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Receipt {
    pub id: String,
    pub tweak_id: String,
    pub title: String,
    pub status: String,
    pub started_at: String,
    pub finished_at: Option<String>,
    #[serde(default)]
    pub actions: Vec<Value>,
    /// `true` quando a alteracao nao tem reversao automatica (ex.: remocao de pacote UWP).
    #[serde(default)]
    pub irreversible: bool,
    /// Erros da ultima reversao parcial (diagnostico; nao impede nova tentativa).
    #[serde(default)]
    pub revert_errors: Vec<String>,
}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() < 120
        && !id.contains("..")
        && !id.contains('/')
        && !id.contains('\\')
        && !id.contains(':')
}

// ------------------------- Lock do diario -------------------------

/// Serializa as operacoes de recibo dentro do processo (read-modify-write do journal).
static JOURNAL_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

fn journal_guard() -> MutexGuard<'static, ()> {
    JOURNAL_LOCK
        .get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

// ------------------------- Journal -------------------------

/// Grava o journal de forma atomica (arquivo temporario + rename).
/// `write_journal_locked` assume que o lock global ja esta reservado.
fn write_journal_locked(base: &Path, receipt: &Receipt) -> Result<(), String> {
    let dir = base.join(&receipt.id);
    std::fs::create_dir_all(&dir).map_err(|e| format!("criar pasta do recibo: {e}"))?;
    let text =
        serde_json::to_string_pretty(receipt).map_err(|e| format!("serializar recibo: {e}"))?;
    let final_path = dir.join("journal.json");
    static TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp = dir.join(format!("journal.json.tmp-{}-{seq}", std::process::id()));
    {
        use std::io::Write;
        let mut f =
            std::fs::File::create(&tmp).map_err(|e| format!("criar journal temporario: {e}"))?;
        f.write_all(text.as_bytes())
            .map_err(|e| format!("gravar journal temporario: {e}"))?;
        let _ = f.sync_all();
    }
    std::fs::rename(&tmp, &final_path).map_err(|e| format!("renomear journal: {e}"))?;
    Ok(())
}

fn write_journal(base: &Path, receipt: &Receipt) -> Result<(), String> {
    let _g = journal_guard();
    write_journal_locked(base, receipt)
}

fn read_journal_locked(base: &Path, receipt_id: &str) -> Result<Receipt, String> {
    if !valid_id(receipt_id) {
        return Err("recibo invalido".into());
    }
    let p = base.join(receipt_id).join("journal.json");
    let text = std::fs::read_to_string(&p).map_err(|e| format!("recibo nao encontrado: {e}"))?;
    serde_json::from_str::<Receipt>(&text).map_err(|e| format!("journal invalido: {e}"))
}

fn read_journal(base: &Path, receipt_id: &str) -> Result<Receipt, String> {
    let _g = journal_guard();
    read_journal_locked(base, receipt_id)
}

/// Cria atomicamente a pasta do recibo (sem corrida entre processos).
fn reserve_receipt_dir(base: &Path, tweak_id: &str) -> Result<(String, PathBuf), String> {
    let clean: String = tweak_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let stamp = Local::now().format("%Y%m%d-%H%M%S").to_string();
    let mut n: u32 = 0;
    loop {
        let id = if n == 0 {
            format!("{stamp}-{clean}")
        } else {
            format!("{stamp}-{clean}-{n}")
        };
        let dir = base.join(&id);
        match std::fs::create_dir(&dir) {
            Ok(()) => return Ok((id, dir)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                n += 1;
                if n > 9999 {
                    return Err("nao foi possivel reservar um id unico de recibo".into());
                }
            }
            Err(e) => return Err(format!("criar pasta do recibo: {e}")),
        }
    }
}

pub fn journal_begin_in(base: &Path, tweak_id: &str, title: &str) -> Result<String, String> {
    let _g = journal_guard();
    std::fs::create_dir_all(base).map_err(|e| format!("criar pasta de recibos: {e}"))?;
    // A pasta e criada de forma atomica: dois recibos nunca dividem o mesmo id.
    let (id, _dir) = reserve_receipt_dir(base, tweak_id)?;
    let receipt = Receipt {
        id: id.clone(),
        tweak_id: tweak_id.to_string(),
        title: title.to_string(),
        status: "em_andamento".into(),
        started_at: Local::now().to_rfc3339(),
        finished_at: None,
        actions: Vec::new(),
        irreversible: false,
        revert_errors: Vec::new(),
    };
    write_journal_locked(base, &receipt)?;
    Ok(id)
}

pub fn journal_begin(tweak_id: &str, title: &str) -> Result<String, String> {
    journal_begin_in(&paths::backups_dir(), tweak_id, title)
}

pub fn journal_record_in(base: &Path, receipt_id: &str, action: Value) -> Result<(), String> {
    let _g = journal_guard();
    let mut r = read_journal_locked(base, receipt_id)?;
    r.actions.push(action);
    write_journal_locked(base, &r)
}

pub fn journal_record(receipt_id: &str, action: Value) -> Result<(), String> {
    journal_record_in(&paths::backups_dir(), receipt_id, action)
}

pub fn journal_finish_in(base: &Path, receipt_id: &str, status: &str) -> Result<(), String> {
    let _g = journal_guard();
    let mut r = read_journal_locked(base, receipt_id)?;
    r.status = status.to_string();
    r.finished_at = Some(Local::now().to_rfc3339());
    write_journal_locked(base, &r)
}

pub fn journal_finish(receipt_id: &str, status: &str) -> Result<(), String> {
    journal_finish_in(&paths::backups_dir(), receipt_id, status)
}

/// Marca o recibo como nao reversivel automaticamente (ex.: remocao de pacote UWP).
pub fn journal_mark_irreversible_in(base: &Path, receipt_id: &str) -> Result<(), String> {
    let _g = journal_guard();
    let mut r = read_journal_locked(base, receipt_id)?;
    r.irreversible = true;
    write_journal_locked(base, &r)
}

// ------------------------- Registro (winreg) -------------------------

pub fn parse_root(root: &str) -> Result<winreg::RegKey, String> {
    use winreg::enums::*;
    use winreg::RegKey;
    match root.to_ascii_uppercase().as_str() {
        "HKCU" | "HKEY_CURRENT_USER" => Ok(RegKey::predef(HKEY_CURRENT_USER)),
        "HKLM" | "HKEY_LOCAL_MACHINE" => Ok(RegKey::predef(HKEY_LOCAL_MACHINE)),
        "HKCR" | "HKEY_CLASSES_ROOT" => Ok(RegKey::predef(HKEY_CLASSES_ROOT)),
        "HKU" | "HKEY_USERS" => Ok(RegKey::predef(HKEY_USERS)),
        "HKCC" | "HKEY_CURRENT_CONFIG" => Ok(RegKey::predef(HKEY_CURRENT_CONFIG)),
        _ => Err(format!("raiz de registro desconhecida: {root}")),
    }
}

pub fn split_key_path(key_path: &str) -> Result<(String, String), String> {
    let mut parts = key_path.splitn(2, '\\');
    let root = parts.next().unwrap_or("").to_string();
    let sub = parts.next().unwrap_or("").to_string();
    if root.is_empty() || sub.is_empty() {
        return Err(format!("caminho de registro invalido: {key_path}"));
    }
    Ok((root, sub))
}

// Codigos de tipo de valor do registro (iguais aos `REG_*` do Windows).
const REG_NONE: u32 = 0;
const REG_SZ: u32 = 1;
const REG_EXPAND_SZ: u32 = 2;
const REG_BINARY: u32 = 3;
const REG_DWORD: u32 = 4;
const REG_QWORD: u32 = 11;
const REG_MULTI_SZ: u32 = 7;

/// Converte o codigo numerico do tipo de registro no enum do `winreg`.
fn reg_type_from_code(code: u32) -> Option<winreg::enums::RegType> {
    use winreg::enums::RegType::*;
    Some(match code {
        0 => REG_NONE,
        1 => REG_SZ,
        2 => REG_EXPAND_SZ,
        3 => REG_BINARY,
        4 => REG_DWORD,
        5 => REG_DWORD_BIG_ENDIAN,
        6 => REG_LINK,
        7 => REG_MULTI_SZ,
        8 => REG_RESOURCE_LIST,
        9 => REG_FULL_RESOURCE_DESCRIPTOR,
        10 => REG_RESOURCE_REQUIREMENTS_LIST,
        11 => REG_QWORD,
        _ => return None,
    })
}

/// Nome logico do tipo de registro (usado no recibo).
fn reg_kind_name(vtype: u32) -> &'static str {
    match vtype {
        REG_SZ => "sz",
        REG_EXPAND_SZ => "expand_sz",
        REG_DWORD => "dword",
        REG_QWORD => "qword",
        REG_MULTI_SZ => "multi_sz",
        REG_BINARY => "binary",
        REG_NONE => "none",
        _ => "raw",
    }
}

fn decode_reg_string(bytes: &[u8]) -> String {
    let mut u16s = Vec::with_capacity(bytes.len() / 2);
    for ch in bytes.chunks_exact(2) {
        u16s.push(u16::from_le_bytes([ch[0], ch[1]]));
    }
    while u16s.last() == Some(&0) {
        u16s.pop();
    }
    String::from_utf16_lossy(&u16s)
}

/// Decodifica um `REG_MULTI_SZ` (strings separadas por NUL, terminadas em NUL).
fn decode_reg_multi_sz(bytes: &[u8]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut cur: Vec<u16> = Vec::new();
    for ch in bytes.chunks_exact(2) {
        let c = u16::from_le_bytes([ch[0], ch[1]]);
        if c == 0 {
            if !cur.is_empty() {
                out.push(String::from_utf16_lossy(&cur));
                cur.clear();
            }
        } else {
            cur.push(c);
        }
    }
    if !cur.is_empty() {
        out.push(String::from_utf16_lossy(&cur));
    }
    out
}

fn bytes_to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Converte hex ASCII em bytes. Reita caractere invalido ou numero impar de digitos.
fn hex_to_bytes(hex: &str) -> Result<Vec<u8>, String> {
    let h = hex.trim();
    if h.is_empty() {
        return Ok(Vec::new());
    }
    if !h.is_ascii() {
        return Err("valor binario (hex) deve conter apenas caracteres ASCII".into());
    }
    if h.len() % 2 != 0 {
        return Err(format!(
            "valor binario (hex) deve ter numero par de digitos (recebeu {})",
            h.len()
        ));
    }
    let raw = h.as_bytes();
    let mut out = Vec::with_capacity(raw.len() / 2);
    for pair in raw.chunks_exact(2) {
        let s =
            std::str::from_utf8(pair).map_err(|_| "valor binario (hex) invalido".to_string())?;
        if !s.bytes().all(|c| c.is_ascii_hexdigit()) {
            return Err(format!(
                "valor binario (hex) invalido: '{s}' (use apenas 0-9, a-f, A-F)"
            ));
        }
        let b =
            u8::from_str_radix(s, 16).map_err(|e| format!("valor binario (hex) invalido: {e}"))?;
        out.push(b);
    }
    Ok(out)
}

/// Le o valor cru (tipo + bytes) do registro.
/// `Ok(None)` = chave/valor inexistente. `Err` = erro real (acesso negado, etc.).
fn reg_read_raw(key_path: &str, name: &str) -> Result<Option<(u32, Vec<u8>)>, String> {
    use winreg::enums::*;
    let (root, sub) = split_key_path(key_path)?;
    let hkey = parse_root(&root)?;
    let key = match hkey.open_subkey_with_flags(&sub, KEY_READ) {
        Ok(k) => k,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("abrir chave {key_path}: {e}")),
    };
    match key.get_raw_value(name) {
        Ok(rv) => {
            let vtype = rv.vtype as u32;
            Ok(Some((vtype, rv.bytes)))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("ler valor {key_path}\\{name}: {e}")),
    }
}

/// Visao legivel do valor (mesma forma historica: `{"kind":..,"value":..}`).
fn reg_value_json(vtype: u32, bytes: &[u8]) -> Value {
    let value = match vtype {
        REG_SZ | REG_EXPAND_SZ => json!(decode_reg_string(bytes)),
        REG_DWORD => {
            if bytes.len() >= 4 {
                json!(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
            } else {
                json!(bytes_to_hex(bytes))
            }
        }
        REG_QWORD => {
            if bytes.len() >= 8 {
                let mut b = [0u8; 8];
                b.copy_from_slice(&bytes[..8]);
                json!(u64::from_le_bytes(b))
            } else {
                json!(bytes_to_hex(bytes))
            }
        }
        REG_MULTI_SZ => json!(decode_reg_multi_sz(bytes)),
        _ => json!(bytes_to_hex(bytes)),
    };
    json!({"kind": reg_kind_name(vtype), "value": value})
}

/// Le um valor do registro. Retorna None se nao existir; `Err` em erro real.
pub fn reg_read(key_path: &str, name: &str) -> Result<Option<Value>, String> {
    let Some((vtype, bytes)) = reg_read_raw(key_path, name)? else {
        return Ok(None);
    };
    Ok(Some(reg_value_json(vtype, &bytes)))
}

/// Escreve um valor cru (tipo + bytes) no registro.
fn reg_set_raw(key_path: &str, name: &str, vtype: u32, bytes: &[u8]) -> Result<(), String> {
    let (root, sub) = split_key_path(key_path)?;
    let hkey = parse_root(&root)?;
    let key = hkey
        .create_subkey(&sub)
        .map_err(|e| format!("criar chave {key_path}: {e}"))?
        .0;
    let t = reg_type_from_code(vtype)
        .ok_or_else(|| format!("tipo de registro nao suportado: {vtype}"))?;
    key.set_raw_value(
        name,
        &winreg::RegValue {
            bytes: bytes.to_vec(),
            vtype: t,
        },
    )
    .map_err(|e| format!("gravar {key_path}\\{name}: {e}"))
}

fn utf16_bytes_with_nul(s: &str) -> Vec<u8> {
    let mut v: Vec<u8> = Vec::with_capacity(s.len() * 2 + 2);
    for u in s.encode_utf16() {
        v.extend_from_slice(&u.to_le_bytes());
    }
    v.extend_from_slice(&[0, 0]);
    v
}

fn multi_sz_bytes(items: &[String]) -> Vec<u8> {
    let mut v: Vec<u8> = Vec::new();
    for s in items {
        for u in s.encode_utf16() {
            v.extend_from_slice(&u.to_le_bytes());
        }
        v.extend_from_slice(&[0, 0]);
    }
    v.extend_from_slice(&[0, 0]);
    v
}

/// Escreve um valor no registro.
pub fn reg_set(key_path: &str, name: &str, value: &Value, kind: &str) -> Result<(), String> {
    use winreg::enums::*;
    let (root, sub) = split_key_path(key_path)?;
    let hkey = parse_root(&root)?;
    let key = hkey
        .create_subkey(&sub)
        .map_err(|e| format!("criar chave {key_path}: {e}"))?
        .0;
    match kind {
        "sz" => {
            let s = value.as_str().ok_or("valor string esperado")?;
            key.set_value(name, &s)
                .map_err(|e| format!("gravar {key_path}\\{name}: {e}"))
        }
        "expand_sz" => {
            let s = value.as_str().ok_or("valor string esperado")?;
            key.set_raw_value(
                name,
                &winreg::RegValue {
                    bytes: utf16_bytes_with_nul(s),
                    vtype: REG_EXPAND_SZ,
                },
            )
            .map_err(|e| format!("gravar {key_path}\\{name}: {e}"))
        }
        "dword" => {
            let n = value
                .as_u64()
                .or_else(|| value.as_i64().map(|i| i as u64))
                .ok_or("valor dword esperado")?;
            if n > u32::MAX as u64 {
                return Err(format!("valor dword fora do intervalo de 32 bits: {n}"));
            }
            key.set_value(name, &(n as u32))
                .map_err(|e| format!("gravar {key_path}\\{name}: {e}"))
        }
        "qword" => {
            let n = value.as_u64().ok_or("valor qword esperado")?;
            key.set_value(name, &n)
                .map_err(|e| format!("gravar {key_path}\\{name}: {e}"))
        }
        "binary" => {
            let hex = value.as_str().ok_or("valor binario (hex) esperado")?;
            let bytes = hex_to_bytes(hex)?;
            key.set_raw_value(
                name,
                &winreg::RegValue {
                    bytes,
                    vtype: REG_BINARY,
                },
            )
            .map_err(|e| format!("gravar {key_path}\\{name}: {e}"))
        }
        "multi_sz" => {
            let arr = value
                .as_array()
                .ok_or("valor multi_sz (lista de strings) esperado")?;
            let items: Vec<String> = arr
                .iter()
                .map(|x| {
                    x.as_str()
                        .map(|s| s.to_string())
                        .ok_or("valor multi_sz invalido")
                })
                .collect::<Result<Vec<_>, _>>()?;
            key.set_raw_value(
                name,
                &winreg::RegValue {
                    bytes: multi_sz_bytes(&items),
                    vtype: REG_MULTI_SZ,
                },
            )
            .map_err(|e| format!("gravar {key_path}\\{name}: {e}"))
        }
        "none" => key
            .set_raw_value(
                name,
                &winreg::RegValue {
                    bytes: Vec::new(),
                    vtype: REG_NONE,
                },
            )
            .map_err(|e| format!("gravar {key_path}\\{name}: {e}")),
        other => Err(format!("tipo de registro nao suportado: {other}")),
    }
}

pub fn reg_delete_value(key_path: &str, name: &str) -> Result<(), String> {
    use winreg::enums::*;
    let (root, sub) = split_key_path(key_path)?;
    let hkey = parse_root(&root)?;
    let key = match hkey.open_subkey_with_flags(&sub, KEY_WRITE) {
        Ok(k) => k,
        // Chave inexistente: nao ha nada a apagar.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        // Qualquer outro erro (acesso negado, etc.) e um erro real.
        Err(e) => return Err(format!("abrir chave {key_path}: {e}")),
    };
    match key.delete_value(name) {
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("apagar valor {key_path}\\{name}: {e}")),
    }
}

/// Registra e aplica um valor no registro; gera acao reversivel no recibo.
/// Se a leitura do estado anterior falhar com erro real, nada e gravado nem aplicado.
pub fn apply_reg_set(
    base: &Path,
    receipt_id: &str,
    key_path: &str,
    name: &str,
    value: &Value,
    kind: &str,
) -> Result<(), String> {
    let prev_raw = reg_read_raw(key_path, name)?;
    let prev_view = prev_raw.as_ref().map(|(t, b)| reg_value_json(*t, b));
    let action = json!({
        "action": "reg_set", "key": key_path, "name": name,
        "value": value, "kind": kind, "exists": prev_raw.is_some(),
        "prev": prev_view,
        "prev_raw": prev_raw.map(|(t, b)| json!({"vtype": t, "bytes_hex": bytes_to_hex(&b)})),
    });
    journal_record_in(base, receipt_id, action)?;
    reg_set(key_path, name, value, kind)
}

pub fn apply_reg_delete(
    base: &Path,
    receipt_id: &str,
    key_path: &str,
    name: &str,
) -> Result<(), String> {
    let prev_raw = reg_read_raw(key_path, name)?;
    let prev_view = prev_raw.as_ref().map(|(t, b)| reg_value_json(*t, b));
    let action = json!({
        "action": "reg_delete", "key": key_path, "name": name,
        "existed": prev_raw.is_some(), "prev": prev_view,
        "prev_raw": prev_raw.map(|(t, b)| json!({"vtype": t, "bytes_hex": bytes_to_hex(&b)})),
    });
    journal_record_in(base, receipt_id, action)?;
    reg_delete_value(key_path, name)
}

// ------------------------- Backup/arquivo -------------------------

/// Nome unico do backup: hash do caminho completo + nome do arquivo.
/// O indice garante unicidade mesmo repetindo o backup do mesmo arquivo.
fn backup_file_name(path: &Path, index: usize) -> String {
    let full = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let mut h = Sha256::new();
    h.update(full.to_string_lossy().as_bytes());
    let digest = h.finalize();
    let hash: String = digest.iter().take(6).map(|b| format!("{b:02x}")).collect();
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("arquivo");
    format!("{index:03}_{hash}_{name}")
}

/// Copia `src` para `dest_dir` com nome unico (nunca sobrescreve outro backup).
fn copy_create_new(src: &Path, dest_dir: &Path, base_name: &str) -> Result<PathBuf, String> {
    use std::fs::File;
    use std::io::copy;
    let mut n: u32 = 0;
    loop {
        let file_name = if n == 0 {
            base_name.to_string()
        } else {
            format!("{base_name}.{n}")
        };
        let dest = dest_dir.join(file_name);
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&dest)
        {
            Ok(mut out) => {
                let mut input =
                    File::open(src).map_err(|e| format!("abrir {}: {e}", src.display()))?;
                copy(&mut input, &mut out).map_err(|e| format!("copiar {}: {e}", src.display()))?;
                let _ = out.sync_all();
                return Ok(dest);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                n += 1;
                if n > 9999 {
                    return Err("nao foi possivel criar nome unico de backup".into());
                }
            }
            Err(e) => return Err(format!("criar backup {}: {e}", dest.display())),
        }
    }
}

/// Backup de um arquivo dentro do recibo. O caminho do backup vai no recibo para o revert.
pub fn backup_file_in(base: &Path, receipt_id: &str, path: &Path) -> Result<PathBuf, String> {
    if !valid_id(receipt_id) {
        return Err("recibo invalido".into());
    }
    let dir = base.join(receipt_id).join("files");
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let index = count_file_backups(base, receipt_id);
    let dest = copy_create_new(path, &dir, &backup_file_name(path, index))?;
    journal_record_in(
        base,
        receipt_id,
        json!({"action": "file_restore", "backup": dest.to_string_lossy(), "path": path.to_string_lossy()}),
    )?;
    Ok(dest)
}

/// Quantos backups de arquivo ja existem no recibo (indice do proximo).
fn count_file_backups(base: &Path, receipt_id: &str) -> usize {
    let Ok(r) = read_journal(base, receipt_id) else {
        return 0;
    };
    r.actions
        .iter()
        .filter(|a| a.get("action").and_then(|v| v.as_str()) == Some("file_restore"))
        .count()
}

/// Exporta uma chave do registro para .reg dentro do recibo.
///
/// ATENCAO: a reversao automatica deste arquivo NAO e feita — importar o .reg sobrescreveria a
/// chave inteira (inclusive valores criados depois da exportacao). O revert informa o caminho
/// para importacao manual. Nao ha chamador em producao; a API fica publica.
pub fn export_reg_in(base: &Path, receipt_id: &str, key_path: &str) -> Result<PathBuf, String> {
    if !valid_id(receipt_id) {
        return Err("recibo invalido".into());
    }
    let dir = base.join(receipt_id);
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let file = dir.join(format!(
        "reg_{}.reg",
        chrono::Local::now().format("%H%M%S%3f")
    ));
    let args = vec![
        "export".to_string(),
        key_path.to_string(),
        file.to_string_lossy().into_owned(),
        "/y".to_string(),
    ];
    let r = proc::run_command(
        &proc::system32_exe("reg.exe"),
        &args,
        None,
        &[],
        Some(std::time::Duration::from_secs(20)),
    );
    if !r.ok() {
        return Err(format!("reg export falhou: {}", r.stderr.trim()));
    }
    journal_record_in(
        base,
        receipt_id,
        json!({"action": "reg_restore", "file": file.to_string_lossy(), "auto": false}),
    )?;
    Ok(file)
}

// ------------------------- Reversao -------------------------

/// Codigo de `sc config <servico> start=` para o tipo de inicio original.
/// Aceita os nomes canonicos gravados pelo app e tambem os textos do `sc qc`/`Get-Service`.
fn service_start_code(prev: &str) -> &'static str {
    let p = prev.trim().to_ascii_lowercase();
    match p.as_str() {
        "delayed-auto"
        | "delayedauto"
        | "automaticdelayedstart"
        | "automatic (delayed start)"
        | "automatic(delayedstart)"
        | "automático (início delayed start)"
        | "automatic delayed start" => "delayed-auto",
        "auto" | "automatic" | "2" => "auto",
        "boot" | "0" => "boot",
        "system" | "1" => "system",
        "demand" | "manual" | "3" => "demand",
        "disabled" | "4" => "disabled",
        _ => "demand",
    }
}

/// Le o estado bruto (tipo + bytes) guardado em `prev_raw` de uma acao do recibo.
fn action_prev_raw(action: &Value) -> Option<(u32, Vec<u8>)> {
    let raw = action.get("prev_raw")?;
    let vtype = raw.get("vtype").and_then(|v| v.as_u64())? as u32;
    let hex = raw.get("bytes_hex").and_then(|v| v.as_str())?;
    let bytes = hex_to_bytes(hex).ok()?;
    Some((vtype, bytes))
}

fn revert_action(action: &Value) -> Result<(), String> {
    let kind = action.get("action").and_then(|v| v.as_str()).unwrap_or("");
    match kind {
        "reg_set" => {
            let key = action["key"].as_str().ok_or("reg_set sem key")?;
            let name = action["name"].as_str().ok_or("reg_set sem name")?;
            let existed = action["exists"].as_bool().unwrap_or(false);
            if !existed {
                return reg_delete_value(key, name);
            }
            // Preferencia o valor cru (tipo + bytes exatos) para nao perder o tipo original.
            if let Some((vtype, bytes)) = action_prev_raw(action) {
                return reg_set_raw(key, name, vtype, &bytes);
            }
            let prev = &action["prev"];
            let pk = prev["kind"].as_str().unwrap_or("sz");
            let pv = &prev["value"];
            reg_set(key, name, pv, pk)
        }
        "reg_delete" => {
            let key = action["key"].as_str().ok_or("reg_delete sem key")?;
            let name = action["name"].as_str().ok_or("reg_delete sem name")?;
            if action["existed"].as_bool().unwrap_or(false) {
                if let Some((vtype, bytes)) = action_prev_raw(action) {
                    return reg_set_raw(key, name, vtype, &bytes);
                }
                let prev = &action["prev"];
                reg_set(
                    key,
                    name,
                    &prev["value"],
                    prev["kind"].as_str().unwrap_or("sz"),
                )
            } else {
                Ok(())
            }
        }
        "reg_restore" => {
            let file = action["file"].as_str().ok_or("reg_restore sem file")?;
            // Importar o .reg sobrescreveria a chave inteira: reversao automatica perigosa.
            Err(format!(
                "reg_restore: importacao automatica desativada (sobrescreveria a chave inteira); \
                 reverta manualmente com: reg import \"{file}\""
            ))
        }
        "service_restore" => {
            let name = action["name"].as_str().ok_or("service_restore sem name")?;
            let prev = action["prev"].as_str().unwrap_or("Manual");
            let code = service_start_code(prev);
            let r = proc::run_command(
                &proc::system32_exe("sc.exe"),
                &["config".into(), name.into(), "start=".into(), code.into()],
                None,
                &[],
                Some(std::time::Duration::from_secs(20)),
            );
            if !r.ok() {
                return Err(format!("sc config {name} falhou: {}", r.stderr.trim()));
            }
            // Servico desabilitado nao pode ser iniciado: so reinicia se o tipo restaurado permitir.
            if action["was_running"].as_bool().unwrap_or(false) && code != "disabled" {
                // Estado vem do enum do PowerShell ("Running"/"Stopped"), sem depender de idioma.
                let script = "$s = Get-Service -Name $name -ErrorAction Stop; if ([string]$s.Status -ne 'Running') { Start-Service -Name $name -ErrorAction Stop }; 'ok'";
                let (ok, out) = proc::run_ps(script, Some(&json!({"name": name})), 60);
                if !ok {
                    return Err(format!(
                        "iniciar servico {name} falhou: {}",
                        out.chars().take(200).collect::<String>()
                    ));
                }
            }
            Ok(())
        }
        "service_start" => {
            // Recibo antigo: restaura apenas o tipo de inicio.
            let name = action["name"].as_str().ok_or("service_start sem name")?;
            let prev = action["prev"].as_str().unwrap_or("Manual");
            let code = service_start_code(prev);
            let r = proc::run_command(
                &proc::system32_exe("sc.exe"),
                &["config".into(), name.into(), "start=".into(), code.into()],
                None,
                &[],
                Some(std::time::Duration::from_secs(20)),
            );
            if r.ok() {
                Ok(())
            } else {
                Err(format!("sc config falhou: {}", r.stderr.trim()))
            }
        }
        "file_restore" => {
            let backup = action["backup"].as_str().ok_or("file_restore sem backup")?;
            let path = action["path"].as_str().ok_or("file_restore sem path")?;
            std::fs::copy(backup, path)
                .map(|_| ())
                .map_err(|e| format!("restaurar {path}: {e}"))
        }
        "cmd" => {
            let args: Vec<String> = action["args"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_default();
            if args.is_empty() {
                return Ok(());
            }
            let timeout = action["timeout_secs"]
                .as_u64()
                .unwrap_or(120)
                .clamp(5, 3600);
            // Nome curto (ex.: "powercfg.exe") resolve para System32: app elevado nao busca no PATH/dir atual.
            let program = if args[0].contains(['\\', '/']) {
                args[0].clone()
            } else {
                proc::system32_exe(&args[0])
            };
            let r = proc::run_command(
                &program,
                &args[1..],
                None,
                &[],
                Some(std::time::Duration::from_secs(timeout)),
            );
            if r.ok() {
                Ok(())
            } else {
                Err(format!("cmd reverso falhou: {}", r.stderr.trim()))
            }
        }
        _ => Ok(()),
    }
}

/// Marca no journal a acao como revertida (persistido a cada acao, para nao repetir).
fn mark_action_reverted(base: &Path, receipt_id: &str, index: usize) -> Result<(), String> {
    let _g = journal_guard();
    let mut r = read_journal_locked(base, receipt_id)?;
    if let Some(a) = r.actions.get_mut(index) {
        if let Some(obj) = a.as_object_mut() {
            obj.insert("reverted".into(), json!(true));
        }
    }
    write_journal_locked(base, &r)
}

pub fn revert_in(base: &Path, receipt_id: &str) -> Result<String, String> {
    let receipt = read_journal(base, receipt_id)?;
    if receipt.status == "revertido" {
        return Ok("recibo ja estava revertido".into());
    }
    if receipt.actions.is_empty() {
        return Err("recibo sem acoes reversiveis — esta alteracao nao e reversivel".into());
    }
    let mut errors: Vec<String> = Vec::new();
    let mut done = 0usize;
    let mut pending = 0usize;
    for i in (0..receipt.actions.len()).rev() {
        let action = &receipt.actions[i];
        // Acao ja revertida em uma tentativa anterior: nao repetir (comandos nao idempotentes).
        if action
            .get("reverted")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
        {
            continue;
        }
        pending += 1;
        match revert_action(action) {
            Ok(()) => {
                done += 1;
                if let Err(e) = mark_action_reverted(base, receipt_id, i) {
                    errors.push(format!("marcar acao como revertida: {e}"));
                }
            }
            Err(e) => errors.push(e),
        }
    }
    // Persiste o estado final do recibo.
    let mut r = read_journal(base, receipt_id)?;
    if errors.is_empty() {
        r.revert_errors.clear();
        r.status = "revertido".into();
        r.finished_at = Some(Local::now().to_rfc3339());
    } else {
        // Status permanece (ainda ha acoes aplicadas) para permitir nova tentativa.
        r.revert_errors = errors.clone();
    }
    write_journal(base, &r)?;
    if errors.is_empty() {
        if pending == 0 {
            Ok("nenhuma acao pendente (ja revertidas anteriormente)".into())
        } else {
            Ok(format!("{done} acao(oes) revertida(s)"))
        }
    } else {
        Err(format!(
            "{} acao(oes) revertida(s), falhas: {}",
            done,
            errors.join("; ")
        ))
    }
}

pub fn revert(receipt_id: &str) -> Result<String, String> {
    revert_in(&paths::backups_dir(), receipt_id)
}

pub fn list_receipts_in(base: &Path) -> Vec<Receipt> {
    let mut out = Vec::new();
    let Ok(rd) = std::fs::read_dir(base) else {
        return out;
    };
    for e in rd.flatten() {
        let p = e.path().join("journal.json");
        if let Ok(text) = std::fs::read_to_string(p) {
            if let Ok(r) = serde_json::from_str::<Receipt>(&text) {
                out.push(r);
            }
        }
    }
    out.sort_by(|a, b| b.started_at.cmp(&a.started_at));
    out
}

pub fn list_receipts() -> Vec<Receipt> {
    list_receipts_in(&paths::backups_dir())
}

/// Reverte todos os recibos pendentes.
///
/// - `revertido`   : ignorado (ja revertido).
/// - `em_andamento`: ignorado (pode estar sendo aplicado agora).
/// - demais        : revertido, inclusive os que falharam ("erro") e podem ter acoes aplicadas.
pub fn revert_all_in(base: &Path) -> Vec<(String, Result<String, String>)> {
    let mut out = Vec::new();
    for r in list_receipts_in(base) {
        if r.status == "revertido" {
            continue;
        }
        if r.status == "em_andamento" {
            out.push((
                r.id,
                Err("pulado: recibo em andamento (aplicacao possivelmente ativa)".into()),
            ));
            continue;
        }
        if r.actions.is_empty() {
            continue;
        }
        let res = revert_in(base, &r.id);
        out.push((r.id, res));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use winreg::enums::*;
    use winreg::RegKey;

    fn clean_test_key(sub: &str) {
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let _ = hkcu.delete_subkey_all(test_subkey(sub));
    }

    /// Subchave de teste unica por processo: evita colisao com outras execucoes de teste
    /// (mesma chave em paralelo apagaria o valor do outro teste).
    fn test_subkey(sub: &str) -> String {
        format!(r"Software\PCSentinelTest\S{}_{}", std::process::id(), sub)
    }

    /// Caminho completo (com raiz) da chave de teste.
    fn test_key(sub: &str) -> String {
        format!(r"HKCU\{}", test_subkey(sub))
    }

    fn tmp_base(tag: &str) -> PathBuf {
        let base = std::env::temp_dir().join(format!("pcs-safety-{}-{}", tag, std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        base
    }

    #[test]
    fn reg_set_and_revert_removes_value() {
        clean_test_key("Safety");
        let base = tmp_base("1");
        let key = test_key("Safety");
        let key: &str = &key;
        let rid = journal_begin_in(&base, "teste_reg", "Teste registro").unwrap();
        apply_reg_set(&base, &rid, key, "ValorX", &json!("1"), "sz").unwrap();
        assert_eq!(reg_read(key, "ValorX").unwrap().unwrap()["value"], "1");
        journal_finish_in(&base, &rid, "aplicado").unwrap();
        let msg = revert_in(&base, &rid).unwrap();
        assert!(msg.contains("revertida"));
        assert!(reg_read(key, "ValorX").unwrap().is_none());
        clean_test_key("Safety");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn reg_set_revert_restores_previous_dword() {
        clean_test_key("Safety2");
        let base = tmp_base("2");
        let key = test_key("Safety2");
        let key: &str = &key;
        reg_set(key, "Num", &json!(5), "dword").unwrap();
        let rid = journal_begin_in(&base, "teste_dword", "Teste dword").unwrap();
        apply_reg_set(&base, &rid, key, "Num", &json!(9), "dword").unwrap();
        assert_eq!(reg_read(key, "Num").unwrap().unwrap()["value"], 9);
        revert_in(&base, &rid).unwrap();
        let after = reg_read(key, "Num").unwrap().unwrap();
        assert_eq!(after["value"], 5);
        clean_test_key("Safety2");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn reg_delete_and_revert_recreates_value() {
        clean_test_key("Safety3");
        let base = tmp_base("3");
        let key = test_key("Safety3");
        let key: &str = &key;
        reg_set(key, "Del", &json!("abc"), "sz").unwrap();
        let rid = journal_begin_in(&base, "teste_del", "Teste delete").unwrap();
        apply_reg_delete(&base, &rid, key, "Del").unwrap();
        assert!(reg_read(key, "Del").unwrap().is_none());
        revert_in(&base, &rid).unwrap();
        assert_eq!(reg_read(key, "Del").unwrap().unwrap()["value"], "abc");
        clean_test_key("Safety3");
        let _ = std::fs::remove_dir_all(&base);
    }

    // ------------------- fidelidade de tipo do registro -------------------

    #[test]
    fn reg_expand_sz_keeps_type_and_value_after_revert() {
        clean_test_key("SafetyExp");
        let base = tmp_base("exp");
        let key = test_key("SafetyExp");
        let key: &str = &key;
        // Valor original com expansao (%TEMP%).
        let original = r"%TEMP%\PCSentinel";
        reg_set(key, "Exp", &json!(original), "expand_sz").unwrap();
        let rid = journal_begin_in(&base, "teste_expand", "Teste expand_sz").unwrap();
        apply_reg_set(&base, &rid, key, "Exp", &json!("C:\\fixo"), "expand_sz").unwrap();
        let during = reg_read(key, "Exp").unwrap().unwrap();
        assert_eq!(during["kind"], "expand_sz");
        assert_eq!(during["value"], "C:\\fixo");
        revert_in(&base, &rid).unwrap();
        let after = reg_read(key, "Exp").unwrap().unwrap();
        assert_eq!(after["kind"], "expand_sz", "tipo original preservado");
        assert_eq!(after["value"], original, "valor original preservado");
        clean_test_key("SafetyExp");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn reg_set_over_existing_value_restores_original_type_and_value() {
        clean_test_key("SafetyOver");
        let base = tmp_base("over");
        let key = test_key("SafetyOver");
        let key: &str = &key;
        reg_set(key, "Misturado", &json!(7), "dword").unwrap();
        let rid = journal_begin_in(&base, "teste_sobre", "Teste sobre valor existente").unwrap();
        apply_reg_set(&base, &rid, key, "Misturado", &json!("texto"), "sz").unwrap();
        let during = reg_read(key, "Misturado").unwrap().unwrap();
        assert_eq!(during["kind"], "sz");
        revert_in(&base, &rid).unwrap();
        let after = reg_read(key, "Misturado").unwrap().unwrap();
        assert_eq!(after["kind"], "dword", "tipo do valor original preservado");
        assert_eq!(after["value"], 7, "valor original preservado");
        clean_test_key("SafetyOver");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn reg_multi_sz_keeps_type_after_revert() {
        clean_test_key("SafetyMulti");
        let base = tmp_base("multi");
        let key = test_key("SafetyMulti");
        let key: &str = &key;
        let lista = json!(["um", "dois", "tres"]);
        reg_set(key, "Multi", &lista, "multi_sz").unwrap();
        let rid = journal_begin_in(&base, "teste_multi", "Teste multi_sz").unwrap();
        apply_reg_set(&base, &rid, key, "Multi", &json!(["x"]), "multi_sz").unwrap();
        revert_in(&base, &rid).unwrap();
        let after = reg_read(key, "Multi").unwrap().unwrap();
        assert_eq!(after["kind"], "multi_sz");
        assert_eq!(after["value"], json!(["um", "dois", "tres"]));
        clean_test_key("SafetyMulti");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn missing_key_or_value_is_not_an_error() {
        clean_test_key("SafetyMissing");
        let base = tmp_base("missing");
        let key = test_key("SafetyMissing");
        let key: &str = &key;
        // Chave inexistente: leitura devolve None (sem erro).
        assert!(reg_read(key, "Nada").unwrap().is_none());
        // Valor inexistente dentro de chave existente.
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let _ = hkcu.create_subkey(&test_subkey("SafetyMissing"));
        assert!(reg_read(key, "Nada").unwrap().is_none());
        // Aplicar em chave inexistente cria a chave e o valor; o revert apaga o valor.
        let rid = journal_begin_in(&base, "teste_missing", "Teste inexistente").unwrap();
        apply_reg_set(&base, &rid, key, "Novo", &json!("1"), "sz").unwrap();
        assert!(reg_read(key, "Novo").unwrap().is_some());
        revert_in(&base, &rid).unwrap();
        assert!(reg_read(key, "Novo").unwrap().is_none());
        clean_test_key("SafetyMissing");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn reg_set_rejects_invalid_hex_and_out_of_range_dword() {
        let base = tmp_base("hex");
        let key = test_key("SafetyHex");
        let key: &str = &key;
        clean_test_key("SafetyHex");
        // Hex com numero impar de digitos.
        assert!(reg_set(key, "Bin", &json!("abc"), "binary").is_err());
        // Hex nao-ASCII (nao pode ser fatiado por byte).
        assert!(reg_set(key, "Bin", &json!("ab\u{00e9}"), "binary").is_err());
        // Hex com caractere invalido.
        assert!(reg_set(key, "Bin", &json!("zz"), "binary").is_err());
        // Dword fora do intervalo de 32 bits: erro, nao truncamento silencioso.
        assert!(reg_set(key, "Num", &json!(4294967296u64), "dword").is_err());
        assert!(reg_set(key, "Num", &json!(7u64), "dword").is_ok());
        clean_test_key("SafetyHex");
        let _ = std::fs::remove_dir_all(&base);
    }

    // ------------------- backup de arquivo -------------------

    #[test]
    fn backup_of_two_files_with_same_name_does_not_collide() {
        let base = tmp_base("files");
        let dir_a = base.join("a");
        let dir_b = base.join("b");
        std::fs::create_dir_all(&dir_a).unwrap();
        std::fs::create_dir_all(&dir_b).unwrap();
        let file_a = dir_a.join("settings.ini");
        let file_b = dir_b.join("settings.ini");
        std::fs::write(&file_a, "A").unwrap();
        std::fs::write(&file_b, "B").unwrap();

        let rid = journal_begin_in(&base, "teste_files", "Teste arquivos").unwrap();
        let backup_a = backup_file_in(&base, &rid, &file_a).unwrap();
        let backup_b = backup_file_in(&base, &rid, &file_b).unwrap();
        assert_ne!(
            backup_a, backup_b,
            "backups com mesmo nome nao podem colidir"
        );
        assert_eq!(std::fs::read_to_string(&backup_a).unwrap(), "A");
        assert_eq!(std::fs::read_to_string(&backup_b).unwrap(), "B");

        std::fs::write(&file_a, "ALTERADO").unwrap();
        std::fs::write(&file_b, "ALTERADO").unwrap();
        revert_in(&base, &rid).unwrap();
        assert_eq!(std::fs::read_to_string(&file_a).unwrap(), "A");
        assert_eq!(std::fs::read_to_string(&file_b).unwrap(), "B");
        let _ = std::fs::remove_dir_all(&base);
    }

    // ------------------- journal -------------------

    #[test]
    fn receipt_ids_do_not_collide_and_journal_is_valid() {
        let base = tmp_base("ids");
        let id1 = journal_begin_in(&base, "mesmo", "Mesmo").unwrap();
        let id2 = journal_begin_in(&base, "mesmo", "Mesmo").unwrap();
        assert_ne!(id1, id2, "ids de recibo nao podem colidir");
        assert!(base.join(&id1).is_dir());
        assert!(base.join(&id2).is_dir());
        let r1 = read_journal(&base, &id1).unwrap();
        let r2 = read_journal(&base, &id2).unwrap();
        assert_eq!(r1.id, id1);
        assert_eq!(r2.id, id2);
        // Nenhum arquivo temporario deixado para tras (escrita atomica).
        let leftovers: Vec<_> = std::fs::read_dir(base.join(&id1))
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().contains("tmp"))
            .collect();
        assert!(
            leftovers.is_empty(),
            "escrita atômica deixou temporarios: {leftovers:?}"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn revert_all_includes_receipt_with_error_status() {
        let base = tmp_base("reverr");
        let key = test_key("SafetyErr");
        let key: &str = &key;
        clean_test_key("SafetyErr");
        let rid = journal_begin_in(&base, "teste_erro", "Teste erro").unwrap();
        apply_reg_set(&base, &rid, key, "Valor", &json!("1"), "sz").unwrap();
        // Aplicacao falhou depois de gravar a acao: o recibo fica com status "erro".
        journal_finish_in(&base, &rid, "erro").unwrap();
        let out = revert_all_in(&base);
        assert_eq!(
            out.len(),
            1,
            "recibo com erro e acao pendente deve entrar em revert_all"
        );
        assert!(
            out[0].1.is_ok(),
            "revert do recibo com erro falhou: {:?}",
            out[0].1
        );
        assert!(reg_read(key, "Valor").unwrap().is_none());
        clean_test_key("SafetyErr");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn revert_all_skips_receipt_in_progress() {
        let base = tmp_base("revprog");
        let rid = journal_begin_in(&base, "teste_andamento", "Teste em andamento").unwrap();
        journal_record_in(
            &base,
            &rid,
            json!({"action": "cmd", "args": ["cmd.exe", "/c", "exit 0"]}),
        )
        .unwrap();
        // Sem journal_finish: continua "em_andamento".
        let out = revert_all_in(&base);
        assert_eq!(out.len(), 1);
        assert!(
            out[0].1.is_err(),
            "recibo em andamento nao pode ser revertido"
        );
        assert!(read_journal(&base, &rid).unwrap().status == "em_andamento");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn partial_revert_does_not_repeat_reverted_action() {
        let base = tmp_base("partial");
        let key = test_key("SafetyPartial");
        let key: &str = &key;
        clean_test_key("SafetyPartial");
        let rid = journal_begin_in(&base, "teste_parcial", "Teste parcial").unwrap();
        // Acao 1: reversivel com sucesso (registro).
        apply_reg_set(&base, &rid, key, "Valor", &json!("1"), "sz").unwrap();
        // Acao 2: falha ao reverter (backup inexistente).
        journal_record_in(
            &base,
            &rid,
            json!({"action": "file_restore", "backup": base.join("nao-existe.bin").to_string_lossy(), "path": base.join("destino.bin").to_string_lossy()}),
        )
        .unwrap();
        journal_finish_in(&base, &rid, "aplicado").unwrap();

        let first = revert_in(&base, &rid);
        assert!(first.is_err(), "revert parcial deve falhar: {first:?}");
        assert!(first.unwrap_err().contains("1 acao(oes) revertida(s)"));

        // A acao que deu certo ficou marcada: a segunda tentativa nao a repete.
        let journal = read_journal(&base, &rid).unwrap();
        assert_eq!(
            journal.actions[0].get("reverted").and_then(|v| v.as_bool()),
            Some(true)
        );
        assert_eq!(
            journal.actions[1].get("reverted").and_then(|v| v.as_bool()),
            None
        );

        let second = revert_in(&base, &rid);
        assert!(second.is_err());
        assert!(
            second.unwrap_err().contains("0 acao(oes) revertida(s)"),
            "a acao ja revertida nao pode ser repetida"
        );
        clean_test_key("SafetyPartial");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn revert_without_actions_reports_not_reversible() {
        let base = tmp_base("noactions");
        let rid = journal_begin_in(&base, "teste_vazio", "Teste vazio").unwrap();
        journal_finish_in(&base, &rid, "aplicado").unwrap();
        let res = revert_in(&base, &rid);
        assert!(res.is_err());
        assert!(res.unwrap_err().contains("nao e reversivel"));
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn service_start_code_maps_delayed_start() {
        assert_eq!(service_start_code("delayed-auto"), "delayed-auto");
        assert_eq!(service_start_code("AutomaticDelayedStart"), "delayed-auto");
        assert_eq!(
            service_start_code("Automatic (Delayed Start)"),
            "delayed-auto"
        );
        assert_eq!(service_start_code("auto"), "auto");
        assert_eq!(service_start_code("Automatic"), "auto");
        assert_eq!(service_start_code("demand"), "demand");
        assert_eq!(service_start_code("Manual"), "demand");
        assert_eq!(service_start_code("disabled"), "disabled");
    }
}
