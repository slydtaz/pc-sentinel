//! Diario de alteracoes (recibos) e reversao.
use chrono::Local;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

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
}

fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.len() < 120 && !id.contains("..") && !id.contains('/') && !id.contains('\\') && !id.contains(':')
}

fn write_journal(base: &Path, receipt: &Receipt) -> Result<(), String> {
    let dir = base.join(&receipt.id);
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let text = serde_json::to_string_pretty(receipt).map_err(|e| e.to_string())?;
    std::fs::write(dir.join("journal.json"), text).map_err(|e| e.to_string())?;
    Ok(())
}

fn read_journal(base: &Path, receipt_id: &str) -> Result<Receipt, String> {
    if !valid_id(receipt_id) {
        return Err("recibo invalido".into());
    }
    let p = base.join(receipt_id).join("journal.json");
    let text = std::fs::read_to_string(&p).map_err(|e| format!("recibo nao encontrado: {e}"))?;
    serde_json::from_str::<Receipt>(&text).map_err(|e| format!("journal invalido: {e}"))
}

fn make_id(base: &Path, tweak_id: &str) -> String {
    let clean: String = tweak_id.chars().map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' }).collect();
    let stamp = Local::now().format("%Y%m%d-%H%M%S").to_string();
    let mut id = format!("{stamp}-{clean}");
    let mut n = 1;
    while base.join(&id).exists() {
        id = format!("{stamp}-{clean}-{n}");
        n += 1;
    }
    id
}

pub fn journal_begin_in(base: &Path, tweak_id: &str, title: &str) -> Result<String, String> {
    std::fs::create_dir_all(base).map_err(|e| e.to_string())?;
    let id = make_id(base, tweak_id);
    let receipt = Receipt {
        id: id.clone(),
        tweak_id: tweak_id.to_string(),
        title: title.to_string(),
        status: "em_andamento".into(),
        started_at: Local::now().to_rfc3339(),
        finished_at: None,
        actions: Vec::new(),
    };
    write_journal(base, &receipt)?;
    Ok(id)
}

pub fn journal_begin(tweak_id: &str, title: &str) -> Result<String, String> {
    journal_begin_in(&paths::backups_dir(), tweak_id, title)
}

pub fn journal_record_in(base: &Path, receipt_id: &str, action: Value) -> Result<(), String> {
    let mut r = read_journal(base, receipt_id)?;
    r.actions.push(action);
    write_journal(base, &r)
}

pub fn journal_record(receipt_id: &str, action: Value) -> Result<(), String> {
    journal_record_in(&paths::backups_dir(), receipt_id, action)
}

pub fn journal_finish_in(base: &Path, receipt_id: &str, status: &str) -> Result<(), String> {
    let mut r = read_journal(base, receipt_id)?;
    r.status = status.to_string();
    r.finished_at = Some(Local::now().to_rfc3339());
    write_journal(base, &r)
}

pub fn journal_finish(receipt_id: &str, status: &str) -> Result<(), String> {
    journal_finish_in(&paths::backups_dir(), receipt_id, status)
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

/// Le um valor do registro. Retorna None se nao existir.
pub fn reg_read(key_path: &str, name: &str) -> Result<Option<Value>, String> {
    use winreg::enums::*;
    let (root, sub) = split_key_path(key_path)?;
    let hkey = parse_root(&root)?;
    let key = match hkey.open_subkey_with_flags(&sub, KEY_READ) {
        Ok(k) => k,
        Err(_) => return Ok(None),
    };
    match key.get_raw_value(name) {
        Ok(rv) => {
            let kind = match rv.vtype {
                REG_SZ => "sz",
                REG_EXPAND_SZ => "expand_sz",
                REG_DWORD => "dword",
                REG_QWORD => "qword",
                REG_BINARY => "binary",
                _ => "binary",
            };
            let value = match rv.vtype {
                REG_SZ | REG_EXPAND_SZ => json!(decode_reg_string(&rv.bytes)),
                REG_DWORD => {
                    let mut b = [0u8; 4];
                    let n = rv.bytes.len().min(4);
                    b[..n].copy_from_slice(&rv.bytes[..n]);
                    json!(u32::from_le_bytes(b))
                }
                REG_QWORD => {
                    let mut b = [0u8; 8];
                    let n = rv.bytes.len().min(8);
                    b[..n].copy_from_slice(&rv.bytes[..n]);
                    json!(u64::from_le_bytes(b))
                }
                _ => {
                    let hex: String = rv.bytes.iter().map(|x| format!("{x:02x}")).collect();
                    json!(hex)
                }
            };
            Ok(Some(json!({"kind": kind, "value": value})))
        }
        Err(_) => Ok(None),
    }
}

/// Escreve um valor no registro.
pub fn reg_set(key_path: &str, name: &str, value: &Value, kind: &str) -> Result<(), String> {
    use winreg::enums::*;
    let (root, sub) = split_key_path(key_path)?;
    let hkey = parse_root(&root)?;
    let key = hkey.create_subkey(&sub).map_err(|e| format!("criar chave {key_path}: {e}"))?.0;
    match kind {
        "sz" | "expand_sz" => {
            let s = value.as_str().ok_or("valor string esperado")?;
            key.set_value(name, &s).map_err(|e| e.to_string())
        }
        "dword" => {
            let n = value.as_u64().ok_or("valor dword esperado")? as u32;
            key.set_value(name, &n).map_err(|e| e.to_string())
        }
        "qword" => {
            let n = value.as_u64().ok_or("valor qword esperado")?;
            key.set_value(name, &n).map_err(|e| e.to_string())
        }
        "binary" => {
            let hex = value.as_str().ok_or("valor binario (hex) esperado")?;
            let mut bytes = Vec::new();
            let h = hex.as_bytes();
            let mut i = 0;
            while i + 1 < h.len() {
                let b = u8::from_str_radix(&hex[i..i + 2], 16).map_err(|e| e.to_string())?;
                bytes.push(b);
                i += 2;
            }
            key.set_raw_value(name, &winreg::RegValue { bytes, vtype: REG_BINARY }).map_err(|e| e.to_string())
        }
        other => Err(format!("tipo de registro nao suportado: {other}")),
    }
}

pub fn reg_delete_value(key_path: &str, name: &str) -> Result<(), String> {
    use winreg::enums::*;
    let (root, sub) = split_key_path(key_path)?;
    let hkey = parse_root(&root)?;
    if let Ok(key) = hkey.open_subkey_with_flags(&sub, KEY_WRITE) {
        match key.delete_value(name) {
            Ok(_) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.to_string()),
        }
    } else {
        Ok(())
    }
}

/// Registra e aplica um valor no registro; gera acao reversivel no recibo.
pub fn apply_reg_set(base: &Path, receipt_id: &str, key_path: &str, name: &str, value: &Value, kind: &str) -> Result<(), String> {
    let prev = reg_read(key_path, name)?;
    let exists = prev.is_some();
    let action = json!({
        "action": "reg_set", "key": key_path, "name": name,
        "value": value, "kind": kind, "exists": exists,
        "prev": prev,
    });
    journal_record_in(base, receipt_id, action)?;
    reg_set(key_path, name, value, kind)
}

pub fn apply_reg_delete(base: &Path, receipt_id: &str, key_path: &str, name: &str) -> Result<(), String> {
    let prev = reg_read(key_path, name)?;
    let existed = prev.is_some();
    let action = json!({
        "action": "reg_delete", "key": key_path, "name": name, "existed": existed, "prev": prev,
    });
    journal_record_in(base, receipt_id, action)?;
    reg_delete_value(key_path, name)
}

// ------------------------- Backup/arquivo -------------------------

pub fn backup_file_in(base: &Path, receipt_id: &str, path: &Path) -> Result<PathBuf, String> {
    if !valid_id(receipt_id) { return Err("recibo invalido".into()); }
    let dir = base.join(receipt_id).join("files");
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("arquivo");
    let dest = dir.join(format!("{}_{}", receipt_id.len(), name));
    std::fs::copy(path, &dest).map_err(|e| e.to_string())?;
    journal_record_in(base, receipt_id, json!({"action": "file_restore", "backup": dest.to_string_lossy(), "path": path.to_string_lossy()}))?;
    Ok(dest)
}

/// Exporta uma chave do registro para .reg dentro do recibo (fallback de reversao).
pub fn export_reg_in(base: &Path, receipt_id: &str, key_path: &str) -> Result<PathBuf, String> {
    if !valid_id(receipt_id) { return Err("recibo invalido".into()); }
    let dir = base.join(receipt_id);
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let file = dir.join(format!("reg_{}.reg", chrono::Local::now().format("%H%M%S%3f")));
    let args = vec!["export".to_string(), key_path.to_string(), file.to_string_lossy().into_owned(), "/y".to_string()];
    let r = proc::run_command("reg.exe", &args, None, &[], Some(std::time::Duration::from_secs(20)));
    if !r.ok() {
        return Err(format!("reg export falhou: {}", r.stderr.trim()));
    }
    journal_record_in(base, receipt_id, json!({"action": "reg_restore", "file": file.to_string_lossy()}))?;
    Ok(file)
}

// ------------------------- Reversao -------------------------

fn service_start_code(prev: &str) -> &'static str {
    match prev.to_ascii_lowercase().as_str() {
        "automatic" | "auto" | "automaticdelayedstart" | "2" => "auto",
        "disabled" | "4" => "disabled",
        _ => "demand",
    }
}

fn revert_action(action: &Value) -> Result<(), String> {
    let kind = action.get("action").and_then(|v| v.as_str()).unwrap_or("");
    match kind {
        "reg_set" => {
            let key = action["key"].as_str().ok_or("reg_set sem key")?;
            let name = action["name"].as_str().ok_or("reg_set sem name")?;
            let existed = action["exists"].as_bool().unwrap_or(false);
            if existed {
                let prev = &action["prev"];
                let pk = prev["kind"].as_str().unwrap_or("sz");
                let pv = &prev["value"];
                reg_set(key, name, pv, pk)
            } else {
                reg_delete_value(key, name)
            }
        }
        "reg_delete" => {
            let key = action["key"].as_str().ok_or("reg_delete sem key")?;
            let name = action["name"].as_str().ok_or("reg_delete sem name")?;
            if action["existed"].as_bool().unwrap_or(false) {
                let prev = &action["prev"];
                reg_set(key, name, &prev["value"], prev["kind"].as_str().unwrap_or("sz"))
            } else {
                Ok(())
            }
        }
        "reg_restore" => {
            let file = action["file"].as_str().ok_or("reg_restore sem file")?;
            let r = proc::run_command("reg.exe", &["import".into(), file.into()], None, &[], Some(std::time::Duration::from_secs(30)));
            if r.ok() { Ok(()) } else { Err(format!("reg import falhou: {}", r.stderr.trim())) }
        }
        "service_start" => {
            let name = action["name"].as_str().ok_or("service_start sem name")?;
            let prev = action["prev"].as_str().unwrap_or("Manual");
            let code = service_start_code(prev);
            let r = proc::run_command("sc.exe", &["config".into(), name.into(), "start=".into(), code.into()], None, &[], Some(std::time::Duration::from_secs(20)));
            if r.ok() { Ok(()) } else { Err(format!("sc config falhou: {}", r.stderr.trim())) }
        }
        "file_restore" => {
            let backup = action["backup"].as_str().ok_or("file_restore sem backup")?;
            let path = action["path"].as_str().ok_or("file_restore sem path")?;
            std::fs::copy(backup, path).map(|_| ()).map_err(|e| e.to_string())
        }
        "cmd" => {
            let args: Vec<String> = action["args"].as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect()).unwrap_or_default();
            if args.is_empty() { return Ok(()); }
            let r = proc::run_command(&args[0], &args[1..], None, &[], Some(std::time::Duration::from_secs(120)));
            if r.ok() { Ok(()) } else { Err(format!("cmd reverso falhou: {}", r.stderr.trim())) }
        }
        _ => Ok(()),
    }
}

pub fn revert_in(base: &Path, receipt_id: &str) -> Result<String, String> {
    let mut receipt = read_journal(base, receipt_id)?;
    if receipt.status == "revertido" {
        return Ok("recibo ja estava revertido".into());
    }
    let mut errors = Vec::new();
    let mut done = 0;
    for action in receipt.actions.clone().iter().rev() {
        match revert_action(action) {
            Ok(()) => done += 1,
            Err(e) => errors.push(e),
        }
    }
    if errors.is_empty() {
        receipt.status = "revertido".into();
        receipt.finished_at = Some(Local::now().to_rfc3339());
        write_journal(base, &receipt)?;
        Ok(format!("{done} acao(oes) revertida(s)"))
    } else {
        Err(format!("{} acao(oes) revertida(s), falhas: {}", done, errors.join("; ")))
    }
}

pub fn revert(receipt_id: &str) -> Result<String, String> {
    revert_in(&paths::backups_dir(), receipt_id)
}

pub fn list_receipts_in(base: &Path) -> Vec<Receipt> {
    let mut out = Vec::new();
    let Ok(rd) = std::fs::read_dir(base) else { return out; };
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

pub fn revert_all_in(base: &Path) -> Vec<(String, Result<String, String>)> {
    let mut out = Vec::new();
    for r in list_receipts_in(base) {
        if r.status == "aplicado" || r.status == "em_andamento" {
            let res = revert_in(base, &r.id);
            out.push((r.id, res));
        }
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
        let _ = hkcu.delete_subkey_all(format!(r"Software\PCSentinelTest\{sub}"));
    }

    #[test]
    fn reg_set_and_revert_removes_value() {
        clean_test_key("Safety");
        let base = std::env::temp_dir().join(format!("pcs-safety-{}-1", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let key = r"HKCU\Software\PCSentinelTest\Safety";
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
        let base = std::env::temp_dir().join(format!("pcs-safety-{}-2", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let key = r"HKCU\Software\PCSentinelTest\Safety2";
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
        let base = std::env::temp_dir().join(format!("pcs-safety-{}-3", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let key = r"HKCU\Software\PCSentinelTest\Safety3";
        reg_set(key, "Del", &json!("abc"), "sz").unwrap();
        let rid = journal_begin_in(&base, "teste_del", "Teste delete").unwrap();
        apply_reg_delete(&base, &rid, key, "Del").unwrap();
        assert!(reg_read(key, "Del").unwrap().is_none());
        revert_in(&base, &rid).unwrap();
        assert_eq!(reg_read(key, "Del").unwrap().unwrap()["value"], "abc");
        clean_test_key("Safety3");
        let _ = std::fs::remove_dir_all(&base);
    }
}
