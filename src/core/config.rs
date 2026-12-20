//! Configuracao persistente + segredos protegidos com DPAPI.
use crate::core::paths;
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::path::{Path, PathBuf};

/// Limite de chaves do VirusTotal suportadas por configuracao.
pub const VT_MAX_KEYS: usize = 8;

/// Nome legado do segredo do VirusTotal (configuracao antiga: uma unica chave).
pub const VT_LEGACY_SECRET: &str = "vt_api_key";
pub const CONFIG_SCHEMA: u64 = 2;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecretRead {
    Missing,
    Readable(String),
    Unreadable,
}

/// Metadados de uma chave do VirusTotal.
///
/// O segredo **nao** fica aqui: ele vive em `secrets["vt_key_<id>"]` (DPAPI).
/// O `id` e um identificador estavel (nao deriva do segredo), usado tambem
/// como chave do estado de cota em `vt_usage.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VtKeyMeta {
    /// Identificador da chave (ex.: "k1").
    pub id: String,
    /// Rotulo mostrado na interface.
    #[serde(default)]
    pub label: String,
    /// Chave habilitada para uso nas consultas.
    #[serde(default = "vt_key_enabled_default")]
    pub enabled: bool,
}

fn vt_key_enabled_default() -> bool {
    true
}

pub fn defaults() -> Map<String, Value> {
    let mut m = Map::new();
    m.insert("schema".into(), json!(CONFIG_SCHEMA));
    m.insert("tron_path".into(), Value::Null);
    m.insert("hydra_games_dirs".into(), json!([]));
    m.insert("vt_daily_budget".into(), json!(450));
    m.insert("vt_scan_cap".into(), json!(250));
    m.insert("vt_allow_upload".into(), json!(false));
    m.insert("vt_include_all_files".into(), json!(false));
    m.insert("vt_keys".into(), json!([]));
    m.insert("auto_remediate_games".into(), json!(false));
    m.insert("first_run".into(), json!(true));
    m.insert("tron_profile".into(), json!("padrão"));
    m.insert("auto_elevate".into(), json!(true));
    // Sons de conclusao de acoes (v1.1).
    m.insert("sound_enabled".into(), json!(true));
    m.insert("sound_success".into(), json!("Asterisk"));
    m.insert("sound_error".into(), json!("Exclamation"));
    // Atualizacoes do proprio app e da central.
    m.insert("auto_check_updates".into(), json!(true));
    m.insert("auto_update_app".into(), json!(false));
    m.insert("auto_update_app_confirmed".into(), json!(false));
    // Canal de atualizacao do proprio app: "false" = estavel, "true" = inclui beta.
    m.insert("update_beta_channel".into(), json!(false));
    // Detecao automatica de caminhos (v1.1).
    m.insert("tron_auto_detect".into(), json!(true));
    m.insert("hydra_auto_detect".into(), json!(true));
    m.insert("hydra_games_auto_dirs".into(), json!(true));
    m
}

#[cfg(windows)]
fn dpapi_protect(text: &str) -> Result<String, String> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{CryptProtectData, CRYPT_INTEGER_BLOB};
    let raw = text.as_bytes().to_vec();
    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: raw.len() as u32,
        pbData: raw.as_ptr() as *mut u8,
    };
    let mut out_blob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };
    let ok = unsafe {
        CryptProtectData(
            &in_blob,
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null_mut(),
            std::ptr::null(),
            0x1, // CRYPTPROTECT_UI_FORBIDDEN
            &mut out_blob,
        )
    };
    if ok == 0 {
        return Err("CryptProtectData falhou".into());
    }
    let enc = unsafe {
        let slice = std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize);
        let b64 = base64::engine::general_purpose::STANDARD.encode(slice);
        let _ = LocalFree(out_blob.pbData as *mut core::ffi::c_void);
        b64
    };
    Ok(format!("dpapi:{enc}"))
}

#[cfg(windows)]
fn dpapi_unprotect(token: &str) -> Result<String, String> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{CryptUnprotectData, CRYPT_INTEGER_BLOB};
    let Some(b64) = token.strip_prefix("dpapi:") else {
        return Ok(String::new());
    };
    let raw = base64::engine::general_purpose::STANDARD
        .decode(b64)
        .map_err(|e| e.to_string())?;
    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: raw.len() as u32,
        pbData: raw.as_ptr() as *mut u8,
    };
    let mut out_blob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };
    let ok = unsafe {
        CryptUnprotectData(
            &in_blob,
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null_mut(),
            std::ptr::null(),
            0x1,
            &mut out_blob,
        )
    };
    if ok == 0 {
        return Err("CryptUnprotectData falhou".into());
    }
    let data = unsafe {
        let slice = std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize);
        let v = slice.to_vec();
        let _ = LocalFree(out_blob.pbData as *mut core::ffi::c_void);
        v
    };
    Ok(String::from_utf8_lossy(&data).into_owned())
}

#[cfg(not(windows))]
fn dpapi_protect(text: &str) -> Result<String, String> {
    Ok(format!(
        "b64:{}",
        base64::engine::general_purpose::STANDARD.encode(text.as_bytes())
    ))
}

#[cfg(not(windows))]
fn dpapi_unprotect(token: &str) -> Result<String, String> {
    if let Some(b) = token.strip_prefix("b64:") {
        let raw = base64::engine::general_purpose::STANDARD
            .decode(b)
            .map_err(|e| e.to_string())?;
        return Ok(String::from_utf8_lossy(&raw).into_owned());
    }
    Ok(String::new())
}

pub fn mask_secret(s: &str) -> String {
    let chars: Vec<char> = s.chars().collect();
    if chars.is_empty() {
        return String::new();
    }
    if chars.len() <= 8 {
        return "*".repeat(chars.len());
    }
    let first: String = chars[..4].iter().collect();
    let last: String = chars[chars.len() - 4..].iter().collect();
    format!("{first}…{last}")
}

#[derive(Debug, Clone)]
pub struct Config {
    pub data: Map<String, Value>,
    pub path: PathBuf,
}

impl Config {
    pub fn new(data: Option<Map<String, Value>>, path: Option<PathBuf>) -> Self {
        let mut merged = defaults();
        if let Some(d) = data {
            for (k, v) in d {
                merged.insert(k, v);
            }
        }
        let mut cfg = Self {
            data: merged,
            path: path.unwrap_or_else(paths::config_path),
        };
        // Migracao em memoria: a chave unica legada vira a chave "k1" da lista.
        // O arquivo so e reescrito no proximo `save`.
        cfg.migrate_vt_keys();
        let schema = cfg
            .data
            .get("schema")
            .and_then(Value::as_u64)
            .unwrap_or(0)
            .max(CONFIG_SCHEMA);
        cfg.data.insert("schema".into(), json!(schema));
        cfg
    }

    pub fn load(path: Option<&Path>) -> Self {
        let p = path
            .map(|x| x.to_path_buf())
            .unwrap_or_else(paths::config_path);
        let data = std::fs::read_to_string(&p).ok().and_then(|s| {
            match serde_json::from_str::<Map<String, Value>>(&s) {
                Ok(m) => Some(m),
                Err(_) => {
                    // Nao sobrescreve silenciosamente a config original: guarda copia para recuperacao manual.
                    let _ = std::fs::write(p.with_extension("json.corrompido"), &s);
                    None
                }
            }
        });
        Self::new(data, Some(p))
    }

    pub fn save(&self) -> Result<(), String> {
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let text = serde_json::to_string_pretty(&Value::Object(self.data.clone()))
            .map_err(|e| e.to_string())?;
        // tmp unico por processo (duas instancias nao colidem) + rename atomico.
        let tmp = self
            .path
            .with_extension(format!("json.tmp-{}", std::process::id()));
        std::fs::write(&tmp, text).map_err(|e| e.to_string())?;
        std::fs::rename(&tmp, &self.path).map_err(|e| {
            let _ = std::fs::remove_file(&tmp);
            e.to_string()
        })?;
        Ok(())
    }

    /// Exporta um backup JSON somente de configuração. Segredos DPAPI são
    /// omitidos por padrão; quando incluídos, continuam cifrados e vinculados
    /// ao usuário Windows e à máquina de origem.
    pub fn export_backup_to(&self, path: &Path, include_dpapi_secrets: bool) -> Result<(), String> {
        let mut data = self.data.clone();
        if !include_dpapi_secrets {
            data.remove("secrets");
        }
        let backup = json!({ "format": "pc-sentinel-config-backup", "schema": 1, "config": data });
        let text = serde_json::to_vec_pretty(&backup).map_err(|e| e.to_string())?;
        let parent = path.parent().ok_or("caminho do backup sem pasta")?;
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        // create_new impede sobrescrever silenciosamente um backup existente.
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .map_err(|e| e.to_string())?;
        use std::io::Write;
        file.write_all(&text).map_err(|e| e.to_string())
    }

    /// Importa um backup validado. Segredos omitidos mantêm os segredos locais;
    /// blobs exportados só são usáveis quando DPAPI reconhecer o contexto.
    pub fn import_backup_from(path: &Path, current: &Config) -> Result<Config, String> {
        let text = std::fs::read_to_string(path).map_err(|e| format!("ler backup: {e}"))?;
        let backup: Value =
            serde_json::from_str(&text).map_err(|_| "Backup JSON inválido.".to_string())?;
        if backup.get("format").and_then(Value::as_str) != Some("pc-sentinel-config-backup") {
            return Err("Este arquivo não é um backup de configuração do PC Sentinel.".into());
        }
        let mut imported = backup
            .get("config")
            .and_then(Value::as_object)
            .cloned()
            .ok_or("Backup sem configuração válida.")?;
        let mut secrets = current
            .data
            .get("secrets")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        for (key, value) in imported
            .get("secrets")
            .and_then(Value::as_object)
            .into_iter()
            .flatten()
        {
            secrets.insert(key.clone(), value.clone());
        }
        if !secrets.is_empty() {
            imported.insert("secrets".into(), Value::Object(secrets));
        }
        Ok(Config::new(Some(imported), Some(current.path.clone())))
    }

    pub fn get(&self, key: &str) -> Value {
        self.data.get(key).cloned().unwrap_or_else(|| Value::Null)
    }

    pub fn get_str(&self, key: &str) -> Option<String> {
        self.data
            .get(key)
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
    }

    pub fn get_bool(&self, key: &str) -> bool {
        self.data
            .get(key)
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
    }

    pub fn get_i64(&self, key: &str) -> i64 {
        self.data.get(key).and_then(|v| v.as_i64()).unwrap_or(0)
    }

    pub fn get_string_list(&self, key: &str) -> Vec<String> {
        self.data
            .get(key)
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn set(&mut self, key: &str, value: Value) {
        self.data.insert(key.to_string(), value);
    }

    pub fn set_many(&mut self, values: Map<String, Value>) {
        for (k, v) in values {
            self.data.insert(k, v);
        }
    }

    /// Grava um segredo protegido com DPAPI.
    ///
    /// `vt_api_key` e o nome legado (configuracao antiga, uma unica chave): ele
    /// continua funcionando e passa a gravar na **primeira chave habilitada** da
    /// lista (ou cria a chave `k1` se ainda nao houver nenhuma). Valor vazio
    /// limpa o segredo dessa chave — as demais chaves da lista nao sao tocadas.
    /// Use `vt_add_key`/`vt_remove_key` para gerenciar a lista.
    pub fn set_secret(&mut self, name: &str, value: &str) -> Result<(), String> {
        if name != VT_LEGACY_SECRET {
            return self.set_secret_raw(name, value);
        }
        let keys = self.vt_keys();
        let target = keys.iter().find(|k| k.enabled).or_else(|| keys.first());
        match target {
            Some(k) => {
                let id = k.id.clone();
                if value.trim().is_empty() {
                    self.remove_secret_raw(&Self::vt_secret_name(&id));
                    self.remove_secret_raw(VT_LEGACY_SECRET);
                } else {
                    self.set_secret_raw(&Self::vt_secret_name(&id), value.trim())?;
                }
                Ok(())
            }
            None => {
                if value.trim().is_empty() {
                    self.remove_secret_raw(VT_LEGACY_SECRET);
                    Ok(())
                } else {
                    self.vt_add_key("Chave 1", value.trim()).map(|_| ())
                }
            }
        }
    }

    /// Le um segredo (descriptografado).
    ///
    /// `vt_api_key` (legado) devolve o segredo da primeira chave habilitada
    /// com valor nao vazio, para o codigo antigo continuar funcionando.
    pub fn get_secret(&self, name: &str) -> String {
        if name == VT_LEGACY_SECRET {
            return self.vt_any_key_secret();
        }
        self.secret_raw(name)
    }

    // -------------------- Segredos (internos) --------------------

    fn secret_raw(&self, name: &str) -> String {
        match self.secret_read(name) {
            SecretRead::Readable(value) => value,
            SecretRead::Missing | SecretRead::Unreadable => String::new(),
        }
    }

    fn secret_read(&self, name: &str) -> SecretRead {
        let token = self
            .data
            .get("secrets")
            .and_then(|s| s.get(name))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if token.is_empty() {
            return SecretRead::Missing;
        }
        dpapi_unprotect(token)
            .map(SecretRead::Readable)
            .unwrap_or(SecretRead::Unreadable)
    }

    fn set_secret_raw(&mut self, name: &str, value: &str) -> Result<(), String> {
        let secrets = self.data.entry("secrets").or_insert_with(|| json!({}));
        if !secrets.is_object() {
            return Err("O bloco de segredos da configuração está inválido; foi preservado para recuperação.".into());
        }
        let obj = secrets.as_object_mut().expect("secrets e objeto");
        if value.is_empty() {
            obj.remove(name);
        } else {
            obj.insert(name.to_string(), json!(dpapi_protect(value)?));
        }
        Ok(())
    }

    fn remove_secret_raw(&mut self, name: &str) {
        if let Some(obj) = self.data.get_mut("secrets").and_then(|s| s.as_object_mut()) {
            obj.remove(name);
        }
    }

    // -------------------- Chaves do VirusTotal --------------------

    /// Nome do segredo que guarda a chave `id`.
    fn vt_secret_name(id: &str) -> String {
        format!("vt_key_{id}")
    }

    /// Metadados de todas as chaves do VirusTotal (na ordem da lista).
    pub fn vt_keys(&self) -> Vec<VtKeyMeta> {
        let Some(arr) = self.data.get("vt_keys").and_then(|v| v.as_array()) else {
            return Vec::new();
        };
        arr.iter()
            .filter_map(|v| serde_json::from_value::<VtKeyMeta>(v.clone()).ok())
            .filter(|k| !k.id.trim().is_empty())
            .enumerate()
            .map(|(i, mut k)| {
                if k.label.trim().is_empty() {
                    k.label = format!("Chave {}", i + 1);
                }
                k
            })
            .collect()
    }

    fn set_vt_keys(&mut self, keys: &[VtKeyMeta]) {
        let arr: Vec<Value> = keys
            .iter()
            .map(|k| serde_json::to_value(k).unwrap_or(Value::Null))
            .collect();
        self.data.insert("vt_keys".to_string(), Value::Array(arr));
    }

    /// Segredo (texto puro) de uma chave especifica.
    pub fn vt_key_secret(&self, id: &str) -> String {
        self.secret_raw(&Self::vt_secret_name(id))
    }

    pub fn vt_key_read(&self, id: &str) -> SecretRead {
        self.secret_read(&Self::vt_secret_name(id))
    }

    /// Substitui o segredo de um id existente, inclusive quando o blob DPAPI
    /// antigo não pode ser lido. Os metadados e o id (e portanto a cota) ficam.
    pub fn vt_replace_key_secret(&mut self, id: &str, secret: &str) -> Result<(), String> {
        if !self.vt_keys().iter().any(|key| key.id == id) {
            return Err("Chave do VirusTotal não encontrada.".into());
        }
        let value = secret.trim();
        if value.is_empty() {
            return Err("A chave não pode ficar vazia.".into());
        }
        self.set_secret_raw(&Self::vt_secret_name(id), value)
    }

    /// Segredo da primeira chave habilitada que tenha valor (vazio se nenhuma).
    pub fn vt_any_key_secret(&self) -> String {
        for k in self.vt_keys() {
            if !k.enabled {
                continue;
            }
            let s = self.vt_key_secret(&k.id);
            if !s.trim().is_empty() {
                return s;
            }
        }
        String::new()
    }

    /// Metadados da primeira chave habilitada.
    pub fn vt_first_enabled(&self) -> Option<VtKeyMeta> {
        self.vt_keys().into_iter().find(|k| k.enabled)
    }

    /// Adiciona uma chave (limite de {VT_MAX_KEYS}). Retorna o id gerado.
    pub fn vt_add_key(&mut self, label: &str, secret: &str) -> Result<String, String> {
        let secret = secret.trim();
        if secret.is_empty() {
            return Err("A chave não pode ficar vazia.".into());
        }
        let mut keys = self.vt_keys();
        if keys.len() >= VT_MAX_KEYS {
            return Err(format!(
                "Limite de {VT_MAX_KEYS} chaves do VirusTotal atingido."
            ));
        }
        let id = Self::next_vt_key_id(&keys);
        let label = label.trim();
        let label = if label.is_empty() {
            format!("Chave {}", keys.len() + 1)
        } else {
            label.chars().take(40).collect::<String>()
        };
        self.set_secret_raw(&Self::vt_secret_name(&id), secret)?;
        keys.push(VtKeyMeta {
            id: id.clone(),
            label,
            enabled: true,
        });
        self.set_vt_keys(&keys);
        Ok(id)
    }

    /// Remove uma chave (metadados + segredo protegido).
    pub fn vt_remove_key(&mut self, id: &str) {
        let mut keys = self.vt_keys();
        keys.retain(|k| k.id != id);
        self.set_vt_keys(&keys);
        self.remove_secret_raw(&Self::vt_secret_name(id));
    }

    /// Habilita/desabilita uma chave (a cota e sempre contada por chave).
    pub fn vt_set_key_enabled(&mut self, id: &str, enabled: bool) {
        let mut keys = self.vt_keys();
        for k in keys.iter_mut() {
            if k.id == id {
                k.enabled = enabled;
            }
        }
        self.set_vt_keys(&keys);
    }

    /// Proximo id livre ("k1", "k2", ...). O id nunca deriva do segredo.
    fn next_vt_key_id(keys: &[VtKeyMeta]) -> String {
        let mut n = 1usize;
        loop {
            let cand = format!("k{n}");
            if !keys.iter().any(|k| k.id == cand) {
                return cand;
            }
            n += 1;
        }
    }

    /// Migracao da configuracao antiga (uma unica chave em `secrets.vt_api_key`)
    /// para a lista de chaves. Roda em memoria no load; o arquivo e reescrito
    /// apenas no proximo `save`.
    fn migrate_vt_keys(&mut self) {
        if !self.vt_keys().is_empty() {
            return;
        }
        let legacy_token = self
            .data
            .get("secrets")
            .and_then(|v| v.get(VT_LEGACY_SECRET))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        if let Some(token) =
            legacy_token.filter(|t| t.starts_with("dpapi:") || t.starts_with("b64:"))
        {
            let id = "k1".to_string();
            let secrets = self.data.entry("secrets").or_insert_with(|| json!({}));
            if let Some(map) = secrets.as_object_mut() {
                map.entry(Self::vt_secret_name(&id)).or_insert(json!(token));
                map.remove(VT_LEGACY_SECRET);
                self.set_vt_keys(&[VtKeyMeta {
                    id,
                    label: "Chave 1".into(),
                    enabled: true,
                }]);
                return;
            }
        }
        let legacy = self.secret_raw(VT_LEGACY_SECRET);
        if legacy.trim().is_empty() {
            return;
        }
        let id = "k1".to_string();
        if self
            .set_secret_raw(&Self::vt_secret_name(&id), legacy.trim())
            .is_ok()
        {
            self.set_vt_keys(&[VtKeyMeta {
                id,
                label: "Chave 1".into(),
                enabled: true,
            }]);
            self.remove_secret_raw(VT_LEGACY_SECRET);
        }
    }
}

impl Default for Config {
    fn default() -> Self {
        Self::new(None, None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_present() {
        let cfg = Config::new(
            None,
            Some(std::env::temp_dir().join("pc-sentinel-cfg-test.json")),
        );
        assert_eq!(cfg.get_i64("vt_daily_budget"), 450);
        assert_eq!(cfg.get_str("tron_profile").as_deref(), Some("padrão"));
        assert!(!cfg.get_bool("vt_allow_upload"));
        assert!(!defaults()["auto_update_app"].as_bool().unwrap());
        assert!(!defaults()["auto_update_app_confirmed"].as_bool().unwrap());
    }

    #[test]
    fn dpapi_roundtrip_and_secret_not_plaintext() {
        let mut cfg = Config::new(
            None,
            Some(std::env::temp_dir().join("pc-sentinel-cfg-secret.json")),
        );
        cfg.set_secret("vt_api_key", "chave-super-secreta-123")
            .unwrap();
        let raw = serde_json::to_string(&cfg.data).unwrap();
        assert!(!raw.contains("chave-super-secreta-123"));
        // Em Windows DPAPI deve funcionar; se falhar, o segredo fica vazio e o teste avisa.
        let got = cfg.get_secret("vt_api_key");
        assert_eq!(got, "chave-super-secreta-123");
        cfg.set_secret("vt_api_key", "").unwrap();
        assert_eq!(cfg.get_secret("vt_api_key"), "");
    }

    #[test]
    fn upgrade_schema_preserva_multiplas_chaves_e_todos_os_secrets() {
        let dir = std::env::temp_dir().join(format!(
            "pcs-schema-{}-{}",
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or_default()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.json");
        let mut secrets = Map::new();
        secrets.insert(
            "vt_key_k1".into(),
            json!(dpapi_protect("principal-1").unwrap()),
        );
        secrets.insert(
            "vt_key_k2".into(),
            json!(dpapi_protect("principal-2").unwrap()),
        );
        secrets.insert("future_plugin_token".into(), json!("opaque:keep-me"));
        let old = json!({"schema": 1, "vt_keys": [{"id":"k1","label":"Ativa","enabled":true},{"id":"k2","label":"Pausa","enabled":false}], "secrets":secrets, "first_run":false, "tron_profile":"Meu perfil", "sound_enabled":false, "sound_success":"Windows Notify", "update_beta_channel":true, "hydra_games_dirs":["C:/Jogos"], "vt_daily_budget":333});
        std::fs::write(&path, serde_json::to_vec(&old).unwrap()).unwrap();
        let mut cfg = Config::load(Some(&path));
        assert_eq!(cfg.get_i64("schema") as u64, CONFIG_SCHEMA);
        assert_eq!(cfg.vt_key_secret("k1"), "principal-1");
        assert_eq!(cfg.vt_key_secret("k2"), "principal-2");
        assert!(cfg.vt_keys()[0].enabled && !cfg.vt_keys()[1].enabled);
        assert_eq!(cfg.get_str("tron_profile").as_deref(), Some("Meu perfil"));
        assert!(!cfg.get_bool("sound_enabled"));
        assert!(cfg.get_bool("update_beta_channel"));
        assert_eq!(cfg.get_i64("vt_daily_budget"), 333);
        assert_eq!(cfg.get_string_list("hydra_games_dirs"), vec!["C:/Jogos"]);
        assert_eq!(cfg.get("secrets")["future_plugin_token"], "opaque:keep-me");
        cfg.save().unwrap();
        let reloaded = Config::load(Some(&path));
        assert_eq!(reloaded.vt_key_secret("k1"), "principal-1");
        assert_eq!(reloaded.vt_key_secret("k2"), "principal-2");
        assert_eq!(
            reloaded.get_str("tron_profile").as_deref(),
            Some("Meu perfil")
        );
        assert!(!reloaded.get_bool("sound_enabled"));
        assert!(reloaded.get_bool("update_beta_channel"));
        assert_eq!(
            reloaded.get("secrets")["future_plugin_token"],
            "opaque:keep-me"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn segredo_dpapi_ilegivel_permanece_recuperavel_sem_trocar_id() {
        let mut data = defaults();
        data.insert(
            "vt_keys".into(),
            json!([{"id":"k7","label":"Conta","enabled":true}]),
        );
        data.insert(
            "secrets".into(),
            json!({"vt_key_k7":"dpapi:bm90LWEtZHBhcGktYmxvYg==","plugin_secret":"keep"}),
        );
        let mut cfg = Config::new(
            Some(data),
            Some(std::env::temp_dir().join("pcs-invalid-dpapi-config.json")),
        );
        assert_eq!(cfg.vt_key_read("k7"), SecretRead::Unreadable);
        cfg.vt_replace_key_secret("k7", "chave-reinserida").unwrap();
        assert_eq!(cfg.vt_keys()[0].id, "k7");
        assert_eq!(cfg.vt_key_secret("k7"), "chave-reinserida");
        assert_eq!(cfg.get("secrets")["plugin_secret"], "keep");
    }

    #[test]
    fn backup_padrao_omite_segredos_e_importacao_preserva_secrets_locais() {
        let dir = std::env::temp_dir().join(format!(
            "pcs-backup-{}-{}",
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or_default()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("backup.json");
        let mut source = Config::new(None, Some(dir.join("source.json")));
        let id = source.vt_add_key("Conta", "segredo-backup").unwrap();
        source.set("first_run", json!(false));
        source.export_backup_to(&path, false).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(!text.contains("dpapi:"));
        assert!(!text.contains("segredo-backup"));
        let mut current = Config::new(None, Some(dir.join("current.json")));
        current.vt_add_key("Local", "segredo-local").unwrap();
        let imported = Config::import_backup_from(&path, &current).unwrap();
        assert_eq!(imported.get_bool("first_run"), false);
        assert_eq!(imported.vt_key_secret("k1"), "segredo-local");
        assert_eq!(imported.vt_keys()[0].id, id);
        assert!(
            source.export_backup_to(&path, false).is_err(),
            "backup existente nao pode ser sobrescrito"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn backup_com_dpapi_inclui_somente_blob_cifrado() {
        let dir = std::env::temp_dir().join(format!(
            "pcs-backup-dpapi-{}-{}",
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or_default()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let mut cfg = Config::new(None, Some(dir.join("config.json")));
        cfg.vt_add_key("Conta", "segredo-nao-claro").unwrap();
        let path = dir.join("with-dpapi.json");
        cfg.export_backup_to(&path, true).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("dpapi:") || text.contains("b64:"));
        assert!(!text.contains("segredo-nao-claro"));
        let current = Config::new(None, Some(dir.join("current.json")));
        let imported = Config::import_backup_from(&path, &current).unwrap();
        assert_eq!(imported.vt_key_secret("k1"), "segredo-nao-claro");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn chave_vt_e_cota_fazem_roundtrip_ao_migrar_data_legado() {
        let dir = std::env::temp_dir().join(format!(
            "pcs-data-migrate-vt-{}-{}",
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or_default()
        ));
        let legacy = dir.join("programa");
        let canonical = dir.join("localappdata/PCSentinel/data");
        std::fs::create_dir_all(legacy.join("data")).unwrap();
        let raw = json!({"schema":1,"vt_keys":[{"id":"k4","label":"Conta","enabled":true}],"secrets":{"vt_key_k4":dpapi_protect("chave-legada-roundtrip").unwrap()}});
        std::fs::write(
            legacy.join("data/config.json"),
            serde_json::to_vec(&raw).unwrap(),
        )
        .unwrap();
        std::fs::write(
            legacy.join("data/vt_usage.json"),
            r#"{"schema":2,"keys":{"k4":{"day":"2026-12-20","used":73}}}"#,
        )
        .unwrap();
        crate::core::paths::migrate_legacy_data_to(&canonical, &[legacy.clone()]).unwrap();
        let migrated = Config::load(Some(&canonical.join("config.json")));
        assert_eq!(migrated.vt_key_secret("k4"), "chave-legada-roundtrip");
        let usage: Value =
            serde_json::from_slice(&std::fs::read(canonical.join("vt_usage.json")).unwrap())
                .unwrap();
        assert_eq!(usage["keys"]["k4"]["used"], 73);
        assert!(legacy.join("data/config.json").exists());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn mask_secret_masks() {
        assert_eq!(mask_secret(""), "");
        assert_eq!(mask_secret("abc"), "***");
        assert_eq!(mask_secret("1234567890abcdef"), "1234…cdef");
    }

    #[test]
    fn migra_chave_unica_legada_para_lista() {
        let dir = std::env::temp_dir().join(format!("pcs-cfg-mig-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.json");
        // Configuracao antiga: uma unica chave em secrets.vt_api_key.
        let mut legacy = Map::new();
        let mut secrets = Map::new();
        secrets.insert(
            VT_LEGACY_SECRET.to_string(),
            json!(dpapi_protect("chave-legada-abc").unwrap()),
        );
        legacy.insert("secrets".into(), json!(secrets));
        std::fs::write(&path, serde_json::to_string(&legacy).unwrap()).unwrap();

        let cfg = Config::load(Some(&path));
        let keys = cfg.vt_keys();
        assert_eq!(keys.len(), 1, "a chave legada deve virar 1 chave na lista");
        assert_eq!(keys[0].id, "k1");
        assert_eq!(keys[0].label, "Chave 1");
        assert!(keys[0].enabled);
        assert_eq!(cfg.vt_key_secret("k1"), "chave-legada-abc");
        // compatibilidade: o nome legado devolve a primeira chave habilitada.
        assert_eq!(cfg.get_secret(VT_LEGACY_SECRET), "chave-legada-abc");
        assert_eq!(cfg.vt_any_key_secret(), "chave-legada-abc");
        assert!(cfg.vt_first_enabled().is_some());
        // o segredo legado some da configuracao (o arquivo so muda no proximo save).
        let raw = serde_json::to_string(&cfg.data).unwrap();
        assert!(!raw.contains("chave-legada-abc"), "segredo em texto puro");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn chave_legada_com_dpapi_invalido_vira_item_recuperavel_sem_descartar_blob() {
        let dir = std::env::temp_dir().join(format!(
            "pcs-legacy-invalid-{}-{}",
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or_default()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.json");
        let blob = "dpapi:bm90LWEtZHBhcGktYmxvYg==";
        std::fs::write(
            &path,
            format!("{{\"secrets\":{{\"vt_api_key\":\"{blob}\",\"unknown\":\"keep\"}}}}"),
        )
        .unwrap();
        let mut cfg = Config::load(Some(&path));
        assert_eq!(cfg.vt_keys().len(), 1);
        assert_eq!(cfg.vt_key_read("k1"), SecretRead::Unreadable);
        assert_eq!(cfg.get("secrets")["vt_key_k1"], blob);
        assert_eq!(cfg.get("secrets")["unknown"], "keep");
        cfg.vt_replace_key_secret("k1", "nova-chave").unwrap();
        assert_eq!(cfg.vt_key_secret("k1"), "nova-chave");
        assert_eq!(cfg.vt_keys()[0].id, "k1");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn migra_sem_zerar_o_segredo_ja_protegido() {
        let dir = std::env::temp_dir().join(format!("pcs-cfg-mig2-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.json");
        let mut legacy = Map::new();
        let mut secrets = Map::new();
        secrets.insert(
            VT_LEGACY_SECRET.to_string(),
            json!(dpapi_protect("segredo-top").unwrap()),
        );
        legacy.insert("secrets".into(), json!(secrets));
        std::fs::write(&path, serde_json::to_string(&legacy).unwrap()).unwrap();
        let cfg = Config::load(Some(&path));
        assert_eq!(cfg.vt_key_secret("k1"), "segredo-top");
        assert_eq!(cfg.get_secret(VT_LEGACY_SECRET), "segredo-top");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn gerencia_lista_de_chaves() {
        let mut cfg = Config::new(
            None,
            Some(std::env::temp_dir().join("pc-sentinel-cfg-keys.json")),
        );
        let id1 = cfg.vt_add_key("Conta principal", "segredo-1").unwrap();
        let id2 = cfg.vt_add_key("", "segredo-2").unwrap();
        assert_ne!(id1, id2);
        assert_eq!(cfg.vt_keys().len(), 2);
        assert_eq!(cfg.vt_keys()[1].label, "Chave 2", "label padrao");
        assert_eq!(cfg.vt_key_secret(&id2), "segredo-2");
        assert_eq!(cfg.get_secret(VT_LEGACY_SECRET), "segredo-1");
        // desabilitar a primeira: get_secret legado passa a devolver a segunda.
        cfg.vt_set_key_enabled(&id1, false);
        assert_eq!(cfg.get_secret(VT_LEGACY_SECRET), "segredo-2");
        assert_eq!(cfg.vt_first_enabled().unwrap().id, id2);
        // remover limpa o segredo tambem.
        cfg.vt_remove_key(&id1);
        assert_eq!(cfg.vt_keys().len(), 1);
        assert_eq!(cfg.vt_key_secret(&id1), "");
    }

    #[test]
    fn limite_de_oito_chaves() {
        let mut cfg = Config::new(
            None,
            Some(std::env::temp_dir().join("pc-sentinel-cfg-limite.json")),
        );
        for i in 0..VT_MAX_KEYS {
            cfg.vt_add_key("", &format!("segredo-{i}")).unwrap();
        }
        assert_eq!(cfg.vt_keys().len(), VT_MAX_KEYS);
        let err = cfg.vt_add_key("", "excedente").unwrap_err();
        assert!(err.contains("8"), "erro deve citar o limite: {err}");
        assert_eq!(
            cfg.vt_keys().len(),
            VT_MAX_KEYS,
            "nao pode passar do limite"
        );
    }

    #[test]
    fn set_secret_legado_cria_k1_quando_nao_ha_chaves() {
        let mut cfg = Config::new(
            None,
            Some(std::env::temp_dir().join("pc-sentinel-cfg-legacy.json")),
        );
        cfg.set_secret(VT_LEGACY_SECRET, "primeira").unwrap();
        let keys = cfg.vt_keys();
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].id, "k1");
        assert_eq!(cfg.get_secret(VT_LEGACY_SECRET), "primeira");
        // set legado sobrescreve a primeira chave habilitada
        cfg.set_secret(VT_LEGACY_SECRET, "segunda-versao").unwrap();
        assert_eq!(cfg.vt_key_secret("k1"), "segunda-versao");
        assert_eq!(cfg.vt_keys().len(), 1, "nao cria chave extra");
        // valor vazio limpa
        cfg.set_secret(VT_LEGACY_SECRET, "").unwrap();
        assert_eq!(cfg.get_secret(VT_LEGACY_SECRET), "");
    }

    #[test]
    fn segredo_nunca_aparece_em_plano_e_nem_no_arquivo() {
        let mut cfg = Config::new(
            None,
            Some(std::env::temp_dir().join("pc-sentinel-cfg-seg.json")),
        );
        cfg.vt_add_key("Chave 1", "0123456789abcdefSECRETO")
            .unwrap();
        let raw = serde_json::to_string(&cfg.data).unwrap();
        assert!(!raw.contains("SECRETO"));
        assert!(raw.contains("vt_key_k1"), "o segredo fica em vt_key_<id>");
    }
}

