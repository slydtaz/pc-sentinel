//! Inventário somente de leitura de aplicativos Win32 registrados no Windows.
//!
//! O inventário não executa `UninstallString` nem altera registro/arquivos. A
//! execução e a quarentena exigem uma etapa de segurança própria.
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppScope {
    Usuario,
    Maquina,
}

impl AppScope {
    pub fn label(self) -> &'static str {
        match self {
            Self::Usuario => "Usuário",
            Self::Maquina => "Máquina",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstalledApp {
    pub id: String,
    pub name: String,
    pub publisher: String,
    pub version: String,
    pub install_date: String,
    pub estimated_bytes: Option<u64>,
    pub install_location: String,
    pub scope: AppScope,
    pub system_component: bool,
}

#[derive(Debug, Deserialize)]
struct RegistryFixture {
    id: String,
    #[serde(default)]
    display_name: String,
    #[serde(default)]
    publisher: String,
    #[serde(default)]
    display_version: String,
    #[serde(default)]
    install_date: String,
    #[serde(default)]
    estimated_size_kb: Option<u64>,
    #[serde(default)]
    install_location: String,
    scope: AppScope,
    #[serde(default)]
    system_component: bool,
}

/// Converte valores capturados no registro em itens validos e ordenados para a UI.
pub fn parse_registry_fixtures(json: &str) -> Result<Vec<InstalledApp>, String> {
    let rows: Vec<RegistryFixture> =
        serde_json::from_str(json).map_err(|_| "inventário inválido")?;
    let mut apps = rows
        .into_iter()
        .filter(|row| !row.display_name.trim().is_empty())
        .map(|row| InstalledApp {
            id: row.id,
            name: row.display_name.trim().to_string(),
            publisher: row.publisher.trim().to_string(),
            version: row.display_version.trim().to_string(),
            install_date: row.install_date.trim().to_string(),
            estimated_bytes: row.estimated_size_kb.and_then(|kb| kb.checked_mul(1024)),
            install_location: row.install_location.trim().to_string(),
            scope: row.scope,
            system_component: row.system_component,
        })
        .collect::<Vec<_>>();
    apps.sort_by(|a, b| a.id.cmp(&b.id));
    apps.dedup_by(|a, b| a.id == b.id);
    apps.sort_by(|a, b| {
        a.name
            .to_lowercase()
            .cmp(&b.name.to_lowercase())
            .then(a.id.cmp(&b.id))
    });
    Ok(apps)
}

/// Lê as chaves de desinstalação dos escopos de usuário/máquina e visões 32/64 bits.
#[cfg(windows)]
pub fn inventory() -> Result<Vec<InstalledApp>, String> {
    use winreg::enums::{
        HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY,
    };
    use winreg::RegKey;
    const SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Uninstall";
    let mut rows = Vec::new();
    for (hive, scope, hive_name) in [
        (HKEY_CURRENT_USER, AppScope::Usuario, "HKCU"),
        (HKEY_LOCAL_MACHINE, AppScope::Maquina, "HKLM"),
    ] {
        for (view, view_name) in [(KEY_WOW64_32KEY, "32"), (KEY_WOW64_64KEY, "64")] {
            let root = RegKey::predef(hive);
            let Ok(key) = root.open_subkey_with_flags(SUBKEY, KEY_READ | view) else {
                continue;
            };
            for name in key.enum_keys().flatten() {
                let Ok(app) = key.open_subkey_with_flags(&name, KEY_READ | view) else {
                    continue;
                };
                let display_name: String = app.get_value("DisplayName").unwrap_or_default();
                if display_name.trim().is_empty() {
                    continue;
                }
                let publisher: String = app.get_value("Publisher").unwrap_or_default();
                let version: String = app.get_value("DisplayVersion").unwrap_or_default();
                let install_date: String = app.get_value("InstallDate").unwrap_or_default();
                let install_location: String = app.get_value("InstallLocation").unwrap_or_default();
                let estimated_kb: Option<u64> =
                    app.get_value::<u32, _>("EstimatedSize").ok().map(u64::from);
                let system_component = app.get_value::<u32, _>("SystemComponent").unwrap_or(0) != 0;
                rows.push(serde_json::json!({
                    "id": format!("{hive_name}:{view_name}:{name}"),
                    "display_name": display_name,
                    "publisher": publisher,
                    "display_version": version,
                    "install_date": install_date,
                    "estimated_size_kb": estimated_kb,
                    "install_location": install_location,
                    "scope": if scope == AppScope::Usuario { "usuario" } else { "maquina" },
                    "system_component": system_component
                }));
            }
        }
    }
    let json =
        serde_json::to_string(&rows).map_err(|_| "não foi possível organizar o inventário")?;
    parse_registry_fixtures(&json)
}

#[cfg(not(windows))]
pub fn inventory() -> Result<Vec<InstalledApp>, String> {
    Err("o inventário de aplicativos está disponível somente no Windows".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn le_fixture_filtra_sem_nome_ordena_e_converte_tamanho() {
        let apps = parse_registry_fixtures(r#"[
          {"id":"b","display_name":"Zeta","scope":"usuario","estimated_size_kb":2},
          {"id":"sem-nome","display_name":"  ","scope":"maquina"},
          {"id":"a","display_name":"Alpha","publisher":"Editor","display_version":"1.2","scope":"maquina"}
        ]"#).unwrap();
        assert_eq!(apps.len(), 2);
        assert_eq!(apps[0].name, "Alpha");
        assert_eq!(apps[0].scope, AppScope::Maquina);
        assert_eq!(apps[1].estimated_bytes, Some(2048));
    }

    #[test]
    fn tamanho_estimado_nao_transborda_e_json_ruim_e_rejeitado() {
        let apps = parse_registry_fixtures(r#"[{"id":"x","display_name":"Teste","scope":"usuario","estimated_size_kb":18446744073709551615}]"#).unwrap();
        assert_eq!(apps[0].estimated_bytes, None);
        assert!(parse_registry_fixtures("{}").is_err());
    }

    #[test]
    fn preserva_itens_da_mesma_chave_em_visoes_de_registro_diferentes() {
        let apps = parse_registry_fixtures(
            r#"[
              {"id":"HKLM:32:Vendor.App","display_name":"App 32 bits","scope":"maquina"},
              {"id":"HKLM:64:Vendor.App","display_name":"App 64 bits","scope":"maquina"}
            ]"#,
        )
        .unwrap();
        assert_eq!(apps.len(), 2);
        assert_eq!(apps[0].id, "HKLM:32:Vendor.App");
        assert_eq!(apps[1].id, "HKLM:64:Vendor.App");
    }
}
