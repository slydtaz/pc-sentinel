//! Selecao e remocao (com quarentena) dos arquivos perigosos apontados pelo
//! scan do jogo.
//!
//! Regras de seguranca (nunca buradas):
//! - so entram achados **High/Critical** que **nao** foram aceitos como falso
//!   positivo e que apontam para um **arquivo real** (existente, nao pasta);
//! - o caminho precisa estar dentro das raizes permitidas (pasta do jogo ou
//!   pasta do achado) — nada de system, `Program Files` ou raiz do disco;
//! - **reparse points / junctions** sao recusados (podem apontar para fora);
//! - a remocao e **reversivel**: os arquivos vao para `data/quarantine/<id>/`
//!   com um manifesto que guarda o caminho original;
//! - um recibo e registrado em `safety` (aparece no "reverter" do Booster).
use crate::core::paths;
use crate::core::scanners::{Finding, Severity};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::{Path, PathBuf};

/// Um arquivo perigoso apontado pelo scan.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DangerousFile {
    /// Caminho absoluto do arquivo.
    pub path: PathBuf,
    /// Regra que o pointed (ex.: "vt_detection").
    pub rule: String,
    /// Titulo do achado.
    pub title: String,
    /// Severidade (sempre High ou Critical).
    pub severity: Severity,
    /// Tamanho em bytes (0 se desconhecido).
    pub bytes: u64,
}

/// Relatorio da remocao/quarentena.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct QuarantineReport {
    /// Arquivos movidos para a quarentena.
    pub moved: Vec<PathBuf>,
    /// Falhas (arquivo em uso, sem permissao, ...).
    pub failed: Vec<(PathBuf, String)>,
    /// Pasta da quarentena desta operacao.
    pub quarantine_dir: PathBuf,
    /// Caminho do manifesto (permite restaurar).
    pub manifest: PathBuf,
    /// Bytes liberados.
    pub freed_bytes: u64,
}

impl QuarantineReport {
    /// Resumo curto em pt-BR.
    pub fn summary(&self) -> String {
        format!(
            "{} arquivo(s) removido(s), {} falha(s) — {} liberados",
            self.moved.len(),
            self.failed.len(),
            crate::core::scanners::fmt_bytes(self.freed_bytes)
        )
    }
}

/// Pastas do sistema que nunca podem ser tocadas.
///
/// So as pastas de **primeiro nivel** do Windows (Windows, Program Files,
/// ProgramData, lixeira). O `AppData` do usuario nao entra: ali moram os
/// jogos do Hydra.
fn is_system_path(p: &Path) -> bool {
    let comps: Vec<String> = p
        .components()
        .filter_map(|c| match c {
            std::path::Component::Normal(s) => Some(s.to_string_lossy().to_lowercase()),
            _ => None,
        })
        .collect();
    match comps.first() {
        None => true, // raiz do disco
        Some(primeiro) => matches!(
            primeiro.as_str(),
            "windows"
                | "program files"
                | "program files (x86)"
                | "programdata"
                | "$recycle.bin"
                | "system volume information"
                | "recovery"
                | "boot"
        ),
    }
}

/// O caminho e um reparse point / junction / link simbolico?
///
/// (No Windows um link pode apontar para fora da pasta do jogo — nunca
/// seguimos.)
pub fn is_reparse_point(p: &Path) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        std::fs::symlink_metadata(p)
            .map(|m| m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0)
            .unwrap_or(false)
    }
    #[cfg(not(windows))]
    {
        std::fs::symlink_metadata(p)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false)
    }
}

/// Valida um caminho como alvo de remocao.
///
/// Retorna `Ok(())` quando o arquivo pode ser movido para a quarentena.
pub fn validate_target(path: &Path, roots: &[PathBuf]) -> Result<(), String> {
    if path.as_os_str().is_empty() {
        return Err("caminho vazio".into());
    }
    let meta = std::fs::symlink_metadata(path)
        .map_err(|e| format!("não foi possível ler o arquivo: {e}"))?;
    if meta.is_dir() {
        return Err("é uma pasta (só arquivos são removidos)".into());
    }
    if is_reparse_point(path) {
        return Err("é um link/junction (reparse point) — recusado por segurança".into());
    }
    if is_system_path(path) {
        return Err("caminho de sistema — recusado por segurança".into());
    }
    // O caminho canonizado tem que continuar dentro de uma das raizes.
    let canon = std::fs::canonicalize(path)
        .map_err(|e| format!("não foi possível resolver o caminho: {e}"))?;
    let dentro = roots.iter().any(|r| {
        let rc = std::fs::canonicalize(r).unwrap_or_else(|_| r.clone());
        canon.starts_with(&rc)
    });
    if !dentro {
        return Err("caminho fora das pastas permitidas — recusado".into());
    }
    Ok(())
}

/// Seleciona os achados que viram "arquivos perigosos".
///
/// `roots` = pastas permitidas (a pasta do jogo e a pasta do achado).
/// Achados aceitos como falso positivo ja vem com `accepted = true` e sao
/// ignorados aqui.
pub fn dangerous_from_findings(findings: &[Finding], roots: &[PathBuf]) -> Vec<DangerousFile> {
    let mut out: Vec<DangerousFile> = Vec::new();
    let mut vistos: HashSet<PathBuf> = HashSet::new();
    for f in findings {
        if f.accepted {
            continue;
        }
        if !matches!(f.severity, Severity::High | Severity::Critical) {
            continue;
        }
        let Some(raw) = f.path.as_deref() else {
            continue;
        };
        let p = PathBuf::from(raw);
        if !vistos.insert(p.clone()) {
            continue;
        }
        // Precisa ser um arquivo real (existe e nao e pasta).
        let Ok(meta) = std::fs::symlink_metadata(&p) else {
            continue;
        };
        if meta.is_dir() {
            continue;
        }
        // E precisa estar dentro das raizes permitidas.
        if validate_target(&p, roots).is_err() {
            continue;
        }
        out.push(DangerousFile {
            path: p,
            rule: f.rule.clone(),
            title: f.title.clone(),
            severity: f.severity,
            bytes: meta.len(),
        });
    }
    out.sort_by(|a, b| a.path.cmp(&b.path));
    out
}

/// Pasta de quarentena (dentro de `data/`).
pub fn quarantine_root() -> PathBuf {
    paths::data_dir().join("quarantine")
}

/// Move os arquivos para a quarentena e grava o manifesto.
///
/// Nao apaga nada: cada arquivo e **movido** para
/// `data/quarantine/<id>/arquivos/`, e o manifesto guarda o caminho original
/// (a operacao e reversivel).
pub fn quarantine_files(
    files: &[DangerousFile],
    roots: &[PathBuf],
    quarantine_root: &Path,
) -> Result<QuarantineReport, String> {
    let stamp = chrono::Local::now().format("%Y%m%d-%H%M%S").to_string();
    let mut base = quarantine_root.join(&stamp);
    let mut n = 0u32;
    while base.exists() {
        n += 1;
        base = quarantine_root.join(format!("{stamp}-{n}"));
    }
    let files_dir = base.join("arquivos");
    std::fs::create_dir_all(&files_dir).map_err(|e| format!("criar pasta de quarentena: {e}"))?;

    let mut rep = QuarantineReport {
        quarantine_dir: base.clone(),
        ..Default::default()
    };
    let mut manifesto: Vec<serde_json::Value> = Vec::new();

    for (i, f) in files.iter().enumerate() {
        if let Err(e) = validate_target(&f.path, roots) {
            rep.failed.push((f.path.clone(), e));
            continue;
        }
        let nome = f
            .path
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| format!("arquivo-{i}"));
        let destino = files_dir.join(format!("{i:03}-{nome}"));
        match std::fs::rename(&f.path, &destino) {
            Ok(()) => {
                rep.freed_bytes += f.bytes;
                rep.moved.push(f.path.clone());
                manifesto.push(serde_json::json!({
                    "original": f.path.to_string_lossy(),
                    "quarentena": destino.to_string_lossy(),
                    "rule": f.rule,
                    "title": f.title,
                    "severity": format!("{:?}", f.severity),
                    "bytes": f.bytes,
                }));
            }
            Err(e) => {
                rep.failed.push((
                    f.path.clone(),
                    format!("não foi possível mover o arquivo: {e}"),
                ));
            }
        }
    }

    let manifest_path = base.join("manifesto.json");
    let texto = serde_json::to_string_pretty(&serde_json::json!({
        "criado_em": chrono::Local::now().to_rfc3339(),
        "arquivos": manifesto,
        "falhas": rep.failed.iter().map(|(p, m)| serde_json::json!({
            "caminho": p.to_string_lossy(), "motivo": m
        })).collect::<Vec<_>>(),
    }))
    .map_err(|e| e.to_string())?;
    std::fs::write(&manifest_path, texto.as_bytes())
        .map_err(|e| format!("gravar manifesto: {e}"))?;
    rep.manifest = manifest_path;
    Ok(rep)
}

/// Restaura os arquivos de um manifesto de quarentena.
///
/// Devolve quantos arquivos voltaram para o caminho original.
pub fn restore_manifest(manifest: &Path) -> Result<usize, String> {
    let texto = std::fs::read_to_string(manifest).map_err(|e| format!("ler manifesto: {e}"))?;
    let v: serde_json::Value =
        serde_json::from_str(&texto).map_err(|e| format!("manifesto inválido: {e}"))?;
    let Some(arr) = v["arquivos"].as_array() else {
        return Ok(0);
    };
    let mut ok = 0usize;
    for item in arr {
        let Some(orig) = item["original"].as_str() else {
            continue;
        };
        let Some(q) = item["quarentena"].as_str() else {
            continue;
        };
        let orig_path = PathBuf::from(orig);
        let q_path = PathBuf::from(q);
        if !q_path.is_file() {
            continue;
        }
        if let Some(parent) = orig_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        match std::fs::rename(&q_path, &orig_path) {
            Ok(()) => ok += 1,
            Err(_) => continue,
        }
    }
    Ok(ok)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::scanners::Finding;

    fn tmp(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("pcs-danger-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    fn achado(sev: Severity, path: Option<&Path>, accepted: bool) -> Finding {
        let mut f = Finding::new(
            "vt_detection",
            sev,
            "regra_teste",
            "Arquivo perigoso",
            "detalhe".to_string(),
            path,
        );
        f.accepted = accepted;
        f
    }

    #[test]
    fn seleciona_somente_alta_e_critica_nao_aceitos() {
        let root = tmp("selecao");
        let jogo = root.join("jogo");
        std::fs::create_dir_all(&jogo).unwrap();
        let alto = jogo.join("alto.exe");
        let medio = jogo.join("medio.exe");
        let info = jogo.join("info.txt");
        for f in [&alto, &medio, &info] {
            std::fs::write(f, b"x").unwrap();
        }
        let findings = vec![
            achado(Severity::High, Some(&alto), false),
            achado(Severity::Critical, Some(&alto), false),
            achado(Severity::Medium, Some(&medio), false),
            achado(Severity::Low, Some(&medio), false),
            achado(Severity::Info, Some(&info), false),
            achado(Severity::High, Some(&medio), true),
            achado(Severity::High, None, false),
        ];
        let sel = dangerous_from_findings(&findings, std::slice::from_ref(&jogo));
        assert_eq!(sel.len(), 1, "selecionou: {:?}", sel);
        assert_eq!(sel[0].path, alto);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn ignora_pastas_arquivos_inexistentes_e_fora_do_escopo() {
        let root = tmp("escopo");
        let jogo = root.join("jogo");
        let outro = root.join("outro");
        std::fs::create_dir_all(&jogo).unwrap();
        std::fs::create_dir_all(&outro).unwrap();
        let fora = outro.join("fora.exe");
        std::fs::write(&fora, b"x").unwrap();
        let inexistente = jogo.join("nao-existe.exe");
        let findings = vec![
            achado(Severity::High, Some(&jogo), false),        // pasta
            achado(Severity::High, Some(&inexistente), false), // nao existe
            achado(Severity::High, Some(&fora), false),        // fora do escopo
        ];
        let sel = dangerous_from_findings(&findings, std::slice::from_ref(&jogo));
        assert!(sel.is_empty(), "selecionou: {:?}", sel);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn recusa_reparse_point_e_caminho_de_sistema() {
        let root = tmp("reparse");
        let jogo = root.join("jogo");
        std::fs::create_dir_all(&jogo).unwrap();
        let arquivo = jogo.join("normal.exe");
        std::fs::write(&arquivo, b"x").unwrap();
        assert!(validate_target(&arquivo, std::slice::from_ref(&jogo)).is_ok());

        // Junction: recusado mesmo dentro da raiz.
        let junction = jogo.join("junction");
        #[cfg(windows)]
        let _ = std::os::windows::fs::symlink_dir(&jogo, &junction);
        #[cfg(not(windows))]
        let _ = std::os::unix::fs::symlink(&jogo, &junction);
        if junction.exists() {
            let err = validate_target(&junction, std::slice::from_ref(&jogo)).unwrap_err();
            assert!(
                err.contains("reparse") || err.contains("pasta"),
                "erro: {err}"
            );
        }

        // Pasta do sistema: recusada.
        let sys = PathBuf::from(r"C:\Windows\System32\drivers\etc\hosts");
        assert!(validate_target(&sys, &[PathBuf::from(r"C:\Windows")]).is_err());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn quarentena_move_arquivos_e_gera_manifesto() {
        let root = tmp("quarentena");
        let jogo = root.join("jogo");
        std::fs::create_dir_all(&jogo).unwrap();
        let a = jogo.join("a.exe");
        let b = jogo.join("b.exe");
        std::fs::write(&a, b"aaa").unwrap();
        std::fs::write(&b, b"bbbb").unwrap();
        let findings = vec![
            achado(Severity::High, Some(&a), false),
            achado(Severity::Critical, Some(&b), false),
        ];
        let sel = dangerous_from_findings(&findings, std::slice::from_ref(&jogo));
        assert_eq!(sel.len(), 2);
        let qroot = root.join("quarentena");
        let rep = quarantine_files(&sel, std::slice::from_ref(&jogo), &qroot).unwrap();
        assert_eq!(rep.moved.len(), 2, "falhas: {:?}", rep.failed);
        assert_eq!(rep.failed.len(), 0);
        assert!(!a.exists(), "o arquivo deve ter sumido do jogo");
        assert!(!b.exists());
        assert_eq!(rep.freed_bytes, 7);
        assert!(rep.manifest.exists());

        // Reversivel: o manifesto traz os arquivos de volta.
        let restaurados = restore_manifest(&rep.manifest).unwrap();
        assert_eq!(restaurados, 2);
        assert!(a.exists() && b.exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn quarentena_relata_falha_sem_parar_os_demais() {
        let root = tmp("falha");
        let jogo = root.join("jogo");
        std::fs::create_dir_all(&jogo).unwrap();
        let ok = jogo.join("ok.exe");
        std::fs::write(&ok, b"x").unwrap();
        // Arquivo que sumiu entre a selecao e a remocao.
        let sumiu = jogo.join("sumiu.exe");
        let findings = vec![
            achado(Severity::High, Some(&ok), false),
            achado(Severity::High, Some(&sumiu), false),
        ];
        // Selecao ignora o que nao existe; forcamos o caso aqui.
        let mut sel = dangerous_from_findings(&findings, std::slice::from_ref(&jogo));
        sel.push(DangerousFile {
            path: sumiu.clone(),
            rule: "teste".into(),
            title: "inexistente".into(),
            severity: Severity::High,
            bytes: 0,
        });
        let rep = quarantine_files(&sel, std::slice::from_ref(&jogo), &root.join("q")).unwrap();
        assert_eq!(rep.moved.len(), 1);
        assert_eq!(rep.failed.len(), 1);
        assert!(!ok.exists());
        let _ = std::fs::remove_dir_all(&root);
    }
}
