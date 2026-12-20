//! Sons de conclusao de acoes (opcionais, configuraveis).
//!
//! O som e tocado **fora do frame**: a UI apenas agenda a reproducao e uma
//! thread chama o PowerShell (oculto) para tocar o som do Windows ou um WAV
//! escolhido pelo usuario. Falha ao tocar nunca vira erro na tela (so um log
//! curto) e nunca derruba o app.
use crate::core::proc;
use std::path::PathBuf;

/// Som de conclusao de uma acao.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SoundKind {
    /// Nenhum som.
    None,
    /// Som do Windows (`Asterisk`, `Exclamation`, `Beep`, `Hand`, ...).
    Windows(String),
    /// Arquivo WAV escolhido pelo usuario.
    Custom(PathBuf),
}

/// Sons do Windows disponiveis (alias do `winmm`).
pub const WINDOWS_SOUNDS: &[(&str, &str)] = &[
    ("Asterisk", "Asterisk (sucesso)"),
    ("Exclamation", "Exclamation (alerta)"),
    ("Beep", "Beep (curto)"),
    ("Hand", "Hand (erro)"),
    ("Question", "Question (dúvida)"),
];

/// Chave de configuracao do som (padrao: um alias do Windows).
pub fn parse_kind(value: &str) -> SoundKind {
    let t = value.trim();
    if t.is_empty() || t.eq_ignore_ascii_case("none") {
        return SoundKind::None;
    }
    if let Some(rest) = t.strip_prefix("wav:") {
        return SoundKind::Custom(PathBuf::from(rest));
    }
    // Alias do Windows (sem acento, minusculo).
    let alias = t.split('(').next().unwrap_or(t).trim().to_string();
    SoundKind::Windows(alias)
}

/// Serializa o som para a configuracao (`none`, `Asterisk` ou `wav:<caminho>`).
pub fn kind_to_string(kind: &SoundKind) -> String {
    match kind {
        SoundKind::None => "none".to_string(),
        SoundKind::Windows(a) => a.clone(),
        SoundKind::Custom(p) => format!("wav:{}", p.to_string_lossy()),
    }
}

/// Valida um caminho de WAV escolhido pelo usuario.
///
/// Exige: caminho nao vazio, extensao `.wav` e arquivo existente.
pub fn validate_custom(path: &str) -> Result<PathBuf, String> {
    let t = path.trim();
    if t.is_empty() {
        return Err("escolha um arquivo .wav".into());
    }
    let p = PathBuf::from(t);
    let ext = p
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase());
    if ext.as_deref() != Some("wav") {
        return Err("o arquivo precisa ser .wav".into());
    }
    if !p.is_file() {
        return Err("arquivo .wav não encontrado".into());
    }
    Ok(p)
}

/// Plano de reproducao (puro e testavel: nada e executado aqui).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SoundPlan {
    /// Alias do som do Windows (quando `kind` e `Windows`).
    pub alias: Option<String>,
    /// Caminho do WAV (quando `kind` e `Custom`).
    pub wav: Option<PathBuf>,
}

/// Monta o plano de reproducao a partir do tipo de som.
pub fn plan(kind: &SoundKind) -> Result<SoundPlan, String> {
    match kind {
        SoundKind::None => Err("som desligado".into()),
        SoundKind::Windows(alias) => {
            let a = alias.trim();
            if a.is_empty() {
                return Err("som do Windows sem nome".into());
            }
            // So aliases simples (sem aspas/comandos).
            if !a.chars().all(|c| c.is_ascii_alphanumeric() || c == ' ') {
                return Err("nome de som do Windows inválido".into());
            }
            Ok(SoundPlan {
                alias: Some(a.to_string()),
                wav: None,
            })
        }
        SoundKind::Custom(p) => {
            let p = validate_custom(&p.to_string_lossy())?;
            Ok(SoundPlan {
                alias: None,
                wav: Some(p),
            })
        }
    }
}

/// Script PowerShell que toca o som (usado pelo `proc::run_ps`).
pub fn script(plan: &SoundPlan) -> String {
    if let Some(wav) = &plan.wav {
        // PlaySync mantém o processo vivo até o fim do WAV (Play() retornava
        // na hora e o PowerShell encerrava antes de o som tocar).
        return format!(
            "$ErrorActionPreference='Stop'\n\
             Add-Type -AssemblyName System\n\
             $p = [System.IO.Path]::GetFullPath('{}')\n\
             $snd = New-Object System.Media.SoundPlayer($p)\n\
             $snd.PlaySync()\n",
            wav.to_string_lossy().replace('\'', "''")
        );
    }
    let alias = plan.alias.clone().unwrap_or_else(|| "Asterisk".into());
    // SystemSounds funciona em Windows 10/11 e cai no Beep do console se o
    // alias não existir. Start-Sleep mantém o processo vivo enquanto toca.
    let prop = match alias.trim().to_ascii_lowercase().as_str() {
        "exclamation" => "Exclamation",
        "beep" => "Beep",
        "hand" | "error" => "Hand",
        "question" => "Question",
        _ => "Asterisk",
    };
    format!(
        "$ErrorActionPreference='Stop'\n\
         Add-Type -AssemblyName System\n\
         try {{ [System.Media.SystemSounds]::{prop}.Play(); Start-Sleep -Milliseconds 900 }} catch {{ [Console]::Beep(880, 180) }}\n"
    )
}

/// Toca o som **sem travar a UI**.
///
/// A thread chama o PowerShell com timeout curto; qualquer falha vira apenas um
/// log curto (o app nunca mostra erro por causa de som).
pub fn play_async(kind: &SoundKind) {
    let plan = match plan(kind) {
        Ok(p) => p,
        Err(_) => return,
    };
    let _ = std::thread::Builder::new()
        .name("task-som".into())
        .spawn(move || {
            let script = script(&plan);
            let (ok, _out) = proc::run_ps(&script, None, 15);
            if !ok {
                crate::core::log::log_info("Som não pôde ser tocado (ignorado).");
            }
        });
}

/// Toca o som de conclusão lendo a configuração do usuário.
///
/// Usado no ponto em que uma tarefa termina (sucesso -> som de sucesso;
/// falha -> som de erro). Cancelamentos **nao** chamam esta função.
pub fn play_completion(erro: bool) {
    let cfg = crate::core::config::Config::load(None);
    play_from_config(&cfg, erro);
}

/// Toca o som de conclusão com base na configuração.
///
/// `erro` = true toca o som de falha; cancelamento **nao** toca (o chamador
/// simplesmente nao chama esta funcao).
pub fn play_from_config(cfg: &crate::core::config::Config, erro: bool) {
    if !cfg.get_bool("sound_enabled") {
        return;
    }
    let key = if erro { "sound_error" } else { "sound_success" };
    let kind = parse_kind(&cfg.get_str(key).unwrap_or_default());
    play_async(&kind);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn configura_e_serializa_o_tipo_de_som() {
        assert_eq!(parse_kind(""), SoundKind::None);
        assert_eq!(parse_kind("none"), SoundKind::None);
        assert_eq!(
            parse_kind("Asterisk"),
            SoundKind::Windows("Asterisk".into())
        );
        assert_eq!(
            parse_kind("Exclamation (alerta)"),
            SoundKind::Windows("Exclamation".into())
        );
        assert_eq!(
            parse_kind(r"wav:C:\som\ok.wav"),
            SoundKind::Custom(PathBuf::from(r"C:\som\ok.wav"))
        );
        assert_eq!(kind_to_string(&SoundKind::None), "none");
        assert_eq!(kind_to_string(&SoundKind::Windows("Beep".into())), "Beep");
        assert_eq!(
            kind_to_string(&SoundKind::Custom(PathBuf::from("x.wav"))),
            "wav:x.wav"
        );
    }

    #[test]
    fn wav_customizado_exige_arquivo_wav_existente() {
        let dir = std::env::temp_dir().join(format!("pcs-som-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let wav = dir.join("ok.wav");
        std::fs::write(&wav, b"RIFF").unwrap();

        assert!(validate_custom("").is_err());
        assert!(validate_custom(r"C:\nada.txt").is_err());
        assert!(validate_custom(dir.join("nao-existe.wav").to_string_lossy().as_ref()).is_err());
        let p = validate_custom(&wav.to_string_lossy()).unwrap();
        assert_eq!(p, wav);

        // O plano de um WAV valido aponta para o arquivo.
        let pl = plan(&SoundKind::Custom(wav.clone())).unwrap();
        assert_eq!(pl.wav.as_ref(), Some(&wav));
        assert!(pl.alias.is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn plano_do_som_do_windows_e_do_script() {
        let pl = plan(&SoundKind::Windows("Asterisk".into())).unwrap();
        assert_eq!(pl.alias.as_deref(), Some("Asterisk"));
        let s = script(&pl);
        assert!(s.contains("Asterisk"), "script: {s}");
        assert!(s.contains("SystemSounds"), "script: {s}");
        // Nome invalido (comando) e recusado.
        assert!(plan(&SoundKind::Windows("x; calc".into())).is_err());
        assert!(plan(&SoundKind::None).is_err());
    }
}
