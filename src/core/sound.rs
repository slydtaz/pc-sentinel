//! Sons de conclusao de acoes (opcionais, configuraveis).
//!
//! A UI agenda a reproducao em uma thread curta; o Windows toca sons de evento
//! e WAVs diretamente pela API WinMM. Falhas geram apenas um log curto.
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
    ("SystemAsterisk", "Asterisk — informação"),
    ("SystemExclamation", "Exclamation — alerta"),
    ("SystemHand", "Hand — erro"),
    ("SystemQuestion", "Question — pergunta"),
    ("SystemDefault", "Som padrão do Windows"),
    ("Beep", "Beep — tom curto"),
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
    // Aceita valores persistidos antes desta versão e rótulos antigos do combo.
    let alias = t.split('(').next().unwrap_or(t).trim();
    let normalized = match alias.to_ascii_lowercase().as_str() {
        "asterisk" | "systemasterisk" => "SystemAsterisk",
        "exclamation" | "systemexclamation" => "SystemExclamation",
        "hand" | "error" | "systemhand" => "SystemHand",
        "question" | "systemquestion" => "SystemQuestion",
        "systemdefault" | "default" => "SystemDefault",
        "beep" => "Beep",
        _ => return SoundKind::None,
    };
    SoundKind::Windows(normalized.into())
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
/// Exige RIFF/WAVE com blocos `fmt ` e `data` delimitados pelo tamanho do RIFF.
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
    let bytes = std::fs::read(&p).map_err(|_| "arquivo .wav não encontrado ou sem acesso")?;
    if bytes.len() < 12 || bytes.len() > 50 * 1024 * 1024 {
        return Err("arquivo WAV inválido ou maior que 50 MB".into());
    }
    if &bytes[0..4] != b"RIFF" || &bytes[8..12] != b"WAVE" {
        return Err("o arquivo não contém um cabeçalho RIFF/WAVE válido".into());
    }
    let riff_len = u32::from_le_bytes(bytes[4..8].try_into().unwrap()) as usize;
    let end = riff_len.checked_add(8).ok_or("tamanho WAV inválido")?;
    if end > bytes.len() || end < 12 {
        return Err("tamanho declarado pelo WAV está incompleto".into());
    }
    let mut offset = 12usize;
    let (mut fmt, mut data) = (false, false);
    while offset + 8 <= end {
        let id = &bytes[offset..offset + 4];
        let size = u32::from_le_bytes(bytes[offset + 4..offset + 8].try_into().unwrap()) as usize;
        let chunk_end = offset
            .checked_add(8)
            .and_then(|v| v.checked_add(size))
            .ok_or("bloco WAV inválido")?;
        if chunk_end > end {
            return Err("bloco WAV ultrapassa o tamanho declarado".into());
        }
        fmt |= id == b"fmt " && size >= 16;
        data |= id == b"data" && size > 0;
        offset = chunk_end + (size & 1);
    }
    if !fmt || !data {
        return Err("o WAV precisa conter blocos fmt e data".into());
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

/// Toca o plano diretamente pela API do Windows, sem bloquear a thread da UI.
#[cfg(windows)]
fn play_plan(plan: &SoundPlan) -> bool {
    use std::os::windows::ffi::OsStrExt;
    if let Some(wav) = &plan.wav {
        let wide: Vec<u16> = wav
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let flags = windows_sys::Win32::Media::Audio::SND_FILENAME
            | windows_sys::Win32::Media::Audio::SND_ASYNC
            | windows_sys::Win32::Media::Audio::SND_SYSTEM
            | windows_sys::Win32::Media::Audio::SND_NODEFAULT;
        return unsafe {
            windows_sys::Win32::Media::Audio::PlaySoundW(wide.as_ptr(), std::ptr::null_mut(), flags)
                != 0
        };
    }
    if plan.alias.as_deref() == Some("Beep") {
        use windows_sys::Win32::System::Diagnostics::Debug::MessageBeep;
        return unsafe { MessageBeep(0xFFFF_FFFF) != 0 };
    }
    use windows_sys::Win32::Media::Audio::{
        PlaySoundW, SND_ALIAS, SND_ASYNC, SND_NODEFAULT, SND_SYSTEM,
    };
    let alias = plan.alias.as_deref().unwrap_or("Asterisk");
    let name: Vec<u16> = alias.encode_utf16().chain(std::iter::once(0)).collect();
    unsafe {
        PlaySoundW(
            name.as_ptr(),
            std::ptr::null_mut(),
            SND_ALIAS | SND_ASYNC | SND_NODEFAULT | SND_SYSTEM,
        ) != 0
    }
}

#[cfg(not(windows))]
fn play_plan(_plan: &SoundPlan) -> bool {
    false
}

/// Interrompe a reprodução nativa atual, incluindo WAV personalizado.
#[cfg(windows)]
pub fn stop() {
    use windows_sys::Win32::Media::Audio::PlaySoundW;
    unsafe { PlaySoundW(std::ptr::null(), std::ptr::null_mut(), 0) };
}

#[cfg(not(windows))]
pub fn stop() {}

/// Toca o som **sem travar a UI** (thread curta; falha só vira log curto).
pub fn play_async(kind: &SoundKind) {
    let plan = match plan(kind) {
        Ok(p) => p,
        Err(_) => return,
    };
    let _ = std::thread::Builder::new()
        .name("task-som".into())
        .spawn(move || {
            if !play_plan(&plan) {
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
            SoundKind::Windows("SystemAsterisk".into())
        );
        assert_eq!(
            parse_kind("Exclamation (alerta)"),
            SoundKind::Windows("SystemExclamation".into())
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
        let mut wav_bytes = b"RIFF\x26\x00\x00\x00WAVEfmt \x10\x00\x00\x00\x01\x00\x01\x00\x40\x1f\x00\x00\x80\x3e\x00\x00\x02\x00\x10\x00data\x02\x00\x00\x00\x00\x00".to_vec();
        std::fs::write(&wav, &wav_bytes).unwrap();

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
        assert_eq!(
            parse_kind("Hand (erro)"),
            SoundKind::Windows("SystemHand".into())
        );
        assert_eq!(WINDOWS_SOUNDS.len(), 6);
        // Nome invalido (comando) e recusado.
        assert!(plan(&SoundKind::Windows("x; calc".into())).is_err());
        assert!(plan(&SoundKind::None).is_err());
        let mut wav_bytes = b"RIFF\\x26\\x00\\x00\\x00WAVEfmt \\x10\\x00\\x00\\x00\\x01\\x00\\x01\\x00\\x40\\x1f\\x00\\x00\\x80\\x3e\\x00\\x00\\x02\\x00\\x10\\x00data\\x02\\x00\\x00\\x00\\x00\\x00".to_vec();
        wav_bytes[4] = 0xff;
        let bad = std::env::temp_dir().join(format!("pcs-bad-som-{}.wav", std::process::id()));
        std::fs::write(&bad, wav_bytes).unwrap();
        assert!(validate_custom(&bad.to_string_lossy()).is_err());
        let _ = std::fs::remove_file(bad);
    }
}
