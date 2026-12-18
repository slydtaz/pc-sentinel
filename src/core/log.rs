//! Log em arquivo e redacao de segredos.
use chrono::Local;
use regex::Regex;
use std::io::Write;
use std::sync::LazyLock;

static RE_VT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\b[a-fA-F0-9]{64}\b").unwrap());
static RE_KEYVAL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)(api[_-]?key|apikey|x-apikey|token|authorization)\s*[:=]\s*[^\s,;"']+"#)
        .unwrap()
});
static RE_GH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}").unwrap()
});

/// Remove chaves/tokens de um texto antes de logar ou exibir.
pub fn redact(text: &str) -> String {
    let s = RE_KEYVAL.replace_all(text, "$1=***");
    let s = RE_VT.replace_all(&s, "***");
    RE_GH.replace_all(&s, "***").into_owned()
}

pub fn log_line(level: &str, msg: &str) {
    let dir = crate::core::paths::logs_dir();
    let _ = std::fs::create_dir_all(&dir);
    let path = dir.join("sentinel.log");
    let line = format!(
        "{} [{}] {}\n",
        Local::now().format("%Y-%m-%d %H:%M:%S"),
        level,
        redact(msg)
    );
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
    {
        let _ = f.write_all(line.as_bytes());
    }
}

pub fn log_info(msg: &str) {
    log_line("INFO", msg);
}
pub fn log_warn(msg: &str) {
    log_line("WARN", msg);
}
pub fn log_error(msg: &str) {
    log_line("ERROR", msg);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redact_hides_vt_key() {
        let key = "a".repeat(64);
        let out = redact(&format!("x-apikey={} e token: abc123", key));
        assert!(!out.contains(&key));
        assert!(out.contains("***"));
    }
}
