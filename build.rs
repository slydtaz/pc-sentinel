//! Embute o icone e metadados do PC Sentinel no executavel do Windows.
//! Se a ferramenta de recursos nao estiver disponivel (ex.: windres/rc ausente), o build
//! continua sem icone no .exe (a janela e o atalho continuam com o logo).
fn main() {
    println!("cargo:rerun-if-changed=assets/logo.ico");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        let mut res = winresource::WindowsResource::new();
        res.set_icon("assets/logo.ico");
        res.set("ProductName", "PC Sentinel");
        res.set("FileDescription", "PC Sentinel - cockpit local pt-BR");
        res.set("LegalCopyright", "MIT");
        if let Err(e) = res.compile() {
            println!("cargo:warning=nao foi possivel embutir o icone no exe (ignorado): {e}");
        }
    }
}
