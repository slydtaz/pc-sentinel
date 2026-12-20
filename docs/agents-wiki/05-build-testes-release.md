# 05 — Build, testes, CI e release

## Ambiente de desenvolvimento
- Requisitos: Windows 10/11 x64, Rust (toolchain stable).
- **Atenção:** na máquina de desenvolvimento atual não há `link.exe` MSVC; o projeto usa a toolchain **GNU** (`x86_64-pc-windows-gnu`) com MinGW/WinLibs. Para builds locais:
  ```powershell
  rustup override set stable-x86_64-pc-windows-gnu
  cargo check --all-targets
  ```
- `Cargo.toml` mantém `rust-version = "1.80"` e `eframe = "0.31.1"` (não subir para 0.32+ sem PR dedicada).
- No Windows, alguns comandos usam PowerShell 5.1 (`winps_exe`) para cmdlets antigos (restore point, Appx) e PowerShell 7 quando disponível.

## Comandos (gate)
```powershell
cargo fmt --all -- --check
cargo check --all-targets
cargo clippy --all-targets        # não introduzir warnings novos
cargo test --lib                  # suíte unitária (mocks/fixtures/temp; sem rede real)
cargo build --release             # gera target/release/pc-sentinel.exe
```
- Última contagem conhecida: **260+ testes** (ver relatório de release em `relatorios/`). Algumas edições finais de UI foram validadas só com `cargo check` + `cargo build --release` por economia de tempo — rode a suíte completa no próximo PR.
- Testes jamais tocam registro/rede/arquivos reais do usuário (exceto chave isolada `HKCU\Software\PCSentinelTest`). Onde precisar de rede, use servidor mock local (`TcpListener` em loopback).

## CI (`.github/workflows/ci.yml`)
- Windows runner: checkout, Rust stable + rustfmt/clippy, cache, `cargo fmt --all -- --check`, `cargo clippy --all-targets`, `cargo test --lib`, `cargo build --release`.
- Dependabot configurado em `.github/dependabot.yml`.
- PRs precisam do CI verde; não commitar direto na `main` sem aprovação.

## Instalação local (instalador)
- Script: `scripts/install.ps1` (copia o exe de `target/release/pc-sentinel.exe` para `%LOCALAPPDATA%\Programs\PCSentinel\pc-sentinel.exe`, ícone, preserva `data\`, cria atalhos Desktop + Menu Iniciar com `logo.ico`, grava `SHA256SUMS.txt`).
- Alternativa: `scripts/install-shortcut.ps1`.
- O app **precisa estar fechado** (o exe em uso não pode ser sobrescrito). O instalador falha com mensagem clara se o processo estiver aberto.
- Não instalar/executar nada no sistema do usuário em CI/PR sem pedido explícito.

## Release / beta no GitHub
- Repositório: `slydtaz/pc-sentinel`. Release beta atual: **`v1.1.0-beta.1`** (prerelease) com assets `pc-sentinel.exe` e `SHA256SUMS.txt` (o auto-update canal beta procura exatamente esses nomes; `SHA256SUMS.txt` deve conter `<sha256>  pc-sentinel.exe`).
- Versão do pacote em `Cargo.toml` (`version = "1.1.0"` no beta atual). Tags SemVer com `v` (ex.: `v1.1.0-beta.1`, `v1.2.0`); o canal estável ignora pré-lançamentos, o canal beta escolhe a maior SemVer incluindo pré-release.
- Fluxo de release:
  1. Suíte/CI verde e build release.
  2. Atualizar `README.md`, `docs/agents-wiki/relatorios/`, versão em `Cargo.toml`/`Cargo.lock`.
  3. Commit/PR aprovado na `main`.
  4. `gh release create <tag> --prerelease --target main --title ... --notes-file ...` anexando `pc-sentinel.exe` e `SHA256SUMS.txt`.
  5. Baixar/validar hash do asset publicado; nunca publicar segredos.
- **Hydra não é baixado/atualizado pelo app**; PowerShell/Rust/Windows são informativos/links.
- Instalar localmente só com pedido/permissão do usuário; release oficial (não-beta) só quando aprovada.

## Convenções de commit/PR
- Commits claros em pt-BR (ex.: `fix: ...`, `feat: ...`, `docs: ...`).
- PR descreve: o que mudou, por quê, riscos, segurança, testes/resultados, evidências (screenshots sem dados pessoais), pendências.
- Atualizar `docs/design-preview/index.html` quando o design mudar; atualizar wiki/relatórios quando regras/integrações mudarem.
