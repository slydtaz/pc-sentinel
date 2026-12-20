# PC Sentinel v1.1 — estado da implementação (20/12/2026)

> Nota de retomada. Este arquivo registra **o que está feito** e **o que falta**, para
> continuar sem perder o contexto. O escopo completo está em
> `2026-12-19-escopo-v1.1.md` (com as adições §6.3, §6.4, §6.5 e §6.6).

## Situação

- Worktree: `C:\Users\MARY\PC-Sentinel-preview` (branch `preview/melhorias-1.1`).
- Toolchain: **GNU** (`rustup override set stable-x86_64-pc-windows-gnu`) — o PC não tem
  `link.exe` do MSVC; usar `cargo` normal dentro do worktree ou
  `cargo +stable-x86_64-pc-windows-gnu ...`.
- `Cargo.toml` em **1.1.0**; `cargo update` já aplicado (egui/eframe mantidos em **0.31.1**,
  `rust-version = "1.80"`).
- **Nada commitado, nada instalado.** O repo principal e o app instalado seguem intocados.

## Concluído (por área)

| Área | Onde | Estado |
|---|---|---|
| Tron: dicionário pt-BR (33 opções + flags), tooltips com original (EN) no fim, normalização de typos | `src/core/tron.rs` | pronto |
| Tron: pré-voo (disco/bateria/restore point/Tron rodando), simulação `-d`, resumo do último log, re-atachar execução viva, aviso de reinício no confirm | `src/core/tron.rs`, `src/ui/tron_view.rs` | pronto |
| Tron: correções M4 (fingerprint sem log), M5 (reload duplicado), B1 (código morto), B3 (badge do `-r`), A3 ("Build" → "Pacote") | `src/ui/tron_view.rs`, `src/core/tron.rs` | pronto |
| Tron v13: `bleachbit` no `TOOL_HINTS`, fixture sintética v13 (opção desconhecida tolerada) | `src/core/tron.rs` | pronto |
| Hydra multi-flavor (Neo/Electron/portátil), `detect_all`, bancos por flavor com fallback, merge de biblioteca sem duplicatas | `src/core/hydra.rs` | pronto |
| Central de atualizações com itens separados (Neo/Electron) usando a **lista** de releases, timestamp local | `src/core/updates.rs` | pronto |
| Gerenciador de inicialização reversível (Run/StartupApproved, recibo, `CONFIRMAR` em HKLM) | `src/core/startup.rs`, `src/ui/booster_view.rs` | pronto |
| SMART + eventos críticos + badge de assinaturas | `src/core/windows_tools.rs`, `src/ui/windows_view.rs` | pronto |
| Painel de proteção agregado (cooldown 60 s) | `src/core/protection.rs`, `src/ui/mod.rs` | pronto |
| Múltiplos scans de jogos simultâneos (limite 4) + etapas **em paralelo** dentro do scan (assinaturas, heurísticas, VT, Defender) com progresso agregado | `src/ui/games_view.rs`, `src/core/scanners.rs` | pronto |
| Pop-up flutuante global de tarefas (fixar/minimizar/cancelar por tarefa) | `src/ui/mod.rs`, `src/ui/widgets.rs` | pronto |
| Biblioteca em linhas recolhidas (acordeão) com ações inline | `src/ui/games_view.rs` | pronto |
| Arquivos perigosos: seleção, validação anti-reparse, quarentena reversível com manifesto, "remover jogo + perigosos" | `src/core/dangerous.rs`, `src/ui/games_view.rs` | pronto |
| VirusTotal multi-chave com espera cancelável quando todas estão Busy + UI da taxa combinada | `src/core/virustotal.rs`, `src/ui/settings_view.rs` | pronto |
| **Atualização dinâmica do app** (canal estável/beta, lista de releases, SHA-256, script de aplicação) | `src/core/selfupdate.rs`, `src/ui/updates_view.rs` | pronto |
| **Caminhos com status "detectado" + toggle de detecção automática + seletor nativo** | `src/ui/settings_view.rs`, `src/core/windows_tools.rs` | pronto |
| **Sons customizáveis** (Windows + WAV) | `src/core/sound.rs`, `src/ui/settings_view.rs` | pronto |
| **Sync/bloqueio nos toggles** (spinner + cadeado) | `src/ui/widgets.rs`, `src/ui/booster_view.rs` | pronto |

## Estado final da validação

Executar no worktree:

```powershell
cargo fmt --all -- --check
cargo check --all-targets
cargo clippy --all-targets
cargo test --lib
cargo build --release
```

Última contagem conhecida: **260 testes** (rodada completa do revisor em 20/12; depois
disso o revisor aplicou ajustes de UI — ver `2026-12-20-correcoes-revisor.md` — e rodou
apenas `cargo check --all-targets` + `cargo build --release`, sem reexecutar a suíte).

## Pontos de atenção para quem retomar

1. `src/ui/settings_view.rs` e `src/ui/updates_view.rs` tiveram **duplicações removidas
   manualmente** (dois blocos `task_summaries`/`cancel_task`): conferir se as assinaturas
   batem antes de mexer neles.
2. A auto-atualização **não** foi executada de verdade (exige release publicado no GitHub
   com `pc-sentinel.exe` + `SHA256SUMS.txt`): o fluxo foi validado só por unidade
   (`src/core/selfupdate.rs`) e a UI mostra o botão quando o item `pc_sentinel` da Central
   está como "atualização disponível".
3. O seletor nativo (WinForms) **não** foi aberto durante os testes (exigiria interação):
   a lógica de parse (`parse_picker_output`) é testada; o diálogo em si é manual.
4. O som **não** toca durante os testes (por desígnio): só a montagem do plano/script é
   testada.
