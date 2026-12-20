# Ajustes finais da beta v1.2.0-beta.1 (20/12/2026)

Branch: `beta/testes-v1.2` (worktree local de teste). Sem merge na `main` e sem publicação de release.

## Auto-atualização do PC Sentinel
- Novas opções em Configurações > Atualizações do app:
  - `auto_check_updates` (padrão `true`): verificar atualizações automaticamente ao abrir/quando o relatório fica velho.
  - `auto_update_app` (padrão `false`) e `auto_update_app_confirmed` (padrão `false`): só baixar/instalar automaticamente depois de habilitação explícita no app.
  - `update_beta_channel` (já existente): incluir pré-lançamentos/beta.
- `UpdatesView::poll_background` agora roda a cada frame pelo shell, mesmo fora da aba Atualizações: processa a checagem em segundo plano e, somente depois da habilitação explícita de auto-atualização, inicia a atualização uma vez por versão (busca releases, confere URL oficial + SHA-256, faz backup, agenda troca e reinicia). Configurações antigas sem o novo sinal de consentimento usam o fluxo manual.
- Modo manual (desligando a auto-atualização) continua com botão + confirmação. A wiki de segurança foi atualizada para refletir o modo automático.

## Som
- `core/sound.rs` passou a tocar por API nativa do Windows em vez de PowerShell:
  - Sons do sistema: `MessageBeep` (`MB_ICONASTERISK`, `MB_ICONEXCLAMATION`, `MB_ICONHAND`, `MB_ICONQUESTION`, beep simples).
  - WAV personalizado: `PlaySoundW` com `SND_FILENAME | SND_NODEFAULT | SND_SYNC`, numa thread de fundo (não bloqueia a UI).
- Features adicionadas em `windows-sys` (mesma crate): `Win32_Media_Audio` e `Win32_System_Diagnostics_Debug`.

## Tela cheia
- `lib.rs` abre com `.with_fullscreen(true)` (fullscreen borderless, cobre a barra de tarefas) em vez de apenas `.with_maximized(true)`.
- `focus.rs` só traz a janela para frente (`BringWindowToTop`/`SetForegroundWindow`), sem forçar `SW_MAXIMIZE` (que deixava o botão de maximizar confuso).
- **F11** alterna tela cheia x janela dentro do app (`ViewportCommand::Fullscreen`).

## Validação local
- A validação anterior foi registrada no checkout de teste, mas não foi reexecutada aqui; os gates desta proposta estão detalhados em `2026-12-20-overhaul-v1.3-beta.1.md`. Dados locais em `data\` foram preservados.

