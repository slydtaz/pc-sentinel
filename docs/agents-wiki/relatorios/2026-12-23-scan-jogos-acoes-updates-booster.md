# Scan de jogos funcional no shell React/Tauri, ações de atualização e Booster com 59 itens (v1.4.0-beta.4)

**Data:** 2026-12-23
**Branch:** `feature/desktop-react-ui-v1.4.0-beta.1`
**Commit de código:** `0c2d3be41ff85e961256e5010bea98179249fccb`
**Versão:** `1.4.0-beta.4` (shell Tauri; crate raiz `pc-sentinel` permanece `1.3.0-beta.3`)
**Escopo:** corrigir o scan de jogos que travava na UI React, completar recursos faltantes, permitir atualizar/instalar componentes com segurança e incorporar extras úteis (Booster + pesquisas).

## Pedido original (resumo)

O usuário reportou que ao tentar escanear um jogo o app não ia além, que várias coisas ainda não funcionavam e pediu que o app fosse capaz de atualizar/instalar certos componentes. Pediu também autonomia para trabalhar/testar o app localmente e subagentes gratuitos para pesquisar boosts/políticas do Windows e recursos de concorrentes, com verificação final do código.

## Causa do scan travado

O build anterior chamava `games_snapshot` a cada 1 s durante o scan. Cada chamada levava ~4 s (detecção Hydra + leitura da biblioteca + parse de relatórios pesados de 4–4,7 MB + `scan_cleanup`), então o polling nunca alcançava o fim e a UI ficava presa em “Scans em andamento”/0% mesmo com o scan já concluído no backend (log confirmava a conclusão em ~7 s).

### Correção

- Novo comando leve `games_scan_status` devolve apenas `{runningScans, scanErrors}` do `AppState` (sem Hydra, DB ou `scan_cleanup`).
- `GamesScreen` consulta `games_scan_status` a cada 1 s enquanto há scan ativo e só chama `reload()` completo quando a contagem de scans ativos diminui (scan terminou).
- O adaptador de demonstração (`ipc.ts`) usa `advanceDemoScans()` compartilhado entre `games_snapshot` e `games_scan_status`.

## O que entrou

### 1. Backend Tauri (`src-tauri/`)

- **Jogos:** `games_snapshot` (biblioteca Hydra, resultados com aceite de FP aplicado, histórico, restos somente leitura, opções e scans/erros), `games_scan_status`, `games_scan_start` (valida jogo/limite de 4/pasta existente, `install_dir`, `task_id` `scan-AAAAMMDD-HHMMSS-seq`, progresso via closure, persistência do relatório em `scans.db` + `data/reports`, falhas em `scanErrors` e log), `games_scan_report` (relatório detalhado sem `vt_results[].raw`), `games_accept_fp`/`games_remove_fp` (chave validada contra achados do relatório; grava/remove recibo em `scans.db` e recomputa veredito), `games_dismiss_error` (uma ou todas as falhas).
- **Chave de FP (`fp_key`)** idêntica à do app egui (`src/ui/games_view.rs`): hash não vazio → lowercase; senão path lowercase; rule vazia → path; senão `rule:{rule}:{path_lower}`.
- **Opções de scan:** `scan_options` persistido em `config.json`; `merge_scan_options` faz merge parcial (patch da UI não apaga o que já estava salvo) e mantém só os quatro ids conhecidos (`vt`, `defender`, `deps`, `authenticode`). `scan_options_from` faz merge seleção > config salva > padrões. `defender_detect_only` nunca é alterado pelo scan de jogos (somente detecção).
- **Atualizações:** `updates_snapshot` expõe `action_id`/`action_label` por componente: Tron ausente/desatualizado → `tron_update_install` (“Instalar Tron”/“Atualizar Tron”); PC Sentinel com update → `app_update_apply` (“Atualizar app”); Defender → `defender_update` (“Atualizar assinaturas”, sempre); Hydra e demais ficam sem ação automática.
- **`tron_update_install`:** exige `CONFIRMAR` digitado e administrador; usa `tron_update::fetch_latest_tron`/`install_latest_tron` (fonte oficial + SHA-256 + backup gerenciado do core), grava `tron_managed_path`/`tron_path` no `config.json` após instalar e registra log `[tron-update]`.
- **Versão do app na Central:** `updates_snapshot` usa `env!("CARGO_PKG_VERSION")` do `src-tauri` (versão do shell) para comparar com o release remoto, status/tom/ação e normaliza o detalhe do core (que citava a versão do crate raiz `1.3.0-beta.3`). Antes a linha mostrava “Instalado 1.3.0-beta.3” mesmo no shell beta.4.
- **Segurança preservada:** `windows_run_tool` continua exigindo admin na origem; `sig` não é destrutivo e não pede `CONFIRMAR`; `dism`/`sfc`/`winsock` continuam exigindo `CONFIRMAR`. Nenhuma confirmação, whitelist, validação de URL/hash ou regra de recibo foi enfraquecida.

### 2. Frontend React (`apps/desktop/web/`)

- `GamesScreen.tsx` reescrita: cartão “Scans em andamento” com etapa, mensagem e `ProgressBar`; cartão “Falhas de scan” com dispensar; relatório real com abas Achados/Inventário/VirusTotal/Defender/Dependências/Rede/Arquivos; aceitar/remover falso positivo; opções persistidas; biblioteca expansível com “Escanear de novo”.
- `UpdatesScreen.tsx`: ações dinâmicas do snapshot; Tron e auto-update do app abrem `ConfirmDialog` com `CONFIRMAR`; Defender chama `windowsRunTool('sig')` somente com `admin`; ações de admin (`tron_update_install`, `defender_update`) desabilitadas sem elevação; atualiza a verificação após aplicar.
- `ipc.ts`: tipos/DTOs novos, demo coerente (`advanceDemoScans`, `demoBooster`, versões demo `1.4.0-beta.4` → `1.4.0-beta.5`), fachada real via `invoke`.
- Testes novos: `GamesScreen.test.tsx` (2) e `UpdatesScreen.test.tsx` (4), total **11 testes em 6 arquivos**.
- Correção de mojibake pré-existente em `components/ui/primitives.tsx` (4 textos pt-BR: `Informações`, `O que você perde:`, `Recomendação:`, `Não foi possível carregar`), preservando o BOM UTF-8. Varredura de mojibake em `src`, `src-tauri/src` e `web/src` → 0 achados.

### 3. Booster (`src/core/booster.rs`)

- +25 tweaks reversíveis, nova categoria **“Desempenho”**, catálogo com **59 itens** (lotes: privacidade, debloat, interface/Explorer, jogos, 10 políticas de privacidade DWORD em HKLM/HKCU e desempenho).
- Correção do help `svc_retaildemo` → `svc_retail_demo` (bug pré-existente).
- Descartados por decisão técnica: `net_mmcss_throttling_off` (mito/prejudicial conforme pesquisa), `SystemResponsiveness=0`, `BingSearchEnabled`, `HwSchMode`.
- Testes do módulo: `cargo test --lib` **287 passed** (inclui catálogo sem ids duplicados, metadados, tipos de valor, ajuda para todos os itens e reversão de valor anterior).

### 4. Pesquisas (subagentes gratuitos)

- `docs/agents-wiki/pesquisas/2026-12-22-politicas-windows-boosts.md`
- `docs/agents-wiki/pesquisas/2026-12-22-features-concorrentes.md`
- `docs/agents-wiki/pesquisas/2026-12-22-utilitarios-avancados-componentes.md`

Roadmap recomendado (não implementado nesta rodada): catálogo curado de componentes com “Instalar/Atualizar” via `winget` (delegando download/validação ao winget; olho no ponto cego de pacotes não disponíveis no winget), auditorias somente leitura (SmartScreen, firewall, UAC, Defender, Secure Boot, BitLocker), paridade React/egui (`analyze_disk`, `dns_flush`, etc.), rede/firewall, inicialização/serviços e recursos de concorrentes. O backlog estilo Revo Uninstaller segue fora de escopo.

## Gates finais (resultados literais, 2026-12-23)

**Rust — pacote raiz (`pc-sentinel`)**
- `cargo fmt --all -- --check`: exit 0.
- `cargo check --all-targets`: exit 0 (1 aviso pré-existente `unused_mut` em `src/core/sound.rs:273`).
- `cargo test --lib`: **287 passed; 0 failed** (44,90 s).

**Rust — `src-tauri` / testes puros**
- `cargo fmt --manifest-path src-tauri/Cargo.toml --all -- --check`: exit 0.
- `cargo check --manifest-path src-tauri/Cargo.toml --all-targets`: exit 0.
- `cargo test --manifest-path src-tauri/tests-pure/Cargo.toml`: **13 passed; 0 failed** (inclui `merge_scan_options`, `fp_key`, ações de updates e versão do shell na linha do app).
- `cargo build --release` em `src-tauri`: **Finished release profile in 3m 47s** (GNU, aviso não fatal de linker `.rsrc merge failure: multiple non-default manifests`; `WebView2Loader.dll` ao lado).

**Frontend (`apps/desktop/web`)**
- `npx tsc --noEmit`: exit 0 (“TypeScript: No errors found”).
- `npx eslint .`: 0 erros, 5 avisos pré-existentes (`react-refresh/only-export-components`).
- `npx vitest run`: **11 passed (6 arquivos)**.
- `npx vite build`: ok (dist embutido no build release).

## Teste real da UI (release GNU beta.4 via CDP/WebView2 + agent-browser)

- Versão exibida no shell: **v1.4.0-beta.4**.
- **Jogos (Undertale):** scan iniciado pela UI 2× no build anterior à correção do detalhe de updates; log real `2026-12-23 14:58:19/29` → concluído em ~2 s, veredito “Limpo”, relatório `scan-20261223-145829-777-undertale-001`; resultado entrou na lista e a UI destravou.
- **Jogos (METAL GEAR RISING):** scan iniciado pela UI em 15:01:01; a UI mostrou “Scans em andamento”, `etapa 27 de 112` com `progressbar 23%`, depois `etapa 46 de 112`; log `15:01:26` → concluído em ~25 s (`Suspeito (9 achado(s))`, relatório `scan-20261223-150101-004-metal-gear-rising-reveng-000`). O scan continuou rodando ao navegar para outras abas.
- **Atualizações:** “Verificar agora” concluiu; ações dinâmicas visíveis e desabilitadas sem admin (“Atualizar Tron”, “Atualizar assinaturas”); no build final a linha do app mostra **“Instalado 1.4.0-beta.4; disponível v1.4.0-beta.3…”** e “Em dia” (sem a versão antiga do core).
- **Booster:** tela carregou com a categoria “Desempenho” e novos tweaks (a consulta de saúde via PowerShell levou ~10–30 s nesta máquina; comportamento pré-existente).
- Processos de teste encerrados ao final (`pc-sentinel-desktop`/`msedgewebview2`).

## Release, CI e instalação local

- **Push:** commit `0c2d3be41ff85e961256e5010bea98179249fccb` na branch `feature/desktop-react-ui-v1.4.0-beta.1`.
- **CI:** run `51409245945` (https://github.com/slydtaz/pc-sentinel/actions/runs/51409245945) concluído com **success** nos 3 jobs: `Frontend React (Windows)`, `Tauri desktop (MSVC)` e `Build, lint e testes (Windows)`.
- **Artefato MSVC:** `pc-sentinel-desktop.exe` do artifact `pc-sentinel-desktop-0c2d3be41ff85e961256e5010bea98179249fccb`, **17.407.488 bytes**, SHA-256 `d2de5a2a85c03a7ebe2dd9535ba894e21056a10894884d8d7a80b755ae247cae`; renomeado para `pc-sentinel.exe` com `SHA256SUMS.txt` (`<hash>  pc-sentinel.exe`, 83 bytes).
- **Smoke do exe MSVC sem `WebView2Loader.dll` ao lado** (com `PCSENTINEL_DATA_DIR` temporário): PID 20088, `HasExited=False`, `Responding=True`, `MainWindowTitle=[PC Sentinel]`; encerrado em seguida.
- **Pré-release `v1.4.0-beta.4`** publicada em 23/12/2026 (`prerelease=true`, target `0c2d3be…`): https://github.com/slydtaz/pc-sentinel/releases/tag/v1.4.0-beta.4 com assets `pc-sentinel.exe` (17.407.488 bytes) e `SHA256SUMS.txt` (83 bytes). O download público foi refeito e o SHA-256 `d2de5a2a…47cae` confere com o `SHA256SUMS.txt`.
- **Instalação local com backup:** o exe beta.3 anterior foi copiado para `%LOCALAPPDATA%\PCSentinel\data\updates\backup-pc-sentinel-1.4.0-beta.3.exe` (16.968.192 bytes, SHA-256 `d5624229697a4890c616768cb86630bb35d3a2ab298e14dcaaa334fa950dfa05`, igual ao asset da beta.3). `scripts/install.ps1 -Exe <exe baixado>` instalou em `%LOCALAPPDATA%\Programs\PCSentinel\pc-sentinel.exe` (hash `d2de5a2a…47cae`, `FileVersion`/`ProductVersion` `1.4.0-beta.4`, `SHA256SUMS.txt` com `pc-sentinel.exe` + `logo.ico`, atalhos atualizados).
- **Teste do app instalado (MSVC, via CDP):** abriu com `v1.4.0-beta.4`; a tela Jogos carregou a biblioteca real; scan de Undertale iniciado pela UI em `2026-12-23 16:12:58` e concluído em `16:13:04` (`Limpo (2 achado(s))`, relatório `scan-20261223-161258-562-undertale-000`); novo resultado “Undertale Limpo” entrou na lista. Processos `pc-sentinel`/`msedgewebview2` encerrados ao final.

## Observações e pendências

- A revisão independente por subagente não foi possível: 2 tentativas falharam por cota Go esgotada (`balance is empty`). A revisão foi feita pelo agente principal (diff completo vs HEAD).
- A consulta de saúde do Booster (`booster::health`) pode demorar dezenas de segundos em PowerShell/CIM; não foi alterada nesta rodada.
- O build deste repositório local usa toolchain GNU; o executável single-file MSVC é gerado pelo CI (`windows-latest`).
- `tron_update_install`, `app_update_apply` e `defender_update` não foram disparados de verdade neste teste (exigem admin/`CONFIRMAR`/download); a validação foi de presença, habilitação por admin e regras na origem. Os fluxos do core (`tron_update`, `selfupdate`) já eram cobertos por testes e release anterior.
