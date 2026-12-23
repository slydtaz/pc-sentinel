# Políticas, privacidade, debloat e hardening do Windows — pesquisa para o PC Sentinel

> **Data:** 2026-12-22 · **Branch de referência:** `feature/desktop-react-ui-v1.4.0-beta.1`
> **Escopo:** pesquisa e plano. **Nenhum código foi alterado** neste trabalho.
> **Documento gerado por:** subagente de pesquisa (sem commit/push/release).

---

## 1. Resumo executivo e metodologia

### 1.1 Resumo executivo

O PC Sentinel já tem um catálogo de **34 tweaks** em `src/core/booster.rs` (ids, categoria, título, descrição, risco, `needs_admin`, `needs_reboot` e `TweakAction` com recibo reversível em `safety::Receipt`). Esse catálogo cobre bem o eixo **"desempenho + alguns itens de privacidade"**, mas **não cobre o eixo "políticas de privacidade/hardening do Windows"**, que é exatamente o que as ferramentas de referência entregam.

Os achados centrais da pesquisa:

1. **As políticas de privacidade do Windows têm caminhos canônicos e documentados pela Microsoft** (ADMX / Policy CSP), não são "receitas de internet". O caminho autoritativo é sempre `HKLM\SOFTWARE\Policies\Microsoft\Windows\...` (e `HKCU\Software\Policies\...` para escopo de usuário). Isso muda a implementação: um item de política deve ser gravado sob `...\Policies\...` **e** detectado lendo **a política**, nunca lendo o estado da interface de Configurações.
2. **Oito categorias úteis estão praticamente vazias no catálogo atual**: tailored experiences, consumer features, cloud content (dicas), atividade/feed, sincronização de área de transferência, Delivery Optimization (P2P), pesquisa do Bing no Menu Iniciar, Widgets, anúncios/conteúdo sugerido, notificações de provedores de sincronização, apps em segundo plano, localização, OneDrive, Recente/Recentes, tarefas agendadas de telemetria, Recall/Copilot, SMB1, macros do Office, Autorun de USB, e a família de **auditorias somente leitura** (SmartScreen, firewall, UAC, Defender, Secure Boot, BitLocker).
3. **Duas ações novas são necessárias** além do registro: **tarefa agendada** e **pacote Appx** (com provido vs. por usuário). Nenhuma das duas é coberta pelo `TweakAction` atual (`Reg | Service | TempClean | DnsFlush | PowerHigh | HibernateOff | CompactOs | Uwp`).
4. **O `TweakAction::Uwp` existente é irreversível e marca o recibo como tal** (`safety::journal_mark_irreversible_in`). O plano mantém esse contrato e o torna explícito na UI ("reinstalável pela Store, não reversível pelo app").
5. **Hardening seguro é possível sem enfraquecer segurança**, mas exige uma separação explícita: *aumentar privacidade/performance* ≠ *aumentar segurança*. Desligar Defender, firewall, UAC, SmartScreen, Secure Boot ou BitLocker é **fora do escopo** e está na lista "Evitar".
6. **A revisão "o que já temos × o que falta"** mostra que 8 itens do Booster **colidem** com políticas canônicas e devem ser **migrados/marcados** (não duplicados): `advertising_id_off` (existe também como política `DisabledByGroupPolicy`), `telemetry_policy` (caminho `Policies\...\DataCollection` — correto), `feedback_off` (existe também como `DoNotShowFeedbackNotifications`), `game_dvr_off`/`game_capture_off` (existem também como política `AllowGameDVR`).

### 1.2 Metodologia

- **Leitura do código do projeto** (somente leitura): `AGENTS.md`, `docs/agents-wiki/{README,01-arquitetura-codigo,02-design-ui,03-seguranca-regras,04-integracoes}.md`, `src/core/{booster,safety,startup,protection,windows_tools}.rs`, `src-tauri/src/{dto,mapping,commands}.rs`, `apps/desktop/web/src/{lib/ipc.ts,features/booster/BoosterScreen.tsx,components/shell/AppShell.tsx,app/App.tsx}`.
- **Pesquisa em fontes reais** (webfetch/websearch, 2026-12-22):
  - Microsoft Learn — Policy CSP (ADMX): `policy-csp-privacy`, `policy-csp-smartscreen`, `policy-csp-windowsai`, `policy-csp-system`, `policy-csp-deliveryoptimization`; `waas-wu-settings`; `sysinternals/downloads/autoruns`.
  - Repositórios oficiais/forkados no GitHub: `farag2/Sophia-Script-for-Windows` (módulo `Sophia.psm1`, ~331 KB, 650 linhas de registro), `ChrisTitusTech/winutil` (`config/tweaks.json`, `config/appx.json`, `config/feature.json`), `undergroundwires/privacy.sexy` (`src/application/collections/windows.yaml`, 131 categorias).
  - Sites oficiais: `https://wpd.app/` (Windows Privacy Dashboard), `https://www.oo-software.com/en/shutup10` (O&O ShutUp10++), `https://pcmanager.microsoft.com/` (Microsoft PC Manager).
- **Regra de evidência aplicada:** quando o caminho/valor **não** foi confirmado em Microsoft Learn ou no código-fonte da ferramenta de referência, o item está marcado **`verificar na fonte oficial`** e não deve entrar no Lote 1 sem validação.
- **Restrições respeitadas:** nenhuma escrita no registro/serviços/sistema reais, nenhum comando destrutivo, nenhum commit/push.

### 1.3 Legenda do catálogo

| Coluna | Significado |
|---|---|
| **Efeito** | `↑Priv` mais privacidade · `↑Perf` mais desempenho · `↓Seg` **reduz segurança** (evitar) · `🔒End` **endurece** (aumenta segurança) · `Visual` só aparência |
| **Risco** | `baixo` / `médio` / `alto` — risco de **quebrar funcionalidade**, não de segurança |
| **Conf.** | confirmação exigida: `—` nenhuma · `CONFIRMAR` (dáquina) · `APAGAR` (digitada; só para remoção destrutiva) |
| **Reversão** | `sim` via recibo · `sim*` exige reinício/logoff para efetivar · `não` irreversível pelo app (Store) |

> **Invariantes (03-seguranca-regras.md):** CONFIRMAR/APAGAR, admin, recibos/reversão, SHA-256, URL oficial e DPAPI **não** podem ser enfraquecidos. Todo item `↓Seg` está explicitamente **fora** do catálogo recomendado.

---

## 2. Catálogo priorizado de candidatos

### 2.A — Telemetria, dados de diagnóstico e nuvem Microsoft

| # | id sugerido | Nome | Alvo exato (chave / valor / tipo / valor) | Efeito | Risco | Admin | Reversão | Conf. | Fonte |
|---|---|---|---|---|---|---|---|---|---|
| A1 | `telemetry_policy` | Telemetria no mínimo | `HKLM\SOFTWARE\Policies\Microsoft\Windows\DataCollection` / `AllowTelemetry` / DWORD / `0` | ↑Priv | baixo | sim | sim | `CONFIRMAR` (recomendado) | [MS-CSP-System](https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-system) |
| A2 | `telemetry_max_allowed` | Limitar nível máximo de diagnóstico | `HKLM\SOFTWARE\Policies\Microsoft\Windows\DataCollection` / `MaxTelemetryAllowed` / DWORD / `1` | ↑Priv | baixo | sim | sim | `CONFIRMAR` | Sophia Script (`Sophia.psm1`) |
| A3 | `tailored_experiences_off` | Desligar experiências adaptadas | `HKCU\Software\Microsoft\Windows\CurrentVersion\Privacy` / `TailoredExperiencesWithDiagnosticDataEnabled` / DWORD / `0` | ↑Priv | baixo | não | sim | — | [WinUtil `WPFTweaksTelemetry`](https://raw.githubusercontent.com/ChrisTitusTech/winutil/main/config/tweaks.json) · Sophia |
| A4 | `tailored_experiences_policy` | Experiências adaptadas (política de máquina) | `HKLM\SOFTWARE\Policies\Microsoft\Windows\CloudContent` / `DisableTailoredExperiencesWithDiagnosticData` / DWORD / `1` | ↑Priv | baixo | sim | sim | `CONFIRMAR` | Sophia Script |
| A5 | `consumer_features_off` | Desligar conteúdo de consumidor | `HKLM\SOFTWARE\Policies\Microsoft\Windows\CloudContent` / `DisableWindowsConsumerFeatures` / DWORD / `1` | ↑Priv | baixo | sim | sim | `CONFIRMAR` | WinUtil `WPFTweaksConsumerFeatures` · Sophia |
| A6 | `soft_landing_off` | Desligar dicas do Windows | `HKLM\SOFTWARE\Policies\Microsoft\Windows\CloudContent` / `DisableSoftLanding` / DWORD / `1` | ↑Priv | baixo | sim | sim | `CONFIRMAR` | Sophia Script |
| A7 | `feedback_notifications_off` | Sem pop-ups de feedback | `HKLM\SOFTWARE\Policies\Microsoft\Windows\DataCollection` / `DoNotShowFeedbackNotifications` / DWORD / `1` | ↑Priv | baixo | sim | sim | — | Sophia Script |
| A8 | `siuf_in_period` | Frequência de pedidos de feedback | `HKCU\Software\Microsoft\Siuf\Rules` / `NumberOfSIUFInPeriod` / DWORD / `0` | ↑Priv | baixo | não | sim | — | **Já existe** (`feedback_off`) |
| A9 | `activity_feed_off` | Sem histórico de atividades | `HKLM\SOFTWARE\Policies\Microsoft\Windows\System` / `PublishUserActivities` + `UploadUserActivities` / DWORD / `0` | ↑Priv | baixo | sim | sim | `CONFIRMAR` | [MS-CSP-Privacy](https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-privacy) (`PublishUserActivities`, `UploadUserActivities`, `EnableActivityFeed`) · WinUtil `WPFTweaksActivity` |
| A10 | `clipboard_sync_off` | Sem área de transferência entre aparelhos | `HKLM\SOFTWARE\Policies\Microsoft\Windows\System` / `AllowCrossDeviceClipboard` / DWORD / `0` | ↑Priv | médio | sim | sim | `CONFIRMAR` | [MS-CSP-Privacy](https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-privacy) |
| A11 | `advertising_id_policy` | ID de publicidade (política) | `HKLM\SOFTWARE\Policies\Microsoft\Windows\AdvertisingInfo` / `DisabledByGroupPolicy` / DWORD / `1` | ↑Priv | baixo | sim | sim | `CONFIRMAR` | [MS-CSP-Privacy](https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-privacy) |
| A12 | `location_off` | Desligar localização | `HKLM\SOFTWARE\Policies\Microsoft\Windows\LocationAndSensors` / `DisableLocation` / DWORD / `1` | ↑Priv | médio | sim | sim | `CONFIRMAR` | [MS-CSP-System](https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-system) · WinUtil `WPFTweaksLocation` |
| A13 | `input_personalization_off` | Sem personalização de digitação/escrita | `HKCU\Software\Microsoft\InputPersonalization` / `RestrictImplicitInkCollection` + `RestrictImplicitTextCollection` / DWORD / `1` | ↑Priv | baixo | não | sim | — | WinUtil `WPFTweaksTelemetry` |
| A14 | `input_tipc_off` | Sem coleta implícita de tinta | `HKCU\Software\Microsoft\Input\TIPC` / `Enabled` / DWORD / `0` | ↑Priv | baixo | não | sim | — | WinUtil `WPFTweaksTelemetry` |
| A15 | `speech_online_optout` | Sem reconhecimento de voz na nuvem | `HKCU\Software\Microsoft\Speech_OneCore\Settings\OnlineSpeechPrivacy` / `HasAccepted` / DWORD / `0` | ↑Priv | médio | não | sim | `CONFIRMAR` (perde ditado) | WinUtil `WPFTweaksTelemetry` · [MS-CSP-Privacy](https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-privacy) (`AllowInputPersonalization`) |
| A16 | `http_accept_language_optout` | Não enviar idioma do navegador | `HKCU\Control Panel\International\User Profile` / `HttpAcceptLanguageOptOut` / DWORD / `1` | ↑Priv | baixo | não | sim | — | Sophia Script |
| A17 | `wer_off_policy` | Sem Relatório de Erros do Windows | `HKLM\SOFTWARE\Policies\Microsoft\Windows\Windows Error Reporting` / `Disabled` / DWORD / `1` | ↑Priv | médio | sim | sim | `CONFIRMAR` | Sophia Script |
| A18 | `pchealth_doreport_off` | Sem envio de relatórios de integridade | `HKLM\SOFTWARE\Policies\Microsoft\PCHealth\ErrorReporting` / `DoReport` / DWORD / `0` | ↑Priv | médio | sim | sim | `CONFIRMAR` | Sophia Script |
| A19 | `onestore_downloads_off` | Sem downloads do OneSettings | `HKLM\SOFTWARE\Policies\Microsoft\Windows\DataCollection` / `DisableOneSettingsDownloads` / DWORD / `1` | ↑Priv | baixo | sim | sim | `CONFIRMAR` | [MS-CSP-System](https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-system) |
| A20 | `desktop_analytics_off` | Sem Desktop Analytics | `HKLM\SOFTWARE\Policies\Microsoft\Windows\DataCollection` / `AllowDesktopAnalyticsProcessing` / DWORD / `0` | ↑Priv | baixo | sim | sim | `CONFIRMAR` | [MS-CSP-System](https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-system) |
| A21 | `wu_compliance_off` | Sem processamento de conformidade de updates | `HKLM\SOFTWARE\Policies\Microsoft\Windows\DataCollection` / `AllowUpdateComplianceProcessing` / DWORD / `0` | ↑Priv | médio | sim | sim | `CONFIRMAR` | [MS-CSP-System](https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-system) |
| A22 | `diagtrack_service` | Serviço DiagTrack | Serviço `DiagTrack` → `Disabled` | ↑Priv | médio | sim | sim | `CONFIRMAR` | **Já existe** (`svc_diagtrack`) |
| A23 | `wersvc_off` | Serviço WerSvc (Windows Error Reporting) | Serviço `WerSvc` → `Disabled` | ↑Priv | médio | sim | sim | `CONFIRMAR` | WinUtil `WPFTweaksTelemetry` · Sophia |
| A24 | `recall_disable` | Desligar Recall (snapshots) | `HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsAI` / `DisableAIDataAnalysis` / DWORD / `1` | ↑Priv | médio | sim | sim* | `CONFIRMAR` | [MS-CSP-WindowsAI](https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-windowsai) |
| A25 | `recall_enablement_off` | Impedir habilitação do Recall | `HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsAI` / `AllowRecallEnablement` / DWORD / `0` | ↑Priv | baixo | sim | sim | — | [MS-CSP-WindowsAI](https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-windowsai) |
| A26 | `copilot_off` | Desligar Windows Copilot | `HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsCopilot` / `TurnOffWindowsCopilot` / DWORD / `1` | ↑Priv | médio | sim | sim* | `CONFIRMAR` | [MS-CSP-WindowsAI](https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-windowsai) |
| A27 | `settings_agent_off` | Desligar busca agentic em Configurações | `HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsAI` / `DisableSettingsAgent` / DWORD / `1` | ↑Priv | baixo | sim | sim* | — | [MS-CSP-WindowsAI](https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-windowsai) |
| A28 | `cloud_content_paint_off` | Desligar recursos de IA do Paint | `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Paint` / `DisableCocreator` + `DisableGenerativeFill` + `DisableImageCreator` / DWORD / `1` | ↑Priv | baixo | sim | sim | — | [MS-CSP-WindowsAI](https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-windowsai) |
| A29 | `defender_samples_never` | Nunca enviar amostras ao Defender | `Set-MpPreference -SubmitSamplesConsent 2` | ↑Priv ↓Seg* | médio | sim | sim | `CONFIRMAR` | WinUtil `WPFTweaksTelemetry` |
| A30 | `one_drive_policy` | Impedir OneDrive como armazenamento | `HKLM\SOFTWARE\Policies\Microsoft\Windows\OneDrive` / `DisableFileSyncNGSC` / DWORD / `1` | ↑Priv | alto | sim | sim | `CONFIRMAR` | [MS-CSP-System](https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-system) |

> **A29 é ⚠️ tradeoff**: reduz o compartilhamento de amostras, o que **enfraquece um pouco** a detecção na nuvem. Não entra no Lote 1.
> **A30** desliga a sincronização: só para usuário que não usa OneDrive. Não remover arquivos do OneDrive — **nunca**.

### 2.B — Windows Update, Delivery Optimization, notificações e segundo plano

| # | id sugerido | Nome | Alvo exato | Efeito | Risco | Admin | Reversão | Conf. | Fonte |
|---|---|---|---|---|---|---|---|---|---|
| B1 | `delivery_opt_p2p_off` | Delivery Optimization sem P2P | `HKLM\SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization` / `DODownloadMode` / DWORD / `0` | ↑Priv | baixo | sim | sim | `CONFIRMAR` | WinUtil `WPFTweaksDeliveryOptimization` · [MS-CSP-DeliveryOptimization](https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-deliveryoptimization) |
| B2 | `delivery_opt_download_mode` | Modo de download (alternativa) | mesmo caminho / `DODownloadMode` / DWORD / `99` (sem DO na nuvem) | ↑Priv | baixo | sim | sim | `CONFIRMAR` | [MS-CSP-DeliveryOptimization](https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-deliveryoptimization) — **verificar na fonte oficial** a semântica exata de `0` × `99` antes de codificar |
| B3 | `wu_driver_updates_off` | Não incluir drivers nas atualizações de qualidade | `HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU` / `ExcludeWUDriversInQualityUpdate` / DWORD / `1` | ↑Priv ↓Seg* | médio | sim | sim | `CONFIRMAR` | [MS Learn — Windows Update settings](https://learn.microsoft.com/en-us/windows/deployment/update/waas-wu-settings) |
| B4 | `wu_defer_quality` | Adiar atualizações de qualidade | `HKLM\SOFTWARE\Microsoft\WindowsUpdate\UX\Settings` / `DeferQualityUpdatesPeriodInDays` / DWORD / `N` | ↑Priv ↓Seg* | alto | sim | sim* | `CONFIRMAR` | [MS Learn](https://learn.microsoft.com/en-us/windows/deployment/update/waas-wu-settings) — **verificar na fonte oficial** a chave exata por build |
| B5 | `wu_defer_feature` | Adiar atualizações de recurso | `HKLM\SOFTWARE\Microsoft\WindowsUpdate\UX\Settings` / `DeferFeatureUpdatesPeriodInDays` / DWORD / `N` | ↑Priv ↓Seg* | alto | sim | sim* | `CONFIRMAR` | idem — **verificar na fonte oficial** |
| B6 | `wu_cache_cleanup` | Limpar cache de updates | `Dism.exe /Online /Cleanup-Image /StartComponentCleanup` (já existe em `windows_tools::dism_component_cleanup`) | ↑Perf | baixo | sim | n/a (sob demanda) | `CONFIRMAR` | WinUtil `WPFTweaksDiskCleanup` (usa `/ResetBase` — **evitar**, ver §6) |
| B7 | `bg_apps_off` | Apps Store em segundo plano | `HKCU\Software\Microsoft\Windows\CurrentVersion\BackgroundAccessApplications` / `GlobalUserDisabled` / DWORD / `1` | ↑Perf ↑Priv | médio | não | sim | `CONFIRMAR` | WinUtil `WPFTweaksDisableBGapps` |
| B8 | `bg_apps_policy` | Sem apps em segundo plano (política) | `HKLM\SOFTWARE\Policies\Microsoft\Windows\AppPrivacy` / `LetAppsRunInBackground` / DWORD / `2` | ↑Perf | médio | sim | sim | `CONFIRMAR` | [MS-CSP-Privacy](https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-privacy) |
| B9 | `notif_center_off` | Sem central de notificações | `HKCU\Software\Policies\Microsoft\Windows\Explorer` / `DisableNotificationCenter` / DWORD / `1` | ↓Seg* | alto | não | sim | `CONFIRMAR` | WinUtil `WPFTweaksDisableNotifications` — **evitar por padrão** (esconde avisos de segurança) |
| B10 | `toast_off` | Sem notificações toast | `HKCU\Software\Microsoft\Windows\CurrentVersion\PushNotifications` / `ToastEnabled` / DWORD / `0` | ↓Seg* | alto | não | sim | `CONFIRMAR` | WinUtil `WPFTweaksDisableNotifications` — **evitar por padrão** |

### 2.C — Explorador, Menu Iniciar, interface e conteúdo sugerido

| # | id sugerido | Nome | Alvo exato | Efeito | Risco | Admin | Reversão | Conf. | Fonte |
|---|---|---|---|---|---|---|---|---|---|
| C1 | `widgets_off` | Desligar Widgets (barra de tarefas) | `HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced` / `TaskbarDa` / DWORD / `0` (Windows 11 24H2+) | ↑Priv ↑Perf | baixo | não | sim | — | Sophia Script (`TaskbarDa`) |
| C2 | `start_bing_off` | Sem busca do Bing no Menu Iniciar | `HKCU\Software\Microsoft\Windows\CurrentVersion\Search` / `BingSearchEnabled` / DWORD / `0` | ↑Priv | baixo | não | sim | — | Sophia Script · WinUtil |
| C3 | `start_dynamic_off` | Sem caixa de busca dinâmica | `HKCU\Software\Microsoft\Windows\CurrentVersion\SearchSettings` / `IsDynamicSearchBoxEnabled` / DWORD / `0` | ↑Priv | baixo | não | sim | — | Sophia Script |
| C4 | `search_suggestions_off` | Sem sugestões de pesquisa (política de usuário) | `HKCU\Software\Policies\Microsoft\Windows\Explorer` / `DisableSearchBoxSuggestions` / DWORD / `1` | ↑Priv | baixo | não | sim | — | Sophia Script |
| C5 | `suggestions_off` | Sem conteúdo sugerido / apps sugeridos | `HKCU\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager` / `SilentInstalledAppsEnabled` = `0`; `SubscribedContent-310093Enabled`, `-338388Enabled`, `-338389Enabled`, `-338393Enabled` = `0` | ↑Priv | baixo | não | sim | — | Sophia Script · WinUtil — **verificar na fonte oficial** a semântica de cada ID numérico por versão do Windows |
| C6 | `lock_screen_spotlight_off` | Sem Windows Spotlight (tela de bloqueio) | `HKCU\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager` / `RotatingLockScreenEnabled` = `0`; `SubscribedContent-338389Enabled` = `0` | ↑Priv | baixo | não | sim | — | Sophia Script — **verificar na fonte oficial** |
| C7 | `sync_notifications_off` | Sem notificações de provedores de sincronização | `HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced` / `ShowSyncProviderNotifications` / DWORD / `0` | ↑Priv | baixo | não | sim | — | Sophia Script |
| C8 | `recent_files_off` | Sem itens recentes/frequentes | `HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced` / `ShowRecent` = `0`, `ShowFrequent` = `0`; `HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer` / `NoRecentDocsHistory` = `1` | ↑Priv | baixo | não | sim | — | Sophia Script · WinUtil (`Start_TrackProgs`=0) |
| C9 | `thumbnails_off` | Sem miniaturas | `HKCU\Software\Microsoft\Policies\Microsoft\Windows\Explorer` / `DisableThumbnails` / DWORD / `1` | ↑Priv ↑Perf | baixo | não | sim | — | **verificar na fonte oficial** |
| C10 | `explorer_home_gallery_off` | Explorador abre em "Este Computador" | `HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced` / `LaunchTo` / DWORD / `1` | Visual | baixo | não | sim | — | WinUtil `WPFTweaksRemoveHomeAndGallery` |
| C11 | `start_account_privacy_off` | Sem experiência de privacidade na entrada | `HKLM\SOFTWARE\Policies\Microsoft\Windows\OOBE` / `DisablePrivacyExperience` / DWORD / `1` | ↑Priv | baixo | sim | sim | — | [MS-CSP-Privacy](https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-privacy) |

### 2.D — Jogos e desempenho (sem duplicar `booster.rs`)

| # | id sugerido | Nome | Alvo exato | Efeito | Risco | Admin | Reversão | Conf. | Fonte |
|---|---|---|---|---|---|---|---|---|---|
| D1 | `game_mode` | Modo Jogo | `HKCU\Software\Microsoft\GameBar` / `AutoGameModeEnabled` = `1` | ↑Perf | baixo | não | sim | — | **Já existe** |
| D2 | `game_dvr_off` | Desligar Game DVR | `HKCU\System\GameConfigStore` / `GameDVR_Enabled` = `0` | ↑Perf | baixo | não | sim | — | **Já existe** |
| D3 | `game_capture_off` | Desligar captura em segundo plano | `HKCU\Software\Microsoft\Windows\CurrentVersion\GameDVR` / `AppCaptureEnabled` = `0` | ↑Perf | baixo | não | sim | — | **Já existe** |
| D4 | `gamedvr_policy` | Game DVR (política de máquina) | `HKLM\SOFTWARE\Policies\Microsoft\Windows\GameDVR` / `AllowGameDVR` / DWORD / `0` | ↑Perf | baixo | sim | sim | `CONFIRMAR` | ADMX `gaming.admx` — **verificar na fonte oficial** |
| D5 | `gamebar_nexus_off` | Desligar painel do Game Bar | `HKCU\Software\Microsoft\GameBar` / `UseNexusForGameBarEnabled` / DWORD / `0`; `ShowStartupPanel` = `0` | ↑Perf | baixo | não | sim | — | **verificar na fonte oficial** |
| D6 | `fse_legacy_off` | Otimização de tela cheia legada | `HKCU\System\GameConfigStore` / `GameDVR_FSEBehaviorMode` = `2`, `GameDVR_DXGIHonorFSEWindowsCompatible` = `1`, `GameDVR_HonorUserFSEBehaviorMode` = `1` | ↑Perf | médio | não | sim* | `CONFIRMAR` | **verificar na fonte oficial** — community-documented, não está em MS Learn |
| D7 | `hags_on` | Agendamento de GPU acelerado | `HKLM\SYSTEM\CurrentControlSet\Control\GraphicsDrivers` / `HwSchMode` / DWORD / `2` | ↑Perf | médio | sim | sim* | `CONFIRMAR` (reinício) | MS Learn — HAGS (`enable-hags`, URL em mudança) — **verificar na fonte oficial** |
| D8 | `power_throttling_off` | Desligar Power Throttling | `HKLM\SYSTEM\CurrentControlSet\Control\Power\PowerThrottling` / `PowerThrottlingOff` = `1` | ↑Perf | baixo | sim | sim | — | **Já existe** |
| D9 | `network_throttling_off` | Remover limitação de rede do scheduler | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile` / `NetworkThrottlingIndex` / DWORD / `0xffffffff` | ↑Perf | **alto** | sim | sim* | `CONFIRMAR` | **verificar na fonte oficial** — community; ver §6 "Evitar" |
| D10 | `system_responsiveness_0` | Responsividade do sistema = 0 | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile` / `SystemResponsiveness` / DWORD / `0` | ↑Perf | **alto** | sim | sim* | `CONFIRMAR` | community — **evitar**: degrada o gerenciamento de energia e a responsividade do SO |

### 2.E — Serviços e tarefas agendadas de telemetria

> **Regras:** incluir apenas o que tiver fonte confiável; marcar `verificar na fonte oficial` quando houver dúvida.
> **Ação nova necessária:** `PolicyAction::ScheduledTask { path, name }` — **`TweakAction` atual não cobre tarefas agendadas**.

| # | id sugerido | Alvo | Efeito | Risco | Admin | Reversão | Conf. | Fonte |
|---|---|---|---|---|---|---|---|---|
| E1 | `svc_diagtrack` | Serviço `DiagTrack` → Disabled | ↑Priv | médio | sim | sim | `CONFIRMAR` | **Já existe** |
| E2 | `svc_dmwappush` | Serviço `dmwappushservice` → Disabled | ↑Priv | baixo | sim | sim | `CONFIRMAR` | **Já existe** |
| E3 | `svc_mapsbroker` | Serviço `MapsBroker` → Disabled | ↑Priv | baixo | sim | sim | `CONFIRMAR` | **Já existe** |
| E4 | `svc_retail_demo` | Serviço `RetailDemo` → Disabled | ↑Priv | baixo | sim | sim | `CONFIRMAR` | **Já existe** |
| E5 | `task_appraiser` | `\Microsoft\Windows\Application Experience\Microsoft Compatibility Appraiser` → Disabled | ↑Priv ↑Perf | baixo | sim | sim | `CONFIRMAR` | privacy.sexy (categoria "Disable automatic system compatibility checks (Microsoft Compatibility Appraiser)") · Sophia |
| E6 | `task_progdata` | `\Microsoft\Windows\Application Experience\ProgramDataUpdater` → Disabled | ↑Priv ↑Perf | baixo | sim | sim | `CONFIRMAR` | privacy.sexy ("Disable background application compatibility checks") |
| E7 | `task_ceip` | `\Microsoft\Windows\Customer Experience Improvement Program\Consolidator` → Disabled | ↑Priv | baixo | sim | sim | `CONFIRMAR` | privacy.sexy ("Disable background customer experience data collection") · Sophia |
| E8 | `task_autochk_proxy` | `\Microsoft\Windows\Autochk\Proxy` → Disabled | ↑Priv | baixo | sim | sim | `CONFIRMAR` | Sophia (comentário: "collects and uploads autochk SQM data if opted-in to CEIP") |
| E9 | `task_siuf` | `\Microsoft\Windows\Feedback\Siuf` → Disabled | ↑Priv | baixo | sim | sim | `CONFIRMAR` | **verificar na fonte oficial** o nome exato da tarefa |
| E10 | `task_wer_queue` | `\Microsoft\Windows\Windows Error Reporting\QueueReporting` → Disabled | ↑Priv | baixo | sim | sim | `CONFIRMAR` | Sophia (`Get-ScheduledTask -TaskName QueueReporting \| Disable-ScheduledTask`) |
| E11 | `task_diskdiag` | `\Microsoft\Windows\DiskDiagnostic\Microsoft-Windows-DiskDiagnosticDataCollector` → Disabled | ↑Priv | baixo | sim | sim | `CONFIRMAR` | **verificar na fonte oficial** |
| E12 | `svc_lfsvc` | Serviço `lfsvc` (Local Frame/Local Font Cache) → Disabled | ↑Priv | médio | sim | sim | `CONFIRMAR` | WinUtil `WPFTweaksLocation` · privacy.sexy |
| E13 | `svc_wersvc` | Serviço `WerSvc` → Disabled | ↑Priv | médio | sim | sim | `CONFIRMAR` | WinUtil · Sophia |
| E14 | `svc_wsaifabric` | Serviço `WSAIFabricSvc` → Disabled (só em builds com o serviço) | ↑Priv | médio | sim | sim | `CONFIRMAR` | WinUtil `WPFTweaksWindowsAI` (guarda `Get-Service -Name WSAIFabricSvc -ErrorAction SilentlyContinue`) |
| E15 | `svc_onesync` | Serviço `OneSyncSvc` → Disabled (só se o template existir) | ↑Priv | alto | sim | sim | `CONFIRMAR` | WinUtil `WPFTweaksRemoveOneDrive` |
| E16 | `appcompat_inventory_off` | Inventário de compatibilidade (AppCompat) | `HKLM\SOFTWARE\Policies\Microsoft\Windows\AppCompat` / `DisableInventory` / DWORD / `1` | ↑Priv | baixo | sim | sim | `CONFIRMAR` | **verificar na fonte oficial** |

### 2.F — Apps pré-instalados (Appx): seguros × arriscados

> **Regras PC Sentinel:** UWP é irreversível pelo app (reinstalar pela Store) → aviso obrigatório e recibo marcado como irreversível. `Remove-AppxProvisionedPackage` (todos os usuários) é **mais** irreversível: exige reinstalação pelo ISO/Store → exige `APAGAR`.

**Remoção segura para a maioria dos usuários** (reinstalável pela Store; `Panel: 1` no WinUtil = painel padrão):
`Microsoft.BingWeather` (**já existe**), `Microsoft.BingNews`, `Microsoft.BingSearch`, `Microsoft.GetHelp` (**já existe**), `Microsoft.WindowsFeedbackHub` (**já existe**), `Microsoft.ZuneMusic`, `Microsoft.ZuneVideo` (**já existe**), `Microsoft.MicrosoftSolitaireCollection` (**já existe**), `Microsoft.Windows.DevHome`, `Clipchamp.Clipchamp`, `Microsoft.PowerAutomateDesktop`, `Microsoft.MicrosoftOfficeHub`, `Microsoft.StartExperiencesApp` (board de Widgets), `Microsoft.MicrosoftSolitaireCollection`, `Microsoft.Windows.QuickAssist` *(só se o usuário não usa suporte remoto)*, `MSTeams`, `Microsoft.YourPhone`, `Microsoft.Todos`, `Microsoft.WindowsSoundRecorder`, `Microsoft.WindowsAlarms`, `Microsoft.MicrosoftStickyNotes`, `MicrosoftWindows.Client.WebExperience` + `Microsoft.WidgetsPlatformRuntime` (só com o widget desativado).

Fonte: [WinUtil `config/appx.json`](https://raw.githubusercontent.com/ChrisTitusTech/winutil/main/config/appx.json) · [privacy.sexy `docs/research/windows/*-apps.txt`](https://github.com/undergroundwires/privacy.sexy/tree/master/docs/research/windows).

**Remoção arriscada (NÃO oferecer por padrão):**
`Microsoft.WindowsCalculator`, `Microsoft.Windows.Paint`, `Microsoft.WindowsNotepad`, `Microsoft.ScreenSketch` (padrões de "Abrir com"), `Microsoft.XboxGamingOverlay` (Game Bar — usado por jogos), `Microsoft.GamingApp` (Xbox/Game Pass), `Microsoft.XboxIdentityProvider` / `Microsoft.Xbox.TCUI` (quebram autenticação Xbox), `Microsoft.Store` / `Microsoft.DesktopAppInstaller` (winget), `Microsoft.SecurityHealthUI` / `MicrosoftWindows.Client.SecurityHealth` (**nunca**), `MicrosoftWindows.Client.CBS`, `MicrosoftWindows.Client.Core`, `Microsoft.Windows.ShellExperienceHost`, `MicrosoftWindows.Client.Experience`, `Microsoft.CloudExperienceHost` (**nunca**).

**Remoção proibida (framework/dependência):**
`Microsoft.VCLibs.*`, `Microsoft.UI.Xaml.*`, `Microsoft.NET.*`, `Microsoft.WindowsAppRuntime.*`, `Microsoft.DesktopAppInstaller`, `Microsoft.NET.Native.*`, `Microsoft.Services.Store.*`, `Microsoft.AccountsControl` (**nunca**).

> O catálogo do WinUtil traz avisos explícitos que valem como regra do app: *"Warning: removing this may break Microsoft account sign-in for non-Xbox games"* (XboxIdentityProvider) e *"Removing may disable cross-device features"* (CrossDevice).

### 2.G — Hardening que **não** enfraquece a segurança

| # | id sugerido | Nome | Alvo exato | Efeito | Risco | Admin | Reversão | Conf. | Fonte |
|---|---|---|---|---|---|---|---|---|---|
| G1 | `smb1_off` | Desligar SMBv1 | `HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters` / `SMB1Protocol` / DWORD / `0`; cliente: `...\LanmanWorkstation\Parameters` / `SMB1Protocol` / `0` | 🔒End | médio | sim | sim | `CONFIRMAR` | privacy.sexy ("Improve disabling SMBv1 protocol") · MS Learn SMB1 — **verificar na fonte oficial** o nome do valor exato (`SMB1Protocol` × `SMB1`) |
| G2 | `autorun_usb_off` | Desligar autorun de mídia removível | `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer` / `NoDriveTypeAutoRun` / DWORD / `255` | 🔒End | baixo | sim | sim | `CONFIRMAR` | ADMX `explorer.admx` — **verificar na fonte oficial** |
| G3 | `office_macros_block` | Macros do Office sem notificação | `HKCU\Software\Policies\Microsoft\Office\16.0\{Word,Excel,PowerPoint}\Security` / `VBAWarnings` / DWORD / `4` (2 = notificar) | 🔒End | médio | não (HKCU) / sim (HKLM) | sim | `CONFIRMAR` | MS Learn — macro security levels (URL em mudança) — **verificar na fonte oficial**; valores: `1`=habilitar todos, `2`=notificar, `3`=só assinados, `4`=desabilitar sem notificar |
| G4 | `office_activex_off` | Desligar ActiveX do Office | `HKLM\SOFTWARE\Policies\Microsoft\Office\16.0\Common\Security` / `DisableAllActiveX` / DWORD / `1` | 🔒End | baixo | sim | sim | `CONFIRMAR` | MS Learn — **verificar na fonte oficial** |
| G5 | `office_internet_content_block` | Bloquear conteúdo da Internet no Office | `HKLM\SOFTWARE\Policies\Microsoft\Office\16.0\Common\Security` / `BlockContentExecutionFromInternet` / DWORD / `1` | 🔒End | baixo | sim | sim | `CONFIRMAR` | MS Learn — **verificar na fonte oficial** |
| G6 | `smartscreen_enforce` | Forçar SmartScreen | `HKLM\SOFTWARE\Policies\Microsoft\Windows\System` / `EnableSmartScreen` / DWORD / `1`; `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\SmartScreen` / `ConfigureAppInstallControlEnabled` / `1` | 🔒End | baixo | sim | sim | `CONFIRMAR` | [MS-CSP-SmartScreen](https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-smartscreen) |
| G7 | `ntlm_strict` | NTLM restrito | `HKLM\SYSTEM\CurrentControlSet\Control\Lsa` / `LmCompatibilityLevel` / DWORD / `5` | 🔒End | médio | sim | sim* | `CONFIRMAR` | MS Learn — **verificar na fonte oficial** |
| G8 | `smb_signing_require` | Exigir assinatura SMB (cliente) | `HKLM\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters` / `EnableSecuritySignature` / DWORD / `1`; servidor: `...LanmanServer\Parameters` / `EnableSecuritySignature` = `1`, `RequireSecuritySignature` = `1` | 🔒End | **alto** | sim | sim* | `CONFIRMAR` | MS Learn — **verificar na fonte oficial**; risco de quebrar servidores legados |
| G9 | `defender_cloud_off` | Defender sem proteção na nuvem | `Set-MpPreference -EnableCloudProtection 0` | 🔒End | **alto** | sim | sim | `CONFIRMAR` | privacy.sexy — **evitar** (perde proteção) |

### 2.H — Auditorias **somente leitura** (nenhuma escrita)

Alto valor, zero risco, sem recibo — ideal para o painel de Proteção.

| # | id sugerido | Verificação | Origem do estado | Efeito |
|---|---|---|---|---|
| H1 | `audit_defender` | Defender ativo, proteção em tempo real, integridade (tamper), assinaturas, **exclusões** | `Get-MpComputerStatus`, `Get-MpPreference` | 🔒End/observação |
| H2 | `audit_firewall` | Perfis Domínio/Privado/Público ativos + `DefaultInboundAction=Block` | `Get-NetFirewallProfile` | 🔒End/observação |
| H3 | `audit_uac` | `EnableLUA=1` (nunca desligar) | Registro | 🔒End/observação |
| H4 | `audit_smartscreen` | SmartScreen ativo | Registro | 🔒End/observação |
| H5 | `audit_smb1` | SMBv1 presente? | `Get-SmbServerConfiguration` | 🔒End/observação |
| H6 | `audit_autorun` | Autorun de mídia desligado? | Registro | 🔒End/observação |
| H7 | `audit_secure_boot` | Secure Boot ativo | `Confirm-SecureBootUEFI` | 🔒End/observação |
| H8 | `audit_bitlocker` | BitLocker ativo (nunca desligar) | `Get-BitLockerVolume` | 🔒End/observação |
| H9 | `audit_wu_pending` | Reinício pendente / update pendente | `booster::health` já retorna `pending_reboot` | observação |
| H10 | `audit_telemetry_tasks` | Estado das tarefas de telemetria listadas em §2.E | `Get-ScheduledTask` | observação |
| H11 | `audit_appx` | Inventário de pacotes Appx instalados | `Get-AppxPackage` (índice em lote já existe) | observação |
| H12 | `audit_office_macros` | Estado de `VBAWarnings` | Registro | 🔒End/observação |

> **Referência de superfície:** o **Autoruns** (Sysinternals) documenta que cobre "Startup folder, Run, RunOnce, and other Registry keys", "Explorer shell extensions, toolbars, browser helper objects, Winlogon notifications, auto-start services" — ou seja, o `startup.rs` atual cobre só uma fração. Fonte: [Autoruns — Microsoft Learn](https://learn.microsoft.com/en-us/sysinternals/downloads/autoruns).

---

## 3. Comparação: o que já temos × o que falta

### 3.1 Cobertura por categoria

| Categoria | Já existe em `booster.rs` | Falta (prioridade) |
|---|---|---|
| Telemetria / diagnóstico | `telemetry_policy`, `svc_diagtrack`, `svc_dmwappush`, `feedback_off` | tailored experiences (A3/A4), consumer features (A5), cloud content/dicas (A6), atividade/feed (A9), WER (A17/A18), Recall/Copilot (A24-A27), OneSettings (A19), Desktop Analytics (A20) |
| ID de publicidade | `advertising_id_off` (HKCU) | política `DisabledByGroupPolicy` (A11) |
| Feedback | `feedback_off` | `DoNotShowFeedbackNotifications` (A7) |
| Localização | — | `DisableLocation` (A12) + serviço `lfsvc` (E12) |
| Área de transferência / Atividades | — | `AllowCrossDeviceClipboard` (A10), `PublishUserActivities` (A9) |
| Delivery Optimization / WU | — | `DODownloadMode` (B1/B2), `ExcludeWUDriversInQualityUpdate` (B3), defer (B4/B5) |
| Apps em segundo plano | — | `GlobalUserDisabled` (B7), `LetAppsRunInBackground` (B8) |
| Notificações | — | central de notificações (B9), toast (B10) — **evitar por padrão** |
| Menu Iniciar / busca / Widgets | — | `TaskbarDa` (C1), `BingSearchEnabled` (C2), `IsDynamicSearchBoxEnabled` (C3), `DisableSearchBoxSuggestions` (C4) |
| Conteúdo sugerido / anúncios | — | `ContentDeliveryManager` (C5/C6) |
| Explorador | `show_file_ext`, `menu_delay`, `taskbar_left`, `fx_*` | `ShowSyncProviderNotifications` (C7), `ShowRecent`/`ShowFrequent` (C8), `DisableThumbnails` (C9) |
| Jogos | `game_mode`, `game_dvr_off`, `game_capture_off`, `mouse_accel_off`, `power_throttling_off` | `AllowGameDVR` (D4), Game Bar (D5), FSE (D6), HAGS (D7) |
| Serviços | `svc_diagtrack`, `svc_sysmain`, `svc_wsearch`, `svc_dmwappush`, `svc_mapsbroker`, `svc_fax`, `svc_remote_registry`, `svc_retail_demo` | `WerSvc` (E13), `lfsvc` (E12), `WSAIFabricSvc` (E14), `OneSyncSvc` (E15) |
| Tarefas agendadas | — | **ação nova**: Appraiser, ProgramDataUpdater, CEIP, Autochk\Proxy, Siuf, WER QueueReporting (E5-E11) |
| Appx | `uwp_weather`, `uwp_solitaire`, `uwp_gethelp`, `uwp_feedback`, `uwp_zune_video` | + BingNews, DevHome, PowerAutomate, OfficeHub, StartExperiencesApp, Clipchamp, Widgets |
| Hardening | `svc_remote_registry` (único item de endurecimento) | SMB1 (G1), Autorun USB (G2), macros (G3-G5), SmartScreen forçado (G6), NTLM (G7) — e **12 auditorias** (H1-H12) |
| Auditoria | `booster::health` (RAM, disco, Defender on/off, reboot pendente) | painel de conformidade (H1-H12) |

### 3.2 Itens que **colidem** (não duplicar — marcar/migrar)

| id atual | Colisão | Decisão recomendada |
|---|---|---|
| `telemetry_policy` | caminho `HKLM\SOFTWARE\Policies\Microsoft\Windows\DataCollection` ✔ **canônico e correto** | manter; **migrar** para o novo catálogo de políticas ou manter no Booster com `id` estável |
| `advertising_id_off` | existe a política `DisabledByGroupPolicy` (A11) | manter o item HKCU; **adicionar** A11 como item separado, com nota "política de máquina sobrepõe o ajuste por usuário" |
| `feedback_off` | `DoNotShowFeedbackNotifications` (A7) é a versão de máquina | adicionar A7 como item separado |
| `game_dvr_off` / `game_capture_off` | `AllowGameDVR` (D4) é a política de máquina | adicionar D4 como item separado ("aplica-se a todos os usuários") |
| `svc_diagtrack`, `svc_mapsbroker`, `svc_retail_demo`, `svc_dmwappush` | os mesmos serviços aparecem em WinUtil/Sophia | **mesmo id, mesma ação**: não duplicar; só enriching o texto de ajuda |
| `long_paths`, `compactos`, `power_high`, `hibernate_off` | já são "opções de sistema", não políticas de privacidade | ficam no Booster |
| `uwp_*` | Appx | migrar para o novo catálogo de políticas **ou** manter e apenas ampliar a lista de pacotes — **decisão única**, sem dois lugares para o mesmo Appx |

### 3.3 Lacunas técnicas (o código atual não dá conta)

1. **Sem ação de tarefa agendada** (`TweakAction` não tem `ScheduledTask`).
2. **Sem ação de Appx "todos os usuários"** (`TweakAction::Uwp` usa `Get-AppxPackage -Name` → só o usuário atual).
3. **Sem estado lido de política** — o `detect` do Booster compara o valor cru; para políticas, é preciso distinguir **"não configurado"** de **"configurado com o valor pedido"** (a política pode não existir).
4. **Sem noção de `needs_logoff`** — só existe `needs_reboot`.
5. **Sem `confirmation` no modelo** — hoje o risco alto é decidido no frontend (`BoosterScreen.tsx:323`). Ver §5.4.
6. **`safety::reg_set` não usa `KEY_WOW64_64KEY`** (ver §6.2).
7. **Sem auditoria** — o app não tem um painel de "conformidade".

---

## 4. Plano de integração (Tauri 2 + React)

### 4.1 Decisão de arquitetura: **reusar o Booster ou tela nova?**

**Recomendação: núcleo novo (`src/core/privacy.rs`) + tela nova "Privacidade & Políticas"**, reaproveitando o motor de recibos.

Justificativa:
- O catálogo do Booster é **curto (34 itens) e orientado a "liga/desliga um ajuste"**. As políticas exigem um modelo mais rico (escopo usuário/máquina, confirmação por item, fonte, estado "não configurado", auditoria, tarefas agendadas, Appx).
- A tela do Booster já está densa (3 colunas de cards + lista de inicialização). Uma tela dedicada permite **busca, filtro por categoria e por efeito**, e uma seção "Conformidade" no topo.
- **Reaproveitar tudo o que é caro e já é seguro**: `safety::{apply_reg_set, journal_begin_in, journal_record_in, journal_finish_in, journal_mark_irreversible_in, revert_in, list_receipts, reg_read}`, `booster::{service_info, service_state, UwpIndex, uwp_name_matches}`, `proc::run_ps*`, `paths::backups_dir`.

**Evitar duplicar o motor:** extrair de `booster.rs` uma função genérica `apply_action(action, receipt_id, base) -> Result<(), String>` e `detect_action(action) -> String`, e fazer `booster::apply_inner` **delegar** para ela. Assim os dois catálogos compartilham recibo, admin-gate e detecção.

### 4.2 Módulo novo: `src/core/privacy.rs`

```rust
/// Escopo do ajuste: usuário (HKCU) ou máquina (HKLM).
pub enum PolicyScope { User, Machine }

/// Classificação de efeito — separa "privacidade/performance" de "endurecimento".
pub enum PolicyEffect { Privacidade, Performance, Visual, Endurecimento, Compatibilidade }

/// Confirmação exigida por item. O token é validado **no Rust**.
pub enum Confirmation { Nenhuma, Confirmar, Apagar } // Confirmar => "CONFIRMAR", Apagar => "APAGAR"

pub enum PolicyAction {
    Reg { key: &'static str, name: &'static str, value: Value, kind: &'static str, scope: PolicyScope },
    Service { name: &'static str, startup: &'static str },              // "Disabled" | "Manual"
    ScheduledTask { path: &'static str, name: &'static str },
    Appx { package: &'static str, all_users: bool },
    Feature { name: &'static str, disable: bool },                       // DISM optional feature
}

pub struct Policy {
    pub id: &'static str,
    pub category: &'static str,      // "Telemetria" | "Nuvem e conteúdo" | "Atualizações" | "Explorador" | "Jogos" | "Serviços e tarefas" | "Apps" | "Hardening"
    pub title: &'static str,
    pub desc: &'static str,
    pub purpose: &'static str,       // "para que serve"
    pub loses: &'static str,         // "o que você perde"
    pub risk: &'static str,          // "baixo" | "medio" | "alto"
    pub effect: PolicyEffect,
    pub confirmation: Confirmation,
    pub needs_admin: bool,
    pub needs_reboot: bool,
    pub needs_logoff: bool,
    pub reversible: bool,
    pub source_url: &'static str,    // URL oficial (obrigatória)
    pub action: PolicyAction,
}

pub fn catalog() -> Vec<Policy>;
pub fn find<'a>(cat: &'a [Policy], id: &str) -> Option<&'a Policy>;
pub fn detect(p: &Policy) -> PolicyState;   // NaoConfigurado | Configurado | Desligado | Erro(String)
pub fn apply(p: &Policy, token: Option<&str>) -> Result<String, String>; // devolve id do recibo
pub fn revert(receipt_id: &str) -> Result<String, String>;
pub fn audit() -> Vec<AuditItem>;            // H1..H12
```

**Regras de `detect` para políticas:**
- Ler **a chave de política** (`...\Policies\...`) e comparar com o valor pedido. Se a chave não existir → `Não configurado`.
- Se existir com valor diferente → `Configurado (valor atual: X)`.
- Nunca ler a interface de Configurações do Windows (o valor da Settings pode divergir da política).

**Novas ações de recibo em `safety.rs`** (mantendo `Receipt` compatível — campos novos com `#[serde(default)]`):

| `action` no recibo | Campos | Reversão |
|---|---|---|
| `"reg_set"` / `"reg_delete"` (já existem) | `key`, `name`, `prev_value`, `prev_missing` | restaura valor ou apaga o que não existia |
| `"service_startup"` (novo, generaliza o `service_restore` atual) | `name`, `prev_start`, `prev_delayed`, `was_running` | `Set-Service -StartupType prev` + reinicia se estava rodando |
| `"scheduled_task_state"` (novo) | `path`, `name`, `prev_state` (`Enabled`/`Disabled`) | `Enable-ScheduledTask` |
| `"appx_removed"` (novo) | `package`, `all_users` | **irreversível** → `journal_mark_irreversible_in` |
| `"feature_state"` (novo) | `name`, `prev_state` | `Enable-WindowsOptionalFeature` |

### 4.3 Comandos Tauri (`src-tauri/src/commands.rs`)

```rust
#[tauri::command] pub async fn privacy_snapshot() -> CmdResult<PrivacySnapshot>;
#[tauri::command] pub async fn privacy_apply(id: String, confirm_token: Option<String>) -> CmdResult<ActionResult>;
#[tauri::command] pub async fn privacy_revert(id: String) -> CmdResult<ActionResult>;
#[tauri::command] pub async fn privacy_audit() -> CmdResult<Vec<PrivacyAuditItem>>;
```

**`privacy_apply` DEVE validar o token no Rust** (não confiar no frontend):

```rust
let policy = privacy::find(&catalog, &id).ok_or("Política desconhecida")?;
match policy.confirmation {
    Confirmation::Nenhuma => {}
    Confirmation::Confirmar => require_token(confirm_token, "CONFIRMAR")?,
    Confirmation::Apagar   => require_token(confirm_token, "APAGAR")?,
}
if policy.needs_admin && !proc::is_admin() { return Err("requer administrador".into()); }
let receipt = privacy::apply(policy, confirm_token)?;
```

> Isso **reforça** a invariante de `03-seguranca-regras.md` (o `booster_apply` atual confia na UI: `BoosterScreen.tsx:323` só aplica a exigir `CONFIRMAR` quando `risk === 'alto'`; para o catálogo novo, o requisito vem do item).
> **Comandos pesados** (`privacy_snapshot` com ~60 detecções) rodam em `spawn_blocking` via o helper `blocking(...)` já existente.

### 4.4 DTOs (`src-tauri/src/dto.rs`) — `camelCase`, sem segredos

```rust
pub struct PrivacyPolicyInfo {
    pub id: String,
    pub category: String,
    pub title: String,
    pub short: String,
    pub purpose: String,
    pub loses: String,
    pub risk: String,              // "baixo" | "medio" | "alto"
    pub effect: String,            // "privacidade" | "performance" | "endurecimento" | "visual" | "compatibilidade"
    pub requires_admin: bool,
    pub applied: bool,
    pub state: String,             // "Aplicado" | "Não configurado" | "Outro valor" | "Erro: ..."
    pub confirmation: String,      // "nenhuma" | "confirmar" | "apagar"
    pub needs_reboot: bool,
    pub needs_logoff: bool,
    pub reversible: bool,
    pub source_url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub receipt: Option<String>,
}

pub struct PrivacyCategoryInfo { pub id: String, pub label: String, pub policies: Vec<PrivacyPolicyInfo> }

pub struct PrivacyAuditItem { pub id: String, pub label: String, pub detail: String, pub status: Tone }

pub struct PrivacySnapshot {
    pub categories: Vec<PrivacyCategoryInfo>,
    pub audit: Vec<PrivacyAuditItem>,
    pub edition: String,           // ex.: "Windows 11 Pro"
    pub edition_notes: Vec<String>,// ex.: "AllowTelemetry=0 só é efetivo em Enterprise/Education"
    pub admin: bool,
}
```

### 4.5 Mapping (`src-tauri/src/mapping.rs`)

```rust
pub fn privacy_policies(receipts: &[safety::Receipt]) -> Vec<PrivacyPolicyInfo>;
pub fn privacy_categories(items: Vec<PrivacyPolicyInfo>) -> Vec<PrivacyCategoryInfo>;
pub fn privacy_audit(raw: Vec<AuditItem>) -> Vec<PrivacyAuditItem>;
```
Reaproveitar o padrão de `tweak_infos` (`mapping.rs:423`): `state` vem de `privacy::detect`, `receipt` vem de `safety::list_receipts()` filtrando `tweak_id == id && status == "aplicado"`.

### 4.6 `ipc.ts` (React)

```ts
export type PrivacyPolicy = {
  id: string; category: string; title: string; short: string;
  purpose: string; loses: string; risk: string; effect: string;
  requiresAdmin: boolean; applied: boolean; state: string;
  confirmation: 'nenhuma' | 'confirmar' | 'apagar';
  needsReboot: boolean; needsLogoff: boolean; reversible: boolean;
  sourceUrl: string; receipt?: string;
};
export type PrivacyCategory = { id: string; label: string; policies: PrivacyPolicy[] };
export type PrivacyAuditItem = { id: string; label: string; detail: string; status: Tone };
export type PrivacySnapshot = {
  categories: PrivacyCategory[]; audit: PrivacyAuditItem[];
  edition: string; editionNotes: string[]; admin: boolean;
};

// no objeto `ipc`:
privacy: () => call<PrivacySnapshot>('privacy_snapshot'),
privacyApply: (id: string, confirmToken?: string) => call<ActionResult>('privacy_apply', { id, confirmToken }),
privacyRevert: (id: string) => call<ActionResult>('privacy_revert', { id }),
privacyAudit: () => call<PrivacyAuditItem[]>('privacy_audit'),
```
Adicionar o bloco `demoCall` correspondente (o arquivo já tem `demoBooster`, `demoWindows`, `demoGames` …) para a prévia sem Tauri.

### 4.7 Tela React

`apps/desktop/web/src/features/privacy/PrivacyScreen.tsx`:

1. **Cabeçalho**: `PageHeader` "Privacidade & Políticas" + botão "Atualizar".
2. **Cartão "Conformidade do PC"** (topo): grade com os itens de `audit` (H1-H12) usando `StatusPill`/`Badge` (`tone` de `Tone`); cada item abre um `InfoPopover` com o detalhe. Somente leitura — **nenhum botão de "aplicar" aqui**.
3. **Busca + filtros**: `SearchField` (título/descrição/alvo) e `SegmentedControl` por **categoria** e por **efeito** (`↑Privacidade`, `↑Desempenho`, `🔒Endurecimento`).
4. **Cards por categoria** (mesmo padrão de `BoosterScreen.tsx`): `Card` + `CardHeader` (com contagem de aplicados) + `Switch` por item.
5. **Badges**: `risco {risco}`, `admin`, `recibo {id}`, `efetivo após reinício`, `irreversível`.
6. **Confirmação**: `ConfirmDialog` com `confirmation={policy.confirmation === 'apagar' ? 'APAGAR' : policy.confirmation === 'confirmar' ? 'CONFIRMAR' : undefined}`; o texto lista **"o que você perde"**, a **fonte** (link oficial) e o **efeito** (privacidade/performance/endurecimento). O token digitado é enviado a `ipc.privacyApply(id, token)`.
7. **Item sem recibo**: botão de reverter **desabilitado** com o texto "Sem recibo — não é possível reverter" (mesma regra do Booster).
8. **`needs_admin` sem elevação**: `Switch` desabilitado + tooltip "Eleve o app para aplicar" (mesma regra do Booster).
9. **Item irreversível (Appx)**: o diálogo deve dizer explicitamente "Remoção de app do Windows: reinstalável pela Microsoft Store; o app não desfaz".

### 4.8 Navegação (`AppShell.tsx` / `App.tsx`)

- `TabId`: adicionar `'privacidade'`.
- `NAV_ITEMS`: `{ id: 'privacidade', label: 'Privacidade', icon: <ShieldHalf />, hint: 'Políticas de privacidade, telemetria e conformidade' }` — **verificar no `docs/design-system/icon-map.md`** qual ícone lucide-react está mapeado (evitar inventar).
- `App.tsx`: `TABS` com `'privacidade'` e render `{tab === 'privacidade' && <PrivacyScreen admin={admin} />}`.
- **Atalhos**: `AppShell.tsx:109` usa `/^[1-7]$/` → passar para `/^[1-8]$/` e `NAV_ITEMS[Number(event.key) - 1]` continua correto. **Atenção:** é um bug silencioso se não for ajustado.
- `docs/design-preview/index.html` precisa ser atualizado (regra do `AGENTS.md`).

### 4.9 Paridade egui (opcional, mas recomendada para a v1.4)

`src/ui/privacy_view.rs` + item no menu de `src/ui/mod.rs` (7 → 8 abas), reaproveitando `core::privacy`. Sem lógica nova no egui (a regra é "lógica pura testável em `core`, UI fina").

### 4.10 Fluxo de confirmação / recibo / reversão (resumo)

```
Usuário alterna o switch
   └─► UI: item sem admin?  → switch desabilitado + tooltip
   └─► UI: confirmation != "nenhuma"? → ConfirmDialog com token (CONFIRMAR/APAGAR)
          └─► ipc.privacyApply(id, token)
                 └─► Rust: valida token (CONFIRMAR/APAGAR) e admin   ← invariante no backend
                        └─► safety::journal_begin_in(receipt)
                               └─► aplica (reg/serviço/tarefa/appx) e journal_record_in(...)
                                      └─► journal_finish_in("aplicado") ou journal_mark_irreversible_in (Appx)
                                                 └─► devolve { ok, title, description } (com o id do recibo)
   └─► Reversão: ipc.privacyRevert(id) → procura recibo "aplicado" → safety::revert_in → restaura estado
          └─► Sem recibo → erro "Sem recibo ativo: este ajuste não pode ser revertido automaticamente."
```

### 4.11 Testes necessários

**Core (`src/core/privacy.rs`)**
- `catalog_sem_ids_duplicados`: ids únicos, todo item com `title/desc/purpose/loses/source_url` não vazios, `source_url` começando com `https://`.
- `todo_item_de_risco_alto_exige_confirmacao`: `risk == "alto"` ⇒ `confirmation != Nenhuma` (invariante).
- `efeito_endurecimento_nao_pode_reduzir_seguranca`: nenhum item com `effect == Endurecimento` desliga Defender/firewall/UAC/SmartScreen (busca por `key`/`name` proibidos: `DisableAntiSpyware`, `EnableSmartScreen=0`, `EnableLUA=0`, `EnableFirewall=0`).
- `acoes_tem_reversibilidade_coerente`: `reversible == false` ⇒ ação é Appx (irreversível).
- `detect_de_politica_le_o_caminho_de_politica`: garante que a detecção não usa o caminho "de usuário" quando existe política.
- `apply_e_revert_em_hive_de_teste`: mesmo padrão do teste existente (`booster.rs:1305`): `HKCU\Software\PCSentinelTest\B{pid}` isolado, **nunca** o registro real.
- `recibo_de_servico_guarda_tipo_anterior`: simula JSON do recibo e confere que `prev_start`/`was_running` são preservados.
- `recibo_de_tarefa_agendada_guarda_estado_anterior`.
- **Regra dura (AGENTS.md):** nenhum teste escreve em `HKLM`, em serviços reais, em tarefas reais ou em pacotes Appx reais — apenas leitura e o hive de teste.

**Tauri (`src-tauri/src/tests.rs`)**
- `mapping_privacy_policies`: `detect` → `state`, recibo → `receipt`, `confirmation` mapeado corretamente.
- `privacy_snapshot_serializa_camelCase`: chaves em `camelCase` idênticas ao `ipc.ts`.
- `command_rejeita_token_invalido`: `privacy_apply` com `confirm_token = "x"` para item de risco alto ⇒ erro (**sem tocar o registro real** — o teste deve falhar **antes** da aplicação).

**React (`apps/desktop/web/src/features/privacy/PrivacyScreen.test.tsx`)**
- Item de risco alto abre `ConfirmDialog` **com** token.
- Item sem admin tem o switch desabilitado.
- Item aplicado **sem** recibo: botão de reverter desabilitado + aviso.
- Item irreversível (Appx): o diálogo avisa "reinstalável pela Store".

**Gate:** `cargo fmt --all -- --check`, `cargo check --all-targets`, `cargo clippy --all-targets`, `cargo test --lib`, `npm run build` (React), `npm test` (Vitest).

---

## 5. Roadmap em lotes

### 5.1 Lote 1 — top 12 mais seguros e valiosos (implementar já)

Todos são **registro + serviço**, sem tarefa agendada, sem Appx, reversíveis por recibo.

| # | id | Por que agora |
|---|---|---|
| 1 | `tailored_experiences_off` (A3) | Alto impacto de privacidade, HKCU, zero admin, reversível |
| 2 | `consumer_features_off` (A5) | Mata promoções de apps da Microsoft; política canônica; simples |
| 3 | `soft_landing_off` (A6) | Some com as dicas/"Windows tips" |
| 4 | `activity_feed_off` (A9) | Duas políticas canônicas (MS Learn), impede publicação/upload de atividades |
| 5 | `clipboard_sync_off` (A10) | Política canônica; fecha o vazamento entre dispositivos |
| 6 | `advertising_id_policy` (A11) | Fecha o ID de publicidade **para a máquina**, não só para o usuário |
| 7 | `delivery_opt_p2p_off` (B1) | Impede o PC de servir seus updates para outros (privacidade + banda) |
| 8 | `widgets_off` (C1) | `TaskbarDa=0`; remove o board de notícias na barra de tarefas |
| 9 | `start_bing_off` + `start_dynamic_off` (C2/C3) | Sem busca do Bing no Início; reversible |
| 10 | `suggestions_off` (C5) | Sem apps sugeridos e sem conteúdo empurrado |
| 11 | `sync_notifications_off` (C7) | Remove o pop-up de "provedor de sincronização" |
| 12 | `bg_apps_off` (B7) | Apps Store param de roda em segundo plano (ganho de CPU/RAM) |

**Acompanha o Lote 1:** os **12 itens de auditoria** (H1-H12) — são somente leitura e transformam a tela em um painel de conformidade que já entrega valor sem escrever nada.

### 5.2 Lote 2 — lógica nova (tarefas agendadas, Appx, políticas de IA)

| # | Item | Dependência |
|---|---|---|
| 13 | Ação `ScheduledTask` + tarefas de telemetria (E5-E11) | Novo `PolicyAction::ScheduledTask` + recibo `scheduled_task_state` |
| 14 | Appx extras (BingNews, DevHome, PowerAutomateDesktop, OfficeHub, StartExperiencesApp, Clipchamp) | Reaproveitar `booster::UwpIndex`; **irreversível** — recibo marcado |
| 15 | `recall_disable` / `copilot_off` (A24/A26) | Políticas `WindowsAI`/`WindowsCopilot` (Microsoft Learn) |
| 16 | `wer_off_policy` + `pchealth_doreport_off` (A17/A18) | Política de máquina do WER |
| 17 | `location_off` (A12) + serviço `lfsvc` (E12) | Política + serviço; avisar que apps de mapas param de funcionar |
| 18 | `smb1_off` (G1) e `autorun_usb_off` (G2) | Endurecimento; `CONFIRMAR`; testar quebra de rede local |
| 19 | `office_macros_block` (G3) | Endurecimento; `CONFIRMAR`; avisar sobre macros legítimas |
| 20 | `gamedvr_policy` (D4) + `hags_on` (D7) | Finalizar a linha de jogos |
| 21 | `wu_defer_*` (B4/B5) + `ExcludeWUDriversInQualityUpdate` (B3) | ⚠️ reduz segurança; exigir `CONFIRMAR` e aviso explícito |

### 5.3 Lote 3 — opcional/experimental

- Otimização de tela cheia legada (D6) — depende do jogo; não é "um clique universal".
- `DeliveryOptimization` modo `99` (B2) — decidir depois de confirmar a semântica.
- `Feature` (DISM optional features: SMB1, `Microsoft-Hyper-V-All` removido) — exige recibo próprio.
- `AppPrivacy` por app (`LetAppsAccessLocation` etc.) — 20+ políticas; melhor como **relatório** do que como ajuste.

### 5.4 Evitar / não fazer (e por quê)

| Não fazer | Por quê |
|---|---|
| Desligar Defender, Defender Antivirus, firewall, UAC, SmartScreen, Secure Boot, BitLocker | **Enfraquece segurança** — proibido pelas invariantes. `privacy.sexy` e `WinUtil` oferecem esses scripts; **não portar**. |
| `DisableAntiSpyware`, `DisableRealtimeMonitoring`, `DisableIOAVProtection`, `DisableScriptScanning` | Reduzem a proteção. |
| Remover/alterar `Microsoft.SecurityHealthUI`, `MicrosoftWindows.Client.CBS`, `MicrosoftWindows.Client.Core`, `Microsoft.Windows.ShellExperienceHost`, `Microsoft.CloudExperienceHost` | Quebram o shell, o login e o OOBE. |
| Remover frameworks (`Microsoft.VCLibs.*`, `Microsoft.UI.Xaml.*`, `Microsoft.NET.*`, `Microsoft.WindowsAppRuntime.*`) | Quebra apps dependentes. |
| Remover `Microsoft.DesktopAppInstaller` (winget) e `Microsoft.Store` | Perde o gerenciador de pacotes do próprio app. |
| Remover `Microsoft.XboxIdentityProvider` / `Microsoft.Xbox.TCUI` / `Microsoft.GamingApp` / `Microsoft.XboxGamingOverlay` | Quebra autenticação Xbox e Game Pass (avisos do próprio WinUtil). |
| `DisableAllActiveX`/`VBAWarnings=4` sem `CONFIRMAR` | Quebra macros legítimas (falsos positivos). |
| `SystemResponsiveness=0`, `NetworkThrottlingIndex=0xffffffff`, `SchedulingCategory` | "Gamer tweak" clássico: degrada o gerenciamento de energia e a responsividade do SO. **Risco alto**, ganho não comprovado. |
| Desligar todas as notificações (B9/B10) | Esconde avisos de segurança e de atualização; UX ruim. |
| Desligar `WSearch` por padrão | A busca do Explorer/Início fica lenta; só oferecer sob demanda, com aviso (o texto atual do `tweak_help` já está correto). |
| `Dism /Online /Cleanup-Image /StartComponentCleanup /ResetBase` (WinUtil) | `ResetBase` **impede desinstalar atualizações** — irreversível na prática. Usar apenas `/StartComponentCleanup` (já implementado em `windows_tools`). |
| Remover/desinstalar Edge, OneDrive ou BitLocker (WinUtil) | Quebra o navegador padrão, a sincronização do usuário e a proteção do disco. **Nunca**. |
| Desligar IPv6 (WinUtil) | Quebra redes modernas, VPN e alguns jogos. |
| `DisableAutomaticRestartSignOn`/`Winlogon\UserARSO\OptOut` | Efeito colateral do estado do usuário; risco de tela de login travada. |
| Prometer "telemetria zero" com `AllowTelemetry=0` | Em **Home/Pro** o valor 0 (Security) só é efetivo em **Enterprise/Education/Server**; no melhor caso fica "Basic" (1). A UI deve dizer isso explicitamente. |
| Escrever `AllowTelemetry` em `HKLM\...\CurrentVersion\Policies\DataCollection` (caminho **não**-política) | É o caminho que a Sophia usa, mas o canônico/documentado é `...\SOFTWARE\Policies\Microsoft\Windows\DataCollection`. Escolher **um** e documentar; não escrever nos dois. |
| Escrever valores em `HKLM\SYSTEM\CurrentControlSet\ControlSet001\...` (WinUtil) | `ControlSet001` pode divergir do control set ativo. Usar `CurrentControlSet`. |
| Aplicar/deixar o app aplicar tweaks em outro usuário/HKU\.Default | Risco de corromper perfis. Escopo por usuário = HKCU do usuário atual. |

---

## 6. Riscos, pegadinhas e armadilhas

### 6.1 HKCU × HKLM (escopo)

- `...\Policies\...` **vence** o ajuste por usuário e o Windows **reconcilia** o valor para todos os logins. A UI de Configurações pode continuar mostrando "ligado" — **ler a política**, nunca a UI.
- Um item HKCU (ex.: `TailoredExperiencesWithDiagnosticDataEnabled`) só afeta o usuário atual; a variante de máquina (A4) afeta todos.
- Item de política em `HKCU\Software\Policies\...` (Sophia usa `DisableTailoredExperiencesWithDiagnosticData` sob HKCU) é **mais fraco** que o equivalente em `HKLM\SOFTWARE\Policies\...` — escolher o caminho de máquina e explicar.

### 6.2 WOW64 / visão de registro

- `safety::reg_set` (`safety.rs:417`) usa `create_subkey` **sem** `KEY_WOW64_64KEY`. Em um binário **x64** isso grava na visão de 64 bits (correto para `HKLM\SOFTWARE\Policies`). **Se um build 32-bit for distribuído, as políticas cairiam em `WOW6432Node` e seriam ignoradas.**
- **Mitigação:** garantir release só x64 (`--target x86_64-pc-windows-msvc`/gnu) **ou** abrir com `KEY_WOW64_64KEY` explicitamente nas políticas de máquina. Recomendo: adicionar `winreg::enums::KEY_WOW64_64KEY` no `create_subkey` das políticas HKLM e um teste que verifique "a chave de política existe na visão de 64 bits".
- `HKLM\SOFTWARE\WOW6432Node\...` é a visão de 32 bits — não usar.

### 6.3 `CurrentControlSet` × `ControlSet001`

- `CurrentControlSet` é o alias do control set **ativo**; `ControlSet001` é um control set específico e pode divergir após troca de hardware. **Sempre `CurrentControlSet`.**

### 6.4 Quando o ajuste "pega"

| Ajuste | Efeito após |
|---|---|
| Valores de `Explorer\Advanced`, `ContentDeliveryManager`, `Search*` | reinício do Explorer ou **logoff** |
| Políticas HKCU (`...\Policies\...` em HKCU) | **logoff** |
| Políticas HKLM de experiência (CloudContent, System) | reinício do Explorer ou logoff; em alguns casos `gpupdate /force` |
| `AllowTelemetry`, WU defer, HAGS, feature do DISM | **reinício** |
| `DODownloadMode` | imediato (aplicado pelo serviço DO na próxima execução) |
| `hwSchMode` | **reinício** |

> O app já tem `needs_reboot` no modelo; **falta `needs_logoff`** — recomenda-se adicionar (ver §3.3).

### 6.5 Windows Home × Pro × Enterprise

- `AllowTelemetry=0` (Security) só é **efetivo** em Enterprise/Education/Server; em Home/Pro o melhor resultado é "Basic" (1). `gpedit.msc` **não existe** no Home → o app não pode depender dele (e não deve: escreve direto no registro, que funciona em todas as edições).
- Políticas de "experiência do Windows" (CloudContent) existem em todas as edições.
- **MDM/Entra reimpõem** políticas: se o PC for gerenciado, o Windows pode restaurar `AllowTelemetry`/DiagTrack. O app deve dizer "a política pode ser reativada pelo gerenciamento do dispositivo" e reler o estado.

### 6.6 Valores que o Windows reverte sozinho

- `HKCU\...\AdvertisingInfo\Enabled` → recriado/resetado ao entrar com conta Microsoft.
- `TailoredExperiencesWithDiagnosticDataEnabled` → pode ser reativado após atualização de recurso.
- `ContentDeliveryManager\SubscribedContent-*` → reescritos por atualizações do Windows (e o **significado dos IDs numéricos muda entre versões**).
- `DiagTrack` → pode ser reativado por atualização do Windows ou MDM.
- Tarefas agendadas → **Windows Update recria** as tarefas que desabilitar (Appraiser, ProgramDataUpdater). O app deve reler o estado e dizer "tarefa desabilitada agora; pode voltar".
- `Start_TrackProgs` / `ShowRecent` → podem ser reativados por apps.

### 6.7 Riscos de segurança dos "ganhos"

- `SubmitSamplesConsent=2` e `EnableCloudProtection 0` **enfraquecem** a detecção (o Defender local continua). Classificar como `↓Seg*` — fora do Lote 1.
- `AllowTelemetry` menor pode **desabilitar recursos** de diagnóstico usados emoubleshooting e, em versões antigas, correlacionar dados de segurança — por isso é "privacidade", não "risco zero".
- Desligar `WerSvc`/WER policy **não** enfraquece o Defender, mas atrapalha diagnóstico de falhas do sistema e alguns recursos de integridade.
- `VBAWarnings=4` é endurecimento real, mas quebra macros legítimas (assinadas) → avisar.

### 6.8 Reversão e recibos

- Gravar **sempre** o valor anterior (inclusive "não existia") antes de alterar; a reversão de um valor que não existia deve **apagar** o valor, não restaurá-lo.
- `safety::reg_set` **cria** a chave se ela não existir → ao reverter, remover a chave **vazia** que sobrou (ou registrar que ela foi criada, para não apagar uma chave preexistente do usuário).
- Appx: recibo marcado como **irreversível** (`journal_mark_irreversible_in`) — a UI deve dizer "reinstalável pela Store; o app não desfaz" (mesmo texto do `tweak_help` de `uwp_weather`).
- Serviço: gravar `prev_start`, `prev_delayed` e `was_running`; na reversão, **reiniciar** o serviço se ele estava rodando (o `booster.rs:1028` já faz isso — replicar).
- Tarefa agendada: gravar o estado (`Enabled`/`Disabled`); na reversão, `Enable-ScheduledTask`.

### 6.9 Outras armadilhas

- **`Get-AppxPackage` sem `-AllUsers`** → só o usuário atual. Remoção "para todos" exige admin e `Remove-AppxPackage -AllUsers`; pacotes *provisionados* exigem `Remove-AppxProvisionedPackage` (irreversível sem ISO) → exigir `APAGAR`.
- **Appx em uso** → `Remove-AppxPackage` falha; fechar o app ou reportar.
- **`Set-Service -StartupType`** em serviço inexistente → erro; sempre detectar antes (o `booster::service_info` já trata).
- **PowerShell 7 vs 5.1**: `proc::ps_exe`/`winps_exe` já resolvem; cmdlets como `Get-ScheduledTask` e `Get-AppxPackage` existem nos dois, mas `Set-MpPreference` exige o módulo `Defender` do Windows PowerShell 5.1 → usar `winps_exe()`.
- **`Get-MpPreference` pode falhar** sem admin → a auditoria H1 deve tolerar "sem informação" (nunca "OK" falso — a regra de `protection.rs`).

---

## 7. Links das fontes consultadas

**Microsoft Learn (políticas oficiais)**
- Policy CSP — Privacy: https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-privacy
- Policy CSP — SmartScreen: https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-smartscreen
- Policy CSP — WindowsAI (Recall/Copilot/Paint): https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-windowsai
- Policy CSP — System (DataCollection, LocationAndSensors, OneDrive, FileHistory): https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-system
- Policy CSP — DeliveryOptimization: https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-deliveryoptimization
- Windows Update settings (defer, WSUS, drivers): https://learn.microsoft.com/en-us/windows/deployment/update/waas-wu-settings
- Delivery Optimization (conceitos): https://learn.microsoft.com/en-us/windows/deployment/do/waas-delivery-optimization
- Autoruns (Sysinternals): https://learn.microsoft.com/en-us/sysinternals/downloads/autoruns

**Ferramentas de referência**
- Sophia Script for Windows (módulo `Sophia.psm1`): https://github.com/farag2/Sophia-Script-for-Windows — `src/Sophia_Script_for_Windows_11/Module/Sophia.psm1`
- Chris Titus WinUtil (`config/tweaks.json`, `config/appx.json`, `config/feature.json`): https://github.com/ChrisTitusTech/winutil
- Windows Privacy Dashboard (WPD): https://wpd.app/
- privacy.sexy (`src/application/collections/windows.yaml`, 131 categorias): https://github.com/undergroundwires/privacy.sexy
- O&O ShutUp10++: https://www.oo-software.com/en/shutup10
- Microsoft PC Manager: https://pcmanager.microsoft.com/

**Itens marcados "verificar na fonte oficial"** (URLs de MS Learn mudaram durante a pesquisa e precisam de confirmação antes de codificar): HAGS (`enable-hags`), SMB1 (`smb1-on-windows-server`), macros do Office (`set-macro-security-level`), Windows Update defer (chave exata por build), `DODownloadMode` (semântica de `0` × `99`), `SubscribedContent-*` (semântica por versão), `VBAWarnings`, `GameDVR` ADMX, `NetworkThrottlingIndex`/`SystemResponsiveness`, `DisableInventory`, `DisableThumbnails`.

---

## 8. Próximo passo sugerido (para o agente principal)

1. Decidir: **migrar** os 5 itens de UWP do Booster para o novo catálogo ou mantê-los lá (evitar dois lugares para o mesmo Appx).
2. Implementar `src/core/privacy.rs` com as duas ações novas (`ScheduledTask`, `Appx` com `all_users`) e o `PolicyEffect`/`Confirmation` — **sem** mexer em `dto.rs`, `mapping.rs`, `commands.rs`, `lib.rs` ou `ipc.ts` enquanto houver edição concorrente.
3. Extrair `apply_action`/`detect_action` genéricos de `booster.rs` para `safety.rs`/core compartilhado.
4. Lote 1 (12 políticas de registro) + auditoria (12 itens) + DTOs/comandos/tela React.
5. Atualizar `docs/agents-wiki/01-arquitetura-codigo.md`, `03-seguranca-regras.md` e `docs/design-preview/index.html` conforme o `AGENTS.md`.

**Status:** pesquisa concluída — relatório aprovado para revisão (revisado contra o código de `src/core/booster.rs`, `src/core/safety.rs`, `src-tauri/src/{dto,mapping,commands}.rs` e `apps/desktop/web/src/{lib/ipc.ts,features/booster/BoosterScreen.tsx}`).
