# Segurança

O PC Sentinel mexe em registro, serviços, Defender e rede do Windows. Relatar problemas de
segurança com responsabilidade é bem-vindo e valorizado.

## Versões suportadas

| Versão | Recebe correções de segurança |
|---|---|
| 1.x | Sim |
| < 1.0 | Não |

O projeto está em **1.x**. Correções são publicadas na branch `main` e nos releases do
repositório.

## Como reportar uma vulnerabilidade

**Não abra issue pública para uma vulnerabilidade.**

Use o canal privado do GitHub:

> <https://github.com/slydtaz/pc-sentinel/security/advisories/new>

Preencha o formulário com:

- **Título** curto e objetivo.
- **Descrição**: o que acontece, em que condições e qual o impacto na máquina do usuário.
- **Passos para reproduzir** (idealmente em uma VM do Windows 10/11 x64).
- **Versão do PC Sentinel** e **build do Windows** (`winver`).
- **Impacto**: o que um usuário precisaria fazer para ser afetado (ex.: abrir um `.lnk` de uma
  pasta de jogos, instalar um tweak, configurar upload no VirusTotal).
- Qualquer log ou saída de terminal **já sem segredos**.

Se o GitHub Private Vulnerability Reporting não estiver habilitado no repositório, o relato
pode ser enviado como issue com o título com o prefixo `[privado]`, ou por Discussions, com o pedido
explícito de não ser revelado até a correção estar pronta. Em caso de dúvida, prefira o canal
privado.

### O que esperar

| Etapa | Prazo |
|---|---|
| Reconhecimento do relato | até 7 dias |
| Triagem e classificação | até 14 dias |
| Correção e release | até 90 dias para risco alto/médio; baixo risco é agendado |

Esse é um projeto mantido no tempo disponível. Se o prazo estourar, é legítimo cobrar em
[Discussions](https://github.com/slydtaz/pc-sentinel/discussions).

Agradecemos relatórios de qualidade. Gentileza, crédito e um relatório claro valem mais do
que volume — e jamais exigimos que você explore o problema além do necessário para
demonstrá-lo.

## Escopo

Estão no escopo do relatório de segurança:

- Execução local de comandos não autorizados pelo app (injeção de argumentos em PowerShell,
  passagem de caminho malicioso para `reg.exe`, `sc.exe`, `netsh`, etc.).
- Vazamento de segredo: chave do VirusTotal aparecendo em log, relatório, tela ou arquivo de
  configuração em texto puro.
- Corrupção ou perda do recibo de reversão (`data/backups/<id>/journal.json`) que impeça a
  reversão de um tweak já aplicado.
- Falha na sanitização de caminho que permita gravar ou ler arquivo fora da pasta esperada.
- Upload ao VirusTotal acontecendo sem o opt-in explícito, ou envio de arquivo acima de 32 MB.
- Falha no rate limit / na cota diária do VirusTotal que resulte em consumo além do
  configurado.
- Bypass da confirmação exigida para ação destrutiva (remoção de ameaça, limpeza, otimização,
  reset de Winsock, debloat UWP).
- Vazamento de dados do usuário para terceiros fora do escopo descrito no README.

## O que **não** é vulnerabilidade

- **UAC.** O app pede elevação pelo mecanismo padrão do Windows e não burla o UAC. Ele pedir
  elevação para uma ação que exige administrador não é um bug.
- **Detecção de crack como falso positivo.** O app trata detecção de crack/ativador com até 3
  engines do VirusTotal como **informativa**, por decisão de projeto. Reportar isso como
  "falso positivo perigoso" não gera correção — a menos que exista um caso em que um arquivo
  malicioso real esteja sendo rebaixado a informativo por ser identificado como crack.
- **Ausência de assinatura Authenticode** em um executável. Isso é um achado informativo, não
  uma falha do app.
- **Veredito "Inconclusivo"** quando falta cobertura (sem chave do VirusTotal e sem Defender).
  É o comportamento correto e documentado.
- **Erro de escrita em disco cheio, antivírus de terceiros bloqueando o app ou firewall
  bloqueando a API do VirusTotal.**
- **Ação de terceiros:** scripts do TronScript, comportamento do Hydra, ou software instalado à parte.
- **Encontrar uma ferramenta de administração de Windows que "faz mais".** Isso é
  funcionalidade, não segurança.

## Segurança do próprio app (o que já existe)

- Toda ação destrutiva exige confirmação na interface.
- Tweaks de registro e serviços registram recibo e são reversíveis a partir dele.
- A chave do VirusTotal é cifrada com **DPAPI** (`CryptProtectData`), vinculada ao usuário
  Windows.
- Os logs passam por redação de segredos (chaves, tokens, `x-apikey`, hashes de 64 caracteres).
- Os testes automatizados usam apenas `HKCU\Software\PCSentinelTest` e diretórios temporários.
- O envio de arquivo ao VirusTotal só ocorre com opt-in explícito e é limitado a 32 MB.
- Nenhuma telemetria: nada é enviado sem ação explícita do usuário.

## Versão anterior à correção

Se uma correção só estiver disponível no repositório e você precisar dela antes do release,
clone a `main` e compile por conta própria:

```powershell
git clone https://github.com/slydtaz/pc-sentinel.git
cd pc-sentinel
cargo build --release
```

## Agradecimento

Agradecemos quem reportar de forma Responsible Disclosure. O nome do relator aparece nos
agradecimentos do release, se você quiser.

## Wiki para agentes e regras de segurança

As invariantes de segurança detalhadas (confirmações, recibos, Hydra/LevelDB, DPAPI/VirusTotal, Tron official download, auto-update, rede/privacidade) estão em `docs/agents-wiki/03-seguranca-regras.md`. Agentes devem ler também `AGENTS.md` e `docs/agents-wiki/README.md`.