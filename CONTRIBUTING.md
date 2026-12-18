# Contribuindo com o PC Sentinel

Obrigado por querer ajudar. O PC Sentinel é um app desktop em Rust que mexe em partes
sensíveis do Windows (registro, serviços, Defender, rede). Por isso o processo aqui é
**pequeno, explícito e revisável**: menos mudança, mais evidência.

Este documento descreve como contribuir de forma que o PR seja aceito com poucas idas e
voltas.

---

## Antes de começar

1. **Leia o [README](README.md)** e o [SECURITY.md](SECURITY.md).
2. **Abra uma issue** antes de mexer em algo grande. Uma issue curta evita um PR de
   2.000 linhas que ninguém pediu.
3. Verifique se a ideia já foi discutida em
   [Discussions](https://github.com/slydtaz/pc-sentinel/discussions).

### Escopo do projeto (leia antes de investir tempo)

O PC Sentinel é um **cockpit local de administração do Windows**. Estas coisas **não**
entram no escopo e o PR será fechado sem revisão:

- Recursos que dependem de serviço pago, assinatura premium ou licença proprietária.
- Qualquer coisa que **burlar DRM**, ativar jogos, remover proteções ou crackear software.
- Código que se pareça com malware, ou que execute payload remoto, keylogger, ou exfiltração.
- Download e instalação automática de TronScript, Hydra ou qualquer outro software de
  terceiros. O app detecta e controla o que já está instalado — ele não instala.
- Envio de dados do usuário para servidores sem consentimento explícito.
- Painel "tudo-em-um" que tenta refazer o Windows do zero.

Fora do escopo, mas aceito com gosto: correções, refatoração com motivo claro, testes,
tradução, documentação, acessibilidade e confiabilidade.

---

## Como abrir uma issue

Use os modelos em `.github/ISSUE_TEMPLATE/`:

- **`bug_report.yml`** — para defeitos. Inclua versão do Windows (com build), versão do app,
  passos para reproduzir, resultado esperado vs. obtido e trecho de log **sem segredos**.
- **`feature_request.yml`** — para ideias. Descreva o *problema* primeiro, depois a proposta.

Issue sem passos de reprodução ou sem informação de ambiente é fechada com um pedido de
detalhes. Uma issue não é dívida: é documentação de um defeito que ninguém mais vai
reproduzir igual a você.

Se o achado tiver impacto de segurança, **não** abra issue pública — siga o
[SECURITY.md](SECURITY.md).

---

## Fluxo de pull request

1. **Fork** e crie um branch descritivo a partir de `main`:
   `git checkout -b feat/relatorio-de-atualizacoes`.
2. **Trabalhe pequeno.** Um PR = uma mudança. Misturar refatoração grande com feature
   grande é a forma mais rápida de o PR ficar parado.
3. **Rode a verificação local** antes de pushing:

   ```powershell
   cargo fmt --all
   cargo clippy --all-targets
   cargo test --lib
   cargo build --release
   ```

4. **Descreva o diff.** O que muda, o que **não** muda, o risco e os arquivos tocados.
   Preencha o checklist do [template de PR](.github/PULL_REQUEST_TEMPLATE.md).
5. **Abra o PR** contra `main` e aguarde a CI (`.github/workflows/ci.yml`).
6. **Peça revisão.** O maintainer revisa, comenta e mergeia. PRs com conflito de merge são
   prioridade de quem já revisou antes.

### Revisão

- O maintainer responde em alguns dias. Sem resposta em 7 dias, pode cobrar em
  [Discussions](https://github.com/slydtaz/pc-sentinel/discussions).
- Pedido de mudança é comum e não é rejeição. Resolva, responda ponto a ponto e marque como
  resolvido.
- PR sem descrição clara, sem testes ou com segredos expostos **não é revisado** até ser
  corrigido.

---

## Padrões de código

### Rust

- **Edition 2021**, MSRV declarado em `Cargo.toml` (`rust-version`). Não use recursos mais
  novos que o MSRV sem atualizar o campo e o README.
- **Formatação:** `rustfmt` decide. Rode `cargo fmt --all` antes de commitar; a CI checa com
  `cargo fmt --all -- --check`.
- **Lint:** `cargo clippy --all-targets` sem avisos novos. A CI roda o mesmo comando.
- **Nomes e comentários em pt-BR**, como o resto do projeto. Comentários explicam *por quê*,
  não *o que* a linha faz.
- Erros: `Result<T, String>` é o padrão do projeto — a mensagem é em pt-BR e deve ser
  acionável ("pasta nao encontrada: {caminho}"), não genérica.
- Funções que alteram o sistema **precisam** de confirmação na camada de UI e, quando
  mexem em registro/serviços/arquivos, **precisam** registrar a ação no recibo
  (`core::safety`) para permitir reversão.
- Nada de `unwrap()`/`expect()` em caminho de produção que possa rodar fora de teste sem
  tratamento; `expect` é aceitável em teste.
- Nada de `unsafe` novo sem comentário explicando o porquê do `unsafe` e a referência à
  API do Windows.

### Segredos e dados sensíveis

- **Nunca** commite chave de API, token, senha ou path absoluto da sua máquina.
- A chave do VirusTotal é guardada com **DPAPI** (`core::config`). Não introduza outro
  mecanismo de segredo sem alinhamento prévio.
- Logs passam por `core::log::redact`. Se você adicionar um log novo que possa conter
  caminho, hash ou credencial, garanta que ele passa pela redação.
- Testes **não** podem tocar no registro real: use `HKCU\Software\PCSentinelTest`.

### Commits

Mensagens em [Conventional Commits](https://www.conventionalcommits.org/pt-br/):

```
<tipo>(<escopo>): <descrição curta no imperativo>

<corpo: por que, não o que>
```

Tipos usados: `feat`, `fix`, `docs`, `refactor`, `perf`, `test`, `build`, `ci`, `chore`,
`revert`.

Exemplos:

```
feat(booster): adiciona tweak de caminho longo com reversão por recibo
fix(virustotal): não consome cota quando o hash está no cache
docs(readme): documenta a regra de cobertura do veredito
```

Evite "ajustes", "misc", "wip" e mensagens em inglês sem necessidade.

---

## Testes

- Todo PR precisa de teste para o comportamento novo ou corrigido.
- Os testes são **inline**, no próprio módulo (`#[cfg(test)] mod tests`), e rodam com:

  ```powershell
  cargo test --lib
  ```

- Testes devem ser **determinísticos e offline**: sem internet (use um servidor local na
  porta de loopback quando precisar de HTTP), sem máquina virtual do autor, sem caminho
  absoluto da sua máquina, sem depender do estado real da máquina.
- Regras: asserção sobre comportamento observável, nomes de teste descritivos em pt-BR
  (`fn reg_set_and_revert_removes_value()`), e `unwrap()` é aceitável em teste.
- Se o teste exigir ambiente Windows específico (registro, Defender, PowerShell), documente
  isso no corpo do teste.

---

## Documentação

- Mudança de comportamento → atualize o [README](README.md) na mesma PR.
- Texto da interface → pt-BR.
- Screenshots: não versione imagens pesadas no repositório; prefira descrição textual.

---

## Reporte problemas de segurança

Não abra issue pública para vulnerabilidade. Siga o [SECURITY.md](SECURITY.md) e use o
canal privado de *Security Advisories* do GitHub.

---

## Código de conduta

Ao participar, você concorda com o [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

---

## Licença

Ao contribuir, você concorda que sua contribuição seja licenciada sob a [MIT](LICENSE).
