<!--
Template de pull request do PC Sentinel.
Preencha o máximo possível. Seções que não se aplicam, apague.
-->

## O que muda

<!-- Resuma em 2 ou 3 frases. -->

## O que NÃO muda

<!-- Deixe explícito o que fica igual: é tão importante quanto o que muda. -->

## Por quê

<!-- O problema que resolve. Referencie a issue, se houver: "Fecha #12". -->

## Como testar

<!-- Passos objetivos para o revisor reproduzir e conferir. -->

## Risco

<!--
Marque o que se aplica:
- [ ] Toca registro, serviços ou arquivos do sistema (exige recibo em core::safety)
- [ ] Toca rede (VirusTotal, DNS, Winsock)
- [ ] Toca segredos (DPAPI) ou arquivos de configuração
- [ ] Toca a interface
- [ ] Só texto/documentação
-->

## Checklist

- [ ] `cargo test --lib` passa.
- [ ] `cargo build --release` passa.
- [ ] `cargo fmt --all` executado (a CI checa com `cargo fmt --all -- --check`).
- [ ] `cargo clippy --all-targets` sem avisos novos.
- [ ] Acompanhei teste unitário para o comportamento novo ou corrigido.
- [ ] Nada de segredo, token, chave de API ou caminho absoluto da minha máquina no diff.
- [ ] Confirmação explícita mantida em qualquer ação destrutiva (remoção de ameaça, limpeza, otimização, reset de Winsock, debloat UWP).
- [ ] Alterações em registro/serviços/arquivos registram o valor anterior no recibo (`core::safety`) e são reversíveis.
- [ ] A alteração não contorna DRM, não ativa jogos e não remove proteção de software.
- [ ] O app continua local-first: nenhum dado do usuário sai da máquina sem ação explícita.
- [ ] Documentação (`README.md` / `SECURITY.md`) atualizada quando o comportamento observável muda.
- [ ] Mensagem de commit em Conventional Commits.

<!--
Problemas de segurança não vão por pull request: siga o SECURITY.md e use o canal privado.
-->
