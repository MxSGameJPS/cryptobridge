# CryptoBridge · Avaliação externa de encerramento da Fase 1

O parecer do Codex de 13 de dezembro de 2026 avaliou a [revisão 7e8502a](https://github.com/MxSGameJPS/CryptoBridge/commit/7e8502ad4444b7d224086b079008f152e6aa6724) e os resultados do [CI #1611](https://github.com/MxSGameJPS/CryptoBridge/actions/runs/49060061430). A conclusão foi **A — Aprovado tecnicamente para encerramento da Fase 1**, no escopo experimental do ecossistema JavaScript.

- [Parecer em Markdown](avaliacao-fase-1/parecer.md) e [PDF](avaliacao-fase-1/parecer.pdf)
- [Guia de reprodução](avaliacao-fase-1/README.md) e [evidências](avaliacao-fase-1/evidencias/)
- [Arquivo ZIP original com os 111 arquivos](avaliacao-cryptobridge-7e8502a.zip)

Esta avaliação por IA não constitui auditoria profissional, certificação, autorização para publicação no npm ou início da Fase 2. O relato de que o material estava fora do repositório descreve o momento da avaliação, anterior à integração desta cópia.

## Conferência de integridade

O ZIP preserva os nomes e os conteúdos originais. A cópia navegável acrescenta a extensão `.txt` a três registros JSON que ultrapassam o limite de leitura de 1 MiB por arquivo do autoinventário. São os registros [do plano](avaliacao-fase-1/evidencias/auto/cryptobridge-plan.json.txt), [da varredura](avaliacao-fase-1/evidencias/auto/cryptobridge-report.json.txt) e [da saturação lexical](avaliacao-fase-1/evidencias/flood.json.txt). O conteúdo dos três permanece idêntico.

O manifesto SHA256SUMS usa os nomes originais. Para verificar todos os arquivos, execute em Bash a partir desta pasta com Python 3.10 ou superior, unzip e coreutils. A extração é feita em diretório temporário.

```bash
set -e
echo 'c515f9fcfbd78782d9ed27b4d45f14647a1c54f5bac1d5052c5b04e094bf94b8  avaliacao-cryptobridge-7e8502a.zip' | sha256sum --check
destino=$(mktemp -d)
unzip -q avaliacao-cryptobridge-7e8502a.zip -d "$destino"
cd "$destino/avaliacao-fase-1"
sha256sum --check --quiet SHA256SUMS
python3 verificar.py > "$destino/series.json"
cmp evidencias/series.json "$destino/series.json"
```
