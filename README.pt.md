# `soc-shield` — Sanitização Determinística Local para SOC Multi-Agente

> **English version:** [README.md](./README.md)

Ferramenta **100% local (zero acesso à rede, zero GPU)** concebida para proteger dados confidenciais antes de qualquer análise assistida por LLM cloud.

- **Criptografia:** AES-256-GCM com AAD vinculado ao `case_id` + PBKDF2-HMAC-SHA256 (600 000 iterações).
- **Segredos:** chaves privadas, JWTs, tokens de API e palavras-passe são redigidos de forma **irreversível** (nunca ficam no cofre).
- **Auditoria:** `audit.jsonl` local encadeado por SHA-256 (sem valores sensíveis).
- **Compatibilidade:** Python 3.11+ (testado em Python 3.14.5 + `cryptography 50.0.2`), corre instantaneamente em CPU (i5 / 16 GB RAM).

> **Recomendação OPSEC:** em produção com logs reais, executa o `soc-shield` diretamente no **PowerShell / Windows Terminal** (e não dentro de um IDE com extensões cloud) e mantém os ficheiros reais fora de pastas sincronizadas (OneDrive/Google Drive).

---

## Instalação / Execução Rápida (Windows PowerShell)

A partir da pasta do projeto:

```powershell
cd C:\soc-shield

# Opcional: instalar em modo editável para ter o comando 'soc-shield' no terminal
pip install -e . --no-build-isolation --no-deps

# Ou correr diretamente sem instalar:
python -m soc_shield.cli --help
```

---

## Fluxo Operacional Completo

### 1. Criar a tua lista local de termos sensíveis (opcional, altamente recomendado)
```powershell
python -m soc_shield.cli generate-terms-template --out C:\LocalSOC\custom_terms.txt
```
Edita `C:\LocalSOC\custom_terms.txt` com nomes de sistemas críticos, clientes, *hostnames* e regex internas. **Nunca copies este ficheiro para a cloud.**

### 2. Sanitizar o log/incidente localmente (antes de enviar para análise externa)
```powershell
python -m soc_shield.cli sanitize --case INC-2026-001 --in C:\LocalSOC\incident_raw.log --out C:\LocalSOC\incident_sanitized.log --terms C:\LocalSOC\custom_terms.txt --format auto --retention-days 30 --strict
```
- `--format auto` deteta automaticamente **JSON / NDJSON** (ex.: alertas exportados do **Wazuh / OpenSearch / Elastic**), preservando todas as chaves (`rule.id`, `data.srcip`, `agent.name`), pseudonimizando `user`/`srcuser`/`dstuser` → `USER_NN` e `agent.name`/`hostname` → `HOST_NN`, e redigindo chaves secretas mesmo sem prefixo conhecido.
- Pede a palavra-passe do cofre no terminal (mín. 12 caracteres, nunca mostrada nem guardada).
- Com `--strict`, se for detetado qualquer padrão residual, **não escreve o ficheiro de saída** e devolve código de erro `2`.

### 3. Rever e inspecionar manualmente
```powershell
python -m soc_shield.cli inspect --in C:\LocalSOC\incident_sanitized.log --terms C:\LocalSOC\custom_terms.txt
```

### 4. Re-hidratar offline (restaurar valores reais)
```powershell
python -m soc_shield.cli rehydrate --case INC-2026-001 --in C:\LocalSOC\soc_reply.md --out C:\LocalSOC\relatorio_final.md
```
Segredos (`<REDACTED_SECRET_01>`) permanecem sempre redigidos.

### 5. Auditoria e Eliminação (RGPD)
```powershell
python -m soc_shield.cli list-cases
python -m soc_shield.cli audit-verify
python -m soc_shield.cli purge-case --case INC-2026-001 --confirm
```

---

## Executar os Testes Automatizados

```powershell
python -m unittest discover -s tests -v
```

Consulta [COMPLIANCE.md](./COMPLIANCE.md) e [MANUAL_UTILIZADOR.md](./MANUAL_UTILIZADOR.md) para detalhes de conformidade (**RGPD / NIS 2 / ISO 27001 / NIST CSF / OWASP**) e operação.
