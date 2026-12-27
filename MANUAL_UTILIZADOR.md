# Manual do Utilizador Técnico — `soc-shield` v1.0.0

**Destinatários:** Técnicos de Cibersegurança, Analistas SOC, *Incident Commanders* e Equipa de Resposta a Incidentes  
**Âmbito:** Instituição Pública prestadora de Serviços Essenciais (NIS2 / RGPD / ISO 27001)  
**Modos Disponíveis:** **CLI** (PowerShell / Bash) **e Aplicação Web Local** (`serve` / Docker / `systemd`)  
**Natureza:** 100% local (*offline*, zero acesso à rede, zero GPU)

---

## 1. Quando usar a CLI vs. a Aplicação Web Local

| Situação | Modo Recomendado |
|---|---|
| Estação isolada individual / máxima discrição | **CLI** (processo fecha logo após o comando) |
| Triagem imediata de alertas Wazuh/OpenSearch (`Risk Score`, MITRE, NIS2/RGPD, Sigma YAML) | **Aplicação Web Local** (Aba *1. Análise Imediata*) |
| Operação partilhada por equipa em *staging*/produção | **Docker / `systemd`** atrás de Nginx/Traefik com **TLS + SSO institucional** |

---

## 2. Preparação Segura da Estação (Fazer uma única vez)

1. Confirmar **BitLocker + TPM 2.0** ativo (Windows) ou encriptação LUKS (Linux).
2. Criar pastas operacionais **fora** de OneDrive/SharePoint/Google Drive e **fora** de IDEs com extensões de IA:
   ```powershell
   New-Item -ItemType Directory -Force -Path C:\LocalSOC\in, C:\LocalSOC\out, C:\LocalSOC\replies, C:\LocalSOC\final
   ```
3. Restringir permissões (ACL NTFS) da pasta de cofres encriptados:
   ```powershell
   New-Item -ItemType Directory -Force -Path "$env:USERPROFILE\.soc-shield"
   icacls "$env:USERPROFILE\.soc-shield" /inheritance:r /grant:r "${env:USERNAME}:(OI)(CI)F"
   ```
4. Verificar instalação e testes (devem passar **`22/22`**):
   ```powershell
   cd C:\soc-shield
   python -m unittest discover -s tests -v
   ```

---

## 3. Lista Local de Termos Sensíveis (`custom_terms.txt`)

O `soc-shield` já deteta automaticamente IPs (RFC 5737 / RFC 1918 / RFC 3849), domínios, URLs (com redação de *query strings*), emails, paths Windows/POSIX, NIF PT (`mod-11`), IBAN (`mod-97`), telemóvel PT, hashes (MD5/SHA-1/SHA-256), MAC, chaves privadas, JWTs, API keys e palavras-passe.

Para **nomes próprios da instituição** (servidores, projetos, serviços essenciais, unidades orgânicas):
```powershell
python -m soc_shield.cli generate-terms-template --out C:\LocalSOC\custom_terms.txt
```
Edita o ficheiro localmente (um termo por linha; `#` para comentários; `regex:` para expressões regulares).
> **Regra de ouro:** `custom_terms.txt` **nunca** sai da tua máquina, nunca vai para o Git e nunca é colado em chats cloud.  
> **Nota técnica:** os termos de `custom_terms.txt` são aplicados *depois* de URLs, emails e domínios para nunca corromper a estrutura de endereços nem deixar *query strings* expostas.

---

## 4. Utilização — Modo CLI (Comandos de Linha Única)

> Todos os comandos abaixo estão numa **única linha** (sem acentos graves) para funcionarem sem erros tanto em **PowerShell** como em **`cmd`**.

### Passo 1 — Sanitizar o alerta exportado do Wazuh / OpenSearch
```powershell
python -m soc_shield.cli sanitize --case INC-2026-001 --in C:\LocalSOC\in\alerta.json --out C:\LocalSOC\out\alerta.san.json --terms C:\LocalSOC\custom_terms.txt --format auto --strict
```
- Pede uma **palavra-passe de cofre** com **mín. 12 caracteres** (não aparece no ecrã enquanto escreves).
- `--format auto` deteta **JSON**, **NDJSON** (`alerts.json` / OpenSearch `_search`) ou **texto**, preservando todas as chaves (`rule.id`, `rule.level`, `agent.name`, `data.*`).
- `USER_NN` e `HOST_NN` descobertos em chaves estruturadas (`srcuser`, `dstuser`, `agent.name`, etc.) são automaticamente propagados para campos de texto livre como `full_log`.
- Segredos (`password`, `api_key`, `token`, `authorization`, JWT, chave privada) são redigidos de forma **irreversível** (`<REDACTED_SECRET_NN>`) e **nunca** ficam no cofre.
- Com `--strict`, se for detetada qualquer fuga residual, **nada é gravado** e o comando sai com código **`2`**.

### Passo 2 — Inspecionar e rever manualmente (OBRIGATÓRIO)
```powershell
python -m soc_shield.cli inspect --in C:\LocalSOC\out\alerta.san.json --terms C:\LocalSOC\custom_terms.txt
```
Confirmar:
1. `[INSPECT] Status: PASS | Findings: 0`.
2. Abrir `C:\LocalSOC\out\alerta.san.json` e ler visualmente antes de partilhar (nomes próprios não listados em `custom_terms.txt` exigem revisão humana).

### Passo 3 — Enviar à Equipa SOC Multi-Agente
Cola **apenas o ficheiro sanitizado** com este *prompt* base:
```text
Analisa em modo equipa SOC este incidente já sanitizado com soc-shield.
Preserva exatamente os placeholders (HOST_*, USER_*, 10.255.x.x, 192.0.2.x, 198.51.100.x, dom-*.example).
Entrega:
1. Tabela de IoCs normalizados e hipóteses de pivô
2. Regra Sigma YAML / consulta OpenSearch + playbook de contenção
3. Enquadramento NIS2 (24h/72h) e RGPD (72h)
4. 1 verificação crítica sobre um ponto cego

[COLAR CONTEÚDO SANITIZADO]
```
Guarda a resposta em `C:\LocalSOC\replies\INC-2026-001.soc.md`.

### Passo 4 — Re-hidratar offline (restaurar valores reais)
```powershell
python -m soc_shield.cli rehydrate --case INC-2026-001 --in C:\LocalSOC\replies\INC-2026-001.soc.md --out C:\LocalSOC\final\INC-2026-001.final.md
```
- Usa a mesma palavra-passe do caso `INC-2026-001`.
- Os segredos (`<REDACTED_SECRET_NN>`) permanecem redigidos.
- **Testa sempre qualquer regra Sigma/Wazuh nova em *staging*** (`sigma-cli` + `wazuh-logtest`) antes de promover a produção!

### Passo 5 — Auditoria e Eliminação (RGPD)
```powershell
python -m soc_shield.cli list-cases
python -m soc_shield.cli audit-verify
python -m soc_shield.cli purge-case --case INC-2026-001 --confirm
```

---

## 5. Utilização — Modo Aplicação Web Local (`serve`)

### Arrancar na estação do analista (Windows)
```powershell
cd C:\soc-shield
python -m soc_shield.cli serve --host 127.0.0.1 --port 8080
```
Abre **`http://127.0.0.1:8080`** no browser.

### As 4 abas da interface
1. **1. Análise Imediata:** cola ou carrega `.json`/`.ndjson`/`.log` → clica **Analisar Imediatamente (Local)** para obter *Risk Score* (0–100), severidade, MITRE ATT&CK, Top Agentes/IPs/Utilizadores/Regras, contenção sugerida, alertas **NIS2/RGPD** e rascunho **Sigma YAML**. Clica **Enviar para aba Sanitizar →** para continuar.
2. **2. Sanitizar & Inspecionar:** define `ID do Caso`, palavra-passe (≥ 12 chars), retenção RGPD e termos opcionais → clica **Sanitizar & Inspecionar** (modo `--strict` ativo por omissão) → clica **Copiar Saída Segura**.
3. **3. Re-hidratar Offline:** cola a resposta da equipa SOC + palavra-passe do caso → obtém o relatório final local (segredos continuam redigidos) pronto para o **TheHive / MISP**.
4. **4. Cofres & Auditoria:** clica **Verificar Integridade** (`audit.jsonl` encadeado por SHA-256), lista os cofres ativos e executa **Purge** nos casos encerrados.

### Arrancar em Produção Linux (*On-Prem*)
- **Docker Compose** (imagem não-root, `read_only: true`, `cap_drop: [ALL]`, bind apenas em `127.0.0.1:8080`):
  ```bash
  docker compose up -d --build
  ```
- **systemd:** copiar `deploy/soc-shield.service` para `/etc/systemd/system/` e ativar com `systemctl enable --now soc-shield`.
- **Obrigatório para acesso multi-utilizador:** colocar atrás de **reverse proxy interno (Nginx/Traefik) com TLS + SSO/MFA institucional**.

---

## 6. Gerar e Carregar Regras Prioritárias no Wazuh

Para criar regras **reais** (Active Directory, Ransomware, PowerShell, Defender, Web/WAF e DLP/USB) priorizadas pelo vosso estudo de risco (`L1` + `L6`, **nunca** `L4`):

### Passo 1 — Gerar o XML validado na pasta do `soc-shield`
1. Copiar o ficheiro `layers_attack_navigator.json` para a raiz de `soc-shield`.
2. Executar:
   ```powershell
   cd C:\soc-shield
   python deploy\generate_wazuh_rules.py --layers layers_attack_navigator.json --out-xml deploy\local_rules_priority.xml --out-report deploy\backlog_prioridades.md
   ```
   - `deploy\local_rules_priority.xml` — regras prontas e validadas em XML (`id="100501"`–`100523`).
   - `deploy\backlog_prioridades.md` — lista das técnicas de risco alto (`L1/L6 >= 4`) ainda pendentes.

### Passo 2A — Carregar no Wazuh via CLI (Recomendado em Produção)
No servidor Linux do Wazuh Manager:
```bash
sudo cp local_rules_priority.xml /var/ossec/etc/rules/local_rules_priority.xml
sudo chown wazuh:wazuh /var/ossec/etc/rules/local_rules_priority.xml
sudo chmod 660 /var/ossec/etc/rules/local_rules_priority.xml
sudo /var/ossec/bin/wazuh-analysisd -t
sudo /var/ossec/bin/wazuh-logtest
sudo systemctl restart wazuh-manager
```
> **Porquê CLI?** O comando `wazuh-analysisd -t` deteta erros de XML ou IDs duplicados **antes** de reiniciar o serviço.

### Passo 2B — Carregar via Wazuh Dashboard (Rápido para Testes)
1. Abrir **Server management → Rules → Manage rule files → Custom rules**.
2. Clicar em **Add new rules file**, nomear como `local_rules_priority.xml` e colar o conteúdo de `deploy\local_rules_priority.xml`.
3. Clicar em **Save** e depois em **Restart**.

> **Importante:** Não substituir o `local_rules.xml` existente. Remover ou desativar o antigo `framework_rules.xml` (placeholders `FRAMEWORK_CHECK_*`) para evitar ruído e colisões de IDs (`100500`–`101080`).

---

## 7. Códigos de Saída (CLI) e HTTP (API)

| Código | Significado | Ação do Técnico |
|---|---|---|
| CLI `0` / HTTP `200` | Sucesso (inspeção aprovada) | Rever visualmente antes de partilhar |
| CLI `1` / HTTP `400` | Erro operacional / palavra-passe / JSON inválido | Verificar sintaxe e tentar novamente |
| CLI `2` / HTTP `422` | **Bloqueio de segurança / fuga detetada / auditoria adulterada** | **NÃO enviar o ficheiro para a cloud** |
| HTTP `403` | Token CSRF em falta ou inválido | Recarregar a página `http://127.0.0.1:8080` |

---

## 8. Resolução de Problemas Comuns

- **`Invalid case ID` / palavra-passe vazia na Web UI**: o texto cinzento (`WAZUH-2026-001`) é apenas um *exemplo* (*placeholder*) — escreve efetivamente o ID do caso e uma palavra-passe com ≥ 12 caracteres antes de submeter.
- **Alterações não aparecem na Web UI**: parar o servidor com `Ctrl+C` e voltar a correr `python -m soc_shield.cli serve --host 127.0.0.1 --port 8080`.
- **`ModuleNotFoundError: No module named 'soc_sheild'` / `'soc_shield'`**: verificar ortografia (`shield`, não `sheild`) e confirmar que estás dentro da pasta `soc-shield`.
- **`[BLOCKED] Residual sensitive patterns detected`**: o modo `--strict` bloqueou uma possível fuga. Adicionar termos internos em `custom_terms.txt` e repetir.
- **`Decryption failed: wrong password...`**: palavra-passe incorreta, ficheiro adulterado ou cofre copiado com outro `case_id` (proteção AAD).
- **NIF não foi mascarado**: o `soc-shield` valida o dígito de controlo oficial **mod-11** — apenas NIFs matematicamente válidos (e rotulados com `nif=` / `nipc=` / `contribuinte=`) são substituídos.
- **Cofre expirado (TTL RGPD)**: eliminar com `purge-case --confirm` ou, apenas em auditoria autorizada, usar `--allow-expired`.

---

## 9. Regras de Ouro de OPSEC (Resumo de Bolso)

| ✅ FAZER SEMPRE | ❌ NUNCA FAZER |
|---|---|
| Usar `--strict` + `inspect` + revisão humana visual | Enviar logs brutos ou `custom_terms.txt` para a cloud |
| Guardar `custom_terms.txt` e cofres fora de OneDrive/Git | Ligar webhooks do Wazuh/OpenSearch diretamente a LLMs cloud |
| Usar palavras-passe ≥ 12 caracteres no *prompt* interativo | Usar `SOC_SHIELD_PASSWORD` em produção |
| Validar regras Sigma/XML em *staging* com `wazuh-logtest` | Aplicar regras geradas por IA diretamente em produção |
| Correr `audit-verify` e `purge-case` ao encerrar incidentes | Manter cofres vencidos indefinidamente ou sem BitLocker |
