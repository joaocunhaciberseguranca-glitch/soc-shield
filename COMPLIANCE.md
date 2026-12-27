# Análise de Conformidade, Threat Model e Requisitos de Produção (`soc-shield`)

> **Aviso de Governação (GRC):** `[FACT]` **Nenhum software, por si só, certifica conformidade legal ou normativa.** O `soc-shield` implementa controlos técnicos defensivos rigorosos para reduzir risco de exposição/exfiltração de dados, mas a sua colocação em **produção numa Instituição Pública (Entidade Essencial sob NIS2)** exige aprovação formal do **DPO/EPD**, **CISO/RSI**, **Jurídico** e **Órgão de Gestão** (incluindo AIPD/DPIA, avaliação de transferências internacionais, políticas de retenção e DPA com qualquer fornecedor de LLM cloud).

---

## 1. Matriz de Alinhamento Normativo e Legal

| Referencial | Requisito / Controlo | Implementação Técnica no `soc-shield` | O que ainda exige Aprovação / Processo Institucional |
|---|---|---|---|
| **RGPD** (Reg. UE 2016/679) | Art. 5.º(1)(c) Minimização | Substituição determinística de IPs, domínios, URLs, emails, paths de utilizador, NIF/IBAN/tel e termos personalizados; redação total de segredos e *query strings*. | Revisão humana obrigatória de texto livre (nomes de pessoas/projetos não listados em `custom_terms.txt`). |
| **RGPD** | Art. 5.º(1)(e) Limitação da conservação | Metadados `created_at` e `expires_at` (`--retention-days`, padrão 30 dias); bloqueio *fail-closed* após expiração; comando `purge-case --confirm`. | Definir prazo oficial por tipo de incidente no Registo de Atividades de Tratamento (Art. 30.º). |
| **RGPD** | Art. 25.º *Privacy by Design* & Art. 32.º Segurança | AES-256-GCM + PBKDF2-HMAC-SHA256 (600 000 iterações) + zero rede + segredos nunca guardados no cofre. | Encriptação integral de disco (ex.: BitLocker) para proteção de *swap*, *hibernation* e *wear-leveling* SSD. |
| **RGPD** | Cap. V (Transferências Internacionais) & Art. 35.º AIPD | Gate `inspect --strict` impede envio de artefactos com fugas residuais para serviços externos. | Confirmar se os dados **pseudonimizados** ainda configuram dados pessoais (Parecer DPO/CNPD) e concluir AIPD/TIA antes de enviar qualquer texto para LLM cloud. |
| **NIS2** (Dir. UE 2022/2555) | Art. 21.º Gestão de risco, *supply chain*, higiene criptográfica | Apenas 1 dependência externa (`cryptography`); zero chamadas de rede; AES-256-GCM; separação de funções (*incident commander* decide). | Incluir `soc-shield` no inventário de ativos/SBOM, processo de *change management* e plano de resposta a incidentes (Art. 23.º). |
| **ISO/IEC 27001:2022** | A.8.11 *Data masking*, A.8.15 *Logging*, A.8.24 *Cryptography*, A.8.10 *Information deletion* | Motor de mascaramento reversível; `audit.jsonl` encadeado por SHA-256 (sem valores sensíveis); `audit-verify`; *overwrite* + *unlink* no `purge-case`. | Backups seguros/imutáveis do `audit.jsonl`, gestão de ACLs NTFS no Windows e revisão periódica de acessos. |
| **NIST CSF 2.0 / SP 800-53** | PR.DS-01 / PR.DS-02 / AU-2 / AU-9 / SC-12 / SC-13 / SI-12 | Confidencialidade em repouso (AES-GCM); integridade de logs (cadeia SHA-256); validação de entrada (*path traversal*); encerramento limpo. | Políticas de palavras-passe institucionais, rotação e gestão de exceções temporárias. |
| **OWASP ASVS v4 / LLM Top 10** | V2 (Auth/KDF), V5 (Input Validation), V6 (Crypto), LLM02 (*Sensitive Information Disclosure*) | PBKDF2 600k iterações; política mínima de 12 chars; validação estrita de `case_id` (`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`); *containment check* de caminhos; AAD por caso impede troca de cofres; gate anti-fuga antes de envio ao LLM. | Revisão de código independente (SAST/SCA), assinatura de releases internas e formação dos operadores contra *prompt injection* no output do LLM (LLM01/LLM05). |

---

## 2. Threat Model (STRIDE Resumido)

| Ameaça | Vetor | Mitigação Implementada | Risco Residual |
|---|---|---|---|
| **S**poofing / Troca de Cofre | Copiar `casoA.vault.json` para `casoB.vault.json` | AAD do AES-256-GCM vincula `format\|case_id` (`VaultAuthError`). | Nenhum conhecido enquanto a chave não for comprometida. |
| **T**ampering (Log de Auditoria) | Alterar ou apagar linhas do `audit.jsonl` | Cadeia de hashes SHA-256 (`prev_hash` → `entry_hash`) verificável com `audit-verify`. | Apagar o ficheiro inteiro exige proteção por ACL/SIEM externo. |
| **R**epudiation | Negar execução de sanitização/re-hidratação | Registo de `timestamp_utc`, `event`, `case_id`, `operator` (hash SHA-256 truncado) e `output_sha256`. | Operador com privilégios locais de admin pode alterar o relógio do SO. |
| **I**nformation Disclosure | Fuga de dados reais para LLM cloud ou disco | Sanitização ordenada + segredos nunca guardados no cofre + `inspect --strict` + zero imports de rede (verificado por teste AST). | **Texto livre proprietário** (nomes/descrições não listados em `custom_terms.txt`) exige revisão humana obrigatória. |
| **D**enial of Service | Corrupção parcial do cofre em falha elétrica | Escrita atómica (`tempfile` + `fsync` + `os.replace`). | Ficheiro muito grande em memória (limite prático adequado a logs SOC). |
| **E**levation / Path Traversal | `--case ../../etc/passwd` | Regex estrita + validação `vaults_root in candidate.parents`. | Nenhum conhecido dentro do `soc-shield`. |

---

## 3. Riscos Residuais & Limitações Conhecidas (Transparência Técnica)

1. **SSD / NVMe *Wear-Leveling*:** o `purge-case` sobrescreve com bytes aleatórios e zeros antes de apagar, mas em discos SSD/NVMe modernos a única garantia efetiva de apagamento criptográfico é **encriptação total de disco** (ex.: BitLocker / TPM 2.0).
2. **Permissões NTFS (Windows):** `os.chmod(path, 0o600)` não substitui ACLs NTFS completas no Windows. Em produção, a pasta `%USERPROFILE%\.soc-shield` deve ter ACL restrita apenas ao utilizador autorizado (`icacls`) e estar excluída de sincronização OneDrive/SharePoint/cloud backup.
3. **Memória RAM (*Swap*/Hibernate):** enquanto o comando executa, texto limpo e chave derivada existem na memória do processo Python. Recomendado em estações com BitLocker ativo e sem *crash dumps* não encriptados.
4. **Entidades semânticas em prosa livre:** regex e validação matemática (NIF mod-11, IBAN mod-97, entropia) **não** reconhecem nomes de pessoas, moradas postais ou jargão interno não listado em `custom_terms.txt`. A **revisão humana visual** do ficheiro sanitizado é obrigatória antes de enviar para qualquer LLM externo.
5. **Segredos em *logs*:** valores classificados como segredos (`PRIVATE KEY`, `JWT`, `API key`, `password=...`, `Authorization: Bearer ...`) são substituídos de forma **irreversível** — propositadamente não voltam a aparecer no `rehydrate`.
6. **Variável `SOC_SHIELD_PASSWORD`:** existe exclusivamente para testes automatizados não interativos. **Não utilizar em produção** (usar sempre o *prompt* interativo `getpass` que não mostra nem guarda a palavra-passe).

---

## 4. Checklist Obrigatório antes de Produção (Instituição Pública)

- [ ] Aprovação formal do **DPO/EPD** (classificação dos dados após pseudonimização + AIPD/DPIA).
- [ ] Aprovação do **CISO/RSI** para uso de LLM cloud como apoio analítico com dados sanitizados.
- [ ] Estação dedicada com **BitLocker + TPM**, **EDR/XDR**, sem extensões de IA/telemetria no workspace de incidentes e sem sincronização cloud da pasta `.soc-shield`.
- [ ] `custom_terms.txt` mantido apenas localmente (nunca commitado nem enviado para a cloud) com nomes de sistemas, clientes, *hostnames* e prefixos internos.
- [ ] Política formal de retenção (`--retention-days`) e execução agendada de `purge-case` após encerramento de incidentes.
- [ ] Verificação periódica da cadeia de auditoria (`soc-shield audit-verify`) e exportação de cópia para arquivo institucional seguro.
