"""Hardened local production web application and REST API for soc-shield.

Security architecture (OWASP ASVS v4 / NIS2 / RGPD):
- Zero external assets (no CDNs, no Google Fonts, no external JS/CSS).
- Zero network calls; binds strictly to 127.0.0.1 by default.
- Strict CSP, X-Content-Type-Options, X-Frame-Options, Referrer-Policy, Cache-Control.
- Per-session CSPRNG CSRF token required on every state-changing POST endpoint.
- Vault passwords are NEVER stored in session, cookies, logs, or memory after request.
- Request payload cap (16 MB) prevents accidental memory exhaustion.
"""

from __future__ import annotations

import hashlib
import json
import secrets
from pathlib import Path

from flask import Flask, Response, jsonify, render_template_string, request, session

from . import __version__
from .audit import append_audit_event, default_audit_path, verify_audit_chain
from .inspector import inspect_text
from .json_mode import detect_json_format, rehydrate_json_text, sanitize_json_text
from .sanitizer import Sanitizer, rehydrate_text
from .triage import analyze_immediate
from .vault import (
    DEFAULT_RETENTION_DAYS,
    VaultAuthError,
    VaultData,
    VaultError,
    VaultValidationError,
    default_vault_dir,
    list_cases,
    load_vault,
    purge_case,
    save_vault,
    vault_exists,
)

MAX_PAYLOAD_BYTES = 16 * 1024 * 1024  # 16 MB safety cap

_DASHBOARD_HTML = r"""<!doctype html>
<html lang="pt">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>SOC-Shield Local — Triagem Imediata &amp; Anonimização</title>
<style>
  :root {
    --bg: #0b1020; --panel: #131b31; --panel2: #0f1629; --border: #243050;
    --text: #e6ecf8; --muted: #93a3c2; --accent: #38bdf8; --ok: #22c55e;
    --warn: #f59e0b; --danger: #ef4444; --crit: #ff3b5c;
  }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; background: var(--bg); color: var(--text); }
  header { display: flex; justify-content: space-between; align-items: center; padding: 14px 24px; background: var(--panel); border-bottom: 1px solid var(--border); flex-wrap: wrap; gap: 10px; }
  header h1 { margin: 0; font-size: 18px; letter-spacing: .3px; }
  .badge { display: inline-block; padding: 3px 9px; border-radius: 999px; font-size: 11px; font-weight: 700; text-transform: uppercase; letter-spacing: .4px; }
  .badge-offline { background: rgba(34,197,94,.16); color: #86efac; border: 1px solid rgba(34,197,94,.4); }
  .badge-CRITICAL { background: rgba(255,59,92,.2); color: #ff8fa3; border: 1px solid var(--crit); }
  .badge-HIGH { background: rgba(239,68,68,.2); color: #fca5a5; border: 1px solid var(--danger); }
  .badge-MEDIUM { background: rgba(245,158,11,.2); color: #fcd34d; border: 1px solid var(--warn); }
  .badge-LOW { background: rgba(34,197,94,.2); color: #86efac; border: 1px solid var(--ok); }
  nav { display: flex; gap: 8px; padding: 12px 24px 0; border-bottom: 1px solid var(--border); background: var(--panel2); flex-wrap: wrap; }
  nav button { background: transparent; color: var(--muted); border: 1px solid transparent; border-bottom: none; padding: 10px 16px; cursor: pointer; font-weight: 600; border-radius: 8px 8px 0 0; }
  nav button.active { background: var(--panel); color: var(--accent); border-color: var(--border); }
  main { max-width: 1260px; margin: 0 auto; padding: 20px 24px 40px; }
  .tab { display: none; } .tab.active { display: block; }
  .card { background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 16px; margin-bottom: 16px; }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 14px; }
  .row { display: flex; gap: 10px; flex-wrap: wrap; align-items: center; margin-bottom: 10px; }
  label { display: block; font-size: 12px; color: var(--muted); margin-bottom: 4px; font-weight: 600; }
  input, select, textarea { width: 100%; background: var(--panel2); color: var(--text); border: 1px solid var(--border); border-radius: 6px; padding: 9px 10px; font-family: ui-monospace, Consolas, monospace; font-size: 12.5px; }
  textarea { min-height: 170px; resize: vertical; }
  .btn { background: var(--accent); color: #062033; border: none; padding: 9px 16px; border-radius: 6px; font-weight: 700; cursor: pointer; font-size: 13px; }
  .btn:hover { opacity: .92; }
  .btn-sec { background: #243050; color: var(--text); }
  .btn-danger { background: var(--danger); color: #fff; }
  .btn-ok { background: var(--ok); color: #052e16; }
  .metric { font-size: 28px; font-weight: 800; margin: 4px 0; }
  .muted { color: var(--muted); font-size: 12.5px; }
  pre { background: var(--panel2); border: 1px solid var(--border); border-radius: 6px; padding: 12px; overflow-x: auto; font-size: 12px; white-space: pre-wrap; word-break: break-word; }
  ul.clean { margin: 6px 0; padding-left: 18px; font-size: 13px; line-height: 1.5; }
  .status-msg { padding: 10px 12px; border-radius: 6px; font-size: 13px; margin-top: 10px; display: none; }
  .status-ok { background: rgba(34,197,94,.14); border: 1px solid var(--ok); color: #bbf7d0; display: block; }
  .status-err { background: rgba(239,68,68,.14); border: 1px solid var(--danger); color: #fecaca; display: block; }
  table { width: 100%; border-collapse: collapse; font-size: 12.5px; }
  th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--border); }
  th { color: var(--muted); font-weight: 600; }
</style>
</head>
<body>
<header>
  <div>
    <h1>SOC-Shield Local <span class="muted">v{{ version }}</span></h1>
    <div class="muted">Análise imediata, sanitização determinística AES-256-GCM e auditoria SHA-256 — zero rede</div>
  </div>
  <div><span class="badge badge-offline">OFFLINE / ZERO CLOUD</span></div>
</header>

<nav>
  <button class="active" data-tab="triage">1. Análise Imediata</button>
  <button data-tab="sanitize">2. Sanitizar &amp; Inspecionar</button>
  <button data-tab="rehydrate">3. Re-hidratar Offline</button>
  <button data-tab="audit">4. Cofres &amp; Auditoria</button>
</nav>

<main>
  <!-- TAB 1: IMMEDIATE TRIAGE -->
  <section id="tab-triage" class="tab active">
    <div class="card">
      <div class="row">
        <div style="flex:1;min-width:220px">
          <label>Formato</label>
          <select id="tr-format">
            <option value="auto">Auto (JSON / NDJSON / Texto)</option>
            <option value="json">JSON (Wazuh / OpenSearch _search)</option>
            <option value="ndjson">NDJSON (alerts.json)</option>
            <option value="text">Texto livre</option>
          </select>
        </div>
        <div style="flex:1;min-width:220px">
          <label>Carregar ficheiro local (.json, .ndjson, .log)</label>
          <input type="file" id="tr-file" accept=".json,.ndjson,.jsonl,.log,.txt">
        </div>
      </div>
      <label>Logs / Alertas Wazuh / OpenSearch</label>
      <textarea id="tr-input" placeholder='Cola aqui um alerta JSON/NDJSON do Wazuh ou linhas de log...'></textarea>
      <div class="row" style="margin-top:10px">
        <button class="btn" id="btn-triage">Analisar Imediatamente (Local)</button>
        <button class="btn btn-sec" id="btn-send-to-san">Enviar para aba Sanitizar →</button>
      </div>
      <div id="tr-status" class="status-msg"></div>
    </div>

    <div id="tr-results" style="display:none">
      <div class="grid">
        <div class="card">
          <div class="muted">Risk Score</div>
          <div class="metric" id="tr-score">0</div>
          <span id="tr-sev" class="badge badge-LOW">LOW</span>
        </div>
        <div class="card">
          <div class="muted">Eventos Analisados</div>
          <div class="metric" id="tr-count">0</div>
          <div class="muted" id="tr-fmt-out"></div>
        </div>
        <div class="card">
          <div class="muted">Técnicas MITRE ATT&amp;CK</div>
          <ul id="tr-mitre" class="clean"></ul>
        </div>
      </div>
      <div class="grid">
        <div class="card">
          <strong>Contenção Imediata Recomendada (Blue Team)</strong>
          <ul id="tr-actions" class="clean"></ul>
        </div>
        <div class="card">
          <strong>Alertas de Conformidade (NIS2 / RGPD)</strong>
          <ul id="tr-compliance" class="clean"></ul>
        </div>
      </div>
      <div class="grid">
        <div class="card"><strong>Top Agentes / Hosts</strong><ul id="tr-agents" class="clean"></ul></div>
        <div class="card"><strong>Top IPs Origem</strong><ul id="tr-ips" class="clean"></ul></div>
        <div class="card"><strong>Top Utilizadores</strong><ul id="tr-users" class="clean"></ul></div>
        <div class="card"><strong>Top Regras</strong><ul id="tr-rules" class="clean"></ul></div>
      </div>
      <div class="card">
        <strong>Rascunho de Regra Sigma (validar com <code>sigma-cli</code> + <code>wazuh-logtest</code>)</strong>
        <pre id="tr-sigma"></pre>
      </div>
    </div>
  </section>

  <!-- TAB 2: SANITIZE & INSPECT -->
  <section id="tab-sanitize" class="tab">
    <div class="card">
      <div class="grid">
        <div>
          <label>ID do Caso (alphanumeric, -, _)</label>
          <input id="san-case" placeholder="WAZUH-2026-001">
        </div>
        <div>
          <label>Palavra-passe do Cofre (mín. 12 chars)</label>
          <input id="san-pw" type="password" autocomplete="off" placeholder="Nunca guardada no servidor">
        </div>
        <div>
          <label>Formato</label>
          <select id="san-format">
            <option value="auto">Auto</option>
            <option value="json">JSON</option>
            <option value="ndjson">NDJSON</option>
            <option value="text">Texto</option>
          </select>
        </div>
        <div>
          <label>Retenção RGPD (dias)</label>
          <input id="san-days" type="number" min="1" max="3650" value="30">
        </div>
      </div>
      <div style="margin-top:10px">
        <label>Termos personalizados opcionais (1 por linha; nunca enviados para a cloud)</label>
        <textarea id="san-terms" style="min-height:68px" placeholder="Servico-Critico-Alpha&#10;SRV-PROD-DC01"></textarea>
      </div>
      <div style="margin-top:10px">
        <label>Dados originais (offline)</label>
        <textarea id="san-input" placeholder="Cola os dados brutos para sanitizar..."></textarea>
      </div>
      <div class="row" style="margin-top:10px">
        <label style="display:flex;align-items:center;gap:6px;margin:0;cursor:pointer">
          <input type="checkbox" id="san-strict" checked style="width:auto"> Modo --strict (bloquear se houver aviso/entropia)
        </label>
        <button class="btn" id="btn-sanitize">Sanitizar &amp; Inspecionar</button>
      </div>
      <div id="san-status" class="status-msg"></div>
    </div>

    <div id="san-results" class="card" style="display:none">
      <div class="row" style="justify-content:space-between">
        <strong>Saída Sanitizada <span id="san-badge" class="badge"></span></strong>
        <button class="btn btn-ok" id="btn-copy-san">Copiar Saída Segura</button>
      </div>
      <div class="muted" id="san-meta" style="margin-bottom:8px"></div>
      <textarea id="san-output" readonly style="min-height:200px"></textarea>
      <div id="san-findings-wrap" style="margin-top:10px;display:none">
        <strong>Alertas do Inspector:</strong>
        <ul id="san-findings" class="clean"></ul>
      </div>
    </div>
  </section>

  <!-- TAB 3: REHYDRATE -->
  <section id="tab-rehydrate" class="tab">
    <div class="card">
      <div class="grid">
        <div>
          <label>ID do Caso</label>
          <input id="reh-case" placeholder="WAZUH-2026-001">
        </div>
        <div>
          <label>Palavra-passe do Cofre</label>
          <input id="reh-pw" type="password" autocomplete="off">
        </div>
        <div>
          <label>Formato</label>
          <select id="reh-format">
            <option value="auto">Auto</option>
            <option value="text">Texto / Markdown</option>
            <option value="json">JSON</option>
            <option value="ndjson">NDJSON</option>
          </select>
        </div>
      </div>
      <div style="margin-top:10px">
        <label>Resposta da Equipa SOC (com placeholders)</label>
        <textarea id="reh-input" placeholder="Cola aqui a resposta com HOST_01, USER_01, 203.0.113.x, dom-01[.]example..."></textarea>
      </div>
      <div class="row" style="margin-top:10px">
        <button class="btn" id="btn-rehydrate">Re-hidratar Offline</button>
      </div>
      <div id="reh-status" class="status-msg"></div>
    </div>
    <div id="reh-results" class="card" style="display:none">
      <strong>Relatório Final Re-hidratado (segredos permanecem redigidos)</strong>
      <textarea id="reh-output" readonly style="min-height:220px;margin-top:8px"></textarea>
    </div>
  </section>

  <!-- TAB 4: VAULTS & AUDIT -->
  <section id="tab-audit" class="tab">
    <div class="card">
      <div class="row" style="justify-content:space-between">
        <strong>Cadeia de Auditoria SHA-256 (<code>audit.jsonl</code>)</strong>
        <button class="btn btn-sec" id="btn-audit-verify">Verificar Integridade</button>
      </div>
      <div id="aud-status" class="status-msg"></div>
    </div>
    <div class="card">
      <div class="row" style="justify-content:space-between">
        <strong>Cofres Encriptados Locais (apenas metadados)</strong>
        <button class="btn btn-sec" id="btn-refresh-cases">Atualizar Lista</button>
      </div>
      <table id="cases-table">
        <thead><tr><th>Caso</th><th>Tamanho</th><th>Modificado (UTC)</th><th>Formato</th><th>Ação</th></tr></thead>
        <tbody></tbody>
      </table>
    </div>
  </section>
</main>

<script>
const CSRF_TOKEN = {{ csrf_token | tojson }};
function $(id) { return document.getElementById(id); }
function setStatus(id, msg, ok) {
  const el = $(id);
  el.textContent = msg;
  el.className = "status-msg " + (ok ? "status-ok" : "status-err");
}
function fillList(id, items, fmt) {
  const ul = $(id);
  ul.innerHTML = "";
  if (!items || !items.length) {
    const li = document.createElement("li"); li.className = "muted"; li.textContent = "—"; ul.appendChild(li); return;
  }
  items.forEach(it => {
    const li = document.createElement("li");
    li.textContent = fmt ? fmt(it) : String(it);
    ul.appendChild(li);
  });
}
async function postJSON(url, body) {
  const res = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-CSRF-Token": CSRF_TOKEN },
    body: JSON.stringify(body),
  });
  const data = await res.json();
  return { status: res.status, ok: res.ok, data };
}

// Tabs
document.querySelectorAll("nav button").forEach(btn => {
  btn.addEventListener("click", () => {
    document.querySelectorAll("nav button").forEach(b => b.classList.remove("active"));
    document.querySelectorAll(".tab").forEach(t => t.classList.remove("active"));
    btn.classList.add("active");
    $("tab-" + btn.dataset.tab).classList.add("active");
    if (btn.dataset.tab === "audit") loadCases();
  });
});

// File loader
$("tr-file").addEventListener("change", async (e) => {
  const file = e.target.files[0];
  if (!file) return;
  $("tr-input").value = await file.text();
});

$("btn-send-to-san").addEventListener("click", () => {
  $("san-input").value = $("tr-input").value;
  $("san-format").value = $("tr-format").value;
  document.querySelector('nav button[data-tab="sanitize"]').click();
});

// Triage
$("btn-triage").addEventListener("click", async () => {
  const text = $("tr-input").value;
  if (!text.trim()) return setStatus("tr-status", "Cola ou carrega um ficheiro primeiro.", false);
  const { ok, data } = await postJSON("/api/triage", { text, format: $("tr-format").value });
  if (!ok) return setStatus("tr-status", data.error || "Erro na análise.", false);
  $("tr-status").className = "status-msg";
  $("tr-results").style.display = "block";
  $("tr-score").textContent = data.risk_score;
  const sev = $("tr-sev");
  sev.textContent = data.severity;
  sev.className = "badge badge-" + data.severity;
  $("tr-count").textContent = data.event_count;
  $("tr-fmt-out").textContent = "Formato detetado: " + data.format_detected;
  fillList("tr-mitre", data.mitre_techniques, m => `${m.id} — ${m.name} (x${m.count})`);
  fillList("tr-actions", data.containment_actions);
  fillList("tr-compliance", data.compliance_flags);
  fillList("tr-agents", data.top_agents, x => `${x.value} (${x.count})`);
  fillList("tr-ips", data.top_src_ips, x => `${x.value} (${x.count})`);
  fillList("tr-users", data.top_users, x => `${x.value} (${x.count})`);
  fillList("tr-rules", data.top_rules, x => `${x.value} (${x.count})`);
  $("tr-sigma").textContent = data.sigma_draft;
});

// Sanitize
$("btn-sanitize").addEventListener("click", async () => {
  const { ok, status, data } = await postJSON("/api/sanitize", {
    case_id: $("san-case").value.trim(),
    password: $("san-pw").value,
    text: $("san-input").value,
    format: $("san-format").value,
    retention_days: Number($("san-days").value || 30),
    custom_terms: $("san-terms").value,
    strict: $("san-strict").checked,
  });
  if (!ok && status !== 422) return setStatus("san-status", data.error || "Erro na sanitização.", false);
  $("san-results").style.display = "block";
  const passed = data.inspection && data.inspection.passed;
  const b = $("san-badge");
  b.textContent = passed ? "INSPECT PASS" : "BLOQUEADO / REVER";
  b.className = "badge " + (passed ? "badge-LOW" : "badge-CRITICAL");
  if (status === 422) {
    setStatus("san-status", data.error || "Bloqueado pelo modo --strict (fuga detetada).", false);
    $("san-output").value = "";
  } else {
    setStatus("san-status", "Sanitização concluída localmente e cofre atualizado (AES-256-GCM).", true);
    $("san-output").value = data.sanitized_text || "";
    $("reh-case").value = $("san-case").value.trim();
  }
  $("san-meta").textContent = `Segredos redigidos: ${data.redacted_secrets || 0} | SHA-256: ${data.sanitized_sha256 || "-"}`;
  const findings = (data.inspection && data.inspection.findings) || [];
  $("san-findings-wrap").style.display = findings.length ? "block" : "none";
  fillList("san-findings", findings, f => `[${f.severity}] linha ${f.line_no} ${f.category}: ${f.excerpt}`);
});

$("btn-copy-san").addEventListener("click", async () => {
  if (!$("san-output").value) return;
  await navigator.clipboard.writeText($("san-output").value);
  setStatus("san-status", "Saída sanitizada copiada para o clipboard.", true);
});

// Rehydrate
$("btn-rehydrate").addEventListener("click", async () => {
  const { ok, data } = await postJSON("/api/rehydrate", {
    case_id: $("reh-case").value.trim(),
    password: $("reh-pw").value,
    text: $("reh-input").value,
    format: $("reh-format").value,
  });
  if (!ok) return setStatus("reh-status", data.error || "Erro na re-hidratação.", false);
  setStatus("reh-status", `Re-hidratado localmente (${data.restored_count} substituições).`, true);
  $("reh-results").style.display = "block";
  $("reh-output").value = data.restored_text;
});

// Audit & cases
$("btn-audit-verify").addEventListener("click", async () => {
  const res = await fetch("/api/audit/verify");
  const data = await res.json();
  setStatus("aud-status", data.message, data.valid);
});

async function loadCases() {
  const res = await fetch("/api/cases");
  const data = await res.json();
  const tbody = $("cases-table").querySelector("tbody");
  tbody.innerHTML = "";
  (data.cases || []).forEach(c => {
    const tr = document.createElement("tr");
    tr.innerHTML = `<td>${c.case_id}</td><td>${c.size_bytes} B</td><td>${c.modified_utc}</td><td>${c.format}</td>`;
    const td = document.createElement("td");
    const btn = document.createElement("button");
    btn.className = "btn btn-danger"; btn.textContent = "Purge";
    btn.addEventListener("click", async () => {
      if (!confirm(`Eliminar definitivamente o cofre '${c.case_id}'?`)) return;
      const r = await postJSON("/api/cases/purge", { case_id: c.case_id, confirm: true });
      setStatus("aud-status", r.data.message || r.data.error, r.ok);
      loadCases();
    });
    td.appendChild(btn); tr.appendChild(td); tbody.appendChild(tr);
  });
}
$("btn-refresh-cases").addEventListener("click", loadCases);
</script>
</body>
</html>
"""


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _load_terms_from_text(raw: str | None):
    if not raw or not raw.strip():
        return None
    import tempfile
    with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", encoding="utf-8", delete=False) as tmp:
        tmp.write(raw)
        tmp.flush()
        return Path(tmp.name)


def create_app(base_dir: Path | None = None, *, disable_csrf_for_tests: bool = False) -> Flask:
    app = Flask(__name__)
    app.config["SECRET_KEY"] = secrets.token_hex(32)
    app.config["MAX_CONTENT_LENGTH"] = MAX_PAYLOAD_BYTES
    app.config["SESSION_COOKIE_HTTPONLY"] = True
    app.config["SESSION_COOKIE_SAMESITE"] = "Strict"
    vault_root = (base_dir or default_vault_dir()).resolve()
    audit_path = default_audit_path(vault_root)

    @app.after_request
    def _security_headers(resp: Response) -> Response:
        resp.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self' 'unsafe-inline'; "
            "style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'self'"
        )
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Cache-Control"] = "no-store"
        return resp

    def _check_csrf() -> bool:
        if disable_csrf_for_tests:
            return True
        expected = session.get("csrf_token")
        provided = request.headers.get("X-CSRF-Token", "")
        return bool(expected and secrets.compare_digest(str(expected), str(provided)))

    @app.get("/")
    def index() -> str:
        if "csrf_token" not in session:
            session["csrf_token"] = secrets.token_urlsafe(32)
        return render_template_string(
            _DASHBOARD_HTML,
            version=__version__,
            csrf_token=session["csrf_token"],
        )

    @app.get("/api/health")
    def api_health() -> Response:
        return jsonify({"status": "ok", "version": __version__, "mode": "local-offline"})

    @app.post("/api/triage")
    def api_triage() -> tuple[Response, int]:
        if not _check_csrf():
            return jsonify({"error": "Invalid or missing CSRF token."}), 403
        body = request.get_json(silent=True) or {}
        text = str(body.get("text", ""))
        fmt = str(body.get("format", "auto"))
        if not text.strip():
            return jsonify({"error": "Empty log payload."}), 400
        result = analyze_immediate(text, format_hint=fmt)
        return jsonify(result.to_dict()), 200

    @app.post("/api/inspect")
    def api_inspect() -> tuple[Response, int]:
        if not _check_csrf():
            return jsonify({"error": "Invalid or missing CSRF token."}), 403
        body = request.get_json(silent=True) or {}
        text = str(body.get("text", ""))
        strict = bool(body.get("strict", False))
        terms_path = _load_terms_from_text(body.get("custom_terms"))
        try:
            report = inspect_text(text, custom_terms_path=terms_path, strict=strict)
        finally:
            if terms_path and terms_path.exists():
                terms_path.unlink(missing_ok=True)
        return jsonify(report.to_dict()), 200 if report.passed else 422

    @app.post("/api/sanitize")
    def api_sanitize() -> tuple[Response, int]:
        if not _check_csrf():
            return jsonify({"error": "Invalid or missing CSRF token."}), 403
        body = request.get_json(silent=True) or {}
        case_id = str(body.get("case_id", "")).strip()
        password = str(body.get("password", ""))
        text = str(body.get("text", ""))
        fmt = str(body.get("format", "auto"))
        strict = bool(body.get("strict", True))
        retention_days = int(body.get("retention_days", DEFAULT_RETENTION_DAYS))

        if not case_id:
            return jsonify({"error": "Preenche o campo 'ID do Caso' (ex.: USB-2026-001). O texto a cinzento é apenas exemplo."}), 400
        if not password:
            return jsonify({"error": "Preenche o campo 'Palavra-passe do Cofre' (mín. 12 caracteres)."}), 400
        if not text.strip():
            return jsonify({"error": "Empty input text."}), 400

        terms_path = _load_terms_from_text(body.get("custom_terms"))
        try:
            vault = VaultData.new(case_id, retention_days=retention_days) if not vault_exists(case_id, vault_root) else load_vault(case_id, password, vault_root)
            sanitizer = Sanitizer(vault, custom_terms_path=terms_path)
            actual_fmt = detect_json_format(text) if fmt == "auto" else fmt
            if actual_fmt in ("json", "ndjson"):
                sanitized, stats = sanitize_json_text(text, sanitizer, mode=actual_fmt, pretty=True)
            else:
                sanitized, stats = sanitizer.sanitize_text(text)

            report = inspect_text(sanitized, custom_terms_path=terms_path, strict=strict)
            if strict and not report.passed:
                append_audit_event(
                    audit_path, "web_sanitize", case_id, "BLOCKED_LEAK_DETECTED",
                    {"findings": len(report.findings), "redacted_secrets": stats.redacted_secrets},
                )
                return jsonify({
                    "error": "Residual sensitive pattern detected (--strict blocked output).",
                    "redacted_secrets": stats.redacted_secrets,
                    "inspection": report.to_dict(),
                }), 422

            save_vault(vault, password, vault_root)
            digest = _sha256_text(sanitized)
            append_audit_event(
                audit_path, "web_sanitize", case_id, "OK" if report.passed else "WARN",
                {
                    "format": actual_fmt,
                    "sanitized_sha256": digest,
                    "redacted_secrets": stats.redacted_secrets,
                    "inspection_findings": len(report.findings),
                },
            )
            return jsonify({
                "format": actual_fmt,
                "sanitized_text": sanitized,
                "sanitized_sha256": digest,
                "redacted_secrets": stats.redacted_secrets,
                "reversible_replacements": stats.reversible_replacements,
                "inspection": report.to_dict(),
            }), 200
        except json.JSONDecodeError:
            return jsonify({"error": "Invalid JSON/NDJSON input syntax."}), 400
        except VaultAuthError:
            return jsonify({"error": "Vault decryption failed: wrong password, corrupted vault, or case ID mismatch."}), 400
        except VaultValidationError:
            return jsonify({"error": "Invalid case ID, weak password (minimum 12 characters), or expired vault retention."}), 400
        except VaultError:
            return jsonify({"error": "Vault operation failed. Verify case ID and vault state."}), 400
        finally:
            if terms_path and terms_path.exists():
                terms_path.unlink(missing_ok=True)

    @app.post("/api/rehydrate")
    def api_rehydrate() -> tuple[Response, int]:
        if not _check_csrf():
            return jsonify({"error": "Invalid or missing CSRF token."}), 403
        body = request.get_json(silent=True) or {}
        case_id = str(body.get("case_id", "")).strip()
        password = str(body.get("password", ""))
        text = str(body.get("text", ""))
        fmt = str(body.get("format", "auto"))
        if not text.strip():
            return jsonify({"error": "Empty text to rehydrate."}), 400
        try:
            vault = load_vault(case_id, password, vault_root)
            actual_fmt = detect_json_format(text) if fmt == "auto" else fmt
            if actual_fmt in ("json", "ndjson"):
                restored, count = rehydrate_json_text(text, vault, mode=actual_fmt, pretty=True)
            else:
                restored, count = rehydrate_text(text, vault)
            append_audit_event(
                audit_path, "web_rehydrate", case_id, "OK",
                {"format": actual_fmt, "restored_count": count, "output_sha256": _sha256_text(restored)},
            )
            return jsonify({"restored_text": restored, "restored_count": count, "format": actual_fmt}), 200
        except json.JSONDecodeError:
            return jsonify({"error": "Invalid JSON/NDJSON input syntax."}), 400
        except VaultAuthError:
            return jsonify({"error": "Vault decryption failed: wrong password, corrupted vault, or case ID mismatch."}), 400
        except VaultValidationError:
            return jsonify({"error": "Invalid case ID or expired vault retention."}), 400
        except VaultError:
            return jsonify({"error": "Vault load failed. Verify case ID and password."}), 400

    @app.get("/api/cases")
    def api_cases() -> Response:
        return jsonify({"cases": list_cases(vault_root)})

    @app.post("/api/cases/purge")
    def api_purge() -> tuple[Response, int]:
        if not _check_csrf():
            return jsonify({"error": "Invalid or missing CSRF token."}), 403
        body = request.get_json(silent=True) or {}
        case_id = str(body.get("case_id", "")).strip()
        if not body.get("confirm"):
            return jsonify({"error": "Confirmation flag required."}), 400
        try:
            removed = purge_case(case_id, vault_root)
        except VaultValidationError:
            return jsonify({"error": "Invalid case ID."}), 400
        except VaultError:
            return jsonify({"error": "Unable to purge vault."}), 400
        append_audit_event(audit_path, "web_purge", case_id, "OK" if removed else "NOT_FOUND", {})
        if not removed:
            return jsonify({"error": "Requested case not found."}), 404
        return jsonify({"message": "Vault overwritten and deleted."}), 200

    @app.get("/api/audit/verify")
    def api_audit_verify() -> Response:
        ok, count, msg = verify_audit_chain(audit_path)
        return jsonify({"valid": ok, "entry_count": count, "message": msg})

    return app


def run_server(host: str = "127.0.0.1", port: int = 8443, base_dir: Path | None = None) -> None:
    app = create_app(base_dir=base_dir)
    app.run(host=host, port=port, debug=False, use_reloader=False)
