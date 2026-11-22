"""Inject the Privacy Lab tab into test_console.html without breaking HTML entities."""
import re

path = r"c:\Programs\Hackathon\Atria\completed\Privis\ingestion-service\test_console.html"

with open(path, "r", encoding="utf-8") as f:
    html = f.read()

# 1. Add Privacy Lab tab button after "Decrypt Logs" button
old_btn = '<button class="tab-btn" onclick="switchTab(\'decrypt\')">🔓 Decrypt Logs</button>\n</div>'
new_btn = '''<button class="tab-btn" onclick="switchTab('decrypt')">🔓 Decrypt Logs</button>
  <button class="tab-btn" onclick="switchTab('privacy-lab')" style="color:#a78bfa; border-bottom-color:transparent;">🔬 Privacy Lab</button>
</div>'''

if old_btn in html:
    html = html.replace(old_btn, new_btn, 1)
    print("✓ Tab button added")
else:
    print("✗ Could not find Decrypt Logs button — raw bytes check:")
    idx = html.find("Decrypt Logs")
    print(repr(html[idx-100:idx+100]))

# 2. Add Privacy Lab panel + JS before closing </body>
PRIVACY_LAB_HTML = '''
<!-- ============================================================
     TAB: PRIVACY LAB
     ============================================================ -->
<div class="tab-panel" id="tab-privacy-lab">
  <div style="background:#1a0a2e; border:1px solid #a78bfa44; border-radius:8px; padding:12px 16px; margin-bottom:18px;">
    <strong style="color:#a78bfa;">🔬 Privacy Lab — Synthetic Data Privacy Demonstration</strong><br>
    <span style="font-size:0.82rem; color:#94a3b8;">
      All data generated here is <strong>100% fictional</strong>. No real credentials, customer data,
      or machine secrets are used. This demonstrates the full pipeline:
      <em>Synthetic Secrets → Local Detection → Redaction → AES-256-GCM → HTTPS → PostgreSQL</em>
    </span>
  </div>

  <div class="grid">
    <!-- Config card -->
    <div class="card">
      <h2 style="color:#a78bfa;">⚙️ Demo Configuration</h2>
      <div class="form-group">
        <label>API Key (Collector)</label>
        <input id="lab-api-key" type="password" placeholder="Paste collector API key (from Collectors tab)">
      </div>
      <div class="form-group">
        <label>Collector ID</label>
        <input id="lab-col-id" placeholder="col-...">
      </div>
      <div class="form-group">
        <label>Server URL</label>
        <input id="lab-server-url" placeholder="http://localhost:8000">
      </div>
      <div style="display:flex; gap:8px; margin-top:12px;">
        <button onclick="prefillLabFromSession()" style="background:#334155; color:#f8fafc; font-size:0.82rem;">
          ⟳ Auto-fill from session
        </button>
        <button onclick="runPrivacyDemo()" style="background:#7c3aed;">
          ▶ Run Privacy Demo
        </button>
      </div>
    </div>

    <!-- Status card -->
    <div class="card" id="lab-status-card">
      <h2 style="color:#a78bfa;">📊 Pipeline Status</h2>
      <div id="lab-status" style="color:#94a3b8; font-size:0.88rem;">
        Click "Run Privacy Demo" to start the demonstration.
      </div>
    </div>
  </div>

  <!-- Step-by-step results -->
  <div class="grid" id="lab-steps" style="display:none;">

    <!-- Step 1: Raw synthetic logs -->
    <div class="card">
      <h3>⚠️ STEP 1 — Synthetic Raw Input <span style="font-size:0.72rem; background:#7c3aed33; color:#a78bfa; padding:2px 8px; border-radius:4px;">SYNTHETIC TEST DATA</span></h3>
      <div style="font-size:0.78rem; color:#f59e0b; margin-bottom:6px;">Contains fictional passwords, API keys, tokens, emails — BEFORE redaction</div>
      <pre id="lab-raw-logs" style="max-height:220px; overflow-y:auto; font-size:0.76rem; color:#fbbf24; white-space:pre-wrap;"></pre>
    </div>

    <!-- Step 2: Redaction results -->
    <div class="card">
      <h3>🛡️ STEP 2 — Detection &amp; Redaction Results</h3>
      <div id="lab-redaction-summary" style="margin-bottom:10px; font-size:0.88rem;"></div>
      <pre id="lab-redacted-logs" style="max-height:220px; overflow-y:auto; font-size:0.76rem; color:#22c55e; white-space:pre-wrap;"></pre>
    </div>

    <!-- Step 3: Encryption -->
    <div class="card">
      <h3>🔐 STEP 3 — AES-256-GCM Encryption</h3>
      <div id="lab-encryption-info" style="font-size:0.88rem;"></div>
    </div>

    <!-- Step 4: Egress payload -->
    <div class="card">
      <h3>📤 STEP 4 — Egress Payload Preview</h3>
      <div id="lab-egress-info" style="font-size:0.88rem;"></div>
    </div>

    <!-- Step 5: Ingestion response -->
    <div class="card">
      <h3>✅ STEP 5 — Actual Ingestion Response</h3>
      <pre id="lab-ingestion-response" style="font-size:0.82rem; white-space:pre-wrap;"></pre>
    </div>

    <!-- Step 6: Rejection case -->
    <div class="card">
      <h3>🚫 STEP 6 — Security Rejection Case</h3>
      <div style="font-size:0.78rem; color:#94a3b8; margin-bottom:6px;">
        Directly submitted forbidden <code>password</code> field — should receive HTTP 422
      </div>
      <pre id="lab-rejection-response" style="font-size:0.82rem; white-space:pre-wrap;"></pre>
    </div>

    <!-- Audit record -->
    <div class="card full-width">
      <h3>🗂️ Privacy Audit Record</h3>
      <div style="font-size:0.78rem; color:#94a3b8; margin-bottom:6px;">
        Original secret values are NEVER stored in the audit record — only field names and counts.
      </div>
      <pre id="lab-audit-record" style="font-size:0.82rem; white-space:pre-wrap; color:#a78bfa;"></pre>
    </div>

  </div>
</div>

<script>
// ============================================================
// PRIVACY LAB
// ============================================================
function prefillLabFromSession() {
  if (SESSION.apiKey) document.getElementById('lab-api-key').value = SESSION.apiKey;
  if (SESSION.collectorId) document.getElementById('lab-col-id').value = SESSION.collectorId;
  const baseUrl = document.getElementById('server-url').value || 'http://localhost:8000';
  document.getElementById('lab-server-url').value = baseUrl;
}

function labStatus(msg, color) {
  document.getElementById('lab-status').innerHTML =
    `<span style="color:${color || '#94a3b8'}">${msg}</span>`;
}

function pill(ok, trueLabel, falseLabel) {
  const label = ok ? trueLabel : falseLabel;
  const bg    = ok ? '#166534' : '#7f1d1d';
  const fg    = ok ? '#22c55e' : '#ef4444';
  return `<span style="background:${bg}; color:${fg}; padding:2px 10px; border-radius:4px; font-size:0.78rem; font-weight:700;">${label}</span>`;
}

async function runPrivacyDemo() {
  const apiKey    = document.getElementById('lab-api-key').value.trim();
  const colId     = document.getElementById('lab-col-id').value.trim();
  const serverUrl = document.getElementById('lab-server-url').value.trim() || 'http://localhost:8000';

  if (!apiKey) return labStatus('⚠️ Set an API key first (use Auto-fill or paste it)', '#f59e0b');
  if (!colId)  return labStatus('⚠️ Set a Collector ID', '#f59e0b');

  labStatus('⏳ Running privacy pipeline... (this may take 5–15 seconds)', '#38bdf8');
  document.getElementById('lab-steps').style.display = 'none';

  const r = await api('POST', '/api/v1/privacy-demo', {
    server_url   : serverUrl,
    collector_id : colId,
    api_key      : apiKey,
  }, true);

  if (!r.ok) {
    labStatus(`❌ Demo failed: ${JSON.stringify(r.data)}`, '#ef4444');
    return;
  }

  const d = r.data;
  document.getElementById('lab-steps').style.display = 'grid';

  // ── Step 1: raw logs ──────────────────────────────────────
  document.getElementById('lab-raw-logs').textContent =
    JSON.stringify(d.raw_logs || [], null, 2);

  // ── Step 2: redaction ─────────────────────────────────────
  const secretsFound = d.secrets_found || 0;
  const leaked       = d.secrets_leaked_after_redaction;
  document.getElementById('lab-redaction-summary').innerHTML = `
    <div style="display:flex; gap:12px; flex-wrap:wrap; margin-bottom:8px;">
      <div>Secrets detected &amp; redacted: <strong style="color:#22c55e;">${secretsFound}</strong></div>
      <div>Plaintext in raw: ${pill(d.secrets_present_in_raw, '✓ Present (expected)', '✗ None found')}</div>
      <div>After redaction: ${pill(!leaked, '✓ All Redacted', '✗ Leaked!')}</div>
    </div>
    <div style="font-size:0.78rem; color:#94a3b8;">
      Triggered fields: <code>${(d.redaction_audit?.triggered_field_names || []).join(', ')}</code>
    </div>
  `;
  document.getElementById('lab-redacted-logs').textContent =
    JSON.stringify(d.redacted_logs || [], null, 2);

  // ── Step 3: encryption ────────────────────────────────────
  const enc = d.encryption || {};
  document.getElementById('lab-encryption-info').innerHTML = `
    <table style="width:100%; border-collapse:collapse; font-size:0.84rem;">
      <tr><td style="color:#94a3b8; padding:4px 0; width:50%;">Algorithm</td>
          <td><strong>${enc.algorithm || 'AES-256-GCM'}</strong></td></tr>
      <tr><td style="color:#94a3b8; padding:4px 0;">Key ID</td>
          <td><code>${enc.key_id || '-'}</code></td></tr>
      <tr><td style="color:#94a3b8; padding:4px 0;">Nonce (IV)</td>
          <td><code style="font-size:0.76rem;">${enc.nonce_preview || '-'}</code></td></tr>
      <tr><td style="color:#94a3b8; padding:4px 0;">Ciphertext preview</td>
          <td><code style="font-size:0.76rem;">${enc.cipher_preview || '-'}</code></td></tr>
      <tr><td style="color:#94a3b8; padding:4px 0;">Round-trip decrypt</td>
          <td>${pill(enc.decryption_ok, '✓ PASS', '✗ FAIL')}</td></tr>
      <tr><td style="color:#94a3b8; padding:4px 0;">Key transmitted?</td>
          <td>${pill(!enc.key_transmitted, '✓ Never transmitted', '✗ Transmitted!')}</td></tr>
    </table>
  `;

  // ── Step 4: egress ────────────────────────────────────────
  const eg = d.egress_payload_preview || {};
  document.getElementById('lab-egress-info').innerHTML = `
    <table style="width:100%; border-collapse:collapse; font-size:0.84rem;">
      <tr><td style="color:#94a3b8; padding:4px 0; width:50%;">Payload ID</td>
          <td><code style="font-size:0.76rem;">${eg.payload_id || '-'}</code></td></tr>
      <tr><td style="color:#94a3b8; padding:4px 0;">Schema version</td>
          <td><strong>${eg.schema_version || '2.0'}</strong></td></tr>
      <tr><td style="color:#94a3b8; padding:4px 0;">Log bundle mode</td>
          <td><code>${eg.logs_mode || '-'}</code></td></tr>
      <tr><td style="color:#94a3b8; padding:4px 0;">Payload size</td>
          <td>${(eg.size_bytes || 0).toLocaleString()} bytes</td></tr>
      <tr><td style="color:#94a3b8; padding:4px 0;">Raw secrets in egress?</td>
          <td>${pill(!eg.raw_secrets_in_egress, '✓ None — only ciphertext', '✗ Secrets leaked!')}</td></tr>
      <tr><td style="color:#94a3b8; padding:4px 0;">Cipher preview</td>
          <td><code style="font-size:0.72rem; word-break:break-all;">${eg.logs_cipher_preview || '-'}</code></td></tr>
    </table>
  `;

  // ── Step 5: ingestion response ────────────────────────────
  const ing = d.ingestion_response || {};
  const ingColor = ing.success ? '#22c55e' : '#ef4444';
  document.getElementById('lab-ingestion-response').innerHTML =
    `<span style="color:${ingColor};">HTTP ${ing.http_status} — ${ing.success ? '✅ ACCEPTED' : '❌ FAILED'}</span>\n` +
    JSON.stringify(ing.body, null, 2);

  // ── Step 6: rejection ─────────────────────────────────────
  const rej = d.rejection_case || {};
  const rejColor = rej.correctly_rejected ? '#22c55e' : '#ef4444';
  document.getElementById('lab-rejection-response').innerHTML =
    `<span style="color:${rejColor};">HTTP ${rej.http_status} — ${rej.correctly_rejected ? '✅ CORRECTLY REJECTED (422)' : '❌ UNEXPECTED'}</span>\n` +
    JSON.stringify(rej.body, null, 2);

  // ── Audit record ──────────────────────────────────────────
  document.getElementById('lab-audit-record').textContent =
    JSON.stringify(d.redaction_audit || {}, null, 2);

  // Final status
  const allGood = !leaked && !eg.raw_secrets_in_egress && ing.success && rej.correctly_rejected && enc.decryption_ok;
  labStatus(
    allGood
      ? '✅ Full pipeline verified — secrets stayed local, only ciphertext reached cloud'
      : '⚠️ Pipeline complete with warnings — review individual steps above',
    allGood ? '#22c55e' : '#f59e0b'
  );
}
</script>
'''

# Insert the Privacy Lab HTML before </body>
html = html.replace("</body>", PRIVACY_LAB_HTML + "\n</body>", 1)

with open(path, "w", encoding="utf-8") as f:
    f.write(html)

print("✓ test_console.html updated with Privacy Lab tab")
print(f"  File size: {len(html):,} bytes")
