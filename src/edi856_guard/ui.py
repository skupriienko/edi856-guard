"""Zero-build strict-CSP Web UI assets (HTML5, CSS, and DOM-safe JS)."""

from __future__ import annotations

UI_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>EDI 856 ASN Guard — Pre-Flight Compliance &amp; GS1 Validator</title>
  <link rel="stylesheet" href="/ui.css">
</head>
<body>
  <header class="site-header">
    <div class="container header-inner">
      <div>
        <h1>EDI 856 ASN Guard</h1>
        <p class="subtitle">Zero-deviation ASC X12 856, GS1 Mod-10 SSCC-18/GTIN, and Retailer SQEP Pre-Flight Gate</p>
      </div>
      <span class="badge">v1.0.0</span>
    </div>
  </header>

  <main class="container main-grid">
    <section class="card" aria-labelledby="input-heading">
      <h2 id="input-heading">1. Paste or Drop X12 856 ASN</h2>
      <div class="controls-row">
        <label for="retailer-select">Retailer Profile</label>
        <select id="retailer-select" name="retailer">
          <option value="walmart_sqep">Walmart SQEP</option>
          <option value="target">Target</option>
          <option value="kroger">Kroger</option>
          <option value="homedepot">Home Depot</option>
          <option value="generic">Generic ASC X12</option>
        </select>
      </div>

      <div id="drop-zone" class="drop-zone" tabindex="0">
        <label for="edi-input">X12 Payload</label>
        <textarea
          id="edi-input"
          rows="12"
          placeholder="Paste raw ASC X12 856 here or drop a .edi / .x12 file..."
        ></textarea>
      </div>

      <div class="button-row">
        <button id="btn-validate" type="button" class="btn-primary">Validate 856 ASN</button>
        <button id="btn-sample-valid" type="button" class="btn-secondary">Load Sample Valid 856</button>
        <button id="btn-sample-broken" type="button" class="btn-secondary">Load Sample Broken 856</button>
      </div>
    </section>

    <section class="card" aria-labelledby="results-heading" aria-live="polite">
      <h2 id="results-heading">2. Compliance Verdict &amp; Remediation</h2>
      <div id="verdict-banner" class="verdict-banner verdict-neutral">
        <strong id="verdict-status">Awaiting X12 Input</strong>
        <span id="verdict-meta">Select a sample or paste an 856 ASN to run pre-flight checks.</span>
      </div>

      <div class="metrics-grid">
        <div class="metric-box">
          <span class="metric-label">Chargeback Risk Prevented</span>
          <strong id="metric-risk" class="metric-value">$0.00</strong>
        </div>
        <div class="metric-box">
          <span class="metric-label">HL Segments</span>
          <strong id="metric-hl" class="metric-value">0</strong>
        </div>
        <div class="metric-box">
          <span class="metric-label">SSCC-18 Marks</span>
          <strong id="metric-sscc" class="metric-value">0</strong>
        </div>
      </div>

      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Severity</th>
              <th>Code</th>
              <th>Segment</th>
              <th>Issue &amp; Remediation</th>
              <th>Risk</th>
            </tr>
          </thead>
          <tbody id="findings-body">
            <tr>
              <td colspan="5" class="empty-cell">No findings yet.</td>
            </tr>
          </tbody>
        </table>
      </div>
    </section>
  </main>

  <footer class="site-footer">
    <div class="container">
      <p>EDI 856 ASN Guard &mdash; Apache-2.0 Seed (&lt;200 employees) &amp; Commercial Production Tier.</p>
    </div>
  </footer>

  <script src="/ui.js" defer></script>
</body>
</html>
"""

UI_CSS = """:root {
  --bg: #f8fafc;
  --surface: #ffffff;
  --text: #0f172a;
  --muted: #475569;
  --border: #cbd5e1;
  --primary: #1d4ed8;
  --primary-hover: #1e40af;
  --pass-bg: #dcfce7;
  --pass-text: #14532d;
  --fail-bg: #fee2e2;
  --fail-text: #7f1d1d;
  --neutral-bg: #e2e8f0;
  --neutral-text: #1e293b;
}

* {
  box-sizing: border-box;
}

body {
  margin: 0;
  font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
  background: var(--bg);
  color: var(--text);
  line-height: 1.5;
}

.container {
  max-width: 1160px;
  margin: 0 auto;
  padding: 0 1rem;
}

.site-header {
  background: #0f172a;
  color: #ffffff;
  padding: 1.25rem 0;
}

.header-inner {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 1rem;
}

.site-header h1 {
  margin: 0;
  font-size: 1.5rem;
}

.subtitle {
  margin: 0.25rem 0 0;
  color: #cbd5e1;
  font-size: 0.95rem;
}

.badge {
  background: #1d4ed8;
  color: #ffffff;
  padding: 0.25rem 0.6rem;
  border-radius: 999px;
  font-size: 0.85rem;
  font-weight: 600;
}

.main-grid {
  display: grid;
  grid-template-columns: 1fr;
  gap: 1.25rem;
  padding: 1.5rem 1rem;
}

@media (min-width: 900px) {
  .main-grid {
    grid-template-columns: 1fr 1.15fr;
  }
}

.card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 1.25rem;
}

.card h2 {
  margin-top: 0;
  font-size: 1.15rem;
}

.controls-row {
  display: flex;
  align-items: center;
  gap: 0.75rem;
  margin-bottom: 0.75rem;
}

label {
  font-weight: 600;
  font-size: 0.9rem;
}

select, textarea {
  width: 100%;
  padding: 0.55rem;
  border: 1px solid var(--border);
  border-radius: 6px;
  font-size: 0.9rem;
  color: var(--text);
  background: var(--surface);
}

textarea {
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  resize: vertical;
  margin-top: 0.35rem;
}

.drop-zone {
  margin-bottom: 0.9rem;
}

.button-row {
  display: flex;
  flex-wrap: wrap;
  gap: 0.5rem;
}

button {
  cursor: pointer;
  border: 1px solid transparent;
  border-radius: 6px;
  padding: 0.55rem 0.9rem;
  font-weight: 600;
  font-size: 0.9rem;
}

.btn-primary {
  background: var(--primary);
  color: #ffffff;
}

.btn-primary:hover {
  background: var(--primary-hover);
}

.btn-secondary {
  background: #e2e8f0;
  color: #0f172a;
  border-color: var(--border);
}

.verdict-banner {
  display: flex;
  flex-direction: column;
  padding: 0.85rem 1rem;
  border-radius: 6px;
  margin-bottom: 1rem;
}

.verdict-neutral {
  background: var(--neutral-bg);
  color: var(--neutral-text);
}

.verdict-pass {
  background: var(--pass-bg);
  color: var(--pass-text);
}

.verdict-fail {
  background: var(--fail-bg);
  color: var(--fail-text);
}

.metrics-grid {
  display: grid;
  grid-template-columns: repeat(3, 1fr);
  gap: 0.75rem;
  margin-bottom: 1rem;
}

.metric-box {
  border: 1px solid var(--border);
  border-radius: 6px;
  padding: 0.65rem;
}

.metric-label {
  display: block;
  font-size: 0.78rem;
  color: var(--muted);
}

.metric-value {
  font-size: 1.15rem;
}

.table-wrap {
  overflow-x: auto;
}

table {
  width: 100%;
  border-collapse: collapse;
  font-size: 0.85rem;
}

th, td {
  border-bottom: 1px solid var(--border);
  text-align: left;
  padding: 0.5rem;
  vertical-align: top;
}

.empty-cell {
  text-align: center;
  color: var(--muted);
}

.site-footer {
  padding: 1rem 0 2rem;
  color: var(--muted);
  font-size: 0.85rem;
}
"""

UI_JS = """(function () {
  "use strict";

  const SAMPLE_VALID =
    "ISA*00*          *00*          *ZZ*VENDOR01       *ZZ*WALMART        *261127*1200*U*00401*000000001*0*P*>~\\n" +
    "GS*SH*VENDOR01*WALMART*20261127*1200*1*X*004010~\\n" +
    "ST*856*0001~\\n" +
    "BSN*00*SHIP-VALID-01*20261127*1200*0001~\\n" +
    "HL*1**S*1~\\n" +
    "TD1*CTN*10****G*125.5*LB~\\n" +
    "TD5*B*2*SCAC*M~\\n" +
    "REF*BM*BOL998877~\\n" +
    "DTM*011*20261127~\\n" +
    "DTM*017*20261130~\\n" +
    "N1*SF*ACME WAREHOUSE*92*WH01~\\n" +
    "N1*ST*WALMART DC 6012*92*6012~\\n" +
    "HL*2*1*O*1~\\n" +
    "PRF*PO123456~\\n" +
    "HL*3*2*P*1~\\n" +
    "MAN*GM*00006141410000000018~\\n" +
    "HL*4*3*I*0~\\n" +
    "LIN*1*UP*036000291452~\\n" +
    "SN1*1*24*EA~\\n" +
    "CTT*4~\\n" +
    "SE*19*0001~\\n" +
    "GE*1*1~\\n" +
    "IEA*1*000000001~";

  const SAMPLE_BROKEN =
    "ISA*00*          *00*          *ZZ*VENDOR01       *ZZ*WALMART        *261127*1200*U*00401*000000001*0*P*>~\\n" +
    "GS*SH*VENDOR01*WALMART*20261127*1200*1*X*004010~\\n" +
    "ST*856*0001~\\n" +
    "BSN*00*TBD*20261127*1200*0001~\\n" +
    "HL*1**S*1~\\n" +
    "HL*2*1*P*0~\\n" +
    "MAN*GM*00006141410000000019~\\n" +
    "CTT*9~\\n" +
    "SE*7*0001~\\n" +
    "GE*1*1~\\n" +
    "IEA*1*000000001~";

  const inputEl = document.getElementById("edi-input");
  const retailerEl = document.getElementById("retailer-select");
  const verdictBanner = document.getElementById("verdict-banner");
  const verdictStatus = document.getElementById("verdict-status");
  const verdictMeta = document.getElementById("verdict-meta");
  const metricRisk = document.getElementById("metric-risk");
  const metricHl = document.getElementById("metric-hl");
  const metricSscc = document.getElementById("metric-sscc");
  const findingsBody = document.getElementById("findings-body");

  function clearChildren(node) {
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function renderFindings(findings) {
    clearChildren(findingsBody);
    if (!findings || findings.length === 0) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 5;
      td.className = "empty-cell";
      td.textContent = "Zero compliance errors detected.";
      tr.appendChild(td);
      findingsBody.appendChild(tr);
      return;
    }
    findings.forEach(function (item) {
      const tr = document.createElement("tr");

      const tdSev = document.createElement("td");
      tdSev.textContent = item.severity;
      tr.appendChild(tdSev);

      const tdCode = document.createElement("td");
      tdCode.textContent = item.code;
      tr.appendChild(tdCode);

      const tdSeg = document.createElement("td");
      tdSeg.textContent = item.element_id ? item.segment_id + " (" + item.element_id + ")" : item.segment_id;
      tr.appendChild(tdSeg);

      const tdMsg = document.createElement("td");
      tdMsg.textContent = item.message + " Fix: " + item.remediation;
      tr.appendChild(tdMsg);

      const tdRisk = document.createElement("td");
      tdRisk.textContent = "$" + Number(item.chargeback_risk_usd || 0).toFixed(2);
      tr.appendChild(tdRisk);

      findingsBody.appendChild(tr);
    });
  }

  async function runValidation() {
    const ediText = inputEl.value.trim();
    if (!ediText) {
      return;
    }
    const resp = await fetch("/v1/validate/856", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        edi_text: ediText,
        retailer: retailerEl.value
      })
    });
    const data = await resp.json();
    if (!resp.ok) {
      verdictBanner.className = "verdict-banner verdict-fail";
      verdictStatus.textContent = "Validation Error (" + resp.status + ")";
      verdictMeta.textContent = data.detail || "Request failed";
      return;
    }
    verdictBanner.className = data.passed ? "verdict-banner verdict-pass" : "verdict-banner verdict-fail";
    verdictStatus.textContent = data.passed ? "PASS — Ready for Retailer EDI" : "FAIL — Chargeback Risk Detected";
    verdictMeta.textContent = "Shipment ID: " + (data.shipment_id || "N/A") + " | Profile: " + data.retailer;
    metricRisk.textContent = "$" + Number(data.estimated_chargeback_prevented_usd || 0).toFixed(2);
    metricHl.textContent = String(data.hl_count || 0);
    metricSscc.textContent = String((data.sscc18_list || []).length);
    renderFindings(data.findings || []);
  }

  document.getElementById("btn-validate").addEventListener("click", runValidation);
  document.getElementById("btn-sample-valid").addEventListener("click", function () {
    inputEl.value = SAMPLE_VALID;
    runValidation();
  });
  document.getElementById("btn-sample-broken").addEventListener("click", function () {
    inputEl.value = SAMPLE_BROKEN;
    runValidation();
  });

  const dropZone = document.getElementById("drop-zone");
  dropZone.addEventListener("dragover", function (evt) {
    evt.preventDefault();
  });
  dropZone.addEventListener("drop", function (evt) {
    evt.preventDefault();
    if (evt.dataTransfer && evt.dataTransfer.files && evt.dataTransfer.files.length > 0) {
      const file = evt.dataTransfer.files[0];
      file.text().then(function (content) {
        inputEl.value = content;
        runValidation();
      });
    }
  });
})();
"""
