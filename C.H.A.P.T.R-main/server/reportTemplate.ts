import type { AttackChain, RiskLevel } from '../shared/types.js';

export function escapeHtml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function riskPalette(level: RiskLevel): { fg: string; bg: string; border: string } {
  switch (level) {
    case 'CRITICAL':
      return { fg: '#b91c1c', bg: '#fef2f2', border: '#fecaca' };
    case 'HIGH':
      return { fg: '#c2410c', bg: '#fff7ed', border: '#fed7aa' };
    case 'MEDIUM':
      return { fg: '#a16207', bg: '#fefce8', border: '#fde047' };
    default:
      return { fg: '#0f766e', bg: '#f0fdfa', border: '#99f6e4' };
  }
}

export function renderIncidentReportHtml(chain: AttackChain): string {
  const palette = riskPalette(chain.risk_level);
  const generatedAt = new Date().toISOString().replace('T', ' ').replace(/\.\d+Z$/, ' UTC');
  const firstSeen = chain.first_seen.replace('T', ' ').replace(/\.\d+Z$/, ' UTC');
  const lastSeen = chain.last_seen.replace('T', ' ').replace(/\.\d+Z$/, ' UTC');
  const mitreList = chain.mitre_techniques.length > 0 ? chain.mitre_techniques.join(', ') : 'None';

  const rowsHtml = chain.events
    .map((ev) => {
      const ts = ev.timestamp.replace('T', ' ').replace(/\.\d+Z$/, 'Z');
      const flowLine = ev.flow_id ? `<div class="meta-sub mono">flow_id: ${escapeHtml(ev.flow_id)}</div>` : '';
      return `
        <tr>
          <td class="mono nowrap">${escapeHtml(ts)}</td>
          <td class="mono">${escapeHtml(ev.source_log)}</td>
          <td class="mono nowrap">${escapeHtml(ev.stage)}<div class="meta-sub">${escapeHtml(ev.mitre_id)} · ${escapeHtml(ev.mitre_tactic)}</div></td>
          <td>
            <div class="sig">${ev.simulated ? '<span style="color:#1d4ed8;font-family:ui-monospace,monospace;font-size:10px;font-weight:700;margin-right:6px;">[SIMULATED]</span>' : ''}${escapeHtml(ev.signature)}</div>
            ${flowLine}
            <div class="raw mono">${escapeHtml(ev.raw)}</div>
          </td>
          <td class="mono right">${escapeHtml(ev.dest_port !== null ? String(ev.dest_port) : '—')}</td>
          <td class="mono right">${escapeHtml(String(ev.severity))}/10</td>
        </tr>
      `;
    })
    .join('\n');

  return `<!doctype html>
<html lang="en">
  <head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <title>Incident Report — ${escapeHtml(chain.src_ip)}</title>
    <style>
      * { box-sizing: border-box; }
      body {
        margin: 0;
        padding: 36px 24px;
        font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
        color: #0f172a;
        background: #ffffff;
        line-height: 1.5;
      }
      .page { max-width: 1000px; margin: 0 auto; }
      .print-bar { display: flex; justify-content: flex-end; margin-bottom: 18px; }
      .print-btn {
        background: #0f172a;
        color: #fff;
        border: 0;
        padding: 8px 16px;
        border-radius: 4px;
        font-size: 13px;
        font-weight: 600;
        cursor: pointer;
      }
      header {
        display: flex;
        justify-content: space-between;
        align-items: flex-start;
        gap: 24px;
        padding-bottom: 18px;
        border-bottom: 2px solid #0f172a;
      }
      .kicker { font-size: 11px; letter-spacing: 0.08em; text-transform: uppercase; color: #475569; font-weight: 600; }
      h1 { margin: 4px 0 0; font-size: 26px; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
      .risk-box {
        text-align: right;
        padding: 10px 16px;
        border: 1px solid ${palette.border};
        background: ${palette.bg};
        color: ${palette.fg};
        border-radius: 6px;
      }
      .risk-score { font-size: 24px; font-weight: 700; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; line-height: 1.1; }
      .risk-label { font-size: 11px; font-weight: 700; letter-spacing: 0.08em; }
      .meta-grid {
        display: grid;
        grid-template-columns: repeat(4, minmax(0, 1fr));
        gap: 14px;
        margin: 20px 0;
        padding: 14px 16px;
        background: #f8fafc;
        border: 1px solid #cbd5e1;
        border-radius: 6px;
      }
      .meta-label { font-size: 10px; text-transform: uppercase; letter-spacing: 0.06em; color: #64748b; margin-bottom: 3px; font-weight: 600; }
      .meta-val { font-size: 12px; font-weight: 600; }
      .meta-sub { font-size: 10px; color: #64748b; margin-top: 2px; }
      .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
      .nowrap { white-space: nowrap; }
      .right { text-align: right; }
      section { margin-top: 24px; }
      h2 { margin: 0 0 10px; font-size: 14px; font-weight: 700; border-bottom: 1px solid #cbd5e1; padding-bottom: 6px; }
      .pred-grid {
        display: grid;
        grid-template-columns: 1fr 1fr;
        gap: 16px;
        padding: 14px 16px;
        border: 1px solid #cbd5e1;
        border-radius: 6px;
        background: #f8fafc;
      }
      .pred-stage { font-size: 15px; font-weight: 700; color: #0f766e; margin-bottom: 4px; }
      table { width: 100%; border-collapse: collapse; font-size: 12px; }
      th {
        text-align: left;
        padding: 8px;
        background: #f8fafc;
        border-bottom: 1px solid #0f172a;
        font-size: 10px;
        text-transform: uppercase;
        letter-spacing: 0.05em;
        color: #475569;
      }
      td { padding: 9px 8px; border-bottom: 1px solid #e2e8f0; vertical-align: top; }
      .sig { font-weight: 600; color: #0f172a; }
      .raw { margin-top: 4px; font-size: 11px; color: #475569; word-break: break-all; }
      footer {
        margin-top: 28px;
        padding-top: 12px;
        border-top: 1px solid #cbd5e1;
        font-size: 11px;
        color: #64748b;
        display: flex;
        justify-content: space-between;
      }
      @media print {
        body { padding: 10px; }
        .print-bar { display: none; }
      }
    </style>
  </head>
  <body>
    <div class="page">
      <div class="print-bar">
        <button class="print-btn" onclick="window.print()">Print Report</button>
      </div>
      <header>
        <div>
          <div class="kicker">C.H.A.P.T.R &mdash; Chain Heuristics, Attack Prediction &amp; Telemetry Reconstruction</div>
          <h1>${escapeHtml(chain.src_ip)}</h1>
          <div class="meta-sub mono">Stages: ${escapeHtml(chain.stages_observed.join(' → '))} &nbsp;|&nbsp; MITRE: ${escapeHtml(mitreList)}</div>
        </div>
        <div class="risk-box">
          <div class="risk-score">${escapeHtml(String(chain.risk_score))}/100</div>
          <div class="risk-label">${escapeHtml(chain.risk_level)}</div>
        </div>
      </header>

      <div class="meta-grid">
        <div>
          <div class="meta-label">First Seen (UTC)</div>
          <div class="meta-val mono">${escapeHtml(firstSeen)}</div>
        </div>
        <div>
          <div class="meta-label">Last Seen (UTC)</div>
          <div class="meta-val mono">${escapeHtml(lastSeen)}</div>
        </div>
        <div>
          <div class="meta-label">Events Correlated</div>
          <div class="meta-val mono">${escapeHtml(String(chain.event_count))}</div>
        </div>
        <div>
          <div class="meta-label">Sources Seen</div>
          <div class="meta-val mono">${escapeHtml(chain.sources_seen.join(', '))}</div>
        </div>
      </div>

      <section>
        <h2>Incident Narrative</h2>
        <p style="margin:0;font-size:13px;color:#1e293b;">${escapeHtml(chain.narrative)}</p>
      </section>

      <section>
        <h2>Next-Move Prediction</h2>
        <div class="pred-grid">
          <div>
            <div class="meta-label">Predicted Stage</div>
            <div class="pred-stage">${escapeHtml(chain.prediction.next_stage)}</div>
            <div style="font-size:12px;color:#334155;">${escapeHtml(chain.prediction.rationale)}</div>
          </div>
          <div>
            <div class="meta-label">Confidence &amp; Window</div>
            <div class="meta-val mono">${escapeHtml(String(chain.prediction.confidence))}% &middot; ${escapeHtml(chain.prediction.time_window)}</div>
            <div style="margin-top:8px;padding:10px;background:#fff;border:1px solid #cbd5e1;border-radius:4px;font-size:12px;">
              <div class="meta-label">Recommended Defensive Action</div>
              ${escapeHtml(chain.prediction.recommended_action)}
            </div>
          </div>
        </div>
      </section>

      <section>
        <h2>Chronological Telemetry Timeline (${escapeHtml(String(chain.event_count))} Events)</h2>
        <table>
          <thead>
            <tr>
              <th>Timestamp (UTC)</th>
              <th>Source</th>
              <th>Stage / MITRE</th>
              <th>Signature &amp; Raw Log</th>
              <th class="right">Port</th>
              <th class="right">Sev</th>
            </tr>
          </thead>
          <tbody>
            ${rowsHtml}
          </tbody>
        </table>
      </section>

      <footer>
        <span>C.H.A.P.T.R &mdash; Chain Heuristics, Attack Prediction &amp; Telemetry Reconstruction</span>
        <span>Generated ${escapeHtml(generatedAt)}</span>
      </footer>
    </div>
  </body>
</html>`;
}

export function renderBulkIncidentReportHtml(chains: AttackChain[]): string {
  const generatedAt = new Date().toISOString().replace('T', ' ').replace(/\.\d+Z$/, ' UTC');
  const totalEvents = chains.reduce((acc, c) => acc + c.event_count, 0);
  const allMitre = Array.from(new Set(chains.flatMap((c) => c.mitre_techniques))).sort();
  const mergedEvents = chains
    .flatMap((c) => c.events)
    .sort((a, b) => a.timestamp.localeCompare(b.timestamp));

  const hostRows = chains
    .map((c) => {
      const palette = riskPalette(c.risk_level);
      return `
        <tr>
          <td class="mono" style="font-weight:700;">${escapeHtml(c.src_ip)}</td>
          <td class="mono" style="color:${palette.fg};font-weight:700;">${escapeHtml(c.risk_level)} (${escapeHtml(String(c.risk_score))}/100)</td>
          <td class="mono">${escapeHtml(c.stages_observed.join(' → '))}</td>
          <td class="mono">${escapeHtml(c.mitre_techniques.join(', ') || 'None')}</td>
          <td>${escapeHtml(c.prediction.next_stage)}</td>
          <td class="mono right">${escapeHtml(String(c.event_count))}</td>
        </tr>
      `;
    })
    .join('\n');

  const eventRows = mergedEvents
    .map((ev) => {
      const ts = ev.timestamp.replace('T', ' ').replace(/\.\d+Z$/, 'Z');
      return `
        <tr>
          <td class="mono nowrap">${escapeHtml(ts)}</td>
          <td class="mono nowrap" style="font-weight:600;">${escapeHtml(ev.src_ip)}</td>
          <td class="mono">${escapeHtml(ev.source_log)}</td>
          <td class="mono nowrap">${escapeHtml(ev.stage)}<div class="meta-sub">${escapeHtml(ev.mitre_id)}</div></td>
          <td>
            <div class="sig">${ev.simulated ? '<span style="color:#1d4ed8;font-family:ui-monospace,monospace;font-size:10px;font-weight:700;margin-right:6px;">[SIMULATED]</span>' : ''}${escapeHtml(ev.signature)}</div>
            <div class="raw mono">${escapeHtml(ev.raw)}</div>
          </td>
          <td class="mono right">${escapeHtml(String(ev.severity))}/10</td>
        </tr>
      `;
    })
    .join('\n');

  return `<!doctype html>
<html lang="en">
  <head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <title>Combined Incident Report (${escapeHtml(String(chains.length))} Hosts)</title>
    <style>
      * { box-sizing: border-box; }
      body { margin: 0; padding: 36px 24px; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #0f172a; background: #fff; line-height: 1.5; }
      .page { max-width: 1080px; margin: 0 auto; }
      .print-bar { display: flex; justify-content: flex-end; margin-bottom: 18px; }
      .print-btn { background: #0f172a; color: #fff; border: 0; padding: 8px 16px; border-radius: 4px; font-size: 13px; font-weight: 600; cursor: pointer; }
      header { padding-bottom: 16px; border-bottom: 2px solid #0f172a; }
      .kicker { font-size: 11px; letter-spacing: 0.08em; text-transform: uppercase; color: #475569; font-weight: 600; }
      h1 { margin: 4px 0 6px; font-size: 24px; }
      .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
      .nowrap { white-space: nowrap; }
      .right { text-align: right; }
      .meta-sub { font-size: 10px; color: #64748b; }
      section { margin-top: 24px; }
      h2 { margin: 0 0 10px; font-size: 14px; font-weight: 700; border-bottom: 1px solid #cbd5e1; padding-bottom: 6px; }
      table { width: 100%; border-collapse: collapse; font-size: 12px; }
      th { text-align: left; padding: 8px; background: #f8fafc; border-bottom: 1px solid #0f172a; font-size: 10px; text-transform: uppercase; letter-spacing: 0.05em; color: #475569; }
      td { padding: 8px; border-bottom: 1px solid #e2e8f0; vertical-align: top; }
      .sig { font-weight: 600; color: #0f172a; }
      .raw { margin-top: 3px; font-size: 10px; color: #475569; word-break: break-all; }
      footer { margin-top: 28px; padding-top: 12px; border-top: 1px solid #cbd5e1; font-size: 11px; color: #64748b; display: flex; justify-content: space-between; }
      @media print { .print-bar { display: none; } body { padding: 10px; } }
    </style>
  </head>
  <body>
    <div class="page">
      <div class="print-bar"><button class="print-btn" onclick="window.print()">Print Report</button></div>
      <header>
        <div class="kicker">C.H.A.P.T.R &mdash; Chain Heuristics, Attack Prediction &amp; Telemetry Reconstruction</div>
        <h1>Combined Multi-Host Incident Report (${escapeHtml(String(chains.length))} Selected IPs)</h1>
        <div class="meta-sub mono">Total Correlated Events: ${escapeHtml(String(totalEvents))} &nbsp;|&nbsp; Unique MITRE ATT&amp;CK: ${escapeHtml(allMitre.join(', ') || 'None')}</div>
      </header>
      <section>
        <h2>Selected Host Summary</h2>
        <table>
          <thead><tr><th>Source IP</th><th>Risk</th><th>Stages</th><th>MITRE</th><th>Predicted Next</th><th class="right">Events</th></tr></thead>
          <tbody>${hostRows}</tbody>
        </table>
      </section>
      <section>
        <h2>Merged Chronological Timeline (${escapeHtml(String(mergedEvents.length))} Events)</h2>
        <table>
          <thead><tr><th>Timestamp (UTC)</th><th>Source IP</th><th>Source</th><th>Stage / MITRE</th><th>Signature &amp; Raw Log</th><th class="right">Sev</th></tr></thead>
          <tbody>${eventRows}</tbody>
        </table>
      </section>
      <footer>
        <span>Multi-Host Investigation Export</span>
        <span>Generated ${escapeHtml(generatedAt)}</span>
      </footer>
    </div>
  </body>
</html>`;
}

