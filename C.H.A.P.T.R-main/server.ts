import crypto from 'crypto';
import express, { type Response } from 'express';
import multer from 'multer';
import path from 'path';
import type {
  AttackChain,
  CampaignCluster,
  CustomRule,
  IngestStats,
  NormalizedEvent,
} from './shared/types.js';
import { computeKpis, correlateEvents, summarizeChain } from './server/correlator.js';
import {
  compileCustomRules,
  detectCampaignClusters,
  generateFirewallRules,
  synthesizeNextMoveEvents,
  validateCustomRuleInput,
} from './server/defense.js';
import { isValidIpAddress, parseAutoTelemetry } from './server/parsers.js';
import { renderBulkIncidentReportHtml, renderIncidentReportHtml } from './server/reportTemplate.js';

const PORT = Number(process.env.PORT) || 3000;
const MAX_UPLOAD_BYTES = 10 * 1024 * 1024; // 10 MB per file
const MAX_FILES_PER_REQUEST = 10;
const MAX_CUSTOM_RULES = 50;
const ALLOWED_EXTENSIONS = new Set(['.log', '.json', '.txt']);
const REPORT_CSP = "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'";

const app = express();
app.use(express.json({ limit: '10mb' }));

// Empty-state-first in-memory store
let realEventsById = new Map<string, NormalizedEvent>();
let simulatedEventsById = new Map<string, NormalizedEvent>();
let rawLines: string[] = [];
let authFailuresByIp = new Map<string, number>();
let knownScannerIps = new Set<string>();
let sessionDuplicatesSkipped = 0;
let sessionMalformedSkipped = 0;

let customRules: CustomRule[] = [];
let sortedChains: AttackChain[] = [];
let chainsByIp = new Map<string, AttackChain>();
let activeCampaigns: CampaignCluster[] = [];

function getTotalCombinedEvents(): number {
  return realEventsById.size + simulatedEventsById.size;
}

function rebuildCorrelations() {
  const combined: NormalizedEvent[] = [
    ...realEventsById.values(),
    ...simulatedEventsById.values(),
  ];
  sortedChains = correlateEvents(combined);
  chainsByIp = new Map(sortedChains.map((c) => [c.src_ip, c]));
  activeCampaigns = detectCampaignClusters(sortedChains);
}

function reevaluateAllRawLines() {
  const nextAuthFailures = new Map<string, number>();
  const nextScannerIps = new Set<string>();
  const nextReal = new Map<string, NormalizedEvent>();
  const compiled = compileCustomRules(customRules);

  if (rawLines.length > 0) {
    const { events } = parseAutoTelemetry(
      rawLines.join('\n'),
      nextAuthFailures,
      nextScannerIps,
      compiled,
    );
    for (const ev of events) {
      if (!nextReal.has(ev.id)) {
        nextReal.set(ev.id, ev);
      }
    }
  }

  authFailuresByIp = nextAuthFailures;
  knownScannerIps = nextScannerIps;
  realEventsById = nextReal;
  rebuildCorrelations();
}

function ingestRawContent(content: string): IngestStats {
  const compiled = compileCustomRules(customRules);
  const { events, malformedSkipped } = parseAutoTelemetry(
    content,
    authFailuresByIp,
    knownScannerIps,
    compiled,
  );

  // Save valid lines so future custom rule edits can re-evaluate everything live
  const seenIdsInBatch = new Set<string>();
  let eventsAdded = 0;
  let duplicatesSkipped = 0;

  for (const ev of events) {
    if (realEventsById.has(ev.id) || seenIdsInBatch.has(ev.id)) {
      duplicatesSkipped += 1;
    } else {
      seenIdsInBatch.add(ev.id);
      realEventsById.set(ev.id, ev);
      rawLines.push(ev.raw);
      eventsAdded += 1;
    }
  }

  sessionDuplicatesSkipped += duplicatesSkipped;
  sessionMalformedSkipped += malformedSkipped;
  rebuildCorrelations();

  return {
    events_added: eventsAdded,
    duplicates_skipped: duplicatesSkipped,
    malformed_skipped: malformedSkipped,
    total_events: getTotalCombinedEvents(),
    unique_ips: sortedChains.length,
  };
}

function sendReportHtml(res: Response, html: string) {
  res
    .status(200)
    .setHeader('Content-Security-Policy', REPORT_CSP)
    .setHeader('X-Content-Type-Options', 'nosniff')
    .type('text/html; charset=utf-8')
    .send(html);
}

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: MAX_UPLOAD_BYTES, files: MAX_FILES_PER_REQUEST },
  fileFilter: (_req, file, cb) => {
    const ext = path.extname(file.originalname).toLowerCase();
    if (!ALLOWED_EXTENSIONS.has(ext)) {
      cb(new Error('Unsupported file extension. Upload .log, .json, or .txt files.'));
      return;
    }
    cb(null, true);
  },
});

app.get('/api/chains', (_req, res) => {
  res.json({
    chains: sortedChains.map(summarizeChain),
    campaigns: activeCampaigns,
    kpis: computeKpis(
      getTotalCombinedEvents(),
      sortedChains,
      sessionDuplicatesSkipped,
      sessionMalformedSkipped,
    ),
    simulated_count: simulatedEventsById.size,
    custom_rule_count: customRules.filter((r) => r.enabled).length,
  });
});

app.get('/api/chains/:ip', (req, res) => {
  const ip = req.params.ip.trim();
  if (!isValidIpAddress(ip)) {
    res.status(400).json({ error: 'Invalid IP address format.' });
    return;
  }
  const chain = chainsByIp.get(ip);
  if (!chain) {
    res.status(404).json({ error: 'No telemetry chain found for the requested IP.' });
    return;
  }
  res.json(chain);
});

app.get('/api/firewall/:ip', (req, res) => {
  const ip = req.params.ip.trim();
  if (!isValidIpAddress(ip)) {
    res.status(400).json({ error: 'Invalid IP address format.' });
    return;
  }
  const chain = chainsByIp.get(ip);
  if (!chain) {
    res.status(404).json({ error: 'No telemetry chain found for the requested IP.' });
    return;
  }
  res.json(generateFirewallRules(chain));
});

app.post('/api/chains/:ip/simulate', (req, res) => {
  const ip = req.params.ip.trim();
  if (!isValidIpAddress(ip)) {
    res.status(400).json({ error: 'Invalid IP address format.' });
    return;
  }
  const previousChain = chainsByIp.get(ip);
  if (!previousChain) {
    res.status(404).json({ error: 'No telemetry chain found for the requested IP.' });
    return;
  }
  const synthesized = synthesizeNextMoveEvents(previousChain);
  for (const ev of synthesized) {
    simulatedEventsById.set(ev.id, ev);
  }
  rebuildCorrelations();
  const updated = chainsByIp.get(ip)!;
  res.json({
    chain: updated,
    chains: sortedChains.map(summarizeChain),
    kpis: computeKpis(
      getTotalCombinedEvents(),
      sortedChains,
      sessionDuplicatesSkipped,
      sessionMalformedSkipped,
    ),
    added_events: synthesized,
    added_count: synthesized.length,
    previous_risk_score: previousChain.risk_score,
    new_risk_score: updated.risk_score,
    previous_prediction: previousChain.prediction.next_stage,
    new_prediction: updated.prediction.next_stage,
    previous_stage: previousChain.stages_observed[previousChain.stages_observed.length - 1] ?? 'S0_BENIGN',
    new_stage: updated.stages_observed[updated.stages_observed.length - 1] ?? 'S0_BENIGN',
  });
});

app.delete('/api/chains/:ip/simulate', (req, res) => {
  const ip = req.params.ip.trim();
  if (!isValidIpAddress(ip)) {
    res.status(400).json({ error: 'Invalid IP address format.' });
    return;
  }
  let removed = 0;
  for (const [id, ev] of simulatedEventsById.entries()) {
    if (ev.src_ip === ip) {
      simulatedEventsById.delete(id);
      removed += 1;
    }
  }
  rebuildCorrelations();
  res.json({
    removed_count: removed,
    chain: chainsByIp.get(ip) ?? null,
    chains: sortedChains.map(summarizeChain),
    kpis: computeKpis(
      getTotalCombinedEvents(),
      sortedChains,
      sessionDuplicatesSkipped,
      sessionMalformedSkipped,
    ),
    simulated_count: simulatedEventsById.size,
  });
});

app.get('/api/rules', (_req, res) => {
  res.json({ rules: customRules });
});

app.post('/api/rules', (req, res) => {
  if (customRules.length >= MAX_CUSTOM_RULES) {
    res.status(400).json({ error: `Maximum limit of ${MAX_CUSTOM_RULES} custom rules reached.` });
    return;
  }
  const check = validateCustomRuleInput(req.body);
  if (!check.ok) {
    res.status(400).json({ error: check.error });
    return;
  }
  const rule: CustomRule = {
    id: `rule-${crypto.randomBytes(4).toString('hex')}`,
    ...check.data,
  };
  customRules = [rule, ...customRules];
  reevaluateAllRawLines();
  res.status(201).json({
    rule,
    rules: customRules,
    total_events: getTotalCombinedEvents(),
    unique_ips: sortedChains.length,
  });
});

app.patch('/api/rules/:id', (req, res) => {
  const id = req.params.id.trim();
  const index = customRules.findIndex((r) => r.id === id);
  if (index === -1) {
    res.status(404).json({ error: 'Custom rule not found.' });
    return;
  }
  const existing = customRules[index];
  const merged = {
    ...existing,
    ...(typeof req.body?.enabled === 'boolean' ? { enabled: req.body.enabled } : {}),
    ...(typeof req.body?.pattern === 'string' ? { pattern: req.body.pattern } : {}),
    ...(typeof req.body?.stage === 'string' ? { stage: req.body.stage } : {}),
    ...(typeof req.body?.mitre_id === 'string' ? { mitre_id: req.body.mitre_id } : {}),
    ...(req.body?.severity !== undefined ? { severity: req.body.severity } : {}),
    ...(typeof req.body?.label === 'string' ? { label: req.body.label } : {}),
  };
  const check = validateCustomRuleInput(merged);
  if (!check.ok) {
    res.status(400).json({ error: check.error });
    return;
  }
  const updated: CustomRule = { id: existing.id, ...check.data };
  customRules = customRules.map((r) => (r.id === id ? updated : r));
  reevaluateAllRawLines();
  res.json({
    rule: updated,
    rules: customRules,
    total_events: getTotalCombinedEvents(),
    unique_ips: sortedChains.length,
  });
});

app.delete('/api/rules/:id', (req, res) => {
  const id = req.params.id.trim();
  const before = customRules.length;
  customRules = customRules.filter((r) => r.id !== id);
  if (customRules.length === before) {
    res.status(404).json({ error: 'Custom rule not found.' });
    return;
  }
  reevaluateAllRawLines();
  res.json({
    rules: customRules,
    total_events: getTotalCombinedEvents(),
    unique_ips: sortedChains.length,
  });
});

app.post('/api/ingest/upload', (req, res) => {
  upload.fields([
    { name: 'files', maxCount: MAX_FILES_PER_REQUEST },
    { name: 'file', maxCount: 1 },
  ])(req, res, (err: unknown) => {
    if (err) {
      const message = err instanceof Error ? err.message : 'File upload rejected.';
      res.status(400).json({ error: message });
      return;
    }

    const fileMap = req.files as Record<string, Express.Multer.File[]> | undefined;
    const files: Express.Multer.File[] = [
      ...(fileMap?.files ?? []),
      ...(fileMap?.file ?? []),
    ];

    if (files.length === 0) {
      res.status(400).json({ error: 'No files provided.' });
      return;
    }

    const combined = files.map((f) => f.buffer.toString('utf-8')).join('\n');
    const stats = ingestRawContent(combined);
    res.json(stats);
  });
});

app.post('/api/ingest/paste', (req, res) => {
  const rawText = typeof req.body?.raw_text === 'string' ? req.body.raw_text : '';
  if (!rawText.trim()) {
    res.status(400).json({ error: 'raw_text must contain at least one log line.' });
    return;
  }
  if (rawText.length > MAX_UPLOAD_BYTES) {
    res.status(400).json({ error: 'Pasted text exceeds the 10 MB limit.' });
    return;
  }
  const stats = ingestRawContent(rawText);
  res.json(stats);
});

app.post('/api/reset', (_req, res) => {
  realEventsById = new Map();
  simulatedEventsById = new Map();
  rawLines = [];
  authFailuresByIp = new Map();
  knownScannerIps = new Set();
  sessionDuplicatesSkipped = 0;
  sessionMalformedSkipped = 0;
  sortedChains = [];
  chainsByIp = new Map();
  activeCampaigns = [];
  res.json({ status: 'ok', total_events: 0, unique_ips: 0 });
});

app.get('/api/report-batch', (req, res) => {
  const ipsParam = typeof req.query.ips === 'string' ? req.query.ips : '';
  const requested = Array.from(
    new Set(
      ipsParam
        .split(',')
        .map((s) => s.trim())
        .filter((s) => s.length > 0),
    ),
  );
  if (requested.length === 0 || requested.length > 50) {
    res.status(400).type('text/plain').send('Provide between 1 and 50 comma-separated IP addresses.');
    return;
  }
  const selectedChains: AttackChain[] = [];
  for (const ip of requested) {
    if (!isValidIpAddress(ip)) {
      res.status(400).type('text/plain').send(`Invalid IP address format: ${ip}`);
      return;
    }
    const chain = chainsByIp.get(ip);
    if (chain) selectedChains.push(chain);
  }
  if (selectedChains.length === 0) {
    res.status(404).type('text/plain').send('No matching attack chains found for the selected IPs.');
    return;
  }
  const sorted = [...selectedChains].sort((a, b) => b.risk_score - a.risk_score);
  sendReportHtml(res, renderBulkIncidentReportHtml(sorted));
});

app.get('/api/report/:ip', (req, res) => {
  const ip = req.params.ip.trim();
  if (!isValidIpAddress(ip)) {
    res.status(400).type('text/plain').send('Invalid IP address format.');
    return;
  }
  const chain = chainsByIp.get(ip);
  if (!chain) {
    res.status(404).type('text/plain').send('No telemetry chain found for the requested IP.');
    return;
  }
  sendReportHtml(res, renderIncidentReportHtml(chain));
});

async function startServer() {
  const isProd = process.env.NODE_ENV === 'production';

  if (!isProd) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.resolve(distDir, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`C.H.A.P.T.R listening on http://localhost:${PORT} (empty state)`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
