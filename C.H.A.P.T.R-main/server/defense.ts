import crypto from 'crypto';
import type {
  AttackChain,
  AttackStage,
  CampaignCluster,
  CustomRule,
  FirewallRules,
  KillChainStage,
  NormalizedEvent,
  RiskLevel,
} from '../shared/types.js';
import { isValidIpAddress } from './parsers.js';

export const ALLOWED_ATTACK_STAGES: ReadonlySet<AttackStage> = new Set([
  'S1_RECON',
  'S2_WEB_EXPLOIT',
  'S3_AUTH_ATTACK',
  'S4_COMPROMISE',
]);

export interface CompiledCustomRule {
  rule: CustomRule;
  regex: RegExp;
}

const STAGE_TACTIC_MAP: Record<AttackStage, string> = {
  S1_RECON: 'Reconnaissance',
  S2_WEB_EXPLOIT: 'Initial Access',
  S3_AUTH_ATTACK: 'Credential Access',
  S4_COMPROMISE: 'Privilege Escalation / C2',
};

const KNOWN_SCANNERS_REGEX =
  /\b(nmap|nikto|sqlmap|gobuster|dirb|wpscan|ffuf|wfuzz|masscan|nuclei|hydra)\b/i;

const EXPLOIT_PATTERNS: Array<{ label: string; regex: RegExp; value: string }> = [
  { label: 'SQLi UNION SELECT', regex: /union\s+select/i, value: 'UNION SELECT' },
  { label: 'SQLi Boolean Tautology', regex: /'\s*or\s+1\s*=\s*1/i, value: "' OR 1=1" },
  { label: 'SQLi Time-Based Sleep', regex: /sleep\(\d+\)/i, value: 'SLEEP()' },
  { label: 'SQLi Schema Enum', regex: /information_schema/i, value: 'information_schema' },
  { label: 'XSS Script Tag', regex: /<script/i, value: '<script' },
  { label: 'XSS Event Handler', regex: /onerror\s*=|onload\s*=/i, value: 'onerror=/onload=' },
  { label: 'Path Traversal (/etc/passwd)', regex: /(\.\.\/|\.\.\\|%2e%2e%2f).*\/etc\/passwd/i, value: '../etc/passwd' },
  { label: 'Path Traversal (/etc/shadow)', regex: /(\.\.\/|\.\.\\|%2e%2e%2f).*\/etc\/shadow/i, value: '../etc/shadow' },
  { label: 'Path Traversal Sequence', regex: /(\.\.\/|\.\.\\|%2e%2e%2f)/i, value: '../' },
  { label: 'IDOR Enumeration', regex: /\/api\/users\/\d+/i, value: '/api/users/{id}' },
  { label: 'Sensitive File (/.env)', regex: /\/\.env\b/i, value: '/.env' },
  { label: 'Sensitive File (/.git)', regex: /\/\.git\b/i, value: '/.git' },
  { label: 'Admin Probe (/admin.php)', regex: /\/admin\.php\b/i, value: '/admin.php' },
  { label: 'Backup Archive (/backup.zip)', regex: /\/backup\.zip\b/i, value: '/backup.zip' },
  { label: 'WordPress Probe (/wp-admin)', regex: /\/wp-admin\b/i, value: '/wp-admin' },
  { label: 'phpMyAdmin Probe', regex: /\/phpmyadmin\b/i, value: '/phpmyadmin' },
  { label: 'Config Probe (/config.php)', regex: /\/config\.php\b/i, value: '/config.php' },
  { label: 'XML-RPC Probe (/xmlrpc.php)', regex: /\/xmlrpc\.php\b/i, value: '/xmlrpc.php' },
];

// Simple static guard to reject obvious nested-quantifier ReDoS patterns
const UNSAFE_REDOS_REGEX = /(\([^)]*[+*][^)]*\)[+*]|\([^)]*\{\d+,?\d*\}[^)]*\)[+*]|\([^)]*[+*][^)]*\)\{\d+,?\d*\})/;

export function getStageTactic(stage: AttackStage): string {
  return STAGE_TACTIC_MAP[stage];
}

export function riskLevelFromScore(score: number): RiskLevel {
  if (score >= 76) return 'CRITICAL';
  if (score >= 51) return 'HIGH';
  if (score >= 26) return 'MEDIUM';
  return 'LOW';
}

export function validateCustomRuleInput(input: unknown): {
  ok: true;
  data: Omit<CustomRule, 'id'>;
} | {
  ok: false;
  error: string;
} {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    return { ok: false, error: 'Rule payload must be a JSON object.' };
  }

  const record = input as Record<string, unknown>;
  const pattern = typeof record.pattern === 'string' ? record.pattern.trim() : '';
  const stage = typeof record.stage === 'string' ? record.stage.trim() : '';
  const mitreId = typeof record.mitre_id === 'string' ? record.mitre_id.trim().toUpperCase() : '';
  const label = typeof record.label === 'string' ? record.label.trim() : '';
  const severityRaw = Number(record.severity);
  const enabled = record.enabled === undefined ? true : Boolean(record.enabled);

  if (!pattern || pattern.length > 120) {
    return { ok: false, error: 'Keyword / Regex must be between 1 and 120 characters.' };
  }
  if (UNSAFE_REDOS_REGEX.test(pattern)) {
    return { ok: false, error: 'Regex rejected: avoid nested quantifiers such as (a+)+ that can stall parsing.' };
  }
  try {
    new RegExp(pattern, 'i');
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Invalid regular expression syntax.';
    return { ok: false, error: `Invalid regex: ${msg}` };
  }

  if (!ALLOWED_ATTACK_STAGES.has(stage as AttackStage)) {
    return { ok: false, error: 'Stage must be one of S1_RECON, S2_WEB_EXPLOIT, S3_AUTH_ATTACK, or S4_COMPROMISE.' };
  }

  if (!mitreId || mitreId.length > 24 || !/^[A-Z0-9._-]+$/.test(mitreId)) {
    return { ok: false, error: 'MITRE ID must be 1–24 alphanumeric characters (e.g., T1595 or T1190.001).' };
  }

  if (!Number.isInteger(severityRaw) || severityRaw < 1 || severityRaw > 10) {
    return { ok: false, error: 'Severity must be a whole number from 1 to 10.' };
  }

  if (!label || label.length > 100) {
    return { ok: false, error: 'Rule label / signature name must be between 1 and 100 characters.' };
  }

  return {
    ok: true,
    data: {
      pattern,
      stage: stage as AttackStage,
      mitre_id: mitreId,
      severity: severityRaw,
      label,
      enabled,
    },
  };
}

export function compileCustomRules(rules: CustomRule[]): CompiledCustomRule[] {
  const compiled: CompiledCustomRule[] = [];
  for (const rule of rules) {
    if (!rule.enabled) continue;
    try {
      compiled.push({ rule, regex: new RegExp(rule.pattern, 'i') });
    } catch {
      // Skip invalid patterns defensively
    }
  }
  return compiled;
}

function sanitizeSuricataValue(value: string, maxLen = 64): string {
  return value
    .replace(/[\r\n\t]+/g, ' ')
    .replace(/["\\;|]/g, '')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, maxLen);
}

function sanitizeRuleComment(value: string, maxLen = 100): string {
  return value.replace(/[\r\n]+/g, ' ').trim().slice(0, maxLen);
}

function deterministicSid(ip: string): number {
  const hash = crypto.createHash('sha256').update(ip).digest();
  const offset = hash.readUInt32BE(0) % 899999;
  return 9000001 + offset;
}

function safeDecode(value: string): string {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}

export function generateFirewallRules(chain: AttackChain): FirewallRules {
  const ip = chain.src_ip;
  if (!isValidIpAddress(ip)) {
    throw new Error('Cannot generate defense rules for an invalid IP address.');
  }

  const isIpv6 = ip.includes(':');
  const preferredEvents = chain.events.filter((e) => !e.simulated);
  const pool = preferredEvents.length > 0 ? preferredEvents : chain.events;

  const sortedBySeverity = [...pool].sort(
    (a, b) => b.severity - a.severity || b.timestamp.localeCompare(a.timestamp),
  );
  const topEvent = sortedBySeverity[0];
  const primarySignature = topEvent ? topEvent.signature : 'Suspicious telemetry activity';

  // Extract highest-signal scanner User-Agent from real events
  let scannerUa: string | null = null;
  let anyUa: string | null = null;
  for (const ev of sortedBySeverity) {
    if (!ev.user_agent || ev.user_agent === '-') continue;
    if (!anyUa) anyUa = ev.user_agent;
    if (KNOWN_SCANNERS_REGEX.test(ev.user_agent)) {
      scannerUa = ev.user_agent;
      break;
    }
  }
  const detectedUa = scannerUa ?? anyUa;

  // Extract highest-signal URI / exploit pattern
  let detectedUri: string | null = null;
  let exploitKeyword: string | null = null;
  for (const ev of sortedBySeverity) {
    const uri = ev.uri_path ? safeDecode(ev.uri_path) : '';
    if (!uri) continue;
    if (!detectedUri && ev.stage !== 'S0_BENIGN') detectedUri = uri;
    for (const pat of EXPLOIT_PATTERNS) {
      if (pat.regex.test(uri)) {
        exploitKeyword = pat.value;
        detectedUri = uri;
        break;
      }
    }
    if (exploitKeyword) break;
  }

  let suricataKeyword = exploitKeyword;
  let contentBuffer = 'http.uri;';
  if (!suricataKeyword && scannerUa) {
    const toolMatch = scannerUa.match(KNOWN_SCANNERS_REGEX);
    suricataKeyword = toolMatch ? toolMatch[1].toLowerCase() : scannerUa.slice(0, 40);
    contentBuffer = 'http.user_agent;';
  } else if (!suricataKeyword && detectedUri) {
    suricataKeyword = detectedUri.split('?')[0].slice(0, 48);
    contentBuffer = 'http.uri;';
  } else if (!suricataKeyword && topEvent) {
    suricataKeyword = sanitizeSuricataValue(topEvent.signature, 40);
    contentBuffer = '';
  }

  const safeKeyword = suricataKeyword ? sanitizeSuricataValue(suricataKeyword, 60) : null;
  const safeSig = sanitizeSuricataValue(primarySignature, 64) || 'Threat Activity';
  const sid = deterministicSid(ip);

  const hasRateLimitHint =
    chain.stages_observed.includes('S1_RECON') || chain.stages_observed.includes('S3_AUTH_ATTACK');

  const iptablesCmd = isIpv6
    ? `sudo ip6tables -A INPUT -s ${ip} -j DROP`
    : `sudo iptables -A INPUT -s ${ip} -j DROP`;
  const ufwCmd = `sudo ufw deny from ${ip} to any comment "${sanitizeSuricataValue(safeSig, 48)}"`;

  const nginxLines = [
    `# Block ${ip} — ${sanitizeRuleComment(primarySignature, 80)}`,
    `deny ${ip};`,
  ];
  if (hasRateLimitHint) {
    nginxLines.push(
      `# Optional rate-limit hint (S1_RECON / S3_AUTH_ATTACK observed):`,
      `# limit_req_zone $binary_remote_addr zone=soc_rl:10m rate=5r/s;`,
      `# location ~* ^/(login|admin|wp-login) { limit_req zone=soc_rl burst=10 nodelay; }`,
    );
  }
  if (scannerUa) {
    const uaToken = sanitizeSuricataValue(scannerUa.match(KNOWN_SCANNERS_REGEX)?.[1] ?? scannerUa, 32);
    if (uaToken) {
      nginxLines.push(`# Optional scanner UA block: if ($http_user_agent ~* "${uaToken}") { return 403; }`);
    }
  }

  const suricataParts = [
    `msg:"Auto-Block ${ip} - ${safeSig}";`,
    ...(safeKeyword
      ? [
          ...(contentBuffer ? [contentBuffer] : []),
          `content:"${safeKeyword}"; nocase;`,
        ]
      : []),
    `sid:${sid};`,
    `rev:1;`,
  ];
  const hasHttpContext = Boolean(detectedUri || scannerUa || chain.sources_seen.includes('access'));
  const proto = hasHttpContext ? 'http' : 'ip';
  const suricataRule = `alert ${proto} ${ip} any -> any any (${suricataParts.join(' ')})`;

  return {
    src_ip: ip,
    primary_signature: primarySignature,
    keyword: safeKeyword,
    user_agent: detectedUa,
    uri_pattern: detectedUri,
    has_rate_limit_hint: hasRateLimitHint,
    iptables: iptablesCmd,
    ufw: ufwCmd,
    nginx: nginxLines.join('\n'),
    suricata: suricataRule,
  };
}

function makeSimEvent(params: {
  srcIp: string;
  timestamp: string;
  sourceLog: NormalizedEvent['source_log'];
  destPort: number | null;
  stage: KillChainStage;
  mitreId: string;
  mitreTactic: string;
  signature: string;
  severity: number;
  rawLine: string;
  seq: number;
}): NormalizedEvent {
  const idHash = crypto
    .createHash('sha256')
    .update(`SIM|${params.srcIp}|${params.timestamp}|${params.seq}|${params.signature}`)
    .digest('hex')
    .slice(0, 12);
  return {
    id: `sim-${idHash}`,
    timestamp: params.timestamp,
    source_log: params.sourceLog,
    src_ip: params.srcIp,
    dest_port: params.destPort,
    flow_id: null,
    stage: params.stage,
    mitre_id: params.mitreId,
    mitre_tactic: params.mitreTactic,
    signature: params.signature,
    severity: params.severity,
    raw: `[SIMULATED] ${params.rawLine}`,
    simulated: true,
    user_agent: null,
    uri_path: null,
    suricata_sid: null,
    matched_rule_id: null,
  };
}

function formatSyslogTs(date: Date): string {
  const months = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
  const mon = months[date.getUTCMonth()];
  const day = String(date.getUTCDate()).padStart(2, '0');
  const hh = String(date.getUTCHours()).padStart(2, '0');
  const mm = String(date.getUTCMinutes()).padStart(2, '0');
  const ss = String(date.getUTCSeconds()).padStart(2, '0');
  return `${mon} ${day} ${hh}:${mm}:${ss}`;
}

export function synthesizeNextMoveEvents(chain: AttackChain): NormalizedEvent[] {
  const baseMs = Date.parse(chain.last_seen);
  const startMs = Number.isNaN(baseMs) ? Date.now() : baseMs;
  const t1 = new Date(startMs + 15_000);
  const t2 = new Date(startMs + 34_000);
  const ts1 = t1.toISOString();
  const ts2 = t2.toISOString();
  const ip = chain.src_ip;
  const predicted = chain.prediction.next_stage;
  const simCount = chain.simulated_count;

  if (predicted.startsWith('S2_WEB_EXPLOIT')) {
    return [
      makeSimEvent({
        srcIp: ip,
        timestamp: ts1,
        sourceLog: 'access',
        destPort: 80,
        stage: 'S2_WEB_EXPLOIT',
        mitreId: 'T1190',
        mitreTactic: 'Initial Access',
        signature: 'SQL Injection Probe (/search)',
        severity: 6,
        rawLine: `${ip} - - [${ts1}] "GET /search?q=1%27%20UNION%20SELECT%20null-- HTTP/1.1" 200 1824 "-" "sqlmap/sim"`,
        seq: simCount + 1,
      }),
      makeSimEvent({
        srcIp: ip,
        timestamp: ts2,
        sourceLog: 'access',
        destPort: 80,
        stage: 'S2_WEB_EXPLOIT',
        mitreId: 'T1190',
        mitreTactic: 'Initial Access',
        signature: 'Path Traversal Attempt (/download)',
        severity: 6,
        rawLine: `${ip} - - [${ts2}] "GET /download?file=../../../etc/passwd HTTP/1.1" 403 189 "-" "curl/sim"`,
        seq: simCount + 2,
      }),
    ];
  }

  if (predicted.startsWith('S3_AUTH_ATTACK')) {
    return [
      makeSimEvent({
        srcIp: ip,
        timestamp: ts1,
        sourceLog: 'access',
        destPort: 80,
        stage: 'S3_AUTH_ATTACK',
        mitreId: 'T1110',
        mitreTactic: 'Credential Access',
        signature: 'HTTP 401 Auth Probe on /login',
        severity: 7,
        rawLine: `${ip} - - [${ts1}] "POST /login HTTP/1.1" 401 214 "-" "Mozilla/5.0"`,
        seq: simCount + 1,
      }),
      makeSimEvent({
        srcIp: ip,
        timestamp: ts2,
        sourceLog: 'auth',
        destPort: 22,
        stage: 'S3_AUTH_ATTACK',
        mitreId: 'T1110',
        mitreTactic: 'Credential Access',
        signature: 'SSH Failed Password (user: admin)',
        severity: 7,
        rawLine: `${formatSyslogTs(t2)} soc-sim sshd[9910]: Failed password for admin from ${ip} port 54312 ssh2`,
        seq: simCount + 2,
      }),
    ];
  }

  if (predicted.startsWith('S4_COMPROMISE')) {
    return [
      makeSimEvent({
        srcIp: ip,
        timestamp: ts1,
        sourceLog: 'auth',
        destPort: 22,
        stage: 'S4_COMPROMISE',
        mitreId: 'T1078',
        mitreTactic: 'Initial Access',
        signature: 'Accepted Password After Credential Attack (user: admin)',
        severity: 10,
        rawLine: `${formatSyslogTs(t1)} soc-sim sshd[9942]: Accepted password for admin from ${ip} port 54408 ssh2`,
        seq: simCount + 1,
      }),
      makeSimEvent({
        srcIp: ip,
        timestamp: ts2,
        sourceLog: 'auth',
        destPort: null,
        stage: 'S4_COMPROMISE',
        mitreId: 'T1548',
        mitreTactic: 'Privilege Escalation',
        signature: 'Sudo Privilege Escalation (/bin/bash)',
        severity: 10,
        rawLine: `${formatSyslogTs(t2)} soc-sim sudo[9961]: admin : USER=root ; COMMAND=/bin/bash ; rhost=${ip}`,
        seq: simCount + 2,
      }),
    ];
  }

  if (predicted.includes('Lateral Movement') || chain.stages_observed.includes('S4_COMPROMISE')) {
    return [
      makeSimEvent({
        srcIp: ip,
        timestamp: ts1,
        sourceLog: 'suricata',
        destPort: 445,
        stage: 'S4_COMPROMISE',
        mitreId: 'T1071',
        mitreTactic: 'Command & Control',
        signature: 'Simulated Post-Compromise Lateral Movement SMB/SSH Beacon',
        severity: 10,
        rawLine: JSON.stringify({
          timestamp: ts1,
          event_type: 'alert',
          src_ip: ip,
          dest_port: 445,
          alert: { signature: 'Simulated Lateral Movement Probe (SMB)', severity: 1 },
        }),
        seq: simCount + 1,
      }),
      makeSimEvent({
        srcIp: ip,
        timestamp: ts2,
        sourceLog: 'suricata',
        destPort: 4444,
        stage: 'S4_COMPROMISE',
        mitreId: 'T1071',
        mitreTactic: 'Command & Control',
        signature: 'Simulated Outbound C2 Persistence Beacon',
        severity: 10,
        rawLine: JSON.stringify({
          timestamp: ts2,
          event_type: 'alert',
          src_ip: ip,
          dest_port: 4444,
          alert: { signature: 'Simulated Outbound C2 Persistence Beacon', severity: 1 },
        }),
        seq: simCount + 2,
      }),
    ];
  }

  // Benign host what-if: simulate S1_RECON probes
  return [
    makeSimEvent({
      srcIp: ip,
      timestamp: ts1,
      sourceLog: 'access',
      destPort: 80,
      stage: 'S1_RECON',
      mitreId: 'T1595',
      mitreTactic: 'Reconnaissance',
      signature: 'Sensitive Path 404 Probe (/.env)',
      severity: 3,
      rawLine: `${ip} - - [${ts1}] "GET /.env HTTP/1.1" 404 162 "-" "gobuster/sim"`,
      seq: simCount + 1,
    }),
  ];
}

interface IndicatorAccumulator {
  type: CampaignCluster['indicator_type'];
  value: string;
  label: string;
  ips: Set<string>;
  eventCount: number;
}

export function detectCampaignClusters(chains: AttackChain[]): CampaignCluster[] {
  const buckets = new Map<string, IndicatorAccumulator>();
  const chainMap = new Map(chains.map((c) => [c.src_ip, c]));

  const recordIndicator = (
    type: CampaignCluster['indicator_type'],
    value: string,
    label: string,
    srcIp: string,
  ) => {
    const key = `${type}|${value.toLowerCase()}`;
    let acc = buckets.get(key);
    if (!acc) {
      acc = { type, value, label, ips: new Set(), eventCount: 0 };
      buckets.set(key, acc);
    }
    acc.ips.add(srcIp);
    acc.eventCount += 1;
  };

  for (const chain of chains) {
    for (const ev of chain.events) {
      if (ev.simulated) continue;

      // 1. Non-standard scanner User-Agent
      if (ev.user_agent && ev.user_agent !== '-') {
        const toolMatch = ev.user_agent.match(KNOWN_SCANNERS_REGEX);
        if (toolMatch) {
          const toolName = toolMatch[1].toLowerCase();
          recordIndicator('user_agent', toolName, `Scanner UA: ${toolName}`, chain.src_ip);
        }
      }

      // 2. Rare exploit endpoint or payload pattern
      const inspectTarget = ev.uri_path ? safeDecode(ev.uri_path) : ev.source_log === 'suricata' ? ev.signature : '';
      if (inspectTarget) {
        for (const pat of EXPLOIT_PATTERNS) {
          if (pat.regex.test(inspectTarget)) {
            recordIndicator('exploit_pattern', pat.value, pat.label, chain.src_ip);
          }
        }
      }

      // 3. Identical Suricata signature_id
      if (typeof ev.suricata_sid === 'number' && ev.suricata_sid > 0) {
        recordIndicator(
          'suricata_sid',
          String(ev.suricata_sid),
          `Suricata SID ${ev.suricata_sid}`,
          chain.src_ip,
        );
      }
    }
  }

  const clusters: CampaignCluster[] = [];
  for (const [key, acc] of buckets.entries()) {
    if (acc.ips.size < 2) continue;

    const ips = Array.from(acc.ips).sort((a, b) => {
      const ca = chainMap.get(a)?.risk_score ?? 0;
      const cb = chainMap.get(b)?.risk_score ?? 0;
      return cb - ca || a.localeCompare(b);
    });
    const maxRiskScore = Math.max(...ips.map((ip) => chainMap.get(ip)?.risk_score ?? 0));
    const id = crypto.createHash('sha256').update(key).digest('hex').slice(0, 10);

    clusters.push({
      id: `cmp-${id}`,
      indicator_type: acc.type,
      indicator_value: acc.value,
      label: acc.label,
      ips,
      combined_severity: riskLevelFromScore(maxRiskScore),
      max_risk_score: maxRiskScore,
      event_count: acc.eventCount,
    });
  }

  return clusters.sort(
    (a, b) =>
      b.max_risk_score - a.max_risk_score ||
      b.ips.length - a.ips.length ||
      b.event_count - a.event_count,
  );
}
