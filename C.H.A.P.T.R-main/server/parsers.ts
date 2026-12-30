import crypto from 'crypto';
import type { KillChainStage, NormalizedEvent, SourceLog } from '../shared/types.js';
import { getStageTactic, type CompiledCustomRule } from './defense.js';

const MONTH_MAP: Record<string, string> = {
  Jan: '01',
  Feb: '02',
  Mar: '03',
  Apr: '04',
  May: '05',
  Jun: '06',
  Jul: '07',
  Aug: '08',
  Sep: '09',
  Oct: '10',
  Nov: '11',
  Dec: '12',
};

const ACCESS_REGEX =
  /^(\S+)\s+\S+\s+\S+\s+\[([^\]]+)\]\s+"([A-Z]+)\s+(\S+)\s+HTTP\/[\d.]+"\s+(\d{3})\s+(?:\d+|-)\s+"([^"]*)"\s+"([^"]*)"/;

const SYSLOG_REGEX =
  /^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}:\d{2}:\d{2})\s+\S+\s+(\S+?)(?:\[\d+\])?:\s+(.*)$/;

const IPV4_EXTRACT = /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/;

const SENSITIVE_PATHS_REGEX =
  /(\.env|admin\.php|backup\.zip|wp-admin|phpmyadmin|config\.php|\.git|robots\.txt|xmlrpc\.php)/i;
const SCANNER_UA_REGEX = /\b(nmap|nikto|sqlmap|gobuster|dirb|wpscan|ffuf|wfuzz|masscan|nuclei|hydra)\b/i;
const SQLI_REGEX = /(union\s+select|'\s*or\s+1\s*=\s*1|--\s*$|--\b|information_schema|sleep\(\d+\))/i;
const XSS_REGEX = /(<script|onerror\s*=|onload\s*=|javascript:|alert\()/i;
const IDOR_REGEX = /\/api\/users\/\d+/i;
const TRAVERSAL_REGEX = /(\.\.\/|\.\.\\|%2e%2e%2f|\/etc\/passwd|\/etc\/shadow)/i;
const AUTH_PATH_REGEX = /\/(login|admin|signin|auth|wp-login)\b/i;
const ALLOWED_SURICATA_TYPES = new Set(['alert', 'http', 'dns', 'anomaly', 'flow']);

export interface ParseBatchResult {
  events: NormalizedEvent[];
  malformedSkipped: number;
}

export function isValidIpAddress(ip: string): boolean {
  const ipv4 = /^(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;
  const ipv6 = /^[0-9a-fA-F:]{2,45}$/;
  return ipv4.test(ip) || ipv6.test(ip);
}

function deterministicEventId(sourceLog: SourceLog, timestamp: string, srcIp: string, raw: string): string {
  return crypto
    .createHash('sha256')
    .update(`${sourceLog}|${timestamp}|${srcIp}|${raw}`)
    .digest('hex')
    .slice(0, 16);
}

function normalizeApacheTimestampToUtc(rawTs: string): string | null {
  const m = rawTs.match(/^(\d{2})\/([A-Za-z]{3})\/(\d{4}):(\d{2}:\d{2}:\d{2})\s+([+-]\d{2})(\d{2})$/);
  if (!m) {
    const parsed = Date.parse(rawTs);
    return Number.isNaN(parsed) ? null : new Date(parsed).toISOString();
  }
  const [, day, monStr, year, time, tzH, tzM] = m;
  const month = MONTH_MAP[monStr];
  if (!month) return null;
  const parsed = Date.parse(`${year}-${month}-${day}T${time}${tzH}:${tzM}`);
  return Number.isNaN(parsed) ? null : new Date(parsed).toISOString();
}

function normalizeSyslogTimestampToUtc(monthStr: string, dayStr: string, timeStr: string): string | null {
  const month = MONTH_MAP[monthStr];
  if (!month) return null;
  const year = new Date().getUTCFullYear();
  const day = dayStr.padStart(2, '0');
  const parsed = Date.parse(`${year}-${month}-${day}T${timeStr}Z`);
  return Number.isNaN(parsed) ? null : new Date(parsed).toISOString();
}

function normalizeIsoTimestampToUtc(rawTs: string): string | null {
  const fixed = rawTs.trim().replace(' ', 'T').replace(/([+-]\d{2})(\d{2})$/, '$1:$2');
  const withTz = /Z$|[+-]\d{2}:\d{2}$/.test(fixed) ? fixed : `${fixed}Z`;
  const parsed = Date.parse(withTz);
  return Number.isNaN(parsed) ? null : new Date(parsed).toISOString();
}

function safeDecode(value: string): string {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}

function mapSuricataSeverity(rawSeverity: unknown, stage: KillChainStage): number {
  if (stage === 'S4_COMPROMISE') return 10;
  if (typeof rawSeverity === 'number') {
    if (rawSeverity <= 1) return stage === 'S3_AUTH_ATTACK' ? 10 : 9;
    if (rawSeverity === 2) return stage === 'S3_AUTH_ATTACK' ? 7 : 6;
    if (rawSeverity >= 3) return stage === 'S0_BENIGN' ? 3 : 4;
  }
  switch (stage) {
    case 'S3_AUTH_ATTACK':
      return 7;
    case 'S2_WEB_EXPLOIT':
      return 6;
    case 'S1_RECON':
      return 3;
    default:
      return 1;
  }
}

function applyCustomRules(
  event: NormalizedEvent,
  compiledRules: CompiledCustomRule[],
): NormalizedEvent {
  if (compiledRules.length === 0) return event;
  const searchTarget = `${event.raw} ${event.signature} ${event.uri_path ?? ''} ${event.user_agent ?? ''}`;
  let matched: CompiledCustomRule | null = null;
  for (const entry of compiledRules) {
    if (entry.regex.test(searchTarget)) {
      if (!matched || entry.rule.severity > matched.rule.severity) {
        matched = entry;
      }
    }
  }
  if (!matched) return event;
  return {
    ...event,
    stage: matched.rule.stage,
    mitre_id: matched.rule.mitre_id,
    mitre_tactic: getStageTactic(matched.rule.stage),
    severity: matched.rule.severity,
    signature: `${matched.rule.label} (${event.signature.slice(0, 72)})`,
    matched_rule_id: matched.rule.id,
  };
}

function parseAccessLine(
  trimmed: string,
  knownScannerIps: Set<string>,
  compiledRules: CompiledCustomRule[],
): NormalizedEvent | null {
  const match = trimmed.match(ACCESS_REGEX);
  if (!match) return null;
  const [, srcIp, rawTs, method, rawPath, statusStr, , userAgent] = match;
  if (!isValidIpAddress(srcIp)) return null;

  const timestamp = normalizeApacheTimestampToUtc(rawTs);
  if (!timestamp) return null;

  const status = Number.parseInt(statusStr, 10);
  const decodedPath = safeDecode(rawPath);
  const pathOnly = decodedPath.split('?')[0];

  let stage: KillChainStage = 'S0_BENIGN';
  let mitre_id = 'NONE';
  let mitre_tactic = 'Benign';
  let severity = 1;
  let signature = `HTTP ${status} ${method} ${pathOnly}`;

  if ((status === 401 || status === 403) && AUTH_PATH_REGEX.test(decodedPath)) {
    stage = 'S3_AUTH_ATTACK';
    mitre_id = 'T1110';
    mitre_tactic = 'Credential Access';
    severity = 7;
    signature = `HTTP ${status} Auth Probe on ${pathOnly}`;
  } else if (SQLI_REGEX.test(decodedPath)) {
    stage = 'S2_WEB_EXPLOIT';
    mitre_id = 'T1190';
    mitre_tactic = 'Initial Access';
    severity = 6;
    signature = `SQL Injection Probe (${pathOnly})`;
  } else if (XSS_REGEX.test(decodedPath)) {
    stage = 'S2_WEB_EXPLOIT';
    mitre_id = 'T1190';
    mitre_tactic = 'Initial Access';
    severity = 6;
    signature = `XSS Payload Detected (${pathOnly})`;
  } else if (TRAVERSAL_REGEX.test(decodedPath)) {
    stage = 'S2_WEB_EXPLOIT';
    mitre_id = 'T1190';
    mitre_tactic = 'Initial Access';
    severity = 6;
    signature = `Path Traversal Attempt (${pathOnly})`;
  } else if (IDOR_REGEX.test(decodedPath)) {
    stage = 'S2_WEB_EXPLOIT';
    mitre_id = 'T1190';
    mitre_tactic = 'Initial Access';
    severity = 6;
    signature = `IDOR Enumeration Probe (${decodedPath})`;
  } else if (SCANNER_UA_REGEX.test(userAgent)) {
    const toolMatch = userAgent.match(SCANNER_UA_REGEX);
    knownScannerIps.add(srcIp);
    stage = 'S1_RECON';
    mitre_id = 'T1595';
    mitre_tactic = 'Reconnaissance';
    severity = 3;
    signature = `Scanner Recon (${toolMatch ? toolMatch[1].toLowerCase() : 'scanner'}) on ${pathOnly}`;
  } else if (status === 404 && SENSITIVE_PATHS_REGEX.test(decodedPath)) {
    stage = 'S1_RECON';
    mitre_id = 'T1595';
    mitre_tactic = 'Reconnaissance';
    severity = 3;
    signature = `Sensitive Path 404 Probe (${pathOnly})`;
  }

  const baseEvent: NormalizedEvent = {
    id: deterministicEventId('access', timestamp, srcIp, trimmed),
    timestamp,
    source_log: 'access',
    src_ip: srcIp,
    dest_port: 80,
    flow_id: null,
    stage,
    mitre_id,
    mitre_tactic,
    signature,
    severity,
    raw: trimmed,
    user_agent: userAgent && userAgent !== '-' ? userAgent : null,
    uri_path: decodedPath,
    suricata_sid: null,
    matched_rule_id: null,
  };
  return applyCustomRules(baseEvent, compiledRules);
}

function parseAuthLine(
  trimmed: string,
  authFailuresByIp: Map<string, number>,
  knownScannerIps: Set<string>,
  compiledRules: CompiledCustomRule[],
): NormalizedEvent | null {
  const match = trimmed.match(SYSLOG_REGEX);
  if (!match) return null;

  const [, mon, day, time, daemon, message] = match;
  const timestamp = normalizeSyslogTimestampToUtc(mon, day, time);
  if (!timestamp) return null;

  const ipMatch = message.match(/(?:from|rhost=)\s*((?:\d{1,3}\.){3}\d{1,3})/) ?? message.match(IPV4_EXTRACT);
  if (!ipMatch) return null;
  const srcIp = ipMatch[1] ?? ipMatch[0];
  if (!isValidIpAddress(srcIp)) return null;

  const procLower = daemon.toLowerCase();
  const dest_port = procLower.includes('ssh') ? 22 : null;

  let stage: KillChainStage = 'S0_BENIGN';
  let mitre_id = 'NONE';
  let mitre_tactic = 'Benign';
  let severity = 1;
  let signature = `${daemon}: ${message.slice(0, 80)}`;

  if (/Failed password/i.test(message)) {
    const userMatch = message.match(/Failed password for (?:invalid user )?(\S+)/i);
    authFailuresByIp.set(srcIp, (authFailuresByIp.get(srcIp) ?? 0) + 1);
    stage = 'S3_AUTH_ATTACK';
    mitre_id = 'T1110';
    mitre_tactic = 'Credential Access';
    severity = 7;
    signature = `SSH Failed Password (user: ${userMatch ? userMatch[1] : 'unknown'})`;
  } else if (/Invalid user/i.test(message)) {
    const userMatch = message.match(/Invalid user (\S+)/i);
    authFailuresByIp.set(srcIp, (authFailuresByIp.get(srcIp) ?? 0) + 1);
    stage = 'S3_AUTH_ATTACK';
    mitre_id = 'T1110';
    mitre_tactic = 'Credential Access';
    severity = 7;
    signature = `SSH Invalid User Probe (${userMatch ? userMatch[1] : 'unknown'})`;
  } else if (/Accepted password/i.test(message)) {
    const userMatch = message.match(/Accepted password for (\S+)/i);
    const failures = authFailuresByIp.get(srcIp) ?? 0;
    const isSuspicious = failures > 0 || knownScannerIps.has(srcIp);
    if (isSuspicious) {
      stage = 'S4_COMPROMISE';
      mitre_id = 'T1078';
      mitre_tactic = 'Initial Access';
      severity = 10;
      signature =
        failures > 0
          ? `Accepted Password After ${failures} Failures (user: ${userMatch ? userMatch[1] : 'unknown'})`
          : `Accepted Password from Flagged Scanner IP (user: ${userMatch ? userMatch[1] : 'unknown'})`;
    } else {
      signature = `SSH Login Accepted (user: ${userMatch ? userMatch[1] : 'unknown'})`;
    }
  } else if (
    procLower === 'sudo' &&
    (/\/bin\/(ba)?sh\b/i.test(message) || /USER=root/i.test(message) || /COMMAND=/i.test(message))
  ) {
    const cmdMatch = message.match(/COMMAND=([^;]+)/i);
    stage = 'S4_COMPROMISE';
    mitre_id = 'T1548';
    mitre_tactic = 'Privilege Escalation';
    severity = 10;
    signature = `Sudo Privilege Escalation (${cmdMatch ? cmdMatch[1].trim() : 'root shell'})`;
  } else {
    // Allow custom rules to match otherwise ignored syslog lines
    if (compiledRules.length === 0) return null;
    const candidate: NormalizedEvent = {
      id: deterministicEventId('auth', timestamp, srcIp, trimmed),
      timestamp,
      source_log: 'auth',
      src_ip: srcIp,
      dest_port,
      flow_id: null,
      stage,
      mitre_id,
      mitre_tactic,
      signature,
      severity,
      raw: trimmed,
      user_agent: null,
      uri_path: null,
      suricata_sid: null,
      matched_rule_id: null,
    };
    const matched = applyCustomRules(candidate, compiledRules);
    return matched.matched_rule_id ? matched : null;
  }

  const baseEvent: NormalizedEvent = {
    id: deterministicEventId('auth', timestamp, srcIp, trimmed),
    timestamp,
    source_log: 'auth',
    src_ip: srcIp,
    dest_port,
    flow_id: null,
    stage,
    mitre_id,
    mitre_tactic,
    signature,
    severity,
    raw: trimmed,
    user_agent: null,
    uri_path: null,
    suricata_sid: null,
    matched_rule_id: null,
  };
  return applyCustomRules(baseEvent, compiledRules);
}

function parseSuricataLine(
  trimmed: string,
  knownScannerIps: Set<string>,
  compiledRules: CompiledCustomRule[],
): { event: NormalizedEvent | null; ignoredStats: boolean } {
  let obj: unknown;
  try {
    obj = JSON.parse(trimmed);
  } catch {
    return { event: null, ignoredStats: false };
  }
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) {
    return { event: null, ignoredStats: false };
  }

  const record = obj as Record<string, unknown>;
  const eventType = typeof record.event_type === 'string' ? record.event_type.toLowerCase() : '';
  if (eventType === 'stats') {
    return { event: null, ignoredStats: true };
  }
  if (!ALLOWED_SURICATA_TYPES.has(eventType)) {
    return { event: null, ignoredStats: false };
  }

  const srcIp = typeof record.src_ip === 'string' ? record.src_ip : '';
  if (!isValidIpAddress(srcIp)) {
    return { event: null, ignoredStats: false };
  }

  const rawTs = typeof record.timestamp === 'string' ? record.timestamp : '';
  const timestamp = rawTs ? normalizeIsoTimestampToUtc(rawTs) : null;
  if (!timestamp) {
    return { event: null, ignoredStats: false };
  }

  const dest_port =
    typeof record.dest_port === 'number' && Number.isFinite(record.dest_port)
      ? record.dest_port
      : typeof record.dest_port === 'string' && /^\d+$/.test(record.dest_port)
        ? Number.parseInt(record.dest_port, 10)
        : null;

  const flow_id =
    record.flow_id !== undefined && record.flow_id !== null ? String(record.flow_id) : null;

  const alertObj =
    record.alert && typeof record.alert === 'object' ? (record.alert as Record<string, unknown>) : null;
  const httpObj =
    record.http && typeof record.http === 'object' ? (record.http as Record<string, unknown>) : null;
  const dnsObj =
    record.dns && typeof record.dns === 'object' ? (record.dns as Record<string, unknown>) : null;

  let signature = `Suricata ${eventType}`;
  if (alertObj && typeof alertObj.signature === 'string') {
    signature = alertObj.signature;
  } else if (httpObj && typeof httpObj.url === 'string') {
    signature = `Suricata HTTP ${String(httpObj.http_method ?? 'REQ')} ${httpObj.url}`;
  } else if (dnsObj && typeof dnsObj.rrname === 'string') {
    signature = `Suricata DNS Query (${dnsObj.rrname})`;
  }

  const inspectText = `${signature} ${httpObj && typeof httpObj.url === 'string' ? httpObj.url : ''}`;
  let stage: KillChainStage = 'S0_BENIGN';
  let mitre_id = 'NONE';
  let mitre_tactic = 'Benign';

  if (/(reverse shell|c2|beacon|trojan|meterpreter|command and control|exfil)/i.test(inspectText)) {
    stage = 'S4_COMPROMISE';
    mitre_id = 'T1071';
    mitre_tactic = 'Command & Control';
  } else if (/(brute|credential|login|ssh.*fail|password)/i.test(inspectText)) {
    stage = 'S3_AUTH_ATTACK';
    mitre_id = 'T1110';
    mitre_tactic = 'Credential Access';
  } else if (
    SQLI_REGEX.test(inspectText) ||
    XSS_REGEX.test(inspectText) ||
    TRAVERSAL_REGEX.test(inspectText) ||
    IDOR_REGEX.test(inspectText) ||
    /(web_server|exploit|injection|rce)/i.test(inspectText)
  ) {
    stage = 'S2_WEB_EXPLOIT';
    mitre_id = 'T1190';
    mitre_tactic = 'Initial Access';
  } else if (/(scan|recon|nmap|nikto|gobuster|dirb|wpscan|enum|probe)/i.test(inspectText)) {
    knownScannerIps.add(srcIp);
    stage = 'S1_RECON';
    mitre_id = 'T1595';
    mitre_tactic = 'Reconnaissance';
  } else if (eventType === 'alert') {
    stage = 'S1_RECON';
    mitre_id = 'T1595';
    mitre_tactic = 'Reconnaissance';
  }

  const severity = mapSuricataSeverity(alertObj?.severity, stage);
  const suricataSid =
    alertObj && typeof alertObj.signature_id === 'number' && Number.isFinite(alertObj.signature_id)
      ? alertObj.signature_id
      : alertObj && typeof alertObj.signature_id === 'string' && /^\d+$/.test(alertObj.signature_id)
        ? Number.parseInt(alertObj.signature_id, 10)
        : null;
  const httpUrl = httpObj && typeof httpObj.url === 'string' ? httpObj.url : null;
  const httpUa =
    httpObj && typeof httpObj.http_user_agent === 'string' ? httpObj.http_user_agent : null;

  const baseEvent: NormalizedEvent = {
    id: deterministicEventId('suricata', timestamp, srcIp, trimmed),
    timestamp,
    source_log: 'suricata',
    src_ip: srcIp,
    dest_port,
    flow_id,
    stage,
    mitre_id,
    mitre_tactic,
    signature,
    severity,
    raw: trimmed,
    user_agent: httpUa,
    uri_path: httpUrl,
    suricata_sid: suricataSid,
    matched_rule_id: null,
  };

  return {
    event: applyCustomRules(baseEvent, compiledRules),
    ignoredStats: false,
  };
}

/**
 * Auto-detects format per line so mixed pasted logs and uploaded files parse seamlessly.
 * Pass existingAuthFailures/existingScannerIps to preserve correlation context across batches.
 */
export function parseAutoTelemetry(
  content: string,
  existingAuthFailures: Map<string, number> = new Map(),
  existingScannerIps: Set<string> = new Set(),
  compiledRules: CompiledCustomRule[] = [],
): ParseBatchResult {
  const events: NormalizedEvent[] = [];
  let malformedSkipped = 0;

  const lines = content.split(/\r?\n/);

  for (const rawLine of lines) {
    const trimmed = rawLine.trim();
    if (!trimmed) continue;

    if (trimmed.startsWith('{')) {
      const { event, ignoredStats } = parseSuricataLine(trimmed, existingScannerIps, compiledRules);
      if (event) {
        events.push(event);
      } else if (!ignoredStats) {
        malformedSkipped += 1;
      }
      continue;
    }

    if (ACCESS_REGEX.test(trimmed)) {
      const ev = parseAccessLine(trimmed, existingScannerIps, compiledRules);
      if (ev) events.push(ev);
      else malformedSkipped += 1;
      continue;
    }

    if (SYSLOG_REGEX.test(trimmed)) {
      const ev = parseAuthLine(trimmed, existingAuthFailures, existingScannerIps, compiledRules);
      if (ev) events.push(ev);
      else malformedSkipped += 1;
      continue;
    }

    malformedSkipped += 1;
  }

  return { events, malformedSkipped };
}
