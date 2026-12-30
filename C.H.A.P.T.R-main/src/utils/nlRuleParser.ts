import type { AttackStage } from '../../shared/types';

export interface GeneratedFirewallPolicy {
  action: 'DENY' | 'ALLOW';
  direction: 'IN' | 'OUT';
  protocol: 'tcp' | 'udp' | 'icmp' | 'all';
  ports: number[];
  srcIps: string[];
  summaryLabel: string;
  warning: string | null;
  iptables: string;
  ufw: string;
  nginx: string | null;
  suricata: string;
}

export interface ParsedNlRule {
  intent: 'firewall' | 'detection';
  pattern: string;
  stage: AttackStage;
  mitreId: string;
  severity: number;
  label: string;
  terms: string[];
  summary: string;
  firewall: GeneratedFirewallPolicy | null;
}

const DEFAULT_MITRE_BY_STAGE: Record<AttackStage, string> = {
  S1_RECON: 'T1595',
  S2_WEB_EXPLOIT: 'T1190',
  S3_AUTH_ATTACK: 'T1110',
  S4_COMPROMISE: 'T1078',
};

const DEFAULT_SEV_BY_STAGE: Record<AttackStage, number> = {
  S1_RECON: 4,
  S2_WEB_EXPLOIT: 7,
  S3_AUTH_ATTACK: 7,
  S4_COMPROMISE: 9,
};

const SERVICE_PORT_ALIASES: Array<{ name: string; regex: RegExp; port: number; proto: 'tcp' | 'udp' }> = [
  { name: 'SSH', regex: /\bssh\b/i, port: 22, proto: 'tcp' },
  { name: 'HTTPS', regex: /\bhttps\b/i, port: 443, proto: 'tcp' },
  { name: 'HTTP', regex: /\bhttp\b/i, port: 80, proto: 'tcp' },
  { name: 'FTP', regex: /\bftp\b/i, port: 21, proto: 'tcp' },
  { name: 'Telnet', regex: /\btelnet\b/i, port: 23, proto: 'tcp' },
  { name: 'SMTP', regex: /\bsmtp\b/i, port: 25, proto: 'tcp' },
  { name: 'DNS', regex: /\bdns\b/i, port: 53, proto: 'udp' },
  { name: 'SMB', regex: /\bsmb\b/i, port: 445, proto: 'tcp' },
  { name: 'MySQL', regex: /\bmysql\b/i, port: 3306, proto: 'tcp' },
  { name: 'PostgreSQL', regex: /\bpostgres(?:ql)?\b/i, port: 5432, proto: 'tcp' },
  { name: 'RDP', regex: /\brdp\b/i, port: 3389, proto: 'tcp' },
  { name: 'Redis', regex: /\bredis\b/i, port: 6379, proto: 'tcp' },
];

const IPV4_GLOBAL = /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g;

function escapeRegexLiteral(term: string): string {
  return term.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function isValidRegex(pattern: string): boolean {
  try {
    new RegExp(pattern, 'i');
    return true;
  } catch {
    return false;
  }
}

function isValidIpv4(ip: string): boolean {
  return /^(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}$/.test(ip);
}

function extractValidIps(text: string): string[] {
  const matches = text.match(IPV4_GLOBAL) ?? [];
  return Array.from(new Set(matches.filter(isValidIpv4))).slice(0, 10);
}

function extractPorts(textLower: string): { ports: number[]; inferredProto: 'tcp' | 'udp' | null } {
  const found = new Set<number>();
  let inferredProto: 'tcp' | 'udp' | null = null;

  // Match "port 80", "ports 80, 443", "port 80 and 443", "port 80/tcp", ":8080"
  const portClauseMatches = textLower.matchAll(
    /\bports?\s+([0-9]{1,5}(?:\s*(?:,|and|or|\s)\s*[0-9]{1,5})*)/g,
  );
  for (const m of portClauseMatches) {
    const nums = m[1].match(/\b\d{1,5}\b/g) ?? [];
    for (const raw of nums) {
      const n = Number.parseInt(raw, 10);
      if (n >= 1 && n <= 65535) found.add(n);
    }
  }

  // Match single "port:80" or "80/tcp" or "53/udp"
  const slashMatches = textLower.matchAll(/\b(\d{1,5})\/(tcp|udp)\b/g);
  for (const m of slashMatches) {
    const n = Number.parseInt(m[1], 10);
    if (n >= 1 && n <= 65535) {
      found.add(n);
      inferredProto = m[2] as 'tcp' | 'udp';
    }
  }

  // If no explicit numeric port was provided, check well-known service names
  if (found.size === 0) {
    for (const svc of SERVICE_PORT_ALIASES) {
      if (svc.regex.test(textLower)) {
        found.add(svc.port);
        if (!inferredProto) inferredProto = svc.proto;
      }
    }
  }

  return {
    ports: Array.from(found).sort((a, b) => a - b).slice(0, 12),
    inferredProto,
  };
}

function tryParseFirewallIntent(rawText: string, textLower: string): ParsedNlRule | null {
  const hasBlockVerb = /\b(stop|block|drop|deny|ban|close|reject|prevent|disable|restrict|cut\s*off|shut\s*down)\b/.test(
    textLower,
  );
  const hasAllowVerb = /\b(allow|permit|open|accept|whitelist)\b/.test(textLower);
  if (!hasBlockVerb && !hasAllowVerb) return null;

  // Do not hijack classic detection requests containing attack keywords / paths unless a port or IP is targeted
  const { ports, inferredProto } = extractPorts(textLower);
  const srcIps = extractValidIps(rawText);
  const hasNetworkWord = /\b(port|ports|traffic|inbound|incoming|outbound|outgoing|icmp|tcp|udp|firewall|iptables|ufw|connections?|all\s+in|all\s+out|from\s+\d)\b/.test(
    textLower,
  );
  const hasExplicitPath = /(?:\/[a-zA-Z0-9._-]+|\.(?:env|git|bak|php|zip|sql|log|conf)\b)/.test(rawText);
  const hasAttackPayloadWord = /\b(sqlmap|union\s+select|xss|sqli|traversal|failed\s+ssh|sudo\s+root|nmap|nikto|gobuster)\b/i.test(
    rawText,
  );

  if (hasAttackPayloadWord || (hasExplicitPath && ports.length === 0 && srcIps.length === 0)) {
    return null;
  }

  if (ports.length === 0 && srcIps.length === 0 && !hasNetworkWord) {
    return null;
  }

  const action: 'DENY' | 'ALLOW' = hasAllowVerb && !hasBlockVerb ? 'ALLOW' : 'DENY';
  const isOutbound = /\b(out|outbound|outgoing|output|egress)\b/.test(textLower);
  const direction: 'IN' | 'OUT' = isOutbound ? 'OUT' : 'IN';

  let protocol: GeneratedFirewallPolicy['protocol'] = 'tcp';
  if (/\bicmp\b|\bping\b/.test(textLower)) {
    protocol = 'icmp';
  } else if (/\budp\b/.test(textLower)) {
    protocol = 'udp';
  } else if (/\btcp\b/.test(textLower)) {
    protocol = 'tcp';
  } else if (inferredProto) {
    protocol = inferredProto;
  } else if (ports.length === 1 && ports[0] === 53) {
    protocol = 'udp';
  } else if (ports.length === 0) {
    protocol = 'all';
  }

  const chain = direction === 'IN' ? 'INPUT' : 'OUTPUT';
  const iptTarget = action === 'ALLOW' ? 'ACCEPT' : 'DROP';
  const ufwVerb = action === 'ALLOW' ? 'allow' : 'deny';
  const ufwDir = direction === 'IN' ? 'in' : 'out';
  const suriAction = action === 'ALLOW' ? 'pass' : 'drop';

  const iptablesLines: string[] = [];
  const ufwLines: string[] = [];
  const suriLines: string[] = [];

  const protoFlag = protocol === 'all' ? '' : ` -p ${protocol}`;
  const portIptFlag =
    protocol === 'icmp' || ports.length === 0
      ? ''
      : ports.length === 1
        ? ` --dport ${ports[0]}`
        : ` -m multiport --dports ${ports.join(',')}`;

  const ipList = srcIps.length > 0 ? srcIps : [null];
  for (let i = 0; i < ipList.length; i += 1) {
    const ip = ipList[i];
    const ipIptFlag = ip ? (direction === 'IN' ? ` -s ${ip}` : ` -d ${ip}`) : '';
    iptablesLines.push(`sudo iptables -A ${chain}${ipIptFlag}${protoFlag}${portIptFlag} -j ${iptTarget}`);

    if (ip && ports.length > 0 && protocol !== 'icmp') {
      for (const p of ports) {
        const fromTo = direction === 'IN' ? `from ${ip} to any` : `from any to ${ip}`;
        ufwLines.push(`sudo ufw ${ufwVerb} ${ufwDir} ${fromTo} port ${p} proto ${protocol}`);
      }
    } else if (ip) {
      const fromTo = direction === 'IN' ? `from ${ip} to any` : `from any to ${ip}`;
      ufwLines.push(`sudo ufw ${ufwVerb} ${ufwDir} ${fromTo}`);
    } else if (ports.length > 0 && protocol !== 'icmp') {
      for (const p of ports) {
        ufwLines.push(`sudo ufw ${ufwVerb} ${ufwDir} ${p}/${protocol}`);
      }
    } else if (protocol === 'icmp') {
      ufwLines.push(`# UFW ICMP rule: edit /etc/ufw/before.rules to ${ufwVerb} ICMP`);
    } else {
      ufwLines.push(`sudo ufw default ${ufwVerb} ${direction === 'IN' ? 'incoming' : 'outgoing'}`);
    }

    const suriProto = protocol === 'all' ? 'ip' : protocol;
    const suriSrc = direction === 'IN' ? (ip ?? 'any') : 'any';
    const suriDst = direction === 'OUT' ? (ip ?? 'any') : 'any';
    if (ports.length > 0 && protocol !== 'icmp') {
      for (const p of ports) {
        const sid = 9500000 + ((p + i * 1000) % 499999);
        const msgTarget = ip ? `${ip} port ${p}` : `all ${direction} port ${p}`;
        suriLines.push(
          `${suriAction} ${suriProto} ${suriSrc} any -> ${suriDst} ${p} (msg:"Policy ${action} ${msgTarget}"; sid:${sid}; rev:1;)`,
        );
      }
    } else {
      const sid = 9510000 + i;
      const msgTarget = ip ?? `all ${direction} ${suriProto}`;
      suriLines.push(
        `${suriAction} ${suriProto} ${suriSrc} any -> ${suriDst} any (msg:"Policy ${action} ${msgTarget}"; sid:${sid}; rev:1;)`,
      );
    }
  }

  let nginx: string | null = null;
  if (action === 'DENY' && (ports.includes(80) || ports.includes(443) || srcIps.length > 0)) {
    if (srcIps.length > 0) {
      nginx = [
        `# Deny selected source IP(s) inside Nginx server/location block`,
        ...srcIps.map((ip) => `deny ${ip};`),
      ].join('\n');
    } else {
      const listenPorts = ports.filter((p) => p === 80 || p === 443);
      nginx = [
        `# Reject traffic on HTTP port(s) ${listenPorts.join(', ')} inside Nginx server block`,
        `server {`,
        ...listenPorts.map((p) => `    listen ${p}${p === 443 ? ' ssl' : ''};`),
        `    server_name _;`,
        `    return 403;`,
        `}`,
      ].join('\n');
    }
  }

  // Helpful safety warning when shutting down critical ports
  let warning: string | null = null;
  if (action === 'DENY' && srcIps.length === 0) {
    if (ports.includes(22)) {
      warning = 'Caution: Blocking port 22 for all hosts can lock you out of remote SSH access. Restrict by source IP when possible.';
    } else if (ports.includes(80) || ports.includes(443)) {
      warning = 'Caution: Blocking port 80/443 for all hosts stops inbound web traffic to this server.';
    } else if (ports.length === 0 && direction === 'IN') {
      warning = 'Caution: Default-deny incoming blocks all ports. Ensure SSH (port 22) is allowed first.';
    }
  }

  const targetSummaryParts: string[] = [];
  if (srcIps.length > 0) targetSummaryParts.push(`IP ${srcIps.join(', ')}`);
  else targetSummaryParts.push('ALL');
  targetSummaryParts.push(direction === 'IN' ? 'INBOUND' : 'OUTBOUND');
  if (protocol !== 'all') targetSummaryParts.push(protocol.toUpperCase());
  if (ports.length > 0) targetSummaryParts.push(`PORT ${ports.join(', ')}`);

  const summaryLabel = `${action} ${targetSummaryParts.join(' · ')}`;

  // Build a clean, real log-detection rule matching the targeted port/IP (never the raw English sentence!)
  let pattern: string;
  let terms: string[];
  let stage: AttackStage = 'S1_RECON';
  let mitreId = 'T1595';
  let severity = extractSeverity(textLower, 'S1_RECON');

  if (srcIps.length > 0 && ports.length === 0) {
    pattern = srcIps.map(escapeRegexLiteral).join('|');
    terms = srcIps;
    stage = 'S2_WEB_EXPLOIT';
    mitreId = 'T1190';
    severity = extractSeverity(textLower, 'S2_WEB_EXPLOIT');
  } else if (ports.length > 0) {
    const portAlt = ports
      .map((p) => {
        if (p === 80) return `"dest_port":\\s*80\\b|\\bport\\s+80\\b|HTTP\\/[\\d.]+`;
        if (p === 22) return `"dest_port":\\s*22\\b|\\bport\\s+22\\b|sshd`;
        return `"dest_port":\\s*${p}\\b|\\bport\\s+${p}\\b`;
      })
      .join('|');
    pattern = portAlt.slice(0, 120);
    terms = ports.map((p) => `port ${p}`);
    if (ports.includes(22) || ports.includes(3389)) {
      stage = 'S3_AUTH_ATTACK';
      mitreId = 'T1110';
      severity = extractSeverity(textLower, 'S3_AUTH_ATTACK');
    } else {
      stage = 'S1_RECON';
      mitreId = 'T1595';
      severity = Math.max(severity, 5);
    }
  } else {
    pattern = protocol === 'icmp' ? '\\bicmp\\b' : '.*';
    terms = [protocol];
  }

  const label = `Firewall Policy: ${summaryLabel}`.slice(0, 100);
  const summary = `Firewall Rule Ready: ${summaryLabel}`;

  return {
    intent: 'firewall',
    pattern,
    stage,
    mitreId,
    severity,
    label,
    terms,
    summary,
    firewall: {
      action,
      direction,
      protocol,
      ports,
      srcIps,
      summaryLabel,
      warning,
      iptables: iptablesLines.join('\n'),
      ufw: ufwLines.join('\n'),
      nginx,
      suricata: suriLines.join('\n'),
    },
  };
}

function detectStage(textLower: string): AttackStage {
  const asClause = textLower.match(/\bas\s+(?:a\s+|an\s+)?([a-z0-9_ -]{3,32})/);
  const targets = asClause ? [asClause[1], textLower] : [textLower];

  for (const target of targets) {
    if (/(s4_compromise|compromise|reverse\s*shell|\bshell\b|\bsudo\b|\broot\b|\bc2\b|backdoor|persistence|exfil)/.test(target)) {
      return 'S4_COMPROMISE';
    }
    if (/(s3_auth_attack|\bauth\b|login|brute|password|credential|\b401\b|\b403\b)/.test(target)) {
      return 'S3_AUTH_ATTACK';
    }
    if (/(s2_web_exploit|exploit|sqli|sql\s+inject|xss|idor|injection|\bweb\b|traversal)/.test(target)) {
      return 'S2_WEB_EXPLOIT';
    }
    if (/(s1_recon|recon|scan|probe|enum)/.test(target)) {
      return 'S1_RECON';
    }
  }
  return 'S2_WEB_EXPLOIT';
}

function extractSeverity(textLower: string, stage: AttackStage): number {
  const numMatch = textLower.match(/\b(?:severity|sev|level)\s*(?:of|=|:)?\s*(\d{1,2})\b/);
  if (numMatch) {
    const parsed = Number.parseInt(numMatch[1], 10);
    return Math.max(1, Math.min(10, parsed));
  }
  if (/\bcritical\b/.test(textLower)) return 9;
  if (/\bhigh\b/.test(textLower)) return 7;
  if (/\bmedium\b|\bmed\b/.test(textLower)) return 5;
  if (/\blow\b/.test(textLower)) return 3;
  return DEFAULT_SEV_BY_STAGE[stage];
}

function extractMitreId(rawText: string, textLower: string, stage: AttackStage): string {
  const explicit = rawText.match(/\b(T\d{4}(?:\.\d{3})?)\b/i);
  if (explicit) return explicit[1].toUpperCase();
  if (stage === 'S4_COMPROMISE' && /\bsudo\b/.test(textLower)) return 'T1548';
  return DEFAULT_MITRE_BY_STAGE[stage];
}

function stripLeadingFillers(raw: string): string {
  return raw
    .replace(/^(?:please\s+|can\s+you\s+|help\s+me\s+|i\s+need\s+to\s+|i\s+want\s+to\s+|i'd\s+like\s+to\s+|we\s+need\s+to\s+)+/i, '')
    .trim();
}

function cleanCandidatePhrase(raw: string): string {
  return raw
    .replace(/\s+\bas\s+(?:a\s+|an\s+)?(?:s[1-4]_[a-z_]+|recon\w*|scan\w*|probe\w*|enum\w*|web\s+exploit|exploit\w*|sqli|xss|idor|injection|traversal|auth\w*|login|brute\s*force|credential\w*|compromise\w*|persistence|shell|c2|backdoor).*$/i, '')
    .replace(/\s+(?:with\s+)?(?:severity|sev|level)\b.*$/i, '')
    .replace(/\s+(?:mitre(?:\s+id)?)\b.*$/i, '')
    .replace(/\s+(?:tagged|labeled|named)\b.*$/i, '')
    .trim();
}

function splitTerms(segment: string): string[] {
  return segment
    .split(/\s*(?:\bor\b|\||,)\s*/i)
    .map((t) =>
      t
        .trim()
        .replace(/^["'`]+|["'`]+$/g, '')
        .replace(/^(?:any|requests?|lines?|events?|traffic|logs?|urls?|paths?)\s+/i, '')
        .trim(),
    )
    .filter((t) => t.length > 0 && t.length <= 64);
}

function extractDetectionTerms(rawText: string): string[] {
  const cleanedInput = stripLeadingFillers(rawText);

  // 1. Explicitly quoted strings take top priority
  const quoted: string[] = [];
  const quoteRegex = /["']([^"']{1,64})["']/g;
  let qm: RegExpExecArray | null;
  while ((qm = quoteRegex.exec(cleanedInput)) !== null) {
    const val = qm[1].trim();
    if (val) quoted.push(val);
  }
  if (quoted.length > 0) {
    return Array.from(new Set(quoted));
  }

  // 2. Specific content triggers first so "Flag any request containing X" doesn't capture filler
  const orderedTriggers = [
    /\b(?:containing|matching|includes?|contains?)\s+(.+)/i,
    /\b(?:alert\s+on|watch\s+for|catch(?:\s+requests?)?(?:\s+to)?)\s+(.+)/i,
    /\b(?:detect|flag|block|watch)\s+(.+)/i,
    /\b(?:on|for)\s+(.+)/i,
  ];
  for (const re of orderedTriggers) {
    const tm = cleanedInput.match(re);
    if (tm && tm[1]) {
      const cleaned = cleanCandidatePhrase(tm[1]);
      const parts = splitTerms(cleaned);
      if (parts.length > 0) {
        return Array.from(new Set(parts));
      }
    }
  }

  // 3. Fallback: extract URL/file paths like /wp-admin, /secret-api, .git, .bak, .env
  const pathMatches = cleanedInput.match(/(?:\/[a-zA-Z0-9._-]+(?:\?[a-zA-Z0-9=&._%-]+)?|\.[a-zA-Z0-9]{2,8}\b)/g);
  if (pathMatches && pathMatches.length > 0) {
    return Array.from(new Set(pathMatches));
  }

  // 4. Reject vague conversational sentences with no clear trigger, path, or quote
  return [];
}

function toSafeRegexPattern(terms: string[]): string {
  const escapedParts = terms.map((term) => escapeRegexLiteral(term).replace(/\s+/g, '\\s+'));
  const combined = escapedParts.join('|');
  if (isValidRegex(combined)) return combined;
  return escapeRegexLiteral(terms[0] ?? 'suspicious');
}

export function parseNaturalLanguageRule(input: string): ParsedNlRule | { error: string } {
  const rawText = input.trim();
  if (rawText.length < 3) {
    return {
      error: 'Describe a firewall block (e.g., "Block all inbound traffic on port 80") or a log pattern (e.g., "Alert on /wp-admin or .git as recon severity 4").',
    };
  }

  const textLower = rawText.toLowerCase();

  // 1. Check firewall/network policy intent first (e.g., "i need to stop all in port 80", "block port 22 from 10.0.0.88")
  const fwParsed = tryParseFirewallIntent(rawText, textLower);
  if (fwParsed) return fwParsed;

  // 2. Otherwise parse as a log signature detection rule
  const stage = detectStage(textLower);
  const severity = extractSeverity(textLower, stage);
  const mitreId = extractMitreId(rawText, textLower, stage);
  const terms = extractDetectionTerms(rawText);

  if (terms.length === 0) {
    return {
      error:
        'Could not understand that rule. Try a firewall command like "Block all inbound port 80", or a detection rule like "Alert on /wp-admin or .git as recon severity 4".',
    };
  }

  const pattern = toSafeRegexPattern(terms).slice(0, 120);
  if (!isValidRegex(pattern)) {
    return { error: 'Could not build a safe regex from that phrase. Try simpler keywords separated by "or".' };
  }

  const displayTerms = terms.join(' | ');
  const label = `Custom NL Rule: ${displayTerms}`.slice(0, 100);
  const summary = `Parsed: ${pattern} → ${stage} (${mitreId}) • Sev ${severity}`;

  return {
    intent: 'detection',
    pattern,
    stage,
    mitreId,
    severity,
    label,
    terms,
    summary,
    firewall: null,
  };
}
