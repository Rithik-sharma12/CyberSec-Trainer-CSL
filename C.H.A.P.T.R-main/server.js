// server.ts
import crypto3 from "crypto";
import express from "express";
import multer from "multer";
import path from "path";

// server/predictor.ts
function buildPredictedChain(attackStages) {
  if (attackStages.length === 0) {
    return [
      {
        step: 1,
        stage: "S1_RECON (Active Scan / Path Probe)",
        stage_code: "S1_RECON",
        mitre_id: "T1595",
        confidence: 18,
        eta: "Low probability",
        summary: "Automated scanner probes sensitive files (/.env, /admin.php) if host becomes targeted."
      },
      {
        step: 2,
        stage: "S2_WEB_EXPLOIT (Injection / Traversal)",
        stage_code: "S2_WEB_EXPLOIT",
        mitre_id: "T1190",
        confidence: 8,
        eta: "Conditional",
        summary: "Exploit payloads follow only if reconnaissance exposes vulnerable endpoints."
      }
    ];
  }
  const last = attackStages[attackStages.length - 1];
  const sequence = [
    {
      stage_code: "S1_RECON",
      stage: "S1_RECON (Reconnaissance)",
      mitre_id: "T1595",
      baseConfidence: 82,
      eta: "Now",
      summary: "Directory brute-force and scanner fingerprinting to map exposed services."
    },
    {
      stage_code: "S2_WEB_EXPLOIT",
      stage: "S2_WEB_EXPLOIT (Web Exploitation)",
      mitre_id: "T1190",
      baseConfidence: 78,
      eta: "1\u20134 mins",
      summary: "SQLi, XSS, path traversal, or IDOR payloads targeting discovered endpoints."
    },
    {
      stage_code: "S3_AUTH_ATTACK",
      stage: "S3_AUTH_ATTACK (Credential Brute Force)",
      mitre_id: "T1110",
      baseConfidence: 84,
      eta: "Under 2 mins",
      summary: "Repeated HTTP /login 401/403 attempts and SSH password spraying."
    },
    {
      stage_code: "S4_COMPROMISE",
      stage: "S4_COMPROMISE (Account Takeover / Privesc)",
      mitre_id: "T1078 / T1548",
      baseConfidence: 88,
      eta: "Under 60 secs",
      summary: "Accepted login after failures, root sudo escalation, or reverse shell drop."
    },
    {
      stage_code: "LATERAL_MOVEMENT",
      stage: "Lateral Movement / C2 Persistence",
      mitre_id: "T1071",
      baseConfidence: 92,
      eta: "Immediate",
      summary: "Outbound C2 beacons, internal SMB/SSH pivoting, and staged data exfiltration."
    }
  ];
  const orderIndex = (code) => {
    switch (code) {
      case "S1_RECON":
        return 0;
      case "S2_WEB_EXPLOIT":
        return 1;
      case "S3_AUTH_ATTACK":
        return 2;
      case "S4_COMPROMISE":
        return 3;
      default:
        return -1;
    }
  };
  const highestObservedIdx = Math.max(...attackStages.map(orderIndex), orderIndex(last));
  const remaining = sequence.slice(Math.min(sequence.length - 1, highestObservedIdx + 1));
  if (highestObservedIdx >= 3) {
    return [
      {
        step: 1,
        stage: "Lateral Movement / Internal Pivot",
        stage_code: "LATERAL_MOVEMENT",
        mitre_id: "T1021",
        confidence: 92,
        eta: "Immediate",
        summary: "Pivot from compromised account over internal SSH/SMB to neighboring hosts."
      },
      {
        step: 2,
        stage: "Command & Control Persistence",
        stage_code: "LATERAL_MOVEMENT",
        mitre_id: "T1071",
        confidence: 87,
        eta: "Under 2 mins",
        summary: "Establish scheduled reverse-shell beacons and harvest local secrets/tokens."
      },
      {
        step: 3,
        stage: "Data Staging & Exfiltration",
        stage_code: "LATERAL_MOVEMENT",
        mitre_id: "T1041",
        confidence: 76,
        eta: "Within 5\u201310 mins",
        summary: "Archive sensitive database/config files and push outbound over encrypted tunnel."
      }
    ];
  }
  return remaining.map((item, idx) => ({
    step: idx + 1,
    stage: item.stage,
    stage_code: item.stage_code,
    mitre_id: item.mitre_id,
    confidence: Math.max(38, item.baseConfidence - idx * 14),
    eta: idx === 0 ? item.eta : `Step +${idx + 1} (${idx * 2 + 2}\u2013${idx * 3 + 5} mins)`,
    summary: item.summary
  }));
}
function predictNextMove(stagesObserved) {
  const attackStages = stagesObserved.filter((s) => s !== "S0_BENIGN");
  const predicted_chain = buildPredictedChain(attackStages);
  if (attackStages.length === 0) {
    return {
      next_stage: "No Threat Detected",
      confidence: 95,
      time_window: "N/A",
      recommended_action: "Maintain baseline HTTP/network monitoring; no containment required.",
      rationale: "Only benign events (S0_BENIGN) were observed from this source IP.",
      predicted_chain
    };
  }
  const last = attackStages[attackStages.length - 1];
  const prev = attackStages.length >= 2 ? attackStages[attackStages.length - 2] : null;
  const transitionKey = prev ? `${prev}->${last}` : last;
  switch (transitionKey) {
    case "S3_AUTH_ATTACK->S4_COMPROMISE":
      return {
        next_stage: "Lateral Movement / Persistence",
        confidence: 94,
        time_window: "Immediate",
        recommended_action: "Isolate host immediately, revoke compromised credentials, block source IP at perimeter firewall, and collect volatile artifacts.",
        rationale: "Credential attacks transitioned directly into compromise activity (post-failure login, root shell escalation, or C2 traffic).",
        predicted_chain
      };
    case "S2_WEB_EXPLOIT->S3_AUTH_ATTACK":
      return {
        next_stage: "S4_COMPROMISE (Account Takeover)",
        confidence: 90,
        time_window: "Under 60 secs",
        recommended_action: "Rate-limit /login and SSH endpoints, enforce MFA, temporarily block source IP, and audit active privileged sessions.",
        rationale: "Web exploitation probes escalated into authentication brute-force attempts, signaling imminent credential takeover.",
        predicted_chain
      };
    case "S1_RECON->S2_WEB_EXPLOIT":
      return {
        next_stage: "S3_AUTH_ATTACK (Brute Force / Admin Probe)",
        confidence: 85,
        time_window: "Within 2 mins",
        recommended_action: "Apply WAF rules for SQLi/XSS/traversal payloads, throttle /admin and /login, and monitor SSH for failure bursts.",
        rationale: "Reconnaissance immediately preceded web exploit payloads, typically followed by targeted login or admin panel attacks.",
        predicted_chain
      };
    default:
      break;
  }
  if (last === "S4_COMPROMISE") {
    return {
      next_stage: "Lateral Movement / Persistence",
      confidence: 92,
      time_window: "Immediate",
      recommended_action: "Quarantine affected system, terminate active unauthorized sessions, rotate secrets, and hunt outbound C2 flows.",
      rationale: "Compromise indicators observed directly; assume active unauthorized access until contained.",
      predicted_chain
    };
  }
  if (last === "S3_AUTH_ATTACK") {
    return {
      next_stage: "S4_COMPROMISE (SSH Credential Access)",
      confidence: 82,
      time_window: "Within 1\u20133 mins",
      recommended_action: "Block source IP via firewall ACL/fail2ban, disable password-based SSH logins, and enforce key-only authentication.",
      rationale: "Authentication failures occurred without prior web reconnaissance, indicating direct SSH credential-access attempts.",
      predicted_chain
    };
  }
  if (last === "S2_WEB_EXPLOIT") {
    return {
      next_stage: "S3_AUTH_ATTACK (Brute Force / Admin Probe)",
      confidence: 80,
      time_window: "Within 2 mins",
      recommended_action: "Block offending URI patterns at the reverse proxy and closely watch /login, /admin, and SSH endpoints.",
      rationale: "Active web exploit payloads indicate enumeration for credentials or administrative access.",
      predicted_chain
    };
  }
  return {
    next_stage: "S2_WEB_EXPLOIT (Injection / Enumeration)",
    confidence: 78,
    time_window: "Within 2\u20135 mins",
    recommended_action: "Enable elevated WAF logging, block automated scanner User-Agents, and monitor query/API parameters for injection.",
    rationale: "Sensitive path probes and scanning signatures typically precede active web exploitation attempts.",
    predicted_chain
  };
}
function buildIncidentNarrative(params) {
  const { srcIp, firstSeen, stagesObserved, mitreTechniques, sourcesSeen, eventCount, prediction } = params;
  const startUtc = firstSeen.replace("T", " ").replace(/\.\d+Z$/, " UTC");
  const stageTrail = stagesObserved.join(" \u2192 ");
  const mitreText = mitreTechniques.length > 0 ? mitreTechniques.join(", ") : "None";
  const sourceText = sourcesSeen.join(", ");
  if (stagesObserved.length === 1 && stagesObserved[0] === "S0_BENIGN") {
    return `Starting at ${startUtc}, ${srcIp} generated ${eventCount} benign event${eventCount === 1 ? "" : "s"} across [${sourceText}] with no MITRE ATT&CK techniques triggered. Predicted status: "${prediction.next_stage}" (${prediction.confidence}% confidence; window: ${prediction.time_window}). Recommended action: ${prediction.recommended_action}`;
  }
  return `Beginning at ${startUtc}, source host ${srcIp} produced ${eventCount} correlated telemetry event${eventCount === 1 ? "" : "s"} across [${sourceText}], advancing through Kill Chain stages ${stageTrail} (MITRE ATT&CK: ${mitreText}). Based on the latest stage transition, the Markov engine predicts "${prediction.next_stage}" with ${prediction.confidence}% confidence (${prediction.time_window}). Recommended defensive action: ${prediction.recommended_action}`;
}

// server/defense.ts
import crypto2 from "crypto";

// server/parsers.ts
import crypto from "crypto";
var MONTH_MAP = {
  Jan: "01",
  Feb: "02",
  Mar: "03",
  Apr: "04",
  May: "05",
  Jun: "06",
  Jul: "07",
  Aug: "08",
  Sep: "09",
  Oct: "10",
  Nov: "11",
  Dec: "12"
};
var ACCESS_REGEX = /^(\S+)\s+\S+\s+\S+\s+\[([^\]]+)\]\s+"([A-Z]+)\s+(\S+)\s+HTTP\/[\d.]+"\s+(\d{3})\s+(?:\d+|-)\s+"([^"]*)"\s+"([^"]*)"/;
var SYSLOG_REGEX = /^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}:\d{2}:\d{2})\s+\S+\s+(\S+?)(?:\[\d+\])?:\s+(.*)$/;
var IPV4_EXTRACT = /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/;
var SENSITIVE_PATHS_REGEX = /(\.env|admin\.php|backup\.zip|wp-admin|phpmyadmin|config\.php|\.git|robots\.txt|xmlrpc\.php)/i;
var SCANNER_UA_REGEX = /\b(nmap|nikto|sqlmap|gobuster|dirb|wpscan|ffuf|wfuzz|masscan|nuclei|hydra)\b/i;
var SQLI_REGEX = /(union\s+select|'\s*or\s+1\s*=\s*1|--\s*$|--\b|information_schema|sleep\(\d+\))/i;
var XSS_REGEX = /(<script|onerror\s*=|onload\s*=|javascript:|alert\()/i;
var IDOR_REGEX = /\/api\/users\/\d+/i;
var TRAVERSAL_REGEX = /(\.\.\/|\.\.\\|%2e%2e%2f|\/etc\/passwd|\/etc\/shadow)/i;
var AUTH_PATH_REGEX = /\/(login|admin|signin|auth|wp-login)\b/i;
var ALLOWED_SURICATA_TYPES = /* @__PURE__ */ new Set(["alert", "http", "dns", "anomaly", "flow"]);
function isValidIpAddress(ip) {
  const ipv4 = /^(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;
  const ipv6 = /^[0-9a-fA-F:]{2,45}$/;
  return ipv4.test(ip) || ipv6.test(ip);
}
function deterministicEventId(sourceLog, timestamp, srcIp, raw) {
  return crypto.createHash("sha256").update(`${sourceLog}|${timestamp}|${srcIp}|${raw}`).digest("hex").slice(0, 16);
}
function normalizeApacheTimestampToUtc(rawTs) {
  const m = rawTs.match(/^(\d{2})\/([A-Za-z]{3})\/(\d{4}):(\d{2}:\d{2}:\d{2})\s+([+-]\d{2})(\d{2})$/);
  if (!m) {
    const parsed2 = Date.parse(rawTs);
    return Number.isNaN(parsed2) ? null : new Date(parsed2).toISOString();
  }
  const [, day, monStr, year, time, tzH, tzM] = m;
  const month = MONTH_MAP[monStr];
  if (!month) return null;
  const parsed = Date.parse(`${year}-${month}-${day}T${time}${tzH}:${tzM}`);
  return Number.isNaN(parsed) ? null : new Date(parsed).toISOString();
}
function normalizeSyslogTimestampToUtc(monthStr, dayStr, timeStr) {
  const month = MONTH_MAP[monthStr];
  if (!month) return null;
  const year = (/* @__PURE__ */ new Date()).getUTCFullYear();
  const day = dayStr.padStart(2, "0");
  const parsed = Date.parse(`${year}-${month}-${day}T${timeStr}Z`);
  return Number.isNaN(parsed) ? null : new Date(parsed).toISOString();
}
function normalizeIsoTimestampToUtc(rawTs) {
  const fixed = rawTs.trim().replace(" ", "T").replace(/([+-]\d{2})(\d{2})$/, "$1:$2");
  const withTz = /Z$|[+-]\d{2}:\d{2}$/.test(fixed) ? fixed : `${fixed}Z`;
  const parsed = Date.parse(withTz);
  return Number.isNaN(parsed) ? null : new Date(parsed).toISOString();
}
function safeDecode(value) {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}
function mapSuricataSeverity(rawSeverity, stage) {
  if (stage === "S4_COMPROMISE") return 10;
  if (typeof rawSeverity === "number") {
    if (rawSeverity <= 1) return stage === "S3_AUTH_ATTACK" ? 10 : 9;
    if (rawSeverity === 2) return stage === "S3_AUTH_ATTACK" ? 7 : 6;
    if (rawSeverity >= 3) return stage === "S0_BENIGN" ? 3 : 4;
  }
  switch (stage) {
    case "S3_AUTH_ATTACK":
      return 7;
    case "S2_WEB_EXPLOIT":
      return 6;
    case "S1_RECON":
      return 3;
    default:
      return 1;
  }
}
function applyCustomRules(event, compiledRules) {
  if (compiledRules.length === 0) return event;
  const searchTarget = `${event.raw} ${event.signature} ${event.uri_path ?? ""} ${event.user_agent ?? ""}`;
  let matched = null;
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
    matched_rule_id: matched.rule.id
  };
}
function parseAccessLine(trimmed, knownScannerIps2, compiledRules) {
  const match = trimmed.match(ACCESS_REGEX);
  if (!match) return null;
  const [, srcIp, rawTs, method, rawPath, statusStr, , userAgent] = match;
  if (!isValidIpAddress(srcIp)) return null;
  const timestamp = normalizeApacheTimestampToUtc(rawTs);
  if (!timestamp) return null;
  const status = Number.parseInt(statusStr, 10);
  const decodedPath = safeDecode(rawPath);
  const pathOnly = decodedPath.split("?")[0];
  let stage = "S0_BENIGN";
  let mitre_id = "NONE";
  let mitre_tactic = "Benign";
  let severity = 1;
  let signature = `HTTP ${status} ${method} ${pathOnly}`;
  if ((status === 401 || status === 403) && AUTH_PATH_REGEX.test(decodedPath)) {
    stage = "S3_AUTH_ATTACK";
    mitre_id = "T1110";
    mitre_tactic = "Credential Access";
    severity = 7;
    signature = `HTTP ${status} Auth Probe on ${pathOnly}`;
  } else if (SQLI_REGEX.test(decodedPath)) {
    stage = "S2_WEB_EXPLOIT";
    mitre_id = "T1190";
    mitre_tactic = "Initial Access";
    severity = 6;
    signature = `SQL Injection Probe (${pathOnly})`;
  } else if (XSS_REGEX.test(decodedPath)) {
    stage = "S2_WEB_EXPLOIT";
    mitre_id = "T1190";
    mitre_tactic = "Initial Access";
    severity = 6;
    signature = `XSS Payload Detected (${pathOnly})`;
  } else if (TRAVERSAL_REGEX.test(decodedPath)) {
    stage = "S2_WEB_EXPLOIT";
    mitre_id = "T1190";
    mitre_tactic = "Initial Access";
    severity = 6;
    signature = `Path Traversal Attempt (${pathOnly})`;
  } else if (IDOR_REGEX.test(decodedPath)) {
    stage = "S2_WEB_EXPLOIT";
    mitre_id = "T1190";
    mitre_tactic = "Initial Access";
    severity = 6;
    signature = `IDOR Enumeration Probe (${decodedPath})`;
  } else if (SCANNER_UA_REGEX.test(userAgent)) {
    const toolMatch = userAgent.match(SCANNER_UA_REGEX);
    knownScannerIps2.add(srcIp);
    stage = "S1_RECON";
    mitre_id = "T1595";
    mitre_tactic = "Reconnaissance";
    severity = 3;
    signature = `Scanner Recon (${toolMatch ? toolMatch[1].toLowerCase() : "scanner"}) on ${pathOnly}`;
  } else if (status === 404 && SENSITIVE_PATHS_REGEX.test(decodedPath)) {
    stage = "S1_RECON";
    mitre_id = "T1595";
    mitre_tactic = "Reconnaissance";
    severity = 3;
    signature = `Sensitive Path 404 Probe (${pathOnly})`;
  }
  const baseEvent = {
    id: deterministicEventId("access", timestamp, srcIp, trimmed),
    timestamp,
    source_log: "access",
    src_ip: srcIp,
    dest_port: 80,
    flow_id: null,
    stage,
    mitre_id,
    mitre_tactic,
    signature,
    severity,
    raw: trimmed,
    user_agent: userAgent && userAgent !== "-" ? userAgent : null,
    uri_path: decodedPath,
    suricata_sid: null,
    matched_rule_id: null
  };
  return applyCustomRules(baseEvent, compiledRules);
}
function parseAuthLine(trimmed, authFailuresByIp2, knownScannerIps2, compiledRules) {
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
  const dest_port = procLower.includes("ssh") ? 22 : null;
  let stage = "S0_BENIGN";
  let mitre_id = "NONE";
  let mitre_tactic = "Benign";
  let severity = 1;
  let signature = `${daemon}: ${message.slice(0, 80)}`;
  if (/Failed password/i.test(message)) {
    const userMatch = message.match(/Failed password for (?:invalid user )?(\S+)/i);
    authFailuresByIp2.set(srcIp, (authFailuresByIp2.get(srcIp) ?? 0) + 1);
    stage = "S3_AUTH_ATTACK";
    mitre_id = "T1110";
    mitre_tactic = "Credential Access";
    severity = 7;
    signature = `SSH Failed Password (user: ${userMatch ? userMatch[1] : "unknown"})`;
  } else if (/Invalid user/i.test(message)) {
    const userMatch = message.match(/Invalid user (\S+)/i);
    authFailuresByIp2.set(srcIp, (authFailuresByIp2.get(srcIp) ?? 0) + 1);
    stage = "S3_AUTH_ATTACK";
    mitre_id = "T1110";
    mitre_tactic = "Credential Access";
    severity = 7;
    signature = `SSH Invalid User Probe (${userMatch ? userMatch[1] : "unknown"})`;
  } else if (/Accepted password/i.test(message)) {
    const userMatch = message.match(/Accepted password for (\S+)/i);
    const failures = authFailuresByIp2.get(srcIp) ?? 0;
    const isSuspicious = failures > 0 || knownScannerIps2.has(srcIp);
    if (isSuspicious) {
      stage = "S4_COMPROMISE";
      mitre_id = "T1078";
      mitre_tactic = "Initial Access";
      severity = 10;
      signature = failures > 0 ? `Accepted Password After ${failures} Failures (user: ${userMatch ? userMatch[1] : "unknown"})` : `Accepted Password from Flagged Scanner IP (user: ${userMatch ? userMatch[1] : "unknown"})`;
    } else {
      signature = `SSH Login Accepted (user: ${userMatch ? userMatch[1] : "unknown"})`;
    }
  } else if (procLower === "sudo" && (/\/bin\/(ba)?sh\b/i.test(message) || /USER=root/i.test(message) || /COMMAND=/i.test(message))) {
    const cmdMatch = message.match(/COMMAND=([^;]+)/i);
    stage = "S4_COMPROMISE";
    mitre_id = "T1548";
    mitre_tactic = "Privilege Escalation";
    severity = 10;
    signature = `Sudo Privilege Escalation (${cmdMatch ? cmdMatch[1].trim() : "root shell"})`;
  } else {
    if (compiledRules.length === 0) return null;
    const candidate = {
      id: deterministicEventId("auth", timestamp, srcIp, trimmed),
      timestamp,
      source_log: "auth",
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
      matched_rule_id: null
    };
    const matched = applyCustomRules(candidate, compiledRules);
    return matched.matched_rule_id ? matched : null;
  }
  const baseEvent = {
    id: deterministicEventId("auth", timestamp, srcIp, trimmed),
    timestamp,
    source_log: "auth",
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
    matched_rule_id: null
  };
  return applyCustomRules(baseEvent, compiledRules);
}
function parseSuricataLine(trimmed, knownScannerIps2, compiledRules) {
  let obj;
  try {
    obj = JSON.parse(trimmed);
  } catch {
    return { event: null, ignoredStats: false };
  }
  if (!obj || typeof obj !== "object" || Array.isArray(obj)) {
    return { event: null, ignoredStats: false };
  }
  const record = obj;
  const eventType = typeof record.event_type === "string" ? record.event_type.toLowerCase() : "";
  if (eventType === "stats") {
    return { event: null, ignoredStats: true };
  }
  if (!ALLOWED_SURICATA_TYPES.has(eventType)) {
    return { event: null, ignoredStats: false };
  }
  const srcIp = typeof record.src_ip === "string" ? record.src_ip : "";
  if (!isValidIpAddress(srcIp)) {
    return { event: null, ignoredStats: false };
  }
  const rawTs = typeof record.timestamp === "string" ? record.timestamp : "";
  const timestamp = rawTs ? normalizeIsoTimestampToUtc(rawTs) : null;
  if (!timestamp) {
    return { event: null, ignoredStats: false };
  }
  const dest_port = typeof record.dest_port === "number" && Number.isFinite(record.dest_port) ? record.dest_port : typeof record.dest_port === "string" && /^\d+$/.test(record.dest_port) ? Number.parseInt(record.dest_port, 10) : null;
  const flow_id = record.flow_id !== void 0 && record.flow_id !== null ? String(record.flow_id) : null;
  const alertObj = record.alert && typeof record.alert === "object" ? record.alert : null;
  const httpObj = record.http && typeof record.http === "object" ? record.http : null;
  const dnsObj = record.dns && typeof record.dns === "object" ? record.dns : null;
  let signature = `Suricata ${eventType}`;
  if (alertObj && typeof alertObj.signature === "string") {
    signature = alertObj.signature;
  } else if (httpObj && typeof httpObj.url === "string") {
    signature = `Suricata HTTP ${String(httpObj.http_method ?? "REQ")} ${httpObj.url}`;
  } else if (dnsObj && typeof dnsObj.rrname === "string") {
    signature = `Suricata DNS Query (${dnsObj.rrname})`;
  }
  const inspectText = `${signature} ${httpObj && typeof httpObj.url === "string" ? httpObj.url : ""}`;
  let stage = "S0_BENIGN";
  let mitre_id = "NONE";
  let mitre_tactic = "Benign";
  if (/(reverse shell|c2|beacon|trojan|meterpreter|command and control|exfil)/i.test(inspectText)) {
    stage = "S4_COMPROMISE";
    mitre_id = "T1071";
    mitre_tactic = "Command & Control";
  } else if (/(brute|credential|login|ssh.*fail|password)/i.test(inspectText)) {
    stage = "S3_AUTH_ATTACK";
    mitre_id = "T1110";
    mitre_tactic = "Credential Access";
  } else if (SQLI_REGEX.test(inspectText) || XSS_REGEX.test(inspectText) || TRAVERSAL_REGEX.test(inspectText) || IDOR_REGEX.test(inspectText) || /(web_server|exploit|injection|rce)/i.test(inspectText)) {
    stage = "S2_WEB_EXPLOIT";
    mitre_id = "T1190";
    mitre_tactic = "Initial Access";
  } else if (/(scan|recon|nmap|nikto|gobuster|dirb|wpscan|enum|probe)/i.test(inspectText)) {
    knownScannerIps2.add(srcIp);
    stage = "S1_RECON";
    mitre_id = "T1595";
    mitre_tactic = "Reconnaissance";
  } else if (eventType === "alert") {
    stage = "S1_RECON";
    mitre_id = "T1595";
    mitre_tactic = "Reconnaissance";
  }
  const severity = mapSuricataSeverity(alertObj?.severity, stage);
  const suricataSid = alertObj && typeof alertObj.signature_id === "number" && Number.isFinite(alertObj.signature_id) ? alertObj.signature_id : alertObj && typeof alertObj.signature_id === "string" && /^\d+$/.test(alertObj.signature_id) ? Number.parseInt(alertObj.signature_id, 10) : null;
  const httpUrl = httpObj && typeof httpObj.url === "string" ? httpObj.url : null;
  const httpUa = httpObj && typeof httpObj.http_user_agent === "string" ? httpObj.http_user_agent : null;
  const baseEvent = {
    id: deterministicEventId("suricata", timestamp, srcIp, trimmed),
    timestamp,
    source_log: "suricata",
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
    matched_rule_id: null
  };
  return {
    event: applyCustomRules(baseEvent, compiledRules),
    ignoredStats: false
  };
}
function parseAutoTelemetry(content, existingAuthFailures = /* @__PURE__ */ new Map(), existingScannerIps = /* @__PURE__ */ new Set(), compiledRules = []) {
  const events = [];
  let malformedSkipped = 0;
  const lines = content.split(/\r?\n/);
  for (const rawLine of lines) {
    const trimmed = rawLine.trim();
    if (!trimmed) continue;
    if (trimmed.startsWith("{")) {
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

// server/defense.ts
var ALLOWED_ATTACK_STAGES = /* @__PURE__ */ new Set([
  "S1_RECON",
  "S2_WEB_EXPLOIT",
  "S3_AUTH_ATTACK",
  "S4_COMPROMISE"
]);
var STAGE_TACTIC_MAP = {
  S1_RECON: "Reconnaissance",
  S2_WEB_EXPLOIT: "Initial Access",
  S3_AUTH_ATTACK: "Credential Access",
  S4_COMPROMISE: "Privilege Escalation / C2"
};
var KNOWN_SCANNERS_REGEX = /\b(nmap|nikto|sqlmap|gobuster|dirb|wpscan|ffuf|wfuzz|masscan|nuclei|hydra)\b/i;
var EXPLOIT_PATTERNS = [
  { label: "SQLi UNION SELECT", regex: /union\s+select/i, value: "UNION SELECT" },
  { label: "SQLi Boolean Tautology", regex: /'\s*or\s+1\s*=\s*1/i, value: "' OR 1=1" },
  { label: "SQLi Time-Based Sleep", regex: /sleep\(\d+\)/i, value: "SLEEP()" },
  { label: "SQLi Schema Enum", regex: /information_schema/i, value: "information_schema" },
  { label: "XSS Script Tag", regex: /<script/i, value: "<script" },
  { label: "XSS Event Handler", regex: /onerror\s*=|onload\s*=/i, value: "onerror=/onload=" },
  { label: "Path Traversal (/etc/passwd)", regex: /(\.\.\/|\.\.\\|%2e%2e%2f).*\/etc\/passwd/i, value: "../etc/passwd" },
  { label: "Path Traversal (/etc/shadow)", regex: /(\.\.\/|\.\.\\|%2e%2e%2f).*\/etc\/shadow/i, value: "../etc/shadow" },
  { label: "Path Traversal Sequence", regex: /(\.\.\/|\.\.\\|%2e%2e%2f)/i, value: "../" },
  { label: "IDOR Enumeration", regex: /\/api\/users\/\d+/i, value: "/api/users/{id}" },
  { label: "Sensitive File (/.env)", regex: /\/\.env\b/i, value: "/.env" },
  { label: "Sensitive File (/.git)", regex: /\/\.git\b/i, value: "/.git" },
  { label: "Admin Probe (/admin.php)", regex: /\/admin\.php\b/i, value: "/admin.php" },
  { label: "Backup Archive (/backup.zip)", regex: /\/backup\.zip\b/i, value: "/backup.zip" },
  { label: "WordPress Probe (/wp-admin)", regex: /\/wp-admin\b/i, value: "/wp-admin" },
  { label: "phpMyAdmin Probe", regex: /\/phpmyadmin\b/i, value: "/phpmyadmin" },
  { label: "Config Probe (/config.php)", regex: /\/config\.php\b/i, value: "/config.php" },
  { label: "XML-RPC Probe (/xmlrpc.php)", regex: /\/xmlrpc\.php\b/i, value: "/xmlrpc.php" }
];
var UNSAFE_REDOS_REGEX = /(\([^)]*[+*][^)]*\)[+*]|\([^)]*\{\d+,?\d*\}[^)]*\)[+*]|\([^)]*[+*][^)]*\)\{\d+,?\d*\})/;
function getStageTactic(stage) {
  return STAGE_TACTIC_MAP[stage];
}
function riskLevelFromScore(score) {
  if (score >= 76) return "CRITICAL";
  if (score >= 51) return "HIGH";
  if (score >= 26) return "MEDIUM";
  return "LOW";
}
function validateCustomRuleInput(input) {
  if (!input || typeof input !== "object" || Array.isArray(input)) {
    return { ok: false, error: "Rule payload must be a JSON object." };
  }
  const record = input;
  const pattern = typeof record.pattern === "string" ? record.pattern.trim() : "";
  const stage = typeof record.stage === "string" ? record.stage.trim() : "";
  const mitreId = typeof record.mitre_id === "string" ? record.mitre_id.trim().toUpperCase() : "";
  const label = typeof record.label === "string" ? record.label.trim() : "";
  const severityRaw = Number(record.severity);
  const enabled = record.enabled === void 0 ? true : Boolean(record.enabled);
  if (!pattern || pattern.length > 120) {
    return { ok: false, error: "Keyword / Regex must be between 1 and 120 characters." };
  }
  if (UNSAFE_REDOS_REGEX.test(pattern)) {
    return { ok: false, error: "Regex rejected: avoid nested quantifiers such as (a+)+ that can stall parsing." };
  }
  try {
    new RegExp(pattern, "i");
  } catch (err) {
    const msg = err instanceof Error ? err.message : "Invalid regular expression syntax.";
    return { ok: false, error: `Invalid regex: ${msg}` };
  }
  if (!ALLOWED_ATTACK_STAGES.has(stage)) {
    return { ok: false, error: "Stage must be one of S1_RECON, S2_WEB_EXPLOIT, S3_AUTH_ATTACK, or S4_COMPROMISE." };
  }
  if (!mitreId || mitreId.length > 24 || !/^[A-Z0-9._-]+$/.test(mitreId)) {
    return { ok: false, error: "MITRE ID must be 1\u201324 alphanumeric characters (e.g., T1595 or T1190.001)." };
  }
  if (!Number.isInteger(severityRaw) || severityRaw < 1 || severityRaw > 10) {
    return { ok: false, error: "Severity must be a whole number from 1 to 10." };
  }
  if (!label || label.length > 100) {
    return { ok: false, error: "Rule label / signature name must be between 1 and 100 characters." };
  }
  return {
    ok: true,
    data: {
      pattern,
      stage,
      mitre_id: mitreId,
      severity: severityRaw,
      label,
      enabled
    }
  };
}
function compileCustomRules(rules) {
  const compiled = [];
  for (const rule of rules) {
    if (!rule.enabled) continue;
    try {
      compiled.push({ rule, regex: new RegExp(rule.pattern, "i") });
    } catch {
    }
  }
  return compiled;
}
function sanitizeSuricataValue(value, maxLen = 64) {
  return value.replace(/[\r\n\t]+/g, " ").replace(/["\\;|]/g, "").replace(/\s+/g, " ").trim().slice(0, maxLen);
}
function sanitizeRuleComment(value, maxLen = 100) {
  return value.replace(/[\r\n]+/g, " ").trim().slice(0, maxLen);
}
function deterministicSid(ip) {
  const hash = crypto2.createHash("sha256").update(ip).digest();
  const offset = hash.readUInt32BE(0) % 899999;
  return 9000001 + offset;
}
function safeDecode2(value) {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}
function generateFirewallRules(chain) {
  const ip = chain.src_ip;
  if (!isValidIpAddress(ip)) {
    throw new Error("Cannot generate defense rules for an invalid IP address.");
  }
  const isIpv6 = ip.includes(":");
  const preferredEvents = chain.events.filter((e) => !e.simulated);
  const pool = preferredEvents.length > 0 ? preferredEvents : chain.events;
  const sortedBySeverity = [...pool].sort(
    (a, b) => b.severity - a.severity || b.timestamp.localeCompare(a.timestamp)
  );
  const topEvent = sortedBySeverity[0];
  const primarySignature = topEvent ? topEvent.signature : "Suspicious telemetry activity";
  let scannerUa = null;
  let anyUa = null;
  for (const ev of sortedBySeverity) {
    if (!ev.user_agent || ev.user_agent === "-") continue;
    if (!anyUa) anyUa = ev.user_agent;
    if (KNOWN_SCANNERS_REGEX.test(ev.user_agent)) {
      scannerUa = ev.user_agent;
      break;
    }
  }
  const detectedUa = scannerUa ?? anyUa;
  let detectedUri = null;
  let exploitKeyword = null;
  for (const ev of sortedBySeverity) {
    const uri = ev.uri_path ? safeDecode2(ev.uri_path) : "";
    if (!uri) continue;
    if (!detectedUri && ev.stage !== "S0_BENIGN") detectedUri = uri;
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
  let contentBuffer = "http.uri;";
  if (!suricataKeyword && scannerUa) {
    const toolMatch = scannerUa.match(KNOWN_SCANNERS_REGEX);
    suricataKeyword = toolMatch ? toolMatch[1].toLowerCase() : scannerUa.slice(0, 40);
    contentBuffer = "http.user_agent;";
  } else if (!suricataKeyword && detectedUri) {
    suricataKeyword = detectedUri.split("?")[0].slice(0, 48);
    contentBuffer = "http.uri;";
  } else if (!suricataKeyword && topEvent) {
    suricataKeyword = sanitizeSuricataValue(topEvent.signature, 40);
    contentBuffer = "";
  }
  const safeKeyword = suricataKeyword ? sanitizeSuricataValue(suricataKeyword, 60) : null;
  const safeSig = sanitizeSuricataValue(primarySignature, 64) || "Threat Activity";
  const sid = deterministicSid(ip);
  const hasRateLimitHint = chain.stages_observed.includes("S1_RECON") || chain.stages_observed.includes("S3_AUTH_ATTACK");
  const iptablesCmd = isIpv6 ? `sudo ip6tables -A INPUT -s ${ip} -j DROP` : `sudo iptables -A INPUT -s ${ip} -j DROP`;
  const ufwCmd = `sudo ufw deny from ${ip} to any comment "${sanitizeSuricataValue(safeSig, 48)}"`;
  const nginxLines = [
    `# Block ${ip} \u2014 ${sanitizeRuleComment(primarySignature, 80)}`,
    `deny ${ip};`
  ];
  if (hasRateLimitHint) {
    nginxLines.push(
      `# Optional rate-limit hint (S1_RECON / S3_AUTH_ATTACK observed):`,
      `# limit_req_zone $binary_remote_addr zone=soc_rl:10m rate=5r/s;`,
      `# location ~* ^/(login|admin|wp-login) { limit_req zone=soc_rl burst=10 nodelay; }`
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
    ...safeKeyword ? [
      ...contentBuffer ? [contentBuffer] : [],
      `content:"${safeKeyword}"; nocase;`
    ] : [],
    `sid:${sid};`,
    `rev:1;`
  ];
  const hasHttpContext = Boolean(detectedUri || scannerUa || chain.sources_seen.includes("access"));
  const proto = hasHttpContext ? "http" : "ip";
  const suricataRule = `alert ${proto} ${ip} any -> any any (${suricataParts.join(" ")})`;
  return {
    src_ip: ip,
    primary_signature: primarySignature,
    keyword: safeKeyword,
    user_agent: detectedUa,
    uri_pattern: detectedUri,
    has_rate_limit_hint: hasRateLimitHint,
    iptables: iptablesCmd,
    ufw: ufwCmd,
    nginx: nginxLines.join("\n"),
    suricata: suricataRule
  };
}
function makeSimEvent(params) {
  const idHash = crypto2.createHash("sha256").update(`SIM|${params.srcIp}|${params.timestamp}|${params.seq}|${params.signature}`).digest("hex").slice(0, 12);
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
    matched_rule_id: null
  };
}
function formatSyslogTs(date) {
  const months = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
  const mon = months[date.getUTCMonth()];
  const day = String(date.getUTCDate()).padStart(2, "0");
  const hh = String(date.getUTCHours()).padStart(2, "0");
  const mm = String(date.getUTCMinutes()).padStart(2, "0");
  const ss = String(date.getUTCSeconds()).padStart(2, "0");
  return `${mon} ${day} ${hh}:${mm}:${ss}`;
}
function synthesizeNextMoveEvents(chain) {
  const baseMs = Date.parse(chain.last_seen);
  const startMs = Number.isNaN(baseMs) ? Date.now() : baseMs;
  const t1 = new Date(startMs + 15e3);
  const t2 = new Date(startMs + 34e3);
  const ts1 = t1.toISOString();
  const ts2 = t2.toISOString();
  const ip = chain.src_ip;
  const predicted = chain.prediction.next_stage;
  const simCount = chain.simulated_count;
  if (predicted.startsWith("S2_WEB_EXPLOIT")) {
    return [
      makeSimEvent({
        srcIp: ip,
        timestamp: ts1,
        sourceLog: "access",
        destPort: 80,
        stage: "S2_WEB_EXPLOIT",
        mitreId: "T1190",
        mitreTactic: "Initial Access",
        signature: "SQL Injection Probe (/search)",
        severity: 6,
        rawLine: `${ip} - - [${ts1}] "GET /search?q=1%27%20UNION%20SELECT%20null-- HTTP/1.1" 200 1824 "-" "sqlmap/sim"`,
        seq: simCount + 1
      }),
      makeSimEvent({
        srcIp: ip,
        timestamp: ts2,
        sourceLog: "access",
        destPort: 80,
        stage: "S2_WEB_EXPLOIT",
        mitreId: "T1190",
        mitreTactic: "Initial Access",
        signature: "Path Traversal Attempt (/download)",
        severity: 6,
        rawLine: `${ip} - - [${ts2}] "GET /download?file=../../../etc/passwd HTTP/1.1" 403 189 "-" "curl/sim"`,
        seq: simCount + 2
      })
    ];
  }
  if (predicted.startsWith("S3_AUTH_ATTACK")) {
    return [
      makeSimEvent({
        srcIp: ip,
        timestamp: ts1,
        sourceLog: "access",
        destPort: 80,
        stage: "S3_AUTH_ATTACK",
        mitreId: "T1110",
        mitreTactic: "Credential Access",
        signature: "HTTP 401 Auth Probe on /login",
        severity: 7,
        rawLine: `${ip} - - [${ts1}] "POST /login HTTP/1.1" 401 214 "-" "Mozilla/5.0"`,
        seq: simCount + 1
      }),
      makeSimEvent({
        srcIp: ip,
        timestamp: ts2,
        sourceLog: "auth",
        destPort: 22,
        stage: "S3_AUTH_ATTACK",
        mitreId: "T1110",
        mitreTactic: "Credential Access",
        signature: "SSH Failed Password (user: admin)",
        severity: 7,
        rawLine: `${formatSyslogTs(t2)} soc-sim sshd[9910]: Failed password for admin from ${ip} port 54312 ssh2`,
        seq: simCount + 2
      })
    ];
  }
  if (predicted.startsWith("S4_COMPROMISE")) {
    return [
      makeSimEvent({
        srcIp: ip,
        timestamp: ts1,
        sourceLog: "auth",
        destPort: 22,
        stage: "S4_COMPROMISE",
        mitreId: "T1078",
        mitreTactic: "Initial Access",
        signature: "Accepted Password After Credential Attack (user: admin)",
        severity: 10,
        rawLine: `${formatSyslogTs(t1)} soc-sim sshd[9942]: Accepted password for admin from ${ip} port 54408 ssh2`,
        seq: simCount + 1
      }),
      makeSimEvent({
        srcIp: ip,
        timestamp: ts2,
        sourceLog: "auth",
        destPort: null,
        stage: "S4_COMPROMISE",
        mitreId: "T1548",
        mitreTactic: "Privilege Escalation",
        signature: "Sudo Privilege Escalation (/bin/bash)",
        severity: 10,
        rawLine: `${formatSyslogTs(t2)} soc-sim sudo[9961]: admin : USER=root ; COMMAND=/bin/bash ; rhost=${ip}`,
        seq: simCount + 2
      })
    ];
  }
  if (predicted.includes("Lateral Movement") || chain.stages_observed.includes("S4_COMPROMISE")) {
    return [
      makeSimEvent({
        srcIp: ip,
        timestamp: ts1,
        sourceLog: "suricata",
        destPort: 445,
        stage: "S4_COMPROMISE",
        mitreId: "T1071",
        mitreTactic: "Command & Control",
        signature: "Simulated Post-Compromise Lateral Movement SMB/SSH Beacon",
        severity: 10,
        rawLine: JSON.stringify({
          timestamp: ts1,
          event_type: "alert",
          src_ip: ip,
          dest_port: 445,
          alert: { signature: "Simulated Lateral Movement Probe (SMB)", severity: 1 }
        }),
        seq: simCount + 1
      }),
      makeSimEvent({
        srcIp: ip,
        timestamp: ts2,
        sourceLog: "suricata",
        destPort: 4444,
        stage: "S4_COMPROMISE",
        mitreId: "T1071",
        mitreTactic: "Command & Control",
        signature: "Simulated Outbound C2 Persistence Beacon",
        severity: 10,
        rawLine: JSON.stringify({
          timestamp: ts2,
          event_type: "alert",
          src_ip: ip,
          dest_port: 4444,
          alert: { signature: "Simulated Outbound C2 Persistence Beacon", severity: 1 }
        }),
        seq: simCount + 2
      })
    ];
  }
  return [
    makeSimEvent({
      srcIp: ip,
      timestamp: ts1,
      sourceLog: "access",
      destPort: 80,
      stage: "S1_RECON",
      mitreId: "T1595",
      mitreTactic: "Reconnaissance",
      signature: "Sensitive Path 404 Probe (/.env)",
      severity: 3,
      rawLine: `${ip} - - [${ts1}] "GET /.env HTTP/1.1" 404 162 "-" "gobuster/sim"`,
      seq: simCount + 1
    })
  ];
}
function detectCampaignClusters(chains) {
  const buckets = /* @__PURE__ */ new Map();
  const chainMap = new Map(chains.map((c) => [c.src_ip, c]));
  const recordIndicator = (type, value, label, srcIp) => {
    const key = `${type}|${value.toLowerCase()}`;
    let acc = buckets.get(key);
    if (!acc) {
      acc = { type, value, label, ips: /* @__PURE__ */ new Set(), eventCount: 0 };
      buckets.set(key, acc);
    }
    acc.ips.add(srcIp);
    acc.eventCount += 1;
  };
  for (const chain of chains) {
    for (const ev of chain.events) {
      if (ev.simulated) continue;
      if (ev.user_agent && ev.user_agent !== "-") {
        const toolMatch = ev.user_agent.match(KNOWN_SCANNERS_REGEX);
        if (toolMatch) {
          const toolName = toolMatch[1].toLowerCase();
          recordIndicator("user_agent", toolName, `Scanner UA: ${toolName}`, chain.src_ip);
        }
      }
      const inspectTarget = ev.uri_path ? safeDecode2(ev.uri_path) : ev.source_log === "suricata" ? ev.signature : "";
      if (inspectTarget) {
        for (const pat of EXPLOIT_PATTERNS) {
          if (pat.regex.test(inspectTarget)) {
            recordIndicator("exploit_pattern", pat.value, pat.label, chain.src_ip);
          }
        }
      }
      if (typeof ev.suricata_sid === "number" && ev.suricata_sid > 0) {
        recordIndicator(
          "suricata_sid",
          String(ev.suricata_sid),
          `Suricata SID ${ev.suricata_sid}`,
          chain.src_ip
        );
      }
    }
  }
  const clusters = [];
  for (const [key, acc] of buckets.entries()) {
    if (acc.ips.size < 2) continue;
    const ips = Array.from(acc.ips).sort((a, b) => {
      const ca = chainMap.get(a)?.risk_score ?? 0;
      const cb = chainMap.get(b)?.risk_score ?? 0;
      return cb - ca || a.localeCompare(b);
    });
    const maxRiskScore = Math.max(...ips.map((ip) => chainMap.get(ip)?.risk_score ?? 0));
    const id = crypto2.createHash("sha256").update(key).digest("hex").slice(0, 10);
    clusters.push({
      id: `cmp-${id}`,
      indicator_type: acc.type,
      indicator_value: acc.value,
      label: acc.label,
      ips,
      combined_severity: riskLevelFromScore(maxRiskScore),
      max_risk_score: maxRiskScore,
      event_count: acc.eventCount
    });
  }
  return clusters.sort(
    (a, b) => b.max_risk_score - a.max_risk_score || b.ips.length - a.ips.length || b.event_count - a.event_count
  );
}

// server/correlator.ts
function correlateEvents(events) {
  const byIp = /* @__PURE__ */ new Map();
  for (const ev of events) {
    const list = byIp.get(ev.src_ip);
    if (list) list.push(ev);
    else byIp.set(ev.src_ip, [ev]);
  }
  const chains = [];
  for (const [srcIp, ipEvents] of byIp.entries()) {
    const sorted = [...ipEvents].sort((a, b) => a.timestamp.localeCompare(b.timestamp));
    const stagesNonBenign = [];
    const mitreSet = /* @__PURE__ */ new Set();
    const sourcesSet = /* @__PURE__ */ new Set();
    let maxSeverity = 1;
    for (const ev of sorted) {
      if (ev.severity > maxSeverity) maxSeverity = ev.severity;
      if (ev.stage !== "S0_BENIGN" && !stagesNonBenign.includes(ev.stage)) {
        stagesNonBenign.push(ev.stage);
      }
      if (ev.mitre_id && ev.mitre_id !== "NONE") {
        mitreSet.add(ev.mitre_id);
      }
      sourcesSet.add(ev.source_log);
    }
    const stagesObserved = stagesNonBenign.length > 0 ? stagesNonBenign : ["S0_BENIGN"];
    const mitreTechniques = Array.from(mitreSet);
    const sourcesSeen = Array.from(sourcesSet);
    const eventCount = sorted.length;
    const riskScore = Math.min(
      100,
      maxSeverity * 5 + stagesNonBenign.length * 12 + Math.min(20, Math.floor(eventCount / 3))
    );
    const riskLevel = riskLevelFromScore(riskScore);
    const simulatedCount = sorted.filter((ev) => ev.simulated).length;
    const firstSeen = sorted[0].timestamp;
    const lastSeen = sorted[sorted.length - 1].timestamp;
    const prediction = predictNextMove(stagesObserved);
    const narrative = buildIncidentNarrative({
      srcIp,
      firstSeen,
      stagesObserved,
      mitreTechniques,
      sourcesSeen,
      eventCount,
      prediction
    });
    chains.push({
      src_ip: srcIp,
      first_seen: firstSeen,
      last_seen: lastSeen,
      risk_score: riskScore,
      risk_level: riskLevel,
      stages_observed: stagesObserved,
      mitre_techniques: mitreTechniques,
      sources_seen: sourcesSeen,
      event_count: eventCount,
      simulated_count: simulatedCount,
      events: sorted,
      narrative,
      prediction
    });
  }
  return chains.sort((a, b) => b.risk_score - a.risk_score || b.event_count - a.event_count);
}
function summarizeChain(chain) {
  return {
    src_ip: chain.src_ip,
    risk_score: chain.risk_score,
    risk_level: chain.risk_level,
    stages_observed: chain.stages_observed,
    mitre_techniques: chain.mitre_techniques,
    event_count: chain.event_count,
    simulated_count: chain.simulated_count,
    first_seen: chain.first_seen,
    last_seen: chain.last_seen,
    predicted_next_stage: chain.prediction.next_stage
  };
}
function computeKpis(totalEvents, chains, duplicatesSkipped, malformedSkipped) {
  return {
    total_events: totalEvents,
    unique_ips: chains.length,
    critical_chains: chains.filter((c) => c.risk_level === "CRITICAL").length,
    duplicates_skipped: duplicatesSkipped,
    malformed_skipped: malformedSkipped
  };
}

// server/reportTemplate.ts
function escapeHtml(value) {
  return value.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;");
}
function riskPalette(level) {
  switch (level) {
    case "CRITICAL":
      return { fg: "#b91c1c", bg: "#fef2f2", border: "#fecaca" };
    case "HIGH":
      return { fg: "#c2410c", bg: "#fff7ed", border: "#fed7aa" };
    case "MEDIUM":
      return { fg: "#a16207", bg: "#fefce8", border: "#fde047" };
    default:
      return { fg: "#0f766e", bg: "#f0fdfa", border: "#99f6e4" };
  }
}
function renderIncidentReportHtml(chain) {
  const palette = riskPalette(chain.risk_level);
  const generatedAt = (/* @__PURE__ */ new Date()).toISOString().replace("T", " ").replace(/\.\d+Z$/, " UTC");
  const firstSeen = chain.first_seen.replace("T", " ").replace(/\.\d+Z$/, " UTC");
  const lastSeen = chain.last_seen.replace("T", " ").replace(/\.\d+Z$/, " UTC");
  const mitreList = chain.mitre_techniques.length > 0 ? chain.mitre_techniques.join(", ") : "None";
  const rowsHtml = chain.events.map((ev) => {
    const ts = ev.timestamp.replace("T", " ").replace(/\.\d+Z$/, "Z");
    const flowLine = ev.flow_id ? `<div class="meta-sub mono">flow_id: ${escapeHtml(ev.flow_id)}</div>` : "";
    return `
        <tr>
          <td class="mono nowrap">${escapeHtml(ts)}</td>
          <td class="mono">${escapeHtml(ev.source_log)}</td>
          <td class="mono nowrap">${escapeHtml(ev.stage)}<div class="meta-sub">${escapeHtml(ev.mitre_id)} \xB7 ${escapeHtml(ev.mitre_tactic)}</div></td>
          <td>
            <div class="sig">${ev.simulated ? '<span style="color:#1d4ed8;font-family:ui-monospace,monospace;font-size:10px;font-weight:700;margin-right:6px;">[SIMULATED]</span>' : ""}${escapeHtml(ev.signature)}</div>
            ${flowLine}
            <div class="raw mono">${escapeHtml(ev.raw)}</div>
          </td>
          <td class="mono right">${escapeHtml(ev.dest_port !== null ? String(ev.dest_port) : "\u2014")}</td>
          <td class="mono right">${escapeHtml(String(ev.severity))}/10</td>
        </tr>
      `;
  }).join("\n");
  return `<!doctype html>
<html lang="en">
  <head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <title>Incident Report \u2014 ${escapeHtml(chain.src_ip)}</title>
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
          <div class="kicker">Attack Chain Telemetry Correlator &amp; Story Predictor</div>
          <h1>${escapeHtml(chain.src_ip)}</h1>
          <div class="meta-sub mono">Stages: ${escapeHtml(chain.stages_observed.join(" \u2192 "))} &nbsp;|&nbsp; MITRE: ${escapeHtml(mitreList)}</div>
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
          <div class="meta-val mono">${escapeHtml(chain.sources_seen.join(", "))}</div>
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
        <span>Attack Chain Telemetry Correlator &amp; Story Predictor</span>
        <span>Generated ${escapeHtml(generatedAt)}</span>
      </footer>
    </div>
  </body>
</html>`;
}
function renderBulkIncidentReportHtml(chains) {
  const generatedAt = (/* @__PURE__ */ new Date()).toISOString().replace("T", " ").replace(/\.\d+Z$/, " UTC");
  const totalEvents = chains.reduce((acc, c) => acc + c.event_count, 0);
  const allMitre = Array.from(new Set(chains.flatMap((c) => c.mitre_techniques))).sort();
  const mergedEvents = chains.flatMap((c) => c.events).sort((a, b) => a.timestamp.localeCompare(b.timestamp));
  const hostRows = chains.map((c) => {
    const palette = riskPalette(c.risk_level);
    return `
        <tr>
          <td class="mono" style="font-weight:700;">${escapeHtml(c.src_ip)}</td>
          <td class="mono" style="color:${palette.fg};font-weight:700;">${escapeHtml(c.risk_level)} (${escapeHtml(String(c.risk_score))}/100)</td>
          <td class="mono">${escapeHtml(c.stages_observed.join(" \u2192 "))}</td>
          <td class="mono">${escapeHtml(c.mitre_techniques.join(", ") || "None")}</td>
          <td>${escapeHtml(c.prediction.next_stage)}</td>
          <td class="mono right">${escapeHtml(String(c.event_count))}</td>
        </tr>
      `;
  }).join("\n");
  const eventRows = mergedEvents.map((ev) => {
    const ts = ev.timestamp.replace("T", " ").replace(/\.\d+Z$/, "Z");
    return `
        <tr>
          <td class="mono nowrap">${escapeHtml(ts)}</td>
          <td class="mono nowrap" style="font-weight:600;">${escapeHtml(ev.src_ip)}</td>
          <td class="mono">${escapeHtml(ev.source_log)}</td>
          <td class="mono nowrap">${escapeHtml(ev.stage)}<div class="meta-sub">${escapeHtml(ev.mitre_id)}</div></td>
          <td>
            <div class="sig">${ev.simulated ? '<span style="color:#1d4ed8;font-family:ui-monospace,monospace;font-size:10px;font-weight:700;margin-right:6px;">[SIMULATED]</span>' : ""}${escapeHtml(ev.signature)}</div>
            <div class="raw mono">${escapeHtml(ev.raw)}</div>
          </td>
          <td class="mono right">${escapeHtml(String(ev.severity))}/10</td>
        </tr>
      `;
  }).join("\n");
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
        <div class="kicker">Attack Chain Telemetry Correlator &amp; Story Predictor</div>
        <h1>Combined Multi-Host Incident Report (${escapeHtml(String(chains.length))} Selected IPs)</h1>
        <div class="meta-sub mono">Total Correlated Events: ${escapeHtml(String(totalEvents))} &nbsp;|&nbsp; Unique MITRE ATT&amp;CK: ${escapeHtml(allMitre.join(", ") || "None")}</div>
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

// server.ts
var PORT = Number(process.env.PORT) || 3e3;
var MAX_UPLOAD_BYTES = 10 * 1024 * 1024;
var MAX_FILES_PER_REQUEST = 10;
var MAX_CUSTOM_RULES = 50;
var ALLOWED_EXTENSIONS = /* @__PURE__ */ new Set([".log", ".json", ".txt"]);
var REPORT_CSP = "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'";
var app = express();
app.use(express.json({ limit: "10mb" }));
var realEventsById = /* @__PURE__ */ new Map();
var simulatedEventsById = /* @__PURE__ */ new Map();
var rawLines = [];
var authFailuresByIp = /* @__PURE__ */ new Map();
var knownScannerIps = /* @__PURE__ */ new Set();
var sessionDuplicatesSkipped = 0;
var sessionMalformedSkipped = 0;
var customRules = [];
var sortedChains = [];
var chainsByIp = /* @__PURE__ */ new Map();
var activeCampaigns = [];
function getTotalCombinedEvents() {
  return realEventsById.size + simulatedEventsById.size;
}
function rebuildCorrelations() {
  const combined = [
    ...realEventsById.values(),
    ...simulatedEventsById.values()
  ];
  sortedChains = correlateEvents(combined);
  chainsByIp = new Map(sortedChains.map((c) => [c.src_ip, c]));
  activeCampaigns = detectCampaignClusters(sortedChains);
}
function reevaluateAllRawLines() {
  const nextAuthFailures = /* @__PURE__ */ new Map();
  const nextScannerIps = /* @__PURE__ */ new Set();
  const nextReal = /* @__PURE__ */ new Map();
  const compiled = compileCustomRules(customRules);
  if (rawLines.length > 0) {
    const { events } = parseAutoTelemetry(
      rawLines.join("\n"),
      nextAuthFailures,
      nextScannerIps,
      compiled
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
function ingestRawContent(content) {
  const compiled = compileCustomRules(customRules);
  const { events, malformedSkipped } = parseAutoTelemetry(
    content,
    authFailuresByIp,
    knownScannerIps,
    compiled
  );
  const seenIdsInBatch = /* @__PURE__ */ new Set();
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
    unique_ips: sortedChains.length
  };
}
function sendReportHtml(res, html) {
  res.status(200).setHeader("Content-Security-Policy", REPORT_CSP).setHeader("X-Content-Type-Options", "nosniff").type("text/html; charset=utf-8").send(html);
}
var upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: MAX_UPLOAD_BYTES, files: MAX_FILES_PER_REQUEST },
  fileFilter: (_req, file, cb) => {
    const ext = path.extname(file.originalname).toLowerCase();
    if (!ALLOWED_EXTENSIONS.has(ext)) {
      cb(new Error("Unsupported file extension. Upload .log, .json, or .txt files."));
      return;
    }
    cb(null, true);
  }
});
app.get("/api/chains", (_req, res) => {
  res.json({
    chains: sortedChains.map(summarizeChain),
    campaigns: activeCampaigns,
    kpis: computeKpis(
      getTotalCombinedEvents(),
      sortedChains,
      sessionDuplicatesSkipped,
      sessionMalformedSkipped
    ),
    simulated_count: simulatedEventsById.size,
    custom_rule_count: customRules.filter((r) => r.enabled).length
  });
});
app.get("/api/chains/:ip", (req, res) => {
  const ip = req.params.ip.trim();
  if (!isValidIpAddress(ip)) {
    res.status(400).json({ error: "Invalid IP address format." });
    return;
  }
  const chain = chainsByIp.get(ip);
  if (!chain) {
    res.status(404).json({ error: "No telemetry chain found for the requested IP." });
    return;
  }
  res.json(chain);
});
app.get("/api/firewall/:ip", (req, res) => {
  const ip = req.params.ip.trim();
  if (!isValidIpAddress(ip)) {
    res.status(400).json({ error: "Invalid IP address format." });
    return;
  }
  const chain = chainsByIp.get(ip);
  if (!chain) {
    res.status(404).json({ error: "No telemetry chain found for the requested IP." });
    return;
  }
  res.json(generateFirewallRules(chain));
});
app.post("/api/chains/:ip/simulate", (req, res) => {
  const ip = req.params.ip.trim();
  if (!isValidIpAddress(ip)) {
    res.status(400).json({ error: "Invalid IP address format." });
    return;
  }
  const previousChain = chainsByIp.get(ip);
  if (!previousChain) {
    res.status(404).json({ error: "No telemetry chain found for the requested IP." });
    return;
  }
  const synthesized = synthesizeNextMoveEvents(previousChain);
  for (const ev of synthesized) {
    simulatedEventsById.set(ev.id, ev);
  }
  rebuildCorrelations();
  const updated = chainsByIp.get(ip);
  res.json({
    chain: updated,
    chains: sortedChains.map(summarizeChain),
    kpis: computeKpis(
      getTotalCombinedEvents(),
      sortedChains,
      sessionDuplicatesSkipped,
      sessionMalformedSkipped
    ),
    added_events: synthesized,
    added_count: synthesized.length,
    previous_risk_score: previousChain.risk_score,
    new_risk_score: updated.risk_score,
    previous_prediction: previousChain.prediction.next_stage,
    new_prediction: updated.prediction.next_stage,
    previous_stage: previousChain.stages_observed[previousChain.stages_observed.length - 1] ?? "S0_BENIGN",
    new_stage: updated.stages_observed[updated.stages_observed.length - 1] ?? "S0_BENIGN"
  });
});
app.delete("/api/chains/:ip/simulate", (req, res) => {
  const ip = req.params.ip.trim();
  if (!isValidIpAddress(ip)) {
    res.status(400).json({ error: "Invalid IP address format." });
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
      sessionMalformedSkipped
    ),
    simulated_count: simulatedEventsById.size
  });
});
app.get("/api/rules", (_req, res) => {
  res.json({ rules: customRules });
});
app.post("/api/rules", (req, res) => {
  if (customRules.length >= MAX_CUSTOM_RULES) {
    res.status(400).json({ error: `Maximum limit of ${MAX_CUSTOM_RULES} custom rules reached.` });
    return;
  }
  const check = validateCustomRuleInput(req.body);
  if (!check.ok) {
    res.status(400).json({ error: check.error });
    return;
  }
  const rule = {
    id: `rule-${crypto3.randomBytes(4).toString("hex")}`,
    ...check.data
  };
  customRules = [rule, ...customRules];
  reevaluateAllRawLines();
  res.status(201).json({
    rule,
    rules: customRules,
    total_events: getTotalCombinedEvents(),
    unique_ips: sortedChains.length
  });
});
app.patch("/api/rules/:id", (req, res) => {
  const id = req.params.id.trim();
  const index = customRules.findIndex((r) => r.id === id);
  if (index === -1) {
    res.status(404).json({ error: "Custom rule not found." });
    return;
  }
  const existing = customRules[index];
  const merged = {
    ...existing,
    ...typeof req.body?.enabled === "boolean" ? { enabled: req.body.enabled } : {},
    ...typeof req.body?.pattern === "string" ? { pattern: req.body.pattern } : {},
    ...typeof req.body?.stage === "string" ? { stage: req.body.stage } : {},
    ...typeof req.body?.mitre_id === "string" ? { mitre_id: req.body.mitre_id } : {},
    ...req.body?.severity !== void 0 ? { severity: req.body.severity } : {},
    ...typeof req.body?.label === "string" ? { label: req.body.label } : {}
  };
  const check = validateCustomRuleInput(merged);
  if (!check.ok) {
    res.status(400).json({ error: check.error });
    return;
  }
  const updated = { id: existing.id, ...check.data };
  customRules = customRules.map((r) => r.id === id ? updated : r);
  reevaluateAllRawLines();
  res.json({
    rule: updated,
    rules: customRules,
    total_events: getTotalCombinedEvents(),
    unique_ips: sortedChains.length
  });
});
app.delete("/api/rules/:id", (req, res) => {
  const id = req.params.id.trim();
  const before = customRules.length;
  customRules = customRules.filter((r) => r.id !== id);
  if (customRules.length === before) {
    res.status(404).json({ error: "Custom rule not found." });
    return;
  }
  reevaluateAllRawLines();
  res.json({
    rules: customRules,
    total_events: getTotalCombinedEvents(),
    unique_ips: sortedChains.length
  });
});
app.post("/api/ingest/upload", (req, res) => {
  upload.fields([
    { name: "files", maxCount: MAX_FILES_PER_REQUEST },
    { name: "file", maxCount: 1 }
  ])(req, res, (err) => {
    if (err) {
      const message = err instanceof Error ? err.message : "File upload rejected.";
      res.status(400).json({ error: message });
      return;
    }
    const fileMap = req.files;
    const files = [
      ...fileMap?.files ?? [],
      ...fileMap?.file ?? []
    ];
    if (files.length === 0) {
      res.status(400).json({ error: "No files provided." });
      return;
    }
    const combined = files.map((f) => f.buffer.toString("utf-8")).join("\n");
    const stats = ingestRawContent(combined);
    res.json(stats);
  });
});
app.post("/api/ingest/paste", (req, res) => {
  const rawText = typeof req.body?.raw_text === "string" ? req.body.raw_text : "";
  if (!rawText.trim()) {
    res.status(400).json({ error: "raw_text must contain at least one log line." });
    return;
  }
  if (rawText.length > MAX_UPLOAD_BYTES) {
    res.status(400).json({ error: "Pasted text exceeds the 10 MB limit." });
    return;
  }
  const stats = ingestRawContent(rawText);
  res.json(stats);
});
app.post("/api/reset", (_req, res) => {
  realEventsById = /* @__PURE__ */ new Map();
  simulatedEventsById = /* @__PURE__ */ new Map();
  rawLines = [];
  authFailuresByIp = /* @__PURE__ */ new Map();
  knownScannerIps = /* @__PURE__ */ new Set();
  sessionDuplicatesSkipped = 0;
  sessionMalformedSkipped = 0;
  sortedChains = [];
  chainsByIp = /* @__PURE__ */ new Map();
  activeCampaigns = [];
  res.json({ status: "ok", total_events: 0, unique_ips: 0 });
});
app.get("/api/report-batch", (req, res) => {
  const ipsParam = typeof req.query.ips === "string" ? req.query.ips : "";
  const requested = Array.from(
    new Set(
      ipsParam.split(",").map((s) => s.trim()).filter((s) => s.length > 0)
    )
  );
  if (requested.length === 0 || requested.length > 50) {
    res.status(400).type("text/plain").send("Provide between 1 and 50 comma-separated IP addresses.");
    return;
  }
  const selectedChains = [];
  for (const ip of requested) {
    if (!isValidIpAddress(ip)) {
      res.status(400).type("text/plain").send(`Invalid IP address format: ${ip}`);
      return;
    }
    const chain = chainsByIp.get(ip);
    if (chain) selectedChains.push(chain);
  }
  if (selectedChains.length === 0) {
    res.status(404).type("text/plain").send("No matching attack chains found for the selected IPs.");
    return;
  }
  const sorted = [...selectedChains].sort((a, b) => b.risk_score - a.risk_score);
  sendReportHtml(res, renderBulkIncidentReportHtml(sorted));
});
app.get("/api/report/:ip", (req, res) => {
  const ip = req.params.ip.trim();
  if (!isValidIpAddress(ip)) {
    res.status(400).type("text/plain").send("Invalid IP address format.");
    return;
  }
  const chain = chainsByIp.get(ip);
  if (!chain) {
    res.status(404).type("text/plain").send("No telemetry chain found for the requested IP.");
    return;
  }
  sendReportHtml(res, renderIncidentReportHtml(chain));
});
async function startServer() {
  const isProd = process.env.NODE_ENV === "production";
  if (!isProd) {
    const { createServer: createViteServer } = await import("vite");
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: "spa"
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), "dist");
    app.use(express.static(distDir));
    app.get("*", (_req, res) => {
      res.sendFile(path.resolve(distDir, "index.html"));
    });
  }
  app.listen(PORT, "0.0.0.0", () => {
    console.log(`Attack Chain Correlator listening on http://localhost:${PORT} (empty state)`);
  });
}
startServer().catch((err) => {
  console.error("Failed to start server:", err);
  process.exit(1);
});
