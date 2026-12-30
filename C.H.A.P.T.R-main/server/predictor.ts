import type { KillChainStage, PredictedStep, Prediction, SourceLog } from '../shared/types.js';

function buildPredictedChain(attackStages: KillChainStage[]): PredictedStep[] {
  if (attackStages.length === 0) {
    return [
      {
        step: 1,
        stage: 'S1_RECON (Active Scan / Path Probe)',
        stage_code: 'S1_RECON',
        mitre_id: 'T1595',
        confidence: 18,
        eta: 'Low probability',
        summary: 'Automated scanner probes sensitive files (/.env, /admin.php) if host becomes targeted.',
      },
      {
        step: 2,
        stage: 'S2_WEB_EXPLOIT (Injection / Traversal)',
        stage_code: 'S2_WEB_EXPLOIT',
        mitre_id: 'T1190',
        confidence: 8,
        eta: 'Conditional',
        summary: 'Exploit payloads follow only if reconnaissance exposes vulnerable endpoints.',
      },
    ];
  }

  const last = attackStages[attackStages.length - 1];
  const sequence: Array<{
    stage_code: KillChainStage | 'LATERAL_MOVEMENT';
    stage: string;
    mitre_id: string;
    baseConfidence: number;
    eta: string;
    summary: string;
  }> = [
    {
      stage_code: 'S1_RECON',
      stage: 'S1_RECON (Reconnaissance)',
      mitre_id: 'T1595',
      baseConfidence: 82,
      eta: 'Now',
      summary: 'Directory brute-force and scanner fingerprinting to map exposed services.',
    },
    {
      stage_code: 'S2_WEB_EXPLOIT',
      stage: 'S2_WEB_EXPLOIT (Web Exploitation)',
      mitre_id: 'T1190',
      baseConfidence: 78,
      eta: '1–4 mins',
      summary: 'SQLi, XSS, path traversal, or IDOR payloads targeting discovered endpoints.',
    },
    {
      stage_code: 'S3_AUTH_ATTACK',
      stage: 'S3_AUTH_ATTACK (Credential Brute Force)',
      mitre_id: 'T1110',
      baseConfidence: 84,
      eta: 'Under 2 mins',
      summary: 'Repeated HTTP /login 401/403 attempts and SSH password spraying.',
    },
    {
      stage_code: 'S4_COMPROMISE',
      stage: 'S4_COMPROMISE (Account Takeover / Privesc)',
      mitre_id: 'T1078 / T1548',
      baseConfidence: 88,
      eta: 'Under 60 secs',
      summary: 'Accepted login after failures, root sudo escalation, or reverse shell drop.',
    },
    {
      stage_code: 'LATERAL_MOVEMENT',
      stage: 'Lateral Movement / C2 Persistence',
      mitre_id: 'T1071',
      baseConfidence: 92,
      eta: 'Immediate',
      summary: 'Outbound C2 beacons, internal SMB/SSH pivoting, and staged data exfiltration.',
    },
  ];

  const orderIndex = (code: KillChainStage): number => {
    switch (code) {
      case 'S1_RECON':
        return 0;
      case 'S2_WEB_EXPLOIT':
        return 1;
      case 'S3_AUTH_ATTACK':
        return 2;
      case 'S4_COMPROMISE':
        return 3;
      default:
        return -1;
    }
  };

  const highestObservedIdx = Math.max(...attackStages.map(orderIndex), orderIndex(last));
  const remaining = sequence.slice(Math.min(sequence.length - 1, highestObservedIdx + 1));

  // If already at S4_COMPROMISE, also show a follow-on persistence/exfil step
  if (highestObservedIdx >= 3) {
    return [
      {
        step: 1,
        stage: 'Lateral Movement / Internal Pivot',
        stage_code: 'LATERAL_MOVEMENT',
        mitre_id: 'T1021',
        confidence: 92,
        eta: 'Immediate',
        summary: 'Pivot from compromised account over internal SSH/SMB to neighboring hosts.',
      },
      {
        step: 2,
        stage: 'Command & Control Persistence',
        stage_code: 'LATERAL_MOVEMENT',
        mitre_id: 'T1071',
        confidence: 87,
        eta: 'Under 2 mins',
        summary: 'Establish scheduled reverse-shell beacons and harvest local secrets/tokens.',
      },
      {
        step: 3,
        stage: 'Data Staging & Exfiltration',
        stage_code: 'LATERAL_MOVEMENT',
        mitre_id: 'T1041',
        confidence: 76,
        eta: 'Within 5–10 mins',
        summary: 'Archive sensitive database/config files and push outbound over encrypted tunnel.',
      },
    ];
  }

  return remaining.map((item, idx) => ({
    step: idx + 1,
    stage: item.stage,
    stage_code: item.stage_code,
    mitre_id: item.mitre_id,
    confidence: Math.max(38, item.baseConfidence - idx * 14),
    eta: idx === 0 ? item.eta : `Step +${idx + 1} (${idx * 2 + 2}–${idx * 3 + 5} mins)`,
    summary: item.summary,
  }));
}

export function predictNextMove(stagesObserved: KillChainStage[]): Prediction {
  const attackStages = stagesObserved.filter((s) => s !== 'S0_BENIGN');
  const predicted_chain = buildPredictedChain(attackStages);

  if (attackStages.length === 0) {
    return {
      next_stage: 'No Threat Detected',
      confidence: 95,
      time_window: 'N/A',
      recommended_action: 'Maintain baseline HTTP/network monitoring; no containment required.',
      rationale: 'Only benign events (S0_BENIGN) were observed from this source IP.',
      predicted_chain,
    };
  }

  const last = attackStages[attackStages.length - 1];
  const prev = attackStages.length >= 2 ? attackStages[attackStages.length - 2] : null;
  const transitionKey = prev ? `${prev}->${last}` : last;

  switch (transitionKey) {
    case 'S3_AUTH_ATTACK->S4_COMPROMISE':
      return {
        next_stage: 'Lateral Movement / Persistence',
        confidence: 94,
        time_window: 'Immediate',
        recommended_action: 'Isolate host immediately, revoke compromised credentials, block source IP at perimeter firewall, and collect volatile artifacts.',
        rationale: 'Credential attacks transitioned directly into compromise activity (post-failure login, root shell escalation, or C2 traffic).',
        predicted_chain,
      };
    case 'S2_WEB_EXPLOIT->S3_AUTH_ATTACK':
      return {
        next_stage: 'S4_COMPROMISE (Account Takeover)',
        confidence: 90,
        time_window: 'Under 60 secs',
        recommended_action: 'Rate-limit /login and SSH endpoints, enforce MFA, temporarily block source IP, and audit active privileged sessions.',
        rationale: 'Web exploitation probes escalated into authentication brute-force attempts, signaling imminent credential takeover.',
        predicted_chain,
      };
    case 'S1_RECON->S2_WEB_EXPLOIT':
      return {
        next_stage: 'S3_AUTH_ATTACK (Brute Force / Admin Probe)',
        confidence: 85,
        time_window: 'Within 2 mins',
        recommended_action: 'Apply WAF rules for SQLi/XSS/traversal payloads, throttle /admin and /login, and monitor SSH for failure bursts.',
        rationale: 'Reconnaissance immediately preceded web exploit payloads, typically followed by targeted login or admin panel attacks.',
        predicted_chain,
      };
    default:
      break;
  }

  if (last === 'S4_COMPROMISE') {
    return {
      next_stage: 'Lateral Movement / Persistence',
      confidence: 92,
      time_window: 'Immediate',
      recommended_action: 'Quarantine affected system, terminate active unauthorized sessions, rotate secrets, and hunt outbound C2 flows.',
      rationale: 'Compromise indicators observed directly; assume active unauthorized access until contained.',
      predicted_chain,
    };
  }

  if (last === 'S3_AUTH_ATTACK') {
    return {
      next_stage: 'S4_COMPROMISE (SSH Credential Access)',
      confidence: 82,
      time_window: 'Within 1–3 mins',
      recommended_action: 'Block source IP via firewall ACL/fail2ban, disable password-based SSH logins, and enforce key-only authentication.',
      rationale: 'Authentication failures occurred without prior web reconnaissance, indicating direct SSH credential-access attempts.',
      predicted_chain,
    };
  }

  if (last === 'S2_WEB_EXPLOIT') {
    return {
      next_stage: 'S3_AUTH_ATTACK (Brute Force / Admin Probe)',
      confidence: 80,
      time_window: 'Within 2 mins',
      recommended_action: 'Block offending URI patterns at the reverse proxy and closely watch /login, /admin, and SSH endpoints.',
      rationale: 'Active web exploit payloads indicate enumeration for credentials or administrative access.',
      predicted_chain,
    };
  }

  return {
    next_stage: 'S2_WEB_EXPLOIT (Injection / Enumeration)',
    confidence: 78,
    time_window: 'Within 2–5 mins',
    recommended_action: 'Enable elevated WAF logging, block automated scanner User-Agents, and monitor query/API parameters for injection.',
    rationale: 'Sensitive path probes and scanning signatures typically precede active web exploitation attempts.',
    predicted_chain,
  };
}

export function buildIncidentNarrative(params: {
  srcIp: string;
  firstSeen: string;
  stagesObserved: KillChainStage[];
  mitreTechniques: string[];
  sourcesSeen: SourceLog[];
  eventCount: number;
  prediction: Prediction;
}): string {
  const { srcIp, firstSeen, stagesObserved, mitreTechniques, sourcesSeen, eventCount, prediction } = params;
  const startUtc = firstSeen.replace('T', ' ').replace(/\.\d+Z$/, ' UTC');
  const stageTrail = stagesObserved.join(' → ');
  const mitreText = mitreTechniques.length > 0 ? mitreTechniques.join(', ') : 'None';
  const sourceText = sourcesSeen.join(', ');

  if (stagesObserved.length === 1 && stagesObserved[0] === 'S0_BENIGN') {
    return (
      `Starting at ${startUtc}, ${srcIp} generated ${eventCount} benign event${eventCount === 1 ? '' : 's'} ` +
      `across [${sourceText}] with no MITRE ATT&CK techniques triggered. ` +
      `Predicted status: "${prediction.next_stage}" (${prediction.confidence}% confidence; window: ${prediction.time_window}). ` +
      `Recommended action: ${prediction.recommended_action}`
    );
  }

  return (
    `Beginning at ${startUtc}, source host ${srcIp} produced ${eventCount} correlated telemetry event${eventCount === 1 ? '' : 's'} ` +
    `across [${sourceText}], advancing through Kill Chain stages ${stageTrail} (MITRE ATT&CK: ${mitreText}). ` +
    `Based on the latest stage transition, the Markov engine predicts "${prediction.next_stage}" ` +
    `with ${prediction.confidence}% confidence (${prediction.time_window}). ` +
    `Recommended defensive action: ${prediction.recommended_action}`
  );
}
