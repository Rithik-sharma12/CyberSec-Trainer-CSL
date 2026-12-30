import type {
  AttackChain,
  AttackChainSummary,
  GlobalKpis,
  KillChainStage,
  NormalizedEvent,
  SourceLog,
} from '../shared/types.js';
import { buildIncidentNarrative, predictNextMove } from './predictor.js';
import { riskLevelFromScore } from './defense.js';

export function correlateEvents(events: NormalizedEvent[]): AttackChain[] {
  const byIp = new Map<string, NormalizedEvent[]>();

  for (const ev of events) {
    const list = byIp.get(ev.src_ip);
    if (list) list.push(ev);
    else byIp.set(ev.src_ip, [ev]);
  }

  const chains: AttackChain[] = [];

  for (const [srcIp, ipEvents] of byIp.entries()) {
    const sorted = [...ipEvents].sort((a, b) => a.timestamp.localeCompare(b.timestamp));

    const stagesNonBenign: KillChainStage[] = [];
    const mitreSet = new Set<string>();
    const sourcesSet = new Set<SourceLog>();
    let maxSeverity = 1;

    for (const ev of sorted) {
      if (ev.severity > maxSeverity) maxSeverity = ev.severity;
      if (ev.stage !== 'S0_BENIGN' && !stagesNonBenign.includes(ev.stage)) {
        stagesNonBenign.push(ev.stage);
      }
      if (ev.mitre_id && ev.mitre_id !== 'NONE') {
        mitreSet.add(ev.mitre_id);
      }
      sourcesSet.add(ev.source_log);
    }

    const stagesObserved: KillChainStage[] = stagesNonBenign.length > 0 ? stagesNonBenign : ['S0_BENIGN'];
    const mitreTechniques = Array.from(mitreSet);
    const sourcesSeen = Array.from(sourcesSet);
    const eventCount = sorted.length;

    const riskScore = Math.min(
      100,
      maxSeverity * 5 + stagesNonBenign.length * 12 + Math.min(20, Math.floor(eventCount / 3)),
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
      prediction,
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
      prediction,
    });
  }

  return chains.sort((a, b) => b.risk_score - a.risk_score || b.event_count - a.event_count);
}

export function summarizeChain(chain: AttackChain): AttackChainSummary {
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
    predicted_next_stage: chain.prediction.next_stage,
  };
}

export function computeKpis(
  totalEvents: number,
  chains: AttackChain[],
  duplicatesSkipped: number,
  malformedSkipped: number,
): GlobalKpis {
  return {
    total_events: totalEvents,
    unique_ips: chains.length,
    critical_chains: chains.filter((c) => c.risk_level === 'CRITICAL').length,
    duplicates_skipped: duplicatesSkipped,
    malformed_skipped: malformedSkipped,
  };
}
