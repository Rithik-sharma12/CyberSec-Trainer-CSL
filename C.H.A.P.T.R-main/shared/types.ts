export type SourceLog = 'access' | 'auth' | 'suricata';

export type KillChainStage =
  | 'S0_BENIGN'
  | 'S1_RECON'
  | 'S2_WEB_EXPLOIT'
  | 'S3_AUTH_ATTACK'
  | 'S4_COMPROMISE';

export type AttackStage = Exclude<KillChainStage, 'S0_BENIGN'>;

export type RiskLevel = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';

export interface NormalizedEvent {
  id: string;
  timestamp: string;
  source_log: SourceLog;
  src_ip: string;
  dest_port: number | null;
  flow_id: string | null;
  stage: KillChainStage;
  mitre_id: string;
  mitre_tactic: string;
  signature: string;
  severity: number;
  raw: string;
  simulated?: boolean;
  user_agent?: string | null;
  uri_path?: string | null;
  suricata_sid?: number | null;
  matched_rule_id?: string | null;
}

export interface PredictedStep {
  step: number;
  stage: string;
  stage_code: KillChainStage | 'LATERAL_MOVEMENT';
  mitre_id: string;
  confidence: number;
  eta: string;
  summary: string;
}

export interface Prediction {
  next_stage: string;
  confidence: number;
  time_window: string;
  recommended_action: string;
  rationale: string;
  predicted_chain: PredictedStep[];
}

export interface AttackChain {
  src_ip: string;
  first_seen: string;
  last_seen: string;
  risk_score: number;
  risk_level: RiskLevel;
  stages_observed: KillChainStage[];
  mitre_techniques: string[];
  sources_seen: SourceLog[];
  event_count: number;
  simulated_count: number;
  events: NormalizedEvent[];
  narrative: string;
  prediction: Prediction;
}

export interface AttackChainSummary {
  src_ip: string;
  risk_score: number;
  risk_level: RiskLevel;
  stages_observed: KillChainStage[];
  mitre_techniques: string[];
  event_count: number;
  simulated_count: number;
  first_seen: string;
  last_seen: string;
  predicted_next_stage: string;
}

export interface CampaignCluster {
  id: string;
  indicator_type: 'user_agent' | 'exploit_pattern' | 'suricata_sid';
  indicator_value: string;
  label: string;
  ips: string[];
  combined_severity: RiskLevel;
  max_risk_score: number;
  event_count: number;
}

export interface FirewallRules {
  src_ip: string;
  primary_signature: string;
  keyword: string | null;
  user_agent: string | null;
  uri_pattern: string | null;
  has_rate_limit_hint: boolean;
  iptables: string;
  ufw: string;
  nginx: string;
  suricata: string;
}

export interface CustomRule {
  id: string;
  pattern: string;
  stage: AttackStage;
  mitre_id: string;
  severity: number;
  label: string;
  enabled: boolean;
}

export interface IngestStats {
  events_added: number;
  duplicates_skipped: number;
  malformed_skipped: number;
  total_events: number;
  unique_ips: number;
}

export interface GlobalKpis {
  total_events: number;
  unique_ips: number;
  critical_chains: number;
  duplicates_skipped: number;
  malformed_skipped: number;
}

export interface ChainsResponse {
  chains: AttackChainSummary[];
  campaigns: CampaignCluster[];
  kpis: GlobalKpis;
  simulated_count: number;
  custom_rule_count: number;
}
