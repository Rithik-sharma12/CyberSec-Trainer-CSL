import React, { useState } from 'react';
import { Search, Network, ChevronDown, ChevronUp } from 'lucide-react';
import type {
  AttackChainSummary,
  CampaignCluster,
  KillChainStage,
  RiskLevel,
} from '../../shared/types';

export const RISK_TEXT_COLORS: Record<RiskLevel, string> = {
  CRITICAL: 'text-[#fb7185]',
  HIGH: 'text-[#fb923c]',
  MEDIUM: 'text-[#fbbf24]',
  LOW: 'text-[#34d399]',
};

export const RISK_SURFACE_STYLES: Record<RiskLevel, string> = {
  CRITICAL: 'bg-[#f43f5e]/16 border-[#f43f5e]/45 text-[#fda4af]',
  HIGH: 'bg-[#f97316]/16 border-[#f97316]/45 text-[#fdba74]',
  MEDIUM: 'bg-[#f59e0b]/16 border-[#f59e0b]/45 text-[#fde68a]',
  LOW: 'bg-[#10b981]/16 border-[#10b981]/45 text-[#6ee7b7]',
};

function shortStage(stage: KillChainStage): string {
  return stage.split('_')[0];
}

function indicatorTag(type: CampaignCluster['indicator_type']): string {
  if (type === 'user_agent') return 'UA';
  if (type === 'suricata_sid') return 'SID';
  return 'EXPLOIT';
}

interface IpQueueSidebarProps {
  chains: AttackChainSummary[];
  campaigns: CampaignCluster[];
  selectedIps: string[];
  focusedIp: string | null;
  activeCampaignId: string | null;
  searchQuery: string;
  riskFilters: Set<RiskLevel>;
  onToggleIp: (ip: string) => void;
  onFocusIp: (ip: string) => void;
  onSelectCampaign: (campaign: CampaignCluster) => void;
  onSelectAllVisible: () => void;
  onClearSelection: () => void;
  onSearchChange: (q: string) => void;
  onToggleRiskFilter: (level: RiskLevel) => void;
  onClearRiskFilters: () => void;
}

const RISK_OPTIONS: Array<{ id: RiskLevel; label: string }> = [
  { id: 'CRITICAL', label: 'Crit' },
  { id: 'HIGH', label: 'High' },
  { id: 'MEDIUM', label: 'Med' },
  { id: 'LOW', label: 'Low' },
];

export const IpQueueSidebar: React.FC<IpQueueSidebarProps> = ({
  chains,
  campaigns,
  selectedIps,
  focusedIp,
  activeCampaignId,
  searchQuery,
  riskFilters,
  onToggleIp,
  onFocusIp,
  onSelectCampaign,
  onSelectAllVisible,
  onClearSelection,
  onSearchChange,
  onToggleRiskFilter,
  onClearRiskFilters,
}) => {
  const [campaignsOpen, setCampaignsOpen] = useState(true);
  const selectedSet = new Set(selectedIps);
  const allVisibleSelected = chains.length > 0 && chains.every((c) => selectedSet.has(c.src_ip));

  return (
    <aside
      aria-label="Correlated IP queue"
      className="w-full lg:w-[330px] xl:w-[356px] shrink-0 flex flex-col liquid-glass rounded-2xl overflow-hidden min-h-0 max-h-[340px] lg:max-h-none"
    >
      <div className="p-4 border-b border-white/10 space-y-3 shrink-0">
        <div className="flex items-center justify-between gap-2">
          <h2 className="text-sm font-semibold text-[#f1f5f9]">IP Queue</h2>
          <span className="font-mono text-xs tabular-nums text-[#94a3b8]">
            {selectedIps.length > 0 ? `${selectedIps.length} selected · ` : ''}
            {chains.length} host{chains.length === 1 ? '' : 's'}
          </span>
        </div>

        <div className="relative">
          <Search
            className="w-3.5 h-3.5 text-[#7c8ea6] absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
            aria-hidden="true"
          />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => onSearchChange(e.target.value)}
            placeholder="Filter by IP or MITRE ID…"
            aria-label="Filter IP queue"
            className="w-full pl-9 pr-3 py-2 text-xs font-mono text-[#f1f5f9] placeholder:text-[#64748b] rounded-lg liquid-well focus:outline-none focus:border-[#38bdf8]/60 transition-colors"
          />
        </div>

        <div className="space-y-1.5">
          <div className="flex items-center justify-between text-[11px] text-[#94a3b8]">
            <span>Risk Filter (multi-select)</span>
            {riskFilters.size > 0 && (
              <button
                type="button"
                onClick={onClearRiskFilters}
                className="text-[#38bdf8] hover:underline cursor-pointer"
              >
                All
              </button>
            )}
          </div>
          <div className="grid grid-cols-4 gap-1.5" role="group" aria-label="Filter by risk level (multi-select)">
            {RISK_OPTIONS.map((opt) => {
              const active = riskFilters.has(opt.id);
              return (
                <button
                  key={opt.id}
                  type="button"
                  onClick={() => onToggleRiskFilter(opt.id)}
                  aria-pressed={active}
                  className={`py-1.5 text-[11px] font-semibold rounded-lg border transition-all cursor-pointer whitespace-nowrap focus-visible:outline-2 focus-visible:outline-[#38bdf8] ${
                    active
                      ? RISK_SURFACE_STYLES[opt.id]
                      : 'bg-[#090b12]/75 border-white/10 text-[#94a3b8] hover:text-[#f1f5f9] hover:border-white/20'
                  }`}
                >
                  {opt.label}
                </button>
              );
            })}
          </div>
        </div>

        {chains.length > 0 && (
          <div className="flex items-center justify-between pt-1 text-[11px]">
            <button
              type="button"
              onClick={allVisibleSelected ? onClearSelection : onSelectAllVisible}
              className="font-medium text-[#60a5fa] hover:underline cursor-pointer"
            >
              {allVisibleSelected ? 'Deselect All Visible' : 'Select All Visible'}
            </button>
            {selectedIps.length > 0 && (
              <button
                type="button"
                onClick={onClearSelection}
                className="text-[#94a3b8] hover:text-[#f1f5f9] cursor-pointer"
              >
                Clear ({selectedIps.length})
              </button>
            )}
          </div>
        )}
      </div>

      {/* Coordinated Campaigns Section */}
      {campaigns.length > 0 && (
        <div className="border-b border-white/10 bg-[#fb923c]/[0.05] shrink-0">
          <button
            type="button"
            onClick={() => setCampaignsOpen((v) => !v)}
            className="w-full flex items-center justify-between gap-2 px-4 py-2.5 text-left cursor-pointer hover:bg-white/[0.03]"
            aria-expanded={campaignsOpen}
          >
            <span className="inline-flex items-center gap-1.5 text-[11px] font-semibold text-[#fdba74]">
              <Network className="w-3.5 h-3.5 text-[#fb923c]" aria-hidden="true" />
              Coordinated Campaigns ({campaigns.length})
            </span>
            {campaignsOpen ? (
              <ChevronUp className="w-3.5 h-3.5 text-[#94a3b8]" aria-hidden="true" />
            ) : (
              <ChevronDown className="w-3.5 h-3.5 text-[#94a3b8]" aria-hidden="true" />
            )}
          </button>

          {campaignsOpen && (
            <div className="px-3 pb-3 space-y-1.5 max-h-[168px] overflow-y-auto">
              {campaigns.map((camp) => {
                const isActive = activeCampaignId === camp.id;
                return (
                  <button
                    key={camp.id}
                    type="button"
                    onClick={() => onSelectCampaign(camp)}
                    className={`w-full text-left rounded-lg border px-2.5 py-2 transition-colors cursor-pointer ${
                      isActive
                        ? 'bg-[#fb923c]/20 border-[#fb923c]/65'
                        : 'bg-[#090b12]/70 border-white/10 hover:border-[#fb923c]/45'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2 text-[11px]">
                      <span className="inline-flex items-center gap-1.5 min-w-0">
                        <span className="font-mono text-[9px] font-bold px-1.5 py-0.5 rounded bg-[#fb923c]/20 text-[#fed7aa] border border-[#fb923c]/40 shrink-0">
                          {indicatorTag(camp.indicator_type)}
                        </span>
                        <span className="font-mono font-semibold text-[#f1f5f9] truncate" title={camp.indicator_value}>
                          {camp.indicator_value}
                        </span>
                      </span>
                      <span className={`text-[10px] font-semibold shrink-0 ${RISK_TEXT_COLORS[camp.combined_severity]}`}>
                        {camp.combined_severity}
                      </span>
                    </div>
                    <div className="mt-1 font-mono text-[10px] text-[#94a3b8] truncate">
                      {camp.ips.length} IPs: {camp.ips.join(', ')}
                    </div>
                  </button>
                );
              })}
            </div>
          )}
        </div>
      )}

      <div className="flex-1 overflow-y-auto divide-y divide-white/[0.07]">
        {chains.length === 0 ? (
          <div className="p-6 text-center text-xs text-[#7c8ea6] leading-relaxed">
            No correlated hosts yet. Upload or paste raw telemetry logs to populate this queue.
          </div>
        ) : (
          chains.map((item) => {
            const isChecked = selectedSet.has(item.src_ip);
            const isFocused = item.src_ip === focusedIp;
            const stageTrail = item.stages_observed.map(shortStage).join(' → ');

            return (
              <div
                key={item.src_ip}
                className={`flex items-start gap-3 px-4 py-3.5 transition-colors ${
                  isChecked
                    ? 'bg-[#3b82f6]/[0.12]'
                    : isFocused
                      ? 'bg-white/[0.06]'
                      : 'hover:bg-white/[0.04]'
                }`}
              >
                <div className="pt-0.5">
                  <input
                    type="checkbox"
                    checked={isChecked}
                    onChange={() => onToggleIp(item.src_ip)}
                    aria-label={`Select host ${item.src_ip}`}
                    className="liquid-checkbox"
                  />
                </div>

                <button
                  type="button"
                  onClick={() => onFocusIp(item.src_ip)}
                  className="flex-1 min-w-0 text-left cursor-pointer focus-visible:outline-2 focus-visible:outline-[#38bdf8] rounded"
                >
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-1.5 min-w-0">
                      <span
                        className={`font-mono text-sm font-semibold tabular-nums truncate ${
                          isChecked || isFocused ? 'text-[#7dd3fc]' : 'text-[#f1f5f9]'
                        }`}
                      >
                        {item.src_ip}
                      </span>
                      {item.simulated_count > 0 && (
                        <span className="font-mono text-[9px] font-bold px-1 py-0.5 rounded bg-[#38bdf8]/20 text-[#7dd3fc] border border-[#38bdf8]/45 shrink-0">
                          SIM
                        </span>
                      )}
                    </div>
                    <div className="flex items-baseline gap-1.5 shrink-0">
                      <span className={`text-[11px] font-semibold ${RISK_TEXT_COLORS[item.risk_level]}`}>
                        {item.risk_level}
                      </span>
                      <span className="font-mono text-xs font-semibold tabular-nums text-[#f1f5f9]">
                        {item.risk_score}
                      </span>
                    </div>
                  </div>

                  <div className="mt-1.5 flex items-center justify-between gap-2 text-[11px]">
                    <span className="font-mono text-[#fbbf24] truncate" title={item.stages_observed.join(' → ')}>
                      {stageTrail}
                    </span>
                    <span className="font-mono text-[#94a3b8] tabular-nums shrink-0">
                      {item.event_count} ev
                    </span>
                  </div>

                  {item.mitre_techniques.length > 0 && (
                    <div className="mt-1 font-mono text-[11px] text-[#94a3b8] truncate">
                      MITRE: {item.mitre_techniques.join(' · ')}
                    </div>
                  )}
                </button>
              </div>
            );
          })
        )}
      </div>
    </aside>
  );
};
