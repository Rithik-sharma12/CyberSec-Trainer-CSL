import React from 'react';
import { Upload, FileText, Trash2, SlidersHorizontal } from 'lucide-react';
import type { GlobalKpis } from '../../shared/types';
import { BrandLogo } from './BrandLogo';

interface TopBarProps {
  kpis: GlobalKpis;
  uploading: boolean;
  stagedCount: number;
  customRuleCount: number;
  onTriggerUpload: () => void;
  onOpenPaste: () => void;
  onOpenRules: () => void;
  onReset: () => void;
}

export const TopBar: React.FC<TopBarProps> = ({
  kpis,
  uploading,
  stagedCount,
  customRuleCount,
  onTriggerUpload,
  onOpenPaste,
  onOpenRules,
  onReset,
}) => {
  return (
    <header className="relative z-20 flex flex-wrap 2xl:flex-nowrap items-center justify-between gap-x-5 gap-y-2.5 px-5 py-3 liquid-glass-chrome border-b border-white/10 shrink-0">
      <div className="flex items-center gap-3 shrink-0">
        <BrandLogo size={36} className="shrink-0 drop-shadow-[0_4px_12px_rgba(59,130,246,0.35)]" />
        <div className="leading-tight">
          <h1 className="chaptr-wordmark text-[16px] font-bold tracking-[0.14em] whitespace-nowrap">
            C.H.A.P.T.R
          </h1>
          <p className="hidden sm:block text-[10px] text-[#94a3b8] tracking-[0.015em] leading-snug whitespace-normal md:whitespace-nowrap">
            Chain Heuristics, Attack Prediction &amp; Telemetry Reconstruction
          </p>
        </div>
      </div>

      <div className="hidden lg:flex items-center gap-3.5 2xl:gap-5 shrink-0" aria-label="Session telemetry counters">
        <KpiItem label="Total Events" value={kpis.total_events} />
        <span className="h-4 w-px bg-white/12" aria-hidden="true" />
        <KpiItem label="Unique IPs" value={kpis.unique_ips} />
        <span className="h-4 w-px bg-white/12" aria-hidden="true" />
        <KpiItem
          label="Critical Chains"
          value={kpis.critical_chains}
          valueClass={kpis.critical_chains > 0 ? 'text-[#fb7185]' : 'text-[#f1f5f9]'}
        />
        <span className="h-4 w-px bg-white/12" aria-hidden="true" />
        <KpiItem
          label="Duplicates Skipped"
          value={kpis.duplicates_skipped}
          valueClass={kpis.duplicates_skipped > 0 ? 'text-[#fbbf24]' : 'text-[#f1f5f9]'}
        />
      </div>

      <div className="flex flex-wrap items-center gap-2 shrink-0">
        <button
          type="button"
          onClick={onTriggerUpload}
          disabled={uploading}
          className="liquid-btn-primary inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold rounded-lg cursor-pointer disabled:opacity-50 whitespace-nowrap shrink-0 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#38bdf8]"
        >
          <Upload className="w-3.5 h-3.5" aria-hidden="true" />
          <span>
            {uploading ? 'Analyzing…' : stagedCount > 0 ? `Upload Queue (${stagedCount})` : 'Upload Logs'}
          </span>
        </button>

        <button
          type="button"
          onClick={onOpenPaste}
          className="liquid-btn-glass inline-flex items-center gap-1.5 px-3 py-2 text-xs font-semibold rounded-lg text-[#e2e8f0] hover:text-[#7dd3fc] cursor-pointer whitespace-nowrap shrink-0 focus-visible:outline-2 focus-visible:outline-[#38bdf8]"
        >
          <FileText className="w-3.5 h-3.5" aria-hidden="true" />
          <span>Paste Logs</span>
        </button>

        <button
          type="button"
          onClick={onOpenRules}
          className="liquid-btn-glass inline-flex items-center gap-1.5 px-3 py-2 text-xs font-semibold rounded-lg text-[#fed7aa] hover:border-[#fb923c]/55 cursor-pointer whitespace-nowrap shrink-0 focus-visible:outline-2 focus-visible:outline-[#fb923c]"
        >
          <SlidersHorizontal className="w-3.5 h-3.5" aria-hidden="true" />
          <span>{customRuleCount > 0 ? `Custom Rules (${customRuleCount})` : 'Custom Rules'}</span>
        </button>

        <button
          type="button"
          onClick={onReset}
          disabled={kpis.total_events === 0 && kpis.duplicates_skipped === 0 && kpis.malformed_skipped === 0}
          className="liquid-btn-glass inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium rounded-lg text-[#94a3b8] hover:text-[#fb7185] hover:border-[#f43f5e]/45 cursor-pointer disabled:opacity-40 whitespace-nowrap shrink-0 focus-visible:outline-2 focus-visible:outline-[#f43f5e]"
        >
          <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
          <span>Clear Session</span>
        </button>
      </div>
    </header>
  );
};

interface KpiItemProps {
  label: string;
  value: number;
  valueClass?: string;
}

const KpiItem: React.FC<KpiItemProps> = ({ label, value, valueClass = 'text-[#f1f5f9]' }) => (
  <div className="flex items-baseline gap-2 whitespace-nowrap">
    <span className="text-xs text-[#94a3b8]">{label}</span>
    <span className={`font-mono text-sm font-semibold tabular-nums ${valueClass}`}>{value}</span>
  </div>
);
