import React from 'react';
import { ChevronRight } from 'lucide-react';
import type { KillChainStage } from '../../shared/types';

interface StageDef {
  id: KillChainStage;
  code: string;
  label: string;
}

const ORDERED_STAGES: StageDef[] = [
  { id: 'S1_RECON', code: 'S1', label: 'Recon' },
  { id: 'S2_WEB_EXPLOIT', code: 'S2', label: 'Web Exploit' },
  { id: 'S3_AUTH_ATTACK', code: 'S3', label: 'Auth Attack' },
  { id: 'S4_COMPROMISE', code: 'S4', label: 'Compromise' },
];

interface StageProgressStripProps {
  stagesObserved: KillChainStage[];
  predictedNextStage: string;
  activeStageFilters: Set<KillChainStage>;
  onToggleStage: (stage: KillChainStage) => void;
  onClearStages: () => void;
}

export const StageProgressStrip: React.FC<StageProgressStripProps> = ({
  stagesObserved,
  predictedNextStage,
  activeStageFilters,
  onToggleStage,
  onClearStages,
}) => {
  const observedSet = new Set(stagesObserved);
  const isBenignOnly = stagesObserved.length === 1 && stagesObserved[0] === 'S0_BENIGN';

  return (
    <div className="liquid-glass rounded-2xl p-4">
      <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
        <h3 className="text-xs font-semibold text-[#f1f5f9]">Kill Chain Progression</h3>
        {activeStageFilters.size > 0 ? (
          <button
            type="button"
            onClick={onClearStages}
            className="text-xs font-medium text-[#60a5fa] hover:underline cursor-pointer"
          >
            Clear stage filter ({activeStageFilters.size} selected)
          </button>
        ) : (
          <span className="text-xs text-[#94a3b8]">
            {isBenignOnly ? 'Baseline benign activity only' : 'Click one or more stages to multi-filter timeline'}
          </span>
        )}
      </div>

      <div className="grid grid-cols-2 md:grid-cols-5 gap-2.5 items-stretch">
        {ORDERED_STAGES.map((stage, idx) => {
          const observed = observedSet.has(stage.id);
          const isPredictedTarget = !isBenignOnly && !observed && predictedNextStage.startsWith(stage.id);
          const isFiltered = activeStageFilters.has(stage.id);

          return (
            <button
              key={stage.id}
              type="button"
              disabled={!observed}
              onClick={() => onToggleStage(stage.id)}
              aria-pressed={isFiltered}
              className={`relative text-left px-3.5 py-2.5 rounded-xl border transition-all flex flex-col justify-between gap-1 ${
                isFiltered
                  ? 'bg-[#3b82f6]/24 border-[#60a5fa]/85 shadow-[inset_0_1px_0_rgba(219,234,254,0.38),0_10px_22px_-10px_rgba(59,130,246,0.75)] cursor-pointer -translate-y-0.5'
                  : observed
                    ? 'bg-white/[0.05] border-[#fb923c]/45 hover:border-[#60a5fa]/70 shadow-[inset_0_1px_0_rgba(255,255,255,0.14)] cursor-pointer hover:-translate-y-0.5'
                    : isPredictedTarget
                      ? 'bg-[#38bdf8]/10 border-[#38bdf8]/45 border-dashed cursor-default'
                      : 'bg-[#080a10]/65 border-white/[0.07] opacity-55 cursor-default'
              }`}
            >
              <div className="flex items-center justify-between gap-1">
                <span
                  className={`font-mono text-xs font-semibold ${
                    isFiltered ? 'text-[#93c5fd]' : observed ? 'text-[#fb923c]' : isPredictedTarget ? 'text-[#38bdf8]' : 'text-[#64748b]'
                  }`}
                >
                  {stage.code}
                </span>
                <span className="text-[11px] text-[#94a3b8]">
                  {isFiltered ? 'Filtering' : observed ? 'Observed' : isPredictedTarget ? 'Predicted' : 'Not seen'}
                </span>
              </div>
              <div className="flex items-center justify-between gap-1">
                <span className={`text-xs font-semibold truncate ${observed || isPredictedTarget ? 'text-[#f1f5f9]' : 'text-[#64748b]'}`}>
                  {stage.label}
                </span>
                {idx < ORDERED_STAGES.length - 1 && (
                  <ChevronRight className="w-3.5 h-3.5 text-[#52627a] hidden md:block shrink-0" aria-hidden="true" />
                )}
              </div>
            </button>
          );
        })}

        <div
          className="px-3.5 py-2.5 rounded-xl border border-[#38bdf8]/40 flex flex-col justify-between gap-1"
          style={{
            background: 'linear-gradient(145deg, rgba(59,130,246,0.22) 0%, rgba(16,24,40,0.82) 100%)',
            boxShadow: 'inset 0 1px 0 rgba(191,219,254,0.32)',
          }}
        >
          <span className="font-mono text-[11px] font-semibold text-[#7dd3fc]">Next Move</span>
          <span className="text-xs font-semibold text-[#f1f5f9] truncate" title={predictedNextStage}>
            {predictedNextStage}
          </span>
        </div>
      </div>
    </div>
  );
};
