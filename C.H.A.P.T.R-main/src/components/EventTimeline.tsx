import React, { useState } from 'react';
import { ChevronDown, ChevronUp, Copy, Check } from 'lucide-react';
import type { KillChainStage, NormalizedEvent, SourceLog } from '../../shared/types';

const SOURCE_STYLE: Record<SourceLog, { text: string; node: string }> = {
  access: { text: 'text-[#38bdf8]', node: 'bg-[#38bdf8]' },
  auth: { text: 'text-[#fbbf24]', node: 'bg-[#fbbf24]' },
  suricata: { text: 'text-[#fb7185]', node: 'bg-[#f43f5e]' },
};

function severityColor(sev: number): string {
  if (sev >= 9) return 'text-[#fb7185]';
  if (sev >= 7) return 'text-[#fb923c]';
  if (sev >= 5) return 'text-[#fbbf24]';
  if (sev >= 3) return 'text-[#38bdf8]';
  return 'text-[#34d399]';
}

function formatUtc(iso: string): string {
  return iso.replace('T', ' ').replace(/\.\d+Z$/, 'Z');
}

interface EventTimelineProps {
  id?: string;
  title?: string;
  events: NormalizedEvent[];
  sourceFilters: Set<SourceLog>;
  stageFilters: Set<KillChainStage>;
  showIp?: boolean;
  highlightIds?: Set<string>;
  onToggleSourceFilter: (source: SourceLog) => void;
  onClearSourceFilters: () => void;
}

const SOURCE_OPTIONS: SourceLog[] = ['access', 'auth', 'suricata'];

export const EventTimeline: React.FC<EventTimelineProps> = ({
  id,
  title = 'Kill Chain Timeline',
  events,
  sourceFilters,
  stageFilters,
  showIp = false,
  highlightIds,
  onToggleSourceFilter,
  onClearSourceFilters,
}) => {
  const [expandedIds, setExpandedIds] = useState<Set<string>>(() => new Set());
  const [selectedEventIds, setSelectedEventIds] = useState<Set<string>>(() => new Set());
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const visibleEvents = events.filter((ev) => {
    if (sourceFilters.size > 0 && !sourceFilters.has(ev.source_log)) return false;
    if (stageFilters.size > 0 && !stageFilters.has(ev.stage)) return false;
    return true;
  });

  const allExpanded = visibleEvents.length > 0 && visibleEvents.every((ev) => expandedIds.has(ev.id));
  const selectedVisible = visibleEvents.filter((ev) => selectedEventIds.has(ev.id));
  const allChecked = visibleEvents.length > 0 && selectedVisible.length === visibleEvents.length;

  const toggleExpand = (id: string) => {
    setExpandedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const toggleSelectEvent = (id: string) => {
    setSelectedEventIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const toggleSelectAllEvents = () => {
    if (allChecked) {
      setSelectedEventIds(new Set());
    } else {
      setSelectedEventIds(new Set(visibleEvents.map((ev) => ev.id)));
    }
  };

  const copyText = async (key: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedKey(key);
      window.setTimeout(() => setCopiedKey((curr) => (curr === key ? null : curr)), 1600);
    } catch {
      // Clipboard unavailable in restricted context
    }
  };

  return (
    <section id={id} className="liquid-glass rounded-2xl overflow-hidden scroll-mt-4">
      <div className="flex flex-wrap items-center justify-between gap-3 px-5 py-3.5 border-b border-white/10">
        <div className="flex items-center gap-3">
          <input
            type="checkbox"
            checked={allChecked}
            onChange={toggleSelectAllEvents}
            disabled={visibleEvents.length === 0}
            aria-label="Select all visible timeline events"
            className="liquid-checkbox"
          />
          <div className="flex items-baseline gap-2.5">
            <h3 className="text-sm font-semibold text-[#f1f5f9]">{title}</h3>
            <span className="font-mono text-xs tabular-nums text-[#94a3b8]">
              {visibleEvents.length} / {events.length} events
            </span>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="flex items-center gap-1.5" role="group" aria-label="Filter timeline by source (multi-select)">
            {sourceFilters.size > 0 && (
              <button
                type="button"
                onClick={onClearSourceFilters}
                className="px-2 py-1 text-[11px] font-medium text-[#60a5fa] hover:underline cursor-pointer"
              >
                All
              </button>
            )}
            {SOURCE_OPTIONS.map((src) => {
              const active = sourceFilters.has(src);
              return (
                <button
                  key={src}
                  type="button"
                  onClick={() => onToggleSourceFilter(src)}
                  aria-pressed={active}
                  className={`px-2.5 py-1 text-[11px] font-mono font-semibold rounded-lg border transition-all cursor-pointer whitespace-nowrap focus-visible:outline-2 focus-visible:outline-[#38bdf8] ${
                    active
                      ? 'bg-[#3b82f6]/22 border-[#60a5fa]/65 text-[#bfdbfe]'
                      : 'bg-[#090b12]/75 border-white/10 text-[#94a3b8] hover:text-[#f1f5f9] hover:border-white/20'
                  }`}
                >
                  {src}
                </button>
              );
            })}
          </div>

          <button
            type="button"
            onClick={() => setExpandedIds(allExpanded ? new Set() : new Set(visibleEvents.map((ev) => ev.id)))}
            disabled={visibleEvents.length === 0}
            className="liquid-btn-glass px-3 py-1.5 text-[11px] font-medium text-[#cbd5e1] rounded-lg cursor-pointer disabled:opacity-40 whitespace-nowrap"
          >
            {allExpanded ? 'Collapse Raw' : 'Expand All Raw'}
          </button>
        </div>
      </div>

      {selectedVisible.length > 0 && (
        <div className="flex flex-wrap items-center justify-between gap-2 px-5 py-2.5 bg-[#3b82f6]/14 border-b border-[#60a5fa]/30 text-xs">
          <span className="font-mono text-[#bfdbfe] font-semibold">
            {selectedVisible.length} event{selectedVisible.length === 1 ? '' : 's'} selected
          </span>
          <div className="flex items-center gap-3">
            <button
              type="button"
              onClick={() => void copyText('bulk-raw', selectedVisible.map((e) => e.raw).join('\n'))}
              className="inline-flex items-center gap-1.5 font-semibold text-[#f1f5f9] hover:text-[#7dd3fc] cursor-pointer"
            >
              {copiedKey === 'bulk-raw' ? <Check className="w-3.5 h-3.5 text-[#34d399]" aria-hidden="true" /> : <Copy className="w-3.5 h-3.5" aria-hidden="true" />}
              <span>{copiedKey === 'bulk-raw' ? 'Copied Selected Raw Logs' : 'Copy Selected Raw Logs'}</span>
            </button>
            <button
              type="button"
              onClick={() => setSelectedEventIds(new Set())}
              className="text-[#94a3b8] hover:text-[#f1f5f9] cursor-pointer"
            >
              Clear
            </button>
          </div>
        </div>
      )}

      {visibleEvents.length === 0 ? (
        <div className="px-5 py-10 text-center text-xs text-[#94a3b8]">
          No events match the active source and stage filters.
        </div>
      ) : (
        <div className="relative px-5 py-4">
          <ol className="space-y-2">
            {visibleEvents.map((ev) => {
              const style = SOURCE_STYLE[ev.source_log];
              const isExpanded = expandedIds.has(ev.id);
              const isSelected = selectedEventIds.has(ev.id);
              const isCopied = copiedKey === ev.id;

              const isHighlighted = highlightIds?.has(ev.id) ?? false;

              return (
                <li
                  key={ev.id}
                  className={`rounded-xl border transition-all ${
                    isHighlighted
                      ? 'bg-[#38bdf8]/[0.16] border-[#38bdf8] ring-2 ring-[#38bdf8]/45 shadow-[0_0_24px_-8px_rgba(56,189,248,0.65)]'
                      : isSelected
                        ? 'bg-[#3b82f6]/[0.11] border-[#60a5fa]/40'
                        : ev.simulated
                          ? 'bg-[#38bdf8]/[0.07] border-dashed border-[#38bdf8]/50 hover:bg-[#38bdf8]/[0.11]'
                          : 'bg-white/[0.02] border-white/[0.06] hover:bg-white/[0.045]'
                  }`}
                >
                  <div className="flex items-start gap-3 px-3 py-2.5">
                    <div className="pt-1.5 flex items-center gap-2.5 shrink-0">
                      <input
                        type="checkbox"
                        checked={isSelected}
                        onChange={() => toggleSelectEvent(ev.id)}
                        aria-label={`Select event ${ev.id}`}
                        className="liquid-checkbox"
                      />
                      <span className={`w-2 h-2 rounded-full shrink-0 ${style.node}`} aria-hidden="true" />
                    </div>

                    <button
                      type="button"
                      onClick={() => toggleExpand(ev.id)}
                      aria-expanded={isExpanded}
                      className="flex-1 min-w-0 text-left cursor-pointer flex flex-col sm:flex-row sm:items-center justify-between gap-2 focus-visible:outline-2 focus-visible:outline-[#38bdf8] rounded"
                    >
                      <div className="min-w-0 flex-1 space-y-1">
                        <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[11px] font-mono">
                          <span className="text-[#94a3b8] tabular-nums">{formatUtc(ev.timestamp)}</span>
                          {showIp && (
                            <>
                              <span aria-hidden="true" className="text-white/20">·</span>
                              <span className="text-[#f1f5f9] font-semibold">{ev.src_ip}</span>
                            </>
                          )}
                          <span aria-hidden="true" className="text-white/20">·</span>
                          <span className={`font-semibold ${style.text}`}>{ev.source_log}</span>
                          <span aria-hidden="true" className="text-white/20">·</span>
                          <span className="text-[#e2e8f0]">{ev.stage}</span>
                          {ev.mitre_id !== 'NONE' && (
                            <>
                              <span aria-hidden="true" className="text-white/20">·</span>
                              <span className="text-[#fbbf24] font-semibold">
                                {ev.mitre_id} ({ev.mitre_tactic})
                              </span>
                            </>
                          )}
                          {ev.dest_port !== null && (
                            <>
                              <span aria-hidden="true" className="text-white/20">·</span>
                              <span className="text-[#94a3b8] tabular-nums">port {ev.dest_port}</span>
                            </>
                          )}
                          {ev.flow_id && (
                            <>
                              <span aria-hidden="true" className="text-white/20">·</span>
                              <span className="text-[#94a3b8] tabular-nums">flow {ev.flow_id}</span>
                            </>
                          )}
                        </div>
                        <div className="text-[13px] font-medium text-[#f1f5f9] leading-snug break-words flex flex-wrap items-center gap-1.5">
                          {ev.simulated && (
                            <span className="font-mono text-[10px] font-bold px-1.5 py-0.5 rounded bg-[#38bdf8]/20 text-[#7dd3fc] border border-[#38bdf8]/50 shrink-0">
                              [SIMULATED]
                            </span>
                          )}
                          {ev.matched_rule_id && (
                            <span className="font-mono text-[10px] font-bold px-1.5 py-0.5 rounded bg-[#fb923c]/20 text-[#fdba74] border border-[#fb923c]/45 shrink-0">
                              CUSTOM RULE
                            </span>
                          )}
                          <span>{ev.signature}</span>
                        </div>
                      </div>

                      <div className="flex items-center gap-3 shrink-0 self-end sm:self-center">
                        <span className={`font-mono text-xs font-semibold tabular-nums ${severityColor(ev.severity)}`}>
                          Sev {ev.severity}/10
                        </span>
                        {isExpanded ? (
                          <ChevronUp className="w-4 h-4 text-[#94a3b8]" aria-hidden="true" />
                        ) : (
                          <ChevronDown className="w-4 h-4 text-[#94a3b8]" aria-hidden="true" />
                        )}
                      </div>
                    </button>
                  </div>

                  {isExpanded && (
                    <div className="mx-3 mb-3 p-3 rounded-lg liquid-well">
                      <div className="flex items-center justify-between gap-2 mb-1.5">
                        <span className="text-[11px] text-[#94a3b8] font-mono">
                          id: {ev.id} · Raw Log Line
                        </span>
                        <button
                          type="button"
                          onClick={() => void copyText(ev.id, ev.raw)}
                          className="inline-flex items-center gap-1 text-[11px] font-medium text-[#60a5fa] hover:text-[#93c5fd] cursor-pointer"
                        >
                          {isCopied ? <Check className="w-3 h-3 text-[#34d399]" aria-hidden="true" /> : <Copy className="w-3 h-3" aria-hidden="true" />}
                          <span>{isCopied ? 'Copied' : 'Copy'}</span>
                        </button>
                      </div>
                      <pre className="font-mono text-[11px] text-[#e2e8f0] whitespace-pre-wrap break-all leading-relaxed">
                        {ev.raw}
                      </pre>
                    </div>
                  )}
                </li>
              );
            })}
          </ol>
        </div>
      )}
    </section>
  );
};
