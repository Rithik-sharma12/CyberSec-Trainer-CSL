import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Upload,
  FileText,
  Copy,
  Check,
  AlertTriangle,
  Layers,
  ShieldBan,
  FastForward,
  RotateCcw,
  Network,
  ArrowRight,
  ArrowDown,
} from 'lucide-react';
import type {
  AttackChain,
  AttackChainSummary,
  CampaignCluster,
  ChainsResponse,
  CustomRule,
  GlobalKpis,
  IngestStats,
  KillChainStage,
  NormalizedEvent,
  RiskLevel,
  SourceLog,
} from '../shared/types';
import { TopBar } from './components/TopBar';
import { IpQueueSidebar, RISK_SURFACE_STYLES, RISK_TEXT_COLORS } from './components/IpQueueSidebar';
import { StageProgressStrip } from './components/StageProgressStrip';
import { EventTimeline } from './components/EventTimeline';
import { ReportModal } from './components/ReportModal';
import { FirewallModal } from './components/FirewallModal';
import { CustomRulesModal } from './components/CustomRulesModal';
import { PasteModal } from './components/IngestModal';
import { GlassTiltCard } from './components/GlassTiltCard';
import { BrandLogo } from './components/BrandLogo';
import {
  UploadQueueModal,
  detectFileHint,
  type StagedFile,
} from './components/UploadQueueModal';

const EMPTY_KPIS: GlobalKpis = {
  total_events: 0,
  unique_ips: 0,
  critical_chains: 0,
  duplicates_skipped: 0,
  malformed_skipped: 0,
};

const MATRIX_STAGES: Array<{ id: KillChainStage; label: string }> = [
  { id: 'S1_RECON', label: 'S1' },
  { id: 'S2_WEB_EXPLOIT', label: 'S2' },
  { id: 'S3_AUTH_ATTACK', label: 'S3' },
  { id: 'S4_COMPROMISE', label: 'S4' },
];

interface ToastNotice {
  tone: 'success' | 'error';
  message: string;
}

interface SimDelta {
  addedCount: number;
  prevScore: number;
  newScore: number;
  prevStage: string;
  newStage: string;
  prevPrediction: string;
  newPrediction: string;
  addedEvents: NormalizedEvent[];
}

function formatUtcCompact(iso: string): string {
  return iso.replace('T', ' ').replace(/\.\d+Z$/, ' UTC');
}

function shortSimulateLabel(predictedNextStage: string): string {
  if (predictedNextStage.startsWith('S2_WEB_EXPLOIT')) return 'Simulate: S2_WEB_EXPLOIT';
  if (predictedNextStage.startsWith('S3_AUTH_ATTACK')) return 'Simulate: S3_AUTH_ATTACK';
  if (predictedNextStage.startsWith('S4_COMPROMISE')) return 'Simulate: S4_COMPROMISE';
  if (predictedNextStage.includes('Lateral Movement')) return 'Simulate: Lateral / C2';
  return 'Simulate Next Move (S1 Probe)';
}

export default function App() {
  const [chains, setChains] = useState<AttackChainSummary[]>([]);
  const [campaigns, setCampaigns] = useState<CampaignCluster[]>([]);
  const [kpis, setKpis] = useState<GlobalKpis>(EMPTY_KPIS);
  const [chainDetailsMap, setChainDetailsMap] = useState<Record<string, AttackChain>>({});
  const [customRules, setCustomRules] = useState<CustomRule[]>([]);

  const [focusedIp, setFocusedIp] = useState<string | null>(null);
  const [selectedIps, setSelectedIps] = useState<string[]>([]);
  const [activeCampaignId, setActiveCampaignId] = useState<string | null>(null);

  const [uploading, setUploading] = useState(false);
  const [simulatingIp, setSimulatingIp] = useState<string | null>(null);
  const [pasteOpen, setPasteOpen] = useState(false);
  const [uploadQueueOpen, setUploadQueueOpen] = useState(false);
  const [rulesOpen, setRulesOpen] = useState(false);
  const [firewallIp, setFirewallIp] = useState<string | null>(null);
  const [stagedFiles, setStagedFiles] = useState<StagedFile[]>([]);
  const [isDragging, setIsDragging] = useState(false);
  const [loadingDetail, setLoadingDetail] = useState(false);

  const [searchQuery, setSearchQuery] = useState('');
  const [riskFilters, setRiskFilters] = useState<Set<RiskLevel>>(() => new Set());
  const [sourceFilters, setSourceFilters] = useState<Set<SourceLog>>(() => new Set());
  const [stageFilters, setStageFilters] = useState<Set<KillChainStage>>(() => new Set());

  const [copiedKey, setCopiedKey] = useState<'action' | 'ips' | null>(null);
  const [reportIps, setReportIps] = useState<string[] | null>(null);
  const [toast, setToast] = useState<ToastNotice | null>(null);
  const [simDeltaByIp, setSimDeltaByIp] = useState<Record<string, SimDelta>>({});
  const [highlightedSimIds, setHighlightedSimIds] = useState<Set<string>>(() => new Set());

  const toastTimerRef = useRef<number | null>(null);
  const highlightTimerRef = useRef<number | null>(null);

  const showToast = useCallback((tone: ToastNotice['tone'], message: string) => {
    setToast({ tone, message });
    if (toastTimerRef.current !== null) window.clearTimeout(toastTimerRef.current);
    toastTimerRef.current = window.setTimeout(() => setToast(null), 5000);
  }, []);

  const loadChainsByIps = useCallback(
    async (ips: string[]) => {
      const targets = ips.filter((ip) => ip.length > 0);
      if (targets.length === 0) return;
      setLoadingDetail(true);
      try {
        const results = await Promise.all(
          targets.map(async (ip) => {
            const res = await fetch(`/api/chains/${encodeURIComponent(ip)}`);
            if (!res.ok) return null;
            return (await res.json()) as AttackChain;
          }),
        );
        setChainDetailsMap((prev) => {
          const next = { ...prev };
          for (const item of results) {
            if (item) next[item.src_ip] = item;
          }
          return next;
        });
      } catch (err) {
        showToast('error', err instanceof Error ? err.message : 'Failed to load host telemetry.');
      } finally {
        setLoadingDetail(false);
      }
    },
    [showToast],
  );

  const refreshChains = useCallback(
    async (preferIp?: string) => {
      try {
        const res = await fetch('/api/chains');
        if (!res.ok) throw new Error('Failed to fetch telemetry chains.');
        const data: ChainsResponse = await res.json();
        setChains(data.chains);
        setCampaigns(data.campaigns);
        setKpis(data.kpis);
        setChainDetailsMap({});

        const validIps = new Set(data.chains.map((c) => c.src_ip));
        setSelectedIps((prev) => prev.filter((ip) => validIps.has(ip)));
        setActiveCampaignId((prev) =>
          prev && data.campaigns.some((camp) => camp.id === prev) ? prev : null,
        );

        const nextIp =
          preferIp && validIps.has(preferIp)
            ? preferIp
            : data.chains[0]?.src_ip ?? null;

        setFocusedIp(nextIp);
        if (nextIp) {
          await loadChainsByIps([nextIp]);
        }
      } catch (err) {
        showToast('error', err instanceof Error ? err.message : 'Unable to reach telemetry backend.');
      }
    },
    [loadChainsByIps, showToast],
  );

  useEffect(() => {
    void refreshChains();
    fetch('/api/rules')
      .then((res) => (res.ok ? res.json() : null))
      .then((data) => {
        if (data && Array.isArray(data.rules)) setCustomRules(data.rules as CustomRule[]);
      })
      .catch(() => {
        // Non-blocking initial rules fetch
      });
    return () => {
      if (toastTimerRef.current !== null) window.clearTimeout(toastTimerRef.current);
      if (highlightTimerRef.current !== null) window.clearTimeout(highlightTimerRef.current);
    };
  }, [refreshChains]);

  // Keep details loaded for all multi-selected IPs
  useEffect(() => {
    const missing = selectedIps.filter((ip) => !chainDetailsMap[ip]);
    if (missing.length > 0) {
      void loadChainsByIps(missing);
    }
  }, [selectedIps, chainDetailsMap, loadChainsByIps]);

  const handleIngestComplete = useCallback(
    async (stats: IngestStats) => {
      await refreshChains(focusedIp ?? undefined);
      showToast(
        'success',
        `+${stats.events_added} events added, ${stats.duplicates_skipped} duplicates skipped, ${stats.malformed_skipped} malformed skipped`,
      );
    },
    [refreshChains, focusedIp, showToast],
  );

  const stageIncomingFiles = useCallback(
    (fileList: FileList | File[]) => {
      const incoming = Array.from(fileList);
      if (incoming.length === 0) return;

      let addedCount = 0;
      let hitLimit = false;

      setStagedFiles((prev) => {
        const seen = new Set(prev.map((item) => item.key));
        const next = [...prev];
        for (const f of incoming) {
          const key = `${f.name}-${f.size}-${f.lastModified}`;
          if (seen.has(key)) continue;
          if (next.length >= 10) {
            hitLimit = true;
            break;
          }
          seen.add(key);
          next.push({ key, file: f, hint: detectFileHint(f.name) });
          addedCount += 1;
        }
        return next;
      });

      setUploadQueueOpen(true);
      if (hitLimit) {
        showToast('error', 'Queue limit reached (max 10 files per batch). Analyze current files first.');
      } else if (addedCount > 0) {
        showToast(
          'success',
          `Staged ${addedCount} file${addedCount === 1 ? '' : 's'} — waiting for you to add more or click Analyze All.`,
        );
      }
    },
    [showToast],
  );

  const handleAnalyzeStagedFiles = useCallback(async () => {
    if (stagedFiles.length === 0) return;

    setUploading(true);
    try {
      const formData = new FormData();
      for (const item of stagedFiles) {
        formData.append('files', item.file);
      }
      const res = await fetch('/api/ingest/upload', {
        method: 'POST',
        body: formData,
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error ?? 'File upload failed.');
      setStagedFiles([]);
      setUploadQueueOpen(false);
      await handleIngestComplete(data as IngestStats);
    } catch (err) {
      showToast('error', err instanceof Error ? err.message : 'Failed to parse staged log file(s).');
    } finally {
      setUploading(false);
    }
  }, [stagedFiles, handleIngestComplete, showToast]);

  const handleReset = async () => {
    try {
      const res = await fetch('/api/reset', { method: 'POST' });
      if (!res.ok) throw new Error('Failed to clear session.');
      setChains([]);
      setCampaigns([]);
      setKpis(EMPTY_KPIS);
      setChainDetailsMap({});
      setFocusedIp(null);
      setSelectedIps([]);
      setActiveCampaignId(null);
      setSearchQuery('');
      setRiskFilters(new Set());
      setSourceFilters(new Set());
      setStageFilters(new Set());
      setFirewallIp(null);
      setSimDeltaByIp({});
      setHighlightedSimIds(new Set());
      showToast('success', 'Session cleared. Ready for fresh log uploads or pasted lines.');
    } catch (err) {
      showToast('error', err instanceof Error ? err.message : 'Unable to clear session.');
    }
  };

  const handleSimulateNextMove = async (ip: string) => {
    setSimulatingIp(ip);
    try {
      const res = await fetch(`/api/chains/${encodeURIComponent(ip)}/simulate`, {
        method: 'POST',
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error ?? 'Simulation failed.');

      const updatedChain = data.chain as AttackChain;
      const addedEvents = (data.added_events ?? []) as NormalizedEvent[];

      // Update UI immediately without clearing or flickering chainDetailsMap
      setChainDetailsMap((prev) => ({ ...prev, [ip]: updatedChain }));
      if (Array.isArray(data.chains)) setChains(data.chains as AttackChainSummary[]);
      if (data.kpis) setKpis(data.kpis as GlobalKpis);

      setSimDeltaByIp((prev) => ({
        ...prev,
        [ip]: {
          addedCount: data.added_count as number,
          prevScore: data.previous_risk_score as number,
          newScore: data.new_risk_score as number,
          prevStage: data.previous_stage as string,
          newStage: data.new_stage as string,
          prevPrediction: data.previous_prediction as string,
          newPrediction: data.new_prediction as string,
          addedEvents,
        },
      }));

      // Temporarily glow the newly injected simulated events in the timeline
      setHighlightedSimIds(new Set(addedEvents.map((ev) => ev.id)));
      if (highlightTimerRef.current !== null) window.clearTimeout(highlightTimerRef.current);
      highlightTimerRef.current = window.setTimeout(() => setHighlightedSimIds(new Set()), 6500);

      // Clear source/stage filters so the simulated events are guaranteed visible
      setSourceFilters(new Set());
      setStageFilters(new Set());

      showToast(
        'success',
        `Simulated +${data.added_count} events for ${ip}: Risk ${data.previous_risk_score} → ${data.new_risk_score}. Scroll down or click "Jump to Simulated Events".`,
      );
    } catch (err) {
      showToast('error', err instanceof Error ? err.message : 'Unable to simulate next move.');
    } finally {
      setSimulatingIp(null);
    }
  };

  const handleRemoveSimulated = async (ip: string) => {
    setSimulatingIp(ip);
    try {
      const res = await fetch(`/api/chains/${encodeURIComponent(ip)}/simulate`, {
        method: 'DELETE',
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error ?? 'Failed to remove simulated events.');

      if (data.chain) {
        setChainDetailsMap((prev) => ({ ...prev, [ip]: data.chain as AttackChain }));
      }
      if (Array.isArray(data.chains)) setChains(data.chains as AttackChainSummary[]);
      if (data.kpis) setKpis(data.kpis as GlobalKpis);

      setSimDeltaByIp((prev) => {
        const next = { ...prev };
        delete next[ip];
        return next;
      });
      setHighlightedSimIds(new Set());

      showToast(
        'success',
        `Removed ${data.removed_count} simulated event${data.removed_count === 1 ? '' : 's'} for ${ip} — reverted to raw telemetry.`,
      );
    } catch (err) {
      showToast('error', err instanceof Error ? err.message : 'Unable to revert simulated events.');
    } finally {
      setSimulatingIp(null);
    }
  };

  const scrollToTimeline = () => {
    const el = document.getElementById('event-timeline-section');
    if (el) el.scrollIntoView({ behavior: 'smooth', block: 'start' });
  };

  const handleRulesChanged = async (nextRules: CustomRule[], notice: string) => {
    setCustomRules(nextRules);
    await refreshChains(focusedIp ?? undefined);
    showToast('success', notice);
  };

  const filteredChains = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return chains.filter((item) => {
      if (riskFilters.size > 0 && !riskFilters.has(item.risk_level)) return false;
      if (q) {
        const hay = `${item.src_ip} ${item.mitre_techniques.join(' ')}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [chains, riskFilters, searchQuery]);

  const handleToggleIp = (ip: string) => {
    setActiveCampaignId(null);
    setSelectedIps((prev) => {
      const exists = prev.includes(ip);
      const next = exists ? prev.filter((item) => item !== ip) : [...prev, ip];
      if (!exists && next.length === 1) {
        setFocusedIp(ip);
        if (!chainDetailsMap[ip]) void loadChainsByIps([ip]);
      }
      return next;
    });
  };

  const handleFocusIp = (ip: string) => {
    setFocusedIp(ip);
    setSelectedIps([]);
    setActiveCampaignId(null);
    setSourceFilters(new Set());
    setStageFilters(new Set());
    setCopiedKey(null);
    if (!chainDetailsMap[ip]) void loadChainsByIps([ip]);
  };

  const handleSelectCampaign = (campaign: CampaignCluster) => {
    setActiveCampaignId(campaign.id);
    setSelectedIps(campaign.ips);
    setFocusedIp(campaign.ips[0] ?? null);
    setSourceFilters(new Set());
    setStageFilters(new Set());
  };

  const toggleSetValue = <T,>(setter: React.Dispatch<React.SetStateAction<Set<T>>>, value: T) => {
    setter((prev) => {
      const next = new Set(prev);
      if (next.has(value)) next.delete(value);
      else next.add(value);
      return next;
    });
  };

  const copyText = async (key: 'action' | 'ips', text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedKey(key);
      window.setTimeout(() => setCopiedKey((curr) => (curr === key ? null : curr)), 1600);
    } catch {
      showToast('error', 'Clipboard access is unavailable in this browser context.');
    }
  };

  const activeCampaign = campaigns.find((c) => c.id === activeCampaignId) ?? null;
  const isMultiMode = selectedIps.length > 1;
  const singleTargetIp = selectedIps.length === 1 ? selectedIps[0] : focusedIp;
  const activeChain = singleTargetIp ? chainDetailsMap[singleTargetIp] ?? null : null;
  const enabledRulesCount = customRules.filter((r) => r.enabled).length;

  const selectedChainDetails = useMemo(
    () =>
      selectedIps
        .map((ip) => chainDetailsMap[ip])
        .filter((c): c is AttackChain => Boolean(c))
        .sort((a, b) => b.risk_score - a.risk_score),
    [selectedIps, chainDetailsMap],
  );

  const mergedMultiEvents = useMemo(
    () =>
      selectedChainDetails
        .flatMap((c) => c.events)
        .sort((a, b) => a.timestamp.localeCompare(b.timestamp)),
    [selectedChainDetails],
  );

  const combinedMitre = useMemo(
    () => Array.from(new Set(selectedChainDetails.flatMap((c) => c.mitre_techniques))).sort(),
    [selectedChainDetails],
  );

  return (
    <div
      className="h-screen flex flex-col text-[#f1f5f9] overflow-hidden"
      onDragOver={(e) => {
        if (!pasteOpen && !uploadQueueOpen && !rulesOpen) {
          e.preventDefault();
          setIsDragging(true);
        }
      }}
      onDragLeave={(e) => {
        if (e.currentTarget === e.target) setIsDragging(false);
      }}
      onDrop={(e) => {
        if (!pasteOpen && !uploadQueueOpen && !rulesOpen) {
          e.preventDefault();
          setIsDragging(false);
          if (e.dataTransfer.files.length > 0) stageIncomingFiles(e.dataTransfer.files);
        }
      }}
    >
      <TopBar
        kpis={kpis}
        uploading={uploading}
        stagedCount={stagedFiles.length}
        customRuleCount={enabledRulesCount}
        onTriggerUpload={() => setUploadQueueOpen(true)}
        onOpenPaste={() => setPasteOpen(true)}
        onOpenRules={() => setRulesOpen(true)}
        onReset={() => void handleReset()}
      />

      {/* Persistent Staged Queue Banner when modal is minimized */}
      {stagedFiles.length > 0 && !uploadQueueOpen && (
        <div className="flex flex-wrap items-center justify-between gap-3 px-5 py-2.5 liquid-glass-warm border-b border-[#fb923c]/35 text-xs shrink-0">
          <span className="text-[#fed7aa]">
            <strong>{stagedFiles.length} file{stagedFiles.length === 1 ? '' : 's'} waiting in queue:</strong>{' '}
            <span className="font-mono">{stagedFiles.map((s) => s.file.name).join(', ')}</span>
          </span>
          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={() => setUploadQueueOpen(true)}
              className="liquid-btn-glass px-3 py-1.5 text-xs font-medium rounded-lg text-[#f1f5f9] cursor-pointer"
            >
              Manage / Add More
            </button>
            <button
              type="button"
              disabled={uploading}
              onClick={() => void handleAnalyzeStagedFiles()}
              className="liquid-btn-primary px-3 py-1.5 text-xs font-semibold rounded-lg cursor-pointer disabled:opacity-50"
            >
              {uploading ? 'Analyzing…' : `Analyze All (${stagedFiles.length})`}
            </button>
          </div>
        </div>
      )}

      {/* Compact KPI row for narrow viewports */}
      <div className="lg:hidden grid grid-cols-4 gap-2 px-5 py-2.5 liquid-glass-chrome border-b border-white/10 text-xs shrink-0">
        <div>
          <span className="text-[#94a3b8]">Events </span>
          <span className="font-mono font-semibold tabular-nums">{kpis.total_events}</span>
        </div>
        <div>
          <span className="text-[#94a3b8]">IPs </span>
          <span className="font-mono font-semibold tabular-nums">{kpis.unique_ips}</span>
        </div>
        <div>
          <span className="text-[#94a3b8]">Crit </span>
          <span className={`font-mono font-semibold tabular-nums ${kpis.critical_chains > 0 ? 'text-[#fb7185]' : ''}`}>
            {kpis.critical_chains}
          </span>
        </div>
        <div>
          <span className="text-[#94a3b8]">Dup </span>
          <span className={`font-mono font-semibold tabular-nums ${kpis.duplicates_skipped > 0 ? 'text-[#fbbf24]' : ''}`}>
            {kpis.duplicates_skipped}
          </span>
        </div>
      </div>

      {toast && (
        <div
          role="status"
          className={`flex items-center justify-between gap-3 px-5 py-2 border-b text-xs font-mono shrink-0 backdrop-blur-xl ${
            toast.tone === 'error'
              ? 'bg-[#f43f5e]/16 border-[#f43f5e]/45 text-[#fda4af]'
              : 'bg-[#3b82f6]/16 border-[#60a5fa]/40 text-[#bfdbfe]'
          }`}
        >
          <div className="flex items-center gap-2 min-w-0">
            {toast.tone === 'error' && <AlertTriangle className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />}
            <span className="truncate">{toast.message}</span>
          </div>
          <button
            type="button"
            onClick={() => setToast(null)}
            className="text-current opacity-85 hover:opacity-100 cursor-pointer shrink-0 font-sans font-medium"
          >
            Dismiss
          </button>
        </div>
      )}

      {/* Floating 3D Liquid Glass Workspace */}
      <div className="flex-1 flex flex-col lg:flex-row gap-4 p-4 min-h-0 overflow-hidden">
        <IpQueueSidebar
          chains={filteredChains}
          campaigns={campaigns}
          selectedIps={selectedIps}
          focusedIp={singleTargetIp}
          activeCampaignId={activeCampaignId}
          searchQuery={searchQuery}
          riskFilters={riskFilters}
          onToggleIp={handleToggleIp}
          onFocusIp={handleFocusIp}
          onSelectCampaign={handleSelectCampaign}
          onSelectAllVisible={() => {
            setActiveCampaignId(null);
            setSelectedIps(filteredChains.map((c) => c.src_ip));
          }}
          onClearSelection={() => {
            setActiveCampaignId(null);
            setSelectedIps([]);
          }}
          onSearchChange={setSearchQuery}
          onToggleRiskFilter={(level) => toggleSetValue(setRiskFilters, level)}
          onClearRiskFilters={() => setRiskFilters(new Set())}
        />

        <main className="flex-1 overflow-y-auto min-h-0 pr-1 space-y-4">
          {chains.length === 0 ? (
            <div className="h-full min-h-[420px] flex items-center justify-center p-2">
              <GlassTiltCard className="w-full max-w-2xl" maxTilt={1.8}>
                <div
                  onClick={() => setUploadQueueOpen(true)}
                  role="button"
                  tabIndex={0}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter' || e.key === ' ') {
                      e.preventDefault();
                      setUploadQueueOpen(true);
                    }
                  }}
                  className={`rounded-3xl p-10 sm:p-14 text-center transition-all cursor-pointer liquid-glass ${
                    isDragging ? '!border-[#38bdf8] shadow-[0_0_44px_-8px_rgba(59,130,246,0.6)]' : 'hover:!border-[#60a5fa]/55'
                  }`}
                >
                  <div className="flex flex-col items-center mb-5">
                    <BrandLogo
                      size={60}
                      className="drop-shadow-[0_12px_28px_rgba(59,130,246,0.4)] mb-3.5"
                    />
                    <div className="chaptr-wordmark text-xl font-bold tracking-[0.22em]">
                      C.H.A.P.T.R
                    </div>
                    <p className="mt-1 text-[11px] text-[#94a3b8] tracking-[0.03em]">
                      Chain Heuristics, Attack Prediction &amp; Telemetry Reconstruction
                    </p>
                  </div>

                  <h2 className="text-lg font-semibold text-[#f1f5f9] tracking-tight">
                    Drop Log Files Here to Begin Analysis
                  </h2>
                  <p className="mt-2.5 text-xs text-[#94a3b8] max-w-md mx-auto leading-relaxed">
                    Add <span className="font-mono text-[#f1f5f9]">access.log</span>,{' '}
                    <span className="font-mono text-[#f1f5f9]">auth.log</span>, and{' '}
                    <span className="font-mono text-[#f1f5f9]">eve.json</span> one by one or together. Files wait in a queue until you click{' '}
                    <span className="text-[#7dd3fc] font-semibold">Analyze All</span>.
                  </p>

                  <div
                    className="mt-7 flex flex-wrap items-center justify-center gap-3"
                    onClick={(e) => e.stopPropagation()}
                  >
                    <button
                      type="button"
                      onClick={() => setUploadQueueOpen(true)}
                      disabled={uploading}
                      className="liquid-btn-primary inline-flex items-center gap-2 px-5 py-2.5 text-xs font-semibold rounded-xl cursor-pointer"
                    >
                      <Upload className="w-3.5 h-3.5" aria-hidden="true" />
                      <span>
                        {stagedFiles.length > 0 ? `Open Queue (${stagedFiles.length} Staged)` : 'Stage Log Files'}
                      </span>
                    </button>

                    <button
                      type="button"
                      onClick={() => setPasteOpen(true)}
                      className="liquid-btn-glass inline-flex items-center gap-2 px-5 py-2.5 text-xs font-semibold rounded-xl text-[#f1f5f9] hover:text-[#fdba74] cursor-pointer"
                    >
                      <FileText className="w-3.5 h-3.5" aria-hidden="true" />
                      <span>Paste Raw Logs</span>
                    </button>
                  </div>
                </div>
              </GlassTiltCard>
            </div>
          ) : isMultiMode ? (
            <>
              <div className="liquid-glass rounded-2xl p-5 flex flex-wrap items-center justify-between gap-4">
                <div className="space-y-1.5">
                  <div className="flex flex-wrap items-center gap-2.5">
                    {activeCampaign ? (
                      <Network className="w-5 h-5 text-[#fb923c]" aria-hidden="true" />
                    ) : (
                      <Layers className="w-5 h-5 text-[#60a5fa]" aria-hidden="true" />
                    )}
                    <h2 className="text-xl font-bold tracking-tight text-[#f1f5f9]">
                      {activeCampaign
                        ? `Campaign Cluster: ${activeCampaign.label}`
                        : `Multi-Host Comparison (${selectedIps.length} Selected)`}
                    </h2>
                  </div>
                  <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-[#94a3b8]">
                    {activeCampaign && (
                      <>
                        <span>
                          Shared Indicator:{' '}
                          <span className="font-mono font-semibold text-[#fdba74]">
                            {activeCampaign.indicator_value}
                          </span>
                        </span>
                        <span aria-hidden="true" className="text-white/20">·</span>
                      </>
                    )}
                    <span>
                      Merged Events:{' '}
                      <span className="font-mono font-semibold text-[#f1f5f9] tabular-nums">
                        {mergedMultiEvents.length}
                      </span>
                    </span>
                    <span aria-hidden="true" className="text-white/20">·</span>
                    <span>
                      Combined MITRE:{' '}
                      <span className="font-mono text-[#fbbf24]">
                        {combinedMitre.length > 0 ? combinedMitre.join(', ') : 'None'}
                      </span>
                    </span>
                  </div>
                </div>

                <div className="flex flex-wrap items-center gap-2 shrink-0">
                  <button
                    type="button"
                    onClick={() => void copyText('ips', selectedIps.join('\n'))}
                    className="liquid-btn-glass inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold rounded-lg text-[#f1f5f9] hover:text-[#7dd3fc] cursor-pointer"
                  >
                    {copiedKey === 'ips' ? <Check className="w-3.5 h-3.5 text-[#34d399]" aria-hidden="true" /> : <Copy className="w-3.5 h-3.5" aria-hidden="true" />}
                    <span>{copiedKey === 'ips' ? 'Copied IPs' : 'Copy Selected IPs'}</span>
                  </button>

                  <button
                    type="button"
                    onClick={() => setReportIps(selectedIps)}
                    className="liquid-btn-amber inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold rounded-lg cursor-pointer"
                  >
                    <FileText className="w-3.5 h-3.5" aria-hidden="true" />
                    <span>Export Combined Report</span>
                  </button>
                </div>
              </div>

              <section className="liquid-glass rounded-2xl overflow-hidden">
                <div className="px-5 py-3.5 border-b border-white/10 flex items-center justify-between">
                  <h3 className="text-sm font-semibold text-[#f1f5f9]">Cross-Host Kill Chain Matrix</h3>
                  <span className="text-xs text-[#94a3b8]">Click any host to open its full narrative</span>
                </div>
                <div className="overflow-x-auto">
                  <table className="w-full text-left border-collapse">
                    <thead>
                      <tr className="border-b border-white/10 text-[11px] font-medium text-[#94a3b8] bg-black/25">
                        <th className="py-2.5 px-4">Source IP</th>
                        <th className="py-2.5 px-3">Risk</th>
                        {MATRIX_STAGES.map((st) => (
                          <th key={st.id} className="py-2.5 px-2 text-center font-mono">{st.label}</th>
                        ))}
                        <th className="py-2.5 px-3">MITRE</th>
                        <th className="py-2.5 px-3">Predicted Next</th>
                        <th className="py-2.5 px-4 text-right">Events</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-white/[0.07] text-xs">
                      {selectedChainDetails.map((chain) => {
                        const stageSet = new Set(chain.stages_observed);
                        return (
                          <tr
                            key={chain.src_ip}
                            onClick={() => handleFocusIp(chain.src_ip)}
                            className="hover:bg-white/[0.05] cursor-pointer transition-colors"
                          >
                            <td className="py-3 px-4 font-mono font-semibold text-[#7dd3fc] whitespace-nowrap">
                              {chain.src_ip}
                            </td>
                            <td className="py-3 px-3 whitespace-nowrap">
                              <span className={`font-semibold ${RISK_TEXT_COLORS[chain.risk_level]}`}>
                                {chain.risk_level}
                              </span>
                              <span className="font-mono text-[#94a3b8] tabular-nums ml-1.5">{chain.risk_score}</span>
                            </td>
                            {MATRIX_STAGES.map((st) => (
                              <td key={st.id} className="py-3 px-2 text-center font-mono">
                                {stageSet.has(st.id) ? (
                                  <span className="inline-block px-1.5 py-0.5 text-[10px] font-bold rounded bg-[#fb923c]/20 text-[#fed7aa] border border-[#fb923c]/45">
                                    ✓
                                  </span>
                                ) : (
                                  <span className="text-[#475569]">—</span>
                                )}
                              </td>
                            ))}
                            <td className="py-3 px-3 font-mono text-[#fbbf24] whitespace-nowrap">
                              {chain.mitre_techniques.join(', ') || 'None'}
                            </td>
                            <td className="py-3 px-3 text-[#e2e8f0] max-w-[200px] truncate">
                              {chain.prediction.next_stage}
                            </td>
                            <td className="py-3 px-4 font-mono text-right tabular-nums text-[#f1f5f9]">
                              {chain.event_count}
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              </section>

              <EventTimeline
                title="Merged Multi-Host Timeline"
                events={mergedMultiEvents}
                sourceFilters={sourceFilters}
                stageFilters={stageFilters}
                showIp
                onToggleSourceFilter={(src) => toggleSetValue(setSourceFilters, src)}
                onClearSourceFilters={() => setSourceFilters(new Set())}
              />
            </>
          ) : loadingDetail && !activeChain ? (
            <div className="space-y-4" aria-busy="true">
              <div className="h-24 rounded-2xl liquid-glass animate-pulse" />
              <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
                <div className="h-48 rounded-2xl liquid-glass animate-pulse" />
                <div className="h-48 rounded-2xl liquid-glass animate-pulse" />
              </div>
            </div>
          ) : activeChain ? (
            <>
              {/* Single Host Header Glass Panel */}
              <div className="liquid-glass rounded-2xl p-5 flex flex-wrap items-start justify-between gap-4">
                <div className="space-y-2 min-w-0">
                  <div className="flex flex-wrap items-center gap-3">
                    <h2 className="font-mono text-2xl sm:text-[28px] font-bold tracking-tight text-[#f1f5f9] tabular-nums">
                      {activeChain.src_ip}
                    </h2>
                    <span
                      className={`inline-flex items-center px-2.5 py-1 text-[11px] font-semibold rounded-lg border ${RISK_SURFACE_STYLES[activeChain.risk_level]}`}
                    >
                      {activeChain.risk_level} · {activeChain.risk_score}/100
                    </span>
                    {activeChain.simulated_count > 0 && (
                      <span className="inline-flex items-center px-2 py-1 text-[11px] font-mono font-semibold rounded-lg border bg-[#38bdf8]/16 border-[#38bdf8]/45 text-[#7dd3fc]">
                        +{activeChain.simulated_count} SIMULATED
                      </span>
                    )}
                  </div>

                  <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-[#94a3b8]">
                    <span>
                      Window:{' '}
                      <span className="font-mono text-[#f1f5f9] tabular-nums">{formatUtcCompact(activeChain.first_seen)}</span> →{' '}
                      <span className="font-mono text-[#f1f5f9] tabular-nums">{formatUtcCompact(activeChain.last_seen)}</span>
                    </span>
                    <span aria-hidden="true" className="text-white/20">·</span>
                    <span>
                      Events: <span className="font-mono text-[#f1f5f9] tabular-nums">{activeChain.event_count}</span>
                    </span>
                    <span aria-hidden="true" className="text-white/20">·</span>
                    <span>
                      Sources: <span className="font-mono text-[#f1f5f9]">{activeChain.sources_seen.join(', ')}</span>
                    </span>
                    {activeChain.mitre_techniques.length > 0 && (
                      <>
                        <span aria-hidden="true" className="text-white/20">·</span>
                        <span>
                          MITRE: <span className="font-mono text-[#fbbf24]">{activeChain.mitre_techniques.join(', ')}</span>
                        </span>
                      </>
                    )}
                  </div>
                </div>

                <div className="flex flex-wrap items-center gap-2 shrink-0">
                  <button
                    type="button"
                    onClick={() => setFirewallIp(activeChain.src_ip)}
                    className="liquid-btn-glass inline-flex items-center gap-2 px-3.5 py-2 text-xs font-semibold rounded-xl text-[#fda4af] hover:border-[#f43f5e]/55 cursor-pointer whitespace-nowrap focus-visible:outline-2 focus-visible:outline-[#f43f5e]"
                  >
                    <ShieldBan className="w-3.5 h-3.5" aria-hidden="true" />
                    <span>Generate Block Rules</span>
                  </button>

                  <button
                    type="button"
                    onClick={() => setReportIps([activeChain.src_ip])}
                    className="liquid-btn-amber inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold rounded-xl cursor-pointer whitespace-nowrap focus-visible:outline-2 focus-visible:outline-[#fb923c]"
                  >
                    <FileText className="w-3.5 h-3.5" aria-hidden="true" />
                    <span>Export Printable Report</span>
                  </button>
                </div>
              </div>

              {/* Multi-Select Kill Chain Progression Strip */}
              <StageProgressStrip
                stagesObserved={activeChain.stages_observed}
                predictedNextStage={activeChain.prediction.next_stage}
                activeStageFilters={stageFilters}
                onToggleStage={(stage) => toggleSetValue(setStageFilters, stage)}
                onClearStages={() => setStageFilters(new Set())}
              />

              {/* 3D Tilt Liquid Glass Narrative + Predictor Cards */}
              <div className="grid grid-cols-1 xl:grid-cols-2 gap-4 items-stretch">
                <GlassTiltCard className="flex flex-col">
                  <section className="flex-1 flex flex-col liquid-glass-warm rounded-2xl overflow-hidden">
                    <div className="h-[2px] bg-gradient-to-r from-[#f43f5e]/85 via-[#fb923c]/90 to-[#fbbf24]/70" aria-hidden="true" />
                    <div className="p-5 flex-1 flex flex-col justify-between gap-4">
                      <div className="space-y-2.5">
                        <h3 className="text-sm font-semibold text-[#f1f5f9]">Story Narrative</h3>
                        <p className="text-[14px] leading-[1.7] text-[#e2e8f0]">{activeChain.narrative}</p>
                      </div>
                      <div className="pt-3 border-t border-white/10 text-xs text-[#94a3b8]">
                        Observed sequence:{' '}
                        <span className="font-mono text-[#fdba74]">{activeChain.stages_observed.join(' → ')}</span>
                      </div>
                    </div>
                  </section>
                </GlassTiltCard>

                <GlassTiltCard className="flex flex-col">
                  <section className="flex-1 flex flex-col liquid-glass-azure rounded-2xl overflow-hidden">
                    <div className="h-[2px] bg-gradient-to-r from-[#2563eb] via-[#3b82f6] to-[#38bdf8]" aria-hidden="true" />
                    <div className="p-5 flex-1 flex flex-col justify-between gap-4">
                      <div className="space-y-3">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <h3 className="text-sm font-semibold text-[#f1f5f9]">Next-Move Predictor</h3>
                          <span className="font-mono text-xs text-[#94a3b8]">
                            Window: <span className="text-[#f1f5f9]">{activeChain.prediction.time_window}</span>
                          </span>
                        </div>

                        <div>
                          <div className="text-lg font-semibold text-[#7dd3fc] tracking-tight leading-snug">
                            {activeChain.prediction.next_stage}
                          </div>
                          <p className="mt-1.5 text-[13px] leading-relaxed text-[#a8b8d0]">
                            {activeChain.prediction.rationale}
                          </p>
                        </div>

                        <div className="space-y-1.5 pt-1">
                          <div className="flex items-center justify-between text-xs">
                            <span className="text-[#94a3b8]">Transition Confidence</span>
                            <span className="font-mono font-semibold tabular-nums text-[#7dd3fc]">
                              {activeChain.prediction.confidence}%
                            </span>
                          </div>
                          <div className="h-2.5 w-full rounded-full liquid-well overflow-hidden p-[2px]">
                            <div
                              className="h-full rounded-full bg-gradient-to-r from-[#2563eb] via-[#3b82f6] to-[#38bdf8] origin-left transition-transform duration-500 ease-out"
                              style={{
                                transform: `scaleX(${Math.max(0, Math.min(100, activeChain.prediction.confidence)) / 100})`,
                              }}
                            />
                          </div>
                        </div>

                        {/* What-If Replay Mode Controls */}
                        <div className="flex flex-wrap items-center gap-2 pt-1">
                          <button
                            type="button"
                            disabled={simulatingIp === activeChain.src_ip}
                            onClick={() => void handleSimulateNextMove(activeChain.src_ip)}
                            className="liquid-btn-primary inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold rounded-lg cursor-pointer disabled:opacity-50"
                          >
                            <FastForward className="w-3.5 h-3.5" aria-hidden="true" />
                            <span>
                              {simulatingIp === activeChain.src_ip
                                ? 'Simulating…'
                                : shortSimulateLabel(activeChain.prediction.next_stage)}
                            </span>
                          </button>

                          {activeChain.simulated_count > 0 && (
                            <button
                              type="button"
                              disabled={simulatingIp === activeChain.src_ip}
                              onClick={() => void handleRemoveSimulated(activeChain.src_ip)}
                              className="liquid-btn-glass inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium rounded-lg text-[#e2e8f0] hover:text-[#fb7185] hover:border-[#f43f5e]/45 cursor-pointer disabled:opacity-50"
                            >
                              <RotateCcw className="w-3.5 h-3.5" aria-hidden="true" />
                              <span>Remove Simulated ({activeChain.simulated_count})</span>
                            </button>
                          )}
                        </div>

                        {/* Live Simulation Before -> After Diff Callout */}
                        {simDeltaByIp[activeChain.src_ip] && activeChain.simulated_count > 0 && (
                          <div className="rounded-xl border border-[#38bdf8]/45 bg-[#38bdf8]/[0.09] p-3 space-y-2 text-xs">
                            <div className="flex flex-wrap items-center justify-between gap-2">
                              <span className="font-mono font-semibold text-[#7dd3fc]">
                                Last Simulation (+{simDeltaByIp[activeChain.src_ip].addedCount} events injected)
                              </span>
                              <button
                                type="button"
                                onClick={scrollToTimeline}
                                className="inline-flex items-center gap-1 text-[11px] font-semibold text-[#bae6fd] hover:underline cursor-pointer"
                              >
                                <ArrowDown className="w-3 h-3" aria-hidden="true" />
                                <span>Jump to Simulated Events</span>
                              </button>
                            </div>
                            <div className="flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-[11px] text-[#e2e8f0]">
                              <span>
                                Risk:{' '}
                                <span className="text-[#94a3b8]">{simDeltaByIp[activeChain.src_ip].prevScore}</span>
                                {' → '}
                                <span className="text-[#fb7185] font-bold">
                                  {simDeltaByIp[activeChain.src_ip].newScore}
                                </span>
                                {simDeltaByIp[activeChain.src_ip].newScore > simDeltaByIp[activeChain.src_ip].prevScore && (
                                  <span className="text-[#fda4af] ml-1">
                                    (+{simDeltaByIp[activeChain.src_ip].newScore - simDeltaByIp[activeChain.src_ip].prevScore})
                                  </span>
                                )}
                              </span>
                              <span className="text-white/25">·</span>
                              <span>
                                Stage:{' '}
                                <span className="text-[#94a3b8]">{simDeltaByIp[activeChain.src_ip].prevStage}</span>
                                {' → '}
                                <span className="text-[#fdba74] font-semibold">
                                  {simDeltaByIp[activeChain.src_ip].newStage}
                                </span>
                              </span>
                            </div>
                            <ul className="space-y-0.5 text-[11px] text-[#cbd5e1] font-mono">
                              {simDeltaByIp[activeChain.src_ip].addedEvents.map((ev) => (
                                <li key={ev.id} className="truncate">
                                  • [SIM] {ev.signature}
                                </li>
                              ))}
                            </ul>
                          </div>
                        )}
                      </div>

                      <div className="pt-3 border-t border-white/10 space-y-2">
                        <div className="flex items-center justify-between gap-2">
                          <span className="text-xs font-medium text-[#94a3b8]">Recommended Defensive Action</span>
                          <button
                            type="button"
                            onClick={() => void copyText('action', activeChain.prediction.recommended_action)}
                            className="inline-flex items-center gap-1.5 text-xs font-medium text-[#60a5fa] hover:text-[#93c5fd] cursor-pointer"
                          >
                            {copiedKey === 'action' ? <Check className="w-3.5 h-3.5 text-[#34d399]" aria-hidden="true" /> : <Copy className="w-3.5 h-3.5" aria-hidden="true" />}
                            <span>{copiedKey === 'action' ? 'Copied' : 'Copy'}</span>
                          </button>
                        </div>
                        <p className="font-mono text-xs leading-relaxed text-[#f1f5f9] liquid-well rounded-xl p-3">
                          {activeChain.prediction.recommended_action}
                        </p>
                      </div>
                    </div>
                  </section>
                </GlassTiltCard>
              </div>

              {/* Multi-Step Predicted Next Chain of Events */}
              {activeChain.prediction.predicted_chain && activeChain.prediction.predicted_chain.length > 0 && (
                <section className="liquid-glass rounded-2xl p-4 sm:p-5 space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <h3 className="text-xs sm:text-sm font-semibold text-[#f1f5f9]">
                      Predicted Next Chain of Events (Multi-Step Forecast)
                    </h3>
                    <span className="text-xs text-[#94a3b8]">
                      Projected from current highest stage ({activeChain.stages_observed[activeChain.stages_observed.length - 1]})
                    </span>
                  </div>

                  <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-3 items-stretch">
                    {activeChain.prediction.predicted_chain.map((step, idx) => (
                      <div
                        key={`${step.step}-${step.stage_code}-${idx}`}
                        className="relative rounded-xl border border-[#38bdf8]/28 bg-[#0c1322]/75 p-3.5 flex flex-col justify-between gap-2.5"
                      >
                        <div className="space-y-1.5">
                          <div className="flex items-center justify-between gap-2 text-[11px] font-mono">
                            <span className="px-1.5 py-0.5 rounded bg-[#3b82f6]/20 border border-[#60a5fa]/45 text-[#93c5fd] font-bold">
                              Step +{step.step}
                            </span>
                            <span className="text-[#fbbf24] font-semibold">{step.mitre_id}</span>
                          </div>
                          <div className="text-xs font-semibold text-[#f1f5f9] leading-snug">
                            {step.stage}
                          </div>
                          <p className="text-[11px] leading-relaxed text-[#94a3b8]">
                            {step.summary}
                          </p>
                        </div>

                        <div className="pt-2 border-t border-white/[0.08] flex items-center justify-between text-[11px] font-mono">
                          <span className="text-[#7dd3fc] font-semibold">{step.confidence}% likely</span>
                          <span className="text-[#94a3b8] inline-flex items-center gap-1">
                            {step.eta}
                            {idx < activeChain.prediction.predicted_chain.length - 1 && (
                              <ArrowRight className="w-3 h-3 text-[#38bdf8] hidden xl:inline" aria-hidden="true" />
                            )}
                          </span>
                        </div>
                      </div>
                    ))}
                  </div>
                </section>
              )}

              <EventTimeline
                id="event-timeline-section"
                events={activeChain.events}
                sourceFilters={sourceFilters}
                stageFilters={stageFilters}
                highlightIds={highlightedSimIds}
                onToggleSourceFilter={(src) => toggleSetValue(setSourceFilters, src)}
                onClearSourceFilters={() => setSourceFilters(new Set())}
              />
            </>
          ) : null}
        </main>
      </div>

      {/* Fullscreen drag overlay */}
      {isDragging && !pasteOpen && !uploadQueueOpen && !rulesOpen && chains.length > 0 && (
        <div className="fixed inset-0 z-40 flex items-center justify-center bg-[#06070c]/78 backdrop-blur-md border-2 border-dashed border-[#38bdf8] pointer-events-none">
          <div className="liquid-glass rounded-2xl px-8 py-6 text-center space-y-1">
            <div className="text-base font-semibold text-[#7dd3fc]">Drop Files to Add to Upload Queue</div>
            <div className="text-xs text-[#e2e8f0]">Nothing runs until you click Analyze All</div>
          </div>
        </div>
      )}

      <UploadQueueModal
        open={uploadQueueOpen}
        stagedFiles={stagedFiles}
        uploading={uploading}
        onAddFiles={stageIncomingFiles}
        onRemoveFile={(key) => setStagedFiles((prev) => prev.filter((item) => item.key !== key))}
        onClearQueue={() => setStagedFiles([])}
        onAnalyzeAll={() => void handleAnalyzeStagedFiles()}
        onClose={() => setUploadQueueOpen(false)}
      />

      <PasteModal
        open={pasteOpen}
        onClose={() => setPasteOpen(false)}
        onIngested={(stats) => void handleIngestComplete(stats)}
      />

      <CustomRulesModal
        open={rulesOpen}
        rules={customRules}
        onClose={() => setRulesOpen(false)}
        onRulesChanged={(nextRules, notice) => void handleRulesChanged(nextRules, notice)}
      />

      <FirewallModal ip={firewallIp} onClose={() => setFirewallIp(null)} />

      <ReportModal ips={reportIps} onClose={() => setReportIps(null)} />
    </div>
  );
}
