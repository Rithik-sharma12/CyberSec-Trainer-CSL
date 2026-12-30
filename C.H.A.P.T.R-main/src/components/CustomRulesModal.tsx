import React, { useEffect, useState } from 'react';
import {
  X,
  SlidersHorizontal,
  Plus,
  Trash2,
  AlertTriangle,
  Wand2,
  Check,
  Copy,
  ShieldBan,
} from 'lucide-react';
import type { AttackStage, CustomRule } from '../../shared/types';
import {
  parseNaturalLanguageRule,
  type GeneratedFirewallPolicy,
} from '../utils/nlRuleParser';

interface CustomRulesModalProps {
  open: boolean;
  rules: CustomRule[];
  onClose: () => void;
  onRulesChanged: (rules: CustomRule[], notice: string) => void;
}

const STAGE_OPTIONS: Array<{ id: AttackStage; label: string }> = [
  { id: 'S1_RECON', label: 'S1_RECON (Reconnaissance)' },
  { id: 'S2_WEB_EXPLOIT', label: 'S2_WEB_EXPLOIT (Initial Access)' },
  { id: 'S3_AUTH_ATTACK', label: 'S3_AUTH_ATTACK (Credential Access)' },
  { id: 'S4_COMPROMISE', label: 'S4_COMPROMISE (Privesc / C2)' },
];

const NL_EXAMPLES = [
  'Block all inbound traffic on port 80',
  'Alert on /wp-admin or .git as recon severity 4',
  'Detect sqlmap or union select as web exploit severity 8',
  'Flag failed ssh or sudo root as compromise severity 9',
];

export const CustomRulesModal: React.FC<CustomRulesModalProps> = ({
  open,
  rules,
  onClose,
  onRulesChanged,
}) => {
  const [nlInput, setNlInput] = useState('');
  const [nlStatus, setNlStatus] = useState<{ tone: 'ok' | 'error'; text: string } | null>(null);
  const [firewallPolicy, setFirewallPolicy] = useState<GeneratedFirewallPolicy | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const [pattern, setPattern] = useState('');
  const [stage, setStage] = useState<AttackStage>('S2_WEB_EXPLOIT');
  const [mitreId, setMitreId] = useState('T1190');
  const [severity, setSeverity] = useState(7);
  const [label, setLabel] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (!open) return;
    setError(null);
    setNlStatus(null);
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, onClose]);

  if (!open) return null;

  const copySnippet = async (id: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedId(id);
      window.setTimeout(() => setCopiedId((curr) => (curr === id ? null : curr)), 1600);
    } catch {
      setError('Clipboard access is unavailable in this browser context.');
    }
  };

  const handleParseNl = (overrideText?: string) => {
    const text = (overrideText ?? nlInput).trim();
    if (overrideText !== undefined) setNlInput(overrideText);

    const parsed = parseNaturalLanguageRule(text);
    if ('error' in parsed) {
      setFirewallPolicy(null);
      setNlStatus({ tone: 'error', text: parsed.error });
      return;
    }

    setFirewallPolicy(parsed.firewall);
    setPattern(parsed.pattern);
    setStage(parsed.stage);
    setMitreId(parsed.mitreId);
    setSeverity(parsed.severity);
    setLabel(parsed.label);
    setError(null);
    setNlStatus({ tone: 'ok', text: parsed.summary });
  };

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);

    const trimmedPattern = pattern.trim();
    if (!trimmedPattern) {
      setError('Enter a keyword or regular expression pattern.');
      return;
    }
    try {
      new RegExp(trimmedPattern, 'i');
    } catch (err) {
      setError(`Invalid regex: ${err instanceof Error ? err.message : 'check syntax'}`);
      return;
    }
    if (!label.trim()) {
      setError('Enter a label / signature name for this rule.');
      return;
    }

    setBusy(true);
    try {
      const res = await fetch('/api/rules', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          pattern: trimmedPattern,
          stage,
          mitre_id: mitreId.trim().toUpperCase(),
          severity,
          label: label.trim(),
          enabled: true,
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error ?? 'Failed to add custom rule.');
      setPattern('');
      setLabel('');
      setNlInput('');
      setNlStatus(null);
      setFirewallPolicy(null);
      onRulesChanged(
        data.rules as CustomRule[],
        `Rule "${data.rule.label}" added — re-evaluated ${data.total_events} events live.`,
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to save custom rule.');
    } finally {
      setBusy(false);
    }
  };

  const handleToggle = async (rule: CustomRule) => {
    setBusy(true);
    setError(null);
    try {
      const res = await fetch(`/api/rules/${encodeURIComponent(rule.id)}`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ enabled: !rule.enabled }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error ?? 'Failed to toggle rule.');
      onRulesChanged(
        data.rules as CustomRule[],
        `Rule "${rule.label}" ${rule.enabled ? 'disabled' : 'enabled'} — telemetry re-correlated.`,
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to update rule.');
    } finally {
      setBusy(false);
    }
  };

  const handleDelete = async (rule: CustomRule) => {
    setBusy(true);
    setError(null);
    try {
      const res = await fetch(`/api/rules/${encodeURIComponent(rule.id)}`, {
        method: 'DELETE',
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error ?? 'Failed to delete rule.');
      onRulesChanged(
        data.rules as CustomRule[],
        `Rule "${rule.label}" removed — telemetry re-correlated.`,
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to delete rule.');
    } finally {
      setBusy(false);
    }
  };

  const combinedFirewallText = firewallPolicy
    ? [
        `# ${firewallPolicy.summaryLabel}`,
        '# iptables',
        firewallPolicy.iptables,
        '',
        '# ufw',
        firewallPolicy.ufw,
        ...(firewallPolicy.nginx ? ['', '# Nginx', firewallPolicy.nginx] : []),
        '',
        '# Suricata',
        firewallPolicy.suricata,
      ].join('\n')
    : '';

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-[#05060b]/80 backdrop-blur-md"
      role="dialog"
      aria-modal="true"
      aria-labelledby="custom-rules-title"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div className="w-full max-w-3xl max-h-[90vh] flex flex-col liquid-glass rounded-2xl overflow-hidden">
        <div className="flex items-start justify-between gap-4 px-5 py-4 border-b border-white/10 shrink-0">
          <div className="flex items-start gap-3">
            <div className="w-9 h-9 rounded-xl flex items-center justify-center shrink-0 bg-[#fb923c]/16 border border-[#fb923c]/45">
              <SlidersHorizontal className="w-4 h-4 text-[#fdba74]" aria-hidden="true" />
            </div>
            <div>
              <h2 id="custom-rules-title" className="text-base font-semibold text-[#f1f5f9]">
                Custom Signature Studio
              </h2>
              <p className="mt-0.5 text-xs text-[#94a3b8]">
                Generate real firewall rules (port/IP/traffic) or log-detection signatures in plain English.
              </p>
            </div>
          </div>

          <button
            type="button"
            onClick={onClose}
            aria-label="Close custom rules modal"
            className="p-1.5 rounded-lg text-[#94a3b8] hover:text-[#f1f5f9] hover:bg-white/10 transition-colors cursor-pointer"
          >
            <X className="w-4 h-4" aria-hidden="true" />
          </button>
        </div>

        <div className="flex-1 overflow-y-auto p-5 space-y-4">
          {/* Natural Language Rule Builder */}
          <section className="rounded-xl border border-[#38bdf8]/30 bg-[#3b82f6]/[0.07] p-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <label htmlFor="nl-rule-input" className="inline-flex items-center gap-1.5 text-xs font-semibold text-[#bae6fd]">
                <Wand2 className="w-3.5 h-3.5 text-[#38bdf8]" aria-hidden="true" />
                <span>Describe Firewall or Detection Rule in Plain English</span>
              </label>
              <span className="text-[11px] font-mono text-[#94a3b8]">Local deterministic parser · offline</span>
            </div>

            <div className="flex flex-col sm:flex-row gap-2">
              <textarea
                id="nl-rule-input"
                value={nlInput}
                onChange={(e) => setNlInput(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' && (e.metaKey || e.ctrlKey)) {
                    e.preventDefault();
                    handleParseNl();
                  }
                }}
                rows={2}
                placeholder="Block all inbound traffic on port 80  •  or: Flag /secret-api or .bak as recon severity 5"
                className="flex-1 px-3 py-2 text-xs text-[#f1f5f9] placeholder:text-[#64748b] rounded-lg liquid-well focus:outline-none focus:border-[#38bdf8]/65 resize-none"
              />
              <button
                type="button"
                onClick={() => handleParseNl()}
                className="liquid-btn-primary inline-flex items-center justify-center gap-1.5 px-4 py-2 text-xs font-semibold rounded-lg cursor-pointer shrink-0 sm:self-stretch"
              >
                <Wand2 className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Parse to Rule</span>
              </button>
            </div>

            {nlStatus && (
              <div
                className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg border text-[11px] font-mono ${
                  nlStatus.tone === 'ok'
                    ? 'bg-[#10b981]/14 border-[#10b981]/45 text-[#6ee7b7]'
                    : 'bg-[#f43f5e]/14 border-[#f43f5e]/45 text-[#fda4af]'
                }`}
              >
                {nlStatus.tone === 'ok' ? (
                  <Check className="w-3 h-3 shrink-0" aria-hidden="true" />
                ) : (
                  <AlertTriangle className="w-3 h-3 shrink-0" aria-hidden="true" />
                )}
                <span className="break-all">{nlStatus.text}</span>
              </div>
            )}

            <div className="space-y-1.5">
              <div className="text-[10px] uppercase tracking-wider text-[#94a3b8] font-semibold">
                Quick Examples (click to populate)
              </div>
              <div className="flex flex-wrap gap-1.5">
                {NL_EXAMPLES.map((example) => (
                  <button
                    key={example}
                    type="button"
                    onClick={() => handleParseNl(example)}
                    className="text-left px-2.5 py-1.5 rounded-lg text-[11px] bg-[#07090e]/80 border border-white/10 text-[#cbd5e1] hover:border-[#38bdf8]/55 hover:text-[#7dd3fc] transition-colors cursor-pointer"
                  >
                    &ldquo;{example}&rdquo;
                  </button>
                ))}
              </div>
            </div>
          </section>

          {/* Generated Firewall Commands Panel (shown for firewall/port/IP intents) */}
          {firewallPolicy && (
            <section className="rounded-xl border border-[#f43f5e]/40 bg-[#f43f5e]/[0.06] p-4 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2 min-w-0">
                  <ShieldBan className="w-4 h-4 text-[#fb7185] shrink-0" aria-hidden="true" />
                  <h3 className="text-xs font-semibold text-[#f1f5f9]">
                    Generated Firewall Rules — <span className="font-mono text-[#fda4af]">{firewallPolicy.summaryLabel}</span>
                  </h3>
                </div>
                <button
                  type="button"
                  onClick={() => void copySnippet('fw-all', combinedFirewallText)}
                  className="liquid-btn-glass inline-flex items-center gap-1.5 px-2.5 py-1 text-[11px] font-semibold rounded-lg text-[#f1f5f9] hover:text-[#7dd3fc] cursor-pointer shrink-0"
                >
                  {copiedId === 'fw-all' ? <Check className="w-3 h-3 text-[#34d399]" aria-hidden="true" /> : <Copy className="w-3 h-3" aria-hidden="true" />}
                  <span>{copiedId === 'fw-all' ? 'Copied All' : 'Copy All'}</span>
                </button>
              </div>

              {firewallPolicy.warning && (
                <div className="flex items-start gap-2 px-3 py-2 rounded-lg bg-[#f59e0b]/14 border border-[#f59e0b]/40 text-[11px] text-[#fde68a]">
                  <AlertTriangle className="w-3.5 h-3.5 shrink-0 mt-0.5" aria-hidden="true" />
                  <span>{firewallPolicy.warning}</span>
                </div>
              )}

              <div className="space-y-2.5">
                <FwCodeRow
                  id="fw-iptables"
                  label="iptables"
                  code={firewallPolicy.iptables}
                  copiedId={copiedId}
                  onCopy={copySnippet}
                />
                <FwCodeRow
                  id="fw-ufw"
                  label="ufw"
                  code={firewallPolicy.ufw}
                  copiedId={copiedId}
                  onCopy={copySnippet}
                />
                {firewallPolicy.nginx && (
                  <FwCodeRow
                    id="fw-nginx"
                    label="Nginx"
                    code={firewallPolicy.nginx}
                    copiedId={copiedId}
                    onCopy={copySnippet}
                  />
                )}
                <FwCodeRow
                  id="fw-suricata"
                  label="Suricata"
                  code={firewallPolicy.suricata}
                  copiedId={copiedId}
                  onCopy={copySnippet}
                />
              </div>

              <p className="text-[11px] text-[#94a3b8]">
                A matching log-detection rule has also been filled below if you want to flag this traffic in the timeline.
              </p>
            </section>
          )}

          {/* Manual Rule Form (auto-filled by NL builder) */}
          <form onSubmit={(e) => void handleCreate(e)} className="rounded-xl border border-white/10 bg-white/[0.03] p-4 space-y-3.5">
            <h3 className="text-xs font-semibold text-[#f1f5f9]">
              {firewallPolicy
                ? 'Optional Log Detection Rule (Review / Add to Correlator)'
                : 'Rule Parameters (Review / Tweak Before Adding)'}
            </h3>

            {error && (
              <div className="flex items-start gap-2 px-3 py-2 rounded-lg bg-[#f43f5e]/15 border border-[#f43f5e]/45 text-xs text-[#fda4af]">
                <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" aria-hidden="true" />
                <span>{error}</span>
              </div>
            )}

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div className="space-y-1">
                <label htmlFor="rule-pattern" className="text-[11px] font-medium text-[#94a3b8]">
                  Keyword / Regex (case-insensitive)
                </label>
                <input
                  id="rule-pattern"
                  type="text"
                  value={pattern}
                  onChange={(e) => setPattern(e.target.value)}
                  placeholder="e.g. /actuator/env or log4j|jndi"
                  className="w-full px-3 py-2 text-xs font-mono text-[#f1f5f9] placeholder:text-[#64748b] rounded-lg liquid-well focus:outline-none focus:border-[#38bdf8]/60"
                />
              </div>

              <div className="space-y-1">
                <label htmlFor="rule-label" className="text-[11px] font-medium text-[#94a3b8]">
                  Label / Signature Name
                </label>
                <input
                  id="rule-label"
                  type="text"
                  value={label}
                  onChange={(e) => setLabel(e.target.value)}
                  placeholder="e.g. Spring Actuator Exposure"
                  className="w-full px-3 py-2 text-xs text-[#f1f5f9] placeholder:text-[#64748b] rounded-lg liquid-well focus:outline-none focus:border-[#38bdf8]/60"
                />
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
              <div className="space-y-1">
                <label htmlFor="rule-stage" className="text-[11px] font-medium text-[#94a3b8]">
                  Kill Chain Stage
                </label>
                <select
                  id="rule-stage"
                  value={stage}
                  onChange={(e) => setStage(e.target.value as AttackStage)}
                  className="w-full px-3 py-2 text-xs font-mono text-[#f1f5f9] rounded-lg liquid-well focus:outline-none focus:border-[#38bdf8]/60 bg-[#07090e]"
                >
                  {STAGE_OPTIONS.map((opt) => (
                    <option key={opt.id} value={opt.id}>
                      {opt.label}
                    </option>
                  ))}
                </select>
              </div>

              <div className="space-y-1">
                <label htmlFor="rule-mitre" className="text-[11px] font-medium text-[#94a3b8]">
                  MITRE ID
                </label>
                <input
                  id="rule-mitre"
                  type="text"
                  value={mitreId}
                  onChange={(e) => setMitreId(e.target.value)}
                  placeholder="T1595"
                  className="w-full px-3 py-2 text-xs font-mono uppercase text-[#fbbf24] placeholder:text-[#64748b] rounded-lg liquid-well focus:outline-none focus:border-[#38bdf8]/60"
                />
              </div>

              <div className="space-y-1">
                <label htmlFor="rule-severity" className="flex items-center justify-between text-[11px] font-medium text-[#94a3b8]">
                  <span>Severity</span>
                  <span className="font-mono text-[#f1f5f9] font-semibold">{severity}/10</span>
                </label>
                <input
                  id="rule-severity"
                  type="range"
                  min={1}
                  max={10}
                  step={1}
                  value={severity}
                  onChange={(e) => setSeverity(Number(e.target.value))}
                  className="w-full mt-2 accent-[#38bdf8] cursor-pointer"
                />
              </div>
            </div>

            <div className="flex justify-end pt-1">
              <button
                type="submit"
                disabled={busy}
                className="liquid-btn-amber inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold rounded-lg cursor-pointer disabled:opacity-50"
              >
                <Plus className="w-3.5 h-3.5" aria-hidden="true" />
                <span>{busy ? 'Applying…' : 'Add Rule'}</span>
              </button>
            </div>
          </form>

          {/* Existing Rules List */}
          <div className="space-y-2.5">
            <div className="flex items-center justify-between text-xs">
              <h3 className="font-semibold text-[#f1f5f9]">Active Custom Rules ({rules.length})</h3>
              <span className="text-[#94a3b8]">Toggling or deleting updates all scores live</span>
            </div>

            {rules.length === 0 ? (
              <div className="rounded-xl liquid-well px-4 py-6 text-center text-xs text-[#7c8ea6]">
                No custom rules configured yet. Built-in Kill Chain detection rules remain active.
              </div>
            ) : (
              <ul className="divide-y divide-white/[0.08] rounded-xl liquid-well overflow-hidden">
                {rules.map((rule) => (
                  <li
                    key={rule.id}
                    className={`flex flex-wrap sm:flex-nowrap items-center justify-between gap-3 px-4 py-3 text-xs transition-opacity ${
                      rule.enabled ? 'opacity-100' : 'opacity-55'
                    }`}
                  >
                    <div className="flex items-start gap-3 min-w-0 flex-1">
                      <input
                        type="checkbox"
                        checked={rule.enabled}
                        disabled={busy}
                        onChange={() => void handleToggle(rule)}
                        aria-label={`Toggle rule ${rule.label}`}
                        className="liquid-checkbox mt-0.5"
                      />
                      <div className="min-w-0 space-y-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="font-semibold text-[#f1f5f9]">{rule.label}</span>
                          <span className="font-mono text-[10px] px-1.5 py-0.5 rounded bg-[#fb923c]/16 border border-[#fb923c]/40 text-[#fdba74]">
                            {rule.stage}
                          </span>
                          <span className="font-mono text-[10px] text-[#fbbf24] font-semibold">
                            {rule.mitre_id}
                          </span>
                          <span className="font-mono text-[10px] text-[#7dd3fc] font-semibold">
                            Sev {rule.severity}/10
                          </span>
                        </div>
                        <div className="font-mono text-[11px] text-[#94a3b8] truncate" title={rule.pattern}>
                          /{rule.pattern}/i
                        </div>
                      </div>
                    </div>

                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => void handleDelete(rule)}
                      aria-label={`Delete rule ${rule.label}`}
                      className="p-1.5 rounded-lg text-[#94a3b8] hover:text-[#fb7185] hover:bg-white/5 cursor-pointer disabled:opacity-40 shrink-0"
                    >
                      <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
                    </button>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </div>

        <div className="flex justify-end px-5 py-3.5 border-t border-white/10 bg-[#080a10]/60 shrink-0">
          <button
            type="button"
            onClick={onClose}
            className="liquid-btn-glass px-4 py-2 text-xs font-medium text-[#e2e8f0] rounded-lg cursor-pointer"
          >
            Done
          </button>
        </div>
      </div>
    </div>
  );
};

interface FwCodeRowProps {
  id: string;
  label: string;
  code: string;
  copiedId: string | null;
  onCopy: (id: string, text: string) => void;
}

const FwCodeRow: React.FC<FwCodeRowProps> = ({ id, label, code, copiedId, onCopy }) => {
  const isCopied = copiedId === id;
  return (
    <div className="rounded-lg border border-white/10 bg-[#07090e]/85 overflow-hidden">
      <div className="flex items-center justify-between gap-2 px-3 py-1.5 border-b border-white/[0.07]">
        <span className="font-mono text-[10px] uppercase tracking-wider font-semibold text-[#94a3b8]">
          {label}
        </span>
        <button
          type="button"
          onClick={() => void onCopy(id, code)}
          className="inline-flex items-center gap-1 text-[11px] font-medium text-[#60a5fa] hover:text-[#93c5fd] cursor-pointer"
        >
          {isCopied ? <Check className="w-3 h-3 text-[#34d399]" aria-hidden="true" /> : <Copy className="w-3 h-3" aria-hidden="true" />}
          <span>{isCopied ? 'Copied' : 'Copy'}</span>
        </button>
      </div>
      <pre className="px-3 py-2 text-xs font-mono text-[#bae6fd] overflow-x-auto whitespace-pre-wrap break-all leading-relaxed">
        {code}
      </pre>
    </div>
  );
};
