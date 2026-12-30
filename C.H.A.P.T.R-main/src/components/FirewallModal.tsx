import React, { useEffect, useState } from 'react';
import { X, ShieldBan, Copy, Check, AlertTriangle } from 'lucide-react';
import type { FirewallRules } from '../../shared/types';

interface FirewallModalProps {
  ip: string | null;
  onClose: () => void;
}

export const FirewallModal: React.FC<FirewallModalProps> = ({ ip, onClose }) => {
  const [rules, setRules] = useState<FirewallRules | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  useEffect(() => {
    if (!ip) {
      setRules(null);
      setError(null);
      return;
    }

    let cancelled = false;
    setLoading(true);
    setError(null);

    fetch(`/api/firewall/${encodeURIComponent(ip)}`)
      .then(async (res) => {
        const data = await res.json();
        if (!res.ok) throw new Error(data.error ?? 'Failed to generate firewall rules.');
        if (!cancelled) setRules(data as FirewallRules);
      })
      .catch((err) => {
        if (!cancelled) setError(err instanceof Error ? err.message : 'Unable to generate block rules.');
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });

    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => {
      cancelled = true;
      window.removeEventListener('keydown', onKey);
    };
  }, [ip, onClose]);

  if (!ip) return null;

  const copySnippet = async (id: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedId(id);
      window.setTimeout(() => setCopiedId((curr) => (curr === id ? null : curr)), 1600);
    } catch {
      setError('Clipboard access is unavailable in this browser context.');
    }
  };

  const allCombined = rules
    ? [
        `# iptables / ufw`,
        rules.iptables,
        rules.ufw,
        '',
        `# Nginx`,
        rules.nginx,
        '',
        `# Suricata`,
        rules.suricata,
      ].join('\n')
    : '';

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-[#05060b]/80 backdrop-blur-md"
      role="dialog"
      aria-modal="true"
      aria-labelledby="firewall-modal-title"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div className="w-full max-w-3xl max-h-[88vh] flex flex-col liquid-glass rounded-2xl overflow-hidden">
        <div className="flex items-start justify-between gap-4 px-5 py-4 border-b border-white/10 shrink-0">
          <div className="flex items-start gap-3 min-w-0">
            <div className="w-9 h-9 rounded-xl flex items-center justify-center shrink-0 bg-[#f43f5e]/16 border border-[#f43f5e]/45">
              <ShieldBan className="w-4 h-4 text-[#fb7185]" aria-hidden="true" />
            </div>
            <div className="min-w-0">
              <h2 id="firewall-modal-title" className="text-base font-semibold text-[#f1f5f9]">
                Auto-Firewall &amp; Defense Rules — <span className="font-mono text-[#7dd3fc]">{ip}</span>
              </h2>
              <p className="mt-0.5 text-xs text-[#94a3b8]">
                Generated dynamically from observed signatures, URI patterns, and User-Agents. Review before applying in production.
              </p>
            </div>
          </div>

          <button
            type="button"
            onClick={onClose}
            aria-label="Close firewall rules modal"
            className="p-1.5 rounded-lg text-[#94a3b8] hover:text-[#f1f5f9] hover:bg-white/10 transition-colors cursor-pointer shrink-0"
          >
            <X className="w-4 h-4" aria-hidden="true" />
          </button>
        </div>

        <div className="flex-1 overflow-y-auto p-5 space-y-4">
          {loading ? (
            <div className="space-y-3" aria-busy="true">
              <div className="h-16 rounded-xl liquid-well animate-pulse" />
              <div className="h-24 rounded-xl liquid-well animate-pulse" />
              <div className="h-24 rounded-xl liquid-well animate-pulse" />
            </div>
          ) : error ? (
            <div className="flex items-start gap-2 px-4 py-3 rounded-xl bg-[#f43f5e]/15 border border-[#f43f5e]/45 text-xs text-[#fda4af]">
              <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" aria-hidden="true" />
              <span>{error}</span>
            </div>
          ) : rules ? (
            <>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5 text-xs liquid-well rounded-xl p-3.5">
                <MetaField label="Top Signature" value={rules.primary_signature} />
                <MetaField label="Matched Keyword" value={rules.keyword ?? 'None extracted'} mono />
                <MetaField label="Observed User-Agent" value={rules.user_agent ?? 'Not present in logs'} mono />
                <MetaField label="Target URI Pattern" value={rules.uri_pattern ?? 'Not present in logs'} mono />
              </div>

              <SnippetBlock
                id="iptables"
                title="1. iptables / ufw Drop Commands"
                subtitle="Perimeter host firewall block (IPv4/IPv6 aware)"
                code={`${rules.iptables}\n${rules.ufw}`}
                copiedId={copiedId}
                onCopy={copySnippet}
              />

              <SnippetBlock
                id="nginx"
                title="2. Nginx Deny Snippet"
                subtitle={
                  rules.has_rate_limit_hint
                    ? 'Includes optional rate-limit guidance (S1_RECON / S3_AUTH_ATTACK observed)'
                    : 'Direct IP access deny directive'
                }
                code={rules.nginx}
                copiedId={copiedId}
                onCopy={copySnippet}
              />

              <SnippetBlock
                id="suricata"
                title="3. Custom Suricata Detection Rule"
                subtitle="Valid rule syntax scoped to attacker IP and top indicator"
                code={rules.suricata}
                copiedId={copiedId}
                onCopy={copySnippet}
              />
            </>
          ) : null}
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2 px-5 py-3.5 border-t border-white/10 bg-[#080a10]/60 shrink-0">
          <button
            type="button"
            disabled={!rules}
            onClick={() => void copySnippet('all', allCombined)}
            className="liquid-btn-primary inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold rounded-lg cursor-pointer disabled:opacity-45"
          >
            {copiedId === 'all' ? <Check className="w-3.5 h-3.5" aria-hidden="true" /> : <Copy className="w-3.5 h-3.5" aria-hidden="true" />}
            <span>{copiedId === 'all' ? 'Copied All Rules' : 'Copy All Snippets'}</span>
          </button>

          <button
            type="button"
            onClick={onClose}
            className="liquid-btn-glass px-4 py-2 text-xs font-medium text-[#e2e8f0] rounded-lg cursor-pointer"
          >
            Close
          </button>
        </div>
      </div>
    </div>
  );
};

interface SnippetBlockProps {
  id: string;
  title: string;
  subtitle: string;
  code: string;
  copiedId: string | null;
  onCopy: (id: string, text: string) => void;
}

const SnippetBlock: React.FC<SnippetBlockProps> = ({
  id,
  title,
  subtitle,
  code,
  copiedId,
  onCopy,
}) => {
  const isCopied = copiedId === id;
  return (
    <section className="rounded-xl border border-white/10 bg-white/[0.03] overflow-hidden">
      <div className="flex items-center justify-between gap-3 px-4 py-2.5 border-b border-white/[0.08]">
        <div className="min-w-0">
          <h3 className="text-xs font-semibold text-[#f1f5f9]">{title}</h3>
          <p className="text-[11px] text-[#94a3b8] truncate">{subtitle}</p>
        </div>
        <button
          type="button"
          onClick={() => void onCopy(id, code)}
          className="liquid-btn-glass inline-flex items-center gap-1.5 px-3 py-1.5 text-[11px] font-semibold rounded-lg text-[#e2e8f0] hover:text-[#7dd3fc] cursor-pointer shrink-0"
        >
          {isCopied ? <Check className="w-3 h-3 text-[#34d399]" aria-hidden="true" /> : <Copy className="w-3 h-3" aria-hidden="true" />}
          <span>{isCopied ? 'Copied' : 'Copy'}</span>
        </button>
      </div>
      <pre className="p-3.5 text-xs font-mono leading-relaxed text-[#bae6fd] bg-[#07090e]/85 overflow-x-auto whitespace-pre-wrap break-all">
        {code}
      </pre>
    </section>
  );
};

const MetaField: React.FC<{ label: string; value: string; mono?: boolean }> = ({ label, value, mono }) => (
  <div className="min-w-0">
    <div className="text-[10px] uppercase tracking-wider text-[#94a3b8] font-semibold">{label}</div>
    <div className={`mt-0.5 text-xs text-[#f1f5f9] truncate ${mono ? 'font-mono' : ''}`} title={value}>
      {value}
    </div>
  </div>
);
