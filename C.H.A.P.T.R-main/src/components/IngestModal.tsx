import React, { useEffect, useState } from 'react';
import { X, AlertTriangle } from 'lucide-react';
import type { IngestStats } from '../../shared/types';

interface PasteModalProps {
  open: boolean;
  onClose: () => void;
  onIngested: (stats: IngestStats) => void;
}

export const PasteModal: React.FC<PasteModalProps> = ({ open, onClose, onIngested }) => {
  const [rawText, setRawText] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!open) return;
    setError(null);
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, onClose]);

  if (!open) return null;

  const lineCount = rawText ? rawText.split(/\r?\n/).filter((l) => l.trim().length > 0).length : 0;

  const handleSubmit = async () => {
    if (!rawText.trim()) {
      setError('Paste one or more log lines before correlating.');
      return;
    }
    setSubmitting(true);
    setError(null);
    try {
      const res = await fetch('/api/ingest/paste', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ raw_text: rawText }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error ?? 'Failed to parse pasted telemetry.');
      setRawText('');
      onIngested(data as IngestStats);
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to ingest pasted logs.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-[#05060b]/78 backdrop-blur-md"
      role="dialog"
      aria-modal="true"
      aria-labelledby="paste-modal-title"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div className="w-full max-w-2xl flex flex-col liquid-glass rounded-2xl overflow-hidden">
        <div className="flex items-center justify-between gap-4 px-5 py-4 border-b border-white/10">
          <div>
            <h2 id="paste-modal-title" className="text-base font-semibold text-[#f1f5f9]">
              Paste Raw Telemetry Logs
            </h2>
            <p className="mt-0.5 text-xs text-[#94a3b8]">
              Auto-detects format per line across Nginx/Apache access logs, Linux auth logs, and Suricata eve.json lines.
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close paste modal"
            className="p-1.5 rounded-lg text-[#94a3b8] hover:text-[#f1f5f9] hover:bg-white/10 transition-colors cursor-pointer"
          >
            <X className="w-4 h-4" aria-hidden="true" />
          </button>
        </div>

        <div className="p-5 space-y-3">
          {error && (
            <div className="flex items-start gap-2 px-3.5 py-2.5 rounded-lg bg-[#f43f5e]/15 border border-[#f43f5e]/45 text-xs text-[#fda4af]">
              <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" aria-hidden="true" />
              <span>{error}</span>
            </div>
          )}

          <div className="flex items-center justify-between text-xs text-[#94a3b8]">
            <label htmlFor="raw-telemetry-input" className="font-medium">
              Mixed Log Lines
            </label>
            <span className="font-mono tabular-nums">{lineCount} non-empty lines</span>
          </div>

          <textarea
            id="raw-telemetry-input"
            value={rawText}
            onChange={(e) => setRawText(e.target.value)}
            rows={12}
            placeholder="Paste raw Nginx/Apache access.log, Linux auth.log, or Suricata eve.json lines here…"
            className="w-full px-3.5 py-3 text-xs font-mono leading-relaxed text-[#f1f5f9] placeholder:text-[#64748b] rounded-xl liquid-well focus:outline-none focus:border-[#38bdf8]/60 resize-y"
          />
        </div>

        <div className="flex items-center justify-end gap-2.5 px-5 py-3.5 border-t border-white/10 bg-[#080a10]/60">
          <button
            type="button"
            onClick={onClose}
            className="liquid-btn-glass px-4 py-2 text-xs font-medium text-[#e2e8f0] rounded-lg cursor-pointer"
          >
            Cancel
          </button>
          <button
            type="button"
            disabled={submitting}
            onClick={() => void handleSubmit()}
            className="liquid-btn-primary px-4 py-2 text-xs font-semibold rounded-lg cursor-pointer disabled:opacity-50"
          >
            {submitting ? 'Parsing…' : 'Parse & Correlate'}
          </button>
        </div>
      </div>
    </div>
  );
};
