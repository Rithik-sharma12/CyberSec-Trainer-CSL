import React, { useEffect } from 'react';
import { X, Download, ExternalLink } from 'lucide-react';

interface ReportModalProps {
  ips: string[] | null;
  onClose: () => void;
}

export const ReportModal: React.FC<ReportModalProps> = ({ ips, onClose }) => {
  useEffect(() => {
    if (!ips || ips.length === 0) return;
    const handleKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', handleKey);
    return () => window.removeEventListener('keydown', handleKey);
  }, [ips, onClose]);

  if (!ips || ips.length === 0) return null;

  const isBatch = ips.length > 1;
  const reportUrl = isBatch
    ? `/api/report-batch?ips=${encodeURIComponent(ips.join(','))}`
    : `/api/report/${encodeURIComponent(ips[0])}`;
  const downloadName = isBatch
    ? `combined-incident-report-${ips.length}-hosts.html`
    : `incident-report-${ips[0].replace(/[^\w.\-]/g, '_')}.html`;

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-[#05060b]/80 backdrop-blur-md"
      role="dialog"
      aria-modal="true"
      aria-labelledby="report-modal-title"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div className="w-full max-w-5xl h-[86vh] flex flex-col liquid-glass rounded-2xl overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-3 px-5 py-3.5 border-b border-white/10 shrink-0">
          <div>
            <h2 id="report-modal-title" className="text-sm font-semibold text-[#f1f5f9]">
              {isBatch ? (
                <>Combined Incident Report — <span className="font-mono text-[#7dd3fc]">{ips.length} Selected Hosts</span></>
              ) : (
                <>Incident Report — <span className="font-mono text-[#7dd3fc]">{ips[0]}</span></>
              )}
            </h2>
          </div>

          <div className="flex items-center gap-2">
            <a
              href={reportUrl}
              download={downloadName}
              className="liquid-btn-glass inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg text-[#f1f5f9] hover:text-[#7dd3fc] whitespace-nowrap"
            >
              <Download className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Download HTML</span>
            </a>

            <a
              href={reportUrl}
              target="_blank"
              rel="noopener noreferrer"
              className="liquid-btn-primary inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold rounded-lg whitespace-nowrap"
            >
              <ExternalLink className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Open Standalone</span>
            </a>

            <button
              type="button"
              onClick={onClose}
              aria-label="Close report preview"
              className="p-1.5 rounded-lg text-[#94a3b8] hover:text-[#f1f5f9] hover:bg-white/10 transition-colors cursor-pointer"
            >
              <X className="w-4 h-4" aria-hidden="true" />
            </button>
          </div>
        </div>

        <iframe
          src={reportUrl}
          title={isBatch ? 'Combined multi-host incident report' : `Incident report preview for ${ips[0]}`}
          sandbox="allow-same-origin allow-modals"
          className="flex-1 w-full bg-white"
        />
      </div>
    </div>
  );
};
