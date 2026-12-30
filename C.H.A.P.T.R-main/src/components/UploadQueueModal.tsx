import React, { useEffect, useRef, useState } from 'react';
import { X, Upload, FileText, Trash2, Play, Plus } from 'lucide-react';

export interface StagedFile {
  key: string;
  file: File;
  hint: 'access' | 'auth' | 'suricata' | 'auto';
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function hintColor(hint: StagedFile['hint']): string {
  if (hint === 'access') return 'text-[#38bdf8] border-[#38bdf8]/40 bg-[#38bdf8]/12';
  if (hint === 'auth') return 'text-[#fbbf24] border-[#fbbf24]/40 bg-[#fbbf24]/12';
  if (hint === 'suricata') return 'text-[#fb7185] border-[#f43f5e]/40 bg-[#f43f5e]/12';
  return 'text-[#cbd5e1] border-white/15 bg-white/5';
}

export function detectFileHint(name: string): StagedFile['hint'] {
  const lower = name.toLowerCase();
  if (lower.includes('eve') || lower.endsWith('.json')) return 'suricata';
  if (lower.includes('auth')) return 'auth';
  if (lower.includes('access')) return 'access';
  return 'auto';
}

interface UploadQueueModalProps {
  open: boolean;
  stagedFiles: StagedFile[];
  uploading: boolean;
  onAddFiles: (files: FileList | File[]) => void;
  onRemoveFile: (key: string) => void;
  onClearQueue: () => void;
  onAnalyzeAll: () => void;
  onClose: () => void;
}

export const UploadQueueModal: React.FC<UploadQueueModalProps> = ({
  open,
  stagedFiles,
  uploading,
  onAddFiles,
  onRemoveFile,
  onClearQueue,
  onAnalyzeAll,
  onClose,
}) => {
  const [isDragOver, setIsDragOver] = useState(false);
  const pickerRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && !uploading) onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, uploading, onClose]);

  if (!open) return null;

  const totalBytes = stagedFiles.reduce((acc, item) => acc + item.file.size, 0);

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-[#05060b]/78 backdrop-blur-md"
      role="dialog"
      aria-modal="true"
      aria-labelledby="upload-queue-title"
      onClick={(e) => {
        if (e.target === e.currentTarget && !uploading) onClose();
      }}
    >
      <input
        ref={pickerRef}
        type="file"
        multiple
        accept=".log,.json,.txt"
        onChange={(e) => {
          if (e.target.files && e.target.files.length > 0) {
            onAddFiles(e.target.files);
          }
          if (pickerRef.current) pickerRef.current.value = '';
        }}
        className="sr-only"
        aria-label="Add more log files to upload queue"
      />

      <div className="w-full max-w-2xl max-h-[88vh] flex flex-col liquid-glass rounded-2xl overflow-hidden">
        <div className="flex items-start justify-between gap-4 px-5 py-4 border-b border-white/10 shrink-0">
          <div>
            <h2 id="upload-queue-title" className="text-base font-semibold text-[#f1f5f9]">
              Stage Multiple Log Files
            </h2>
            <p className="mt-0.5 text-xs text-[#94a3b8]">
              Add files one by one or in batches. Analysis waits until you click{' '}
              <span className="text-[#7dd3fc] font-semibold">Analyze All</span>.
            </p>
          </div>
          <button
            type="button"
            disabled={uploading}
            onClick={onClose}
            aria-label="Close upload queue"
            className="p-1.5 rounded-lg text-[#94a3b8] hover:text-[#f1f5f9] hover:bg-white/10 transition-colors cursor-pointer disabled:opacity-40"
          >
            <X className="w-4 h-4" aria-hidden="true" />
          </button>
        </div>

        <div className="flex-1 overflow-y-auto p-5 space-y-4">
          <button
            type="button"
            onClick={() => pickerRef.current?.click()}
            onDragOver={(e) => {
              e.preventDefault();
              e.stopPropagation();
              setIsDragOver(true);
            }}
            onDragLeave={(e) => {
              e.stopPropagation();
              setIsDragOver(false);
            }}
            onDrop={(e) => {
              e.preventDefault();
              e.stopPropagation();
              setIsDragOver(false);
              if (e.dataTransfer.files.length > 0) onAddFiles(e.dataTransfer.files);
            }}
            className={`w-full py-7 px-5 rounded-2xl border-2 border-dashed text-center transition-all cursor-pointer ${
              isDragOver
                ? 'border-[#38bdf8] bg-[#3b82f6]/16 shadow-[0_0_28px_-10px_rgba(59,130,246,0.7)]'
                : 'border-white/20 liquid-well hover:border-[#60a5fa]/60'
            }`}
          >
            <Upload className="w-5 h-5 text-[#7dd3fc] mx-auto mb-2" aria-hidden="true" />
            <div className="text-sm font-semibold text-[#f1f5f9]">
              {stagedFiles.length === 0
                ? 'Drop log files here or click to select'
                : 'Drop more files here or click to add another batch'}
            </div>
            <div className="mt-1 text-xs text-[#94a3b8]">
              Accepts <span className="font-mono text-[#f1f5f9]">.log</span>,{' '}
              <span className="font-mono text-[#f1f5f9]">.json</span>, and{' '}
              <span className="font-mono text-[#f1f5f9]">.txt</span> (up to 10 files · 10 MB each)
            </div>
          </button>

          <div className="space-y-2">
            <div className="flex items-center justify-between text-xs">
              <span className="font-semibold text-[#f1f5f9]">
                Queued Files ({stagedFiles.length}/10)
              </span>
              <div className="flex items-center gap-3">
                {stagedFiles.length > 0 && (
                  <span className="font-mono text-[#94a3b8] tabular-nums">
                    {formatBytes(totalBytes)} total
                  </span>
                )}
                {stagedFiles.length > 0 && (
                  <button
                    type="button"
                    disabled={uploading}
                    onClick={onClearQueue}
                    className="text-[#94a3b8] hover:text-[#fb7185] cursor-pointer disabled:opacity-40"
                  >
                    Clear Queue
                  </button>
                )}
              </div>
            </div>

            {stagedFiles.length === 0 ? (
              <div className="rounded-xl liquid-well px-4 py-6 text-center text-xs text-[#7c8ea6]">
                No files staged yet. Add <span className="font-mono text-[#e2e8f0]">access.log</span>,{' '}
                <span className="font-mono text-[#e2e8f0]">auth.log</span>, or{' '}
                <span className="font-mono text-[#e2e8f0]">eve.json</span>—the app will wait until you are ready.
              </div>
            ) : (
              <ul className="divide-y divide-white/[0.08] rounded-xl liquid-well overflow-hidden">
                {stagedFiles.map((item) => (
                  <li
                    key={item.key}
                    className="flex items-center justify-between gap-3 px-4 py-3 text-xs hover:bg-white/[0.04] transition-colors"
                  >
                    <div className="min-w-0 flex items-center gap-3">
                      <FileText className="w-4 h-4 text-[#60a5fa] shrink-0" aria-hidden="true" />
                      <div className="min-w-0">
                        <div className="font-mono font-semibold text-[#f1f5f9] truncate">
                          {item.file.name}
                        </div>
                        <div className="mt-0.5 flex items-center gap-2 text-[11px] font-mono text-[#94a3b8] tabular-nums">
                          <span>{formatBytes(item.file.size)}</span>
                          <span className={`px-1.5 py-0.5 rounded border text-[10px] font-semibold ${hintColor(item.hint)}`}>
                            {item.hint === 'auto' ? 'auto-detect' : item.hint}
                          </span>
                        </div>
                      </div>
                    </div>

                    <button
                      type="button"
                      disabled={uploading}
                      onClick={() => onRemoveFile(item.key)}
                      aria-label={`Remove ${item.file.name} from queue`}
                      className="p-1.5 rounded-lg text-[#94a3b8] hover:text-[#fb7185] hover:bg-white/5 transition-colors cursor-pointer shrink-0 disabled:opacity-40"
                    >
                      <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
                    </button>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3 px-5 py-3.5 border-t border-white/10 bg-[#080a10]/60 shrink-0">
          <button
            type="button"
            disabled={uploading || stagedFiles.length >= 10}
            onClick={() => pickerRef.current?.click()}
            className="liquid-btn-glass inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold rounded-lg text-[#f1f5f9] hover:text-[#7dd3fc] cursor-pointer disabled:opacity-40"
          >
            <Plus className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Add More Files</span>
          </button>

          <div className="flex items-center gap-2.5">
            <button
              type="button"
              disabled={uploading}
              onClick={onClose}
              className="liquid-btn-glass px-3.5 py-2 text-xs font-medium text-[#cbd5e1] rounded-lg cursor-pointer disabled:opacity-40"
            >
              Wait / Keep Staged
            </button>
            <button
              type="button"
              disabled={uploading || stagedFiles.length === 0}
              onClick={onAnalyzeAll}
              className="liquid-btn-primary inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold rounded-lg cursor-pointer disabled:opacity-45"
            >
              <Play className="w-3.5 h-3.5" aria-hidden="true" />
              <span>
                {uploading ? 'Analyzing…' : `Analyze All (${stagedFiles.length})`}
              </span>
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};
