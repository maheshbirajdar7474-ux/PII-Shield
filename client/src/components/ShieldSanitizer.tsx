import React, { useRef, useState } from 'react';
import {
  ALL_PII_CATEGORIES,
  CATEGORY_LABELS,
  CsvSanitizationSummary,
  DetectorConfig,
  DiffSegment,
  FullMaskStyle,
  PiiCategory,
  RedactionMode,
  SAMPLE_DATASETS,
  SampleDataset,
  SanitizationResult,
} from '../engine';

const MAX_BYTES = 5 * 1024 * 1024;

const CSS_CLASS_BY_CATEGORY: Record<PiiCategory, string> = {
  EMAIL: 'email',
  PHONE: 'phone',
  IP: 'ip',
  PAN: 'pan',
  AADHAAR: 'aadhaar',
  CREDIT_CARD: 'card',
};

interface ShieldSanitizerProps {
  rawText: string;
  fileName: string;
  inputFormat: 'txt' | 'csv';
  config: DetectorConfig;
  result: SanitizationResult;
  csvSummary: CsvSanitizationSummary | null;
  onChangeText: (text: string) => void;
  onLoadFile: (content: string, name: string, format: 'txt' | 'csv') => void;
  onClear: () => void;
  onChangeMode: (mode: RedactionMode) => void;
  onChangeFullMaskStyle: (style: FullMaskStyle) => void;
  onToggleCategory: (category: PiiCategory) => void;
  onToggleVerhoeff: () => void;
}

export function ShieldSanitizer({
  rawText,
  fileName,
  inputFormat,
  config,
  result,
  csvSummary,
  onChangeText,
  onLoadFile,
  onClear,
  onChangeMode,
  onChangeFullMaskStyle,
  onToggleCategory,
  onToggleVerhoeff,
}: ShieldSanitizerProps) {
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const [statusMsg, setStatusMsg] = useState('');
  const [isDragging, setIsDragging] = useState(false);
  const [selectedSampleId, setSelectedSampleId] = useState(SAMPLE_DATASETS[0].id);

  const handleFile = async (file: File) => {
    const lower = file.name.toLowerCase();
    const isCsv = lower.endsWith('.csv') || file.type === 'text/csv';
    const isTxt = lower.endsWith('.txt') || file.type === 'text/plain';

    if (!isTxt && !isCsv) {
      setStatusMsg('Only .txt and .csv files are supported.');
      return;
    }

    if (file.size > MAX_BYTES) {
      setStatusMsg('File is larger than 5 MB. Please use a smaller file.');
      return;
    }

    try {
      const content = await file.text();
      onLoadFile(content, file.name, isCsv ? 'csv' : 'txt');
      setStatusMsg(`Loaded ${file.name} locally (0 bytes uploaded).`);
    } catch {
      setStatusMsg('Could not read that file.');
    }
  };

  const loadSample = (sample: SampleDataset) => {
    setSelectedSampleId(sample.id);
    onLoadFile(sample.content, `${sample.id}.${sample.format}`, sample.format);
    setStatusMsg(`Sample loaded: ${sample.title}`);
  };

  const handleDownload = () => {
    if (!rawText) {
      setStatusMsg('Add some text first.');
      return;
    }
    const base = fileName.replace(/\.(txt|csv)$/i, '') || 'sanitized';
    const ext = inputFormat;
    const downloadName = `${base}.sanitized.${ext}`;
    const mime = ext === 'csv' ? 'text/csv;charset=utf-8' : 'text/plain;charset=utf-8';
    const blob = new Blob([result.sanitizedText], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = downloadName;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    setStatusMsg(`Downloaded ${downloadName}.`);
  };

  const handleCopy = async () => {
    if (!rawText) {
      setStatusMsg('Add some text first.');
      return;
    }
    try {
      await navigator.clipboard.writeText(result.sanitizedText);
      setStatusMsg('Sanitized text copied.');
    } catch {
      setStatusMsg('Copy is blocked here. Use Download instead.');
    }
  };

  const renderSegments = (segments: DiffSegment[], side: 'orig' | 'out') => {
    if (!rawText) return null;
    return segments.map((seg, idx) => {
      if (seg.type === 'text') {
        return <React.Fragment key={`t-${idx}`}>{seg.original}</React.Fragment>;
      }
      const typeKey = seg.category ? CSS_CLASS_BY_CATEGORY[seg.category] : 'email';
      const label = seg.category ? CATEGORY_LABELS[seg.category] : 'PII';
      return (
        <mark
          key={`p-${idx}-${seg.entityId ?? idx}`}
          className={`t-${typeKey}`}
          title={side === 'orig' ? `${label} -> ${seg.sanitized}` : label}
        >
          {side === 'orig' ? seg.original : seg.sanitized}
        </mark>
      );
    });
  };

  const validCards = result.entities.filter((e) => e.category === 'CREDIT_CARD');

  return (
    <main id="tool" className="tool">
      <h2>Sanitize</h2>

      <div className="bar">
        <fieldset className="modes">
          <legend>Redaction mode</legend>
          <label>
            <input
              type="radio"
              name="mode"
              value="full"
              checked={config.mode === 'full'}
              onChange={() => onChangeMode('full')}
            />
            <span>Full mask</span>
          </label>
          <label>
            <input
              type="radio"
              name="mode"
              value="partial"
              checked={config.mode === 'partial'}
              onChange={() => onChangeMode('partial')}
            />
            <span>Partial mask</span>
          </label>
          <label>
            <input
              type="radio"
              name="mode"
              value="pseudonym"
              checked={config.mode === 'pseudonym'}
              onChange={() => onChangeMode('pseudonym')}
            />
            <span>Pseudonymize</span>
          </label>
        </fieldset>

        <div className="actions">
          <button
            className="btn"
            id="sample"
            type="button"
            onClick={() => {
              const chosen =
                SAMPLE_DATASETS.find((s) => s.id === selectedSampleId) ?? SAMPLE_DATASETS[0];
              loadSample(chosen);
            }}
          >
            <span>Load noisy sample</span>
          </button>

          <label className="btn ghost" htmlFor="file">
            <span>Upload .txt / .csv</span>
          </label>
          <input
            ref={fileInputRef}
            id="file"
            type="file"
            accept=".txt,.csv,text/plain,text/csv"
            aria-label="Upload .txt or .csv file"
            hidden
            onChange={(e) => {
              const f = e.target.files?.[0];
              if (f) {
                void handleFile(f);
                e.target.value = '';
              }
            }}
          />

          <button
            className="btn ghost"
            id="clear"
            type="button"
            onClick={() => {
              onClear();
              setStatusMsg('Cleared.');
            }}
          >
            <span>Clear</span>
          </button>
        </div>
      </div>

      {/* Harmonized policy controls & multi-sample selector */}
      <div className="subbar">
        <div className="toggle-row" role="group" aria-label="PII category detectors">
          {ALL_PII_CATEGORIES.map((cat) => {
            const active = config.enabledCategories[cat];
            return (
              <label key={cat} className={`filter-pill ${active ? 'active' : ''}`}>
                <input
                  type="checkbox"
                  checked={active}
                  onChange={() => onToggleCategory(cat)}
                />
                <span>{CATEGORY_LABELS[cat]}</span>
              </label>
            );
          })}
          <label
            className={`filter-pill ${config.verifyAadhaarVerhoeff ? 'active' : ''}`}
            title="Enforce UIDAI Verhoeff checksum on 12-digit Aadhaar candidates"
          >
            <input
              type="checkbox"
              checked={config.verifyAadhaarVerhoeff}
              onChange={onToggleVerhoeff}
            />
            <span>Verhoeff Aadhaar</span>
          </label>
          {config.mode === 'full' && (
            <select
              aria-label="Full mask block format"
              className="sample-select"
              value={config.fullMaskStyle}
              onChange={(e) => onChangeFullMaskStyle(e.target.value as FullMaskStyle)}
            >
              <option value="uniform">[REDACTED]</option>
              <option value="typed">[REDACTED_TYPE]</option>
            </select>
          )}
        </div>

        <div className="toggle-row">
          <label htmlFor="sample-dataset-select" className="lbl" style={{ marginBottom: 0 }}>
            Sample:
          </label>
          <select
            id="sample-dataset-select"
            className="sample-select"
            value={selectedSampleId}
            onChange={(e) => {
              const ds = SAMPLE_DATASETS.find((s) => s.id === e.target.value);
              if (ds) loadSample(ds);
            }}
          >
            {SAMPLE_DATASETS.map((ds) => (
              <option key={ds.id} value={ds.id}>
                {ds.title}
              </option>
            ))}
          </select>
        </div>
      </div>

      <label className="lbl" htmlFor="src">
        Input text ({fileName} · {result.processingTimeMs} ms local scan)
      </label>
      <div
        className={`drop-wrap ${isDragging ? 'dragging' : ''}`}
        onDragOver={(e) => {
          e.preventDefault();
          setIsDragging(true);
        }}
        onDragLeave={() => setIsDragging(false)}
        onDrop={(e) => {
          e.preventDefault();
          setIsDragging(false);
          const f = e.dataTransfer.files?.[0];
          if (f) void handleFile(f);
        }}
      >
        <textarea
          id="src"
          rows={6}
          spellCheck={false}
          value={rawText}
          onChange={(e) => onChangeText(e.target.value)}
          placeholder="Paste logs, resumes, tickets or clinical notes here…"
        />
      </div>

      {/* Live entity detection count chips */}
      <div className="chips" id="chips" role="status" aria-live="polite">
        <span className="chip total">
          {result.totalDetected} {result.totalDetected === 1 ? 'item found' : 'items found'}
        </span>
        {ALL_PII_CATEGORIES.map((cat) => (
          <span
            key={cat}
            data-testid={`count-card-${cat}`}
            className={`chip t-${CSS_CLASS_BY_CATEGORY[cat]}`}
          >
            {CATEGORY_LABELS[cat]}: {result.countsByCategory[cat]}
          </span>
        ))}
        {result.rejectedCandidates.length > 0 && (
          <span className="chip ignored">
            Ignored non-Luhn / invalid: {result.rejectedCandidates.length}
          </span>
        )}
      </div>

      {/* Side-by-side live diff */}
      <div className="panes">
        <section aria-labelledby="h-o">
          <h3 id="h-o">Original · detected</h3>
          <pre id="orig" tabIndex={0} data-testid="diff-original-pane">
            {renderSegments(result.segments, 'orig')}
          </pre>
        </section>
        <section aria-labelledby="h-s">
          <h3 id="h-s">Sanitized</h3>
          <pre id="out" tabIndex={0} data-testid="diff-sanitized-pane">
            {renderSegments(result.segments, 'out')}
          </pre>
        </section>
      </div>

      <div className="actions end">
        <div className="actions">
          <button
            className="btn"
            id="download"
            type="button"
            disabled={!rawText}
            onClick={handleDownload}
          >
            <span>Download sanitized file</span>
          </button>
          <button
            className="btn ghost"
            id="copy"
            type="button"
            disabled={!rawText}
            onClick={() => void handleCopy()}
          >
            <span>Copy</span>
          </button>
        </div>

        <p className="msg" id="msg" role="status">
          {statusMsg}
        </p>
      </div>

      {/* Luhn/Verhoeff Diagnostics & Pseudonymization Legend / CSV Breakdown */}
      <div className="glass-grid">
        <section className="glass-panel" aria-labelledby="luhn-diag-heading">
          <h3 id="luhn-diag-heading">Luhn &amp; Verhoeff Validation Inspector</h3>
          <div className="diag-list">
            {validCards.map((card) => (
              <div key={card.id} className="diag-row">
                <div>
                  <code>•••• {card.value.replace(/[\s-]/g, '').slice(-4)}</code>{' '}
                  <span style={{ color: 'var(--mute)' }}>
                    ({card.metadata?.cardNetwork ?? 'Card'})
                  </span>
                </div>
                <span className="diag-pill pass">LUHN PASS</span>
              </div>
            ))}
            {result.rejectedCandidates.map((rej, idx) => (
              <div key={`${rej.start}-${idx}`} className="diag-row">
                <div>
                  <code>{rej.value}</code>
                  <div style={{ color: 'var(--mute)', fontSize: '0.78rem' }}>{rej.reason}</div>
                </div>
                <span className="diag-pill fail">IGNORED</span>
              </div>
            ))}
            {validCards.length === 0 && result.rejectedCandidates.length === 0 && (
              <div style={{ color: 'var(--mute)', fontSize: '0.88rem' }}>
                No card or checksum candidates in current input.
              </div>
            )}
          </div>
        </section>

        <section className="glass-panel" aria-labelledby="legend-diag-heading">
          <h3 id="legend-diag-heading">
            {csvSummary
              ? `CSV Column Awareness (${csvSummary.rowCount} rows)`
              : 'Pseudonymization Mapping Legend'}
          </h3>

          {csvSummary && (
            <div className="chips" style={{ marginTop: 0 }}>
              {csvSummary.headers.map((h, i) => {
                const name = h || `Column ${i + 1}`;
                return (
                  <span key={`${name}-${i}`} className="chip ignored">
                    {name}: {csvSummary.columnPiiCounts[name] ?? 0}
                  </span>
                );
              })}
            </div>
          )}

          {config.mode === 'pseudonym' && result.pseudonymLegend.length > 0 ? (
            <div style={{ overflowX: 'auto', maxHeight: '220px' }}>
              <table className="legend-table">
                <thead>
                  <tr>
                    <th scope="col">Placeholder</th>
                    <th scope="col">Type</th>
                    <th scope="col">Preview</th>
                    <th scope="col">Hits</th>
                  </tr>
                </thead>
                <tbody>
                  {result.pseudonymLegend.map((entry) => (
                    <tr key={entry.placeholder}>
                      <td>
                        <strong style={{ color: 'var(--aqua)' }}>{entry.placeholder}</strong>
                      </td>
                      <td>{CATEGORY_LABELS[entry.category]}</td>
                      <td>
                        <code>{entry.maskedPreview}</code>
                      </td>
                      <td>{entry.occurrences}×</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <p style={{ color: 'var(--mute)', fontSize: '0.88rem', margin: 0 }}>
              Select <strong>Pseudonymize</strong> mode above to map recurring entities
              deterministically (e.g. <code>USER_01</code>, <code>CARD_01</code>,{' '}
              <code>PAN_01</code>) across the entire document.
            </p>
          )}
        </section>
      </div>
    </main>
  );
}
