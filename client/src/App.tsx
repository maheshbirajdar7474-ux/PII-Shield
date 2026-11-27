import { useEffect, useMemo, useState } from 'react';
import {
  BUILTIN_POLICY_PRESETS,
  DEFAULT_DETECTOR_CONFIG,
  DEFAULT_PROMPT_LOGS,
  DetectorConfig,
  FullMaskStyle,
  PiiCategory,
  PolicyPreset,
  PromptLogEntry,
  RedactionMode,
  sanitizeCsvDocument,
  sanitizeText,
} from './engine';
import {
  BackendHealth,
  fetchHealth,
  fetchPolicyPresets,
  fetchPromptLogs,
  recordAnonymizedAuditMetadata,
} from './services/apiClient';
import { ShieldHero } from './components/ShieldHero';
import { ShieldSanitizer } from './components/ShieldSanitizer';
import { ShieldPromptLog } from './components/ShieldPromptLog';

export function App() {
  const [rawText, setRawText] = useState<string>('');
  const [inputFormat, setInputFormat] = useState<'txt' | 'csv'>('txt');
  const [fileName, setFileName] = useState<string>('input.txt');
  const [config, setConfig] = useState<DetectorConfig>(DEFAULT_DETECTOR_CONFIG);
  const [showPromptLog, setShowPromptLog] = useState<boolean>(false);

  const [presets, setPresets] = useState<PolicyPreset[]>(BUILTIN_POLICY_PRESETS);
  const [promptLogs, setPromptLogs] = useState<PromptLogEntry[]>(DEFAULT_PROMPT_LOGS);
  const [backendHealth, setBackendHealth] = useState<BackendHealth | null>(null);

  useEffect(() => {
    let active = true;
    void (async () => {
      const [health, remotePresets, remoteLogs] = await Promise.all([
        fetchHealth(),
        fetchPolicyPresets(),
        fetchPromptLogs(),
      ]);
      if (!active) return;
      setBackendHealth(health);
      setPresets(remotePresets);
      setPromptLogs(remoteLogs);
    })();
    return () => {
      active = false;
    };
  }, []);

  const { result, csvSummary } = useMemo(() => {
    if (inputFormat === 'csv') {
      const summary = sanitizeCsvDocument(rawText, config);
      return { result: summary.combinedResult, csvSummary: summary };
    }
    return { result: sanitizeText(rawText, config), csvSummary: null };
  }, [rawText, inputFormat, config]);

  useEffect(() => {
    if (!backendHealth || result.totalDetected === 0) return;
    const timer = setTimeout(() => {
      void recordAnonymizedAuditMetadata({
        mode: config.mode,
        presetId: config.mode,
        totalDetected: result.totalDetected,
        luhnRejectedCount: result.rejectedCandidates.length,
        countsByCategory: result.countsByCategory,
        inputFormat,
      });
    }, 800);
    return () => clearTimeout(timer);
  }, [
    backendHealth,
    config.mode,
    result.totalDetected,
    result.rejectedCandidates.length,
    result.countsByCategory,
    inputFormat,
  ]);

  const handleApplyPreset = (preset: PolicyPreset) => {
    setConfig((prev) => ({
      ...prev,
      enabledCategories: { ...preset.enabledCategories },
      mode: preset.recommendedMode,
      fullMaskStyle: preset.fullMaskStyle,
      strictAadhaarContext: preset.strictAadhaarContext,
    }));
  };

  return (
    <>
      <a className="skip" href="#tool">
        Skip to the tool
      </a>
      <div className="aurora" aria-hidden="true">
        <i className="blob a" />
        <i className="blob b" />
        <i className="blob c" />
      </div>

      <nav className="topbar" aria-label="Site navigation">
        <a className="brand-mark" href="#top">
          <span className="brand-dot" aria-hidden="true" />
          <span className="brand-name">CipherVeil</span>
          <span className="brand-sub">· Privacy Studio</span>
        </a>
        <div className="topbar-links">
          <a href="#tool">Sanitizer</a>
          <button
            type="button"
            onClick={() => setShowPromptLog((prev) => !prev)}
          >
            Prompt Log ({promptLogs.length})
          </button>
        </div>
      </nav>

      <ShieldHero backendConnected={Boolean(backendHealth)} />

      <ShieldSanitizer
        rawText={rawText}
        fileName={fileName}
        inputFormat={inputFormat}
        config={config}
        result={result}
        csvSummary={csvSummary}
        onChangeText={setRawText}
        onLoadFile={(content, name, format) => {
          setRawText(content);
          setFileName(name);
          setInputFormat(format);
        }}
        onClear={() => {
          setRawText('');
          setFileName('input.txt');
          setInputFormat('txt');
        }}
        onChangeMode={(mode: RedactionMode) =>
          setConfig((prev) => ({ ...prev, mode }))
        }
        onChangeFullMaskStyle={(fullMaskStyle: FullMaskStyle) =>
          setConfig((prev) => ({ ...prev, fullMaskStyle }))
        }
        onToggleCategory={(category: PiiCategory) =>
          setConfig((prev) => ({
            ...prev,
            enabledCategories: {
              ...prev.enabledCategories,
              [category]: !prev.enabledCategories[category],
            },
          }))
        }
        onToggleVerhoeff={() =>
          setConfig((prev) => ({
            ...prev,
            verifyAadhaarVerhoeff: !prev.verifyAadhaarVerhoeff,
          }))
        }
      />

      {showPromptLog && (
        <ShieldPromptLog
          logs={promptLogs}
          presets={presets}
          onAppendLog={(entry) => setPromptLogs((prev) => [entry, ...prev])}
          onApplyPreset={handleApplyPreset}
        />
      )}

      <footer>
        <strong>CipherVeil</strong> · Runs locally · Zero raw PII network egress ·{' '}
        <button
          type="button"
          className="footer-link"
          aria-expanded={showPromptLog}
          onClick={() => setShowPromptLog((prev) => !prev)}
        >
          {showPromptLog ? 'Hide prompt log' : `Prompt log (${promptLogs.length})`}
        </button>
      </footer>
    </>
  );
}

export default App;
