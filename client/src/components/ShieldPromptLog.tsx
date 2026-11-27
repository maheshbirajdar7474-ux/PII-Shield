import React, { useState } from 'react';
import {
  ALL_PII_CATEGORIES,
  CATEGORY_LABELS,
  PiiCategory,
  PolicyPreset,
  PromptLogEntry,
} from '../engine';
import {
  PolicySuggestion,
  requestPolicySuggestion,
  submitPromptLog,
} from '../services/apiClient';

interface ShieldPromptLogProps {
  logs: PromptLogEntry[];
  presets: PolicyPreset[];
  onAppendLog: (entry: PromptLogEntry) => void;
  onApplyPreset: (preset: PolicyPreset) => void;
}

export function ShieldPromptLog({
  logs,
  presets,
  onAppendLog,
  onApplyPreset,
}: ShieldPromptLogProps) {
  const [stage, setStage] = useState('');
  const [promptSummary, setPromptSummary] = useState('');
  const [ruleOutcome, setRuleOutcome] = useState('');
  const [selectedCats, setSelectedCats] = useState<PiiCategory[]>(['EMAIL', 'CREDIT_CARD']);
  const [logStatus, setLogStatus] = useState<string | null>(null);

  const [useCase, setUseCase] = useState('');
  const [suggestion, setSuggestion] = useState<PolicySuggestion | null>(null);
  const [assistErr, setAssistErr] = useState<string | null>(null);

  const handleAddLog = async (e: React.FormEvent) => {
    e.preventDefault();
    setLogStatus(null);
    if (!stage.trim() || !promptSummary.trim() || !ruleOutcome.trim()) {
      setLogStatus('Please fill in stage, prompt summary, and rule outcome.');
      return;
    }

    const res = await submitPromptLog({
      stage: stage.trim(),
      promptSummary: promptSummary.trim(),
      ruleOutcome: ruleOutcome.trim(),
      categoriesTargeted: selectedCats,
      author: 'Hackathon Team',
    });

    if (!res.ok || !res.entry) {
      setLogStatus(res.error ?? 'Blocked by zero-PII guard.');
      return;
    }

    onAppendLog(res.entry);
    setStage('');
    setPromptSummary('');
    setRuleOutcome('');
    setLogStatus('Saved anonymized prompt log entry.');
  };

  const handleAssist = async (e: React.FormEvent) => {
    e.preventDefault();
    setAssistErr(null);
    setSuggestion(null);
    if (!useCase.trim()) return;

    const res = await requestPolicySuggestion(useCase.trim());
    if (!res.ok || !res.suggestion) {
      setAssistErr(res.error ?? 'Could not get policy suggestion.');
      return;
    }
    setSuggestion(res.suggestion);
  };

  return (
    <section id="prompt-log" className="prompt-section" aria-labelledby="prompt-log-heading">
      <div className="glass-panel" style={{ marginTop: 0 }}>
        <h2 id="prompt-log-heading" style={{ marginBottom: '0.5rem' }}>
          Prompt Log &amp; Isolated Policy Advisor
        </h2>
        <p style={{ color: 'var(--mute)', marginTop: 0, fontSize: '0.92rem' }}>
          Tracks prompt iterations and rule decisions. Backend routes accept strictly non-PII
          metadata and reject any raw PII payload with HTTP 400.
        </p>

        {/* Non-PII Policy Advisor */}
        <form onSubmit={(e) => void handleAssist(e)} className="actions" style={{ marginBottom: '1rem' }}>
          <label htmlFor="policy-usecase-input" className="lbl" style={{ marginBottom: 0 }}>
            Workflow advisor (no raw PII):
          </label>
          <input
            id="policy-usecase-input"
            type="text"
            className="field-input"
            style={{ flex: '1 1 280px' }}
            value={useCase}
            onChange={(e) => setUseCase(e.target.value)}
            placeholder="e.g., Sharing anonymized support tickets with an LLM"
          />
          <button type="submit" className="btn sm">
            <span>Recommend mode</span>
          </button>
        </form>

        {assistErr && (
          <p role="alert" className="msg" style={{ color: 'var(--hot)', marginBottom: '0.8rem' }}>
            {assistErr}
          </p>
        )}

        {suggestion && (
          <div className="prompt-card" style={{ marginBottom: '1rem' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', gap: '1rem', flexWrap: 'wrap', alignItems: 'center' }}>
              <div>
                <strong style={{ color: 'var(--aqua)' }}>
                  Suggested: {suggestion.recommendedPresetId} ({suggestion.recommendedMode})
                </strong>
                <div style={{ fontSize: '0.88rem', color: 'var(--mute)' }}>{suggestion.rationale}</div>
              </div>
              <button
                type="button"
                className="btn sm"
                onClick={() => {
                  const found = presets.find((p) => p.id === suggestion.recommendedPresetId);
                  if (found) onApplyPreset(found);
                }}
              >
                <span>Apply preset</span>
              </button>
            </div>
          </div>
        )}

        <div className="glass-grid">
          <form onSubmit={(e) => void handleAddLog(e)} className="prompt-card" style={{ display: 'flex', flexDirection: 'column', gap: '0.65rem' }}>
            <h3 style={{ marginBottom: 0 }}>Record Rule / Prompt Iteration</h3>
            <label className="lbl" htmlFor="pl-stage">
              Iteration Stage
            </label>
            <input
              id="pl-stage"
              type="text"
              className="field-input"
              value={stage}
              onChange={(e) => setStage(e.target.value)}
              placeholder="e.g., Aadhaar Verhoeff Check"
            />
            <label className="lbl" htmlFor="pl-summary">
              Prompt / Design Instruction
            </label>
            <textarea
              id="pl-summary"
              rows={3}
              value={promptSummary}
              onChange={(e) => setPromptSummary(e.target.value)}
              placeholder="Describe rule or prompt iteration (no raw PII)..."
            />
            <label className="lbl" htmlFor="pl-outcome">
              Rule / Implementation Outcome
            </label>
            <input
              id="pl-outcome"
              type="text"
              className="field-input"
              value={ruleOutcome}
              onChange={(e) => setRuleOutcome(e.target.value)}
              placeholder="e.g., Filtered invalid 12-digit IDs"
            />
            <div className="toggle-row">
              {ALL_PII_CATEGORIES.map((cat) => {
                const active = selectedCats.includes(cat);
                return (
                  <label key={cat} className={`filter-pill ${active ? 'active' : ''}`}>
                    <input
                      type="checkbox"
                      checked={active}
                      onChange={() =>
                        setSelectedCats((prev) =>
                          prev.includes(cat) ? prev.filter((c) => c !== cat) : [...prev, cat]
                        )
                      }
                    />
                    <span>{CATEGORY_LABELS[cat]}</span>
                  </label>
                );
              })}
            </div>
            {logStatus && (
              <p className="msg" role="status" style={{ margin: 0 }}>
                {logStatus}
              </p>
            )}
            <button type="submit" className="btn sm">
              <span>Add to Prompt Log</span>
            </button>
          </form>

          <div className="diag-list" style={{ maxHeight: '420px' }}>
            {logs.map((log) => (
              <article key={log.id} className="prompt-card">
                <div style={{ display: 'flex', justifyContent: 'space-between', gap: '0.5rem', flexWrap: 'wrap', fontSize: '0.85rem' }}>
                  <strong style={{ color: 'var(--aqua)' }}>{log.stage}</strong>
                  <span style={{ color: 'var(--mute)' }}>{log.author ?? 'Team'}</span>
                </div>
                <p style={{ margin: '0.35rem 0', fontSize: '0.9rem' }}>{log.promptSummary}</p>
                <div style={{ fontSize: '0.83rem', color: 'var(--sun)' }}>
                  Outcome: {log.ruleOutcome}
                </div>
              </article>
            ))}
          </div>
        </div>
      </div>
    </section>
  );
}
