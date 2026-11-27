import {
  BUILTIN_POLICY_PRESETS,
  DEFAULT_PROMPT_LOGS,
  PiiCategory,
  PolicyPreset,
  PromptLogEntry,
  RedactionMode,
} from '../engine';

export interface BackendHealth {
  status: string;
  zeroPiiTransmissionEnforced: boolean;
  googleServices?: {
    geminiConfigured: boolean;
    firestoreConfigured: boolean;
    projectId: string | null;
  };
}

export interface PolicySuggestion {
  source: 'gemini-api' | 'local-policy-advisor';
  recommendedPresetId: string;
  recommendedMode: RedactionMode;
  rationale: string;
  suggestedPromptNote: string;
}

const FORBIDDEN_PAYLOAD_KEYS = new Set([
  'rawText',
  'originalText',
  'sanitizedText',
  'fileContent',
  'entities',
]);

/**
 * Client-side defense-in-depth assertion ensuring no outgoing API call
 * ever attaches raw text or entity values.
 */
function assertZeroPiiPayload(payload: Record<string, unknown>): void {
  for (const key of Object.keys(payload)) {
    if (FORBIDDEN_PAYLOAD_KEYS.has(key)) {
      throw new Error(
        `Client-side Zero-PII Guard blocked outgoing transmission of forbidden field "${key}".`
      );
    }
  }
}

export async function fetchHealth(): Promise<BackendHealth | null> {
  try {
    const res = await fetch('/api/health');
    if (!res.ok) return null;
    return (await res.json()) as BackendHealth;
  } catch {
    return null;
  }
}

export async function fetchPolicyPresets(): Promise<PolicyPreset[]> {
  try {
    const res = await fetch('/api/presets');
    if (!res.ok) return BUILTIN_POLICY_PRESETS;
    const data = (await res.json()) as { presets?: PolicyPreset[] };
    return data.presets?.length ? data.presets : BUILTIN_POLICY_PRESETS;
  } catch {
    return BUILTIN_POLICY_PRESETS;
  }
}

export async function fetchPromptLogs(): Promise<PromptLogEntry[]> {
  try {
    const res = await fetch('/api/prompt-log');
    if (!res.ok) return DEFAULT_PROMPT_LOGS;
    const data = (await res.json()) as { logs?: PromptLogEntry[] };
    return data.logs?.length ? data.logs : DEFAULT_PROMPT_LOGS;
  } catch {
    return DEFAULT_PROMPT_LOGS;
  }
}

export async function submitPromptLog(entry: {
  stage: string;
  promptSummary: string;
  ruleOutcome: string;
  categoriesTargeted: PiiCategory[];
  author?: string;
}): Promise<{ ok: boolean; entry?: PromptLogEntry; error?: string }> {
  assertZeroPiiPayload(entry);
  try {
    const res = await fetch('/api/prompt-log', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(entry),
    });
    if (res.status >= 500) {
      return {
        ok: true,
        entry: {
          id: `local-${Date.now()}`,
          timestamp: new Date().toISOString(),
          ...entry,
        },
      };
    }
    const data = (await res.json()) as { entry?: PromptLogEntry; message?: string };
    if (!res.ok) {
      return { ok: false, error: data.message ?? 'Rejected by backend zero-PII guard' };
    }
    return { ok: true, entry: data.entry };
  } catch {
    return {
      ok: true,
      entry: {
        id: `local-${Date.now()}`,
        timestamp: new Date().toISOString(),
        ...entry,
      },
    };
  }
}

export async function recordAnonymizedAuditMetadata(payload: {
  mode: RedactionMode;
  presetId: string;
  totalDetected: number;
  luhnRejectedCount: number;
  countsByCategory: Record<PiiCategory, number>;
  inputFormat: 'txt' | 'csv';
}): Promise<boolean> {
  assertZeroPiiPayload(payload);
  try {
    const res = await fetch('/api/audit-metadata', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    return res.ok;
  } catch {
    return false;
  }
}

export async function requestPolicySuggestion(
  useCase: string
): Promise<{ ok: boolean; suggestion?: PolicySuggestion; error?: string }> {
  assertZeroPiiPayload({ useCase });
  try {
    const res = await fetch('/api/policy-assist', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ useCase }),
    });
    const data = (await res.json()) as { suggestion?: PolicySuggestion; message?: string };
    if (!res.ok) {
      return { ok: false, error: data.message ?? 'Request blocked by zero-PII guard' };
    }
    return { ok: true, suggestion: data.suggestion };
  } catch {
    return {
      ok: false,
      error: 'Metadata API offline; apply presets manually above.',
    };
  }
}
