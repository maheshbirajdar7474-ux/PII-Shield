export interface GoogleIntegrationStatus {
  geminiConfigured: boolean;
  firestoreConfigured: boolean;
  projectId: string | null;
  isolationPolicy: string;
}

export interface PolicySuggestionResult {
  source: 'gemini-api' | 'local-policy-advisor';
  recommendedPresetId: string;
  recommendedMode: 'full' | 'partial' | 'pseudonym';
  rationale: string;
  suggestedPromptNote: string;
}

export function getGoogleIntegrationStatus(): GoogleIntegrationStatus {
  return {
    geminiConfigured: Boolean(process.env.GEMINI_API_KEY),
    firestoreConfigured: Boolean(
      process.env.GOOGLE_CLOUD_PROJECT && process.env.FIRESTORE_COLLECTION_PREFIX
    ),
    projectId: process.env.GOOGLE_CLOUD_PROJECT ?? null,
    isolationPolicy:
      'Optional Google Cloud / Gemini integration is strictly scoped to anonymized policy advice and metadata; raw user PII never leaves the browser.',
  };
}

/**
 * Generates non-PII policy configuration guidance from a short high-level use-case
 * description (e.g., "sharing support tickets with LLM"). Raw PII is already blocked
 * by zeroPiiGuard before reaching this service.
 */
export async function suggestSanitizationPolicy(
  useCaseDescription: string
): Promise<PolicySuggestionResult> {
  const lower = useCaseDescription.toLowerCase();
  const apiKey = process.env.GEMINI_API_KEY;

  if (apiKey) {
    try {
      const response = await fetch(
        `https://generativelanguage.googleapis.com/v1beta/models/gemini-2.0-flash:generateContent?key=${encodeURIComponent(
          apiKey
        )}`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            contents: [
              {
                parts: [
                  {
                    text: `You are a data-privacy policy advisor. Recommend one preset id from [dpdp-strict, support-verify, llm-pseudonym, financial-pci] and one mode from [full, partial, pseudonym] for this non-sensitive workflow description: "${useCaseDescription.slice(
                      0,
                      200
                    )}". Reply as compact JSON with keys: recommendedPresetId, recommendedMode, rationale, suggestedPromptNote.`,
                  },
                ],
              },
            ],
          }),
        }
      );

      if (response.ok) {
        const json = (await response.json()) as {
          candidates?: Array<{ content?: { parts?: Array<{ text?: string }> } }>;
        };
        const rawText = json.candidates?.[0]?.content?.parts?.[0]?.text ?? '';
        const cleaned = rawText.replace(/```json|```/g, '').trim();
        const parsed = JSON.parse(cleaned) as Partial<PolicySuggestionResult>;
        if (parsed.recommendedPresetId && parsed.recommendedMode && parsed.rationale) {
          return {
            source: 'gemini-api',
            recommendedPresetId: parsed.recommendedPresetId,
            recommendedMode: parsed.recommendedMode,
            rationale: parsed.rationale,
            suggestedPromptNote:
              parsed.suggestedPromptNote ??
              `Configured ${parsed.recommendedMode} redaction via Gemini policy advisor.`,
          };
        }
      }
    } catch {
      // Fall back cleanly to deterministic local policy advisor
    }
  }

  if (lower.includes('llm') || lower.includes('ai') || lower.includes('model') || lower.includes('prompt')) {
    return {
      source: 'local-policy-advisor',
      recommendedPresetId: 'llm-pseudonym',
      recommendedMode: 'pseudonym',
      rationale:
        'Consistent pseudonymization preserves conversational/entity links (USER_01, CARD_01, PAN_01) for AI analysis without exposing real identities.',
      suggestedPromptNote:
        'Applied deterministic entity pseudonymization before LLM prompt handoff.',
    };
  }

  if (lower.includes('support') || lower.includes('ticket') || lower.includes('verify')) {
    return {
      source: 'local-policy-advisor',
      recommendedPresetId: 'support-verify',
      recommendedMode: 'partial',
      rationale:
        'Partial masking keeps last 4 digits and domain hints so agents can confirm identity without viewing full credentials.',
      suggestedPromptNote:
        'Enabled partial masking for support verification workflows.',
    };
  }

  if (lower.includes('bank') || lower.includes('pci') || lower.includes('kyc') || lower.includes('finance')) {
    return {
      source: 'local-policy-advisor',
      recommendedPresetId: 'financial-pci',
      recommendedMode: 'partial',
      rationale:
        'PCI-DSS & Indian KYC policy enforces strict Luhn card checks, PAN masking, and contextual Aadhaar protection.',
      suggestedPromptNote:
        'Activated strict Aadhaar context + Luhn card verification for financial logs.',
    };
  }

  return {
    source: 'local-policy-advisor',
    recommendedPresetId: 'dpdp-strict',
    recommendedMode: 'full',
    rationale:
      'Full typed redaction ([REDACTED_*]) provides maximum protection for public sharing, exports, or compliance archives.',
    suggestedPromptNote:
      'Selected DPDP strict full redaction across all six PII categories.',
  };
}
