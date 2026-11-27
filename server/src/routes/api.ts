import { Router } from 'express';
import {
  getGoogleIntegrationStatus,
  suggestSanitizationPolicy,
} from '../services/googleIntegration.js';

export type PiiCategory =
  | 'EMAIL'
  | 'PHONE'
  | 'IP'
  | 'PAN'
  | 'AADHAAR'
  | 'CREDIT_CARD';

export interface PolicyPreset {
  id: string;
  name: string;
  description: string;
  recommendedMode: 'full' | 'partial' | 'pseudonym';
  fullMaskStyle: 'typed' | 'uniform';
  strictAadhaarContext: boolean;
  enabledCategories: Record<PiiCategory, boolean>;
}

export interface PromptLogEntry {
  id: string;
  timestamp: string;
  stage: string;
  promptSummary: string;
  ruleOutcome: string;
  categoriesTargeted: PiiCategory[];
  author?: string;
}

export interface AuditMetadataEntry {
  id: string;
  timestamp: string;
  mode: 'full' | 'partial' | 'pseudonym';
  presetId: string;
  totalDetected: number;
  luhnRejectedCount: number;
  countsByCategory: Record<PiiCategory, number>;
  inputFormat: 'txt' | 'csv';
}

const VALID_CATEGORIES = new Set<PiiCategory>([
  'EMAIL',
  'PHONE',
  'IP',
  'PAN',
  'AADHAAR',
  'CREDIT_CARD',
]);

export const POLICY_PRESETS: PolicyPreset[] = [
  {
    id: 'dpdp-strict',
    name: 'DPDP / Compliance Full Redact',
    description: 'Masks all 6 PII categories with typed [REDACTED_*] blocks for external sharing.',
    recommendedMode: 'full',
    fullMaskStyle: 'typed',
    strictAadhaarContext: false,
    enabledCategories: {
      EMAIL: true,
      PHONE: true,
      IP: true,
      PAN: true,
      AADHAAR: true,
      CREDIT_CARD: true,
    },
  },
  {
    id: 'support-verify',
    name: 'Support & Audit Verification',
    description: 'Partial masking retaining last 4 digits/domain hints for agent cross-checking.',
    recommendedMode: 'partial',
    fullMaskStyle: 'typed',
    strictAadhaarContext: false,
    enabledCategories: {
      EMAIL: true,
      PHONE: true,
      IP: true,
      PAN: true,
      AADHAAR: true,
      CREDIT_CARD: true,
    },
  },
  {
    id: 'llm-pseudonym',
    name: 'LLM-Safe Pseudonymization',
    description: 'Deterministic placeholders (USER_01, CARD_01, PAN_01) preserving entity relationships.',
    recommendedMode: 'pseudonym',
    fullMaskStyle: 'typed',
    strictAadhaarContext: false,
    enabledCategories: {
      EMAIL: true,
      PHONE: true,
      IP: true,
      PAN: true,
      AADHAAR: true,
      CREDIT_CARD: true,
    },
  },
  {
    id: 'financial-pci',
    name: 'PCI-DSS & Indian KYC Focus',
    description: 'Targets payment cards (Luhn-verified), PAN, Aadhaar (strict context), and emails.',
    recommendedMode: 'partial',
    fullMaskStyle: 'typed',
    strictAadhaarContext: true,
    enabledCategories: {
      EMAIL: true,
      PHONE: false,
      IP: false,
      PAN: true,
      AADHAAR: true,
      CREDIT_CARD: true,
    },
  },
];

const INITIAL_PROMPT_LOGS: PromptLogEntry[] = [
  {
    id: 'pl-1',
    timestamp: '2026-11-27T08:15:00Z',
    stage: '1. Planning & Scope',
    promptSummary:
      'Shared the PromptWars × NIAT Pune cybersecurity brief to architect a 100% client-side PII sanitization tool with zero raw PII transmission.',
    ruleOutcome:
      'Pure browser-local detection/redaction engine paired with an isolated metadata-only Express API guarded by zeroPiiGuard.',
    categoriesTargeted: ['EMAIL', 'PHONE', 'IP', 'PAN', 'AADHAAR', 'CREDIT_CARD'],
    author: 'Claude + Team',
  },
  {
    id: 'pl-2',
    timestamp: '2026-11-27T08:30:00Z',
    stage: '2-4. Aurora UI, Variable Type & 3D Cube',
    promptSummary:
      'Designed deep-violet aurora theme (#0d0626, #3df2d0, #ffd23f), interactive kinetic Bricolage Grotesque headline, and 3D hover cube; removed custom cursor and particle trail.',
    ruleOutcome:
      'Built responsive GPU-friendly hero, prefers-reduced-motion fallback, and high-contrast pill controls.',
    categoriesTargeted: ['EMAIL', 'PHONE', 'IP', 'PAN', 'AADHAAR', 'CREDIT_CARD'],
    author: 'UI Design Iteration',
  },
  {
    id: 'pl-3',
    timestamp: '2026-11-27T09:00:00Z',
    stage: '5-6. Luhn + Verhoeff & Safe Diff Rendering',
    promptSummary:
      'Added Luhn Mod-10 card validation, UIDAI Verhoeff Aadhaar checksum, single-pass overlap resolution, text-node-only diff rendering (no innerHTML XSS), and RFC 4180 CSV awareness.',
    ruleOutcome:
      'Eliminated false positives on non-Luhn order IDs (1234 5678 9012 3456) and invalid Aadhaar checksums (2345 6789 0123).',
    categoriesTargeted: ['CREDIT_CARD', 'AADHAAR', 'PAN', 'IP', 'PHONE', 'EMAIL'],
    author: 'Security Engineering',
  },
  {
    id: 'pl-4',
    timestamp: '2026-11-27T09:30:00Z',
    stage: '7. Full-Stack Integration & Google Services',
    promptSummary:
      'Integrated the shield UI into React + TypeScript + Express metadata API with Google Fonts and optional Gemini/GCP non-PII policy assistance.',
    ruleOutcome:
      'Verified client/server unit tests, CSV preservation, deterministic pseudonymization, and HTTP 400 PII-egress blocking.',
    categoriesTargeted: ['EMAIL', 'PHONE', 'IP', 'PAN', 'AADHAAR', 'CREDIT_CARD'],
    author: 'Full-Stack Integration',
  },
];

export function createApiRouter(): Router {
  const router = Router();
  const promptLogs: PromptLogEntry[] = [...INITIAL_PROMPT_LOGS];
  const auditMetadata: AuditMetadataEntry[] = [];

  router.get('/health', (_req, res) => {
    res.json({
      status: 'ok',
      service: 'aegis-pii-metadata-api',
      zeroPiiTransmissionEnforced: true,
      googleServices: getGoogleIntegrationStatus(),
      timestamp: new Date().toISOString(),
    });
  });

  router.get('/presets', (_req, res) => {
    res.json({ presets: POLICY_PRESETS });
  });

  router.get('/prompt-log', (_req, res) => {
    res.json({ logs: promptLogs });
  });

  router.post('/prompt-log', (req, res) => {
    const { stage, promptSummary, ruleOutcome, categoriesTargeted, author } =
      req.body as Partial<PromptLogEntry>;

    if (
      typeof stage !== 'string' ||
      !stage.trim() ||
      typeof promptSummary !== 'string' ||
      !promptSummary.trim() ||
      typeof ruleOutcome !== 'string' ||
      !ruleOutcome.trim()
    ) {
      res.status(400).json({
        error: 'VALIDATION_ERROR',
        message: 'stage, promptSummary, and ruleOutcome are required non-empty strings.',
      });
      return;
    }

    const sanitizedCategories = Array.isArray(categoriesTargeted)
      ? categoriesTargeted.filter((c): c is PiiCategory => VALID_CATEGORIES.has(c))
      : [];

    const entry: PromptLogEntry = {
      id: `pl-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
      timestamp: new Date().toISOString(),
      stage: stage.trim().slice(0, 80),
      promptSummary: promptSummary.trim().slice(0, 600),
      ruleOutcome: ruleOutcome.trim().slice(0, 400),
      categoriesTargeted: sanitizedCategories,
      author: typeof author === 'string' && author.trim() ? author.trim().slice(0, 60) : 'Operator',
    };

    promptLogs.unshift(entry);
    if (promptLogs.length > 50) {
      promptLogs.length = 50;
    }

    res.status(201).json({ entry });
  });

  router.get('/audit-metadata', (_req, res) => {
    res.json({ records: auditMetadata });
  });

  router.post('/audit-metadata', (req, res) => {
    const { mode, presetId, totalDetected, luhnRejectedCount, countsByCategory, inputFormat } =
      req.body as Partial<AuditMetadataEntry>;

    if (
      (mode !== 'full' && mode !== 'partial' && mode !== 'pseudonym') ||
      typeof presetId !== 'string' ||
      typeof totalDetected !== 'number' ||
      typeof luhnRejectedCount !== 'number' ||
      (inputFormat !== 'txt' && inputFormat !== 'csv') ||
      typeof countsByCategory !== 'object' ||
      countsByCategory === null
    ) {
      res.status(400).json({
        error: 'VALIDATION_ERROR',
        message: 'Invalid anonymized audit metadata payload.',
      });
      return;
    }

    const cleanCounts: Record<PiiCategory, number> = {
      EMAIL: Number(countsByCategory.EMAIL ?? 0) || 0,
      PHONE: Number(countsByCategory.PHONE ?? 0) || 0,
      IP: Number(countsByCategory.IP ?? 0) || 0,
      PAN: Number(countsByCategory.PAN ?? 0) || 0,
      AADHAAR: Number(countsByCategory.AADHAAR ?? 0) || 0,
      CREDIT_CARD: Number(countsByCategory.CREDIT_CARD ?? 0) || 0,
    };

    const record: AuditMetadataEntry = {
      id: `aud-${Date.now()}`,
      timestamp: new Date().toISOString(),
      mode,
      presetId: presetId.slice(0, 50),
      totalDetected: Math.max(0, Math.floor(totalDetected)),
      luhnRejectedCount: Math.max(0, Math.floor(luhnRejectedCount)),
      countsByCategory: cleanCounts,
      inputFormat,
    };

    auditMetadata.unshift(record);
    if (auditMetadata.length > 50) {
      auditMetadata.length = 50;
    }

    res.status(201).json({ record });
  });

  router.post('/policy-assist', async (req, res) => {
    const { useCase } = req.body as { useCase?: unknown };
    if (typeof useCase !== 'string' || !useCase.trim()) {
      res.status(400).json({
        error: 'VALIDATION_ERROR',
        message: 'Provide a short non-PII workflow description in useCase.',
      });
      return;
    }

    const suggestion = await suggestSanitizationPolicy(useCase.trim());
    res.json({ suggestion });
  });

  return router;
}
