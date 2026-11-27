export type PiiCategory =
  | 'EMAIL'
  | 'PHONE'
  | 'IP'
  | 'PAN'
  | 'AADHAAR'
  | 'CREDIT_CARD';

export type RedactionMode = 'full' | 'partial' | 'pseudonym';

export type FullMaskStyle = 'typed' | 'uniform';

export interface DetectorConfig {
  enabledCategories: Record<PiiCategory, boolean>;
  mode: RedactionMode;
  fullMaskStyle: FullMaskStyle;
  strictAadhaarContext: boolean;
  verifyAadhaarVerhoeff: boolean;
}

export interface EntityMetadata {
  subtype?: string;
  luhnValid?: boolean;
  verhoeffValid?: boolean;
  cardNetwork?: string;
  panEntityType?: string;
}

export interface PiiEntity {
  id: string;
  category: PiiCategory;
  value: string;
  normalizedKey: string;
  start: number;
  end: number;
  confidence: 'high' | 'medium';
  metadata?: EntityMetadata;
}

export interface RejectedCandidate {
  value: string;
  digits: string;
  start: number;
  end: number;
  categoryAttempted: 'CREDIT_CARD' | 'AADHAAR' | 'IP';
  reason: string;
}

export interface PseudonymEntry {
  placeholder: string;
  category: PiiCategory;
  maskedPreview: string;
  occurrences: number;
}

export interface DiffSegment {
  type: 'text' | 'pii';
  original: string;
  sanitized: string;
  category?: PiiCategory;
  placeholder?: string;
  entityId?: string;
}

export interface SanitizationResult {
  originalText: string;
  sanitizedText: string;
  entities: PiiEntity[];
  rejectedCandidates: RejectedCandidate[];
  countsByCategory: Record<PiiCategory, number>;
  totalDetected: number;
  pseudonymLegend: PseudonymEntry[];
  segments: DiffSegment[];
  processingTimeMs: number;
}

export interface SampleDataset {
  id: string;
  title: string;
  format: 'txt' | 'csv';
  description: string;
  highlights: string[];
  content: string;
}

export interface PolicyPreset {
  id: string;
  name: string;
  description: string;
  recommendedMode: RedactionMode;
  fullMaskStyle: FullMaskStyle;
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

export const ALL_PII_CATEGORIES: PiiCategory[] = [
  'EMAIL',
  'PHONE',
  'IP',
  'PAN',
  'AADHAAR',
  'CREDIT_CARD',
];

export const CATEGORY_LABELS: Record<PiiCategory, string> = {
  EMAIL: 'Email',
  PHONE: 'Phone',
  IP: 'IP',
  PAN: 'PAN',
  AADHAAR: 'Aadhaar',
  CREDIT_CARD: 'Card',
};

export const DEFAULT_DETECTOR_CONFIG: DetectorConfig = {
  enabledCategories: {
    EMAIL: true,
    PHONE: true,
    IP: true,
    PAN: true,
    AADHAAR: true,
    CREDIT_CARD: true,
  },
  mode: 'full',
  fullMaskStyle: 'uniform',
  strictAadhaarContext: false,
  verifyAadhaarVerhoeff: true,
};
