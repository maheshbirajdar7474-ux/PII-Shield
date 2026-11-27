import { PolicyPreset, PromptLogEntry, SampleDataset } from './types';

export const SAMPLE_DATASETS: SampleDataset[] = [
  {
    id: 'shield-support-ticket',
    title: 'Support Ticket #4821 (PII Shield Sample)',
    format: 'txt',
    description:
      'Original noisy support ticket with recurring case-variant emails, Indian phones, PAN, Verhoeff-valid Aadhaar, Luhn-valid Visa/Mastercard, and a non-Luhn order ref.',
    highlights: [
      'Luhn-valid cards vs. non-Luhn order ref (1234 5678 9012 3456)',
      'Verhoeff-valid Aadhaar (2345 6789 0124)',
      'Case-variant recurring emails for Pseudonymize mode',
    ],
    content: [
      'Support ticket #4821 – escalated by Priya Sharma',
      'Contact: priya.sharma@acme-corp.in / alt: Priya.Sharma@acme-corp.in, phone +91 98765 43210',
      'Customer PAN ABCDE1234F, Aadhaar 2345 6789 0124 (KYC pending)',
      'Paid with card 4111 1111 1111 1111 (exp 08/28). Retry card 5555-5555-5555-4444 also failed.',
      'Order ref 1234 5678 9012 3456 is NOT a card – just an order number.',
      'Login from 192.168.1.45 and 10.0.0.7, then 203.0.113.9 at 02:14 UTC.',
      'Escalate to ravi.k@acme-corp.in or call 9123456780.',
    ].join('\n'),
  },
  {
    id: 'multi-format-logs',
    title: 'Security Logs & IPv6 Showcase (.txt)',
    format: 'txt',
    description:
      'Includes IPv4, IPv6, international phone numbers, app version tags (v2.4.10.1), invalid IPv4 (999.12.0.1), and invalid Aadhaar checksum.',
    highlights: [
      'IPv6 + IPv4 vs version tags',
      'International +1 / +44 phones',
      'Invalid Verhoeff & non-Luhn decoys',
    ],
    content: `=== [GATEWAY AUDIT LOG] ===
Timestamp: 2026-11-27T09:42:15Z | Build: v2.4.10.1
Reporter: Aarav Kulkarni <aarav.kulkarni@fintech-pune.in>
Alternate Contact: +91 98230 41290 | Backup US Desk: +1 (415) 555-0192
Client IP: 103.24.185.42 | IPv6 Node: 2001:0db8:85a3:0000:0000:8a2e:0370:7334
Rejected Diagnostic IP: 999.12.0.1 | Invalid Aadhaar Checksum: 2345 6789 0123
PAN: BNZPM2501K | Valid Aadhaar: 2345 6789 0124
Visa (Luhn Valid): 4532-0151-2830-0362 | Non-Luhn Settlement Ref: 4111-1111-1111-1112`,
  },
  {
    id: 'clinical-notes',
    title: 'Clinical Triage & Discharge Note (.txt)',
    format: 'txt',
    description:
      'Hospital intake note with patient Aadhaar, insurance card, guardian contact, and EHR terminal IPs.',
    highlights: ['HIPAA/DPDP identifiers', 'Luhn-valid card + non-Luhn UHID'],
    content: `CLINICAL INTAKE SUMMARY — WARD 4B
Patient Name: Meera Joshi | UHID Reference: 1122-3344-5566-7788 (Non-Luhn Hospital ID)
Aadhaar KYC: 2345-6789-0124 | PAN (Billing): AFZPK7190K
Emergency Contact: +91 98111 22334 (meera.joshi.family@outlook.com)
EHR Terminal IP: 10.42.19.104 | IPv6 Audit Node: fe80::1ff:fe23:4567:890a
Copay Visa Card: 4111 1111 1111 1111

Notes:
Discharged stable. Follow-up lab report dispatched to meera.joshi.family@outlook.com.`,
  },
  {
    id: 'csv-customer-export',
    title: 'Customer Transactions Export (.csv)',
    format: 'csv',
    description:
      'Structured CSV export with quoted fields, commas inside notes, valid cards, non-Luhn order IDs, PAN, and Aadhaar.',
    highlights: ['CSV column awareness', 'Preserves quoted commas', 'Cross-row pseudonym consistency'],
    content: `customer_name,email,phone,pan,aadhaar,card_or_order_id,source_ip,notes
"Sharma, Ananya",ananya.sharma@niat.edu.in,+91 98450 11223,ABCPS1234N,2345 6789 0124,4532015128300362,172.16.40.12,"Paid via Visa, confirmed"
"Verma, Kabir",kabir.verma@corp.io,+1 (650) 555-0148,DELPV9012M,2345-6789-0124,4111-1111-1111-1112,2001:db8::42,"Order ID failed Luhn (preserve!)"
"Sharma, Ananya",ananya.sharma@niat.edu.in,+91-98450-11223,ABCPS1234N,2345 6789 0124,5105105105105100,172.16.40.12,"Repeat customer, Mastercard"`,
  },
];

export const BUILTIN_POLICY_PRESETS: PolicyPreset[] = [
  {
    id: 'dpdp-strict',
    name: 'Full Mask (DPDP / Default)',
    description: 'Replaces all detected PII with fixed [REDACTED] blocks.',
    recommendedMode: 'full',
    fullMaskStyle: 'uniform',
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
    name: 'Partial Mask (Audit Verify)',
    description: 'Retains last 4 digits and domain hints for agent cross-checking.',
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
    name: 'Consistent Pseudonymization',
    description: 'Deterministic placeholders (USER_01, CARD_01, PAN_01) across the document.',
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
];

export const DEFAULT_PROMPT_LOGS: PromptLogEntry[] = [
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
