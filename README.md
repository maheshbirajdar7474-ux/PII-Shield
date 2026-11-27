# AegisPII — Zero-Transmission Browser PII Data Sanitization Tool

Built for **PromptWars × NIAT Pune — Cybersecurity & Data Privacy**.

AegisPII is a privacy-first, WCAG-AA accessible web application that detects, validates, highlights, and sanitizes sensitive PII **100% locally in the browser**. Raw user text, `.txt`/`.csv` uploads, and detected entity values **never leave browser memory**.

---

## Architecture & Zero-PII Isolation Guarantee

```text
┌─────────────────────────────────────────────────────────────────────────┐
│ BROWSER (100% Client-Side PII Engine — Zero External PII Transmission)  │
│                                                                         │
│  Input (.txt/.csv/Paste) ─▶ Detector (Email, Phone, IPv4/6, PAN,        │
│                             Aadhaar, Card) ─▶ Luhn Mod-10 Validator     │
│                                      │                                  │
│                                      ▼                                  │
│  Sanitizer (Full Mask / Partial Mask / Consistent Pseudonymization)     │
│                                      │                                  │
│                                      ▼                                  │
│  Live Side-by-Side Diff Viewer + Audit Counts + CSV/TXT Export          │
└──────────────────────────────────────┬──────────────────────────────────┘
                                       │ Strictly non-PII metadata only
                                       ▼ (enforced by client + server guard)
┌─────────────────────────────────────────────────────────────────────────┐
│ EXPRESS METADATA API (server/src) + Optional Google Cloud / Gemini      │
│                                                                         │
│  zeroPiiGuard Middleware ──▶ Blocks HTTP 400 if raw PII or rawText key  │
│  • GET  /api/health          • GET/POST /api/prompt-log                 │
│  • GET  /api/presets         • GET/POST /api/audit-metadata             │
│  • POST /api/policy-assist (optional GEMINI_API_KEY for non-PII advice) │
└─────────────────────────────────────────────────────────────────────────┘
```

### Enforcement Layers
1. **Pure Browser Engine (`client/src/engine/`):** Detection, Luhn validation, redaction, CSV RFC 4180 parsing/serialization, and diff segmentation execute purely in client-side TypeScript.
2. **Client-Side Guard (`client/src/services/apiClient.ts`):** `assertZeroPiiPayload()` throws immediately if any outgoing request attempts to attach raw text or entity fields.
3. **Server-Side Guard (`server/src/middleware/piiGuard.ts`):** `zeroPiiGuard` inspects every `POST` body and rejects any payload containing email, PAN, Aadhaar, phone, IPv4, Luhn-valid card patterns, or forbidden raw-data keys with `HTTP 400 PII_TRANSMISSION_BLOCKED`.

---

## Features Implemented

- **Input & File Handling:**
  - Paste raw text or drag-and-drop / upload `.txt` and `.csv` files (validated up to 5 MB).
  - **CSV Structure Awareness:** RFC 4180 parser preserves quoted commas/newlines, reports per-column PII counts, and maintains cross-row pseudonym consistency.
  - **1-Click Sample Noisy Text Loader:** Includes 4 multi-format samples (*Multi-Format Security Showcase*, *Candidate Resume*, *Clinical Triage Note*, *Customer Transactions CSV*) containing both valid PII and intentional non-Luhn / invalid decoys.
- **Pattern Detection & Luhn Validation:**
  - **Email addresses**, **Phone numbers** (Indian `+91`/`0`/10-digit & international E.164/US/UK), **IPv4** (octet-validated, excludes `v2.4.10.1` version strings) & **IPv6**, **Indian PAN** (`[A-Z]{5}[0-9]{4}[A-Z]`), **Indian Aadhaar** (UIDAI `[2-9]` leading digit check), and **Credit Card numbers**.
  - **Strict Mod-10 Luhn Validator:** Filters out non-card 16-digit order IDs and hospital UHIDs, surfacing both `LUHN PASS` cards and `IGNORED` candidates in the Validation Inspector.
- **Three Redaction Modes:**
  - **Full Mask:** `[REDACTED_EMAIL]`, `[REDACTED_CARD]`, etc., or uniform `[REDACTED]`.
  - **Partial Mask:** Keeps verification hints (`XXXX-XXXX-XXXX-0366`, `XXXX XXXX 5542`, `+91-XXXXXX1290`, `103.24.XXX.XXX`).
  - **Consistent Pseudonymization:** Deterministic placeholders (`USER_01`, `CARD_01`, `PAN_01`, `PHONE_01`, `AADHAAR_01`, `IP_01`) normalized across formatting/case variations with a live **Pseudonymization Mapping Legend**.
- **Audit, Diff View, Export & Prompt Log:**
  - Safe React-rendered side-by-side diff (no `dangerouslySetInnerHTML`), per-category count cards, `aria-live` announcements, 1-click Copy & Download (`.txt`/`.csv`), and a **Prompt Log & Non-PII Policy Advisor** tab.

---

## Local Development & Verification

```bash
# Install dependencies across workspaces
npm install

# Run both Vite client (http://localhost:5173) and Express metadata API (http://localhost:3001)
npm run dev

# Run all client + server unit & integration tests
npm test

# Type-check and production build
npm run lint
npm run build
```

### Optional Google Cloud / Gemini Configuration (Server-Side Only)
Set environment variables on the backend (`server`) if you want Gemini-powered non-PII policy suggestions or Firestore metadata tagging:
- `GEMINI_API_KEY`: Used strictly by `/api/policy-assist` for high-level workflow recommendations (never receives user PII).
- `GOOGLE_CLOUD_PROJECT` & `FIRESTORE_COLLECTION_PREFIX`: Optional GCP project metadata reported in `/api/health`.
