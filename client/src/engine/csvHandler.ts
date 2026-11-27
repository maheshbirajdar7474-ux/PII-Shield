import { PseudonymRegistry, sanitizeText } from './redactor';
import {
  ALL_PII_CATEGORIES,
  DetectorConfig,
  PiiCategory,
  SanitizationResult,
} from './types';

export interface CsvCellReport {
  rowIndex: number;
  colIndex: number;
  columnName: string;
  detectedCount: number;
  categories: PiiCategory[];
}

export interface CsvSanitizationSummary {
  headers: string[];
  rowCount: number;
  columnPiiCounts: Record<string, number>;
  sanitizedCsv: string;
  cellReports: CsvCellReport[];
  combinedResult: SanitizationResult;
}

/**
 * RFC 4180 compliant CSV parser preserving multiline quoted fields.
 */
export function parseCsv(input: string): string[][] {
  const rows: string[][] = [];
  let currentRow: string[] = [];
  let currentField = '';
  let inQuotes = false;

  const normalized = input.replace(/\r\n/g, '\n').replace(/\r/g, '\n');

  for (let i = 0; i < normalized.length; i += 1) {
    const ch = normalized[i];
    const next = normalized[i + 1];

    if (inQuotes) {
      if (ch === '"' && next === '"') {
        currentField += '"';
        i += 1;
      } else if (ch === '"') {
        inQuotes = false;
      } else {
        currentField += ch;
      }
    } else if (ch === '"') {
      inQuotes = true;
    } else if (ch === ',') {
      currentRow.push(currentField);
      currentField = '';
    } else if (ch === '\n') {
      currentRow.push(currentField);
      rows.push(currentRow);
      currentRow = [];
      currentField = '';
    } else {
      currentField += ch;
    }
  }

  if (currentField.length > 0 || currentRow.length > 0) {
    currentRow.push(currentField);
    rows.push(currentRow);
  }

  return rows;
}

export function serializeCsvField(field: string): string {
  if (/[",\n]/.test(field)) {
    return `"${field.replace(/"/g, '""')}"`;
  }
  return field;
}

export function serializeCsv(rows: string[][]): string {
  return rows.map((row) => row.map(serializeCsvField).join(',')).join('\n');
}

/**
 * Sanitizes CSV cell-by-cell while preserving CSV quoting/structure
 * and sharing a single PseudonymRegistry across all cells.
 */
export function sanitizeCsvDocument(
  csvText: string,
  config: DetectorConfig
): CsvSanitizationSummary {
  const startTime = typeof performance !== 'undefined' ? performance.now() : Date.now();
  const rows = parseCsv(csvText);
  const headers = rows[0] ?? [];
  const registry = new PseudonymRegistry();

  const columnPiiCounts: Record<string, number> = {};
  headers.forEach((h, idx) => {
    columnPiiCounts[h || `Column ${idx + 1}`] = 0;
  });

  const cellReports: CsvCellReport[] = [];
  const sanitizedRows: string[][] = [];

  const combinedCounts: Record<PiiCategory, number> = {
    EMAIL: 0,
    PHONE: 0,
    IP: 0,
    PAN: 0,
    AADHAAR: 0,
    CREDIT_CARD: 0,
  };
  const allEntities = [];
  const allRejected = [];

  for (let r = 0; r < rows.length; r += 1) {
    const row = rows[r];
    const outRow: string[] = [];

    for (let c = 0; c < row.length; c += 1) {
      const cell = row[c];
      // Preserve header row verbatim unless header itself contains PII
      const cellRes = sanitizeText(cell, config, registry);
      outRow.push(cellRes.sanitizedText);

      if (cellRes.totalDetected > 0) {
        const colName = headers[c] || `Column ${c + 1}`;
        columnPiiCounts[colName] = (columnPiiCounts[colName] ?? 0) + cellRes.totalDetected;
        cellReports.push({
          rowIndex: r,
          colIndex: c,
          columnName: colName,
          detectedCount: cellRes.totalDetected,
          categories: Array.from(new Set(cellRes.entities.map((e) => e.category))),
        });
      }

      for (const cat of ALL_PII_CATEGORIES) {
        combinedCounts[cat] += cellRes.countsByCategory[cat];
      }
      allEntities.push(...cellRes.entities);
      allRejected.push(...cellRes.rejectedCandidates);
    }

    sanitizedRows.push(outRow);
  }

  const sanitizedCsv = serializeCsv(sanitizedRows);
  // Build full-document diff segments on the raw CSV vs sanitized CSV for unified viewer
  const fullDocDiff = sanitizeText(csvText, config);
  const endTime = typeof performance !== 'undefined' ? performance.now() : Date.now();

  const totalDetected = ALL_PII_CATEGORIES.reduce(
    (sum, cat) => sum + combinedCounts[cat],
    0
  );

  return {
    headers,
    rowCount: Math.max(0, rows.length - 1),
    columnPiiCounts,
    sanitizedCsv,
    cellReports,
    combinedResult: {
      originalText: csvText,
      sanitizedText: sanitizedCsv,
      entities: allEntities,
      rejectedCandidates: allRejected,
      countsByCategory: combinedCounts,
      totalDetected,
      pseudonymLegend: registry.getLegend(),
      segments: fullDocDiff.segments,
      processingTimeMs: Math.max(0.01, Number((endTime - startTime).toFixed(2))),
    },
  };
}
