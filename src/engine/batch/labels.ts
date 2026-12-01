import type { NormalisedLabel } from './types.ts';

const BENIGN_VALUES = new Set([
  '0',
  'benign',
  'beningn',
  'legitimate',
  'legit',
  'safe',
  'good',
  'clean',
  'ham',
  'negative'
]);

const PHISHING_VALUES = new Set([
  '1',
  'phishing',
  'phish',
  'malicious',
  'bad',
  'malware',
  'scam',
  'fraud',
  'positive',
  'suspicious'
]);

const URL_HEADER_NAMES = new Set([
  'url',
  'urls',
  'link',
  'links',
  'website',
  'domain'
]);

const LABEL_HEADER_NAMES = new Set([
  'label',
  'tag',
  'type',
  'class',
  'category',
  'status',
  'target',
  'result',
  'original_label'
]);

export function normaliseLabel(raw: string | null | undefined): NormalisedLabel {
  const clean = (raw ?? '').trim().toLowerCase();
  if (!clean) return 'unknown';
  if (BENIGN_VALUES.has(clean)) return 'benign';
  if (PHISHING_VALUES.has(clean)) return 'phishing';
  return 'unknown';
}

export interface DetectedColumns {
  hasHeader: boolean;
  headers: string[];
  urlColIndex: number;
  labelColIndex: number | null;
}

function looksLikeUrl(cell: string): boolean {
  const trimmed = cell.trim();
  if (!trimmed || /\s/.test(trimmed)) return false;
  if (URL_HEADER_NAMES.has(trimmed.toLowerCase())) return false;
  return trimmed.includes('.');
}

export function detectColumns(firstRow: string[], _secondRow?: string[]): DetectedColumns {
  if (firstRow.length === 0) {
    return {
      hasHeader: false,
      headers: [],
      urlColIndex: 0,
      labelColIndex: null
    };
  }

  const firstCell = (firstRow[0] ?? '').trim();
  const hasUrlHeader = firstRow.some((h) => URL_HEADER_NAMES.has(h.trim().toLowerCase()));
  const hasLabelHeader = firstRow.some((h) => LABEL_HEADER_NAMES.has(h.trim().toLowerCase()));

  // No header row if first cell looks like a URL and there are no known header names
  if (!hasUrlHeader && !hasLabelHeader && looksLikeUrl(firstCell)) {
    return {
      hasHeader: false,
      headers: firstRow.map((_, idx) => `Column ${idx + 1}`),
      urlColIndex: 0,
      labelColIndex: null
    };
  }

  const headers = firstRow.map((h, idx) => h.trim() || `Column ${idx + 1}`);
  const urlIdx = firstRow.findIndex((h) => URL_HEADER_NAMES.has(h.trim().toLowerCase()));
  const labelIdx = firstRow.findIndex((h) => LABEL_HEADER_NAMES.has(h.trim().toLowerCase()));

  return {
    hasHeader: true,
    headers,
    urlColIndex: urlIdx >= 0 ? urlIdx : 0,
    labelColIndex: labelIdx >= 0 ? labelIdx : null
  };
}
