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
  'negative',
  'normal'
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

export const MODEL_OUTPUT_COLUMN_NAMES = new Set([
  // Batch CSV output columns (src/engine/batch/csv.ts)
  'predicted_class',
  'predicted_phishing_percent',
  'benign_percent',
  'f1_score_strict',
  'f1_score_cautious',
  'dataset_accuracy_strict',
  'dataset_precision_strict',
  'dataset_recall_strict',
  'outcome_strict',
  'outcome_cautious',
  'confidence',
  'top_reasons',
  'detector_version',
  'char_ml_probability_percent',
  'student_tree_probability_percent',
  'raw_ml_ensemble_percent',
  // DetectionResult & inference_engine output fields (urlDetector.ts, inference_engine.py)
  'classification',
  'risk_percentage',
  'benign_percentage',
  'malicious_probability',
  'benign_probability',
  'prediction_confidence',
  'conformal_prediction_set',
  'uncertainty_status',
  'out_of_distribution',
  'top_risk_factors',
  'model_version'
]);

export function isModelOutputColumn(header: string): boolean {
  return MODEL_OUTPUT_COLUMN_NAMES.has(header.trim().toLowerCase());
}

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
  if (/^(?:https?|ftp):\/\//i.test(trimmed)) return true;
  if (/^localhost(?::\d+)?(?:[/?#]|$)/i.test(trimmed)) return true;
  if (/^\[[0-9a-f:]+\](?::\d+)?(?:[/?#]|$)/i.test(trimmed)) return true;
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
  const hasLabelHeader = firstRow.some(
    (h) => !isModelOutputColumn(h) && LABEL_HEADER_NAMES.has(h.trim().toLowerCase())
  );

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
  const labelIdx = firstRow.findIndex(
    (h) => !isModelOutputColumn(h) && LABEL_HEADER_NAMES.has(h.trim().toLowerCase())
  );

  return {
    hasHeader: true,
    headers,
    urlColIndex: urlIdx >= 0 ? urlIdx : 0,
    labelColIndex: labelIdx >= 0 ? labelIdx : null
  };
}
