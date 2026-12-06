import {
  analyzeUrlClient,
  isShortenerOrRedirectUrl,
  parseURL,
  resolveUrlViaApi
} from '../urlDetector.ts';
import type { RedirectResolutionResult } from '../../server/urlResolver.ts';
import { outcome } from './metrics.ts';
import type {
  BatchInputRow,
  BatchOptions,
  BatchProgress,
  BatchResultRow,
  ShortenerResolutionStatus
} from './types.ts';

function buildEmptyUrlRow(input: BatchInputRow, detectorVersion: string): BatchResultRow {
  return {
    url: '',
    original_label: input.originalLabel,
    predicted_phishing_percent: null,
    benign_percent: null,
    predicted_class: '',
    outcome_strict: 'NA',
    outcome_cautious: 'NA',
    confidence: '',
    domain: '',
    impersonated_brand: '',
    top_reasons: '',
    is_shortener: '',
    shortener_resolution: '',
    effective_url: '',
    original_label_raw: input.originalLabelRaw,
    row_number: input.rowNumber,
    error: 'empty_url',
    detector_version: detectorVersion
  };
}

function buildErrorRow(
  input: BatchInputRow,
  trimmedUrl: string,
  errorMsg: string,
  shortenerStatus: ShortenerResolutionStatus,
  detectorVersion: string
): BatchResultRow {
  return {
    url: trimmedUrl,
    original_label: input.originalLabel,
    predicted_phishing_percent: null,
    benign_percent: null,
    predicted_class: '',
    outcome_strict: 'NA',
    outcome_cautious: 'NA',
    confidence: '',
    domain: '',
    impersonated_brand: '',
    top_reasons: '',
    is_shortener: '',
    shortener_resolution: shortenerStatus,
    effective_url: '',
    original_label_raw: input.originalLabelRaw,
    row_number: input.rowNumber,
    error: errorMsg,
    detector_version: detectorVersion
  };
}

function scoreSingleRow(
  input: BatchInputRow,
  trimmedUrl: string,
  detectorVersion: string,
  shortenerStatus: ShortenerResolutionStatus,
  redirectInfo?: RedirectResolutionResult | null
): BatchResultRow {
  try {
    const res = analyzeUrlClient(trimmedUrl, undefined, redirectInfo);
    const domain = parseURL(res.effective_url).hostname.toLowerCase().replace(/^www\./, '');
    return {
      url: trimmedUrl,
      original_label: input.originalLabel,
      predicted_phishing_percent: res.risk_percentage,
      benign_percent: res.benign_percentage,
      predicted_class: res.classification,
      outcome_strict: outcome(input.originalLabel, res.classification, 'strict'),
      outcome_cautious: outcome(input.originalLabel, res.classification, 'cautious'),
      confidence: res.prediction_confidence,
      domain,
      impersonated_brand: res.features.impersonated_brand ?? '',
      top_reasons: res.top_reasons.map((r) => r.factor).join(' | '),
      is_shortener: res.features.is_shortener,
      shortener_resolution: shortenerStatus,
      effective_url: res.effective_url,
      original_label_raw: input.originalLabelRaw,
      row_number: input.rowNumber,
      error: '',
      detector_version: detectorVersion
    };
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return buildErrorRow(input, trimmedUrl, msg, shortenerStatus, detectorVersion);
  }
}

async function resolveWithConcurrency(
  items: Array<{ index: number; url: string }>,
  concurrency: number,
  signal?: AbortSignal,
  onResolved?: () => void
): Promise<Map<number, RedirectResolutionResult | null>> {
  const results = new Map<number, RedirectResolutionResult | null>();
  let cursor = 0;

  async function worker() {
    while (cursor < items.length) {
      if (signal?.aborted) return;
      const current = items[cursor++];
      let resolved: RedirectResolutionResult | null = null;
      try {
        resolved = await resolveUrlViaApi(current.url);
      } catch {
        resolved = null;
      }
      results.set(current.index, resolved);
      onResolved?.();
    }
  }

  const workerCount = Math.min(concurrency, items.length);
  await Promise.all(Array.from({ length: workerCount }, () => worker()));
  return results;
}

export async function runBatch(
  rows: ReadonlyArray<BatchInputRow>,
  options: BatchOptions,
  onProgress?: (progress: BatchProgress) => void,
  signal?: AbortSignal
): Promise<BatchResultRow[]> {
  const chunkSize = options.chunkSize ?? 200;
  const concurrency = options.concurrency ?? 4;
  const total = rows.length;
  const output: BatchResultRow[] = [];

  for (let start = 0; start < total; start += chunkSize) {
    if (signal?.aborted) break;

    const chunk = rows.slice(start, start + chunkSize);

    // Pre-resolve shorteners in this chunk when enabled (bounded concurrency = 4)
    let resolvedMap = new Map<number, RedirectResolutionResult | null>();
    if (options.resolveShorteners) {
      const toResolve: Array<{ index: number; url: string }> = [];
      for (let i = 0; i < chunk.length; i++) {
        const trimmed = chunk[i].url.trim();
        if (trimmed && isShortenerOrRedirectUrl(trimmed)) {
          toResolve.push({ index: i, url: trimmed });
        }
      }
      if (toResolve.length > 0) {
        resolvedMap = await resolveWithConcurrency(toResolve, concurrency, signal);
        if (signal?.aborted) {
          // Score any items in this chunk that finished before abort, or stop cleanly
          for (let i = 0; i < chunk.length; i++) {
            const input = chunk[i];
            const trimmed = input.url.trim();
            if (!trimmed) {
              output.push(buildEmptyUrlRow(input, options.detectorVersion));
              continue;
            }
            if (isShortenerOrRedirectUrl(trimmed) && !resolvedMap.has(i)) {
              break;
            }
            const redirectInfo = resolvedMap.get(i) ?? null;
            const status: ShortenerResolutionStatus = isShortenerOrRedirectUrl(trimmed)
              ? redirectInfo && redirectInfo.resolved
                ? 'resolved'
                : 'failed'
              : 'n/a';
            output.push(
              scoreSingleRow(input, trimmed, options.detectorVersion, status, redirectInfo)
            );
          }
          onProgress?.({ scored: output.length, total });
          break;
        }
      }
    }

    for (let i = 0; i < chunk.length; i++) {
      if (signal?.aborted) break;

      const input = chunk[i];
      const trimmed = input.url.trim();

      if (!trimmed) {
        output.push(buildEmptyUrlRow(input, options.detectorVersion));
        continue;
      }

      if (!options.resolveShorteners) {
        output.push(scoreSingleRow(input, trimmed, options.detectorVersion, 'off'));
      } else if (isShortenerOrRedirectUrl(trimmed)) {
        const redirectInfo = resolvedMap.get(i) ?? null;
        const status: ShortenerResolutionStatus =
          redirectInfo && redirectInfo.resolved ? 'resolved' : 'failed';
        output.push(
          scoreSingleRow(input, trimmed, options.detectorVersion, status, redirectInfo)
        );
      } else {
        output.push(scoreSingleRow(input, trimmed, options.detectorVersion, 'n/a'));
      }
    }

    onProgress?.({ scored: output.length, total });

    // Yield to browser event loop between chunks
    if (start + chunkSize < total && !signal?.aborted) {
      await new Promise((resolve) => setTimeout(resolve, 0));
    }
  }

  return output;
}

export function formatResultRowsForCsv(
  rows: ReadonlyArray<BatchResultRow>
): Array<Record<string, unknown>> {
  return rows.map((r) => ({
    ...r,
    predicted_phishing_percent:
      r.predicted_phishing_percent === null
        ? ''
        : r.predicted_phishing_percent.toFixed(1),
    benign_percent:
      r.benign_percent !== null && r.benign_percent !== undefined
        ? r.benign_percent.toFixed(1)
        : r.predicted_phishing_percent === null
        ? ''
        : (100 - r.predicted_phishing_percent).toFixed(1)
  }));
}
