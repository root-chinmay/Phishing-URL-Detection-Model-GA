import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {
  escapeCsvCell,
  parseCsv,
  RESULTS_CSV_COLUMNS,
  toCsv
} from '../src/engine/batch/csv.ts';
import { detectColumns, normaliseLabel } from '../src/engine/batch/labels.ts';
import { computeMetrics, formatRatioPercent } from '../src/engine/batch/metrics.ts';
import { runBatch } from '../src/engine/batch/runBatch.ts';
import type { BatchInputRow, BatchResultRow, NormalisedLabel, PredictedClass } from '../src/engine/batch/types.ts';

let passed = 0;
let failed = 0;

async function runCheck(name: string, fn: () => void | Promise<void>) {
  try {
    await fn();
    console.log(`PASS ${name}`);
    passed++;
  } catch (err) {
    console.error(`FAIL ${name}:`, err instanceof Error ? err.message : err);
    failed++;
  }
}

function makeFakeRow(
  idx: number,
  label: NormalisedLabel,
  predictedClass: PredictedClass
): BatchResultRow {
  return {
    url: `https://example-${idx}.test/`,
    original_label: label,
    predicted_phishing_percent:
      predictedClass === 'malicious' ? 85.0 : predictedClass === 'uncertain' ? 50.0 : 10.0,
    predicted_class: predictedClass,
    outcome_strict: 'NA',
    outcome_cautious: 'NA',
    confidence: 'medium',
    domain: `example-${idx}.test`,
    impersonated_brand: '',
    top_reasons: '',
    is_shortener: false,
    shortener_resolution: 'off',
    effective_url: `https://example-${idx}.test/`,
    original_label_raw: label,
    row_number: idx + 1,
    error: '',
    detector_version: 'test'
  };
}

await runCheck('AT-1 CSV parsing', () => {
  const labelledRaw = fs.readFileSync(
    path.join('tests/fixtures/batch_tester/labelled_small.csv'),
    'utf8'
  );
  const parsedLabelled = parseCsv(labelledRaw);
  const colsLabelled = detectColumns(parsedLabelled[0], parsedLabelled[1]);
  assert.equal(colsLabelled.hasHeader, true);
  assert.equal(colsLabelled.urlColIndex, 0);
  assert.equal(colsLabelled.labelColIndex, 1);

  const dataRows = parsedLabelled.slice(1);
  assert.equal(dataRows.length, 6);
  assert.equal(dataRows[4][0], 'https://example.com/search?q=a,b');
  assert.equal(dataRows[5][0], '');

  const noHeaderRaw = fs.readFileSync(
    path.join('tests/fixtures/batch_tester/unlabelled_no_header.csv'),
    'utf8'
  );
  const parsedNoHeader = parseCsv(noHeaderRaw);
  const colsNoHeader = detectColumns(parsedNoHeader[0], parsedNoHeader[1]);
  assert.equal(parsedNoHeader.length, 2);
  assert.equal(colsNoHeader.hasHeader, false);
  assert.equal(colsNoHeader.urlColIndex, 0);
  assert.equal(colsNoHeader.labelColIndex, null);
  assert.equal(parsedNoHeader[0][0], 'www.bbc.co.uk/news');
  assert.equal(parsedNoHeader[1][0], 'bit.ly/3QK8239');
});

await runCheck('AT-2 Labels', () => {
  assert.equal(normaliseLabel('0'), 'benign');
  assert.equal(normaliseLabel('Legitimate'), 'benign');
  assert.equal(normaliseLabel(' benign '), 'benign');
  assert.equal(normaliseLabel('beningn'), 'benign');

  assert.equal(normaliseLabel('1'), 'phishing');
  assert.equal(normaliseLabel('PHISHING'), 'phishing');
  assert.equal(normaliseLabel('malicious'), 'phishing');

  assert.equal(normaliseLabel(''), 'unknown');
  assert.equal(normaliseLabel('maybe'), 'unknown');
});

await runCheck('AT-3 Metrics on hand-made array', () => {
  const rows: BatchResultRow[] = [
    makeFakeRow(0, 'benign', 'legitimate'),
    makeFakeRow(1, 'benign', 'legitimate'),
    makeFakeRow(2, 'benign', 'legitimate'),
    makeFakeRow(3, 'benign', 'uncertain'),
    makeFakeRow(4, 'benign', 'malicious'),
    makeFakeRow(5, 'phishing', 'malicious'),
    makeFakeRow(6, 'phishing', 'malicious'),
    makeFakeRow(7, 'phishing', 'uncertain'),
    makeFakeRow(8, 'phishing', 'legitimate'),
    makeFakeRow(9, 'unknown', 'malicious')
  ];

  const m = computeMetrics(rows);
  assert.equal(m.totalRows, 10);
  assert.equal(m.labelledRows, 9);

  assert.equal(m.strict.tp, 2);
  assert.equal(m.strict.fp, 1);
  assert.equal(m.strict.tn, 4);
  assert.equal(m.strict.fn, 2);
  assert.equal(formatRatioPercent(m.strict.fpr), '20.00%');
  assert.equal(formatRatioPercent(m.strict.recall), '50.00%');
  assert.equal(formatRatioPercent(m.strict.precision), '66.67%');

  assert.equal(m.cautious.tp, 3);
  assert.equal(m.cautious.fp, 2);
  assert.equal(m.cautious.tn, 3);
  assert.equal(m.cautious.fn, 1);
  assert.equal(formatRatioPercent(m.cautious.fpr), '40.00%');
  assert.equal(formatRatioPercent(m.cautious.recall), '75.00%');
  assert.equal(formatRatioPercent(m.cautious.precision), '60.00%');

  const benignOnly = [makeFakeRow(0, 'benign', 'legitimate')];
  const mBenign = computeMetrics(benignOnly);
  assert.equal(mBenign.strict.recall, null);
  assert.equal(formatRatioPercent(mBenign.strict.recall), 'N/A');
});

await runCheck('AT-4 runBatch on labelled_small.csv', async () => {
  const raw = fs.readFileSync(
    path.join('tests/fixtures/batch_tester/labelled_small.csv'),
    'utf8'
  );
  const parsed = parseCsv(raw);
  const cols = detectColumns(parsed[0], parsed[1]);
  const dataRows = cols.hasHeader ? parsed.slice(1) : parsed;

  const inputRows: BatchInputRow[] = dataRows.map((cells, idx) => {
    const rawLabel = cols.labelColIndex !== null ? (cells[cols.labelColIndex] ?? '') : '';
    return {
      rowNumber: idx + 1,
      url: cells[cols.urlColIndex] ?? '',
      originalLabelRaw: rawLabel,
      originalLabel: normaliseLabel(rawLabel)
    };
  });

  const results = await runBatch(inputRows, {
    resolveShorteners: false,
    detectorVersion: 'test-sha'
  });

  assert.equal(results.length, 6);
  assert.deepEqual(
    results.map((r) => r.row_number),
    [1, 2, 3, 4, 5, 6]
  );

  // Row 1: google.com -> legitimate
  assert.equal(results[0].url, 'https://www.google.com/');
  assert.equal(results[0].predicted_class, 'legitimate');

  // Rows 3 & 4: phishing rows -> malicious
  assert.equal(results[2].original_label, 'phishing');
  assert.equal(results[2].predicted_class, 'malicious');
  assert.equal(results[3].original_label, 'phishing');
  assert.equal(results[3].predicted_class, 'malicious');

  // Row 6: empty URL -> error = empty_url
  assert.equal(results[5].error, 'empty_url');
  assert.equal(results[5].predicted_class, '');
  assert.equal(results[5].outcome_strict, 'NA');

  // All non-empty rows have shortener_resolution === 'off'
  for (let i = 0; i < 5; i++) {
    assert.equal(results[i].shortener_resolution, 'off');
  }
});

await runCheck('AT-6 CSV writing', () => {
  const escapedHyperlink = escapeCsvCell('=HYPERLINK("x")');
  assert.equal(escapedHyperlink, `"'=HYPERLINK(""x"")"`);
  assert.equal(parseCsv(escapedHyperlink)[0][0].startsWith("'"), true);

  const escapedComma = escapeCsvCell('https://example.com/search?q=a,b');
  assert.equal(escapedComma, '"https://example.com/search?q=a,b"');

  const csvOut = toCsv(
    [
      {
        url: 'https://example.com/search?q=a,b',
        original_label: 'benign',
        predicted_phishing_percent: '12.3',
        predicted_class: 'legitimate',
        outcome_strict: 'TN',
        outcome_cautious: 'TN',
        confidence: 'high',
        domain: 'example.com',
        impersonated_brand: '',
        top_reasons: 'clean_domain | no_obfuscation',
        is_shortener: false,
        shortener_resolution: 'off',
        effective_url: 'https://example.com/search?q=a,b',
        original_label_raw: 'benign',
        row_number: 1,
        error: '',
        detector_version: 'test'
      },
      {
        url: 'https://example.org/safe',
        original_label: 'benign',
        predicted_phishing_percent: '5.0',
        predicted_class: 'legitimate',
        outcome_strict: 'TN',
        outcome_cautious: 'TN',
        confidence: 'high',
        domain: 'example.org',
        impersonated_brand: '',
        top_reasons: 'clean_domain',
        is_shortener: false,
        shortener_resolution: 'off',
        effective_url: 'https://example.org/safe',
        original_label_raw: '0',
        row_number: 2,
        error: '',
        detector_version: 'test'
      }
    ],
    RESULTS_CSV_COLUMNS
  );

  assert.equal(csvOut.startsWith('\uFEFF'), true);
  assert.equal(csvOut.includes('\r\n'), true);

  const reparsed = parseCsv(csvOut);
  assert.equal(reparsed.length, 3);
  assert.equal(reparsed[1][0], 'https://example.com/search?q=a,b');
  assert.equal(reparsed[2][0], 'https://example.org/safe');
});

console.log(`\nSummary: ${passed} passed, ${failed} failed`);
if (failed > 0) {
  process.exit(1);
}
