import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {
  escapeCsvCell,
  parseCsv,
  RESULTS_CSV_COLUMNS,
  toCsv
} from '../src/engine/batch/csv.ts';
import {
  detectColumns,
  isModelOutputColumn,
  normaliseLabel
} from '../src/engine/batch/labels.ts';
import {
  buildSummaryCsvRows,
  computeMetrics,
  formatRatioPercent,
  outcome
} from '../src/engine/batch/metrics.ts';
import { formatResultRowsForCsv, runBatch } from '../src/engine/batch/runBatch.ts';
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
  predictedClass: PredictedClass,
  risk?: number
): BatchResultRow {
  return {
    url: `https://example-${idx}.test/`,
    original_label: label,
    predicted_phishing_percent:
      risk !== undefined
        ? risk
        : predictedClass === 'malicious'
        ? 85.0
        : predictedClass === 'uncertain'
        ? 50.0
        : 10.0,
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
  assert.equal(normaliseLabel('normal'), 'benign');
  assert.equal(normaliseLabel('NORMAL'), 'benign');
  assert.equal(normaliseLabel(' normal '), 'benign');

  assert.equal(normaliseLabel('1'), 'phishing');
  assert.equal(normaliseLabel('phishing'), 'phishing');
  assert.equal(normaliseLabel('PHISHING'), 'phishing');
  assert.equal(normaliseLabel('malicious'), 'phishing');

  assert.equal(normaliseLabel(''), 'unknown');
  assert.equal(normaliseLabel('maybe'), 'unknown');
  assert.equal(normaliseLabel('unknown_label'), 'unknown');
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

await runCheck('AT-7 All-benign dataset end-to-end', async () => {
  const input: BatchInputRow[] = [
    { rowNumber: 1, url: 'https://www.google.com/', originalLabelRaw: 'benign', originalLabel: 'benign' },
    { rowNumber: 2, url: 'https://www.github.com/', originalLabelRaw: '0', originalLabel: 'benign' },
    { rowNumber: 3, url: 'http://bit.ly/3x8AbCd', originalLabelRaw: 'legitimate', originalLabel: 'benign' }
  ];
  const res = await runBatch(input, { resolveShorteners: false, detectorVersion: 'test' });
  const m = computeMetrics(res);

  assert.equal(m.totalRows, 3);
  assert.equal(m.labelledRows, 3);
  assert.equal(m.strict.recall, null);
  assert.equal(formatRatioPercent(m.strict.recall), 'N/A');
  assert.equal(m.cautious.recall, null);
  assert.equal(m.strict.fp, 0);
  assert.equal(m.strict.tn, 3);
  assert.equal(formatRatioPercent(m.strict.fpr), '0.00%');
  assert.equal(m.cautious.fp, 1); // bit.ly unresolved -> uncertain
  assert.equal(formatRatioPercent(m.cautious.fpr), '33.33%');
});

await runCheck('AT-8 All-phishing dataset end-to-end', async () => {
  const input: BatchInputRow[] = [
    {
      rowNumber: 1,
      url: 'http://paypa1-account-verification-alert.com/login.php?cmd=verify',
      originalLabelRaw: 'phishing',
      originalLabel: 'phishing'
    },
    {
      rowNumber: 2,
      url: 'http://192.168.1.100/admin/secure_login.php?dest=dashboard',
      originalLabelRaw: '1',
      originalLabel: 'phishing'
    }
  ];
  const res = await runBatch(input, { resolveShorteners: false, detectorVersion: 'test' });
  const m = computeMetrics(res);

  assert.equal(m.totalRows, 2);
  assert.equal(m.labelledRows, 2);
  assert.equal(m.strict.fpr, null);
  assert.equal(formatRatioPercent(m.strict.fpr), 'N/A');
  assert.equal(m.strict.specificity, null);
  assert.equal(formatRatioPercent(m.strict.specificity), 'N/A');
  assert.equal(m.strict.tp, 2);
  assert.equal(formatRatioPercent(m.strict.recall), '100.00%');
});

await runCheck('AT-9 Mixed dataset with unknown, empty_url, duplicates, and summary CSV', async () => {
  const input: BatchInputRow[] = [
    { rowNumber: 1, url: 'https://www.google.com/', originalLabelRaw: 'benign', originalLabel: 'benign' },
    { rowNumber: 2, url: 'https://www.google.com/', originalLabelRaw: 'benign', originalLabel: 'benign' },
    {
      rowNumber: 3,
      url: 'http://paypa1-account-verification-alert.com/login.php?cmd=verify',
      originalLabelRaw: 'phishing',
      originalLabel: 'phishing'
    },
    { rowNumber: 4, url: 'https://auth-session-gateway-temp2026.cloud/verify?auth=token', originalLabelRaw: 'maybe', originalLabel: 'unknown' },
    { rowNumber: 5, url: '   ', originalLabelRaw: 'benign', originalLabel: 'benign' }
  ];
  const res = await runBatch(input, { resolveShorteners: false, detectorVersion: 'test' });
  const m = computeMetrics(res);

  assert.equal(m.totalRows, 5);
  assert.equal(m.errorRows, 1);
  assert.equal(m.labelledRows, 3); // 2 benign + 1 phishing (unknown + empty_url excluded)
  assert.equal(m.duplicateUrls, 1);
  assert.equal(m.uniqueDomains, 3);

  const summary = buildSummaryCsvRows({
    inputFile: 'mixed.csv',
    detectorVersion: 'test',
    shortenerResolution: 'off',
    metrics: m
  });
  const labelledRow = summary.find((r) => r.section === 'run' && r.metric === 'labelled_rows');
  assert.equal(labelledRow?.value, '3');
});

await runCheck('AT-10 Missing labels dataset yields NA outcomes and N/A metrics', async () => {
  const raw = fs.readFileSync(
    path.join('tests/fixtures/batch_tester/unlabelled_no_header.csv'),
    'utf8'
  );
  const parsed = parseCsv(raw);
  const cols = detectColumns(parsed[0], parsed[1]);
  const dataRows = cols.hasHeader ? parsed.slice(1) : parsed;
  const input: BatchInputRow[] = dataRows.map((cells, idx) => ({
    rowNumber: idx + 1,
    url: cells[cols.urlColIndex] ?? '',
    originalLabelRaw: '',
    originalLabel: 'unknown'
  }));
  const res = await runBatch(input, { resolveShorteners: false, detectorVersion: 'test' });
  const m = computeMetrics(res);

  assert.equal(m.totalRows, 2);
  assert.equal(m.labelledRows, 0);
  assert.equal(res[0].outcome_strict, 'NA');
  assert.equal(res[1].outcome_cautious, 'NA');
  assert.equal(m.strict.accuracy, null);
  assert.equal(m.strict.fpr, null);
  assert.equal(m.strict.recall, null);
  assert.equal(m.strict.precision, null);
  assert.equal(m.strict.f1, null);
});

await runCheck('AT-11 Empty & malformed CSVs and headerless localhost', () => {
  assert.deepEqual(parseCsv(''), []);
  assert.deepEqual(parseCsv('\uFEFF'), []);
  assert.deepEqual(parseCsv('\r\n\r\n'), []);

  const headerOnly = parseCsv('url,label\r\n');
  assert.equal(headerOnly.length, 1);
  const headerOnlyCols = detectColumns(headerOnly[0]);
  assert.equal(headerOnlyCols.hasHeader, true);
  assert.equal(headerOnly.slice(1).length, 0);

  // Leading blank lines before semicolon-delimited header
  const leadingBlankSemicolon = parseCsv('\r\n\nurl;label\r\nhttps://a.example/x;benign\r\n');
  assert.equal(leadingBlankSemicolon.length, 2);
  assert.deepEqual(leadingBlankSemicolon[0], ['url', 'label']);
  assert.deepEqual(leadingBlankSemicolon[1], ['https://a.example/x', 'benign']);

  // Unclosed quote throws descriptive error instead of swallowing rest of file
  assert.throws(
    () => parseCsv('url,label\n"https://unclosed.example,benign\nhttps://second.example,phishing'),
    /unclosed quote/i
  );

  // Headerless URLs without dots (localhost / IPv6)
  const localhostRows = parseCsv('http://localhost/login\nhttps://localhost:3000/auth\n');
  const localhostCols = detectColumns(localhostRows[0], localhostRows[1]);
  assert.equal(localhostCols.hasHeader, false);
  assert.equal(localhostCols.urlColIndex, 0);
  assert.equal(localhostCols.labelColIndex, null);
});

await runCheck('AT-12 Model-output column blocking', () => {
  const blockedCols = [
    'predicted_class',
    'predicted_phishing_percent',
    'outcome_strict',
    'outcome_cautious',
    'confidence',
    'top_reasons',
    'detector_version',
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
  ];

  for (const col of blockedCols) {
    assert.equal(isModelOutputColumn(col), true);
    assert.equal(isModelOutputColumn(` ${col.toUpperCase()} `), true);
  }
  assert.equal(isModelOutputColumn('original_label'), false);
  assert.equal(isModelOutputColumn('label'), false);

  // If a CSV contains only detector-output columns, detectColumns must NOT select any as label
  const cols = detectColumns([
    'url',
    'predicted_class',
    'confidence',
    'classification',
    'risk_percentage',
    'benign_percentage',
    'prediction_confidence',
    'uncertainty_status'
  ]);
  assert.equal(cols.urlColIndex, 0);
  assert.equal(cols.labelColIndex, null);

  // If original_label is present alongside detector-output columns, original_label is chosen
  const colsWithOrig = detectColumns([
    'url',
    'classification',
    'risk_percentage',
    'original_label'
  ]);
  assert.equal(colsWithOrig.labelColIndex, 3);
});

await runCheck('AT-13 Threshold boundaries & histogram binning', () => {
  // Verify outcome rules across exact boundary classifications
  assert.equal(outcome('benign', 'legitimate', 'strict'), 'TN');
  assert.equal(outcome('benign', 'uncertain', 'strict'), 'TN');
  assert.equal(outcome('benign', 'uncertain', 'cautious'), 'FP');
  assert.equal(outcome('benign', 'malicious', 'strict'), 'FP');
  assert.equal(outcome('phishing', 'uncertain', 'strict'), 'FN');
  assert.equal(outcome('phishing', 'uncertain', 'cautious'), 'TP');
  assert.equal(outcome('phishing', 'malicious', 'strict'), 'TP');

  // Verify histogram bins at boundary risk percentages: 0, 35.0, 38.0, 50.0, 62.0, 65.0, 100.0
  const boundaryRows: BatchResultRow[] = [
    makeFakeRow(0, 'benign', 'legitimate', 0.0),
    makeFakeRow(1, 'benign', 'legitimate', 35.0),
    makeFakeRow(2, 'benign', 'uncertain', 38.0),
    makeFakeRow(3, 'benign', 'uncertain', 50.0),
    makeFakeRow(4, 'phishing', 'uncertain', 62.0),
    makeFakeRow(5, 'phishing', 'malicious', 65.0),
    makeFakeRow(6, 'phishing', 'malicious', 100.0)
  ];
  const m = computeMetrics(boundaryRows);
  assert.equal(m.histogram[0].count, 1); // 0.0 -> [0, 10)
  assert.equal(m.histogram[3].count, 2); // 35.0, 38.0 -> [30, 40)
  assert.equal(m.histogram[5].count, 1); // 50.0 -> [50, 60)
  assert.equal(m.histogram[6].count, 2); // 62.0, 65.0 -> [60, 70)
  assert.equal(m.histogram[9].count, 1); // 100.0 -> [90, 100]
});

await runCheck('AT-14 hostile.csv end-to-end formula-injection protection', async () => {
  const raw = fs.readFileSync(
    path.join('tests/fixtures/batch_tester/hostile.csv'),
    'utf8'
  );
  const parsed = parseCsv(raw);
  const cols = detectColumns(parsed[0], parsed[1]);
  const input: BatchInputRow[] = parsed.slice(1).map((cells, idx) => ({
    rowNumber: idx + 1,
    url: cells[cols.urlColIndex] ?? '',
    originalLabelRaw: cells[cols.labelColIndex ?? 1] ?? '',
    originalLabel: normaliseLabel(cells[cols.labelColIndex ?? 1] ?? '')
  }));
  const res = await runBatch(input, { resolveShorteners: false, detectorVersion: 'test' });
  const exported = toCsv(formatResultRowsForCsv(res), RESULTS_CSV_COLUMNS);
  const reparsed = parseCsv(exported);

  assert.equal(reparsed[1][0].startsWith("'="), true);
  assert.equal(reparsed[2][0].startsWith("'@"), true);
});

console.log(`\nSummary: ${passed} passed, ${failed} failed`);
if (failed > 0) {
  process.exit(1);
}
