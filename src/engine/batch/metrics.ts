import type {
  BatchMetrics,
  BatchResultRow,
  ConfusionOutcome,
  DomainStat,
  HistogramBin,
  NormalisedLabel,
  PredictedClass,
  ReasonStat,
  RuleMetrics
} from './types.ts';

export function outcome(
  label: NormalisedLabel,
  predictedClass: PredictedClass | '',
  rule: 'strict' | 'cautious',
  error?: string
): ConfusionOutcome {
  if (error || !predictedClass || label === 'unknown') {
    return 'NA';
  }
  const actualPositive = label === 'phishing';
  const predictedPositive =
    rule === 'strict'
      ? predictedClass === 'malicious'
      : predictedClass === 'malicious' || predictedClass === 'uncertain';

  if (actualPositive && predictedPositive) return 'TP';
  if (!actualPositive && predictedPositive) return 'FP';
  if (!actualPositive && !predictedPositive) return 'TN';
  return 'FN';
}

function safeDivide(numerator: number, denominator: number): number | null {
  return denominator === 0 ? null : numerator / denominator;
}

function computeRuleMetrics(
  rows: ReadonlyArray<BatchResultRow>,
  rule: 'strict' | 'cautious'
): RuleMetrics {
  let tp = 0;
  let fp = 0;
  let tn = 0;
  let fn = 0;

  for (const row of rows) {
    const out = outcome(row.original_label, row.predicted_class, rule, row.error);
    if (out === 'TP') tp++;
    else if (out === 'FP') fp++;
    else if (out === 'TN') tn++;
    else if (out === 'FN') fn++;
  }

  const totalLabelled = tp + fp + tn + fn;
  const precision = safeDivide(tp, tp + fp);
  const recall = safeDivide(tp, tp + fn);
  const f1 =
    precision !== null && recall !== null && precision + recall > 0
      ? (2 * precision * recall) / (precision + recall)
      : null;

  return {
    tp,
    fp,
    tn,
    fn,
    fpr: safeDivide(fp, fp + tn),
    recall,
    precision,
    f1,
    accuracy: safeDivide(tp + tn, totalLabelled),
    specificity: safeDivide(tn, tn + fp)
  };
}

function buildTopDomains(rows: ReadonlyArray<BatchResultRow>, limit = 15): DomainStat[] {
  const byDomain = new Map<string, { count: number; sumRisk: number }>();
  for (const r of rows) {
    const dom = r.domain || '(unknown)';
    const entry = byDomain.get(dom) ?? { count: 0, sumRisk: 0 };
    entry.count++;
    entry.sumRisk += r.predicted_phishing_percent ?? 0;
    byDomain.set(dom, entry);
  }
  return Array.from(byDomain.entries())
    .map(([domain, s]) => ({
      domain,
      count: s.count,
      meanRisk: Math.round((s.sumRisk / s.count) * 10) / 10
    }))
    .sort((a, b) => b.count - a.count || a.domain.localeCompare(b.domain))
    .slice(0, limit);
}

function buildTopReasons(rows: ReadonlyArray<BatchResultRow>, limit = 15): ReasonStat[] {
  const counts = new Map<string, number>();
  for (const r of rows) {
    if (!r.top_reasons) continue;
    const factors = r.top_reasons
      .split(' | ')
      .map((s) => s.trim())
      .filter(Boolean);
    for (const factor of factors) {
      counts.set(factor, (counts.get(factor) ?? 0) + 1);
    }
  }
  return Array.from(counts.entries())
    .map(([factor, count]) => ({ factor, count }))
    .sort((a, b) => b.count - a.count || a.factor.localeCompare(b.factor))
    .slice(0, limit);
}

export function computeMetrics(rows: ReadonlyArray<BatchResultRow>): BatchMetrics {
  const totalRows = rows.length;
  const errorRows = rows.filter((r) => Boolean(r.error)).length;
  const validRows = rows.filter((r) => !r.error && r.predicted_class !== '');

  const classCounts = {
    legitimate: 0,
    uncertain: 0,
    malicious: 0
  };

  const histogram: HistogramBin[] = Array.from({ length: 10 }, (_, idx) => ({
    label: `${idx * 10}–${(idx + 1) * 10}`,
    min: idx * 10,
    max: (idx + 1) * 10,
    count: 0
  }));

  const risks: number[] = [];
  const uniqueDomainSet = new Set<string>();
  const urlCounts = new Map<string, number>();
  let nonEmptyUrlCount = 0;

  for (const r of rows) {
    if (r.url) {
      nonEmptyUrlCount++;
      urlCounts.set(r.url, (urlCounts.get(r.url) ?? 0) + 1);
    }
  }

  for (const r of validRows) {
    if (r.predicted_class === 'legitimate') classCounts.legitimate++;
    else if (r.predicted_class === 'uncertain') classCounts.uncertain++;
    else if (r.predicted_class === 'malicious') classCounts.malicious++;

    if (r.domain) {
      uniqueDomainSet.add(r.domain);
    }

    if (r.predicted_phishing_percent !== null) {
      const risk = r.predicted_phishing_percent;
      risks.push(risk);
      const binIdx = Math.min(9, Math.max(0, Math.floor(risk / 10)));
      histogram[binIdx].count++;
    }
  }

  const strict = computeRuleMetrics(validRows, 'strict');
  const cautious = computeRuleMetrics(validRows, 'cautious');
  const labelledRows = strict.tp + strict.fp + strict.tn + strict.fn;

  let meanRisk: number | null = null;
  let medianRisk: number | null = null;
  if (risks.length > 0) {
    meanRisk = risks.reduce((sum, x) => sum + x, 0) / risks.length;
    const sorted = [...risks].sort((a, b) => a - b);
    const mid = Math.floor(sorted.length / 2);
    medianRisk =
      sorted.length % 2 === 0 ? (sorted[mid - 1] + sorted[mid]) / 2 : sorted[mid];
  }

  const fpCautiousRows = validRows.filter(
    (r) => outcome(r.original_label, r.predicted_class, 'cautious', r.error) === 'FP'
  );
  const fnStrictRows = validRows.filter(
    (r) => outcome(r.original_label, r.predicted_class, 'strict', r.error) === 'FN'
  );

  return {
    totalRows,
    labelledRows,
    errorRows,
    classCounts,
    strict,
    cautious,
    histogram,
    meanRisk,
    medianRisk,
    topFpDomainsCautious: buildTopDomains(fpCautiousRows, 15),
    topFpReasonsCautious: buildTopReasons(fpCautiousRows, 15),
    topFnDomainsStrict: buildTopDomains(fnStrictRows, 15),
    uniqueDomains: uniqueDomainSet.size,
    duplicateUrls: nonEmptyUrlCount - urlCounts.size
  };
}

export function formatRatioPercent(value: number | null): string {
  if (value === null || Number.isNaN(value)) return 'N/A';
  return `${(value * 100).toFixed(2)}%`;
}

export function buildSummaryCsvRows(params: {
  inputFile: string;
  detectorVersion: string;
  shortenerResolution: 'on' | 'off';
  metrics: BatchMetrics;
}): Array<{ section: string; metric: string; value: string }> {
  const { inputFile, detectorVersion, shortenerResolution, metrics } = params;
  const out: Array<{ section: string; metric: string; value: string }> = [
    { section: 'run', metric: 'input_file', value: inputFile },
    { section: 'run', metric: 'detector_version', value: detectorVersion },
    { section: 'run', metric: 'shortener_resolution', value: shortenerResolution },
    { section: 'run', metric: 'total_rows', value: String(metrics.totalRows) },
    { section: 'run', metric: 'labelled_rows', value: String(metrics.labelledRows) },
    { section: 'run', metric: 'error_rows', value: String(metrics.errorRows) },
    { section: 'run', metric: 'unique_domains', value: String(metrics.uniqueDomains) },
    { section: 'run', metric: 'duplicate_urls', value: String(metrics.duplicateUrls) },
    {
      section: 'run',
      metric: 'mean_risk_percent',
      value: metrics.meanRisk === null ? 'N/A' : metrics.meanRisk.toFixed(2)
    },
    {
      section: 'run',
      metric: 'median_risk_percent',
      value: metrics.medianRisk === null ? 'N/A' : metrics.medianRisk.toFixed(2)
    },
    { section: 'class_counts', metric: 'legitimate', value: String(metrics.classCounts.legitimate) },
    { section: 'class_counts', metric: 'uncertain', value: String(metrics.classCounts.uncertain) },
    { section: 'class_counts', metric: 'malicious', value: String(metrics.classCounts.malicious) }
  ];

  for (const [ruleName, rm] of [
    ['strict', metrics.strict],
    ['cautious', metrics.cautious]
  ] as const) {
    out.push(
      { section: ruleName, metric: 'TP', value: String(rm.tp) },
      { section: ruleName, metric: 'FP', value: String(rm.fp) },
      { section: ruleName, metric: 'TN', value: String(rm.tn) },
      { section: ruleName, metric: 'FN', value: String(rm.fn) },
      { section: ruleName, metric: 'FPR', value: formatRatioPercent(rm.fpr) },
      { section: ruleName, metric: 'recall', value: formatRatioPercent(rm.recall) },
      { section: ruleName, metric: 'precision', value: formatRatioPercent(rm.precision) },
      { section: ruleName, metric: 'F1', value: formatRatioPercent(rm.f1) },
      { section: ruleName, metric: 'accuracy', value: formatRatioPercent(rm.accuracy) },
      { section: ruleName, metric: 'specificity', value: formatRatioPercent(rm.specificity) }
    );
  }

  for (const bin of metrics.histogram) {
    out.push({ section: 'histogram', metric: bin.label, value: String(bin.count) });
  }

  for (const d of metrics.topFpDomainsCautious) {
    out.push({
      section: 'fp_domains_cautious',
      metric: d.domain,
      value: `${d.count} (mean risk ${d.meanRisk.toFixed(1)})`
    });
  }

  for (const r of metrics.topFpReasonsCautious) {
    out.push({
      section: 'fp_reasons_cautious',
      metric: r.factor,
      value: String(r.count)
    });
  }

  for (const d of metrics.topFnDomainsStrict) {
    out.push({
      section: 'fn_domains_strict',
      metric: d.domain,
      value: `${d.count} (mean risk ${d.meanRisk.toFixed(1)})`
    });
  }

  return out;
}
